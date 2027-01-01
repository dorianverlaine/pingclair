// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🌊 Two bounded buffers and one inactivity clock, driven by one task.

use crate::pacer::BytePacer;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

/// 🌊 Session policy compiled before any connection starts.
#[derive(Clone, Copy)]
pub struct RelayOptions {
    /// 📦 Maximum ordinary read size in each direction.
    pub buffer_size: usize,
    /// ⏱️ No successful read or write in either direction for this long ends the session.
    pub idle_timeout: Duration,
    /// 🔌 Propagates EOF independently instead of ending both directions.
    pub half_close: bool,
    /// 🐢 Optional client-to-upstream byte-rate limit in bytes per second (#421).
    pub upload_rate: Option<u64>,
    /// 🐢 Optional upstream-to-client byte-rate limit in bytes per second (#421).
    pub download_rate: Option<u64>,
}

struct Direction {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
    read_size: usize,
    eof: bool,
    closed: bool,
    flush: bool,
    pacer: Option<BytePacer>,
    pace_waiting: bool,
}

impl Direction {
    fn new(mut prefix: Vec<u8>, size: usize, rate: Option<u64>) -> io::Result<Self> {
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero relay buffer",
            ));
        }
        let end = prefix.len();
        prefix
            .try_reserve_exact(size.saturating_sub(end))
            .map_err(io::Error::other)?;
        prefix.resize(size.max(end), 0);
        Ok(Self {
            bytes: prefix,
            start: 0,
            end,
            read_size: size,
            eof: false,
            closed: false,
            flush: false,
            pacer: rate.and_then(|r| BytePacer::new(r, size)),
            pace_waiting: false,
        })
    }

    fn drained(&self) -> bool {
        self.start == self.end && !self.flush
    }

    fn poll_tokens(
        &mut self,
        cx: &mut Context<'_>,
        mut sleep: Pin<&mut Sleep>,
        target_bytes: usize,
    ) -> Option<usize> {
        let Some(pacer) = self.pacer.as_mut() else {
            return Some(usize::MAX);
        };
        // 🔁 Cap immediate re-checks in case a wakeup races with monotonic clock granularity.
        for _ in 0..2 {
            let now = Instant::now();
            let avail = pacer.available(now);
            if avail > 0 {
                self.pace_waiting = false;
                return Some(avail);
            }
            let wake_at = pacer.ready_at(now, target_bytes)?;
            if !self.pace_waiting || wake_at < sleep.deadline() {
                sleep.as_mut().reset(wake_at);
                self.pace_waiting = true;
            }
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return None,
                Poll::Ready(()) => {
                    self.pace_waiting = false;
                }
            }
        }
        cx.waker().wake_by_ref();
        None
    }

    fn poll_io<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        read: &mut R,
        write: &mut W,
        mut pace_sleep: Pin<&mut Sleep>,
        half_close: bool,
        read_open: bool,
    ) -> io::Result<bool> {
        let mut progress = false;
        if self.start < self.end {
            let pending = self.end - self.start;
            let write_cap = self
                .poll_tokens(cx, pace_sleep.as_mut(), pending)
                .map_or(0, |avail| pending.min(avail));
            if write_cap > 0 {
                match Pin::new(&mut *write)
                    .poll_write(cx, &self.bytes[self.start..self.start + write_cap])
                {
                    Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                    Poll::Ready(Ok(n)) => {
                        if let Some(pacer) = self.pacer.as_mut() {
                            pacer.consume(n);
                        }
                        self.start += n;
                        self.flush = true;
                        progress = true;
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => {}
                }
            }
        }
        if self.start == self.end && self.flush {
            match Pin::new(&mut *write).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.flush = false;
                    progress = true;
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => {}
            }
        }
        if self.drained() && !self.eof && read_open {
            let read_target = self
                .pacer
                .as_ref()
                .map_or(self.read_size, |p| self.read_size.min(p.burst()));
            if let Some(avail) = self.poll_tokens(cx, pace_sleep, read_target) {
                let cap = self.read_size.min(avail);
                let mut buffer = ReadBuf::new(&mut self.bytes[..cap]);
                match Pin::new(read).poll_read(cx, &mut buffer) {
                    Poll::Ready(Ok(())) => {
                        self.start = 0;
                        self.end = buffer.filled().len();
                        self.eof = self.end == 0;
                        progress = true;
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => {}
                }
            }
        }
        if self.eof && self.drained() && half_close && !self.closed {
            match Pin::new(write).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    self.closed = true;
                    progress = true;
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => {}
            }
        }
        Ok(progress)
    }
}

/// 🌊 Relays a connection, replaying the classified prefix exactly once.
///
/// 📦 Memory is bounded by the supplied prefix and two configured buffers.
/// The caller owns both sockets; cancelling this future releases both sides
/// when those owners leave scope. No lock, task, or allocation is added per I/O.
pub async fn relay<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    downstream: &mut A,
    upstream: &mut B,
    prefix: Vec<u8>,
    options: RelayOptions,
) -> io::Result<()> {
    let mut forward = Direction::new(prefix, options.buffer_size, options.upload_rate)?;
    let mut reverse = Direction::new(Vec::new(), options.buffer_size, options.download_rate)?;
    let deadline = || {
        Instant::now()
            .checked_add(options.idle_timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "idle timeout overflow"))
    };
    let now = Instant::now();
    let timer = sleep_until(deadline()?);
    // ⚡ Lazy Tokio Sleep futures register in the timer wheel only when a pacer waits.
    let upload_sleep = sleep_until(now);
    let download_sleep = sleep_until(now);
    tokio::pin!(timer, upload_sleep, download_sleep);
    poll_fn(|cx| {
        // ⚖️ Cap work per poll so a continuously ready tunnel cannot monopolize its worker.
        for _ in 0..64 {
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            let first = forward.poll_io(
                cx,
                downstream,
                upstream,
                upload_sleep.as_mut(),
                options.half_close,
                options.half_close || !reverse.eof,
            )?;
            let second = reverse.poll_io(
                cx,
                upstream,
                downstream,
                download_sleep.as_mut(),
                options.half_close,
                options.half_close || !forward.eof,
            )?;
            let finished = if options.half_close {
                forward.closed && reverse.closed
            } else {
                (forward.eof || reverse.eof) && forward.drained() && reverse.drained()
            };
            if finished {
                return Poll::Ready(Ok(()));
            }
            if !first && !second {
                return Poll::Pending;
            }
            timer.as_mut().reset(deadline()?);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
