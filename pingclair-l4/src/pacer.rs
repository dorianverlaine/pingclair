// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🐢 Zero-allocation token-bucket byte pacer for Layer 4 relay directions (#421).

use std::time::Duration;
use tokio::time::Instant;

const NS_PER_SEC: u128 = 1_000_000_000;

/// 🐢 Bounded-burst token bucket tracking whole bytes plus sub-byte credit.
///
/// Burst capacity is capped by `buffer_size`, `rate`, and `max(rate / 10, 1)`
/// so high rates still issue full buffer transfers while low rates stay smooth
/// within roughly 100 ms of burst.
pub(crate) struct BytePacer {
    rate: u64,
    burst: u64,
    tokens: u64,
    /// Numerator in `[0, NS_PER_SEC)` representing `remainder / NS_PER_SEC` of a byte.
    remainder: u128,
    last: Instant,
}

impl BytePacer {
    /// 🏗️ Builds a pacer for `rate` bytes/sec and `buffer_size`, or `None` when zero.
    pub fn new(rate: u64, buffer_size: usize) -> Option<Self> {
        if rate == 0 || buffer_size == 0 {
            return None;
        }
        let tenth = (rate / 10).max(1);
        let burst = (buffer_size as u64).min(rate).min(tenth).max(1);
        Some(Self {
            rate,
            burst,
            tokens: burst,
            remainder: 0,
            last: Instant::now(),
        })
    }

    pub fn burst(&self) -> usize {
        self.burst as usize
    }

    fn refill(&mut self, now: Instant) {
        if now <= self.last {
            return;
        }
        let elapsed_ns = now.saturating_duration_since(self.last).as_nanos();
        self.last = now;
        if self.tokens >= self.burst {
            self.remainder = 0;
            return;
        }
        let accrued = elapsed_ns
            .saturating_mul(u128::from(self.rate))
            .saturating_add(self.remainder);
        let added = accrued / NS_PER_SEC;
        self.remainder = accrued % NS_PER_SEC;
        let total = u128::from(self.tokens).saturating_add(added);
        if total >= u128::from(self.burst) {
            self.tokens = self.burst;
            self.remainder = 0;
        } else {
            self.tokens = total as u64;
        }
    }

    /// 🔎 Refills up to `now` and returns whole bytes currently permitted.
    pub fn available(&mut self, now: Instant) -> usize {
        self.refill(now);
        self.tokens.min(usize::MAX as u64) as usize
    }

    /// 📉 Deducts bytes that were actually written to the destination socket.
    pub fn consume(&mut self, bytes: usize) {
        self.tokens = self.tokens.saturating_sub(bytes as u64);
    }

    /// ⏱️ Computes when `target_bytes` (clamped to `[1, burst]`) will be available.
    pub fn ready_at(&self, now: Instant, target_bytes: usize) -> Option<Instant> {
        let target = (target_bytes as u64).clamp(1, self.burst);
        if self.tokens >= target {
            return Some(now);
        }
        let missing = target - self.tokens;
        let needed = u128::from(missing)
            .saturating_mul(NS_PER_SEC)
            .saturating_sub(self.remainder);
        let wait_ns = needed.div_ceil(u128::from(self.rate)).max(1);
        now.checked_add(Duration::from_nanos(wait_ns.min(u64::MAX as u128) as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn burst_is_bounded_and_refills_smoothly_without_losing_credit() {
        let mut pacer = BytePacer::new(1_000, 16_384).unwrap();
        assert_eq!(pacer.burst(), 100);
        let start = Instant::now();
        assert_eq!(pacer.available(start), 100);
        pacer.consume(100);
        assert_eq!(pacer.available(start), 0);

        // 50 ms at 1000 B/s yields 50 bytes.
        let half = start + Duration::from_millis(50);
        assert_eq!(pacer.available(half), 50);

        // Idle for 10 seconds caps back at burst (100 bytes), never accumulates unbounded credit.
        let later = start + Duration::from_secs(10);
        assert_eq!(pacer.available(later), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn fractional_credit_accumulates_at_low_rate_and_ready_at_is_exact() {
        let mut pacer = BytePacer::new(1, 16_384).unwrap();
        assert_eq!(pacer.burst(), 1);
        let t0 = Instant::now();
        pacer.consume(1);
        assert_eq!(pacer.available(t0), 0);
        assert_eq!(pacer.ready_at(t0, 1), Some(t0 + Duration::from_secs(1)));

        // Two 600 ms ticks yield 1 full byte; remainder is discarded once capped at burst (1).
        let t1 = t0 + Duration::from_millis(600);
        assert_eq!(pacer.available(t1), 0);
        assert_eq!(pacer.ready_at(t1, 1), Some(t1 + Duration::from_millis(400)));
        let t2 = t1 + Duration::from_millis(600);
        assert_eq!(pacer.available(t2), 1);
        pacer.consume(1);
        assert_eq!(pacer.ready_at(t2, 1), Some(t2 + Duration::from_secs(1)));

        // Below burst, fractional credit carries forward across refills.
        let mut pacer = BytePacer::new(20, 16_384).unwrap();
        assert_eq!(pacer.burst(), 2);
        let s0 = Instant::now();
        pacer.consume(2);
        // 30 ms at 20 B/s = 0.6 bytes (still 0 whole bytes, 40 ms remaining for 1 byte).
        let s1 = s0 + Duration::from_millis(30);
        assert_eq!(pacer.available(s1), 0);
        assert_eq!(pacer.ready_at(s1, 1), Some(s1 + Duration::from_millis(20)));
        // Another 30 ms = 1.2 bytes => 1 whole byte + 0.2 byte credit (40 ms left for next).
        let s2 = s1 + Duration::from_millis(30);
        assert_eq!(pacer.available(s2), 1);
        pacer.consume(1);
        assert_eq!(pacer.ready_at(s2, 1), Some(s2 + Duration::from_millis(40)));
    }

    #[tokio::test(start_paused = true)]
    async fn extreme_rates_never_overflow_or_spin() {
        assert!(BytePacer::new(0, 1024).is_none());
        assert!(BytePacer::new(1024, 0).is_none());

        let mut max = BytePacer::new(u64::MAX, 16_384).unwrap();
        let now = Instant::now();
        assert_eq!(max.burst(), 16_384);
        max.consume(16_384);
        let wake = max.ready_at(now, 16_384).unwrap();
        assert!(wake > now);
        assert_eq!(max.available(wake), 16_384);
    }
}
