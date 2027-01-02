// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fn options(half_close: bool) -> RelayOptions {
    RelayOptions {
        buffer_size: 31,
        idle_timeout: Duration::from_secs(2),
        half_close,
        upload_rate: None,
        download_rate: None,
    }
}

#[tokio::test]
async fn prefix_and_large_body_arrive_once_before_a_half_close_response() {
    let (mut client, mut downstream) = duplex(43);
    let (mut upstream, mut origin) = duplex(47);
    let task = tokio::spawn(async move {
        relay(
            &mut downstream,
            &mut upstream,
            b"prefix:".to_vec(),
            options(true),
        )
        .await
    });
    let body: Vec<_> = (0..2_000_000).map(|i| (i % 251) as u8).collect();
    let expected = body.clone();
    let server = tokio::spawn(async move {
        let mut got = Vec::new();
        origin.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..7], b"prefix:");
        assert_eq!(got[7..], expected);
        origin.write_all(b"response after EOF").await.unwrap();
        origin.shutdown().await.unwrap();
    });
    client.write_all(&body).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"response after EOF");
    server.await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn default_eof_finishes_without_waiting_for_the_other_eof() {
    let (mut client, mut downstream) = duplex(64);
    let (mut upstream, mut origin) = duplex(64);
    let task = tokio::spawn(async move {
        relay(
            &mut downstream,
            &mut upstream,
            b"hello".to_vec(),
            options(false),
        )
        .await
    });
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    origin.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"hello");
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn traffic_in_either_direction_refreshes_the_shared_idle_clock() {
    let (mut client, mut downstream) = duplex(64);
    let (mut upstream, mut origin) = duplex(64);
    let task = tokio::spawn(async move {
        relay(&mut downstream, &mut upstream, Vec::new(), options(true)).await
    });
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        origin.write_all(b"x").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        assert!(!task.is_finished());
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn a_stalled_reader_is_bounded_and_times_out() {
    let (client, mut downstream) = duplex(8);
    let (mut upstream, _origin) = duplex(8);
    let task = tokio::spawn(async move {
        relay(&mut downstream, &mut upstream, vec![3; 1024], options(true)).await
    });
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    drop(client);
}

#[tokio::test(start_paused = true)]
async fn upload_and_download_rate_limits_pace_independently_and_preserve_bytes() {
    let opts = RelayOptions {
        buffer_size: 1024,
        idle_timeout: Duration::from_secs(10),
        half_close: true,
        // 1000 B/s upload (burst 100 B), 2000 B/s download (burst 200 B).
        upload_rate: Some(1_000),
        download_rate: Some(2_000),
    };
    let (mut client, mut downstream) = duplex(4096);
    let (mut upstream, mut origin) = duplex(4096);
    let prefix: Vec<u8> = b"PRE:".to_vec();
    let payload: Vec<u8> = (0..1_096).map(|i| (i % 251) as u8).collect();
    let reply: Vec<u8> = (0..2_200).map(|i| (i % 239) as u8).collect();
    let expected_up = {
        let mut v = prefix.clone();
        v.extend_from_slice(&payload);
        v
    };
    let expected_down = reply.clone();

    let start = Instant::now();
    let relay_task =
        tokio::spawn(async move { relay(&mut downstream, &mut upstream, prefix, opts).await });
    let up_task = tokio::spawn(async move {
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        (got, Instant::now())
    });
    let down_task = tokio::spawn(async move {
        let mut got = Vec::new();
        origin.read_to_end(&mut got).await.unwrap();
        let up_done = Instant::now();
        origin.write_all(&reply).await.unwrap();
        origin.shutdown().await.unwrap();
        (got, up_done)
    });

    let (got_down, down_done) = up_task.await.unwrap();
    let (got_up, up_done) = down_task.await.unwrap();
    relay_task.await.unwrap().unwrap();

    assert_eq!(got_up, expected_up);
    assert_eq!(got_down, expected_down);

    // Upload: 1100 bytes total, 100-byte initial burst => 1000 bytes paced at 1000 B/s => ~1.0s.
    let up_elapsed = up_done.duration_since(start);
    assert!(
        up_elapsed >= Duration::from_millis(950) && up_elapsed <= Duration::from_millis(1_150),
        "unexpected upload duration: {up_elapsed:?}"
    );
    // Download: 2200 bytes total, 200-byte initial burst => 2000 bytes paced at 2000 B/s => ~1.0s.
    let down_elapsed = down_done.duration_since(up_done);
    assert!(
        down_elapsed >= Duration::from_millis(900) && down_elapsed <= Duration::from_millis(1_150),
        "unexpected download duration: {down_elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_fires_while_direction_is_paced_or_stalled() {
    // 1 B/s with a 500 ms idle timeout: first byte passes via burst, then wait hits idle timeout.
    let opts = RelayOptions {
        buffer_size: 16,
        idle_timeout: Duration::from_millis(500),
        half_close: true,
        upload_rate: Some(1),
        download_rate: None,
    };
    let (mut client, mut downstream) = duplex(64);
    let (mut upstream, mut origin) = duplex(64);
    let task =
        tokio::spawn(async move { relay(&mut downstream, &mut upstream, Vec::new(), opts).await });
    client.write_all(b"abcdef").await.unwrap();
    let mut first = [0u8; 1];
    origin.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"a");
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn rate_limited_direction_applies_backpressure_instead_of_over_reading() {
    // Track how many bytes are pulled from downstream while upload is capped at 100 B/s (burst 10 B).
    let read_total = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    struct CountingStream {
        inner: tokio::io::DuplexStream,
        read_total: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.read_total.fetch_add(
                    buf.filled().len() - before,
                    std::sync::atomic::Ordering::SeqCst,
                );
            }
            poll
        }
    }
    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let (mut client, downstream_inner) = duplex(1024);
    let mut downstream = CountingStream {
        inner: downstream_inner,
        read_total: std::sync::Arc::clone(&read_total),
    };
    let (mut upstream, mut origin) = duplex(1024);
    let opts = RelayOptions {
        buffer_size: 1024,
        idle_timeout: Duration::from_secs(5),
        half_close: true,
        upload_rate: Some(100),
        download_rate: None,
    };
    let task =
        tokio::spawn(async move { relay(&mut downstream, &mut upstream, Vec::new(), opts).await });
    client.write_all(&vec![b'x'; 500]).await.unwrap();
    // Consume the initial 10-byte burst; the relay must not pull the remaining 490 bytes early.
    let mut initial = [0u8; 10];
    origin.read_exact(&mut initial).await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        read_total.load(std::sync::atomic::Ordering::SeqCst),
        10,
        "relay over-read past the token bucket burst"
    );
    task.abort();
}
