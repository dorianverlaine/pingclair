// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🧪 Unit tests for weighted pools, selection policies, caps, health hooks, and failover (#419).

use super::*;
use std::net::Ipv4Addr;
use std::sync::Mutex;

fn member(port: u16, weight: u32, max_connections: Option<usize>) -> PoolMember {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    PoolMember::new(
        Upstream::from_addresses([addr]).unwrap(),
        weight,
        max_connections,
    )
    .unwrap()
}

fn client_ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

#[test]
fn member_and_pool_reject_invalid_bounds() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 8001));
    assert!(PoolMember::new(Upstream::from_addresses([addr]).unwrap(), 0, None).is_err());
    assert!(
        PoolMember::new(
            Upstream::from_addresses([addr]).unwrap(),
            MAX_LAYER4_UPSTREAM_WEIGHT + 1,
            None
        )
        .is_err()
    );
    assert!(PoolMember::new(Upstream::from_addresses([addr]).unwrap(), 1, Some(0)).is_err());
    assert!(
        PoolMember::new(
            Upstream::from_addresses([addr]).unwrap(),
            1,
            Some(MAX_LAYER4_UPSTREAM_CONNECTIONS + 1)
        )
        .is_err()
    );
    assert!(UpstreamPool::from_members(vec![], Layer4LbPolicy::RoundRobin).is_err());
}

#[tokio::test]
async fn round_robin_uses_smooth_weighted_schedule() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 3, None), member(2, 1, None)],
        Layer4LbPolicy::RoundRobin,
    )
    .unwrap();
    let mut picked = Vec::new();
    for _ in 0..8 {
        let (addr, guard) = pool
            .connect_with(
                client_ip(1),
                Duration::from_secs(1),
                |a| async move { Ok(a) },
            )
            .await
            .unwrap();
        picked.push(addr.port());
        drop(guard);
    }
    assert_eq!(picked, vec![1, 1, 2, 1, 1, 1, 2, 1]);
}

#[tokio::test]
async fn round_robin_falls_back_when_reduced_weight_sum_exceeds_schedule_cap() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 999, None), member(2, 1_000, None)],
        Layer4LbPolicy::RoundRobin,
    )
    .unwrap();
    assert!(pool.rr_schedule.is_none());
    let mut counts = [0usize; 2];
    for _ in 0..1_999 {
        let (addr, guard) = pool
            .connect_with(
                client_ip(1),
                Duration::from_secs(1),
                |a| async move { Ok(a) },
            )
            .await
            .unwrap();
        counts[usize::from(addr.port()) - 1] += 1;
        drop(guard);
    }
    assert_eq!(counts, [999, 1_000]);
}

#[tokio::test]
async fn least_conn_compares_weighted_ratios_without_floats() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 3, None), member(2, 1, None)],
        Layer4LbPolicy::LeastConn,
    )
    .unwrap();
    // 🔒 Hold 2 connections on member 1 (ratio 2/3) and 1 on member 2 (ratio 1/1).
    let g1a = pool.members()[0].try_acquire().unwrap();
    let g1b = pool.members()[0].try_acquire().unwrap();
    let g2a = pool.members()[1].try_acquire().unwrap();
    let (addr, guard) = pool
        .connect_with(
            client_ip(1),
            Duration::from_secs(1),
            |a| async move { Ok(a) },
        )
        .await
        .unwrap();
    assert_eq!(addr.port(), 1);
    drop(guard);

    // 📉 Add 2 more on member 1 (now 4/3 > 1/1), so member 2 must win.
    let g1c = pool.members()[0].try_acquire().unwrap();
    let g1d = pool.members()[0].try_acquire().unwrap();
    let (addr, guard) = pool
        .connect_with(
            client_ip(1),
            Duration::from_secs(1),
            |a| async move { Ok(a) },
        )
        .await
        .unwrap();
    assert_eq!(addr.port(), 2);
    drop((guard, g1a, g1b, g1c, g1d, g2a));
    assert_eq!(pool.members()[0].active_connections(), 0);
    assert_eq!(pool.members()[1].active_connections(), 0);
}

#[tokio::test]
async fn least_conn_rotates_on_equal_zero_ratios() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 3, None), member(2, 1, None)],
        Layer4LbPolicy::LeastConn,
    )
    .unwrap();
    let mut picked = Vec::new();
    for _ in 0..4 {
        let (addr, guard) = pool
            .connect_with(
                client_ip(1),
                Duration::from_secs(1),
                |a| async move { Ok(a) },
            )
            .await
            .unwrap();
        picked.push(addr.port());
        drop(guard);
    }
    assert_eq!(picked, vec![1, 2, 1, 2]);
}

#[tokio::test]
async fn ip_hash_is_sticky_canonicalizes_mapped_v6_and_skews_by_weight() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 4, None), member(2, 1, None)],
        Layer4LbPolicy::IpHash,
    )
    .unwrap();
    let v4: IpAddr = "198.51.100.42".parse().unwrap();
    let mapped_v6: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
    let (first, g1) = pool
        .connect_with(v4, Duration::from_secs(1), |a| async move { Ok(a) })
        .await
        .unwrap();
    drop(g1);
    for _ in 0..10 {
        let (addr, guard) = pool
            .connect_with(mapped_v6, Duration::from_secs(1), |a| async move { Ok(a) })
            .await
            .unwrap();
        assert_eq!(addr, first);
        drop(guard);
    }

    let mut counts = [0usize; 2];
    for i in 0u32..500 {
        let ip = IpAddr::V4(Ipv4Addr::from(0xc633_6400 + i));
        let (addr, guard) = pool
            .connect_with(ip, Duration::from_secs(1), |a| async move { Ok(a) })
            .await
            .unwrap();
        counts[usize::from(addr.port()) - 1] += 1;
        drop(guard);
    }
    assert!(
        counts[0] > counts[1] * 2,
        "expected 4:1 skew, got {counts:?}"
    );
}

#[tokio::test]
async fn random_policy_distributes_according_to_weights() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 4, None), member(2, 1, None)],
        Layer4LbPolicy::Random,
    )
    .unwrap();
    let mut counts = [0usize; 2];
    for _ in 0..2_000 {
        let (addr, guard) = pool
            .connect_with(
                client_ip(1),
                Duration::from_secs(1),
                |a| async move { Ok(a) },
            )
            .await
            .unwrap();
        counts[usize::from(addr.port()) - 1] += 1;
        drop(guard);
    }
    let ratio = counts[0] as f64 / counts[1] as f64;
    assert!(
        (2.8..=5.5).contains(&ratio),
        "expected ~4:1 random skew, got {counts:?} (ratio {ratio:.2})"
    );
}

#[tokio::test]
async fn max_connections_and_unhealthy_members_are_skipped_and_released_on_drop() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 10, Some(1)), member(2, 1, Some(1))],
        Layer4LbPolicy::RoundRobin,
    )
    .unwrap();
    // 🔒 Hold the single slot on member 1.
    let (first, guard1) = pool
        .connect_with(
            client_ip(1),
            Duration::from_secs(1),
            |a| async move { Ok(a) },
        )
        .await
        .unwrap();
    assert_eq!(first.port(), 1);
    assert_eq!(pool.members()[0].active_connections(), 1);

    // ⏭️ Next selection must skip full member 1 and pick member 2.
    let (second, guard2) = pool
        .connect_with(
            client_ip(1),
            Duration::from_secs(1),
            |a| async move { Ok(a) },
        )
        .await
        .unwrap();
    assert_eq!(second.port(), 2);

    // 🚫 When every member is saturated, fail closed without calling `dial`.
    let dialed = AtomicBool::new(false);
    let err = pool
        .connect_with(client_ip(1), Duration::from_secs(1), |a| {
            dialed.store(true, Ordering::Relaxed);
            async move { Ok(a) }
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    assert!(!dialed.load(Ordering::Relaxed));

    // 🧹 Releasing member 1 restores capacity; marking it unhealthy skips it again.
    drop(guard1);
    assert_eq!(pool.members()[0].active_connections(), 0);
    pool.members()[0].set_healthy(false);
    drop(guard2);
    let (third, guard3) = pool
        .connect_with(
            client_ip(1),
            Duration::from_secs(1),
            |a| async move { Ok(a) },
        )
        .await
        .unwrap();
    assert_eq!(third.port(), 2);
    drop(guard3);
    assert_eq!(pool.members()[1].active_connections(), 0);
}

#[tokio::test]
async fn connect_failover_is_bounded_and_aborts_on_local_resource_errors() {
    let pool = UpstreamPool::from_members(
        vec![
            member(1, 1, None),
            member(2, 1, None),
            member(3, 1, None),
            member(4, 1, None),
            member(5, 1, None),
            member(6, 1, None),
        ],
        Layer4LbPolicy::RoundRobin,
    )
    .unwrap();
    let attempts = Mutex::new(Vec::new());
    let err = pool
        .connect_with(client_ip(1), Duration::from_secs(5), |addr| {
            attempts.lock().unwrap().push(addr.port());
            std::future::ready(Err::<(), _>(io::ErrorKind::ConnectionRefused.into()))
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(attempts.lock().unwrap().len(), MAX_FAILOVER_MEMBERS);
    assert!(
        pool.members()
            .iter()
            .all(|member| member.active_connections() == 0)
    );

    // 🚫 Local descriptor exhaustion (`EMFILE`) stops immediately without trying a second member.
    #[cfg(unix)]
    {
        attempts.lock().unwrap().clear();
        let err = pool
            .connect_with(client_ip(1), Duration::from_secs(5), |addr| {
                attempts.lock().unwrap().push(addr.port());
                std::future::ready(Err::<(), _>(io::Error::from_raw_os_error(libc::EMFILE)))
            })
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(attempts.lock().unwrap().len(), 1);
        assert!(
            pool.members()
                .iter()
                .all(|member| member.active_connections() == 0)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn blackholed_member_fails_over_within_total_budget() {
    let pool = UpstreamPool::from_members(
        vec![member(1, 1, None), member(2, 1, None)],
        Layer4LbPolicy::RoundRobin,
    )
    .unwrap();
    let start = Instant::now();
    let (addr, guard) = pool
        .connect_with(client_ip(1), Duration::from_secs(5), |addr| async move {
            if addr.port() == 1 {
                std::future::pending::<()>().await;
            }
            Ok(addr)
        })
        .await
        .unwrap();
    assert_eq!((addr.port(), start.elapsed()), (2, Duration::from_secs(2)));
    assert_eq!(pool.members()[0].active_connections(), 0);
    assert_eq!(pool.members()[1].active_connections(), 1);
    drop(guard);
    assert_eq!(pool.members()[1].active_connections(), 0);
}

#[tokio::test]
async fn concurrent_reservations_never_exceed_member_cap() {
    let pool = Arc::new(
        UpstreamPool::from_members(vec![member(1, 1, Some(3))], Layer4LbPolicy::RoundRobin)
            .unwrap(),
    );
    let mut handles = Vec::new();
    for _ in 0..32 {
        let pool = Arc::clone(&pool);
        handles.push(tokio::spawn(async move {
            pool.connect_with(client_ip(1), Duration::from_secs(1), |addr| async move {
                Ok(addr)
            })
            .await
            .ok()
        }));
    }
    let mut guards = Vec::new();
    for handle in handles {
        if let Some((_, guard)) = handle.await.unwrap() {
            guards.push(guard);
        }
    }
    assert_eq!(guards.len(), 3);
    assert_eq!(pool.members()[0].active_connections(), 3);
    drop(guards);
    assert_eq!(pool.members()[0].active_connections(), 0);
}

#[test]
fn large_pool_over_64_members_tracks_tried_set_without_overflow() {
    let members: Vec<PoolMember> = (1..=70).map(|port| member(port, 1, None)).collect();
    let pool = UpstreamPool::from_members(members, Layer4LbPolicy::RoundRobin).unwrap();
    let mut tried = TriedSet::new(pool.members().len());
    assert!(!tried.contains(69));
    tried.insert(69);
    assert!(tried.contains(69));
    assert!(!tried.contains(5));
}
