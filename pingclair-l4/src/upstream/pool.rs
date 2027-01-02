// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! ⚖️ Multi-upstream TCP pool with selection policies, weights, caps, and connect-only failover (#419).

use super::{Upstream, is_retryable_connect_error};
use arc_swap::ArcSwap;
use pingclair_core::config::{
    Layer4LbPolicy, Layer4UpstreamTarget, MAX_LAYER4_UPSTREAM_CONNECTIONS,
    MAX_LAYER4_UPSTREAM_WEIGHT,
};
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// 🔁 Maximum distinct pool members dialed by a single connection on connect failure.
const MAX_FAILOVER_MEMBERS: usize = 4;

/// 📏 Largest gcd-reduced smooth weighted round-robin cycle precomputed at load time.
const MAX_RR_SCHEDULE_LEN: usize = 1_024;

/// 🛑 Per-healthy-epoch termination signal shared with established sessions (#420).
///
/// Pairing `tripped` with `Notify` eliminates lost wakeups between acquiring a
/// guard and awaiting `terminated()` across a concurrent unhealthy transition.
struct HealthEpoch {
    tripped: AtomicBool,
    notify: Notify,
}

impl HealthEpoch {
    fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn trip(&self) {
        self.tripped.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

/// 🎯 One resolved backend member inside an [`UpstreamPool`].
///
/// Health checks (#420) hold `Arc<PoolMember>` references and toggle `healthy`
/// without disrupting active tunnels unless `terminate_on_unhealthy` is enabled.
pub(crate) struct PoolMember {
    upstream: Upstream,
    weight: u32,
    max_connections: Option<usize>,
    active_connections: AtomicUsize,
    healthy: AtomicBool,
    health_epoch: ArcSwap<HealthEpoch>,
}

impl PoolMember {
    /// 🏗️ Validates member bounds and starts healthy with zero active connections.
    pub(crate) fn new(
        upstream: Upstream,
        weight: u32,
        max_connections: Option<usize>,
    ) -> io::Result<Self> {
        if weight == 0 || weight > MAX_LAYER4_UPSTREAM_WEIGHT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("L4 upstream weight must be between 1 and {MAX_LAYER4_UPSTREAM_WEIGHT}"),
            ));
        }
        if max_connections.is_some_and(|cap| cap == 0 || cap > MAX_LAYER4_UPSTREAM_CONNECTIONS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "L4 upstream max_connections must be between 1 and {MAX_LAYER4_UPSTREAM_CONNECTIONS}"
                ),
            ));
        }
        Ok(Self {
            upstream,
            weight,
            max_connections,
            active_connections: AtomicUsize::new(0),
            healthy: AtomicBool::new(true),
            health_epoch: ArcSwap::new(Arc::new(HealthEpoch::new())),
        })
    }

    /// 📍 Resolved socket addresses for this member (at most 64, sorted unique).
    pub(crate) fn addresses(&self) -> &[SocketAddr] {
        self.upstream.addresses()
    }

    /// ⚖️ Configured relative selection weight.
    #[allow(dead_code, reason = "hook for health checking (#420) and inspection")]
    pub(crate) fn weight(&self) -> u32 {
        self.weight
    }

    /// 🚦 Optional concurrent connection cap for this member.
    #[allow(dead_code, reason = "hook for health checking (#420) and inspection")]
    pub(crate) fn max_connections(&self) -> Option<usize> {
        self.max_connections
    }

    /// 📊 Number of active sessions currently holding a [`MemberGuard`] for this member.
    #[allow(dead_code, reason = "hook for health checking (#420) and tests")]
    pub(crate) fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// 🩺 Whether this member is eligible for new selections.
    pub(crate) fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// 🩺 Updates eligibility for new connections without closing existing tunnels.
    pub(crate) fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }

    /// 🛑 Marks this member unhealthy and wakes every session guard acquired in this epoch.
    ///
    /// A SeqCst store-load barrier paired with [`PoolMember::try_acquire`] guarantees
    /// that a concurrent session either fails its health re-check or receives the
    /// exact epoch object that `trip()` notifies.
    pub(crate) fn mark_unhealthy_and_terminate(&self) {
        self.healthy.store(false, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let previous = self.health_epoch.swap(Arc::new(HealthEpoch::new()));
        previous.trip();
    }

    fn has_capacity(&self) -> bool {
        self.max_connections
            .is_none_or(|limit| self.active_connections.load(Ordering::Acquire) < limit)
    }

    /// 🔒 Atomically reserves one connection slot, enforcing `healthy` and `max_connections`.
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<MemberGuard> {
        if !self.is_healthy() {
            return None;
        }
        match self.max_connections {
            None => {
                self.active_connections.fetch_add(1, Ordering::AcqRel);
            }
            Some(limit) => {
                let mut current = self.active_connections.load(Ordering::Acquire);
                loop {
                    if current >= limit {
                        return None;
                    }
                    match self.active_connections.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => current = actual,
                    }
                }
            }
        }
        let unhealthy_epoch = self.health_epoch.load_full();
        // 🛡️ Pair with `mark_unhealthy_and_terminate` so no session can observe both
        // the replacement epoch and the pre-transition `healthy = true`.
        fence(Ordering::SeqCst);
        let guard = MemberGuard {
            member: Arc::clone(self),
            unhealthy_epoch,
        };
        // 🛡️ Re-check health after acquiring so a concurrent `set_healthy(false)` rolls back via Drop.
        if !self.healthy.load(Ordering::SeqCst) {
            return None;
        }
        Some(guard)
    }
}

/// 🧹 RAII reservation that decrements `active_connections` on normal exit, cancel, or panic.
///
/// Holds only `Arc<PoolMember>` so long-lived relays never pin the enclosing
/// [`UpstreamPool`] or `PreparedListener` generation across hot reloads.
pub(crate) struct MemberGuard {
    member: Arc<PoolMember>,
    unhealthy_epoch: Arc<HealthEpoch>,
}

impl std::fmt::Debug for MemberGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberGuard")
            .field("weight", &self.member.weight)
            .field("max_connections", &self.member.max_connections)
            .field("active_connections", &self.member.active_connections())
            .field("healthy", &self.member.is_healthy())
            .finish()
    }
}

impl MemberGuard {
    /// 🎯 Returns the pool member whose slot this guard holds.
    #[allow(dead_code, reason = "hook for observability and tests")]
    pub(crate) fn member(&self) -> &Arc<PoolMember> {
        &self.member
    }

    /// 🛑 Resolves once the member transitions unhealthy with `terminate_on_unhealthy`.
    pub(crate) async fn terminated(&self) {
        loop {
            let notified = self.unhealthy_epoch.notify.notified();
            tokio::pin!(notified);
            // 🧷 Register before reading `tripped` so `notify_waiters()` cannot
            // fire between the flag check and the first poll.
            notified.as_mut().enable();
            if self.unhealthy_epoch.tripped.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for MemberGuard {
    fn drop(&mut self) {
        self.member
            .active_connections
            .fetch_sub(1, Ordering::Release);
    }
}

/// ⚖️ Immutable compiled pool of static Layer 4 upstream targets.
pub(crate) struct UpstreamPool {
    members: Box<[Arc<PoolMember>]>,
    policy: Layer4LbPolicy,
    cursor: AtomicUsize,
    rng_state: AtomicU64,
    // 🛡️ OS-seeded SipHash-1-3 prevents crafted client IPs from colliding onto one backend.
    hash_state: RandomState,
    // ⚡ Precomputed smooth weighted round-robin cycle when gcd-reduced weight sum fits.
    rr_schedule: Option<Box<[usize]>>,
}

impl UpstreamPool {
    /// 🏗️ Resolves every target once at load or reload before publishing a route.
    pub(crate) fn prepare(
        targets: &[Layer4UpstreamTarget],
        policy: Layer4LbPolicy,
    ) -> io::Result<Self> {
        let mut members = Vec::with_capacity(targets.len());
        for target in targets {
            let upstream = Upstream::prepare(&target.address)?;
            members.push(PoolMember::new(
                upstream,
                target.weight,
                target.max_connections,
            )?);
        }
        Self::from_members(members, policy)
    }

    /// 🏗️ Builds a pool from already-resolved members, validating nonempty input.
    pub(crate) fn from_members(
        members: Vec<PoolMember>,
        policy: Layer4LbPolicy,
    ) -> io::Result<Self> {
        if members.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "L4 upstream pool requires at least one member",
            ));
        }
        let rr_schedule = match policy {
            Layer4LbPolicy::RoundRobin => build_smooth_schedule(&members),
            Layer4LbPolicy::LeastConn | Layer4LbPolicy::IpHash | Layer4LbPolicy::Random => None,
        };
        let hash_state = RandomState::new();
        let seed = hash_state.hash_one(0u64);
        Ok(Self {
            members: members.into_iter().map(Arc::new).collect(),
            policy,
            cursor: AtomicUsize::new(0),
            rng_state: AtomicU64::new(seed),
            hash_state,
            rr_schedule,
        })
    }

    /// ⚖️ Selection policy configured for this pool.
    #[allow(dead_code, reason = "hook for inspection and tests")]
    pub(crate) fn policy(&self) -> Layer4LbPolicy {
        self.policy
    }

    /// 🎯 Member handles for health checks (#420) and inspection.
    #[allow(dead_code, reason = "hook for health checking (#420) and tests")]
    pub(crate) fn members(&self) -> &[Arc<PoolMember>] {
        &self.members
    }

    /// 🔌 Selects eligible members and dials with bounded connect-only failover.
    ///
    /// The caller supplies `dial` so transparent source-IP binding (#418) can
    /// plug in without duplicating selection or failover logic. Once `dial`
    /// succeeds, no post-connect error ever retries another member.
    pub(crate) async fn connect_with<F, Fut, T>(
        &self,
        client_ip: IpAddr,
        budget: Duration,
        mut dial: F,
    ) -> io::Result<(T, MemberGuard)>
    where
        F: FnMut(SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<T>>,
    {
        let deadline = Instant::now()
            .checked_add(budget)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "L4 timeout overflow"))?;
        if budget.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let attempt_limit = self.members.len().min(MAX_FAILOVER_MEMBERS);
        let mut tried = TriedSet::new(self.members.len());
        let mut anchor = None;
        let mut attempts_made = 0usize;
        let mut last_error: Option<io::Error> = None;

        while attempts_made < attempt_limit {
            let Some(guard) = self.select_next(client_ip, &mut tried, &mut anchor) else {
                break;
            };
            let now = Instant::now();
            if now >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let remaining = deadline.saturating_duration_since(now);
            let has_more = attempts_made + 1 < attempt_limit && self.has_untried_eligible(&tried);
            // ⏱️ Cap non-final member budgets so one blackholed member leaves time for failover.
            let member_budget = if has_more {
                remaining.min(Duration::from_secs(2))
            } else {
                remaining
            };
            attempts_made += 1;
            match guard
                .member
                .upstream
                .connect_with(member_budget, &mut dial)
                .await
            {
                Ok(stream) => return Ok((stream, guard)),
                Err(error) => {
                    // 🧹 `guard` drops here, immediately returning the failed member's slot.
                    if !is_retryable_connect_error(&error) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no healthy L4 upstream member with capacity",
            )
        }))
    }

    fn has_untried_eligible(&self, tried: &TriedSet) -> bool {
        self.members
            .iter()
            .enumerate()
            .any(|(i, member)| !tried.contains(i) && member.is_healthy() && member.has_capacity())
    }

    fn select_next(
        &self,
        client_ip: IpAddr,
        tried: &mut TriedSet,
        anchor: &mut Option<usize>,
    ) -> Option<MemberGuard> {
        loop {
            let idx = self.pick_candidate(client_ip, tried, anchor)?;
            tried.insert(idx);
            if let Some(guard) = self.members[idx].try_acquire() {
                return Some(guard);
            }
        }
    }

    fn pick_candidate(
        &self,
        client_ip: IpAddr,
        tried: &TriedSet,
        anchor: &mut Option<usize>,
    ) -> Option<usize> {
        match self.policy {
            Layer4LbPolicy::RoundRobin => {
                if let Some(schedule) = &self.rr_schedule {
                    let start = *anchor.get_or_insert_with(|| {
                        self.cursor.fetch_add(1, Ordering::Relaxed) % schedule.len()
                    });
                    for offset in 0..schedule.len() {
                        let idx = schedule[(start + offset) % schedule.len()];
                        if !tried.contains(idx)
                            && self.members[idx].is_healthy()
                            && self.members[idx].has_capacity()
                        {
                            return Some(idx);
                        }
                    }
                    None
                } else {
                    let total = self.eligible_weight_sum(tried)?;
                    let step = self.cursor.fetch_add(1, Ordering::Relaxed) as u64;
                    self.weighted_pick(tried, step, total)
                }
            }
            Layer4LbPolicy::LeastConn => {
                // 🔁 Rotate the scan start so equal active/weight ratios share traffic fairly.
                let start = *anchor.get_or_insert_with(|| {
                    self.cursor.fetch_add(1, Ordering::Relaxed) % self.members.len()
                });
                let mut best: Option<(usize, u128, u128)> = None;
                for offset in 0..self.members.len() {
                    let idx = (start + offset) % self.members.len();
                    if tried.contains(idx) {
                        continue;
                    }
                    let member = &self.members[idx];
                    if !member.is_healthy() || !member.has_capacity() {
                        continue;
                    }
                    let active =
                        u128::from(member.active_connections.load(Ordering::Acquire) as u64);
                    let weight = u128::from(member.weight);
                    let replace = match best {
                        None => true,
                        // 📉 Exact cross-multiplication (`active / weight < best_active / best_weight`) without floats.
                        Some((_, best_active, best_weight)) => {
                            active * best_weight < best_active * weight
                        }
                    };
                    if replace {
                        best = Some((idx, active, weight));
                    }
                }
                best.map(|(idx, _, _)| idx)
            }
            Layer4LbPolicy::IpHash => {
                let total = self.eligible_weight_sum(tried)?;
                let hash = self.hash_state.hash_one(client_ip.to_canonical());
                self.weighted_pick(tried, hash, total)
            }
            Layer4LbPolicy::Random => {
                let total = self.eligible_weight_sum(tried)?;
                let sample = self.next_u64();
                self.weighted_pick(tried, sample, total)
            }
        }
    }

    fn eligible_weight_sum(&self, tried: &TriedSet) -> Option<u64> {
        let mut total = 0u64;
        for (idx, member) in self.members.iter().enumerate() {
            if !tried.contains(idx) && member.is_healthy() && member.has_capacity() {
                total = total.saturating_add(u64::from(member.weight));
            }
        }
        (total > 0).then_some(total)
    }

    fn weighted_pick(&self, tried: &TriedSet, value: u64, total_weight: u64) -> Option<usize> {
        let mut target = value % total_weight;
        let mut last = None;
        for (idx, member) in self.members.iter().enumerate() {
            if tried.contains(idx) || !member.is_healthy() || !member.has_capacity() {
                continue;
            }
            last = Some(idx);
            let weight = u64::from(member.weight);
            if target < weight {
                return Some(idx);
            }
            target -= weight;
        }
        last
    }

    fn next_u64(&self) -> u64 {
        // 🎲 SplitMix64 over an atomic counter gives lock-free uniform bits per draw.
        let mut z = self
            .rng_state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// ⚡ Stack-only bitset for pools up to 64 members; falls back to a `Vec<bool>` beyond 64.
struct TriedSet {
    bits: u64,
    overflow: Option<Vec<bool>>,
}

impl TriedSet {
    fn new(len: usize) -> Self {
        Self {
            bits: 0,
            overflow: (len > 64).then(|| vec![false; len]),
        }
    }

    fn contains(&self, idx: usize) -> bool {
        match &self.overflow {
            None => (self.bits & (1u64 << idx)) != 0,
            Some(flags) => flags[idx],
        }
    }

    fn insert(&mut self, idx: usize) {
        match &mut self.overflow {
            None => self.bits |= 1u64 << idx,
            Some(flags) => flags[idx] = true,
        }
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let rem = a % b;
        a = b;
        b = rem;
    }
    a
}

/// 🔁 Builds an nginx-style smooth weighted round-robin cycle when the reduced sum fits.
fn build_smooth_schedule(members: &[PoolMember]) -> Option<Box<[usize]>> {
    let divisor = members
        .iter()
        .map(|member| u64::from(member.weight))
        .reduce(gcd)?;
    if divisor == 0 {
        return None;
    }
    let reduced: Vec<i64> = members
        .iter()
        .map(|member| (u64::from(member.weight) / divisor) as i64)
        .collect();
    let total: usize = reduced
        .iter()
        .try_fold(0usize, |acc, &w| acc.checked_add(w as usize))?;
    if total == 0 || total > MAX_RR_SCHEDULE_LEN {
        return None;
    }
    let total_i64 = total as i64;
    let mut current = vec![0i64; reduced.len()];
    let mut schedule = Vec::with_capacity(total);
    for _ in 0..total {
        let mut best = 0usize;
        for (idx, &weight) in reduced.iter().enumerate() {
            current[idx] += weight;
            if current[idx] > current[best] {
                best = idx;
            }
        }
        current[best] -= total_i64;
        schedule.push(best);
    }
    Some(schedule.into_boxed_slice())
}

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;
