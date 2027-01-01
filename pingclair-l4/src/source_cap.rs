// SPDX-License-Identifier: Apache-2.0
// Copyright 2027 Dorian Verlaine

//! 🚦 Bounded-memory per-source-IP concurrent connection caps (#421).

use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::Arc;

/// 🚦 Outcome of checking a listener's optional per-source-IP cap.
pub enum SourceCapResult {
    /// No `max_connections_per_ip` limit is configured on this listener.
    Disabled,
    /// Slot reserved; releasing the guard frees the slot and prunes empty entries.
    Acquired(SourceCapGuard),
    /// Canonical source IP is already at its configured concurrent session cap.
    Exceeded,
}

/// 🛡️ Concurrent session counters keyed by canonicalized client IP.
///
/// Entries are inserted only for admitted sessions and removed immediately when
/// their last guard drops, so memory is strictly bounded by the listener's
/// `max_connections` ceiling.
pub struct SourceCapTable {
    limit: usize,
    active: Mutex<HashMap<IpAddr, usize>>,
}

impl SourceCapTable {
    /// 🏗️ Creates a cap table for `limit` concurrent sessions per IP (`1..=4096`).
    pub(crate) fn new(limit: usize) -> Option<Arc<Self>> {
        if limit == 0 || limit > 4096 {
            return None;
        }
        Some(Arc::new(Self {
            limit,
            active: Mutex::new(HashMap::new()),
        }))
    }

    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    /// 🚦 Attempts to reserve one slot for `ip` (canonicalized via `to_canonical`).
    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<SourceCapGuard> {
        let ip = ip.to_canonical();
        // 🔒 Never held across `.await`; updated atomically in O(1).
        let mut map = self.active.lock();
        match map.entry(ip) {
            Entry::Occupied(mut entry) => {
                if *entry.get() >= self.limit {
                    return None;
                }
                *entry.get_mut() += 1;
            }
            Entry::Vacant(entry) => {
                entry.insert(1);
            }
        }
        Some(SourceCapGuard {
            table: Arc::clone(self),
            ip,
        })
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self, ip: IpAddr) -> usize {
        let ip = ip.to_canonical();
        self.active.lock().get(&ip).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn tracked_ips(&self) -> usize {
        self.active.lock().len()
    }
}

/// 🧹 RAII guard releasing one per-source-IP session slot on drop or cancellation.
pub struct SourceCapGuard {
    table: Arc<SourceCapTable>,
    ip: IpAddr,
}

impl Drop for SourceCapGuard {
    fn drop(&mut self) {
        let mut map = self.table.active.lock();
        if let Entry::Occupied(mut entry) = map.entry(self.ip) {
            let count = entry.get_mut();
            *count -= 1;
            if *count == 0 {
                entry.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ipv4_and_mapped_ipv6_share_quota_and_prune_on_drop() {
        assert!(SourceCapTable::new(0).is_none());
        assert!(SourceCapTable::new(4097).is_none());

        let table = SourceCapTable::new(2).unwrap();
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let other: IpAddr = "198.51.100.1".parse().unwrap();

        let g1 = table.try_acquire(v4).expect("first v4 slot");
        let g2 = table.try_acquire(mapped).expect("second mapped slot");
        assert!(table.try_acquire(v4).is_none());
        assert!(table.try_acquire(mapped).is_none());
        assert_eq!(table.active_count(v4), 2);
        assert_eq!(table.active_count(mapped), 2);
        assert_eq!(table.tracked_ips(), 1);

        let g3 = table.try_acquire(other).expect("distinct IP unaffected");
        assert_eq!(table.tracked_ips(), 2);

        drop(g1);
        assert_eq!(table.active_count(mapped), 1);
        let g4 = table.try_acquire(mapped).expect("slot released after drop");
        drop((g2, g4));
        assert_eq!(table.active_count(v4), 0);
        assert_eq!(table.tracked_ips(), 1);

        drop(g3);
        assert_eq!(table.tracked_ips(), 0);
    }
}
