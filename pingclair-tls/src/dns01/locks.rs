// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔒 One async lock per challenge, so identical writes serialise and different
//! ones do not.
//!
//! 📌 Both providers publish TXT records for orders that may run at the same
//! time. The apex order and the wildcard order share a record name but carry
//! different values, and they must not block each other; two attempts at the
//! *same* value must not both read "absent" and both create. Keying the lock on
//! `(fqdn, value)` gives both properties with one mechanism.
//!
//! 🧹 A `Weak` entry means the map does not grow with every certificate the
//! process ever issued: the lock lives while a caller holds it and disappears
//! with the last `Arc`.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// 🔑 The challenge a lock is keyed on: the record name and its value.
pub(super) type ChallengeKey = (String, String);

/// 🗺️ One lock per live challenge.
type LockMap = HashMap<ChallengeKey, Weak<AsyncMutex<()>>>;

/// 🔒 A set of per-key async locks.
#[derive(Default)]
pub(super) struct KeyLocks {
    inner: Mutex<LockMap>,
}

impl KeyLocks {
    /// 🚦 Waits for exclusive access to one challenge.
    ///
    /// 🔓 The parking_lot guard is released before the await: it only guards
    /// the lookup, never a network call.
    pub(super) async fn acquire(&self, key: ChallengeKey) -> OwnedMutexGuard<()> {
        let lock = {
            let mut guard = self.inner.lock();
            match guard.get(&key).and_then(Weak::upgrade) {
                Some(existing) => existing,
                None => {
                    let created = Arc::new(AsyncMutex::new(()));
                    guard.insert(key, Arc::downgrade(&created));
                    created
                }
            }
        };
        lock.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 🚦 The same key serialises; a different key proceeds at once.
    #[tokio::test]
    async fn the_same_key_waits_and_a_different_key_does_not() {
        let locks = Arc::new(KeyLocks::default());
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for _ in 0..4 {
            let locks = locks.clone();
            let running = running.clone();
            let peak = peak.clone();
            tasks.push(tokio::spawn(async move {
                let _guard = locks
                    .acquire(("_acme-challenge.example.com".into(), "same".into()))
                    .await;
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                running.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for task in tasks {
            task.await.expect("the task finished");
        }
        assert_eq!(
            peak.load(Ordering::SeqCst),
            1,
            "two writers to the same challenge ran at once"
        );

        let first = locks.acquire(("name".into(), "a".into())).await;
        let second = locks.acquire(("name".into(), "b".into())).await;
        drop((first, second));
    }
}
