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
//! process ever issued: the lock lives while a caller holds it and is swept on
//! the next acquisition once the last `Arc` is gone. Everything in this file runs
//! at issuance and renewal, never on a request path, so the sweep is a plain scan
//! over the challenges in flight.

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
                    // 🧹 Dead entries are swept here rather than when a guard is
                    // dropped, because a guard cannot run cleanup: once the last
                    // `Arc` is gone the entry is indistinguishable from a live one
                    // to every later caller, so the map would grow for the life of
                    // the process, one entry per certificate ever issued. Sweeping
                    // on a miss keeps the hit path a single lookup.
                    guard.retain(|_, lock| lock.strong_count() > 0);
                    let created = Arc::new(AsyncMutex::new(()));
                    guard.insert(key, Arc::downgrade(&created));
                    created
                }
            }
        };
        lock.lock_owned().await
    }

    /// 🗺️ How many challenges the map currently tracks, dead ones included.
    ///
    /// 📌 Test-only: the size is the property under test, and asserting on it is
    /// the only way to see that a finished challenge leaves nothing behind.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inner.lock().len()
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
            let locks = Arc::clone(&locks);
            let running = Arc::clone(&running);
            let peak = Arc::clone(&peak);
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

    /// 🧹 A finished challenge leaves nothing behind.
    ///
    /// 📌 The entry is a `Weak`, and nothing removes it once the last `Arc` is
    /// gone, so without a sweep the map gained one entry per challenge value the
    /// process ever published — a leak that is invisible until a daemon has been
    /// renewing certificates for a year. The invariant is one entry per live
    /// acquisition: the challenge being locked, and no history.
    #[tokio::test]
    async fn a_finished_challenge_leaves_no_entry_behind() {
        let locks = KeyLocks::default();
        for index in 0..1_000 {
            drop(
                locks
                    .acquire((
                        format!("_acme-challenge.{index}.example.com"),
                        "value".into(),
                    ))
                    .await,
            );
            assert!(
                locks.tracked() <= 1,
                "{} finished challenges left {} entries behind",
                index + 1,
                locks.tracked()
            );
        }
    }
}
