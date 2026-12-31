// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Shared lock-free trusted-proxy CIDR snapshot type used across HTTP and L4.

use arc_swap::ArcSwap;
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::Arc;

/// 🔄 Shared lock-free snapshot of dynamically refreshed trusted proxy CIDRs.
pub type TrustedProxySnapshot = Arc<ArcSwap<Vec<IpNet>>>;

/// 🛡️ Reports whether `address` falls inside the live CIDR snapshot.
///
/// Dual-stack sockets report IPv4 peers as `::ffff:a.b.c.d`; canonicalizing
/// matches static `IpRanges::contains` so IPv4 CIDRs match dual-stack peers
/// without matching deprecated IPv4-compatible `::a.b.c.d` addresses.
pub fn snapshot_contains(snapshot: &TrustedProxySnapshot, address: IpAddr) -> bool {
    let canonical = address.to_canonical();
    snapshot
        .load()
        .iter()
        .any(|network| network.contains(&canonical))
}
