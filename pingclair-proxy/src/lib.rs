// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Pingclair Reverse Proxy Module
//!
//! This crate provides reverse proxy functionality including:
//! - Upstream management
//! - Load balancing strategies
//! - Health checking
//! - Rate limiting

// MARK: - Modules

mod acme_challenge;
pub mod alt_svc;
mod body_buffer;
pub mod body_timeout;
mod cache_age;
mod cache_budget;
mod cache_key;
mod cache_policy;
mod cache_vary;
pub mod client_auth;
mod config_text;
pub mod connection_filter;
pub mod connection_limit;
pub mod dns;
pub mod drain;
pub mod dynamic_upstream;
pub mod encoding;
mod error_routes;
mod fastcgi;
mod h3_cache;
mod h3_header_deadline;
mod header_alias;
mod header_limits;
pub mod header_timeout;
pub mod health_check;
mod http_policy;
pub mod jwt_auth;
pub mod keepalive_requests;
pub mod listener_generation;
pub mod load_balancer;
pub mod metrics;
mod outbound_proxy_protocol;
pub mod overload;
pub mod proxy_protocol;
mod proxy_status;
pub mod quic;
pub mod rate_limit;
pub mod readiness;
mod response_encoding;
mod response_replace;
mod retry;
mod send_timeout;
pub mod server;
mod static_encode;
mod subrequest;
pub mod tls_identity;
pub mod tls_name_alert;
mod trace_inspector;
pub mod trusted_proxy_sources;
pub mod upstream;
pub mod upstream_failure;
pub mod upstream_tls;

// MARK: - Exports

pub use connection_filter::PingclairConnectionFilter;
pub use header_limits::protocol_header_list_limit;
pub use health_check::HealthChecker;
pub use http_policy::request_host_is_valid;
pub use jwt_auth::{register_background_runtime, warm_initial_jwks_feeds};
pub use load_balancer::{DnsRefresh, FAIL_COOLDOWN, LoadBalancer, Strategy, UpstreamEntry};
pub use rate_limit::{RateLimitConfig, RateLimitInfo, RateLimiter};
pub use server::PingclairProxy;
pub use trusted_proxy_sources::{TrustedProxyManager, TrustedProxyNetworks, TrustedProxySnapshot};
pub use upstream::Upstream;

// MARK: - Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_robin() {
        // Setup scenarios
        let upstream1 = Upstream::new("127.0.0.1:8001").unwrap();
        let upstream2 = Upstream::new("127.0.0.1:8002").unwrap();

        let load_balancer = LoadBalancer::new(vec![upstream1, upstream2], Strategy::RoundRobin);

        // Verification
        let s1 = load_balancer.select(None).unwrap();
        let s2 = load_balancer.select(None).unwrap();
        let s3 = load_balancer.select(None).unwrap();

        // Check addresses (using display for generic SocketAddr match)
        assert_eq!(s1.addr.to_string(), "127.0.0.1:8001");
        assert_eq!(s2.addr.to_string(), "127.0.0.1:8002");
        assert_eq!(s3.addr.to_string(), "127.0.0.1:8001");
    }
}
