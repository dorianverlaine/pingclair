// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Configuration types and management

mod address_policy;
mod bind;
mod domain;
mod filesystem;
mod ip_ranges;
mod jwt;
mod layer4;
mod layer4_dynamic;
mod listener_tls;
mod loader;
pub mod observability;
pub mod secret;
mod shared_ports;
mod text;
mod types;

pub use address_policy::{
    InvalidAllowance, NONPUBLIC_RANGES, PUBLIC_EXCEPTIONS, SENSITIVE_RANGES, allowance,
    is_public_unicast,
};
pub use bind::{bind_listeners, bind_socket_host};
pub use domain::{
    InvalidDomainName, is_ip_literal, is_local_https_host, normalize_admin_origin,
    normalize_cors_origin, normalize_domain_host, normalize_domain_pattern,
    normalize_host_matcher_entry, normalize_host_or_hostport, normalize_site_name,
    normalize_strict_domain_host,
};
pub use filesystem::{
    BUILTIN_FILESYSTEM_MODULES, ValidatedFilesystemBackend, ValidatedS3FilesystemConfig,
    validate_filesystem_backend_config,
};
pub use ip_ranges::{InvalidIpRange, IpRanges, PRIVATE_RANGES};
pub use jwt::{CompiledJwtSpec, build_jwt_verifier_spec};
pub use layer4::{
    DEFAULT_LAYER4_HEALTH_FALL, DEFAULT_LAYER4_HEALTH_INTERVAL_MS, DEFAULT_LAYER4_HEALTH_RISE,
    DEFAULT_LAYER4_HEALTH_TIMEOUT_MS, DEFAULT_LAYER4_HTTP_HEALTH_STATUS, Layer4HealthCheck,
    Layer4HttpHealthProbe, Layer4LbPolicy, Layer4Matcher, Layer4Network, Layer4ProxyProtocol,
    Layer4Route, Layer4Server, Layer4TlsMatcher, Layer4UpstreamTarget,
    MAX_LAYER4_HEALTH_EXPECT_BODY_LEN, MAX_LAYER4_HEALTH_HOST_LEN, MAX_LAYER4_HEALTH_INTERVAL_MS,
    MAX_LAYER4_HEALTH_PATH_LEN, MAX_LAYER4_HEALTH_THRESHOLD, MAX_LAYER4_UPSTREAM_CONNECTIONS,
    MAX_LAYER4_UPSTREAM_WEIGHT, MIN_LAYER4_HEALTH_INTERVAL_MS, MIN_LAYER4_HEALTH_TIMEOUT_MS,
    ProxyProtocolVersion, UDP_DEFAULT_PROXY_TIMEOUT_MS, h3_udp_addresses, socket_addresses_overlap,
    udp_address_owns, udp_relay_cycle,
};
pub use layer4_dynamic::{Layer4Dns, Layer4Dynamic, Layer4IpVersions};
pub use listener_tls::{
    CONVENTIONAL_HTTPS_PORT, is_catch_all_site_name, is_valid_public_issuance_name, listen_port,
    validate_public_issuance_names,
};
pub use loader::ConfigLoader;
pub use observability::{
    CompiledLogTemplate, DEFAULT_TRACE_BODY_BYTES, LogFilterTarget, LogTimeFormat,
    LogTransformConfig, MAX_TRACE_BODY_BYTES, TemplateField, TemplatePart, TraceConfig, TraceLevel,
    is_valid_log_dir_mode, parse_log_filter_field, parse_octal_mode,
};
pub use pingclair_tls::dns01::exec::blocked_exec_env_reason;
pub use pingclair_tls::jwt::JwtAlgorithm;
pub use secret::SecretString;
pub use shared_ports::{FoldedListener, SharedPortConflict, SharedPortFold, covering_wildcard};
pub use text::{ConfigText, TextSegment, TextSource};
pub use types::*;
