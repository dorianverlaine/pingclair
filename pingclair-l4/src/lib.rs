// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔌 TCP routing primitives independent of the HTTP proxy.

mod hello;
pub use hello::{Classification, ClientHello, classify};

mod pacer;
mod relay;
pub use relay::{RelayOptions, relay};

mod source_cap;
pub use source_cap::{SourceCapGuard, SourceCapResult};

mod dns;
pub use dns::{DnsPreparation, DnsRuntime};

mod health;
pub use health::{HealthPreparation, HealthRuntime};

mod dial;
mod metrics;
mod observation;
mod session;
mod udp;
mod upstream;
pub use session::PreparedListener;
pub use udp::{PreparedUdp, serve_udp};
