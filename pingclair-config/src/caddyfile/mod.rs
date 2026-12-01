// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🥞 The Caddyfile frontend: its own lexer, parser, adapter, and imports.
//!
//! Everything Caddyfile-shaped lives here. The Pingclair language frontend is
//! the crate's top-level [`crate::frontend`]; this module is the compatibility
//! layer that keeps running an existing Pingclairfile unchanged.

pub mod adapter;
pub mod format;
mod json;
pub mod parser;

pub use adapter::registry::{
    DirectiveScope, ModuleStatus, PluginDiagnosticEntry, PluginModule, Support,
    is_implemented_directive, native_module_package, plugin_diagnostic_entries,
    recognised_but_unimplemented,
};
pub use adapter::report::{PluginDiagnosticReport, ReportFinding};
pub use adapter::{AdapterError, adapt, expand_upstream_port_ranges};
pub use json::JsonAdapter;
