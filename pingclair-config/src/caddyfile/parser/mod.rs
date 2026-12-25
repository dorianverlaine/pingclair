// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧩 Parser module for the Pingclair configuration DSL.
//!
//! This module provides the lexer, AST, and parser.

pub mod ast;
pub mod caddy_ast;
pub mod lexer;
// 🧱 The flat-segment shape the format is defined in. Additive for now: the
// tree parser above still drives the adapter, and callers move over one at a
// time.
pub mod server_block;
// 🎯 The token cursor the directive parsers move onto, one at a time. It reads
// segments, so it sits above `server_block` and below the adapter.
pub mod dispenser;
// 🌉 Segments become the directive tree the adapter consumes. This is what
// replaced the tree parser's guessing at every brace.
pub mod segment_tree;
// 🧩 The nested name preserves the crate's existing public parser API.
#[allow(clippy::module_inception)]
pub mod parser;
pub mod semantic;

pub use ast::*;
pub use lexer::{LexError, Location, Spanned, Token, tokenize};
pub use parser::{ParseError, parse, parse_restricted};
pub use semantic::{SemanticAnalyzer, SemanticError};

pub use crate::caddyfile::adapter::{AdapterError, adapt};

/// 🔎 Parses and analyzes Pingclair DSL source text.
pub fn compile(source: &str) -> Result<ast::Ast, CompileError> {
    compile_from(source, None)
}

/// 📦 Compiles a source, resolving relative `import` paths against `base`.
pub fn compile_from(
    source: &str,
    base: Option<&std::path::Path>,
) -> Result<ast::Ast, CompileError> {
    // 1. Parse into generic directives (Caddyfile AST)
    let directives = parse(source)?;

    // 2. Adapt into intermediate Typed AST
    let typed_ast = crate::caddyfile::adapter::adapt_from(directives, base)?;

    // 3. Semantic analysis (validation, etc.)
    // Note: SemanticAnalyzer might need updates for new AST structure if changed
    // For now we use the adapted AST which is already somewhat validated
    let mut analyzer = SemanticAnalyzer::new();
    let analyzed = analyzer.analyze(typed_ast)?;

    Ok(analyzed)
}

/// 🛡️ Compiles source text for untrusted callers: disables `{$ENV}` expansion
/// and all filesystem `import`s (both relative and absolute).
pub fn compile_restricted(source: &str) -> Result<ast::Ast, CompileError> {
    let directives = parse_restricted(source)?;
    let typed_ast = crate::caddyfile::adapter::adapt_restricted(directives)?;
    let mut analyzer = SemanticAnalyzer::new();
    let analyzed = analyzer.analyze(typed_ast)?;
    Ok(analyzed)
}

/// Compile error
#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("Parse error: {0}")]
    Parse(#[from] ParseError),

    #[error("Adapt error: {0}")]
    Adapt(#[from] AdapterError),

    #[error("Semantic error: {0}")]
    Semantic(#[from] SemanticError),
}
