// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! Pingclair Static File Server Module
//!
//! High-performance static file serving with:
//! - MIME type detection
//! - Compression (gzip, brotli, zstd)
//! - Directory browsing
//! - Index file handling

mod file_server;
pub mod filesystem;
mod mime;
pub mod s3_filesystem;

pub use file_server::{
    CacheBudgets, FileRequest, FileServer, FileServerConfig, HidePolicy, NOT_ACCEPTABLE_BODY,
    NotModified, PrecompressedFormat, ServedResponse, StreamingFile, configure_cache_budgets,
};
pub use filesystem::{
    AsyncFileReader, BUILTIN_MODULES, Filesystem, FilesystemRegistry, FsDirEntry, FsEntryKind,
    FsFuture, FsMetadata, FsReadDir, LocalFilesystem, OpenedFile,
};
pub use s3_filesystem::S3Filesystem;
