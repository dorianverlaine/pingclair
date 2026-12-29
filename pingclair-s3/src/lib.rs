// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! ☁️ Minimal S3-compatible object storage client with AWS SigV4 signing.
//!
//! Built without `aws-sdk-*` or `reqwest`, reusing the workspace's existing
//! `hyper`, `hyper-rustls`, `ring`, and `rustls-pemfile` dependencies so both
//! TLS shared storage and future read-only S3 filesystems share one compact
//! client implementation.

pub mod client;
pub mod sigv4;
pub mod xml;

pub use client::{
    GetObjectOutput, GetObjectStreamOutput, HeadObjectOutput, ListObjectsPage, MaskedSecret,
    PutCondition, S3Client, S3ClientConfig, S3Credentials, S3Error,
};
