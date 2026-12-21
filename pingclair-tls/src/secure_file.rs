// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🔐 Atomic persistence for files that must not be readable by anyone else.
//!
//! Written for TLS private material and now shared with everything else that
//! puts a secret on disk — the Admin API's autosaved document carries the admin
//! key and DNS credentials, and a store export is an archive of private keys.
//! One implementation on purpose: a second copy of "0600, unique temporary,
//! fsync, rename, fsync the parent" is a second chance to leave a step out, and
//! every step here is one that a plain `fs::write` gets wrong.
//!
//! What a plain `std::fs::write` does instead: creates the file with `0666 &
//! !umask`, which is `0644` under the ordinary default, so the secret is
//! world-readable for its whole life. It also does not fsync, so a crash can
//! leave a truncated file where a complete one is expected, and a fixed
//! temporary name makes two writers collide.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// 🧬 Supplies collision-resistant suffixes without consulting the clock.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 🔒 Writes private material through a same-directory temporary file with mode `0o600`.
///
/// 🛡️ The temporary file is owner-only from creation on Unix, synchronized
/// before publication, and atomically renamed over the destination.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic_file_with_mode(path, contents, 0o600)
}

/// 🌐 Writes public material (such as a certificate chain) through a
/// same-directory temporary file with mode `0o644`.
///
/// 🛡️ The temporary file starts owner-only (`0o600`) while bytes are written
/// and synced, then receives `0o644` before the atomic rename so readers never
/// observe a partial file or an intermediate umask-dependent mode.
pub fn write_public_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic_file_with_mode(path, contents, 0o644)
}

/// 💾 Shared atomic writer enforcing an exact Unix permission mode before rename.
fn write_atomic_file_with_mode(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let trimmed_parent = strip_trailing_slashes(parent);
    if let Ok(meta) = fs::symlink_metadata(&trimmed_parent)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write into symlinked directory {}",
                trimmed_parent.display()
            ),
        ));
    }
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let suffix = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary_name = format!(
        ".{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        suffix
    );
    let temporary_path = parent.join(temporary_name);

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut file = options.open(&temporary_path)?;
        file.write_all(contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // 🔐 Change mode on the open descriptor (`fchmod`) before sync and
            // rename so there is no path-based TOCTOU window and umask cannot
            // alter the published mode.
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()?;
        drop(file);

        fs::rename(&temporary_path, path)?;

        #[cfg(unix)]
        {
            fs::File::open(parent)?.sync_all()?;
        }

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

/// 🧹 Strips trailing `/` separators (preserving root `"/"`) on Unix so POSIX
/// `symlink_metadata` inspects a symlink itself rather than following it.
pub(crate) fn strip_trailing_slashes(path: &Path) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = path.as_os_str().as_bytes();
        let trimmed = raw
            .iter()
            .rposition(|byte| *byte != b'/')
            .map_or(if raw.is_empty() { raw } else { &raw[..1] }, |idx| {
                &raw[..=idx]
            });
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(trimmed))
    }
    #[cfg(not(unix))]
    {
        path.to_path_buf()
    }
}
