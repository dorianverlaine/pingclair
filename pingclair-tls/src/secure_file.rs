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
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

/// 🧬 Supplies collision-resistant suffixes without consulting the clock.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 🔒 Writes private material through a same-directory temporary file with mode `0o600`.
///
/// 🛡️ The temporary file is owner-only from creation on Unix, synchronized
/// before publication, and atomically renamed over the destination. Missing
/// parent directories are created with mode `0o700` on Unix; existing parent
/// directories are left untouched so callers such as certificate export can
/// keep their chosen directory mode.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic_file_with_mode(path, contents, 0o600, true)
}

/// 🌐 Writes public material (such as a certificate chain) through a
/// same-directory temporary file with mode `0o644`.
///
/// 🛡️ The temporary file starts owner-only (`0o600`) while bytes are written
/// and synced, then receives `0o644` before the atomic rename so readers never
/// observe a partial file or an intermediate umask-dependent mode.
pub fn write_public_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic_file_with_mode(path, contents, 0o644, false)
}

/// 🔒 Ensures `root` exists as a non-symlink directory with mode `0o700` on Unix.
///
/// Ancestor directories strictly above `root` are never `chmod`'d.
pub fn ensure_private_dir(root: &Path) -> io::Result<()> {
    ensure_private_dir_under(root, root)
}

/// 🔒 Ensures `target` (at or below `root`) exists as a non-symlink directory
/// tree whose components at and below `root` have mode `0o700` on Unix.
///
/// Ancestors strictly above `root` are never `chmod`'d. On Unix, `root` and
/// every component below it are opened with `O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC` and hardened via `fstat`/`fchmod` on the open
/// directory descriptor so symlink swaps cannot redirect permission changes.
pub fn ensure_private_dir_under(root: &Path, target: &Path) -> io::Result<()> {
    let trimmed_root = strip_trailing_slashes(root);
    let trimmed_target = strip_trailing_slashes(target);
    let segments = checked_relative_segments(&trimmed_root, &trimmed_target, "manage")?;

    ensure_private_dir_walk(&trimmed_root, &segments)
}

/// 🔒 Tightens existing non-symlink directories at and below `root` along
/// `target` to mode `0o700` on Unix without creating missing directories.
///
/// Rejects `..`, root, and prefix components under `root`, and on Unix uses
/// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` plus `fstat`/`fchmod` on each
/// open directory descriptor.
pub fn tighten_private_dir_if_exists(root: &Path, target: &Path) -> io::Result<()> {
    let trimmed_root = strip_trailing_slashes(root);
    let trimmed_target = strip_trailing_slashes(target);
    let segments = checked_relative_segments(&trimmed_root, &trimmed_target, "tighten")?;

    tighten_private_dir_walk(&trimmed_root, &segments)
}

/// 🔒 Creates missing directory components with mode `0o700` on Unix without
/// changing permissions on directories that already exist.
///
/// Walks missing components step-by-step from the deepest existing directory
/// via `mkdirat(0o700)` and `openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` on
/// Unix rather than `DirBuilder::recursive(true)`, refusing symlinks at the
/// anchor or along the created tail.
pub(crate) fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let trimmed = strip_trailing_slashes(path);
    if trimmed.as_os_str().is_empty() {
        return Ok(());
    }
    if trimmed
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to create directory {} containing `..`",
                trimmed.display()
            ),
        ));
    }
    create_private_dir_all_impl(&trimmed)
}

/// 🔒 Creates one directory with mode `0o700` on Unix (non-recursive).
#[cfg(unix)]
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

/// Creates one directory (non-recursive).
#[cfg(not(unix))]
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

fn checked_relative_segments<'a>(
    root: &Path,
    target: &'a Path,
    action: &str,
) -> io::Result<Vec<&'a std::ffi::OsStr>> {
    let relative = target.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to {action} directory {} outside store root {}",
                target.display(),
                root.display()
            ),
        )
    })?;
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(segment) => segments.push(segment),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to {action} directory {} with disallowed path component in {}",
                        target.display(),
                        relative.display()
                    ),
                ));
            }
        }
    }
    Ok(segments)
}

#[cfg(unix)]
fn ensure_private_dir_walk(root: &Path, segments: &[&std::ffi::OsStr]) -> io::Result<()> {
    let mut current_dir = ensure_root_private_dir_fd(root)?;
    let mut display = root.to_path_buf();
    for segment in segments {
        display.push(segment);
        current_dir = ensure_child_private_dir(&current_dir, segment, &display, true)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir_walk(root: &Path, segments: &[&std::ffi::OsStr]) -> io::Result<()> {
    if !root.as_os_str().is_empty() {
        fs::create_dir_all(root)?;
    }
    let mut display = root.to_path_buf();
    for segment in segments {
        display.push(segment);
        match fs::symlink_metadata(&display) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to use symlinked directory {}", display.display()),
                ));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path is not a directory: {}", display.display()),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&display)?,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn tighten_private_dir_walk(root: &Path, segments: &[&std::ffi::OsStr]) -> io::Result<()> {
    let Some(mut current_dir) = open_existing_root_dir_and_tighten(root)? else {
        return Ok(());
    };
    let mut display = root.to_path_buf();
    for segment in segments {
        display.push(segment);
        let Some(next) = open_existing_child_dir_and_tighten(&current_dir, segment, &display)?
        else {
            return Ok(());
        };
        current_dir = next;
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_private_dir_walk(_root: &Path, _segments: &[&std::ffi::OsStr]) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_private_dir_all_impl(path: &Path) -> io::Result<()> {
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to use symlinked directory {}", cursor.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("path is not a directory: {}", cursor.display()),
                    ));
                }
                let mut current_dir = open_dir_nofollow(cursor)?;
                let mut display = cursor.to_path_buf();
                for segment in missing.iter().rev() {
                    display.push(segment);
                    // Existing anchor keeps its permissions; newly created tail
                    // components receive 0o700 via mkdirat + fchmod.
                    current_dir = ensure_child_private_dir(&current_dir, segment, &display, false)?;
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Err(err);
                };
                missing.push(name.to_os_string());
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
                    _ => {
                        let mut current_dir = open_dir_nofollow(Path::new("."))?;
                        let mut display = std::path::PathBuf::new();
                        for segment in missing.iter().rev() {
                            display.push(segment);
                            current_dir =
                                ensure_child_private_dir(&current_dir, segment, &display, false)?;
                        }
                        return Ok(());
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(unix))]
fn create_private_dir_all_impl(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
fn ensure_root_private_dir_fd(root: &Path) -> io::Result<fs::File> {
    if root.as_os_str().is_empty() {
        return open_dir_nofollow(Path::new("."));
    }
    match open_dir_nofollow(root) {
        Ok(dir) => {
            tighten_dir_fd(&dir, root)?;
            Ok(dir)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = root
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                fs::create_dir_all(parent)?;
            }
            match create_private_dir(root) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(create_err) => return Err(create_err),
            }
            let dir = open_dir_nofollow(root)?;
            tighten_dir_fd(&dir, root)?;
            Ok(dir)
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn open_existing_root_dir_and_tighten(root: &Path) -> io::Result<Option<fs::File>> {
    if root.as_os_str().is_empty() {
        return Ok(None);
    }
    match open_dir_nofollow(root) {
        Ok(dir) => {
            tighten_dir_fd(&dir, root)?;
            Ok(Some(dir))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) if err.raw_os_error() == Some(libc::ENOTDIR) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| {
            // macOS/XNU returns ENOTDIR (instead of ELOOP) when O_DIRECTORY and
            // O_NOFOLLOW are both set on a symlink; inspect without following.
            if err.raw_os_error() == Some(libc::ELOOP)
                || (err.raw_os_error() == Some(libc::ENOTDIR)
                    && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()))
            {
                return symlink_dir_error(path);
            }
            err
        })
}

#[cfg(unix)]
fn open_child_dir_nofollow(
    parent: &fs::File,
    name: &std::ffi::OsStr,
    display: &Path,
) -> io::Result<fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let c_name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path component contains NUL byte: {}", display.display()),
        )
    })?;
    // SAFETY: `parent` is a valid open directory fd, `c_name` is a valid
    // NUL-terminated single path component, and a non-negative return value is
    // a newly created file descriptor exclusively owned by this function.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP)
            || (err.raw_os_error() == Some(libc::ENOTDIR) && child_is_symlink(parent, &c_name))
        {
            return Err(symlink_dir_error(display));
        }
        return Err(err);
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn child_is_symlink(parent: &fs::File, c_name: &std::ffi::CString) -> bool {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `parent` is a valid open directory fd, `c_name` is a valid
    // NUL-terminated single component, and `stat` is a valid writable buffer.
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return false;
    }
    // SAFETY: `fstatat` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
fn symlink_dir_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("refusing to chmod symlinked directory {}", path.display()),
    )
}

#[cfg(unix)]
fn mkdir_child_private(
    parent: &fs::File,
    name: &std::ffi::OsStr,
    display: &Path,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path component contains NUL byte: {}", display.display()),
        )
    })?;
    // SAFETY: `parent` is a valid open directory fd and `c_name` is a valid
    // NUL-terminated single path component.
    let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), 0o700) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_child_private_dir(
    parent: &fs::File,
    name: &std::ffi::OsStr,
    display: &Path,
    tighten_existing: bool,
) -> io::Result<fs::File> {
    match open_child_dir_nofollow(parent, name, display) {
        Ok(dir) => {
            if tighten_existing {
                tighten_dir_fd(&dir, display)?;
            }
            Ok(dir)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let created = match mkdir_child_private(parent, name, display) {
                Ok(()) => true,
                Err(mk_err) if mk_err.kind() == io::ErrorKind::AlreadyExists => false,
                Err(mk_err) => return Err(mk_err),
            };
            let dir = open_child_dir_nofollow(parent, name, display)?;
            // Tighten freshly created directories unconditionally so a
            // restrictive umask cannot leave the wrong mode.
            if created || tighten_existing {
                tighten_dir_fd(&dir, display)?;
            }
            Ok(dir)
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn open_existing_child_dir_and_tighten(
    parent: &fs::File,
    name: &std::ffi::OsStr,
    display: &Path,
) -> io::Result<Option<fs::File>> {
    match open_child_dir_nofollow(parent, name, display) {
        Ok(dir) => {
            tighten_dir_fd(&dir, display)?;
            Ok(Some(dir))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) if err.raw_os_error() == Some(libc::ENOTDIR) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn tighten_dir_fd(file: &fs::File, path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = file.metadata()?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path is not a directory: {}", path.display()),
        ));
    }
    let fs_root = fs::metadata("/")?;
    if is_filesystem_root(&meta, &fs_root) {
        return Ok(());
    }
    if meta.permissions().mode() & 0o777 != 0o700 {
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn is_filesystem_root(meta: &fs::Metadata, fs_root: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.dev() == fs_root.dev() && meta.ino() == fs_root.ino()
}

/// 💾 Shared atomic writer enforcing an exact Unix permission mode before rename.
fn write_atomic_file_with_mode(
    path: &Path,
    contents: &[u8],
    mode: u32,
    create_private_dirs: bool,
) -> io::Result<()> {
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
    if create_private_dirs {
        create_private_dir_all(parent)?;
    } else {
        fs::create_dir_all(parent)?;
    }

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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn ensure_private_dir_under_creates_and_tightens_only_within_store_root() {
        let outer = tempfile::tempdir().unwrap();
        fs::set_permissions(outer.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let store_root = outer.path().join("store");
        let existing_sub = store_root.join("certificates");
        fs::create_dir_all(&existing_sub).unwrap();
        fs::set_permissions(&store_root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&existing_sub, fs::Permissions::from_mode(0o755)).unwrap();

        let nested = existing_sub.join("issuer").join("site.test");
        ensure_private_dir_under(&store_root, &nested).unwrap();

        assert_eq!(
            mode(outer.path()),
            0o755,
            "ancestor above root must stay untouched"
        );
        assert_eq!(mode(&store_root), 0o700);
        assert_eq!(mode(&existing_sub), 0o700);
        assert_eq!(mode(&existing_sub.join("issuer")), 0o700);
        assert_eq!(mode(&nested), 0o700);
    }

    #[test]
    fn ensure_private_dir_under_refuses_symlinks_without_chmodding_target() {
        let outer = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        fs::set_permissions(target.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let root_link = outer.path().join("store-link");
        std::os::unix::fs::symlink(target.path(), &root_link).unwrap();
        assert!(ensure_private_dir(&root_link).is_err());
        assert_eq!(mode(target.path()), 0o755);

        let store_root = outer.path().join("real-store");
        ensure_private_dir(&store_root).unwrap();
        let sub_link = store_root.join("certificates");
        std::os::unix::fs::symlink(target.path(), &sub_link).unwrap();
        assert!(ensure_private_dir_under(&store_root, &sub_link.join("site")).is_err());
        assert_eq!(mode(target.path()), 0o755);
    }

    #[test]
    fn write_private_file_uses_0700_for_new_dirs_and_leaves_existing_dirs_alone() {
        let outer = tempfile::tempdir().unwrap();
        fs::set_permissions(outer.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let new_parent = outer.path().join("new-secret-dir").join("nested");
        write_private_file(&new_parent.join("secret.key"), b"key").unwrap();
        assert_eq!(mode(outer.path()), 0o755);
        assert_eq!(mode(&outer.path().join("new-secret-dir")), 0o700);
        assert_eq!(mode(&new_parent), 0o700);
        assert_eq!(mode(&new_parent.join("secret.key")), 0o600);

        let existing_dir = outer.path().join("existing-export");
        fs::create_dir(&existing_dir).unwrap();
        fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o755)).unwrap();
        write_private_file(&existing_dir.join("privkey.pem"), b"key").unwrap();
        assert_eq!(mode(&existing_dir), 0o755);
        assert_eq!(mode(&existing_dir.join("privkey.pem")), 0o600);
    }

    #[test]
    fn rejects_parent_dir_components_and_intermediate_symlinks() {
        let outer = tempfile::tempdir().unwrap();
        let store_root = outer.path().join("store");
        ensure_private_dir(&store_root).unwrap();

        let escaped = store_root.join("sub").join("..").join("other");
        assert!(ensure_private_dir_under(&store_root, &escaped).is_err());
        assert!(tighten_private_dir_if_exists(&store_root, &escaped).is_err());
        assert!(create_private_dir_all(&escaped).is_err());

        let victim = tempfile::tempdir().unwrap();
        fs::set_permissions(victim.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let link = outer.path().join("link");
        std::os::unix::fs::symlink(victim.path(), &link).unwrap();
        assert!(create_private_dir_all(&link.join("nested")).is_err());
        assert!(!victim.path().join("nested").exists());
        assert_eq!(mode(victim.path()), 0o755);

        let fs_root = fs::metadata("/").unwrap();
        assert!(is_filesystem_root(&fs::metadata("/.").unwrap(), &fs_root));
        assert!(is_filesystem_root(&fs::metadata("/..").unwrap(), &fs_root));
        let real_tmp = fs::canonicalize("/tmp").unwrap();
        let top_dir = real_tmp
            .ancestors()
            .find(|dir| dir.parent() == Some(Path::new("/")))
            .expect("top-level directory under /");
        assert!(is_filesystem_root(
            &fs::metadata(top_dir.join("..")).unwrap(),
            &fs_root
        ));
        assert!(!is_filesystem_root(
            &fs::metadata(&store_root).unwrap(),
            &fs_root
        ));
    }
}
