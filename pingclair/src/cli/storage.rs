// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 📦 Moving the TLS store in and out of a tarball.
//!
//! Export and import are one feature written twice, and they only work if the
//! two halves agree on where the archive root is. They did not: export wrote
//! every entry under a `pingclair/` directory and import unpacked straight into
//! the store root, so a round trip put the store one level below itself. The
//! server found nothing where its authority should be and quietly minted a
//! fresh internal CA — so the restore that was supposed to preserve every
//! client's trust silently broke it.
//!
//! They live together here so the next change to either has the other in view.
//!
//! 🧪 An import unpacks into a staging directory and only moves into the store
//! once the archive is known to be one this build reads. That was not needed
//! while the two servers had no top-level name in common, because a refused
//! archive was inert — it unpacked, nothing looked at it, and the refusal was
//! the whole story. The local authority moved to Caddy's layout, so both
//! servers now write `pki/` and `certificates/`, and a refused archive would
//! otherwise leave a tree this server reads while telling the operator it had
//! refused it.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// 📦 The directory older archives were written under.
///
/// Kept only so an archive this tool already produced still restores. Nothing
/// writes it any more.
const LEGACY_PREFIX: &str = "pingclair";

/// 🧪 Where an import unpacks before it knows whether the archive is ours.
///
/// 📌 A leading dot and no `.json` anywhere inside it, so nothing that walks
/// the store — the certificate loaders, the export — can mistake a
/// half-finished import for store contents.
const STAGING_DIRECTORY: &str = ".import-staging";

/// 🏷️ Top-level names a store **this** build writes and Caddy's does not.
///
/// `acme-challenges.json` is the challenge journal every start creates, so it
/// is in any store a server has run against — which is the only kind an export
/// can come from.
///
/// 📌 Three names that look like they belong here deliberately do not. `pki`
/// and `certificates` are written by both servers now, with the same names
/// inside. `acme` is left out because this build cannot tell a name it owns
/// from one it happens to share: Caddy stores an ACME account under some
/// `acme/`-rooted key too, unverified here but plausible enough that relying on
/// it would risk accepting exactly the archive class this check exists to
/// refuse — and a check that fails open is worse than no check, because it is
/// believed.
const OURS: [&str; 1] = ["acme-challenges.json"];

/// 🏷️ Top-level names only a **Caddy** store export carries.
///
/// Each was read off a real `caddy storage export` tarball, and each is absent
/// from this workspace's source: `instance.uuid` and `last_clean.json` are
/// Caddy's own bookkeeping. Nothing here writes either, so seeing one means the
/// archive came from the other server.
const THEIRS: [&str; 2] = ["instance.uuid", "last_clean.json"];

/// 🏷️ Which server's store an archive turned out to hold.
#[derive(Debug, PartialEq, Eq)]
enum ArchiveKind {
    /// Holds something this build reads.
    Ours,
    /// Holds a Caddy store. Told apart by Caddy's own bookkeeping files rather
    /// than by `pki/`, which both servers write.
    Caddy,
    /// Holds nothing either server's store layout uses.
    Unrecognised,
}

/// 🏷️ Reads a store's owner off the top-level names an archive contains.
fn classify(entries: &[PathBuf]) -> ArchiveKind {
    let top_level = |path: &PathBuf| -> Option<String> {
        path.components().find_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
    };
    let names: Vec<String> = entries.iter().filter_map(top_level).collect();
    // 🔁 Ours wins when both appear, because both appearing means this store
    // has served here — a Caddy tree unpacked beside it, or a backup taken
    // after one was — and what it holds is what this build reads.
    if names.iter().any(|name| OURS.contains(&name.as_str())) {
        return ArchiveKind::Ours;
    }
    if names.iter().any(|name| THEIRS.contains(&name.as_str())) {
        return ArchiveKind::Caddy;
    }
    ArchiveKind::Unrecognised
}

/// 📦 Writes the store's contents to `writer`, rooted at the archive root.
///
/// 🤡 This used to prefix every entry with `pingclair/`, which is where the
/// round-trip defect came from. The archive root is the store root now, which is
/// both what import expects and what `caddy storage export` produces — the
/// command this one is modelled on.
pub(crate) fn export_store<W: Write>(dir: &Path, writer: W) -> anyhow::Result<W> {
    let mut builder = tar::Builder::new(writer);
    builder
        .append_dir_all(".", dir)
        .map_err(|error| anyhow::anyhow!("❌ Export failed: {error}"))?;
    builder
        .into_inner()
        .map_err(|error| anyhow::anyhow!("❌ Export failed: {error}"))
}

/// 📦 Unpacks an archive into the store.
///
/// 🛡️ Every entry's path is checked to be strictly relative before anything is
/// written: each component must be an ordinary name, which refuses `..`, an
/// absolute path, and a Windows drive prefix. `tar`'s own `unpack` already
/// refuses parent traversal, but this writes each entry itself in order to
/// rewrite the path, so it cannot inherit that check and has to state it.
///
/// 📦 A single leading `pingclair/` is dropped, which does two jobs: an archive
/// written by the older export still restores to the right place, and a store
/// that a previous import nested is repaired the next time one runs.
///
/// 🚫 The archive's *contents* decide whether the import succeeded. "The tar
/// parsed" is not a success condition: an archive from the other server unpacks
/// perfectly and holds nothing this build reads, so the previous version
/// printed `✅ Store imported` and then let the server mint a fresh CA beside
/// the imported one. Every client that trusted the old root stopped trusting
/// this server, and nothing in the operator's logs said why — for a
/// disaster-recovery path, worse than a refusal.
///
/// 🧪 Nothing reaches the store until that decision is made. See
/// [`STAGING_DIRECTORY`] for why the unpack can no longer happen in place.
pub(crate) fn import_store<R: Read>(dir: &Path, reader: R) -> anyhow::Result<()> {
    pingclair_tls::secure_file::ensure_private_dir(dir)
        .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
    let staging = Staging::new(dir)?;
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;

    let mut written: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let mut entry = entry.map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        let path = entry
            .path()
            .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?
            .into_owned();

        let Some(relative) = archive_relative_path(&path) else {
            anyhow::bail!(
                "❌ Import refused: the archive names `{}`, which is not a path inside the store",
                path.display()
            );
        };
        if relative.as_os_str().is_empty() {
            continue;
        }

        // 🚫 A store holds regular files and directories, and nothing else, so
        // an archive entry that is anything else is refused before it is
        // created. The one that matters is a symbolic link: `unpack` writes it
        // naming whatever the archive chose, and `commit_staged_store` then
        // walks *through* it, which would move the contents of the directory it
        // points at into the store. A store this build wrote contains no links,
        // so refusing them costs nothing a legitimate archive needs.
        let kind = entry.header().entry_type();
        if !matches!(kind, tar::EntryType::Regular | tar::EntryType::Directory) {
            anyhow::bail!(
                "❌ Import refused: the archive contains a {kind:?} entry, and a store holds \
                 only files and directories"
            );
        }

        let target = staging.path().join(&relative);
        if let Some(parent) = target.parent() {
            pingclair_tls::secure_file::ensure_private_dir_under(staging.path(), parent)
                .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        }
        entry
            .unpack(&target)
            .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        if kind == tar::EntryType::Directory {
            pingclair_tls::secure_file::ensure_private_dir_under(staging.path(), &target)
                .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        }
        written.push(relative);
    }

    match classify(&written) {
        ArchiveKind::Ours => commit_staged_store(staging.path(), dir),
        ArchiveKind::Caddy => Err(anyhow::anyhow!(
            "❌ Import refused: this is a Caddy store export, not a Pingclair one, \
             and `storage import` restores only stores this build wrote. A Caddy \
             store's `pki/authorities/local/` and `certificates/` trees share the \
             same three-file layout, so pointing PINGCLAIR_TLS_STORE at the directory \
             serves matching certificates directly, while Caddy's ACME account layout \
             under `acme/` differs from `acme/account.json`."
        )),
        ArchiveKind::Unrecognised => Err(anyhow::anyhow!(
            "❌ Import refused: the archive contains nothing this build reads. \
             A Pingclair store holds pki/authorities/local/ (the local authority), \
             certificates/ (three-file local and ACME leaves), acme/ (the ACME account) \
             and acme-challenges.json (the challenge journal); this archive has none \
             of them."
        )),
    }
}

/// 🧪 The directory an import unpacks into, removed however the import ends.
struct Staging(PathBuf);

impl Staging {
    /// 🏗️ Empties any staging left by an interrupted run, then creates it.
    fn new(dir: &Path) -> anyhow::Result<Self> {
        let path = dir.join(STAGING_DIRECTORY);
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "❌ Import refused: staging directory `{}` must not be a symlink",
                    path.display()
                );
            }
            if meta.is_dir() {
                std::fs::remove_dir_all(&path)
                    .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
            } else {
                std::fs::remove_file(&path)
                    .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
            }
        }
        pingclair_tls::secure_file::ensure_private_dir_under(dir, &path)
            .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Staging {
    /// 🧹 Removes what is left in the staging directory.
    ///
    /// 🚫 This is what leaves the store untouched when an import is *refused*,
    /// and it is not a transaction. A commit interrupted half way through has
    /// already renamed some files into the store, and those stay — the store is
    /// then repaired by whatever notices, rather than rolled back. The one that
    /// notices is the certificate loader, which will not serve a leaf whose
    /// chain does not belong to the authority it loaded.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 📂 Moves everything the staging directory holds into the store.
///
/// 🛡️ File by file rather than one top-level directory at a time: `fs::rename`
/// of a directory onto an existing one fails, and re-importing into a store
/// that already has a `pki/` tree is the ordinary case. Each move is a rename
/// within one filesystem, so no file is ever half-copied.
///
/// 🛡️ `symlink_metadata` rather than `is_dir`, and `read_dir` rather than a
/// path join, so that nothing here follows a link out of the staging directory.
/// [`import_store`] refuses link entries outright; this is the second lock on
/// the same door, because the first one being forgotten should not silently
/// turn a walk into "move the operator's home directory into the store".
fn commit_staged_store(staging: &Path, dir: &Path) -> anyhow::Result<()> {
    let mut stack = vec![staging.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let relative = path
                .strip_prefix(staging)
                .expect("staged entries are below the staging directory");
            let target = dir.join(relative);

            // 🛡️ `DirEntry::file_type` reports what the directory entry is
            // rather than what it points at, so a link is never descended into.
            if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                pingclair_tls::secure_file::ensure_private_dir_under(dir, &target)
                    .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
                stack.push(path);
                continue;
            }
            if let Some(parent) = target.parent() {
                pingclair_tls::secure_file::ensure_private_dir_under(dir, parent)
                    .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
            }
            std::fs::rename(&path, &target)
                .map_err(|error| anyhow::anyhow!("❌ Import failed: {error}"))?;
        }
    }
    Ok(())
}

/// 🛡️ The path an entry may be written to, or `None` if it must not be written.
fn archive_relative_path(path: &Path) -> Option<PathBuf> {
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            // 🧾 `./a` is how `append_dir_all(".", …)` spells `a`.
            Component::CurDir => {}
            Component::Normal(name) => relative.push(name),
            // 🚫 `..`, `/`, and a drive prefix are all ways out of the store.
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(match relative.strip_prefix(LEGACY_PREFIX) {
        Ok(stripped) => stripped.to_path_buf(),
        Err(_) => relative,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, contents: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    fn tree(root: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    found.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        found.sort();
        found
    }

    /// 🧪 Asserts a refused import left the store exactly as it found it.
    ///
    /// 📌 The staging directory is checked separately because [`tree`] lists
    /// files, and a staging directory that was never cleaned up would be an
    /// empty one — the failure this is here to catch would pass unnoticed.
    fn assert_untouched(dir: &Path) {
        assert!(
            tree(dir).is_empty(),
            "a refused import must leave no files, found {:?}",
            tree(dir)
        );
        assert!(
            !dir.join(STAGING_DIRECTORY).exists(),
            "the staging directory must be removed whatever the outcome"
        );
    }

    fn populated_store() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("pki/authorities/local/root.crt"),
            "ROOTCRT",
        );
        write(
            &dir.path().join("pki/authorities/local/root.key"),
            "ROOTKEY",
        );
        write(
            &dir.path()
                .join("certificates/local/example.com/example.com.crt"),
            "LEAF",
        );
        write(&dir.path().join("acme-challenges.json"), "{}");
        dir
    }

    /// 📦 A store that goes out and comes back must be the same store.
    ///
    /// 🤡 It was not. Export wrote everything under `pingclair/` and import
    /// unpacked into the store root, so the restore landed at
    /// `<store>/pingclair/internal/root.key` — one level below where the server
    /// looks. The operator saw "✅ Store imported", the server then found no
    /// internal CA and minted a new one, and every client that trusted the old
    /// root stopped trusting this server. A disaster-recovery path that reports
    /// success and restores nothing is worse than one that fails.
    #[test]
    fn a_round_trip_restores_the_same_tree() {
        let source = populated_store();
        let destination = tempfile::tempdir().unwrap();

        let archive = export_store(source.path(), Vec::new()).unwrap();
        import_store(destination.path(), archive.as_slice()).unwrap();

        assert_eq!(
            tree(destination.path()),
            tree(source.path()),
            "the restored store is not the store that was exported"
        );
        assert_eq!(
            std::fs::read_to_string(destination.path().join("pki/authorities/local/root.key"))
                .unwrap(),
            "ROOTKEY"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for rel in [
                "",
                "pki",
                "pki/authorities",
                "pki/authorities/local",
                "certificates",
                "certificates/local",
                "certificates/local/example.com",
            ] {
                let path = if rel.is_empty() {
                    destination.path().to_path_buf()
                } else {
                    destination.path().join(rel)
                };
                assert_eq!(
                    std::fs::symlink_metadata(&path)
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o700,
                    "{rel}"
                );
            }
        }
    }

    /// 📦 An archive written by the older export still restores to the right
    /// place, and a store a previous import nested is repaired.
    #[test]
    fn a_legacy_prefixed_archive_still_restores_flat() {
        let source = populated_store();
        let destination = tempfile::tempdir().unwrap();

        // 🧾 Exactly what the previous version produced.
        let mut builder = tar::Builder::new(Vec::new());
        builder.append_dir_all("pingclair", source.path()).unwrap();
        let archive = builder.into_inner().unwrap();

        import_store(destination.path(), archive.as_slice()).unwrap();

        assert_eq!(tree(destination.path()), tree(source.path()));
    }

    /// 🧾 One tar entry, built byte by byte.
    ///
    /// The `tar` crate refuses to *write* a path containing `..`, which is the
    /// right thing for a builder and useless for this test: the archive under
    /// test is one that arrived from somewhere else. So the 512-byte ustar
    /// header is assembled directly, which is what a hostile archive looks like.
    fn raw_tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
        raw_tar_member(name, data, b'0', "")
    }

    /// 🔗 The same, as a symbolic link naming `target` instead of a file.
    fn raw_tar_symlink(name: &str, target: &str) -> Vec<u8> {
        raw_tar_member(name, b"", b'2', target)
    }

    fn raw_tar_member(name: &str, data: &[u8], kind: u8, link: &str) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000600\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = kind;
        // 🔗 The link name has its own 100-byte field at 157.
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        // 🔢 The checksum is computed with its own field read as spaces.
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        header[155] = b' ';

        let mut archive = header.to_vec();
        archive.extend_from_slice(data);
        archive.resize(archive.len().div_ceil(512) * 512, 0);
        // 🏁 Two zero blocks end a tar stream.
        archive.extend_from_slice(&[0u8; 1024]);
        archive
    }

    /// 🚫 A link entry is refused instead of unpacked.
    ///
    /// 🔗 `unpack` writes a symbolic link naming whatever the archive chose, and
    /// the commit walk would then descend through it — moving the contents of
    /// the directory it points at into the store. A store this build wrote
    /// holds only regular files and directories, so refusing links costs a
    /// legitimate archive nothing.
    #[test]
    fn a_link_entry_is_refused() {
        let destination = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write(&elsewhere.path().join("personal.key"), "NOT OURS");

        let archive = raw_tar_symlink("pki", elsewhere.path().to_str().unwrap());
        let error = import_store(destination.path(), archive.as_slice())
            .expect_err("a link entry must be refused");

        assert!(
            format!("{error}").contains("only files and directories"),
            "the refusal must be about the entry's kind: {error}"
        );
        assert_untouched(destination.path());
        assert!(
            elsewhere.path().join("personal.key").is_file(),
            "the directory the link named must not have been moved from"
        );
    }

    /// 🚫 A Caddy store export must be refused, and must leave the store alone.
    ///
    /// 🤡 The version before this one printed `✅ Store imported into …` and
    /// exited 0 for this exact archive. Nothing was restored that the server
    /// reads, the next request minted a fresh internal CA beside the imported
    /// `pki/` tree, and every client that trusted the old root stopped trusting
    /// this server. The archive names here are the ones a real
    /// `caddy storage export` produces (`verify/repro/E/caddy-export.tar` in
    /// the audit).
    ///
    /// 🛡️ The empty-store assertion is the part that had to be added rather
    /// than adjusted. While the two servers had no top-level name in common,
    /// unpacking this archive first and refusing it afterwards was harmless —
    /// nothing read what landed. Now that both write `pki/` and
    /// `certificates/`, leaving it unpacked would hand the server a foreign
    /// authority while the operator was told the import had been refused.
    #[test]
    fn a_caddy_store_export_is_refused() {
        let source = tempfile::tempdir().unwrap();
        write(
            &source.path().join("pki/authorities/local/root.crt"),
            "ROOTCRT",
        );
        write(
            &source.path().join("pki/authorities/local/root.key"),
            "ROOTKEY",
        );
        write(
            &source
                .path()
                .join("certificates/local/localhost/localhost.crt"),
            "LEAF",
        );
        write(&source.path().join("instance.uuid"), "uuid");
        write(&source.path().join("last_clean.json"), "{}");

        let archive = export_store(source.path(), Vec::new()).unwrap();
        let destination = tempfile::tempdir().unwrap();
        let error = import_store(destination.path(), archive.as_slice())
            .expect_err("a Caddy store export must be refused");

        let message = format!("{error}");
        assert!(
            message.contains("Caddy store export"),
            "the refusal must name what the archive actually is: {message}"
        );
        assert!(
            !message.contains("Import failed"),
            "the archive unpacked fine; the refusal is about its contents: {message}"
        );
        assert_untouched(destination.path());
    }

    /// 🚫 An archive holding nothing either layout uses is refused too — the
    /// success condition is "a store this build can read is present", not "the
    /// tar parsed".
    #[test]
    fn an_archive_with_nothing_usable_in_it_is_refused() {
        let source = tempfile::tempdir().unwrap();
        write(&source.path().join("README.txt"), "not a store");
        write(&source.path().join("random/data.bin"), "x");

        let archive = export_store(source.path(), Vec::new()).unwrap();
        let destination = tempfile::tempdir().unwrap();
        let error = import_store(destination.path(), archive.as_slice())
            .expect_err("an archive with nothing usable must be refused");
        assert!(
            format!("{error}").contains("nothing this build reads"),
            "got {error}"
        );
        assert_untouched(destination.path());
    }

    /// 📌 A store that has been served from carries the challenge journal, even
    /// when the internal CA was never created — that is the case the
    /// recognition has to keep working for, so it is asserted rather than
    /// assumed.
    #[test]
    fn a_store_with_only_the_challenge_journal_still_imports() {
        let source = tempfile::tempdir().unwrap();
        write(&source.path().join("acme-challenges.json"), "{}");

        let archive = export_store(source.path(), Vec::new()).unwrap();
        let destination = tempfile::tempdir().unwrap();
        import_store(destination.path(), archive.as_slice())
            .expect("a store this build wrote must import");
        assert!(destination.path().join("acme-challenges.json").exists());
    }

    /// 🛡️ An entry naming a path outside the store is refused, not written.
    ///
    /// This half is not a regression — `tar`'s own `unpack` refused parent
    /// traversal too. It is here because rewriting the path meant unpacking each
    /// entry by hand, which gives up that check, so the replacement has to be
    /// tested rather than assumed.
    #[test]
    fn an_escaping_entry_is_refused() {
        let destination = tempfile::tempdir().unwrap();
        let archive = raw_tar_entry("../escaped.key", b"OWNED");

        let error = import_store(destination.path(), archive.as_slice())
            .expect_err("an entry climbing out of the store must be refused");
        assert!(
            format!("{error}").contains("not a path inside the store"),
            "got {error}"
        );
        assert!(
            !destination
                .path()
                .parent()
                .unwrap()
                .join("escaped.key")
                .exists(),
            "the entry was written outside the store"
        );
        assert_untouched(destination.path());
    }

    /// 🛡️ …and so is an absolute one, which is the other way out.
    #[test]
    fn an_absolute_entry_is_refused() {
        let destination = tempfile::tempdir().unwrap();
        let archive = raw_tar_entry("/etc/pingclair-owned.key", b"OWNED");

        let error = import_store(destination.path(), archive.as_slice())
            .expect_err("an absolute entry must be refused");
        assert!(
            format!("{error}").contains("not a path inside the store"),
            "got {error}"
        );
    }
}
