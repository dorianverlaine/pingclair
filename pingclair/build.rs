// 🏷️ Decides the version string the binary reports about itself.
//
// The default branch always carries version 0.0.0: a release is one commit
// off main that sets the real number, so no pull request ever conflicts on a
// version bump. A binary built from main must therefore not claim to be
// "0.0.0" — it says `0.0.0-dev+<short sha>`, which tells a bug reporter and
// a maintainer exactly which commit it came from. A release build reports its
// own version untouched.
//
// 📌 Only the leaf binary crate runs this script. Putting it in a library
// would rebuild the whole workspace after every commit, because the script
// has to rerun whenever HEAD moves.

use std::process::Command;

const DEV_VERSION: &str = "0.0.0";
const SHORT_SHA_LEN: usize = 10;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PINGCLAIR_GIT_SHA");
    let package = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");

    let version = if package == DEV_VERSION {
        watch_git_head();
        // 📦 A source tarball has no repository, so allow release tooling to
        // supply the commit hash through `PINGCLAIR_GIT_SHA`; otherwise fall
        // back to the bare dev marker.
        let sha = git(&["rev-parse", "--short=10", "HEAD"]).or_else(|| {
            std::env::var("PINGCLAIR_GIT_SHA")
                .ok()
                .and_then(|raw| sanitize_git_sha(&raw))
        });
        match sha {
            Some(sha) => format!("{DEV_VERSION}-dev+{sha}"),
            None => format!("{DEV_VERSION}-dev"),
        }
    } else {
        package
    };
    println!("cargo:rustc-env=PINGCLAIR_VERSION={version}");
}

/// 🏷️ Normalizes an optional commit SHA from `PINGCLAIR_GIT_SHA` to lowercase
/// ASCII hex capped at 10 characters so malformed values cannot inject text.
fn sanitize_git_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let end = trimmed.len().min(SHORT_SHA_LEN);
    Some(trimmed[..end].to_ascii_lowercase())
}

/// 🔁 Reruns this script when the checked-out commit changes, so the sha in
/// a dev build does not go stale across commits.
fn watch_git_head() {
    let Some(head) = git(&["rev-parse", "--git-path", "HEAD"]) else {
        return;
    };
    println!("cargo:rerun-if-changed={head}");
    // 🧭 HEAD usually names a branch, and a commit moves the branch's ref
    // file rather than HEAD itself. `packed-refs` covers refs git has packed.
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(path) = git(&["rev-parse", "--git-path", &branch])
    {
        println!("cargo:rerun-if-changed={path}");
    }
    if let Some(packed) = git(&["rev-parse", "--git-path", "packed-refs"]) {
        println!("cargo:rerun-if-changed={packed}");
    }
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}
