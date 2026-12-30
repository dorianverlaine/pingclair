# Pingclair CI Workflow Overview

Pingclair's CI is split into two layers: a fast gate before merge and a full
verification pass after `main` changes. Each check has exactly one owning
workflow, so a red result never masks another.

## The two entry points

- `blocking-ci.yml`: the merge gate for `pull_request` and pushes to `main`.
  Every reusable workflow is called from here, and the `CI required` job
  collapses them into a single required status.
- `postmerge-ci.yml`: the full gate after pushes to `main`. It runs the
  nextest shards, release-profile Clippy, and the HTTP/3 suite, then
  collapses into `Postmerge CI results`.

## Workflow responsibilities

| Workflow | Trigger | Responsibility |
| --- | --- | --- |
| `blocking-ci.yml` | PR, push `main` | Merge-gate parent; owns the `CI required` status |
| `postmerge-ci.yml` | push `main` | Full-gate parent; owns postmerge results |
| `builder-image.yml` | workflow_call, dispatch | Publishes `:v1`, the frozen Linux build environment, or proves it current; called first by both CI parents |
| `rust-ci.yml` | workflow_call, dispatch | Path-aware fast gate; runs `just ci` on Rust changes |
| `rust-ci-full.yml` | workflow_call, dispatch, `**full-ci**` | Full orchestration: release Clippy, nextest shards |
| `rust-ci-full-nextest-platform.yml` | workflow_call | Nextest archive + 4 shards + JUnit for one platform |
| `docker.yml` | workflow_call | Builds the production image; boots it and validates a real Pingclairfile |
| `commit-checks.yml` | workflow_call | Whitespace, commit subjects, main carries the 0.0.0 dev version |
| `security-audit.yml` | workflow_call, nightly schedule | Resolved graph audit plus the vendored Pingora registry origin, without re-resolving dependencies |
| `cargo-deny.yml` | workflow_call | License, ban, and duplicate-version policy |
| `repo-checks.yml` | workflow_call | Mechanical repository invariants and their unit tests |
| `codespell.yml` | workflow_call | Spelling check |
| `docs-lint.yml` | workflow_call | Markdown structure check via markdownlint-cli2 |
| `blob-size-policy.yml` | workflow_call | 512 KB blob budget with an explicit allowlist |
| `h3.yml` | workflow_call, dispatch | HTTP/3 curl interoperability and Go behavioral matrices |
| `codeql.yml` | weekly schedule, dispatch | CodeQL analysis in advanced setup; deliberately outside both gates because the Rust database build is the slow part |
| `freebsd.yml` | workflow_dispatch | Manual portability probe: builds the server and boots an example inside a real FreeBSD VM |
| `build-extra-platforms.yml` | workflow_call, dispatch | Builds macOS (`aarch64`, `x86_64`), FreeBSD (`aarch64`, `x86_64`), and Linux `riscv64` (via Champollion `binfmt_misc`) release archives |
| `release.yml` | push tag | Tag verification, native and extra-platform builds (`pingclair-<version>-<target>.tar.gz`), merged checksums, Cosign `.pem`/`.sig` signing, multi-arch image |

> 🔎 `codeql.yml` is the one analysis workflow not called by either gate. It
> replaced GitHub's default setup on 2026-12-07: default setup ran the Rust
> database build on every push to `main`, and that build dominated the run. The
> weekly schedule keeps code-scanning alerts without putting that cost on every
> change. Do not re-enable default setup; two scans of one commit produce
> duplicate alerts.

## Rules for adding or changing checks

1. Add the command to the root `justfile` first; local development and CI
   share one source of truth.
2. Prefer a reusable workflow (`on: workflow_call`) and call it from
   `blocking-ci.yml` or `postmerge-ci.yml`.
3. Pin every third-party action to a commit SHA with a human-readable version
   comment (for example `# v7.0.1`); every checkout uses
   `persist-credentials: false`.
4. Any job that can generate files ends with `check-clean-worktree`, so
   formatting, codegen, or lockfile updates cannot silently stay uncommitted.
5. Grant elevated `permissions` only to jobs that need them; everything else
   stays at `contents: read`.
6. Matrices use `fail-fast: false` so every leg's failure stays visible.
7. Container jobs consume `ghcr.io/dorianverlaine/pingclair-builder:v1` only
   after `builder-image.yml` has run: both CI parents call it first and their
   container jobs `needs:` it. Never add a container job without that edge, or
   a toolchain bump races the environment it needs (#300). The gate reads the
   image's `org.pingclair.builder-fingerprint` label, so an unchanged
   environment costs seconds and concurrent callers serialize on the
   workflow's own concurrency group. `release.yml` consumes `:v1` at tag
   time; the tag is cut after the merge's CI is green, which is what keeps
   that image current.

## The local gate

Developers and CI run the same gate:

```bash
just ci
```

Use `just lint` or `just test` when only one half is needed.
For H3 or TLS changes, also run `just h3`. It builds one release binary and
runs the curl interoperability and Go behavioral matrices; `h3.yml` invokes
the same recipe after installing both clients.
