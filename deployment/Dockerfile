# 🏗️ Build Stage
#
# 🧊 The environment is `deployment/Builder.Dockerfile`, the same image CI and
# every Linux builder runs — which is also what makes this image's build
# artifacts interchangeable with theirs. It pins Ubuntu 24.04, Rust 1.100.1,
# clang/cmake/BoringSSL's dependencies, and the workspace path; the apt list
# that used to live here is defined once, there.
#
# 📌 `:v1` is a tag this repository controls and moves deliberately: the
# `Builder image` workflow republishes it before any container job starts and
# prints the per-architecture digests of record into its run summary; the base
# image is pinned the same way CI pins `ubuntu-24.04`.
# Pinned to the multi-arch index digest of ghcr.io/dorianverlaine/pingclair-builder:v1.
FROM ghcr.io/dorianverlaine/pingclair-builder:v1@sha256:9cac02865da1311a9e9565afe1de6da600db37f995b9f418b38d078731a01dbd AS builder

COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY pingclair/Cargo.toml pingclair/build.rs ./pingclair/
COPY pingclair-api/Cargo.toml ./pingclair-api/
COPY pingclair-config/Cargo.toml ./pingclair-config/
COPY pingclair-core/Cargo.toml ./pingclair-core/
COPY pingclair-fastcgi/Cargo.toml ./pingclair-fastcgi/
COPY pingclair-l4/Cargo.toml ./pingclair-l4/
COPY pingclair-proxy/Cargo.toml ./pingclair-proxy/
COPY pingclair-runtime/Cargo.toml ./pingclair-runtime/
COPY pingclair-s3/Cargo.toml ./pingclair-s3/
COPY pingclair-static/Cargo.toml ./pingclair-static/
COPY pingclair-tls/Cargo.toml ./pingclair-tls/

# 🧊 Pre-compile external and vendored dependencies in their own layer so
# source-only edits reuse BoringSSL, quiche, jemalloc, and Pingora from the
# BuildKit cache; `cargo clean -p` removes the stub workspace units cleanly
# across Cargo target-directory layouts.
RUN mkdir -p pingclair/src pingclair-core/benches pingclair-l4/benches \
    && printf 'fn main() {}\n' > pingclair/src/main.rs \
    && printf 'fn main() {}\n' > pingclair-core/benches/router.rs \
    && printf 'fn main() {}\n' > pingclair-core/benches/percent.rs \
    && printf 'fn main() {}\n' > pingclair-l4/benches/address_sources.rs \
    && for crate in pingclair-api pingclair-config pingclair-core pingclair-fastcgi \
         pingclair-l4 pingclair-proxy pingclair-runtime pingclair-s3 pingclair-static pingclair-tls; do \
         mkdir -p "${crate}/src" && printf 'pub fn _dep_warm() {}\n' > "${crate}/src/lib.rs"; \
       done \
    && cargo +1.100.1 build --release --locked -p pingclair --bin pingclair \
    && cargo +1.100.1 clean --release --locked \
         -p pingclair -p pingclair-api -p pingclair-config -p pingclair-core \
         -p pingclair-fastcgi -p pingclair-l4 -p pingclair-proxy -p pingclair-runtime \
         -p pingclair-s3 -p pingclair-static -p pingclair-tls \
    && rm -rf pingclair*/src pingclair-core/benches pingclair-l4/benches

COPY . .

# 🔒 `--locked` so the image is built from the resolved versions the tests ran
# against, not whatever the registry offers today.
# 🦀 Explicit toolchain pin so a pull request bumping Rust builds against the
# new compiler even while the published `:v1` builder image still holds the
# previous one; once `:v1` republishes on `main`, the pin is already installed.
RUN cargo +1.100.1 build --release --locked -p pingclair --bin pingclair \
    && /cache/cargo-target/release/pingclair version | grep -q '^v'

# 🚀 Runtime Stage — same pinned LTS as the builder and the CI runners.
# Pinned to the multi-arch index digest of ubuntu:24.04.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

# 🛰️ Same retry policy as the builder stage, and the helper does not stay in
# the runtime image.
COPY deployment/apt-retry.sh /usr/local/bin/apt-retry
RUN apt-retry ca-certificates \
    && rm -f /usr/local/bin/apt-retry

COPY --from=builder /cache/cargo-target/release/pingclair /usr/local/bin/pingclair

# 🔐 Run the server as a dedicated non-root account. The data directories are
# created here and chowned before the account is switched to, because a volume
# is initialised from the image's directory the first time it is used: creating
# the directory at runtime instead would make `/var/lib/pingclair` root-owned
# and the service unable to write its certificate store or web root.
#
# 📌 An existing named volume created by an earlier root-running image keeps
# its old ownership. Re-create it, or `chown -R pingclair:pingclair` on the
# mount, when upgrading such a deployment; the image cannot repair a volume it
# does not own at build time.
RUN groupadd --system pingclair \
    && useradd --system --gid pingclair --home-dir /var/lib/pingclair \
        --shell /bin/false pingclair \
    && install -d -o pingclair -g pingclair -m 0755 /var/lib/pingclair \
    && install -d -o pingclair -g pingclair -m 0700 \
        /var/lib/pingclair/.local/share/pingclair \
    && install -d -m 0755 /etc/pingclair

# 📂 Same convention as caddy's official image: bake a stable data path into
# the image so the store lands on the declared volume and survives container
# recreation. Without this, HOME=/root sends it to the container's writable
# layer, which `docker compose up --force-recreate` silently drops.
#
# 🧭 The path is the one a package install resolves too — the data directory
# under the service user's home — so a container and a host keep their state in
# the same place even though only the container needs it spelled out. The
# declared volume is `/var/lib/pingclair`, which contains it. `HOME` is spelled
# out as well because the account is not root: anything that falls back to the
# environment must land on a directory `pingclair` owns, not `/root`.
ENV PINGCLAIR_TLS_STORE=/var/lib/pingclair/.local/share/pingclair \
    HOME=/var/lib/pingclair

WORKDIR /var/lib/pingclair
VOLUME ["/etc/pingclair", "/var/lib/pingclair"]

# 🌐 Ports 80 and 443 stay exposed. Docker sets
# `net.ipv4.ip_unprivileged_port_start=0` in the container's network namespace,
# so `pingclair` can bind them without CAP_NET_BIND_SERVICE. On a runtime that
# changes that sysctl, remap the published port or grant the capability rather
# than running the server as root.
EXPOSE 80 443

USER pingclair

ENTRYPOINT ["pingclair"]
CMD ["run", "/etc/pingclair/Pingclairfile"]
