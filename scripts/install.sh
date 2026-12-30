#!/bin/bash
set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 💾 cargo decides where the binary lands; `./target` is only its default.
# `CARGO_TARGET_DIR` and a `[build] target-dir` in `.cargo/config.toml` both
# move it, and AGENTS.md asks developers to keep that cache outside the
# checkout — so every "copy the binary we just built" step has to ask cargo
# rather than re-derive the path. Under `set -e` a wrong path aborts the
# installer halfway through, with the service files already written.
release_binary() {
    cargo metadata --format-version 1 --no-deps | jq -r '.target_directory + "/release/pingclair"'
}

# 🔐 One digest, whichever sha256 tool the distribution ships.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

# 0. Install mode
# 🧭 Default is the latest stable release binary. `--prerelease` follows the R2
# prerelease channel, and `--main` clones the latest main and compiles it
# locally (requires Rust).
#
# 📌 A `--dev` mode used to install a rolling development build that CI
# republished on every push to main. It was removed with that workflow: a
# second prebuilt channel meant a second set of artifacts to verify, and
# `--main` already covers "give me what is on main right now".
INSTALL_MODE="release"
while [ $# -gt 0 ]; do
    case "$1" in
        --prerelease)
            if [ "$INSTALL_MODE" = "main" ]; then
                echo -e "${RED}--prerelease and --main are mutually exclusive.${NC}"
                exit 1
            fi
            INSTALL_MODE="prerelease"
            ;;
        --main)
            if [ "$INSTALL_MODE" = "prerelease" ]; then
                echo -e "${RED}--prerelease and --main are mutually exclusive.${NC}"
                exit 1
            fi
            INSTALL_MODE="main"
            ;;
        -h|--help)
            echo "Usage: $0 [--prerelease | --main]"
            echo "  (default)  Install the latest stable release binary."
            echo "  --prerelease"
            echo "             Install the latest alpha, beta, or release candidate."
            echo "  --main     Clone main and compile it locally (requires Rust 1.100+)."
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            echo "Usage: $0 [--prerelease | --main]"
            exit 1
            ;;
    esac
    shift
done

echo -e "${GREEN}🦀 Pingclair Installer for Ubuntu / Debian / Fedora (${INSTALL_MODE} mode)${NC}"

# 1. Check Root
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}Please run as root (sudo bash install.sh)${NC}"
  exit 1
fi

# 🧹 Every download, checksum file, archive, and checkout lives in one private
# directory that this script deletes on every exit path. Writing to a fixed
# `/tmp/pingclair.tar.gz` as root is a symlink trap: another local account can
# create that name first and make the root-owned installer overwrite a file it
# does not own. `mktemp -d` picks a name nobody can predict, and mode 0700
# keeps the directory private even if the parent is world-writable.
INSTALL_WORKSPACE="$(mktemp -d /tmp/pingclair-install.XXXXXXXX)"
# 🧹 The path is absolute, so the trap still removes the right directory after
# the script changes into a clone or back to `/`. It covers failures, Ctrl-C,
# and SIGTERM, not just the happy path.
cleanup_workspace() {
    rm -rf -- "$INSTALL_WORKSPACE"
}
trap cleanup_workspace EXIT
trap 'exit 130' INT HUP TERM
chmod 0700 "$INSTALL_WORKSPACE"

# 2. Dependencies
# 🧭 Ubuntu/Debian is the first-class base, so apt is detected first; dnf is
# kept for Fedora. `libssl-dev` covers Ubuntu/Debian, while `libcap` on
# Fedora is what provides `setcap`.
echo "Installing runtime dependencies..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq openssl ca-certificates curl jq libcap2-bin libssl-dev
else
    dnf install -y openssl ca-certificates curl jq libcap
fi

# 🔨 `--main` compiles BoringSSL from source, so it needs the same build
# packages the CI uses: cmake + a C++ compiler for BoringSSL, clang for
# bindgen, and git for boring-sys's vendored patch step.
if [ "$INSTALL_MODE" = "main" ]; then
    echo "Installing build dependencies..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get install -y -qq cmake g++ perl pkg-config clang libclang-dev git
    else
        dnf install -y cmake gcc-c++ perl-interpreter pkgconf-pkg-config clang clang-devel git
    fi
fi

# 3. Detect Architecture
ARCH=$(uname -m)
case $ARCH in
    x86_64)
        ASSET_KEY="x86_64"
        TARGET_TRIPLE="x86_64-unknown-linux-gnu"
        ;;
    aarch64)
        ASSET_KEY="aarch64"
        TARGET_TRIPLE="aarch64-unknown-linux-gnu"
        ;;
    riscv64)
        ASSET_KEY="riscv64"
        TARGET_TRIPLE="riscv64gc-unknown-linux-gnu"
        ;;
    *)
        echo -e "${RED}Unsupported architecture: $ARCH${NC}"
        exit 1
        ;;
esac
echo "Detected architecture: $ARCH ($TARGET_TRIPLE)"

# 4. Download or build the binary
REPO="dorianverlaine/pingclair"

if [ "$INSTALL_MODE" = "main" ]; then
    # 🧭 Local build of the latest main; `--locked` pins the resolved
    # versions the tests ran against.
    if ! command -v cargo >/dev/null 2>&1; then
        echo -e "${RED}Error: --main builds from source and requires Rust 1.100 or newer.${NC}"
        echo "Install Rust first (https://rustup.rs), or install a released binary"
        echo "by running this script with no flag."
        exit 1
    fi
    # 🎯 The required minor is named once. It used to be written twice — `-lt 97`
    # in the test and `1.99` in the message — so the check passed a toolchain the
    # message promised to reject, and the build then failed deep inside
    # BoringSSL with nothing pointing back here.
    REQUIRED_RUST_MAJOR=1
    REQUIRED_RUST_MINOR=100
    RUST_VERSION=$(cargo --version | sed -n 's/^cargo \([0-9]*\)\.\([0-9]*\).*/\1.\2/p')
    RUST_MAJOR=${RUST_VERSION%%.*}
    RUST_MINOR=${RUST_VERSION#*.}
    RUST_MINOR=${RUST_MINOR%%.*}
    if [ "${RUST_MAJOR:-0}" -lt "${REQUIRED_RUST_MAJOR}" ] || \
       { [ "${RUST_MAJOR:-0}" -eq "${REQUIRED_RUST_MAJOR}" ] && [ "${RUST_MINOR:-0}" -lt "${REQUIRED_RUST_MINOR}" ]; }; then
        echo -e "${RED}Error: --main requires Rust ${REQUIRED_RUST_MAJOR}.${REQUIRED_RUST_MINOR} or newer (found ${RUST_VERSION:-unknown}).${NC}"
        exit 1
    fi
    echo "Cloning latest main from $REPO..."
    # 🧹 The checkout sits inside the private workspace, so the clone and its
    # target directory are removed by the same EXIT trap as every download.
    BUILD_DIR="$INSTALL_WORKSPACE/src"
    git clone --depth 1 "https://github.com/$REPO.git" "$BUILD_DIR"
    cd "$BUILD_DIR"
    echo "Building the release binary (this takes a while)..."
    cargo build --release --locked
    # 🚚 One fixed binary goes to /usr/local/bin with an explicit mode; the
    # path comes from cargo because CARGO_TARGET_DIR can move it.
    install -m 0755 "$(release_binary)" /usr/local/bin/pingclair
else
    # 🧊 releases.pingclair.com first. Its channel document names the tag, every
    # asset, and the sha256 of each one, and the host has no egress fee and a CDN
    # in front of it — which matters most to users far from GitHub. Stable and
    # prerelease channels are separate, so an alpha can never move `latest`.
    # GitHub stays the fallback and remains where releases are created.
    RELEASES_BASE_URL="${PINGCLAIR_RELEASES_BASE_URL:-https://releases.pingclair.com/pingclair}"
    RELEASE_CHANNEL="latest"
    if [ "$INSTALL_MODE" = "prerelease" ]; then
        RELEASE_CHANNEL="prerelease"
    fi
    LEGACY_TAR_NAME="pingclair-linux-$ASSET_KEY.tar.gz"
    LEGACY_SUM_NAME="SHA256SUMS-$ASSET_KEY.txt"
    TAR_NAME=""
    SUM_NAME=""
    RELEASE_SOURCE=""
    EXPECTED_SHA256=""
    LATEST_TAG=""
    LATEST_RELEASE_URL=""
    LATEST_SUM_URL=""
    LATEST_PEM_URL=""
    LATEST_SIG_URL=""

    CHANNEL_DOCUMENT=$(curl -fsSL --max-time 20 "$RELEASES_BASE_URL/channels/$RELEASE_CHANNEL" 2>/dev/null || true)
    if [ -n "$CHANNEL_DOCUMENT" ]; then
        LATEST_TAG=$(printf '%s' "$CHANNEL_DOCUMENT" | jq -r ".tag_name // empty" 2>/dev/null || true)
        VER_LABEL="${LATEST_TAG#v}"
        NEW_TAR_NAME="pingclair-${VER_LABEL}-${TARGET_TRIPLE}.tar.gz"
        NEW_SUM_NAME="pingclair-${VER_LABEL}-checksums.txt"
        for candidate in "$NEW_TAR_NAME" "$LEGACY_TAR_NAME"; do
            cand_url=$(printf '%s' "$CHANNEL_DOCUMENT" | jq -r ".assets[] | select(.name == \"$candidate\") | .browser_download_url" 2>/dev/null | head -n 1)
            cand_sum=$(printf '%s' "$CHANNEL_DOCUMENT" | jq -r ".assets[] | select(.name == \"$candidate\") | .digest" 2>/dev/null | head -n 1 | sed 's/^sha256://')
            if [ -n "$cand_url" ] && [ "$cand_url" != "null" ] \
                && [ -n "$cand_sum" ] && [ "$cand_sum" != "null" ]; then
                TAR_NAME="$candidate"
                LATEST_RELEASE_URL="$cand_url"
                EXPECTED_SHA256="$cand_sum"
                if [ "$candidate" = "$NEW_TAR_NAME" ]; then
                    SUM_NAME="$NEW_SUM_NAME"
                else
                    SUM_NAME="$LEGACY_SUM_NAME"
                fi
                LATEST_PEM_URL=$(printf '%s' "$CHANNEL_DOCUMENT" | jq -r ".assets[] | select(.name == \"${TAR_NAME}.pem\") | .browser_download_url" 2>/dev/null | head -n 1)
                LATEST_SIG_URL=$(printf '%s' "$CHANNEL_DOCUMENT" | jq -r ".assets[] | select(.name == \"${TAR_NAME}.sig\") | .browser_download_url" 2>/dev/null | head -n 1)
                RELEASE_SOURCE="releases.pingclair.com"
                break
            fi
        done
    fi

    if [ -z "$RELEASE_SOURCE" ]; then
        echo -e "${YELLOW}releases.pingclair.com did not answer with the $RELEASE_CHANNEL channel; falling back to GitHub.${NC}"
        echo "Fetching latest $INSTALL_MODE release from $REPO..."

        # 🧭 One fetch, not three: the release document names the tag and carries
        # every asset URL, and asking the API again for each of them invites the
        # anonymous rate limit to answer differently halfway through.
        #
        # 🧮 The tag is chosen by version, never by `published_at`: rebuilding
        # an older alpha or patching an older stable line publishes a release
        # after a higher one, and the newest publication is not the newest
        # version. The sort key below is the same rule as `version_key` in
        # `scripts/release/versions.py`; this installer runs without the
        # repository beside it, so the grammar is written twice and a change to
        # one copy belongs in the other.
        WANT_PRERELEASE=false
        if [ "$INSTALL_MODE" = "prerelease" ]; then
            WANT_PRERELEASE=true
        fi
        # 🧭 A failed fetch leaves an empty document, which reaches the refusal
        # below with a message instead of aborting `set -e` with nothing to read.
        LATEST_RELEASES=$(curl --connect-timeout 10 --max-time 30 -s "https://api.github.com/repos/$REPO/releases?per_page=100" || true)
        LATEST_RELEASE=$(printf '%s' "$LATEST_RELEASES" | jq -c --argjson prerelease "$WANT_PRERELEASE" '
            def release_key:
                capture("^(?<major>0|[1-9][0-9]*)\\.(?<minor>0|[1-9][0-9]*)\\.(?<patch>0|[1-9][0-9]*)(?:-(?<channel>alpha|beta|rc)\\.(?<number>[0-9]+)(?:\\.(?<hotfix>[0-9]+))?)?$")
                | [
                    (.major | tonumber),
                    (.minor | tonumber),
                    (.patch | tonumber),
                    ({"alpha": 0, "beta": 1, "rc": 2, "": 3}[.channel // ""]),
                    ([(.number // "") | select(. != "") | tonumber]),
                    ([(.hotfix // "") | select(. != "") | tonumber])
                  ];
            [ .[]
              | select(.draft == false)
              | select(if $prerelease then .prerelease else (.prerelease == false) end)
              | select(.tag_name | startswith("v"))
              | . + { key: (.tag_name | ltrimstr("v") | release_key) }
            ]
            | sort_by(.key)
            | last // {}
        ' 2>/dev/null || printf '{}')
        LATEST_TAG=$(printf '%s' "$LATEST_RELEASE" | jq -r ".tag_name // empty")
        VER_LABEL="${LATEST_TAG#v}"
        NEW_TAR_NAME="pingclair-${VER_LABEL}-${TARGET_TRIPLE}.tar.gz"
        NEW_SUM_NAME="pingclair-${VER_LABEL}-checksums.txt"
        for candidate in "$NEW_TAR_NAME" "$LEGACY_TAR_NAME"; do
            cand_url=$(printf '%s' "$LATEST_RELEASE" | jq -r ".assets[] | select(.name == \"$candidate\") | .browser_download_url" 2>/dev/null | head -n 1)
            if [ -n "$cand_url" ] && [ "$cand_url" != "null" ]; then
                TAR_NAME="$candidate"
                LATEST_RELEASE_URL="$cand_url"
                if [ "$candidate" = "$NEW_TAR_NAME" ]; then
                    SUM_NAME="$NEW_SUM_NAME"
                else
                    SUM_NAME="$LEGACY_SUM_NAME"
                fi
                LATEST_SUM_URL=$(printf '%s' "$LATEST_RELEASE" | jq -r ".assets[] | select(.name == \"$SUM_NAME\") | .browser_download_url" 2>/dev/null | head -n 1)
                LATEST_PEM_URL=$(printf '%s' "$LATEST_RELEASE" | jq -r ".assets[] | select(.name == \"${TAR_NAME}.pem\") | .browser_download_url" 2>/dev/null | head -n 1)
                LATEST_SIG_URL=$(printf '%s' "$LATEST_RELEASE" | jq -r ".assets[] | select(.name == \"${TAR_NAME}.sig\") | .browser_download_url" 2>/dev/null | head -n 1)
                RELEASE_SOURCE="github.com"
                break
            fi
        done
    fi

    # 🚧 Until the first stable release exists, the newest release can still
    # be a prerelease (an rc, beta or alpha). Say so at install time: the tag
    # is the only thing that distinguishes it from a stable release once the
    # binary is on the box.
    case "$LATEST_TAG" in
        *-*) echo -e "${YELLOW}Installing $LATEST_TAG — a prerelease, not a stable release.${NC}" ;;
        ?*)  echo "Installing $LATEST_TAG..." ;;
    esac

    if [ -z "$RELEASE_SOURCE" ]; then
        echo -e "${YELLOW}No binary found for $ARCH in the $INSTALL_MODE release channel.${NC}"
        # 🚫 The old fallback ran `cargo build --release` in whatever directory
        # the caller launched this root script from, which made the working
        # directory an input to a root-owned build and published the result to
        # /usr/local/bin. A checkout in the caller's directory does not have to
        # be ours. Refuse instead, and send the operator to `--main`, which
        # clones a known revision into the private workspace and builds with
        # `--locked`.
        echo -e "${RED}Error: refusing to build in the caller's working directory.${NC}"
        echo "Re-run as 'sudo bash install.sh --main' to clone and build the latest"
        echo "main with the pinned lockfile, or install a released binary."
        exit 1
    fi

    echo "Downloading $LATEST_RELEASE_URL (from $RELEASE_SOURCE)..."
    DOWNLOAD_ARCHIVE="$INSTALL_WORKSPACE/$TAR_NAME"
    curl --connect-timeout 10 --max-time 300 -L -o "$DOWNLOAD_ARCHIVE" "$LATEST_RELEASE_URL"
    # 🔐 Verify before unpacking anything into /usr/local/bin: this runs as
    # root from a piped script, so a truncated or substituted download must
    # stop here. The channel document carries one digest per asset; a
    # release with no verifiable digest is refused rather than installed
    # unverified.
    if [ "$RELEASE_SOURCE" = "releases.pingclair.com" ]; then
        ACTUAL_SHA256="$(sha256_of "$DOWNLOAD_ARCHIVE")"
        if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
            echo -e "${RED}Error: $TAR_NAME does not match the digest in the release channel.${NC}"
            echo "  expected sha256:$EXPECTED_SHA256"
            echo "  got      sha256:$ACTUAL_SHA256"
            exit 1
        fi
        echo "✅ sha256 matches the release channel document"
    else
        CHECKSUMS_FILE="$INSTALL_WORKSPACE/$SUM_NAME"
        if [ -z "$LATEST_SUM_URL" ] || [ "$LATEST_SUM_URL" == "null" ]; then
            echo -e "${RED}Error: $LATEST_TAG publishes no $SUM_NAME, so the download cannot be verified.${NC}"
            exit 1
        fi
        curl --connect-timeout 10 --max-time 30 -L -o "$CHECKSUMS_FILE" "$LATEST_SUM_URL"
        TARGET_SUM_FILE="$INSTALL_WORKSPACE/target.sha256"
        awk -v name="$TAR_NAME" '$2 == name { print; found = 1 } END { exit !found }' \
            "$CHECKSUMS_FILE" > "$TARGET_SUM_FILE" || {
            echo -e "${RED}Error: $SUM_NAME contains no entry for $TAR_NAME.${NC}"
            exit 1
        }
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "$INSTALL_WORKSPACE" && sha256sum -c "$TARGET_SUM_FILE")
        else
            (cd "$INSTALL_WORKSPACE" && shasum -a 256 -c "$TARGET_SUM_FILE")
        fi
    fi
    # 🔐 Verify Cosign keyless signature/certificate when available and published.
    if command -v cosign >/dev/null 2>&1 \
        && [ -n "$LATEST_PEM_URL" ] && [ "$LATEST_PEM_URL" != "null" ] \
        && [ -n "$LATEST_SIG_URL" ] && [ "$LATEST_SIG_URL" != "null" ]; then
        echo "Verifying Cosign keyless signature for $TAR_NAME..."
        curl --connect-timeout 10 --max-time 30 -fsSL -o "${DOWNLOAD_ARCHIVE}.pem" "$LATEST_PEM_URL"
        curl --connect-timeout 10 --max-time 30 -fsSL -o "${DOWNLOAD_ARCHIVE}.sig" "$LATEST_SIG_URL"
        if ! cosign verify-blob \
            --certificate "${DOWNLOAD_ARCHIVE}.pem" \
            --signature "${DOWNLOAD_ARCHIVE}.sig" \
            --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
            --certificate-identity-regexp "^https://github\.com/dorianverlaine/pingclair/\.github/workflows/release\.yml@refs/tags/v" \
            "$DOWNLOAD_ARCHIVE"; then
            echo -e "${RED}Error: Cosign signature verification failed for $TAR_NAME.${NC}"
            exit 1
        fi
        echo "✅ Cosign signature verified"
    fi
    # 🔐 Verify GitHub OIDC build provenance when `gh` is available. Fail closed
    # on any verification failure, and allow operators on hardened hosts to
    # require `gh` with `PINGCLAIR_REQUIRE_ATTESTATION=1`.
    if command -v gh >/dev/null 2>&1; then
        echo "Verifying GitHub build provenance attestation for $TAR_NAME..."
        if ! gh attestation verify "$DOWNLOAD_ARCHIVE" \
            --repo "dorianverlaine/pingclair" \
            --signer-workflow "dorianverlaine/pingclair/.github/workflows/release.yml"; then
            echo -e "${RED}Error: build provenance attestation verification failed for $TAR_NAME.${NC}"
            exit 1
        fi
        echo "✅ GitHub build provenance attestation verified"
    elif [ "${PINGCLAIR_REQUIRE_ATTESTATION:-0}" = "1" ]; then
        echo -e "${RED}Error: PINGCLAIR_REQUIRE_ATTESTATION=1 requires GitHub CLI (gh) to verify provenance.${NC}"
        exit 1
    else
        echo -e "${YELLOW}Warning: GitHub CLI (gh) is not installed; skipping build provenance attestation check (only SHA-256 was verified). Set PINGCLAIR_REQUIRE_ATTESTATION=1 once gh is installed.${NC}"
    fi
    # 🧪 Extraction happens under the workspace, never over /usr/local/bin:
    # the archive is verified, but unpacking it into a root-owned system
    # directory would let whatever it contains land there before this script
    # has looked at it.
    EXTRACT_DIR="$INSTALL_WORKSPACE/extract"
    mkdir -p "$EXTRACT_DIR"
    tar_help="$(tar --help 2>/dev/null || true)"
    if printf '%s\n' "$tar_help" | grep -q -- '--no-same-owner' \
        && printf '%s\n' "$tar_help" | grep -q -- '--no-same-permissions'; then
        tar --no-same-owner --no-same-permissions -xzf "$DOWNLOAD_ARCHIVE" -C "$EXTRACT_DIR"
    else
        # 🌍 A tar without those GNU flags (BSD tar, BusyBox) must not make the
        # installer inherit an archive's ownership or permission bits. Writing
        # the one verified member to stdout applies neither, and `pingclair` is
        # the only member this installer reads.
        tar -xOzf "$DOWNLOAD_ARCHIVE" pingclair > "$EXTRACT_DIR/pingclair"
    fi
    EXTRACTED_BINARY="$EXTRACT_DIR/pingclair"
    if [ ! -f "$EXTRACTED_BINARY" ] || [ -L "$EXTRACTED_BINARY" ]; then
        echo -e "${RED}Error: the verified archive does not contain a regular pingclair binary.${NC}"
        exit 1
    fi
    # 🚚 One fixed subpath, copied with an explicit mode rather than inheriting
    # the archive's; the trap removes the workspace after the install step.
    install -m 0755 "$EXTRACTED_BINARY" /usr/local/bin/pingclair
fi

# 🧹 The rest of this script writes absolute paths, and it runs as root. Ending
# up anywhere a caller chose (or a build left behind) is how a relative path
# becomes trusted input, so every step from here starts at `/`.
cd /

# 5. Setup User
if ! id "pingclair" &>/dev/null; then
    echo "Creating system user 'pingclair'..."
    # 🏠 A home the machine actually has. `useradd -r` records `/home/pingclair`
    # and creates nothing, so anything that resolves a store from `$HOME` — a
    # manual `sudo -u pingclair pingclair …`, most of all — was pointed at a
    # directory that does not exist. `/var/lib/pingclair` is the directory this
    # installer already owns for the service, so the account's home is that.
    # 📌 `-m` is deliberately absent: the next steps create the directory with
    # the ownership it needs, and a service account does not want `/etc/skel`.
    useradd -r -d /var/lib/pingclair -s /bin/false pingclair
else
    # 🔁 Upgrades: point an existing account at the same directory, which also
    # fixes installs made when the home field named a path that never existed.
    # Without `-m`, so no files move and nothing is copied over the store.
    current_home="$(getent passwd pingclair | cut -d: -f6)"
    if [ "$current_home" != "/var/lib/pingclair" ]; then
        echo "Pointing the 'pingclair' user's home at /var/lib/pingclair..."
        # 🔁 `usermod` refuses to touch an account that has running processes,
        # and on an upgrade the service *is* one of them:
        #   usermod: user pingclair is currently used by process 2954
        # So the service stops here and the restart at the end of this script
        # brings it back — the same outage an upgrade already has.
        systemctl stop pingclair.socket pingclair.service >/dev/null 2>&1 || true
        usermod -d /var/lib/pingclair pingclair
    fi
fi

# 6. Capabilities (Bind Port 80/443)
echo "Setting capabilities..."
setcap cap_net_bind_service=+ep /usr/local/bin/pingclair

# 7. Directory Structure & Assets
echo "Configuring directories and assets..."
mkdir -p /etc/Pingclair
mkdir -p /var/lib/pingclair/html
mkdir -p /var/log/pingclair
# 🔐 The certificate store, at the path the binary resolves for the service
# account: `$XDG_DATA_HOME/pingclair`, then `$HOME/.local/share/pingclair`. The
# account's home is `/var/lib/pingclair`, so the unit needs no environment
# variable to name it and `pingclair environ`, the documentation and an operator
# all agree on one path.
store_dir="/var/lib/pingclair/.local/share/pingclair"
# 🔐 Refuse symlinks along the certificate store path before creating or
# migrating into it as root: `/var/lib/pingclair` is writable by the service
# account.
for path in /var/lib/pingclair /var/lib/pingclair/.local /var/lib/pingclair/.local/share "$store_dir"; do
    if [ -L "$path" ]; then
        echo -e "${RED}Error: refusing to follow symlink at $path.${NC}"
        exit 1
    fi
done
mkdir -p "$store_dir"

# 🚚 Installs made before this path was chosen keep their certificates: the
# store holds the ACME account key and every issued certificate, and re-issuing
# them runs into the certificate authority's rate limits, so the old directory
# is copied, verified, and only then removed.
previous_store="/var/lib/pingclair/certs"
if [ -L "$previous_store" ]; then
    echo -e "${RED}Error: refusing to migrate symlink at $previous_store.${NC}"
    exit 1
elif [ -d "$previous_store" ] && [ -n "$(ls -A "$previous_store" 2>/dev/null)" ]; then
    if [ -n "$(find "$previous_store" -type l -print -quit 2>/dev/null)" ]; then
        echo -e "${RED}Error: refusing to migrate $previous_store because it contains symlinks.${NC}"
        echo "Inspect $previous_store and move valid certificate files to $store_dir by hand."
        exit 1
    fi
    echo "Moving the certificate store to $store_dir..."
    cp -PRp "$previous_store/." "$store_dir/"
    if diff --help 2>/dev/null | grep -q -- '--no-dereference'; then
        diff_cmd=(diff -r --no-dereference)
    else
        diff_cmd=(diff -r)
    fi
    if "${diff_cmd[@]}" "$previous_store" "$store_dir" >/dev/null 2>&1; then
        rm -rf "$previous_store"
        echo "✅ Certificates moved; the old directory is gone."
    else
        echo -e "${RED}Error: the copy into $store_dir does not match $previous_store, so nothing was removed.${NC}"
        echo "Compare the two directories and remove $previous_store by hand once you are satisfied."
        exit 1
    fi
elif [ -d "$previous_store" ]; then
    # ␀ The old path exists and is empty: it is the directory the previous
    # installer created, and nothing was ever written to it.
    rmdir "$previous_store" 2>/dev/null || true
fi

# Download/Install Premium Assets
BASE_RAW_URL="https://raw.githubusercontent.com/$REPO/main"

echo "Fetching default landing page..."
curl --connect-timeout 10 --max-time 30 -s -L -o /var/lib/pingclair/html/index.html "$BASE_RAW_URL/examples/public/index.html" || {
    echo "Fallback: Creating minimal landing page..."
    echo "<h1>Pingclair is Running!</h1>" > /var/lib/pingclair/html/index.html
}

echo "Fetching example configuration..."
curl --connect-timeout 10 --max-time 30 -s -L -o /etc/Pingclair/Pingclairfile.example "$BASE_RAW_URL/examples/Pingclairfile.example"

# Default Config if missing
if [ ! -f /etc/Pingclair/Pingclairfile ]; then
    echo "Creating default Pingclairfile..."
    cat > /etc/Pingclair/Pingclairfile <<EOF
# 🦀 Pingclair default configuration file
# Management commands: pc service <start|stop|reload|status>

:80 {
    # Welcome page
    file_server /var/lib/pingclair/html
}
EOF
fi

chown -hR pingclair:pingclair /var/lib/pingclair
chown -hR pingclair:pingclair /var/log/pingclair
chown -hR pingclair:pingclair /etc/Pingclair

# 8. Systemd
echo "Installing Systemd service..."
# 🚫 The unit is embedded rather than copied from `scripts/pingclair.service`.
# A `cp scripts/...` here would read the caller's working directory: this
# script runs as root from `curl | bash`, and whatever checkout happens to be
# in that directory is not ours to trust. One embedded path also means an
# install never depends on where the script was started from.
# 🧭 This is a byte-for-byte copy of `scripts/pingclair.service`, reached
# when the script runs without the repository beside it (the `curl | bash`
# path). It used to be a *reduced* copy, and the two drifted: this one kept
# `Restart=always` without `RestartPreventExitStatus=1`, so a configuration
# the server refuses at startup was retried every five seconds instead of
# leaving the unit failed and visible. `just repo-lint` compares this block
# with the repository copy and fails when they differ, so edit one and the
# gate asks for the other.
# 🚫 The quoting around `EOF` is load-bearing: unquoted, the shell runs the
# binary while writing this section and expands whatever it prints into the
# unit file — 25 lines of `--help` output, once, until it was quoted.
cat > /etc/systemd/system/pingclair.socket <<'EOF'
[Unit]
Description=Pingclair HTTP, HTTPS, and HTTP/3 Listening Sockets
Documentation=https://pingclair.com/start/service/

[Socket]
# 🔌 Keep listening sockets open across `systemctl restart pingclair` so new
# TCP connections queue in the kernel backlog and UDP/QUIC packets wait in the
# socket buffer instead of being refused during changeover (#294).
#
# 🚫 Do NOT add `PartOf=pingclair.service`: that would restart this socket unit
# whenever `pingclair.service` restarts and reopen the connection-refused gap.
ListenStream=80
ListenStream=443
ListenDatagram=443
FileDescriptorName=pingclair
Backlog=65535
NoDelay=true

[Install]
WantedBy=sockets.target
EOF

cat > /etc/systemd/system/pingclair.service <<'EOF'
[Unit]
Description=Pingclair High-Performance Web Server
Documentation=https://pingclair.com/start/service/
After=network-online.target pingclair.socket
Wants=network-online.target pingclair.socket

[Service]
# 📣 `notify` rather than `simple`: with `simple`, systemd considers the unit
# started the instant the process is forked, so anything ordered `After=` races
# against the listeners actually being bound. Pingclair sends READY=1 only after
# every listener has been added, so `systemctl start` blocks until the proxy can
# really answer — and STOPPING=1 on shutdown, so `systemctl stop` knows the
# drain has begun rather than guessing from the process still being alive.
Type=notify
NotifyAccess=main
User=pingclair
Group=pingclair
# 🔌 Private runtime directory holding the synchronous reload control socket.
RuntimeDirectory=pingclair
RuntimeDirectoryMode=0700
# Allow binding ports < 1024
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# Paths
Environment="RUST_LOG=info"
# 🔐 No `PINGCLAIR_TLS_STORE` here on purpose. The service account's home is
# `/var/lib/pingclair`, so the binary resolves its store to
# `/var/lib/pingclair/.local/share/pingclair` — the directory the installer
# creates and migrates certificates into, the one the documentation names, and
# the one `pingclair environ` prints. Naming a different path here would be a
# second answer to a question that already has one.
# 🚫 Deliberately no `ExecStartPre=/usr/local/bin/pingclair validate …` here.
# It looks like the safe place for the check and it is the trap: systemd applies
# `RestartPreventExitStatus=` to the main process, not to a failing pre-command,
# so a configuration the compiler refuses was retried every five seconds instead
# of leaving the unit failed. The server compiles the file itself before it binds
# anything, and exits 1 when it refuses it — the exit code the restart policy
# below was written for. Measured on Ubuntu 24.04 (systemd 255): pre-command
# failure, `NRestarts` climbing with `is-active=activating`; server exit 1,
# `is-active=failed` with `NRestarts=0`.
ExecStart=/usr/local/bin/pingclair run /etc/Pingclair/Pingclairfile
# 🔔 Synchronous service reload over `/run/pingclair/control.sock` (`0600`).
# Unlike async `kill -USR1`, `apply-reload` waits for the server's verdict
# (applied, rejected, failed, or ignored) and exits non-zero whenever the
# reloaded configuration did not take effect (#349). Direct `SIGUSR1` continues
# to run the same reload path, and `SIGHUP` stays ignored.
ExecReload=/usr/local/bin/pingclair service apply-reload
# 🔌 Socket activation (`LISTEN_FDS`): weak `Wants=` keeps the service usable
# without `pingclair.socket` (falling back to normal binds). With the socket
# unit active, `systemctl restart pingclair` hands the open TCP and UDP sockets
# straight to the replacement process with zero refused connections (#294).
Sockets=pingclair.socket
# ⏱️ No `ExecStop=` and no `TimeoutStopSec=` on purpose. `systemctl stop` and
# `systemctl restart` send SIGTERM at once; the server stops accepting right
# away, lets running requests finish for at most `grace_period` (default 30 s),
# and exits as soon as they are done. With `pingclair.socket` active, new
# connections wait in the kernel backlog until the replacement process serves
# them instead of being refused; without it, a restart briefly refuses new
# connections until the new process binds. `systemctl reload` applies a new
# Pingclairfile in place with no changeover at all. systemd's own 90-second
# stop timeout stays as the backstop for a stop that hangs; a `grace_period`
# longer than that needs `TimeoutStopSec=` raised in a drop-in.
WorkingDirectory=/var/lib/pingclair

# Restart Policy
# 🛡️ Exit code 1 means failed startup (bad config, missing cert files, ...).
# Do not restart automatically in that case — the process will only fail
# again; an operator must fix the configuration first. Note that while
# `pingclair.socket` remains active, incoming traffic on 80/443 can still
# socket-activate the service until systemd's `StartLimitBurst=` trips; use
# `pc service stop` (or `systemctl stop pingclair.socket pingclair.service`)
# to keep a broken unit stopped.
Restart=on-failure
RestartPreventExitStatus=1
RestartSec=5s

# Performance
LimitNOFILE=1048576
LimitNPROC=512

# Hardening
ProtectSystem=full
# 🏠 Configuration, logs, the web root, and the certificate store all live
# under /etc and /var, so the service has no reason to see /home or /root.
ProtectHome=true
PrivateTmp=true
# 🧰 A network server needs sockets, not raw devices, writable kernel
# tunables, or the cgroup tree; the private /dev keeps /dev/urandom usable.
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true
# 🌐 QUIC's UDP sockets and the admin API's loopback listener use
# AF_INET/AF_INET6. AF_UNIX stays because systemd's readiness notification
# and Unix-socket upstreams use it; dropping it turns `Type=notify` into a
# start timeout rather than a visible failure.
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# 🔐 Files the server creates — account keys, certificates, logs — stay
# private to the service account unless an operator widens them on purpose.
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# 9. Create Symlink pc
echo "Creating 'pc' symlink..."
ln -sf /usr/local/bin/pingclair /usr/local/bin/pc

systemctl daemon-reload
systemctl enable pingclair.socket pingclair.service
# First-time upgrade from direct-bind installs: stop the old service so it
# releases ports 80/443 before `pingclair.socket` binds them. Subsequent
# upgrades keep `pingclair.socket` active for zero-drop restarts.
if ! systemctl is-active --quiet pingclair.socket && systemctl is-active --quiet pingclair.service; then
    systemctl stop pingclair.service || true
fi
systemctl start pingclair.socket || true
systemctl restart pingclair

echo -e "${GREEN}✅ Installation Complete!${NC}"
echo -e "Use ${YELLOW}pc service status${NC} to check the service."
echo -e "Config: ${YELLOW}/etc/Pingclair/Pingclairfile${NC}"
