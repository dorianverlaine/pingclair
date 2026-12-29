#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

"""Check repository invariants that CI enforces mechanically.

The rules here are the parts of the house contract that a grep can own:
workspace metadata inheritance, workspace-lint opt-in, no crate feature
flags, no forbidden TLS dependencies, and the unit file the installer writes
for the `curl | bash` path agreeing with the one in `scripts/`. A rule that
only lives in prose is a rule that will be forgotten; this script is where
that stops.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_DEPENDENCY_NAMES = ("openssl-sys", "pingora-openssl", "native-tls")
INHERIT_FIELDS = ("version", "edition", "license")
SERVICE_UNIT_PATH = ROOT / "scripts" / "pingclair.service"
SOCKET_UNIT_PATH = ROOT / "scripts" / "pingclair.socket"
INSTALLER_PATH = ROOT / "scripts" / "install.sh"
# 🧷 The installer has to work with no repository beside it, so the unit is
# embedded rather than copied. This marker is what ties the embedded copy to
# the canonical file; the heredoc itself is written with a quoted delimiter so
# the shell cannot expand anything into it.
INSTALLER_UNIT_MARKER = "cat > /etc/systemd/system/pingclair.service <<'EOF'"
INSTALLER_SOCKET_MARKER = "cat > /etc/systemd/system/pingclair.socket <<'EOF'"
INSTALLER_UNIT_TERMINATOR = "EOF"
# 🔑 Lines the installed unit cannot get wrong. `ExecReload` must be the single
# synchronous control client rather than async `kill`, and the restart policy
# decides whether a rejected configuration leaves a failed unit or a restart loop.
CANONICAL_EXEC_RELOAD = "ExecReload=/usr/local/bin/pingclair service apply-reload"
REQUIRED_UNIT_LINES = (
    "RuntimeDirectory=pingclair",
    "RuntimeDirectoryMode=0700",
    CANONICAL_EXEC_RELOAD,
    "Sockets=pingclair.socket",
    "Restart=on-failure",
    "RestartPreventExitStatus=1",
)
REQUIRED_SOCKET_LINES = (
    "ListenStream=80",
    "ListenStream=443",
    "ListenDatagram=443",
    "WantedBy=sockets.target",
)
# 🚫 Directives the installed unit must not carry, each with the failure it
# caused or would cause.
FORBIDDEN_UNIT_LINE_PREFIXES = {
    # 🚫 Async `kill` (`-HUP` or `-USR1`) exits 0 before the server compiles or
    # validates the reloaded file, so `systemctl reload` hides rejections (#349).
    "ExecReload=/bin/kill": (
        "async `kill` exits 0 before the server accepts or rejects the reloaded "
        "configuration (#349)"
    ),
    # 🚫 `ExecStartPre` looks like the safe place to check a configuration, and
    # it is the trap: systemd applies `RestartPreventExitStatus=` to the main
    # process, not to a failing pre-command, so a configuration the compiler
    # refuses was retried every five seconds instead of leaving the unit failed
    # for an operator.
    "ExecStartPre=": (
        "systemd does not apply `RestartPreventExitStatus=` to a failing "
        "pre-command, so the unit restarts a refused configuration forever"
    ),
    # ⏱️ A `restart` refuses connections from the moment the old process stops
    # listening until the new one listens, and systemd starts the new one only
    # after the old one exits. Anything run before the SIGTERM, such as a stop
    # command that sleeps or waits on a drain of its own, lengthens that gap;
    # the server's own SIGTERM handling is the whole stop (#210).
    "ExecStop=": (
        "a stop command runs before SIGTERM and every second it takes is a "
        "second `systemctl restart` refuses connections"
    ),
}

_SECTION_RE = re.compile(r"^\[(?P<name>[^\]]+)\]\s*$", re.MULTILINE)
_FORBIDDEN_RE = re.compile(
    r"^\s*(?P<name>openssl-sys|pingora-openssl|native-tls)\s*=",
    re.MULTILINE,
)


def sections(text: str) -> dict[str, tuple[int, int]]:
    """Map each top-level TOML section name to its character span."""
    result: dict[str, tuple[int, int]] = {}
    matches = list(_SECTION_RE.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        result[match.group("name")] = (match.start(), end)
    return result


def section_body(text: str, name: str) -> str:
    """Return one top-level TOML section including its header line."""
    span = sections(text).get(name)
    return text[span[0] : span[1]] if span else ""


def inherits_field(text: str, field: str) -> bool:
    """Return whether one package field is inherited from the workspace."""
    pattern = re.compile(
        rf"^{re.escape(field)}\.workspace\s*=\s*true"
        rf"|^{re.escape(field)}\s*=\s*\{{workspace\s*=\s*true\s*\}}",
        re.MULTILINE,
    )
    return pattern.search(text) is not None


def manifest_errors(text: str, is_root: bool) -> list[str]:
    """Return house-rule violations for one Cargo manifest."""
    errors: list[str] = []
    if not is_root:
        package = section_body(text, "package")
        for field in INHERIT_FIELDS:
            if not inherits_field(package, field):
                errors.append(f"[package] must inherit {field} from [workspace.package]")
        lints = section_body(text, "lints")
        if "workspace = true" not in lints:
            errors.append("[lints] must opt into workspace = true")
    if "features" in sections(text):
        errors.append("crate feature flags are banned ([features])")
    for match in _FORBIDDEN_RE.finditer(text):
        errors.append(f"forbidden TLS dependency {match.group('name')}")
    return errors


def active_unit_lines(text: str) -> list[str]:
    """Return normalized unit directives, dropping blank and comment lines.

    A comment may name a directive on purpose — the unit explains why
    `ExecStartPre` is absent — so checks read active directives only, and
    spaces around `=` are stripped so formatting cannot smuggle banned values.
    """
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        key, sep, value = stripped.partition("=")
        lines.append(f"{key.strip()}={value.lstrip()}" if sep else stripped)
    return lines


def unit_errors(text: str) -> list[str]:
    """Return the invariants the canonical service unit must keep."""
    lines = active_unit_lines(text)
    errors = [
        f"the service unit must contain `{line}`"
        for line in REQUIRED_UNIT_LINES
        if line not in lines
    ]
    for line in lines:
        for prefix, reason in FORBIDDEN_UNIT_LINE_PREFIXES.items():
            if line.startswith(prefix):
                errors.append(f"the service unit must not carry `{line}…`: {reason}")

    exec_reloads = [line for line in lines if line.partition("=")[0] == "ExecReload"]
    if len(exec_reloads) > 1:
        errors.append(
            "the service unit must declare exactly one `ExecReload=` directive "
            f"(`{CANONICAL_EXEC_RELOAD}`), found {len(exec_reloads)}"
        )
    for line in exec_reloads:
        if line != CANONICAL_EXEC_RELOAD and not any(
            line.startswith(prefix) for prefix in FORBIDDEN_UNIT_LINE_PREFIXES
        ):
            errors.append(
                f"the service unit must not carry extra or non-canonical `{line}`: "
                "reload must run only the synchronous control client (#349)"
            )
    return errors


FORBIDDEN_SOCKET_UNIT_PREFIXES = {
    "PartOf=": "restarts the socket unit alongside the service and breaks zero-drop restarts (#294)",
    "BindsTo=": "stops the socket unit when the service stops and breaks zero-drop restarts (#294)",
    "StopWhenUnneeded=": "stops the socket unit between restarts and breaks zero-drop restarts (#294)",
}


def socket_unit_errors(text: str) -> list[str]:
    """Return the invariants the canonical socket unit must keep."""
    lines = active_unit_lines(text)
    errors = [
        f"the socket unit must contain `{line}`"
        for line in REQUIRED_SOCKET_LINES
        if line not in lines
    ]
    for line in lines:
        for prefix, reason in FORBIDDEN_SOCKET_UNIT_PREFIXES.items():
            if line.startswith(prefix):
                errors.append(f"the socket unit must not carry `{line}`: {reason}")
    return errors


def embedded_block(install_sh: str, marker: str) -> str | None:
    """Return one quoted heredoc embedded in `install.sh`, or None when absent."""
    lines = install_sh.splitlines(keepends=True)
    index_found = next(
        (index for index, line in enumerate(lines) if marker in line),
        None,
    )
    if index_found is None:
        return None
    body: list[str] = []
    for line in lines[index_found + 1 :]:
        if line.rstrip("\n") == INSTALLER_UNIT_TERMINATOR:
            return "".join(body)
        body.append(line)
    return None


def embedded_unit(install_sh: str) -> str | None:
    """Return the unit `install.sh` writes standalone, or None when it is gone.

    The block is read out of the script rather than executed, so this check
    needs no root, no systemd, and no machine to install onto.
    """
    return embedded_block(install_sh, INSTALLER_UNIT_MARKER)


def parity_errors_for(
    canonical: str,
    install_sh: str,
    marker: str,
    label: str,
) -> list[str]:
    """Compare one canonical unit file against its embedded heredoc in `install.sh`."""
    embedded = embedded_block(install_sh, marker)
    if embedded is None:
        return [f"no `{marker}` block: the standalone install path cannot write {label}"]
    if embedded == canonical:
        return []
    expected = canonical.splitlines()
    actual = embedded.splitlines()
    for index in range(max(len(expected), len(actual))):
        wanted = expected[index] if index < len(expected) else "<end of file>"
        found = actual[index] if index < len(actual) else "<end of file>"
        if wanted != found:
            return [
                f"the embedded {label} differs from {label} at "
                f"line {index + 1}: expected {wanted!r}, found {found!r}"
            ]
    return [f"the embedded {label} differs from {label}"]


def unit_parity_errors(canonical: str, install_sh: str) -> list[str]:
    """Return why the standalone install path differs from the repository unit."""
    return parity_errors_for(
        canonical,
        install_sh,
        INSTALLER_UNIT_MARKER,
        "scripts/pingclair.service",
    )


def socket_parity_errors(canonical: str, install_sh: str) -> list[str]:
    """Return why the standalone install path differs from the repository socket unit."""
    return parity_errors_for(
        canonical,
        install_sh,
        INSTALLER_SOCKET_MARKER,
        "scripts/pingclair.socket",
    )


def cargo_manifests() -> list[Path]:
    """Return every handwritten workspace manifest outside the vendored tree."""
    candidates = [ROOT / "Cargo.toml"]
    candidates.extend(ROOT.glob("*/Cargo.toml"))
    return sorted(p for p in candidates if "/vendor/" not in p.as_posix())


def main() -> int:
    failures: dict[str, list[str]] = {}
    root_manifest = ROOT / "Cargo.toml"
    for manifest in cargo_manifests():
        errors = manifest_errors(
            manifest.read_text(encoding="utf-8"),
            manifest == root_manifest,
        )
        if errors:
            failures[str(manifest.relative_to(ROOT))] = errors
    installer_text = INSTALLER_PATH.read_text(encoding="utf-8")
    unit = SERVICE_UNIT_PATH.read_text(encoding="utf-8")
    unit_problems = unit_errors(unit)
    if unit_problems:
        failures[str(SERVICE_UNIT_PATH.relative_to(ROOT))] = unit_problems
    socket_unit = SOCKET_UNIT_PATH.read_text(encoding="utf-8")
    socket_problems = socket_unit_errors(socket_unit)
    if socket_problems:
        failures[str(SOCKET_UNIT_PATH.relative_to(ROOT))] = socket_problems
    parity_problems = unit_parity_errors(unit, installer_text) + socket_parity_errors(
        socket_unit, installer_text
    )
    if parity_problems:
        failures[str(INSTALLER_PATH.relative_to(ROOT))] = parity_problems
    if not failures:
        print("✅ repository invariants hold")
        return 0
    print("❌ repository invariants violated:")
    for path, errors in failures.items():
        print(f"{path}:")
        for error in errors:
            print(f"  - {error}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
