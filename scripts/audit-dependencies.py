#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

"""🛡️ Audit the resolved graph without hiding the vendored registry origin."""

import json
from pathlib import Path
import subprocess
import tempfile
import tomllib


def main():
    root = Path(__file__).resolve().parent.parent
    lock = (root / "Cargo.lock").read_text()
    blocks = lock.split("[[package]]")
    provenance_paths = (
        root / "vendor/pingora-core/UPSTREAM.json",
        root / "vendor/pingora-proxy/UPSTREAM.json",
        root / "vendor/quiche/UPSTREAM.json",
    )
    for provenance_path in provenance_paths:
        provenance = json.loads(provenance_path.read_text())
        found = 0
        for index, block in enumerate(blocks[1:], 1):
            package = tomllib.loads("[[package]]" + block)["package"][0]
            if package["name"] != provenance["name"]:
                continue
            if package["version"] != provenance["version"] or "source" in package:
                raise SystemExit(
                    f"🚫 Audit provenance no longer matches {provenance['name']}"
                )
            # 🧾 Restore only the origin; versions and dependency edges stay locked.
            version = f'version = "{package["version"]}"\n'
            origin = (
                f'source = "{provenance["source"]}"\n'
                f'checksum = "{provenance["checksum"]}"\n'
            )
            blocks[index] = block.replace(version, version + origin, 1)
            found += 1
        if found != 1:
            raise SystemExit(
                f"🚫 Expected exactly one vendored {provenance['name']} package in Cargo.lock"
            )

    # 🛡️ `-D warnings` turns every advisory warning into a failed audit. Without
    # it, cargo-audit prints the warning and exits 0, which makes the warning a
    # risk acceptance nobody wrote down: the build stays green while an
    # unmaintained or unsound dependency is known and ignored. Denying is the
    # honest default; an accepted advisory has to be an explicit `--ignore` in
    # this file, where a reviewer can see it.
    # 📌 Two unmaintained-crate warnings are accepted explicitly and tracked:
    # `chrono` is a direct date/time dependency of the server and a Pingora
    # dependency; `humantime` comes through quiche's `qlog`. Both are warnings,
    # not vulnerabilities, and neither has a maintained drop-in replacement in
    # this dependency tree. Keeping the ignores here means the next audit run
    # still fails on every new advisory.
    accepted = [
        "--ignore",
        "RUSTSEC-2026-0543",  # chrono is unmaintained
        "--ignore",
        "RUSTSEC-2026-0542",  # humantime is unmaintained
    ]
    subprocess.run(["cargo", "audit", "-D", "warnings", *accepted], cwd=root, check=True)
    with tempfile.TemporaryDirectory(prefix="pingclair-audit-") as directory:
        audit_lock = Path(directory) / "Cargo.lock"
        audit_lock.write_text("[[package]]".join(blocks))
        print("🛡️ Auditing vendored registry origins", flush=True)
        # 📡 The first audit refreshed the advisory database. Re-fetching it for
        # the same run adds a second network failure point and no new data.
        subprocess.run(
            [
                "cargo",
                "audit",
                "--no-fetch",
                "-D",
                "warnings",
                *accepted,
                "--file",
                str(audit_lock),
            ],
            cwd=root,
            check=True,
        )


if __name__ == "__main__":
    main()
