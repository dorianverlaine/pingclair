# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

"""Tests for the release-version rules in versions.py."""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import versions


class ValidationTests(unittest.TestCase):
    def test_accepts_every_channel(self) -> None:
        for version in (
            "0.2.0",
            "1.12.3",
            "0.3.0-alpha.1",
            "0.3.0-alpha.1.2",
            "0.3.0-beta.4",
            "0.2.0-rc.3",
        ):
            with self.subTest(version=version):
                self.assertTrue(versions.is_valid_release_version(version))

    def test_refuses_malformed_and_dev_versions(self) -> None:
        # 🚫 `0.0.0` is the default branch's placeholder; a tag of it would
        # publish a dev build as a release.
        for version in (
            "0.0.0",
            "v0.2.0",
            "0.2",
            "0.2.0.1",
            "0.2.0-alpha",
            "0.2.0-beta.1.1",
            "0.2.0-rc.1.1",
            "0.2.0-preview.1",
            "01.2.0",
            "0.2.0-rc.3 ",
            "",
        ):
            with self.subTest(version=version):
                self.assertFalse(versions.is_valid_release_version(version))

    def test_prerelease_is_any_suffix(self) -> None:
        self.assertFalse(versions.is_prerelease("0.2.0"))
        self.assertTrue(versions.is_prerelease("0.2.0-rc.3"))
        self.assertTrue(versions.is_prerelease("0.3.0-alpha.1.1"))
        with self.assertRaises(ValueError):
            versions.is_prerelease("0.0.0")


class OrderingTests(unittest.TestCase):
    def test_channels_sort_alpha_beta_rc_stable(self) -> None:
        ordered = [
            "0.2.0-alpha.1",
            "0.2.0-alpha.1.1",
            "0.2.0-alpha.2",
            "0.2.0-beta.1",
            "0.2.0-rc.1",
            "0.2.0-rc.3",
            "0.2.0-rc.10",
            "0.2.0",
            "0.2.1",
            "0.3.0-alpha.1",
            "0.10.0",
        ]
        self.assertEqual(sorted(reversed(ordered), key=versions.version_key), ordered)

    def test_latest_version_skips_unparseable_tags(self) -> None:
        tags = ["v0.1.7\n", "v0.2.0-rc.3\n", "not-a-release\n", "v0.0.0\n", "0.9.0\n"]
        self.assertEqual(versions.latest_version(tags), "0.2.0-rc.3")
        self.assertIsNone(versions.latest_version([]))

    def test_latest_version_is_the_semver_maximum_not_the_last_input(self) -> None:
        # 🔁 A rebuilt prerelease can be published after a higher one, so the
        # order GitHub returns is not release order. `install.sh`'s fallback
        # and the R2 channel pointers apply the same rule: the highest version
        # wins, regardless of where it sits in the list.
        tags = [
            "v0.4.0-rc.1\n",
            "v0.3.0-beta.1\n",
            "v0.4.0-alpha.2\n",
            "v0.4.0-alpha.10\n",
            "v0.3.0\n",
        ]
        self.assertEqual(versions.latest_version(tags), "0.4.0-rc.1")

    def test_latest_version_can_scope_to_one_maintenance_line(self) -> None:
        tags = [
            "v0.2.5\n",
            "v0.2.6\n",
            "v0.20.0\n",
            "v0.3.0-alpha.7\n",
            "v1.0.0\n",
        ]
        self.assertEqual(versions.latest_version(tags, line="0.2"), "0.2.6")
        self.assertEqual(versions.latest_version(tags, line="0.3"), "0.3.0-alpha.7")
        self.assertIsNone(versions.latest_version(tags, line="0.4"))


class CommandLineTests(unittest.TestCase):
    def run_main(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("sys.stderr", io.StringIO()):
            code = versions._main(list(argv))
        return code, out.getvalue()

    def test_github_flags(self) -> None:
        self.assertEqual(
            self.run_main("github-flags", "0.2.0"),
            (0, "prerelease=false\nmake_latest=true\n"),
        )
        self.assertEqual(
            self.run_main("github-flags", "0.3.0-alpha.1"),
            (0, "prerelease=true\nmake_latest=false\n"),
        )
        self.assertEqual(self.run_main("github-flags", "0.0.0"), (1, ""))

    def test_newer(self) -> None:
        self.assertEqual(self.run_main("newer", "0.2.0", "0.2.0-rc.3"), (0, ""))
        self.assertEqual(self.run_main("newer", "0.2.0-rc.3", "0.2.0-rc.3"), (1, ""))
        self.assertEqual(self.run_main("newer", "bogus", "0.2.0"), (2, ""))

    def test_check(self) -> None:
        self.assertEqual(self.run_main("check", "0.2.0-rc.3"), (0, ""))
        self.assertEqual(self.run_main("check", "0.2.0-gamma.1"), (1, ""))

    def test_latest_tag_line_flag(self) -> None:
        with mock.patch("sys.stdin", io.StringIO("v0.2.5\nv0.3.0-alpha.7\n")):
            self.assertEqual(self.run_main("latest-tag", "--line", "0.2"), (0, "0.2.5\n"))
        with mock.patch("sys.stdin", io.StringIO("v0.2.5\nv0.3.0-alpha.7\n")):
            self.assertEqual(self.run_main("latest-tag"), (0, "0.3.0-alpha.7\n"))
        self.assertEqual(self.run_main("latest-tag", "--line", "bogus"), (2, ""))


class CutReleaseScriptTests(unittest.TestCase):
    def test_cut_release_scopes_maintenance_patch_to_its_line(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote.git"
            work = root / "work"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, stdout=subprocess.DEVNULL)
            for key, value in [
                ("user.email", "test@example.com"),
                ("user.name", "Test User"),
            ]:
                subprocess.run(["git", "-C", str(work), "config", key, value], check=True)
            subprocess.run(
                ["git", "-C", str(work), "remote", "add", "origin", str(remote)],
                check=True,
            )

            # 📦 Minimal workspace matching cut-release.sh's preflight checks.
            (work / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["pkg"]\n\n[workspace.package]\nversion = "0.0.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (work / "pkg" / "src").mkdir(parents=True)
            (work / "pkg" / "Cargo.toml").write_text(
                '[package]\nname = "pkg"\nversion.workspace = true\nedition.workspace = true\n',
                encoding="utf-8",
            )
            (work / "pkg" / "src" / "lib.rs").write_text("", encoding="utf-8")
            (work / "CHANGELOG.md").write_text(
                "## [Unreleased]\n\n### Test\n\nMaintenance patch.\n",
                encoding="utf-8",
            )
            (work / "scripts" / "release").mkdir(parents=True)
            shutil.copy2(repo_root / "scripts" / "cut-release.sh", work / "scripts" / "cut-release.sh")
            shutil.copy2(
                repo_root / "scripts" / "release" / "versions.py",
                work / "scripts" / "release" / "versions.py",
            )
            subprocess.run(["cargo", "generate-lockfile", "--manifest-path", str(work / "Cargo.toml")], check=True, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", str(work), "add", "."], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Tag newer minor on main.
            subprocess.run(["git", "-C", str(work), "tag", "v0.3.0-alpha.7"], check=True)
            subprocess.run(["git", "-C", str(work), "push", "origin", "v0.3.0-alpha.7"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Create release/0.2 with v0.2.5 already tagged.
            subprocess.run(["git", "-C", str(work), "checkout", "-b", "release/0.2"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "release/0.2"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", str(work), "tag", "v0.2.5"], check=True)
            subprocess.run(["git", "-C", str(work), "push", "origin", "v0.2.5"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # 0.2.5 must be refused as not newer than v0.2.5.
            refused = subprocess.run(
                ["bash", "scripts/cut-release.sh", "0.2.5", "--base", "release/0.2"],
                cwd=work,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertNotEqual(refused.returncode, 0)

            # 0.2.6 must succeed even though v0.3.0-alpha.7 exists on main.
            accepted = subprocess.run(
                ["bash", "scripts/cut-release.sh", "0.2.6", "--base", "release/0.2"],
                cwd=work,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stderr + accepted.stdout)
            tags = subprocess.run(
                ["git", "-C", str(work), "tag", "-l", "v0.2.6"],
                check=True,
                stdout=subprocess.PIPE,
                text=True,
            ).stdout.strip()
            self.assertEqual(tags, "v0.2.6")


if __name__ == "__main__":
    unittest.main()
