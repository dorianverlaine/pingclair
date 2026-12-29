#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Dorian Verlaine

"""Tests for the mechanical repository checks."""

import unittest

from repo_lint import (
    embedded_unit,
    manifest_errors,
    section_body,
    sections,
    socket_parity_errors,
    socket_unit_errors,
    unit_errors,
    unit_parity_errors,
)


class ManifestErrorsTest(unittest.TestCase):
    def test_compliant_member_passes(self):
        text = """\
[package]
name = "x"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
foo = "1"

[lints]
workspace = true
"""
        self.assertEqual(manifest_errors(text, is_root=False), [])

    def test_missing_inheritance_fails(self):
        text = """\
[package]
name = "x"
version = "1.0.0"
edition.workspace = true
license.workspace = true

[lints]
workspace = true
"""
        errors = manifest_errors(text, is_root=False)
        self.assertTrue(any("version" in error for error in errors))

    def test_missing_lint_opt_in_fails(self):
        text = (
            '[package]\nname = "x"\nversion.workspace = true\n'
            "edition.workspace = true\nlicense.workspace = true\n"
        )
        errors = manifest_errors(text, is_root=False)
        self.assertTrue(any("lints" in error for error in errors))

    def test_features_are_banned(self):
        text = (
            '[package]\nname = "x"\nversion.workspace = true\n'
            "edition.workspace = true\nlicense.workspace = true\n\n"
            "[features]\ndefault = []\n"
        )
        errors = manifest_errors(text, is_root=False)
        self.assertTrue(any("features" in error for error in errors))

    def test_forbidden_tls_dependency_fails(self):
        text = (
            '[package]\nname = "x"\nversion.workspace = true\n'
            "edition.workspace = true\nlicense.workspace = true\n\n"
            "[dependencies]\nopenssl-sys = \"0.9\"\n"
        )
        errors = manifest_errors(text, is_root=False)
        self.assertTrue(any("openssl-sys" in error for error in errors))

    def test_root_manifest_only_checks_its_own_rules(self):
        text = '[workspace]\nmembers = ["a"]\n'
        self.assertEqual(manifest_errors(text, is_root=True), [])


class SectionHelpersTest(unittest.TestCase):
    def test_sections_and_body(self):
        text = "[a]\nx = 1\n\n[b]\ny = 2\n"
        self.assertEqual(sections(text), {"a": (0, 11), "b": (11, len(text))})
        self.assertIn("x = 1", section_body(text, "a"))
        self.assertIn("y = 2", section_body(text, "b"))
        self.assertEqual(section_body(text, "missing"), "")


class ServiceUnitTest(unittest.TestCase):
    """🧪 The unit file is a deployment contract the CLI cannot enforce."""

    CANONICAL = (
        "[Service]\n"
        "RuntimeDirectory=pingclair\n"
        "RuntimeDirectoryMode=0700\n"
        "ExecReload=/usr/local/bin/pingclair service apply-reload\n"
        "Sockets=pingclair.socket\n"
        "Restart=on-failure\n"
        "RestartPreventExitStatus=1\n"
    )

    CANONICAL_SOCKET = (
        "[Socket]\n"
        "ListenStream=80\n"
        "ListenStream=443\n"
        "ListenDatagram=443\n"
        "[Install]\n"
        "WantedBy=sockets.target\n"
    )

    def install_script(self, unit: str) -> str:
        return (
            "if [ -f scripts/pingclair.service ]; then\n"
            "    cp scripts/pingclair.service /etc/systemd/system/\n"
            "else\n"
            "    cat > /etc/systemd/system/pingclair.service <<'EOF'\n"
            f"{unit}"
            "EOF\n"
            "fi\n"
        )

    def test_compliant_unit_passes(self):
        self.assertEqual(unit_errors(self.CANONICAL), [])
        self.assertEqual(
            unit_parity_errors(self.CANONICAL, self.install_script(self.CANONICAL)),
            [],
        )
        self.assertEqual(socket_unit_errors(self.CANONICAL_SOCKET), [])
        socket_install = (
            "cat > /etc/systemd/system/pingclair.socket <<'EOF'\n"
            f"{self.CANONICAL_SOCKET}"
            "EOF\n"
        )
        self.assertEqual(
            socket_parity_errors(self.CANONICAL_SOCKET, socket_install),
            [],
        )

    def test_socket_unit_refuses_part_of_and_missing_listeners(self):
        broken = self.CANONICAL_SOCKET.replace(
            "[Socket]\n",
            "[Unit]\nPartOf=pingclair.service\nBindsTo=pingclair.service\nStopWhenUnneeded=yes\n[Socket]\n",
        ).replace("ListenDatagram=443\n", "")
        errors = socket_unit_errors(broken)
        self.assertTrue(any("PartOf=" in error for error in errors), errors)
        self.assertTrue(any("BindsTo=" in error for error in errors), errors)
        self.assertTrue(any("StopWhenUnneeded=" in error for error in errors), errors)
        self.assertTrue(any("ListenDatagram=443" in error for error in errors), errors)

    def test_an_async_kill_reload_is_refused(self):
        for signal_flag in ("kill -HUP", "kill -USR1"):
            wrong = self.CANONICAL.replace(
                "/usr/local/bin/pingclair service apply-reload",
                f"/bin/{signal_flag} $MAINPID",
            )
            errors = unit_errors(wrong)
            self.assertTrue(any("apply-reload" in error for error in errors), errors)
            self.assertTrue(any("ExecReload=/bin/kill" in error for error in errors), errors)

    def test_a_drifting_restart_policy_is_refused(self):
        reduced = self.CANONICAL.replace(
            "Restart=on-failure\nRestartPreventExitStatus=1\n",
            "Restart=always\n",
        )
        errors = unit_parity_errors(reduced, self.install_script(self.CANONICAL))
        self.assertTrue(any("line 6" in error for error in errors), errors)

    def test_a_missing_heredoc_is_refused(self):
        install = (
            "if [ -f scripts/pingclair.service ]; then\n"
            "    cp scripts/pingclair.service /etc/systemd/system/\n"
            "fi\n"
        )
        self.assertIsNone(embedded_unit(install))
        errors = unit_parity_errors(self.CANONICAL, install)
        self.assertTrue(any("standalone install path" in error for error in errors))

    def test_an_unterminated_heredoc_is_refused(self):
        unterminated = self.install_script(self.CANONICAL).replace("EOF\nfi\n", "fi\n")
        self.assertIsNone(embedded_unit(unterminated))

    def test_a_pre_command_is_refused(self):
        trapped = self.CANONICAL.replace(
            "[Service]\n",
            "[Service]\nExecStartPre=/usr/local/bin/pingclair validate /etc/pf\n",
        )
        errors = unit_errors(trapped)
        self.assertTrue(any("ExecStartPre" in error for error in errors), errors)

    def test_a_stop_command_is_refused(self):
        delayed = self.CANONICAL.replace(
            "[Service]\n",
            "[Service]\nExecStop=/bin/sleep 5\n",
        )
        errors = unit_errors(delayed)
        self.assertTrue(any("ExecStop" in error for error in errors), errors)

    def test_a_comment_naming_the_pre_command_is_allowed(self):
        # 🚫 The unit's own comment explains why the directive is absent, so the
        # check has to read directives rather than every substring.
        documented = self.CANONICAL.replace(
            "[Service]\n",
            "[Service]\n# 🚫 No ExecStartPre=/usr/local/bin/pingclair here.\n",
        )
        self.assertEqual(unit_errors(documented), [])

    def test_duplicate_or_compound_exec_reload_is_refused(self):
        # 🛡️ Appending an async command onto the canonical line, stacking a
        # second ExecReload= directive, using `/usr/bin/kill`, adding whitespace
        # around `=`, or commenting out the required line must all fail.
        appended = self.CANONICAL.replace(
            "ExecReload=/usr/local/bin/pingclair service apply-reload",
            "ExecReload=/usr/local/bin/pingclair service apply-reload ExecReload=/usr/bin/kill -USR1 $MAINPID",
        )
        self.assertTrue(unit_errors(appended))

        stacked_kill = (
            self.CANONICAL
            + "ExecReload=/usr/bin/kill -USR1 $MAINPID\n"
        )
        errors = unit_errors(stacked_kill)
        self.assertTrue(any("exactly one" in error for error in errors), errors)
        self.assertTrue(any("/usr/bin/kill" in error for error in errors), errors)

        stacked_duplicate = (
            self.CANONICAL
            + "ExecReload=/usr/local/bin/pingclair service apply-reload\n"
        )
        errors = unit_errors(stacked_duplicate)
        self.assertTrue(any("exactly one" in error for error in errors), errors)

        usr_bin_kill = self.CANONICAL.replace(
            "/usr/local/bin/pingclair service apply-reload",
            "/usr/bin/kill -USR1 $MAINPID",
        )
        self.assertTrue(unit_errors(usr_bin_kill))

        spaced_kill = self.CANONICAL.replace(
            "ExecReload=/usr/local/bin/pingclair service apply-reload",
            "ExecReload = /bin/kill -USR1 $MAINPID",
        )
        errors = unit_errors(spaced_kill)
        self.assertTrue(any("ExecReload=/bin/kill" in error for error in errors), errors)

        commented_out = self.CANONICAL.replace(
            "ExecReload=/usr/local/bin/pingclair service apply-reload",
            "# ExecReload=/usr/local/bin/pingclair service apply-reload",
        )
        errors = unit_errors(commented_out)
        self.assertTrue(any("apply-reload" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
