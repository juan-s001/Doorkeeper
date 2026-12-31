"""Tests for OS-level sandboxing (doorkeeper/os_sandbox.py) and sandboxed execution."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from doorkeeper import os_sandbox
from doorkeeper.guard import Guard
from doorkeeper.policy import Policy
from doorkeeper.real_tools import execute as real_execute


class TestOSSandbox(unittest.TestCase):
    def test_seatbelt_profile_denies_default_credentials_and_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            sb_root = Path(tmp) / "sandbox"
            tmp_dir = Path(tmp) / "ephemeral"
            sb_root.mkdir()
            tmp_dir.mkdir()
            profile = os_sandbox.generate_seatbelt_profile(sb_root, tmp_dir, allow_network=False)
            self.assertIn("(version 1)", profile)
            self.assertIn("(deny default)", profile)
            self.assertIn("(deny network*)", profile)
            self.assertIn(".ssh", profile)
            self.assertIn(".aws", profile)
            self.assertIn(os_sandbox._sb_escape(str(sb_root.resolve())), profile)
            self.assertIn(os_sandbox._sb_escape(str(tmp_dir.resolve())), profile)

    def test_seatbelt_profile_allows_network_when_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = os_sandbox.generate_seatbelt_profile(
                Path(tmp), Path(tmp), allow_network=True
            )
            self.assertIn("(allow network-outbound)", profile)
            self.assertNotIn("(deny network*)", profile)

    def test_env_scrubbing_strips_preload_and_dyld_vars(self):
        dirty = {
            "PATH": "/usr/bin:/bin",
            "LD_PRELOAD": "/tmp/evil.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "DYLD_LIBRARY_PATH": "/tmp/lib",
            "BASH_ENV": "/tmp/rc",
            "SAFE_VAR": "ok",
        }
        cleaned = os_sandbox._scrub_env(dirty)
        self.assertEqual(cleaned["SAFE_VAR"], "ok")
        for forbidden in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "BASH_ENV"):
            self.assertNotIn(forbidden, cleaned)

    def test_strict_mode_fails_closed_when_backend_unavailable(self):
        policy = Policy("ops", "key-ops", {"run_command"}, 30, sandbox_root="data/")
        with mock.patch("doorkeeper.os_sandbox.detect_sandbox_backend", return_value="none"):
            with self.assertRaises(os_sandbox.SandboxUnavailableError):
                os_sandbox.run_sandboxed(
                    ["ls"], policy, require_os_sandbox=True
                )

            with tempfile.TemporaryDirectory() as tmp:
                g = Guard(
                    policies={"key-ops": policy},
                    audit_path=str(Path(tmp) / "audit.jsonl"),
                    executor=real_execute,
                )
                with mock.patch.dict(os.environ, {"REQUIRE_OS_SANDBOX": "1"}):
                    dec = g.handle("key-ops", "run_command", {"command": "ls data"})
                self.assertEqual(dec.decision, "BLOCK")
                self.assertEqual(dec.reason, "tool_error:SandboxUnavailableError")

    def test_dev_commands_require_active_os_sandbox(self):
        policy = Policy(
            "ops", "key-ops", {"run_command"}, 30, sandbox_root="data/",
            allowed_commands={"git"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            g = Guard(policies={"key-ops": policy}, audit_path=str(Path(tmp) / "audit.jsonl"))
            with mock.patch("doorkeeper.os_sandbox.detect_sandbox_backend", return_value="none"):
                self.assertEqual(
                    g.validate("key-ops", "run_command", {"command": "git status"}).reason,
                    "command_not_allowed",
                )
            with mock.patch("doorkeeper.os_sandbox.detect_sandbox_backend", return_value="seatbelt"):
                self.assertEqual(
                    g.validate("key-ops", "run_command", {"command": "git status"}).decision,
                    "ALLOW",
                )
                self.assertEqual(
                    g.validate("key-ops", "run_command", {"command": "git push origin main"}).reason,
                    "command_not_allowed",
                )

    def test_live_kernel_sandbox_blocks_ssh_and_network_when_available(self):
        backend = os_sandbox.detect_sandbox_backend()
        if backend == "none":
            self.skipTest("No kernel sandbox backend available in nested/current environment")

        policy = Policy("ops", "key-ops", {"run_command"}, 30, sandbox_root="data/")
        # Attempt to read ~/.ssh/id_rsa or ~/.ssh inside sandbox must fail at kernel level
        ssh_dir = Path.home() / ".ssh"
        if ssh_dir.exists():
            res = os_sandbox.run_sandboxed(
                [sys.executable, "-c", f"import os; os.listdir({str(ssh_dir)!r})"],
                policy,
                allow_network=False,
                require_os_sandbox=True,
            )
            self.assertNotEqual(res.returncode, 0)

        # Attempt to open outbound TCP and UDP sockets when allow_network=False must fail (EPERM/EACCES)
        if backend in ("seatbelt", "landlock"):
            tcp_res = os_sandbox.run_sandboxed(
                [
                    sys.executable, "-c",
                    "import socket; s = socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 443))",
                ],
                policy,
                allow_network=False,
                require_os_sandbox=True,
            )
            self.assertNotEqual(tcp_res.returncode, 0)

            udp_res = os_sandbox.run_sandboxed(
                [
                    sys.executable, "-c",
                    "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'hi', ('1.1.1.1', 53))",
                ],
                policy,
                allow_network=False,
                require_os_sandbox=True,
            )
            self.assertNotEqual(udp_res.returncode, 0)

    def test_linux_seccomp_bpf_builder_blocks_inet_tcp_and_udp(self):
        for arch, expected_nr in (("x86_64", 41), ("aarch64", 198)):
            insns = os_sandbox._build_block_inet_seccomp_bpf(arch)
            self.assertIsNotNone(insns)
            self.assertEqual(len(insns), 9)
            # Instruction 3 checks __NR_socket, instructions 5 & 6 check AF_INET / AF_INET6
            self.assertEqual(insns[3][3], expected_nr)
            self.assertEqual(insns[5][3], 2)   # AF_INET
            self.assertEqual(insns[6][3], 10)  # AF_INET6
        self.assertIsNone(os_sandbox._build_block_inet_seccomp_bpf("unknown-arch"))

    @unittest.skipIf(os.name != "posix", "POSIX resource module required")
    def test_linux_landlock_masks_dir_bits_for_files(self):
        import ctypes
        import stat
        import tempfile
        from types import SimpleNamespace

        recorded: list[tuple[int, int]] = []

        class _FakeLibc:
            def prctl(self, *args):
                return 0

            def syscall(self, nr, *args):
                if nr == os_sandbox._SYS_LANDLOCK_CREATE_RULESET:
                    return 99
                if nr == os_sandbox._SYS_LANDLOCK_ADD_RULE:
                    # args[2] is ctypes.byref(_LandlockPathBeneathAttr)
                    attr = args[2]._obj
                    recorded.append((attr.parent_fd, attr.allowed_access))
                    return 0
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sb"
            tmp_d = Path(tmp) / "tmp"
            root.mkdir()
            tmp_d.mkdir()
            f_path = Path(tmp) / "file.txt"
            f_path.write_text("ok", encoding="utf-8")

            fd_modes = {
                10: stat.S_IFDIR | 0o755,
                11: stat.S_IFREG | 0o644,
            }
            next_fd = {"/usr": 10, "/etc/ld.so.cache": 11}

            def fake_exists(p):
                return p in next_fd or p in (str(root.resolve()), str(tmp_d.resolve()))

            def fake_open(p, flags):
                return next_fd.get(p, 10)

            def fake_fstat(fd):
                return SimpleNamespace(st_mode=fd_modes.get(fd, stat.S_IFDIR | 0o755))

            with (
                mock.patch("resource.setrlimit"),
                mock.patch.object(os_sandbox, "_probe_landlock_abi", return_value=4),
                mock.patch.object(os_sandbox, "_install_linux_network_seccomp", return_value=True),
                mock.patch.object(ctypes, "CDLL", return_value=_FakeLibc()),
                mock.patch("os.path.exists", side_effect=fake_exists),
                mock.patch("os.open", side_effect=fake_open),
                mock.patch("os.fstat", side_effect=fake_fstat),
                mock.patch("os.close"),
            ):
                preexec = os_sandbox._make_linux_preexec(
                    root, tmp_d, apply_landlock=True, allow_network=False
                )
                preexec()

        file_rules = [acc for fd, acc in recorded if fd == 11]
        dir_rules = [acc for fd, acc in recorded if fd == 10]
        self.assertTrue(file_rules, "expected Landlock rule for non-directory path")
        self.assertTrue(dir_rules, "expected Landlock rule for directory path")
        for acc in file_rules:
            self.assertEqual(acc & os_sandbox._LANDLOCK_ACCESS_FS_READ_DIR, 0)
            self.assertNotEqual(acc & os_sandbox._LANDLOCK_ACCESS_FS_READ_FILE, 0)
        self.assertNotEqual(dir_rules[0] & os_sandbox._LANDLOCK_ACCESS_FS_READ_DIR, 0)


if __name__ == "__main__":
    unittest.main()
