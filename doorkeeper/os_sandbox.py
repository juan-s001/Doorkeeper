"""OS-level subprocess sandboxing for Doorkeeper (macOS Seatbelt + Linux Landlock).

Stdlib-only kernel-enforced sandboxing for `real_tools.run_command` and
wrapped stdio MCP servers in `mcp_proxy.py`:

- macOS (`darwin`): Generates an ephemeral Seatbelt `.sb` profile per
  invocation and executes via `/usr/bin/sandbox-exec -f <profile>`.
  Default `(deny default)`, read-only system/Python runtimes, read/write
  only to `policy.sandbox_root` and a dedicated ephemeral temp dir,
  explicit `(deny file-read* ...)` for `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.config/gcloud`, `~/.kube`, and `(deny network*)` unless
  `allow_network=True`.
- Linux (`linux`): Applies Landlock via `ctypes` syscalls
  (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`),
  `PR_SET_NO_NEW_PRIVS`, and `resource.setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`,
  `RLIMIT_NOFILE`, `RLIMIT_NPROC`) in `preexec_fn`. On Linux 6.7+ (Landlock
  ABI v4+), also restricts TCP `bind`/`connect` via `handled_access_net`
  when `allow_network=False`; on older kernels (< 6.7), pair with a network
  namespace (`docker run --network=none`) for full network isolation.
- Strict mode (`REQUIRE_OS_SANDBOX=1` or `require_os_sandbox=True`):
  Fails closed with `SandboxUnavailableError` if the host kernel cannot
  apply Seatbelt or Landlock rather than silently running unsandboxed.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

_DEFAULT_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = _DEFAULT_PACKAGE_ROOT


def _workspace_root() -> Path:
    env_root = os.environ.get("DOORKEEPER_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    if PROJECT_ROOT != _DEFAULT_PACKAGE_ROOT:
        return Path(PROJECT_ROOT).resolve()
    return Path.cwd().resolve()

DANGEROUS_ENV_VARS = frozenset({
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "CDPATH",
})

SENSITIVE_HOME_SUBPATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    ".kube",
)

# Linux syscall numbers (x86_64 & aarch64 share 444/445/446)
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

_LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
_LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
_LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
_LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
_LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
_LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
_LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
_LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
_LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
_LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
_LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
_LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
_LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12

_LANDLOCK_RO_ACCESS = (
    _LANDLOCK_ACCESS_FS_EXECUTE
    | _LANDLOCK_ACCESS_FS_READ_FILE
    | _LANDLOCK_ACCESS_FS_READ_DIR
)
_LANDLOCK_RW_ACCESS = (
    _LANDLOCK_RO_ACCESS
    | _LANDLOCK_ACCESS_FS_WRITE_FILE
    | _LANDLOCK_ACCESS_FS_REMOVE_DIR
    | _LANDLOCK_ACCESS_FS_REMOVE_FILE
    | _LANDLOCK_ACCESS_FS_MAKE_DIR
    | _LANDLOCK_ACCESS_FS_MAKE_REG
)
# Non-directory inodes (e.g. /etc/ld.so.cache, /dev/null, /dev/urandom) reject
# directory-only rights (READ_DIR, REMOVE_*, MAKE_*) with EINVAL in landlock_add_rule.
_LANDLOCK_FILE_ACCESS_MASK = (
    _LANDLOCK_ACCESS_FS_EXECUTE
    | _LANDLOCK_ACCESS_FS_WRITE_FILE
    | _LANDLOCK_ACCESS_FS_READ_FILE
)

_LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
_LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1
_LANDLOCK_NET_ALL_TCP = _LANDLOCK_ACCESS_NET_BIND_TCP | _LANDLOCK_ACCESS_NET_CONNECT_TCP

# Linux seccomp-BPF constants for blocking AF_INET / AF_INET6 sockets (both TCP & UDP)
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7
_NR_SOCKET_BY_ARCH = {
    "x86_64": (_AUDIT_ARCH_X86_64, 41),
    "amd64": (_AUDIT_ARCH_X86_64, 41),
    "aarch64": (_AUDIT_ARCH_AARCH64, 198),
    "arm64": (_AUDIT_ARCH_AARCH64, 198),
}
_BPF_LD_W_ABS = 0x20
_BPF_JMP_JEQ_K = 0x15
_BPF_RET_K = 0x06
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_AF_INET = 2
_AF_INET6 = 10


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _build_block_inet_seccomp_bpf(machine: str | None = None) -> list[tuple[int, int, int, int]] | None:
    """Return a 9-instruction seccomp-BPF filter denying socket(AF_INET|AF_INET6, ...) with EACCES.

    Blocks both TCP and UDP (including DNS over UDP/53) while permitting AF_UNIX local IPC.
    """
    arch_key = (machine or platform.machine()).lower()
    spec = _NR_SOCKET_BY_ARCH.get(arch_key)
    if spec is None:
        return None
    audit_arch, nr_socket = spec
    deny_ret = _SECCOMP_RET_ERRNO | errno.EACCES
    return [
        (_BPF_LD_W_ABS, 0, 0, 4),          # 0: load seccomp_data.arch
        (_BPF_JMP_JEQ_K, 0, 5, audit_arch),  # 1: arch match? else -> 7 (ALLOW)
        (_BPF_LD_W_ABS, 0, 0, 0),          # 2: load seccomp_data.nr
        (_BPF_JMP_JEQ_K, 0, 3, nr_socket),   # 3: socket()? else -> 7 (ALLOW)
        (_BPF_LD_W_ABS, 0, 0, 16),         # 4: load args[0] (domain)
        (_BPF_JMP_JEQ_K, 2, 0, _AF_INET),    # 5: AF_INET? -> 8 (DENY)
        (_BPF_JMP_JEQ_K, 1, 0, _AF_INET6),   # 6: AF_INET6? -> 8 (DENY)
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW),  # 7: ALLOW
        (_BPF_RET_K, 0, 0, deny_ret),      # 8: DENY with EACCES
    ]


def _install_linux_network_seccomp(libc: ctypes.CDLL) -> bool:
    """Install seccomp-BPF filter blocking AF_INET/AF_INET6 sockets (TCP + UDP) on Linux."""
    insns = _build_block_inet_seccomp_bpf()
    if not insns:
        return False
    arr_type = _SockFilter * len(insns)
    arr = arr_type(*(_SockFilter(*insn) for insn in insns))
    prog = _SockFprog(len=len(insns), filter=arr)
    rc = libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0)
    return rc == 0

_CACHED_BACKEND: str | None = None


class SandboxUnavailableError(RuntimeError):
    """Raised in strict mode when OS-level sandboxing cannot be enforced."""


def is_require_os_sandbox(override: bool | None = None) -> bool:
    if override is not None:
        return bool(override)
    return os.environ.get("REQUIRE_OS_SANDBOX", "").strip() == "1"


def _scrub_env(env: dict[str, str] | None, temp_dir: Path | None = None) -> dict[str, str]:
    base = dict(os.environ if env is None else env)
    for key in list(base):
        if key in DANGEROUS_ENV_VARS or key.startswith(("LD_", "DYLD_")):
            base.pop(key, None)
    if temp_dir is not None:
        base["TMPDIR"] = str(temp_dir)
        base["TEMP"] = str(temp_dir)
        base["TMP"] = str(temp_dir)
    return base


def _sb_escape(path: str) -> str:
    return path.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_sandbox_root(policy) -> Path:
    raw = getattr(policy, "sandbox_root", "data/") if policy is not None else "data/"
    p = Path(raw)
    if not p.is_absolute():
        p = _workspace_root() / p
    return p.resolve()


def generate_seatbelt_profile(
    sandbox_root: Path,
    temp_dir: Path,
    *,
    allow_network: bool = False,
    extra_read_paths: list[Path] | None = None,
) -> str:
    """Generate a macOS Seatbelt `.sb` profile for one sandboxed subprocess."""
    home = Path.home().resolve()
    ro_paths: list[str] = [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/usr/share",
        "/usr/local",
        "/opt/homebrew",
        "/System/Library",
        "/System/Cryptexes",
        "/System/Volumes/Preboot/Cryptexes",
        "/Library/Frameworks",
        "/private/var/db/dyld",
        "/private/var/db/timezone",
        "/dev",
        str(Path(sys.prefix).resolve()),
        str(Path(sys.base_prefix).resolve()),
        str(Path(sys.executable).resolve().parent),
    ]
    for extra in extra_read_paths or ():
        ro_paths.append(str(Path(extra).resolve()))
    # Deduplicate preserving order
    ro_unique = list(dict.fromkeys(ro_paths))

    rw_paths = list(dict.fromkeys([
        str(sandbox_root.resolve()),
        str(temp_dir.resolve()),
    ]))

    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        "(allow file-read-metadata)",
        '(allow file-read* (literal "/"))',
        '(allow file-write* (literal "/dev/null"))',
    ]
    for p in ro_unique:
        lines.append(f'(allow file-read* (subpath "{_sb_escape(p)}"))')
        lines.append(f'(allow file-map-executable (subpath "{_sb_escape(p)}"))')
    for p in rw_paths:
        lines.append(f'(allow file-read* file-write* (subpath "{_sb_escape(p)}"))')

    # Explicitly deny sensitive credential directories even if nested inside an allowed parent.
    denied_clauses = " ".join(
        f'(subpath "{_sb_escape(str(home / sub))}")'
        for sub in SENSITIVE_HOME_SUBPATHS
    )
    lines.append(f"(deny file-read* file-write* {denied_clauses})")

    if allow_network:
        lines.append("(allow network-outbound)")
        lines.append("(allow network-inbound)")
    else:
        lines.append("(deny network*)")

    return "\n".join(lines) + "\n"


def _probe_seatbelt() -> bool:
    sb_bin = "/usr/bin/sandbox-exec"
    if not Path(sb_bin).is_file():
        return False
    try:
        res = subprocess.run(
            [sb_bin, "-p", "(version 1)(allow default)", "/usr/bin/true"],
            capture_output=True,
            timeout=3,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_landlock_abi() -> int:
    if not sys.platform.startswith("linux"):
        return 0
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        abi = libc.syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            None,
            ctypes.c_size_t(0),
            ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
        )
        return max(0, int(abi))
    except (OSError, AttributeError, ValueError):
        return 0


def _probe_landlock() -> bool:
    return _probe_landlock_abi() >= 1


def detect_sandbox_backend(*, refresh: bool = False) -> str:
    """Return 'seatbelt', 'landlock', or 'none' for the current host kernel."""
    global _CACHED_BACKEND
    if _CACHED_BACKEND is not None and not refresh:
        return _CACHED_BACKEND
    if sys.platform == "darwin":
        backend = "seatbelt" if _probe_seatbelt() else "none"
    elif sys.platform.startswith("linux"):
        backend = "landlock" if _probe_landlock() else "none"
    else:
        backend = "none"
    _CACHED_BACKEND = backend
    return backend


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockRulesetAttrV4(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


def _make_linux_preexec(
    sandbox_root: Path,
    temp_dir: Path,
    *,
    apply_landlock: bool,
    allow_network: bool = False,
    cpu_seconds: int = 10,
    max_memory_bytes: int = 512 * 1024 * 1024,
    max_open_files: int = 256,
    max_procs: int = 64,
) -> Callable[[], None]:
    ro_paths = [
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache",
        "/dev/null", "/dev/urandom",
        str(Path(sys.prefix).resolve()),
        str(Path(sys.base_prefix).resolve()),
    ]
    rw_paths = [str(sandbox_root.resolve()), str(temp_dir.resolve())]
    abi = _probe_landlock_abi() if apply_landlock else 0

    def _preexec() -> None:
        import resource

        for lim, val in (
            (resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds)),
            (resource.RLIMIT_AS, (max_memory_bytes, max_memory_bytes)),
            (resource.RLIMIT_NOFILE, (max_open_files, max_open_files)),
            (resource.RLIMIT_NPROC, (max_procs, max_procs)),
        ):
            try:
                resource.setrlimit(lim, val)
            except (ValueError, OSError):
                pass

        if not apply_landlock:
            return

        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")

        attr: ctypes.Structure
        if abi >= 4 and not allow_network:
            attr = _LandlockRulesetAttrV4(
                handled_access_fs=_LANDLOCK_RW_ACCESS,
                handled_access_net=_LANDLOCK_NET_ALL_TCP,
            )
        else:
            attr = _LandlockRulesetAttr(handled_access_fs=_LANDLOCK_RW_ACCESS)
        ruleset_fd = libc.syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
        if ruleset_fd < 0:
            raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")

        try:
            for is_rw, path_list, access in (
                (False, ro_paths, _LANDLOCK_RO_ACCESS),
                (True, rw_paths, _LANDLOCK_RW_ACCESS),
            ):
                for p in path_list:
                    if not os.path.exists(p):
                        if is_rw:
                            raise OSError(errno.ENOENT, f"required sandbox rw path missing: {p}")
                        continue
                    flags = os.O_RDONLY | getattr(os, "O_PATH", 0) | os.O_CLOEXEC
                    try:
                        fd = os.open(p, flags)
                    except OSError as exc:
                        if is_rw:
                            raise OSError(exc.errno or errno.EACCES, f"cannot open sandbox rw path {p}") from exc
                        continue
                    try:
                        is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
                        effective_access = access if is_dir else (access & _LANDLOCK_FILE_ACCESS_MASK)
                        rule = _LandlockPathBeneathAttr(allowed_access=effective_access, parent_fd=fd)
                        rc = libc.syscall(
                            _SYS_LANDLOCK_ADD_RULE,
                            ctypes.c_int(ruleset_fd),
                            ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH),
                            ctypes.byref(rule),
                            ctypes.c_uint32(0),
                        )
                        if rc != 0:
                            raise OSError(ctypes.get_errno(), f"landlock_add_rule failed for {p}")
                    finally:
                        os.close(fd)

            if libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
                raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
        finally:
            os.close(ruleset_fd)

        # Block UDP as well as TCP (AF_INET / AF_INET6) via seccomp-BPF when allow_network=False
        # (Landlock ABI v4 restricts TCP bind/connect only; seccomp closes UDP/DNS egress too).
        if not allow_network and not _install_linux_network_seccomp(libc):
            raise OSError(ctypes.get_errno() or errno.ENOSYS, "seccomp network filter installation failed")

    return _preexec


def _prepare_invocation(
    argv: list[str],
    policy,
    *,
    allow_network: bool,
    require_os_sandbox: bool | None,
    env: dict[str, str] | None,
    extra_read_paths: list[Path] | None = None,
) -> tuple[list[str], dict[str, str], Callable[[], None] | None, Callable[[], None], str]:
    if not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("argv must be a non-empty list of strings")

    strict = is_require_os_sandbox(require_os_sandbox)
    backend = detect_sandbox_backend()
    if backend == "none" and strict:
        raise SandboxUnavailableError(
            f"OS sandbox required (REQUIRE_OS_SANDBOX=1) but no kernel sandbox backend is available on {sys.platform}"
        )

    sandbox_root = _resolve_sandbox_root(policy)
    sandbox_root.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="doorkeeper-sb-")).resolve()
    scrubbed_env = _scrub_env(env, temp_dir=temp_dir)
    profile_path: Path | None = None
    preexec_fn: Callable[[], None] | None = None
    final_argv = list(argv)

    if backend == "seatbelt":
        profile_text = generate_seatbelt_profile(
            sandbox_root,
            temp_dir,
            allow_network=allow_network,
            extra_read_paths=extra_read_paths,
        )
        fd, raw_path = tempfile.mkstemp(prefix="doorkeeper-", suffix=".sb", dir=str(temp_dir))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(profile_text)
        profile_path = Path(raw_path)
        final_argv = ["/usr/bin/sandbox-exec", "-f", str(profile_path), *argv]
    elif backend == "landlock":
        preexec_fn = _make_linux_preexec(
            sandbox_root, temp_dir, apply_landlock=True, allow_network=allow_network
        )

    def _cleanup() -> None:
        if profile_path is not None:
            try:
                profile_path.unlink(missing_ok=True)
            except OSError:
                pass
        shutil.rmtree(temp_dir, ignore_errors=True)

    return final_argv, scrubbed_env, preexec_fn, _cleanup, backend


def run_sandboxed(
    argv: list[str],
    policy,
    *,
    cwd: str | Path | None = None,
    timeout: float = 10.0,
    allow_network: bool = False,
    require_os_sandbox: bool | None = None,
    env: dict[str, str] | None = None,
    extra_read_paths: list[Path] | None = None,
) -> subprocess.CompletedProcess:
    """Run a command inside the OS sandbox (Seatbelt on macOS, Landlock on Linux)."""
    final_argv, scrubbed_env, preexec_fn, cleanup, _backend = _prepare_invocation(
        argv,
        policy,
        allow_network=allow_network,
        require_os_sandbox=require_os_sandbox,
        env=env,
        extra_read_paths=extra_read_paths,
    )
    try:
        return subprocess.run(
            final_argv,
            cwd=str(cwd) if cwd is not None else None,
            env=scrubbed_env,
            preexec_fn=preexec_fn,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    finally:
        cleanup()


def popen_sandboxed(
    argv: list[str],
    policy,
    *,
    cwd: str | Path | None = None,
    allow_network: bool = False,
    require_os_sandbox: bool | None = None,
    env: dict[str, str] | None = None,
    extra_read_paths: list[Path] | None = None,
) -> tuple[subprocess.Popen, Callable[[], None]]:
    """Spawn a long-lived child process (e.g. stdio MCP server) inside the OS sandbox."""
    final_argv, scrubbed_env, preexec_fn, cleanup, _backend = _prepare_invocation(
        argv,
        policy,
        allow_network=allow_network,
        require_os_sandbox=require_os_sandbox,
        env=env,
        extra_read_paths=extra_read_paths,
    )
    try:
        proc = subprocess.Popen(
            final_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd is not None else None,
            env=scrubbed_env,
            preexec_fn=preexec_fn,
            text=True,
            bufsize=1,
            shell=False,
        )
    except Exception:
        cleanup()
        raise
    return proc, cleanup
