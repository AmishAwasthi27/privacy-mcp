"""
OS-Level Sandbox Orchestrator (Linux namespaces)
====================================================
Spec ref: v2 spec, section 9 — "native OS primitives" isolation tier,
previously documented as aspirational only (sandbox/README.md said
"not yet built" for anything beyond the Python-level network guard).
This is a real, working implementation of that tier, not a placeholder.

What this provides that sandbox/network_guard.py alone cannot:
  - Network namespace (`--net`): the sandboxed process has NO network
    route at all — not "Python's socket module is blocked," but "the
    kernel has nowhere to route a packet to." A raw libc call via
    ctypes, or a compromised C extension opening a socket directly,
    cannot get around this the way it can get around a Python-level
    monkey-patch (demonstrated directly while building this — see
    docs/ARCHITECTURE.md).
  - PID namespace (`--pid`): the sandboxed process can't see or signal
    any process outside its own namespace.
  - UTS/IPC namespace (`--uts --ipc`): hostname and System V IPC objects
    are isolated too, closing off two more inter-process side channels.

  - Filesystem jail (default on; `filesystem_jail=False` opts out
    explicitly): the worker runs under `pivot_root` into a fresh tmpfs
    root containing ONLY read-only binds of what it needs to run
    (/usr, the python site dirs, the `privacy_engine` and `sandbox`
    packages, a handful of /etc files), the single input file, a private
    /tmp, and the one output directory. Everything else on the host —
    /home, /mnt, other documents sitting next to the input file, the
    rest of the repo including sample_data/ — does not exist from the
    worker's point of view. The new root is remounted read-only, the
    old root is unmounted, ALL Linux capabilities are dropped with
    no_new_privs set (so the worker can't remount or re-escape), and the
    environment is scrubbed (`env -i`) so host environment variables —
    API keys, tokens — never reach the worker.

What this does NOT provide (be honest about the remaining gap):
  - No seccomp syscall filtering — a compromised worker can still make
    any syscall that doesn't need a capability.
  - No CPU/memory limits beyond a 1 GiB cap on the private /tmp tmpfs
    and the parent's wall-clock timeout (cgroups/`prlimit` not done).
  - The input document itself is of course readable by the worker (that
    is its job); isolation limits what ELSE it can see, not that file.
  - Requires `CAP_SYS_ADMIN` (or an unprivileged-user-namespace-capable
    kernel) and util-linux's `unshare`, `mount`, `pivot_root`, `setpriv`
    — this degrades gracefully with a clear error where unavailable, it
    does not silently fall back to unsandboxed processing (see
    run_in_namespace_sandbox's NamespaceSandboxUnavailable).

This is still meaningfully short of the spec's original WASM/gVisor
recommendation (section 9) — those need OS/kernel primitives (a
WASM-native Python runtime capable of running Presidio/spaCy, or a
gVisor-capable host) that aren't available to build and test in this
environment. This is the "native OS primitives, last resort" tier from
that same section, actually implemented rather than left as a TODO.
"""

from __future__ import annotations

import atexit
import json
import os
import shlex
import shutil
import site
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent

# Packages from this repo the worker actually imports. Bound read-only
# individually — NOT the whole repo — so sample_data/, docs/, tests and
# anything else a user keeps inside the checkout stay invisible.
_REPO_PACKAGES = ("privacy_engine", "sandbox")

# /etc entries needed for the dynamic loader and timezone. passwd/group are
# deliberately NOT bound: they list every host user, and HOME is set
# explicitly so nothing needs a uid->name lookup. Everything else in /etc (ssh keys, shadow, ssl private keys,
# ...) is simply absent inside the jail.
_ETC_FILES = ("ld.so.cache", "ld.so.conf", "ld.so.conf.d", "localtime", "alternatives")

_JAIL_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "LANG": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONPATH": "/app",
}


class NamespaceSandboxUnavailable(Exception):
    """Raised when namespace-based sandboxing can't run on this host —
    never silently falls back to unsandboxed processing; the caller must
    decide explicitly what to do (see cli/main.py's handling)."""


@dataclass
class _InjectionFindingShim:
    span_text: str
    reason: str


@dataclass
class SandboxedPreview:
    """Lightweight stand-in for ConsentPreview, reconstructed from the
    sandboxed worker's JSON output. Carries the same fields the consent
    layer actually reads."""

    tier: str
    ai_payload: str
    excluded_summary: list[str]
    task_instruction: str
    subject_pseudonym: str | None
    detection_count: int = 0
    injection_findings: list[dict] = field(default_factory=list)

    class _DetectionSummaryShim:
        def __init__(self, count: int, injection_findings: list[dict]):
            self._count = count
            self.injection_findings = [_InjectionFindingShim(**f) for f in injection_findings]

        def total_count(self) -> int:
            return self._count

    @property
    def detection_summary(self):
        return self._DetectionSummaryShim(self.detection_count, self.injection_findings)


# --------------------------------------------------------------------------
# Filesystem jail construction
# --------------------------------------------------------------------------

def _is_under(path: str, dirs: Sequence[str]) -> bool:
    path = os.path.normpath(path)
    return any(path == d or path.startswith(d.rstrip("/") + "/") for d in dirs)


def _python_ro_dirs() -> list[str]:
    """Directories the interpreter needs to run and import third-party
    packages, derived from the live interpreter rather than hardcoded —
    a venv, a conda env, or a distro python all lay these out
    differently. Anything already under /usr is covered by the /usr bind
    and filtered out."""
    candidates = {sys.prefix, sys.base_prefix, sys.exec_prefix}
    candidates.update(site.getsitepackages())
    try:
        candidates.add(site.getusersitepackages())
    except Exception:  # noqa: BLE001
        pass
    # Deliberately NOT adding arbitrary sys.path entries: `python -m
    # cli.main` puts the cwd (usually this repo's root) on sys.path, and
    # binding that would expose sample_data/, docs/ and anything a user
    # keeps in the checkout. Found by a hostile probe, not by inspection.
    exe_dir = os.path.dirname(os.path.realpath(sys.executable))
    candidates.add(exe_dir)

    repo = os.path.realpath(str(REPO_ROOT))
    dirs = []
    for c in sorted(candidates):
        c = os.path.realpath(c)
        if not os.path.isdir(c) or _is_under(c, ["/usr"]) or c == "/":
            continue
        if _is_under(repo, [c]) or _is_under(c, [repo]):
            continue  # an ancestor/descendant of the repo would expose it; worker import then fails loudly
        dirs.append(c)
    # drop entries nested inside another entry
    return [d for d in dirs if not _is_under(d, [o for o in dirs if o != d])]


def _new_mountpoint() -> str:
    """An empty directory, created OUTSIDE the sandbox, for the jail's
    tmpfs root to be mounted on. It has to exist on the host filesystem
    (a mount point must), so it is removed again at interpreter exit —
    an earlier version used `mktemp -d` inside the launcher and left an
    empty stray directory in the host's /tmp after every run."""
    path = tempfile.mkdtemp(prefix=".privacy-jail.")

    def _cleanup(p: str = path) -> None:
        try:
            os.rmdir(p)
        except OSError:
            pass

    atexit.register(_cleanup)
    return path


def _remove_mountpoint(path: str | None) -> None:
    if path:
        try:
            os.rmdir(path)
        except OSError:
            pass


@dataclass(frozen=True)
class ResourceLimits:
    """Per-worker rlimits applied with prlimit(1). None = leave unlimited."""

    address_space_mb: int | None = 8192
    cpu_seconds: int | None = 300
    file_size_mb: int | None = 256
    open_files: int | None = 512
    core_dump: bool = False


DEFAULT_LIMITS = ResourceLimits()
_SECCOMP_WRAPPER = [sys.executable, "-m", "sandbox.seccomp_exec", "--"]


def _limit_prefix(lim: ResourceLimits) -> list[str]:
    args = ["prlimit"]
    if lim.address_space_mb is not None:
        args.append(f"--as={lim.address_space_mb * 1024 * 1024}")
    if lim.cpu_seconds is not None:
        args.append(f"--cpu={lim.cpu_seconds}")
    if lim.file_size_mb is not None:
        args.append(f"--fsize={lim.file_size_mb * 1024 * 1024}")
    if lim.open_files is not None:
        args.append(f"--nofile={lim.open_files}")
    if not lim.core_dump:
        args.append("--core=0")
    return args + ["--"]


def build_sandbox_command(
    inner_cmd: Sequence[str],
    *,
    ro_dirs: Sequence[str] = (),
    ro_files: Sequence[str] = (),
    rw_dirs: Sequence[str] = (),
    filesystem_jail: bool = True,
    mountpoint: str | None = None,
    seccomp: bool = True,
    limits: "ResourceLimits | None" = None,
) -> list[str]:
    """
    Build the full argv that runs `inner_cmd` inside the namespace
    sandbox. Public so tests can run arbitrary probe scripts under the
    exact same confinement the real worker gets.

    With filesystem_jail=True the command is `unshare ... sh -c <launcher>`
    where the launcher assembles a fresh tmpfs root, pivots into it,
    unmounts the old root, remounts the new root read-only, then execs the
    inner command with all capabilities dropped and a scrubbed
    environment. `set -e` makes any failed mount abort the launch —
    there is no partial jail.

    ro_dirs / ro_files are bound read-only at the same absolute path;
    rw_dirs are bound read-write (the output dir, an opt-in vault dir).
    """
    base = [
        "unshare", "--net", "--pid", "--uts", "--ipc", "--mount",
        "--fork", "--map-root-user", "--kill-child", "--",
    ]
    limits = DEFAULT_LIMITS if limits is None else limits
    guard = _limit_prefix(limits) + (_SECCOMP_WRAPPER if seccomp else [])
    if not filesystem_jail:
        return base + guard + list(inner_cmd)

    static_ro = ["/usr"] + _python_ro_dirs()
    all_ro_dirs = []
    for d in static_ro + [os.path.realpath(d) for d in ro_dirs]:
        if os.path.isdir(d) and d not in all_ro_dirs:
            all_ro_dirs.append(d)

    for path in list(ro_files) + list(rw_dirs):
        if _is_under(path, ["/dev", "/proc", "/sys"]):
            raise ValueError(f"refusing to bind a path under /dev, /proc or /sys: {path}")

    q = shlex.quote
    mountpoint = mountpoint or _new_mountpoint()
    lines = [
        "set -e",
        f"NEW={q(mountpoint)}",
        "mount -t tmpfs -o mode=755,size=64m tmpfs \"$NEW\"",
    ]

    # Top-level compat symlinks / dirs (merged-usr hosts have /bin -> usr/bin).
    for name in ("bin", "lib", "lib64", "sbin"):
        host = f"/{name}"
        if os.path.islink(host):
            lines.append(f"ln -s {q(os.readlink(host))} \"$NEW\"/{name}")
        elif os.path.isdir(host) and not _is_under(host, all_ro_dirs):
            all_ro_dirs.append(host)

    # Scratch space first, so later binds under /tmp land inside it.
    lines += [
        "mkdir -p \"$NEW\"/tmp \"$NEW\"/dev \"$NEW\"/proc \"$NEW\"/etc",
        "mount -t tmpfs -o mode=1777,size=1g tmpfs \"$NEW\"/tmp",
    ]

    for d in all_ro_dirs:
        lines.append(f"mkdir -p \"$NEW\"{q(d)}")
        lines.append(f"mount -o bind,ro {q(d)} \"$NEW\"{q(d)}")

    for name in _ETC_FILES:
        host = f"/etc/{name}"
        if os.path.isdir(host):
            lines.append(f"mkdir -p \"$NEW\"{q(host)}")
        elif os.path.exists(host):
            lines.append(f"touch \"$NEW\"{q(host)}")
        else:
            continue
        lines.append(f"mount -o bind,ro {q(host)} \"$NEW\"{q(host)}")

    # Repo packages go to a neutral /app so the host's username and
    # checkout location don't appear anywhere in the jail's filesystem.
    for pkg in _REPO_PACKAGES:
        src = str(REPO_ROOT / pkg)
        lines.append(f"mkdir -p \"$NEW\"/app/{pkg}")
        lines.append(f"mount -o bind,ro {q(src)} \"$NEW\"/app/{pkg}")

    for f in ro_files:
        f = os.path.realpath(f)
        if _is_under(f, all_ro_dirs):
            continue  # already visible read-only via a directory bind
        lines.append(f"mkdir -p \"$NEW\"{q(os.path.dirname(f))}")
        lines.append(f"touch \"$NEW\"{q(f)}")
        lines.append(f"mount -o bind,ro {q(f)} \"$NEW\"{q(f)}")

    for d in rw_dirs:
        d = os.path.realpath(d)
        lines.append(f"mkdir -p \"$NEW\"{q(d)}")
        lines.append(f"mount --bind {q(d)} \"$NEW\"{q(d)}")

    lines += [
        "mount -t tmpfs -o mode=755,size=1m tmpfs \"$NEW\"/dev",
        "for d in null zero urandom random; do touch \"$NEW\"/dev/$d; mount --bind /dev/$d \"$NEW\"/dev/$d; done",
        "mount -t proc proc \"$NEW\"/proc",
        "cd \"$NEW\"",
        "mkdir .oldroot",
        "pivot_root . .oldroot",
        "umount -l /.oldroot",
        "rmdir /.oldroot",
        "mount -o remount,bind,ro /",
        "cd /tmp",
        "exec " + " ".join(q(g) for g in _limit_prefix(limits)) + " "
        "setpriv --no-new-privs --bounding-set=-all --inh-caps=-all "
        "env -i " + " ".join(f"{k}={q(v)}" for k, v in _JAIL_ENV.items()) + " "
        + " ".join(q(g) for g in (_SECCOMP_WRAPPER if seccomp else [])) + " \"$@\"",
    ]
    script = "\n".join(lines)
    return base + ["sh", "-c", script, "sandbox-launcher"] + list(inner_cmd)


# --------------------------------------------------------------------------
# Availability + orchestration
# --------------------------------------------------------------------------

_REQUIRED_BINARIES = ("unshare", "mount", "pivot_root", "setpriv", "prlimit")


def namespace_sandboxing_available(filesystem_jail: bool = True) -> tuple[bool, str]:
    """
    Dry-run check: can this host actually build the sandbox it would be
    asked to build? Runs the real launcher with a no-op inner command, so
    "available" means the jail genuinely assembles here — not merely that
    the binaries exist. Returns (available, reason) so callers can show a
    specific, actionable message; "unshare not found" and "unshare found
    but lacks permission" need different guidance.
    """
    needed = _REQUIRED_BINARIES if filesystem_jail else ("unshare",)
    missing = [b for b in needed if not shutil.which(b)]
    if missing:
        return False, f"Required binaries not installed (util-linux): {', '.join(missing)}."

    mp = _new_mountpoint() if filesystem_jail else None
    try:
        cmd = build_sandbox_command(["true"], filesystem_jail=filesystem_jail, mountpoint=mp)
        result = subprocess.run(cmd, capture_output=True, timeout=20, text=True)
    except Exception as e:  # noqa: BLE001
        return False, f"Failed to test sandbox construction: {e}"
    finally:
        _remove_mountpoint(mp)

    if result.returncode != 0:
        return False, (
            f"Sandbox dry run failed (exit {result.returncode}): {result.stderr.strip()[-400:]}. "
            f"Likely missing CAP_SYS_ADMIN, or unprivileged user namespaces / mount operations "
            f"are restricted on this host."
        )
    return True, "OK"


def run_in_namespace_sandbox(
    file_path: str,
    query: str,
    persist: bool = False,
    vault_dir: Path | None = None,
    timeout: int = 120,
    filesystem_jail: bool = True,
) -> SandboxedPreview:
    """
    Run the privacy engine's full processing pipeline inside an isolated
    Linux namespace (network + PID + UTS + IPC + mount) via `unshare`,
    rather than in-process, with a filesystem jail unless
    `filesystem_jail=False` is passed explicitly. See module docstring
    for exactly what this does and doesn't isolate.

    Raises NamespaceSandboxUnavailable if the host can't support this —
    callers must handle that explicitly (e.g. cli/main.py surfaces it and
    lets the user choose in-process mode instead; it never happens
    silently).
    """
    available, reason = namespace_sandboxing_available(filesystem_jail)
    if not available:
        raise NamespaceSandboxUnavailable(reason)

    file_path = str(Path(file_path).resolve())

    if persist:
        # The jail's /tmp is a private tmpfs, so a persistent vault has
        # to live in a directory that is explicitly bound read-write.
        vault_dir = Path(vault_dir) if vault_dir else Path(tempfile.gettempdir()) / "privacy-mcp"
        vault_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp)
        output_path = out_dir / "result.json"

        inner = [
            sys.executable, "-m", "privacy_engine.sandboxed_worker",
            file_path, query, str(output_path),
        ]
        if persist:
            inner.append("--persist")
        if vault_dir:
            inner.extend(["--vault-dir", str(vault_dir)])

        rw = [str(out_dir)] + ([str(vault_dir)] if vault_dir else [])
        mp = _new_mountpoint() if filesystem_jail else None
        cmd = build_sandbox_command(
            inner, ro_files=[file_path], rw_dirs=rw, filesystem_jail=filesystem_jail, mountpoint=mp
        )

        env = os.environ.copy()
        if not filesystem_jail:
            env["PYTHONPATH"] = str(REPO_ROOT)  # un-jailed worker imports straight from the checkout

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as e:
            raise RuntimeError(f"Sandboxed worker timed out after {timeout}s") from e
        finally:
            _remove_mountpoint(mp)

        if not output_path.exists():
            raise RuntimeError(
                f"Sandboxed worker produced no output (exit {proc.returncode}).\n"
                f"stderr: {proc.stderr[-2000:]}"
            )

        data = json.loads(output_path.read_text())

    status = data.get("status")
    if status == "worker_error":
        raise RuntimeError(f"Sandboxed worker crashed:\n{data.get('traceback', '(no traceback)')}")
    if status == "field_mapping_error":
        from privacy_engine.engine import FieldMappingError

        raise FieldMappingError(data.get("message", "Refused to process — could not safely identify sensitive columns."))
    if status == "parse_error":
        from privacy_engine.parser import ParseError

        raise ParseError(data.get("message", "Could not parse document."))
    if status != "ok":
        raise RuntimeError(f"Unexpected worker status: {data}")

    return SandboxedPreview(
        tier=data["tier"],
        ai_payload=data["ai_payload"],
        excluded_summary=data["excluded_summary"],
        task_instruction=data["task_instruction"],
        subject_pseudonym=data["subject_pseudonym"],
        detection_count=data.get("detection_count", 0),
        injection_findings=data.get("injection_findings", []),
    )
