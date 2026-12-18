"""seccomp + rlimit hardening, probed from INSIDE the jail."""
import platform
import subprocess
import sys
import textwrap

import pytest

from sandbox.os_sandbox import ResourceLimits, build_sandbox_command, namespace_sandboxing_available
from sandbox.seccomp_exec import DENIED_X86_64, build_filter

pytestmark = pytest.mark.skipif(not namespace_sandboxing_available()[0], reason="namespace sandbox unavailable")


def probe(code: str, **kw):
    cmd = build_sandbox_command([sys.executable, "-c", textwrap.dedent(code)], **kw)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


def test_filter_is_installed_in_jail():
    r = probe("print(open('/proc/self/status').read().split('Seccomp:')[1].split()[0])")
    assert r.stdout.strip() == "2", r.stderr


@pytest.mark.skipif(platform.machine() != "x86_64", reason="x86_64 filter")
@pytest.mark.parametrize("name", ["mount", "ptrace", "unshare", "setns", "pivot_root", "chroot", "bpf", "keyctl", "io_uring_setup", "userfaultfd", "perf_event_open", "reboot", "init_module"])
def test_dangerous_syscall_returns_eperm(name):
    nr = DENIED_X86_64[name]
    r = probe(f"""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.syscall({nr}, 0, 0, 0, 0, 0, 0)
        print(rc, ctypes.get_errno())
    """)
    assert r.stdout.split() == ["-1", "1"], (r.stdout, r.stderr)


def test_x32_abi_bypass_denied():
    r = probe("""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        print(libc.syscall(0x40000000 | 39), ctypes.get_errno())   # x32 getpid
    """)
    assert r.stdout.split() == ["-1", "1"], (r.stdout, r.stderr)


@pytest.mark.parametrize("domain", [2, 10, 16, 17])
def test_ip_netlink_packet_sockets_denied_even_via_raw_syscall(domain):
    r = probe(f"""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        print(libc.syscall(41, {domain}, 1, 0), ctypes.get_errno())
    """)
    assert r.stdout.split() == ["-1", "1"], (r.stdout, r.stderr)


def test_unix_sockets_and_normal_work_still_function():
    r = probe("""
        import socket, os, json, hashlib, threading, subprocess
        a, b = socket.socketpair(); a.send(b'x'); print(b.recv(1))
        t = threading.Thread(target=lambda: None); t.start(); t.join()
        print(os.getpid() > 0, hashlib.sha256(b'a').hexdigest()[:6])
    """)
    assert r.returncode == 0, r.stderr
    assert "b'x'" in r.stdout


def test_memory_limit_enforced():
    r = probe("x = bytearray(512 * 1024 * 1024); print('allocated')", limits=ResourceLimits(address_space_mb=256))
    assert "allocated" not in r.stdout and r.returncode != 0


def test_cpu_limit_enforced():
    r = probe("while True: pass", limits=ResourceLimits(cpu_seconds=1))
    assert r.returncode != 0  # SIGXCPU/SIGKILL


def test_file_size_limit_enforced_on_scratch():
    r = probe("""
        try:
            with open('/tmp/big','wb') as f:
                f.write(b'0' * (8 * 1024 * 1024)); f.flush()
            print('wrote')
        except OSError as e:
            print('blocked')
    """, limits=ResourceLimits(file_size_mb=1))
    assert "wrote" not in r.stdout


def test_core_dumps_disabled():
    r = probe("import resource; print(resource.getrlimit(resource.RLIMIT_CORE))")
    assert r.stdout.strip() == "(0, 0)"


def test_filter_program_is_well_formed():
    prog = build_filter()
    assert len(prog) % 8 == 0 and len(prog) // 8 < 4096


def test_unlimited_when_explicitly_requested():
    r = probe("import resource; print(resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 512)", limits=ResourceLimits(None, None, None, None, True))
    assert r.stdout.strip() == "True"
