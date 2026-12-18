"""
seccomp syscall filter + exec wrapper
======================================
Usage (inside the jail, after the filesystem is set up and capabilities are
dropped):  python -m sandbox.seccomp_exec -- <cmd> [args...]

Installs a seccomp-BPF filter on this process and then exec()s the command;
the filter is inherited across exec and cannot be removed (NO_NEW_PRIVS).

This is a DENYLIST of syscalls a document-processing worker never needs but
an escape attempt wants: mount/pivot_root/chroot/unshare/setns (re-shaping
namespaces), ptrace/process_vm_* (attaching to other processes), bpf/
perf_event_open/userfaultfd/io_uring (large kernel attack surface), kexec/
module loading/reboot, keyring, handle-based opens, the new mount API, and
creating IP/netlink/packet/vsock sockets. The x32 ABI is rejected outright
(a classic filter-bypass). Denied calls return EPERM; a foreign architecture
is killed.

Honest limit: a denylist is weaker than an allowlist — a new dangerous
syscall added to the kernel is allowed until listed here. An allowlist needs
profiling per-platform and is future work (see docs/ARCHITECTURE.md).
Implemented without libseccomp (not installable offline): raw BPF via prctl.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys

AUDIT_ARCH_X86_64 = 0xC000003E
EPERM = 1
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

# x86_64 syscall numbers
DENIED_X86_64 = {
    "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
    "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161,
    "unshare": 272, "setns": 308,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431,
    "fsmount": 432, "fspick": 433, "mount_setattr": 442,
    "kexec_load": 246, "kexec_file_load": 320, "reboot": 169,
    "init_module": 175, "finit_module": 313, "delete_module": 176,
    "swapon": 167, "swapoff": 168,
    "bpf": 321, "perf_event_open": 298, "userfaultfd": 323,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "keyctl": 250, "add_key": 248, "request_key": 249,
    "open_by_handle_at": 304, "name_to_handle_at": 303,
    "acct": 163, "settimeofday": 164, "clock_settime": 227, "adjtimex": 159,
    "sethostname": 170, "setdomainname": 171, "iopl": 172, "ioperm": 173,
    "vhangup": 153, "quotactl": 179, "lookup_dcookie": 212,
}
SYS_SOCKET_X86_64 = 41
# AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_VSOCK
DENIED_SOCKET_DOMAINS = (2, 10, 16, 17, 40)

# BPF opcodes
_LD_W_ABS = 0x20
_JEQ_K = 0x15
_JSET_K = 0x45
_RET_K = 0x06


class SeccompUnsupported(RuntimeError):
    pass


def _ins(code, jt, jf, k):
    return struct.pack("HBBI", code, jt, jf, k)


def build_filter(denied: dict[str, int] | None = None) -> bytes:
    """Assemble the BPF program (x86_64). Pure function — unit-testable."""
    denied = DENIED_X86_64 if denied is None else denied
    # Symbolic program: ("op", code, k, jt_label, jf_label) / ("label", name)
    prog: list[tuple] = [
        ("ins", _LD_W_ABS, 4, None, None),                      # arch
        ("ins", _JEQ_K, AUDIT_ARCH_X86_64, None, "kill"),       # wrong arch -> kill
        ("ins", _LD_W_ABS, 0, None, None),                      # syscall nr
        ("ins", _JSET_K, 0x40000000, "deny", None),             # x32 ABI -> deny
    ]
    for nr in sorted(set(denied.values())):
        prog.append(("ins", _JEQ_K, nr, "deny", None))
    prog += [
        ("ins", _JEQ_K, SYS_SOCKET_X86_64, None, "allow"),
        ("ins", _LD_W_ABS, 16, None, None),                     # arg0 (low word)
    ]
    for dom in DENIED_SOCKET_DOMAINS:
        prog.append(("ins", _JEQ_K, dom, "deny", None))
    prog += [
        ("label", "allow"),
        ("ins", _RET_K, SECCOMP_RET_ALLOW, "ret", "ret"),
        ("label", "deny"),
        ("ins", _RET_K, SECCOMP_RET_ERRNO | EPERM, "ret", "ret"),
        ("label", "kill"),
        ("ins", _RET_K, SECCOMP_RET_KILL_PROCESS, "ret", "ret"),
    ]
    labels, idx = {}, 0
    for item in prog:
        if item[0] == "label":
            labels[item[1]] = idx
        else:
            idx += 1
    out, pc = [], 0
    for item in prog:
        if item[0] == "label":
            continue
        _, code, k, jt, jf = item
        def off(lbl):
            if lbl is None or lbl == "ret":
                return 0
            d = labels[lbl] - (pc + 1)
            assert 0 <= d <= 255, "jump out of range"
            return d
        out.append(_ins(code, off(jt), off(jf), k))
        pc += 1
    return b"".join(out)


def install() -> None:
    if platform.machine() != "x86_64":
        raise SeccompUnsupported(f"seccomp filter is implemented for x86_64 only (this host: {platform.machine()})")
    prog = build_filter()
    n = len(prog) // 8
    buf = ctypes.create_string_buffer(prog, len(prog))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(n, ctypes.cast(buf, ctypes.c_void_p))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog)) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP failed")


def main(argv: list[str]) -> int:
    if "--" not in argv:
        print("usage: python -m sandbox.seccomp_exec -- cmd [args...]", file=sys.stderr)
        return 2
    cmd = argv[argv.index("--") + 1 :]
    if not cmd:
        return 2
    try:
        install()
    except (SeccompUnsupported, OSError) as e:
        print(f"seccomp: refusing to run unfiltered: {e}", file=sys.stderr)
        return 126
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
