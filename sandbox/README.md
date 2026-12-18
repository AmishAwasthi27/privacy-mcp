# Sandbox — Isolation Strategy

Spec ref: `privacy_preserving_mcp_spec_v2.md`, section 9.

Two layers exist today. They are complementary, not interchangeable.

## Layer 1: Python-level network guard (`network_guard.py`)

Always on during `PrivacyEngineSession.process()`. Monkey-patches
`socket.socket` to block outbound connections made through Python's
socket module. Real and tested — it caught a genuine bug during
development (Presidio's email recognizer trying to fetch
`publicsuffix.org`).

**Known, demonstrated limitation**: a raw libc `socket()`/`connect()`
call via `ctypes` — which any C extension or compromised dependency
could make — goes around this guard entirely. This isn't theoretical:
`security_tests/test_engine.py::TestOSLevelSandboxing::test_python_level_guard_can_be_bypassed_by_raw_libc_call`
records exactly that bypass. This layer is defense-in-depth against
accidental/library-level network calls, **not** a real isolation
boundary.

## Layer 2: Linux namespace sandbox + filesystem jail (`os_sandbox.py`) — real, opt-in

Run with `privacy-mcp process <file> "<query>" --sandboxed`, or
`sandboxed=True` on the MCP `private_summary` tool.

Launches the privacy engine's processing as a **separate child process**
(`privacy_engine/sandboxed_worker.py`) under `unshare`, then builds a
jail around it before the worker starts:

| Mechanism | Effect |
|---|---|
| `--net` | No network route at all. Blocks at the kernel level however a connection is attempted — Python socket, raw libc call, C extension. |
| `--pid` / `--uts` / `--ipc` | Can't see or signal outside processes; hostname and SysV IPC isolated. |
| `--mount` + `pivot_root` | The worker's root is a fresh tmpfs. The old root is unmounted and gone, not merely hidden behind a chroot. |
| Read-only binds | Only `/usr`, the interpreter's own prefix/site dirs, a handful of `/etc` files (loader cache, timezone), and the two repo packages it imports — mounted at a neutral `/app` so the host username and checkout path never appear. |
| Input file | Bound read-only at its own path. Its siblings do not exist in the jail. |
| Private `/tmp` | 1 GiB tmpfs. Together with the bound output dir (and an opt-in vault dir) the only writable places. |
| Root remounted read-only | Nothing can be written outside those. |
| `setpriv --no-new-privs --bounding-set=-all` | **Zero capabilities.** The worker cannot `mount`, `chroot`, or regain privileges. |
| `env -i` + allowlist | Host environment variables (API keys, tokens) never reach the worker. Six keys only. |

What a compromised worker can see: the one input document, the
interpreter and installed libraries (read-only), and nothing else.
`/home`, `/mnt`, other documents next to the input, `/etc/passwd`,
`/etc/shadow`, the rest of the repo including `sample_data/` — none of it
exists inside the jail.

These properties are each tested **from inside a real jail** with a
hostile probe (`TestOSLevelSandboxing`), and the key tests were
mutation-checked: reintroducing the original bug makes the matching test
fail.

**Fail-closed, never silent**: if the required binaries (`unshare`,
`mount`, `pivot_root`, `setpriv`) or `CAP_SYS_ADMIN` aren't available —
checked by dry-running the real jail, not by looking for binaries —
`--sandboxed` refuses with a specific reason (`NamespaceSandboxUnavailable`)
rather than quietly processing unsandboxed. The one downgrade is explicit:
`--no-fs-jail` keeps the namespaces but skips the filesystem jail, and
prints a warning. `privacy-mcp setup` reports availability.

### Bugs the hostile probe found in the first version of the jail

1. It bound every absolute `sys.path` entry. `python -m cli.main` puts
   the cwd (normally the repo root) on `sys.path`, so the whole checkout
   — `sample_data/`, `docs/`, anything kept there — was visible. Now only
   interpreter-derived paths are bound, and anything that is an ancestor
   or descendant of the repo is refused.
2. Bind targets used the host's real paths, leaking the username and
   checkout location. Now `/app`.
3. `/etc/passwd` and `/etc/group` listed every host user. No longer bound.
4. The mountpoint was made with `mktemp -d` inside the launcher and left
   an empty stray directory in the host `/tmp` on every run. The
   orchestrator now owns and removes it.

### What Layer 2 does NOT provide — stated plainly

- **Only a seccomp DENYLIST, x86_64 only.** `seccomp_exec.py` blocks
  mount/namespace/ptrace/bpf/io_uring/kexec/module/keyring syscalls and
  IP/netlink/packet/vsock sockets (EPERM), rejects the x32 ABI and kills a
  foreign architecture. Anything not listed is allowed, so a new dangerous
  syscall slips through until added; an allowlist profile is future work.
  Other architectures refuse to start rather than run unfiltered.
- **rlimits, not cgroups.** `prlimit` caps address space (8 GiB), CPU
  (300 s), file size (256 MiB), open files (512) and disables core dumps,
  plus the 1 GiB `/tmp` cap and wall-clock timeout. There is no pid/
  cgroup limit, so a fork bomb is bounded only by the PID namespace and
  `--kill-child`.
- **The input document is readable** — that is the worker's job. The
  jail limits what *else* it sees, not that file.
- **Linux only**, needs util-linux plus `CAP_SYS_ADMIN` or unprivileged
  user namespaces with mount support.
- **Opt-in, not default.** The default `process` path still runs
  in-process with only Layer 1.
- **A kernel exploit defeats it.** Namespaces share the host kernel;
  that is the argument for gVisor/WASM below.

## Still not built: WASM / gVisor (the spec's preferred tiers)

1. **WASM (wasmtime/WASI)** — needs a WASM-native Python runtime able to
   run Presidio + spaCy, which doesn't exist in usable form today.
2. **gVisor** — needs a gVisor-capable host (`runsc`); not available in
   the environment this was built in, so it could not be built or tested
   here.

Layer 2 is the spec's "native OS primitives, last resort" tier
(section 9), actually implemented — not a substitute for either of the
above.

## Four concerns, kept separate (spec section 9)

| Concern | Today | Production target |
|---|---|---|
| Packaging | pip package | pip package / signed binary |
| Isolation | Layer 1 always; Layer 2 (namespaces + fs jail) opt-in, Linux | WASM or gVisor |
| Network control | Layer 1 (Python-level) + Layer 2 (kernel-level, opt-in) | Kernel-level, always on |
| Data boundary | Consent layer (`consent_layer/preview.py`) | Same — production-ready as designed |

## Honest scope of the claim

> "Processing can optionally run with no network route and with a
> filesystem jail in which the worker sees only its input document, the
> code it needs, and a private /tmp — with all capabilities dropped and
> the host environment scrubbed. Verified by attacking the jail from
> inside. Dangerous syscalls are denied by a seccomp denylist and
> CPU/memory/file-size are capped by rlimits (x86_64). It does not protect
> against kernel exploits or fork bombs beyond the PID namespace, and it
> is not the default path of the CLI."

That is the strongest claim the code and tests support. Don't claim
more (spec section 12).
