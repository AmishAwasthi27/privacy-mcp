"""
Sandboxed Worker Entrypoint
=============================
Spec ref: v2 spec, section 9 ("native OS primitives" tier: namespaces).
Runs INSIDE an isolated Linux namespace (see sandbox/os_sandbox.py for
how it's launched) — this is the actual privacy-engine processing code,
executed as a separate process the parent orchestrator has no shared
address space with, confined by kernel-level namespace isolation rather
than the Python-level `sandbox.network_guard` monkey-patch alone.

Why this exists: the Python-level network guard only blocks outbound
connections made through Python's `socket` module. A raw libc call via
`ctypes` (or any C extension that opens a socket directly) goes around it
completely — demonstrated directly while building this. A real network
namespace (`unshare --net`) blocks at the kernel level regardless of
which code path a process uses to attempt a connection, Python or not.

Contract: takes a file path, a query, and an output path on argv. Runs
the normal PrivacyEngineSession pipeline and writes the resulting
ConsentPreview as JSON to the output path. Never prints partial state to
stdout — a worker crash produces an error JSON, not a silent hang, so the
parent orchestrator can always distinguish "sandbox worked, refused
safely" from "sandbox itself broke."
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: sandboxed_worker.py <file_path> <query> <output_json_path> [--persist] [--vault-dir DIR]", file=sys.stderr)
        return 2

    file_path, query, output_path = sys.argv[1], sys.argv[2], sys.argv[3]
    persist = "--persist" in sys.argv
    vault_dir = None
    if "--vault-dir" in sys.argv:
        idx = sys.argv.index("--vault-dir")
        vault_dir = Path(sys.argv[idx + 1])

    result: dict = {}
    try:
        # Imported here, not at module scope: this process is about to
        # have its network namespace torn away by the parent's `unshare`
        # invocation before this even runs, so there's no risk of an
        # import-time network call slipping through the interpreter
        # startup — but keeping heavy imports inside main() also means a
        # worker that fails to even start (e.g. missing dependency in a
        # stripped-down sandbox image) still gets a clean JSON error
        # instead of a bare traceback the parent has to guess at.
        from privacy_engine.engine import FieldMappingError, PrivacyEngineSession
        from privacy_engine.parser import ParseError

        session = PrivacyEngineSession(persist_vault=persist, vault_dir=vault_dir)
        try:
            preview = session.process(file_path, query)
            result = {
                "status": "ok",
                "tier": preview.tier,
                "ai_payload": preview.ai_payload,
                "excluded_summary": preview.excluded_summary,
                "task_instruction": preview.task_instruction,
                "subject_pseudonym": preview.subject_pseudonym,
                "injection_findings": [
                    {"span_text": f.span_text, "reason": f.reason}
                    for f in preview.detection_summary.injection_findings
                ],
                "detection_count": preview.detection_summary.total_count(),
            }
        except FieldMappingError as e:
            result = {"status": "field_mapping_error", "message": str(e)}
        except ParseError as e:
            result = {"status": "parse_error", "message": str(e)}
        finally:
            session.close()
    except Exception:  # noqa: BLE001 — deliberately broad: any worker-side
        # failure must still produce a JSON result, never a bare crash
        # the parent has to interpret from a nonzero exit code alone.
        result = {"status": "worker_error", "traceback": traceback.format_exc()}

    Path(output_path).write_text(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
