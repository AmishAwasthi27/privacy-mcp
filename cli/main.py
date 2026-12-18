"""
CLI
====
Spec ref: v2 spec, section 5 (Component-level UX) and v1's section 19
("Installation Philosophy" — carried forward): the user should have a
one-time setup, then just use the tool. No manual security configuration
for normal users.

Usage:
    privacy-mcp setup                     # one-time environment check
    privacy-mcp process <file> "<query>"  # run the privacy engine directly (no AI call — prints the approved payload)
    privacy-mcp serve                     # start the MCP stdio server for an AI client to connect to
"""

from __future__ import annotations

import argparse
import sys

from consent_layer.preview import ConsentDenied, render_and_approve
from privacy_engine.engine import FieldMappingError, PrivacyEngineSession
from privacy_engine.parser import ParseError


def cmd_setup(args: argparse.Namespace) -> int:
    print("Privacy-MCP setup\n" + "-" * 40)

    checks = []

    try:
        import presidio_analyzer  # noqa: F401

        checks.append(("Presidio (PII detection)", True, ""))
    except ImportError:
        checks.append(("Presidio (PII detection)", False, "pip install presidio-analyzer presidio-anonymizer"))

    try:
        import spacy

        spacy.load("en_core_web_sm")
        checks.append(("spaCy model (en_core_web_sm)", True, ""))
    except Exception:
        checks.append(("spaCy model (en_core_web_sm)", False, "python -m spacy download en_core_web_sm"))

    try:
        import keyring  # noqa: F401

        checks.append(("OS keychain (via keyring)", True, ""))
    except ImportError:
        checks.append(
            (
                "OS keychain (via keyring)",
                False,
                "pip install keyring — WITHOUT this, the pseudonym vault falls back "
                "to a local key file, which is weaker than OS-keychain-backed "
                "encryption (spec section 7). Not fatal for local testing, but "
                "should be fixed before any real sensitive data is processed.",
            )
        )

    try:
        import pdfplumber  # noqa: F401

        checks.append(("PDF parsing (pdfplumber)", True, ""))
    except ImportError:
        checks.append(("PDF parsing (pdfplumber)", False, "pip install pdfplumber"))

    try:
        import pytesseract  # noqa: F401

        checks.append(("OCR (pytesseract)", True, ""))
    except ImportError:
        checks.append(("OCR (pytesseract)", False, "pip install pytesseract pillow pdf2image (optional, for scanned docs)"))

    from sandbox.os_sandbox import namespace_sandboxing_available

    ns_ok, ns_reason = namespace_sandboxing_available()
    checks.append(("OS-level sandbox: namespaces + filesystem jail (--sandboxed)", ns_ok, ns_reason if not ns_ok else ""))

    all_critical_ok = True
    for name, ok, fix in checks:
        status = "✅" if ok else "⚠️ "
        print(f"{status} {name}")
        if not ok:
            print(f"    fix: {fix}")
            # OCR is optional in Phase 1; keyring degrades gracefully to a
            # local-file fallback (spec section 7) — warn loudly but don't
            # block local testing on it. Namespace sandboxing is also
            # optional — `process` still runs in-process without it, just
            # without the stronger kernel-level isolation. Everything else
            # is required.
            if name not in ("OCR (pytesseract)", "OS keychain (via keyring)", "OS-level sandbox: namespaces + filesystem jail (--sandboxed)"):
                all_critical_ok = False

    print("-" * 40)
    if all_critical_ok:
        print("Setup looks good. Try: privacy-mcp process <file> \"<your question>\"")
        return 0
    else:
        print("Some required components are missing — install them before processing real documents.")
        return 1


def _build_preview(args: argparse.Namespace):
    if args.sandboxed:
        from sandbox.os_sandbox import run_in_namespace_sandbox

        if args.no_fs_jail:
            print(
                "WARNING: filesystem jail disabled (--no-fs-jail). The worker is still network/PID/IPC "
                "isolated but can read any file its user can read.",
                file=sys.stderr,
            )
        return run_in_namespace_sandbox(args.file, args.query, persist=args.persist, filesystem_jail=not args.no_fs_jail)

    session = PrivacyEngineSession(persist_vault=args.persist)
    try:
        return session.process(args.file, args.query)
    finally:
        session.close()


def cmd_process(args: argparse.Namespace) -> int:
    from sandbox.os_sandbox import NamespaceSandboxUnavailable

    try:
        preview = _build_preview(args)
    except NamespaceSandboxUnavailable as e:
        print(
            f"\nNamespace sandboxing is not available on this host: {e}\n"
            "Re-run without --sandboxed to process in-process instead, or run "
            "'privacy-mcp setup' to see what's missing."
        )
        return 1
    except FieldMappingError as e:
        print(f"\nRefused to process — could not safely identify sensitive columns:\n{e}")
        return 1
    except ParseError as e:
        print(f"\nCould not parse document: {e}")
        return 1
    if args.dialog:
        # Agent-skill path (AI clients without MCP): the human approves in a
        # local window, and stdout carries ONLY the approved payload, because
        # stdout is what the agent reads.
        from consent_layer.dialog import ask_local_consent
        from consent_layer.preview import consent_message

        approved = ask_local_consent(consent_message(preview))
        if approved is None:
            print("[Refused: no local display to ask for consent. Run without --dialog in a terminal.]")
            return 1
        print(preview.ai_payload if approved else "[User declined to send data to the AI. Nothing was sent.]")
        return 0 if approved else 1
    try:
        render_and_approve(preview, auto_approve=args.auto_approve)
    except ConsentDenied:
        print("\nCancelled — nothing was sent.")
        return 1
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from mcp_server.server import configure, mcp

    if not args.root:
        print("Refusing to start: pass at least one --root DIR (the only directories the AI may ask about).", file=sys.stderr)
        return 2
    if args.sandboxed:
        from sandbox.os_sandbox import namespace_sandboxing_available

        ok, why = namespace_sandboxing_available()
        if not ok:
            print(f"Refusing to start: --sandboxed requested but unavailable: {why}", file=sys.stderr)
            return 2
    configure(roots=args.root, consent=args.consent, sandboxed=args.sandboxed)
    print(
        f"privacy-mcp serving over stdio | roots={args.root} consent={args.consent} sandboxed={args.sandboxed}",
        file=sys.stderr,
    )
    mcp.run(transport="stdio")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="privacy-mcp", description="Privacy-preserving MCP for sensitive documents")
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Check that all Phase 1 dependencies are installed")
    p_setup.set_defaults(func=cmd_setup)

    p_process = sub.add_parser("process", help="Run the privacy engine on a document (no AI call)")
    p_process.add_argument("file", help="Path to a local CSV/text/PDF document")
    p_process.add_argument("query", help="Your question, e.g. 'Summarize my yearly spending'")
    p_process.add_argument("--auto-approve", action="store_true", help="Skip the interactive consent prompt (testing only)")
    p_process.add_argument(
        "--dialog",
        action="store_true",
        help="Ask for consent in a local window and print only the approved payload (for AI agents running this command)",
    )
    p_process.add_argument("--persist", action="store_true", help="Persist the pseudonym vault across sessions (opt-in, spec section 7)")
    p_process.add_argument(
        "--sandboxed",
        action="store_true",
        help="Run processing in an isolated Linux sandbox: no network, own PID/IPC/UTS namespaces, and a "
        "filesystem jail where the worker sees only its input file (read-only), the code it needs, and a "
        "private /tmp — see sandbox/os_sandbox.py. Needs util-linux and CAP_SYS_ADMIN; check with 'privacy-mcp setup'.",
    )
    p_process.add_argument(
        "--no-fs-jail",
        action="store_true",
        help="With --sandboxed: skip the filesystem jail (keep network/PID/UTS/IPC isolation only). "
        "An explicit, warned downgrade for hosts that cannot mount; never applied silently.",
    )
    p_process.set_defaults(func=cmd_process)

    p_serve = sub.add_parser("serve", help="Start the MCP server (stdio) for an AI client to connect to")
    p_serve.add_argument("--root", action="append", default=[], metavar="DIR", help="Directory the AI may request files from (repeatable, required)")
    p_serve.add_argument(
        "--consent",
        choices=["elicit", "ask", "dialog", "auto"],
        default="elicit",
        help="elicit = ask via the MCP client, refuse if it can't (default); ask = client if it can, else a local "
        "consent window, else refuse (what `privacy-mcp install` configures); dialog = always the local window; "
        "auto = operator-trusted pipelines only",
    )
    p_serve.add_argument("--sandboxed", action="store_true", help="Process every request inside the OS namespace sandbox; refuse to start if unavailable")
    p_serve.set_defaults(func=cmd_serve)

    from cli.install import add_parser as add_install_parser

    add_install_parser(sub)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.func is not cmd_serve:
        # Windows consoles default to a legacy code page (cp1252), and the
        # consent preview's ✅/🚫 markers raised UnicodeEncodeError, so
        # the user never saw the preview. `serve` is excluded: its stdout
        # is the JSON-RPC channel and must not be touched.
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
