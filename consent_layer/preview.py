"""
Consent / Preview Layer
=========================
Spec ref: v2 spec, section 5 (Component 2) — "the single biggest gap" fix
from v1. Nothing reaches the MCP/AI boundary without the user seeing the
exact payload and explicitly approving it first.

Phase 1 implementation is a CLI prompt (matches the Phase 1 scope in the
spec's roadmap, section 17). A GUI/desktop version is a straightforward
swap of `render_and_approve` — the interface below is intentionally the
only thing that needs replacing.
"""

from __future__ import annotations

from privacy_engine.engine import ConsentPreview


def consent_message(preview: ConsentPreview) -> str:
    """The text a human approves (MCP elicitation or the local window)."""
    excluded = "\n".join(f"  - {x}" for x in preview.excluded_summary) or "  (nothing sensitive detected)"
    return (
        f"PRIVACY ENGINE — consent request (tier: {preview.tier.upper()})\n\n"
        f"WILL BE SENT TO THE AI:\n{preview.ai_payload}\n\n"
        f"NOT BEING SENT (detected and excluded):\n{excluded}\n"
    )


class ConsentDenied(Exception):
    """Raised when the user declines to send the data."""


def render_and_approve(preview: ConsentPreview, auto_approve: bool = False) -> str:
    """
    Show the user exactly what will be sent, and what will NOT be sent.
    Returns the approved payload (unchanged) if approved.
    Raises ConsentDenied if the user declines.

    `auto_approve` exists only for non-interactive testing/demo runs —
    production CLI/GUI must default to requiring real user input.
    """
    print("=" * 70)
    print(f"  PRIVACY ENGINE — CONSENT PREVIEW  (tier: {preview.tier.upper()})")
    print("=" * 70)

    print("\n✅ SENDING TO AI:\n")
    print(preview.ai_payload)

    print("\n🚫 NOT SENDING (detected and excluded):")
    if preview.excluded_summary:
        for item in preview.excluded_summary:
            print(f"   - {item}")
    else:
        print("   (nothing sensitive detected)")

    if preview.detection_summary.injection_findings:
        print("\n⚠️  SUSPICIOUS CONTENT REMOVED FROM SOURCE DOCUMENT:")
        for f in preview.detection_summary.injection_findings:
            print(f"   - \"{f.span_text}\" ({f.reason})")

    print("\n" + "-" * 70)
    print(f"Detection layers found {preview.detection_summary.total_count()} sensitive item(s) total.")
    print("-" * 70)

    if auto_approve:
        print("\n[auto-approve mode] Approved.\n")
        return preview.ai_payload

    answer = input("\nSend this to the AI? [y/N/edit]: ").strip().lower()
    if answer == "y":
        return preview.ai_payload
    if answer == "edit":
        print("Enter replacement payload (single line). Leave blank to cancel:")
        edited = input("> ").strip()
        if not edited:
            raise ConsentDenied("User cancelled during edit.")
        return edited

    raise ConsentDenied("User declined to send data.")
