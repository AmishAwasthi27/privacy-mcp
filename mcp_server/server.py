"""
MCP Server
===========
Threat model: the CALLER IS AN AI MODEL, i.e. the party this whole project
exists to keep raw data away from. It is untrusted.

* The model controls exactly two arguments: ``file_path`` and ``query``.
* Everything security-relevant (allowed roots, consent mode, sandboxing) is
  OPERATOR policy fixed at server start via ``configure()`` / CLI flags. The
  model cannot pass ``auto_approve`` or any other bypass.
* Consent is obtained from the HUMAN through MCP elicitation
  (``ctx.elicit``) — never ``input()`` (stdin is the JSON-RPC channel) and
  never stdout. If the client cannot elicit, the server FAILS CLOSED.
* There is no re-identification tool: real names never travel back over MCP.
* Every refusal for a path returns the identical string, so the model cannot
  probe the filesystem (existence, symlinks, traversal) via error text.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import anyio
from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel, Field

from consent_layer.preview import consent_message
from privacy_engine.engine import ConsentPreview, FieldMappingError, PrivacyEngineSession
from privacy_engine.parser import ParseError

SUPPORTED_SUFFIXES = {".csv", ".txt", ".pdf", ".xlsx", ".docx", ".png", ".jpg", ".jpeg", ".tif", ".tiff"}
REFUSED = "[Refused: that file is not available to this server.]"
DECLINED = "[User declined to send data to the AI. No request was made.]"
NO_CONSENT_CHANNEL = (
    "[Refused: this client cannot ask the user for consent (no elicitation support), "
    "and this server will not release data without it.]"
)


CONSENT_MODES = ("elicit", "ask", "dialog", "auto")
NO_LOCAL_WINDOW = "[Refused: no way to ask the user for consent here (no client elicitation, no local display).]"


@dataclass
class ServerPolicy:
    roots: list[Path] = field(default_factory=list)
    # elicit: ask via the MCP client, refuse if it can't.  ask: elicit if the
    # client supports it, else a local consent window, else refuse.
    # dialog: always the local window.  auto: operator-trusted pipelines only.
    consent: str = "elicit"
    sandboxed: bool = False


POLICY = ServerPolicy()


def configure(roots: list[str] | None = None, consent: str = "elicit", sandboxed: bool = False) -> None:
    if consent not in CONSENT_MODES:
        raise ValueError(f"consent must be one of {CONSENT_MODES}")
    POLICY.roots = [Path(r).resolve(strict=True) for r in (roots or [])]
    POLICY.consent = consent
    POLICY.sandboxed = sandboxed


mcp = MCPServer(
    name="privacy-mcp",
    version="0.2.0",
    description=(
        "Privacy-preserving analysis of sensitive documents. Raw data is processed locally; "
        "only a sanitized payload is returned, and only after the human approves it."
    ),
    instructions=(
        "To answer questions about a local document that may hold personal data, call private_summary "
        "instead of reading the file. Never open the file yourself. Tokens like PERSON_001 are pseudonyms: "
        "use them as they are and never guess the real values."
    ),
)


SKILL_PROMPT = """Use the privacy-mcp tool to answer a question about a sensitive local document.

File: {file_path}
Question: {question}

Rules:
1. Do NOT open, read, print or upload the file yourself; its raw contents must never enter this chat.
2. Call the `private_summary` tool with file_path set to the absolute path above and query set to the question.
   The user reviews and approves the sanitized payload before you receive it.
3. Answer using only what the tool returns. Tokens like PERSON_001 or BANK_ACCOUNT_002 are pseudonyms:
   keep them as they are and never try to guess the real values.
4. If the tool refuses or the user declines, say so. Do not fall back to reading the file."""


@mcp.prompt(name="privacy-mcp", title="Ask about a private document")
def privacy_mcp_prompt(file_path: str, question: str) -> str:
    """Answer a question about a sensitive local file without its raw data entering the chat."""
    return SKILL_PROMPT.format(file_path=file_path, question=question)


class Approval(BaseModel):
    approve: bool = Field(description="Send exactly this sanitized payload to the AI?")


def _resolve_allowed(file_path: str) -> Path | None:
    """Return a safe resolved path, or None. No reason is ever disclosed."""
    try:
        if not POLICY.roots or "\x00" in file_path:
            return None
        p = Path(file_path).expanduser().resolve(strict=True)  # follows symlinks
        if not p.is_file() or p.suffix.lower() not in SUPPORTED_SUFFIXES:
            return None
        for root in POLICY.roots:
            if p.is_relative_to(root):
                return p
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def _process(path: str, query: str) -> ConsentPreview:
    if POLICY.sandboxed:
        from sandbox.os_sandbox import run_in_namespace_sandbox

        return run_in_namespace_sandbox(path, query)
    session = PrivacyEngineSession(persist_vault=False)
    try:
        return session.process(path, query)
    finally:
        session.close()


@mcp.tool()
async def private_summary(file_path: str, query: str, ctx: Context) -> str:
    """Return a sanitized, human-approved payload describing a local document for the given query."""
    path = _resolve_allowed(file_path)
    if path is None:
        return REFUSED

    caps = ctx.client_capabilities
    can_elicit = caps is not None and getattr(caps, "elicitation", None) is not None
    if POLICY.consent == "elicit" and not can_elicit:
        return NO_CONSENT_CHANNEL

    try:
        preview = await anyio.to_thread.run_sync(_process, str(path), query)
    except FieldMappingError:
        return "[Refused: could not safely identify sensitive columns in this document.]"
    except ParseError:
        return "[Could not parse that document.]"
    except Exception as e:  # sandbox unavailable etc. — never leak details/paths
        name = type(e).__name__
        if name == "NamespaceSandboxUnavailable":
            return "[Refused: sandboxed processing is required but unavailable on this host.]"
        print(f"privacy-mcp internal error: {name}", file=sys.stderr)
        return "[Refused: internal error while processing the document.]"

    if POLICY.consent == "auto":
        return preview.ai_payload

    if POLICY.consent in ("elicit", "ask") and can_elicit:
        result = await ctx.elicit(message=consent_message(preview), schema=Approval)
        approved = result.action == "accept" and result.data is not None and result.data.approve
    else:
        from consent_layer.dialog import ask_local_consent

        approved = await anyio.to_thread.run_sync(ask_local_consent, consent_message(preview))
        if approved is None:
            return NO_LOCAL_WINDOW
    return preview.ai_payload if approved else DECLINED


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
