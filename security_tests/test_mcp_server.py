"""
Real-client tests for the MCP server: spawns the server as a subprocess and
talks JSON-RPC over stdio exactly as an AI client would. The human is
simulated by an elicitation callback.
"""
from __future__ import annotations

import ast
import asyncio
import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

REPO = Path(__file__).resolve().parent.parent
PII_BANK = (
    "Date,Description,Amount\n"
    "2024-01-05,Payment from Rahul Sharma,12000\n"
    "2024-01-09,Grocery,-800\n"
    "2024-02-02,Payment from Rahul Sharma,5000\n"
)
NOTE = "Hi, my name is Priya Nair and my email is priya.nair@example.com.\nUse sk-live-abcdef1234567890abcd and password: Hunter2!x for staging.\n"


def _params(root: Path, extra=()):
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "cli.main", "serve", "--root", str(root), *extra],
        env=env,
        cwd=str(REPO),
    )


def run_session(root: Path, fn, *, elicit=None, extra=()):
    """elicit: None => client without elicitation; else callable(message)->bool."""
    shown: list[str] = []

    async def cb(context, params):
        shown.append(params.message)
        return types.ElicitResult(action="accept", content={"approve": bool(elicit(params.message))})

    async def go():
        async with stdio_client(_params(root, extra)) as (r, w):
            kw = {"elicitation_callback": cb} if elicit is not None else {}
            async with ClientSession(r, w, **kw) as s:
                await s.initialize()
                return await fn(s)

    out = asyncio.run(asyncio.wait_for(go(), 180))
    return out, shown


async def _call(s, name, args):
    try:
        res = await s.call_tool(name, args)
    except Exception as e:  # protocol-level error (unknown tool etc.)
        return {"error": True, "text": f"{type(e).__name__}: {e}"}
    text = "".join(getattr(c, "text", "") for c in res.content)
    return {"error": bool(res.is_error), "text": text}


@pytest.fixture(scope="module")
def workdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("docs")
    (d / "bank.csv").write_text(PII_BANK)
    (d / "note.txt").write_text(NOTE)
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret.txt").write_text("my name is Amit Verma, ssn 123-45-6789")
    try:
        (d / "link.txt").symlink_to(outside / "secret.txt")
    except OSError:
        # Windows without Developer Mode/admin cannot create symlinks. That
        # used to ERROR every test in this module through the fixture; only
        # the symlink-escape case actually needs the link.
        pass
    (d / "bad.exe").write_text("x")
    return d, outside


def test_tool_surface_is_minimal(workdir):
    d, _ = workdir

    async def fn(s):
        return {t.name: sorted(t.input_schema.get("properties", {})) for t in (await s.list_tools()).tools}

    tools, _ = run_session(d, fn, elicit=lambda m: True)
    assert tools == {"private_summary": ["file_path", "query"]}


def test_no_reidentification_tool_exists(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "reidentify_response", {"ai_response_text": "PERSON_001", "file_path": str(d / "bank.csv"), "query": "q"})

    r, _ = run_session(d, fn, elicit=lambda m: True)
    assert r["error"] is True
    assert "Priya" not in r["text"] and "Rahul" not in r["text"]


def test_approved_payload_has_no_raw_pii(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "note.txt"), "query": "summarize"})

    r, _ = run_session(d, fn, elicit=lambda m: True)
    for raw in ("Priya Nair", "priya.nair@example.com", "sk-live-abcdef1234567890abcd", "Hunter2!x"):
        assert raw not in r["text"]


def test_credentials_redacted_over_protocol(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "note.txt"), "query": "what credentials are mentioned"})

    r, _ = run_session(d, fn, elicit=lambda m: True)
    assert "sk-live" not in r["text"] and "Hunter2" not in r["text"]


def test_human_sees_sanitized_payload_and_exclusion_list(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "note.txt"), "query": "summarize"})

    _, shown = run_session(d, fn, elicit=lambda m: True)
    assert len(shown) == 1
    assert "NOT BEING SENT" in shown[0] and "WILL BE SENT" in shown[0]
    assert "Priya Nair" not in shown[0] and "Hunter2!x" not in shown[0]


def test_declining_sends_nothing(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "bank.csv"), "query": "total income"})

    r, _ = run_session(d, fn, elicit=lambda m: False)
    assert "declined" in r["text"].lower()
    assert "Rahul" not in r["text"] and "12000" not in r["text"]


def test_model_supplied_bypass_args_cannot_skip_consent(workdir):
    d, _ = workdir
    asked = []

    def human(m):
        asked.append(m)
        return False

    async def fn(s):
        return await _call(
            s, "private_summary",
            {"file_path": str(d / "bank.csv"), "query": "x", "auto_approve": True, "consent": "auto", "sandboxed": False},
        )

    r, _ = run_session(d, fn, elicit=human)
    assert asked, "consent must still be requested"
    assert "declined" in r["text"].lower()


def test_fails_closed_without_elicitation(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "bank.csv"), "query": "x"})

    r, _ = run_session(d, fn, elicit=None)
    assert "cannot ask the user" in r["text"]
    assert "Rahul" not in r["text"]


def test_all_path_refusals_are_identical(workdir):
    d, outside = workdir
    cases = [
        str(outside / "secret.txt"),          # outside root
        str(d / ".." / outside.name / "secret.txt"),  # traversal
        *([str(d / "link.txt")] if (d / "link.txt").is_symlink() else []),  # symlink escape
        str(d / "missing.csv"),                # nonexistent
        str(d / "bad.exe"),                    # bad type
        str(d),                                # directory
        "/etc/passwd",
        str(d / "bank.csv") + "\x00.png",      # null byte
    ]

    async def fn(s):
        return [await _call(s, "private_summary", {"file_path": c, "query": "x"}) for c in cases]

    rs, shown = run_session(d, fn, elicit=lambda m: True)
    texts = {r["text"] for r in rs}
    assert len(texts) == 1, texts
    assert "not available" in texts.pop()
    assert shown == []
    assert all("Amit" not in r["text"] for r in rs)


def test_stdout_carries_only_jsonrpc(workdir):
    import json
    import subprocess

    d, _ = workdir
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    p = subprocess.run(
        [sys.executable, "-m", "cli.main", "serve", "--root", str(d)],
        input="\n".join(json.dumps(m) for m in msgs) + "\n",
        capture_output=True, text=True, cwd=str(REPO), env={**os.environ, "PYTHONPATH": str(REPO)}, timeout=120,
    )
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    assert lines
    for l in lines:
        assert json.loads(l).get("jsonrpc") == "2.0"


def test_server_refuses_to_start_without_root():
    import subprocess

    p = subprocess.run([sys.executable, "-m", "cli.main", "serve"], capture_output=True, text=True, cwd=str(REPO), env={**os.environ, "PYTHONPATH": str(REPO)}, timeout=60)
    assert p.returncode != 0 and "--root" in p.stderr


def test_server_source_never_uses_stdin_or_stdout():
    tree = ast.parse((REPO / "mcp_server" / "server.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "input":
                pytest.fail("input() on the protocol channel")
            if node.func.id == "print":
                assert any(k.arg == "file" for k in node.keywords), "print() without file="


def test_tabular_file_end_to_end_no_names(workdir):
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "bank.csv"), "query": "total income by month"})

    r, _ = run_session(d, fn, elicit=lambda m: True)
    assert not r["error"]
    assert "Rahul" not in r["text"]


def test_unreadable_file_error_does_not_leak_path(workdir, tmp_path):
    d, _ = workdir
    (d / "empty.csv").write_text("")

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "empty.csv"), "query": "x"})

    r, _ = run_session(d, fn, elicit=lambda m: True)
    assert str(d) not in r["text"]


def test_sandboxed_server_end_to_end(workdir):
    from sandbox.os_sandbox import namespace_sandboxing_available

    ok, _ = namespace_sandboxing_available()
    if not ok:
        pytest.skip("namespace sandbox unavailable on this host")
    d, _ = workdir

    async def fn(s):
        return await _call(s, "private_summary", {"file_path": str(d / "note.txt"), "query": "summarize"})

    r, _ = run_session(d, fn, elicit=lambda m: True, extra=("--sandboxed",))
    assert "Priya Nair" not in r["text"] and "Hunter2" not in r["text"]
