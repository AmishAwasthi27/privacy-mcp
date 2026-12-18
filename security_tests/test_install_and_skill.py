"""
Tests for packaging /privacy-mcp as a skill: the per-client installer, the
committed SKILL.md, the local consent window, and the MCP prompt. Everything
runs against temporary directories, never the real home folder.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from cli.install import CLIENTS, NAME, Env, run_install, skill_md  # noqa: E402
from consent_layer.dialog import ask_local_consent  # noqa: E402


@pytest.fixture
def env(tmp_path):
    home, appdata = tmp_path / "home", tmp_path / "appdata"
    home.mkdir()
    appdata.mkdir()
    server = {"command": sys.executable, "args": ["-m", "cli.main", "serve", "--consent", "ask", "--root", str(home)]}
    return Env(home=home, appdata=appdata, server=server, cli_command="privacy-mcp", which=lambda _name: None)


def test_committed_skill_md_matches_installer_template():
    """skills/privacy-mcp/SKILL.md is what GitHub skill catalogs read; it must
    never drift from what `privacy-mcp install` writes."""
    assert (REPO / "skills" / NAME / "SKILL.md").read_text(encoding="utf-8") == skill_md()


def test_skill_md_has_agent_skills_frontmatter():
    text = skill_md()
    head = text.split("---")[1]
    assert f"name: {NAME}" in head and "description: " in head
    assert "Never open, read" in text and "private_summary" in text and "--dialog" in text


def test_nothing_detected_means_nothing_written(env):
    assert run_install(env) == []
    assert not any(env.home.rglob("*")) and not any(env.appdata.rglob("*"))


def test_installs_only_into_detected_clients(env):
    (env.home / ".gemini").mkdir()
    (env.home / ".cursor").mkdir()
    changes = run_install(env)
    assert {c.client for c in changes} == {"gemini", "cursor"}
    toml = (env.home / ".gemini" / "commands" / f"{NAME}.toml").read_text(encoding="utf-8")
    assert "{{args}}" in toml and toml.startswith("description = ")
    assert (env.home / ".cursor" / "commands" / f"{NAME}.md").exists()


def test_every_client_installs_and_uninstalls_cleanly(env):
    changes = run_install(env, only=["all"])
    assert {c.client for c in changes} == {c.key for c in CLIENTS}
    for c in changes:
        assert c.path.exists(), c
    servers = json.loads((env.home / ".claude.json").read_text())["mcpServers"]
    assert servers[NAME]["args"][-2:] == ["--root", str(env.home)]
    assert json.loads((env.appdata / "Code" / "User" / "mcp.json").read_text())["servers"][NAME]["type"] == "stdio"
    assert f'[mcp_servers."{NAME}"]' in (env.home / ".codex" / "config.toml").read_text()

    run_install(env, only=["all"], remove=True)
    assert not (env.home / ".claude" / "skills" / NAME).exists()
    assert NAME not in json.loads((env.home / ".claude.json").read_text())["mcpServers"]
    assert NAME not in (env.home / ".codex" / "config.toml").read_text()


def test_existing_config_is_merged_not_overwritten(env):
    cfg = env.home / ".cursor" / "mcp.json"
    cfg.parent.mkdir()
    cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "x"}}, "theme": "dark"}))
    run_install(env, only=["cursor"])
    data = json.loads(cfg.read_text())
    assert data["theme"] == "dark" and "other" in data["mcpServers"] and NAME in data["mcpServers"]
    assert json.loads((cfg.parent / "mcp.json.bak").read_text())["mcpServers"] == {"other": {"command": "x"}}


def test_invalid_json_config_is_left_untouched(env):
    cfg = env.home / ".gemini" / "settings.json"
    cfg.parent.mkdir()
    cfg.write_text("{ not json, // user's hand-edited file")
    run_install(env, only=["gemini"])
    assert cfg.read_text() == "{ not json, // user's hand-edited file"


def test_codex_toml_merge_is_idempotent_and_keeps_other_tables(env):
    cfg = env.home / ".codex" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text('model = "o4"\n\n[mcp_servers.other]\ncommand = "x"\n')
    run_install(env, only=["codex"])
    run_install(env, only=["codex"])
    text = cfg.read_text()
    assert text.count(f'[mcp_servers."{NAME}"]') == 1
    assert 'model = "o4"' in text and "[mcp_servers.other]" in text


def test_claude_config_dir_is_honoured(env, tmp_path):
    env.claude_dir = tmp_path / "relocated"
    run_install(env, only=["claude-code"])
    assert (tmp_path / "relocated" / "skills" / NAME / "SKILL.md").exists()
    assert (tmp_path / "relocated" / ".claude.json").exists()
    assert not (env.home / ".claude.json").exists()


def test_dry_run_writes_nothing(env):
    assert run_install(env, only=["all"], dry=True)
    assert not any(env.home.rglob("*")) and not any(env.appdata.rglob("*"))


@pytest.mark.parametrize("code,expected", [(0, True), (1, False), (3, None)])
def test_local_consent_window_exit_codes(code, expected):
    fake = [sys.executable, "-c", f"import sys; sys.stdin.read(); sys.exit({code})"]
    assert ask_local_consent("payload", command=fake) is expected


def test_local_consent_window_timeout_counts_as_decline():
    fake = [sys.executable, "-c", "import time; time.sleep(30)"]
    assert ask_local_consent("payload", command=fake, timeout=1) is False


def test_mcp_server_exposes_privacy_mcp_prompt(tmp_path):
    from security_tests.test_mcp_server import run_session

    async def fn(s):
        prompts = (await s.list_prompts()).prompts
        got = await s.get_prompt(NAME, {"file_path": "/tmp/x.csv", "question": "total spend?"})
        return prompts, got

    (prompts, got), _ = run_session(tmp_path, fn, elicit=lambda m: True)
    assert [p.name for p in prompts] == [NAME]
    text = got.messages[0].content.text
    assert "/tmp/x.csv" in text and "total spend?" in text and "private_summary" in text
