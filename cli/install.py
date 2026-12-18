"""
`privacy-mcp install`: register /privacy-mcp with every AI tool on this machine.

Two layers, so it works today and keeps working as tools change:

1. The MCP server (an open standard). Any MCP client gets the
   `private_summary` tool and a `privacy-mcp` prompt.
2. A literal `/privacy-mcp` command in each tool's own format. The
   instructions come from ONE template (SKILL_BODY), so every tool behaves
   the same. Tools without MCP fall back to running
   `privacy-mcp process --dialog`, which asks the human in a local window
   and prints only the approved payload.

Supporting a new AI tool = one entry in CLIENTS. Existing config files are
merged (never overwritten), and a .bak copy is kept on the first change.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

NAME = "privacy-mcp"

DESCRIPTION = (
    "Answer questions about sensitive local documents (bank statements, account sheets, insurance policies, "
    "marksheets, medical, HR or legal files) without their raw personal data entering the chat. Use when the "
    "user types /privacy-mcp or asks about a private file."
)

SKILL_BODY = """# /privacy-mcp: private document analysis

The user wants a question answered about a sensitive file on their computer.
Their request ({args}) names the file and the question, for example:
`/privacy-mcp ~/Documents/statement.xlsx how much did I spend on rent?`

## Rules
1. Never open, read, print, search or upload the file yourself. Its raw contents
   must never enter this conversation.
2. If the `private_summary` tool from the privacy-mcp MCP server is available,
   call it with `file_path` = the file's absolute path and `query` = the question.
3. Otherwise run this command in a terminal and use only what it prints:
   `{command} process "<absolute file path>" "<question>" --dialog`
   A window opens on the user's screen showing exactly what will be shared; the
   command prints the sanitized text only if the user approves.
4. Answer from that output alone. Tokens such as PERSON_001 or BANK_ACCOUNT_002 are
   pseudonyms: keep them as they are and never guess the real values. Totals and
   ranges were computed locally and are exact.
5. If the tool refuses or the user declines, say so. Do not fall back to reading
   the file.
"""


def render_skill(command: str = NAME, args: str = "the text after the command") -> str:
    return SKILL_BODY.format(command=command, args=args)


def skill_md(command: str = NAME, args: str = "$ARGUMENTS") -> str:
    """Agent Skills format (SKILL.md): Claude Code, OpenAI Codex, and others."""
    return f"---\nname: {NAME}\ndescription: {DESCRIPTION}\n---\n\n" + render_skill(command, args)


# --------------------------------------------------------------------------
# File helpers
# --------------------------------------------------------------------------


@dataclass
class Change:
    client: str
    path: Path
    action: str  # "write" | "merge" | "remove"


def _backup(path: Path) -> None:
    bak = path.with_name(path.name + ".bak")
    if path.exists() and not bak.exists():
        shutil.copy2(path, bak)


def _write(path: Path, text: str, dry: bool) -> None:
    if not dry:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _merge_json(path: Path, section: str, entry: dict | None, dry: bool) -> bool:
    """Set (or with entry=None remove) section[NAME] in a JSON config file,
    keeping everything else. Returns False if the file is not valid JSON:
    never clobber a config we cannot read."""
    data: dict = {}
    if path.exists() and path.read_text(encoding="utf-8").strip():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return False
    if entry is None:
        if NAME not in data.get(section, {}):
            return True
        del data[section][NAME]
    else:
        data.setdefault(section, {})[NAME] = entry
    if not dry:
        _backup(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return True


_TOML_BLOCK = re.compile(rf'(?ms)^\[mcp_servers\."?{re.escape(NAME)}"?\]\n.*?(?=^\[|\Z)')


def _merge_toml_server(path: Path, server: dict | None, dry: bool) -> None:
    """Codex keeps MCP servers in config.toml; replace only our own table."""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    text = _TOML_BLOCK.sub("", text).rstrip()
    if server is not None:
        args = ", ".join(json.dumps(a) for a in server["args"])
        text += f'\n\n[mcp_servers."{NAME}"]\ncommand = {json.dumps(server["command"])}\nargs = [{args}]\n'
    if not dry:
        _backup(path)
        _write(path, text.lstrip("\n") + ("\n" if text and not text.endswith("\n") else ""), dry)


# --------------------------------------------------------------------------
# Clients
# --------------------------------------------------------------------------


@dataclass
class Env:
    home: Path
    appdata: Path  # %APPDATA% on Windows, ~/Library/Application Support on macOS, ~/.config on Linux
    server: dict  # {"command": ..., "args": [...]}
    cli_command: str  # how an agent should run the CLI
    claude_dir: Path | None = None  # CLAUDE_CONFIG_DIR, when Claude Code is relocated
    which: Callable[[str], str | None] = shutil.which  # PATH lookup (replaceable in tests)

    @property
    def claude_skills(self) -> Path:
        return (self.claude_dir or self.home / ".claude") / "skills"

    @property
    def claude_json(self) -> Path:
        # With CLAUDE_CONFIG_DIR set, .claude.json lives inside it, not in home.
        return (self.claude_dir / ".claude.json") if self.claude_dir else self.home / ".claude.json"


def default_env(roots: list[str]) -> Env:
    home = Path.home()
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        appdata = home / "Library" / "Application Support"
    else:
        appdata = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    # Absolute interpreter path: works regardless of PATH in GUI-launched apps.
    args = ["-m", "cli.main", "serve", "--consent", "ask"]
    for r in roots or [str(home)]:
        args += ["--root", str(Path(r).expanduser().resolve())]
    cli = shutil.which(NAME) or f'"{sys.executable}" -m cli.main'
    claude_dir = Path(os.environ["CLAUDE_CONFIG_DIR"]) if os.environ.get("CLAUDE_CONFIG_DIR") else None
    return Env(home, appdata, {"command": sys.executable, "args": args}, cli, claude_dir)


@dataclass
class Client:
    key: str
    label: str
    detect: Callable[[Env], bool]
    apply: Callable[[Env, bool, bool], list[Change]]  # (env, remove, dry) -> changes


def _file(client: str, path: Path, text: str, remove: bool, dry: bool) -> list[Change]:
    if remove:
        if path.exists():
            if not dry:
                path.unlink()
                if path.parent.name == NAME and not any(path.parent.iterdir()):
                    path.parent.rmdir()
            return [Change(client, path, "remove")]
        return []
    _write(path, text, dry)
    return [Change(client, path, "write")]


def _json(client: str, path: Path, section: str, entry: dict, remove: bool, dry: bool) -> list[Change]:
    if remove and not path.exists():
        return []
    if not _merge_json(path, section, None if remove else entry, dry):
        print(f"  ! {client}: {path} is not valid JSON; left untouched. Add the server manually.", file=sys.stderr)
        return []
    return [Change(client, path, "remove" if remove else "merge")]


def _claude_code(e: Env, remove: bool, dry: bool) -> list[Change]:
    out = _file("claude-code", e.claude_skills / NAME / "SKILL.md", skill_md(e.cli_command), remove, dry)
    return out + _json("claude-code", e.claude_json, "mcpServers", {"type": "stdio", **e.server}, remove, dry)


def _claude_desktop(e: Env, remove: bool, dry: bool) -> list[Change]:
    return _json("claude-desktop", e.appdata / "Claude" / "claude_desktop_config.json", "mcpServers", e.server, remove, dry)


def _codex(e: Env, remove: bool, dry: bool) -> list[Change]:
    base = e.home / ".codex"
    out = _file("codex", base / "skills" / NAME / "SKILL.md", skill_md(e.cli_command), remove, dry)
    out += _file("codex", base / "prompts" / f"{NAME}.md", render_skill(e.cli_command, "$ARGUMENTS"), remove, dry)
    cfg = base / "config.toml"
    if not (remove and not cfg.exists()):
        _merge_toml_server(cfg, None if remove else e.server, dry)
        out.append(Change("codex", cfg, "remove" if remove else "merge"))
    return out


def _gemini(e: Env, remove: bool, dry: bool) -> list[Change]:
    base = e.home / ".gemini"
    body = render_skill(e.cli_command, "{{args}}").replace('"""', "'''")
    toml = f'description = {json.dumps(DESCRIPTION)}\nprompt = """\n{body}"""\n'
    out = _file("gemini", base / "commands" / f"{NAME}.toml", toml, remove, dry)
    return out + _json("gemini", base / "settings.json", "mcpServers", e.server, remove, dry)


def _cursor(e: Env, remove: bool, dry: bool) -> list[Change]:
    base = e.home / ".cursor"
    out = _file("cursor", base / "commands" / f"{NAME}.md", render_skill(e.cli_command), remove, dry)
    return out + _json("cursor", base / "mcp.json", "mcpServers", e.server, remove, dry)


def _vscode_user(e: Env) -> Path:
    return e.appdata / "Code" / "User"


def _vscode(e: Env, remove: bool, dry: bool) -> list[Change]:
    user = _vscode_user(e)
    prompt = f"---\ndescription: {json.dumps(DESCRIPTION)}\nmode: agent\n---\n\n" + render_skill(e.cli_command)
    out = _file("vscode", user / "prompts" / f"{NAME}.prompt.md", prompt, remove, dry)
    return out + _json("vscode", user / "mcp.json", "servers", {"type": "stdio", **e.server}, remove, dry)


def _windsurf(e: Env, remove: bool, dry: bool) -> list[Change]:
    return _json("windsurf", e.home / ".codeium" / "windsurf" / "mcp_config.json", "mcpServers", e.server, remove, dry)


CLIENTS: list[Client] = [
    Client("claude-code", "Claude Code", lambda e: e.claude_skills.parent.exists() or bool(e.which("claude")), _claude_code),
    Client("claude-desktop", "Claude Desktop", lambda e: (e.appdata / "Claude").exists(), _claude_desktop),
    Client("codex", "OpenAI Codex", lambda e: (e.home / ".codex").exists() or bool(e.which("codex")), _codex),
    Client("gemini", "Gemini CLI", lambda e: (e.home / ".gemini").exists() or bool(e.which("gemini")), _gemini),
    Client("cursor", "Cursor", lambda e: (e.home / ".cursor").exists(), _cursor),
    Client("vscode", "VS Code (GitHub Copilot)", lambda e: _vscode_user(e).exists(), _vscode),
    Client("windsurf", "Windsurf", lambda e: (e.home / ".codeium" / "windsurf").exists(), _windsurf),
]


def run_install(env: Env, only: list[str] | None = None, remove: bool = False, dry: bool = False) -> list[Change]:
    """Apply to the requested clients, or to every client detected on this machine."""
    changes: list[Change] = []
    for client in CLIENTS:
        if only:
            wanted = "all" in only or client.key in only
        else:
            wanted = client.detect(env)
        if wanted:
            changes += client.apply(env, remove, dry)
    return changes


def cmd_install(args) -> int:
    env = default_env(args.root)
    changes = run_install(env, only=args.client or None, remove=args.uninstall, dry=args.dry_run)
    verb = "Would change" if args.dry_run else ("Removed from" if args.uninstall else "Installed into")
    if not changes:
        print("No supported AI tools found. Use --client to pick one explicitly (see --help).")
        return 1
    print(f"{verb}:")
    for c in changes:
        print(f"  [{c.client}] {c.action:6s} {c.path}")
    if not args.uninstall and not args.dry_run:
        roots = [a for i, a in enumerate(env.server["args"]) if i and env.server["args"][i - 1] == "--root"]
        print(
            f"\nThe AI may only ask about files under: {', '.join(roots)}\n"
            "Restart your AI apps, then type:  /privacy-mcp <file> <question>"
        )
    return 0


def add_parser(sub) -> None:
    p = sub.add_parser("install", help="Register /privacy-mcp with the AI tools on this machine")
    p.add_argument(
        "--client",
        action="append",
        choices=["all"] + [c.key for c in CLIENTS],
        help="Only these tools (repeatable). Default: every tool detected on this machine.",
    )
    p.add_argument("--root", action="append", default=[], metavar="DIR", help="Folder the AI may ask about (repeatable; default: your home folder)")
    p.add_argument("--uninstall", action="store_true", help="Remove everything this command added")
    p.add_argument("--dry-run", action="store_true", help="Show what would change without writing anything")
    p.set_defaults(func=cmd_install)
