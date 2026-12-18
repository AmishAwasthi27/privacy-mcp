"""
Local consent window — the human approval step that works in ANY AI client.

MCP elicitation (the client asking the user) is not supported by every
client, and the agent-skill path has no MCP at all. Without another channel
the server could only refuse. This window is owned by the privacy engine,
not by the AI client, so a model cannot fake or skip it.

Run as a separate process (`python -m consent_layer.dialog`) so Tk never
touches the MCP server's stdio or threads. The payload arrives on stdin.
Exit codes: 0 approved, 1 declined/closed, 3 no display available.
"""

from __future__ import annotations

import subprocess
import sys

APPROVED, DECLINED, UNAVAILABLE = 0, 1, 3
TIMEOUT_SECONDS = 600


def ask_local_consent(message: str, command: list[str] | None = None, timeout: int = TIMEOUT_SECONDS) -> bool | None:
    """True = approved, False = declined or timed out, None = no window possible.
    `command` is for tests only; it is never taken from the AI or the environment."""
    cmd = command or [sys.executable, "-m", "consent_layer.dialog"]
    try:
        proc = subprocess.run(cmd, input=message, text=True, encoding="utf-8", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    except OSError:
        return None
    if proc.returncode == APPROVED:
        return True
    if proc.returncode == UNAVAILABLE:
        return None
    return False


def _show(message: str) -> int:
    try:
        import tkinter as tk
        from tkinter import scrolledtext

        root = tk.Tk()
    except Exception:  # no Tk, or no display (headless server, SSH session)
        return UNAVAILABLE

    result = {"code": DECLINED}
    root.title("privacy-mcp — approve what is sent to the AI")
    root.geometry("820x600")
    root.attributes("-topmost", True)
    tk.Label(
        root,
        text="Review EXACTLY what will be sent to the AI. Nothing is sent unless you click Send.",
        font=("Segoe UI", 11, "bold"),
        wraplength=780,
        justify="left",
    ).pack(padx=12, pady=(12, 6), anchor="w")
    box = scrolledtext.ScrolledText(root, wrap="word", font=("Consolas", 10))
    box.insert("1.0", message)
    box.configure(state="disabled")
    box.pack(fill="both", expand=True, padx=12)

    def finish(code: int) -> None:
        result["code"] = code
        root.destroy()

    bar = tk.Frame(root)
    bar.pack(fill="x", padx=12, pady=12)
    tk.Button(bar, text="Don't send", width=14, command=lambda: finish(DECLINED)).pack(side="right", padx=(8, 0))
    tk.Button(bar, text="Send to AI", width=14, command=lambda: finish(APPROVED)).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", lambda: finish(DECLINED))
    root.bind("<Escape>", lambda _e: finish(DECLINED))
    root.lift()
    root.focus_force()
    root.mainloop()
    return result["code"]


if __name__ == "__main__":
    sys.stdin.reconfigure(encoding="utf-8")
    sys.exit(_show(sys.stdin.read()))
