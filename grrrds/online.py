"""The only part that goes online, and only after you type --online. It asks two public services for the newest version
numbers. It sends the names of the AI tools it looks up, and nothing about this computer. The Hermes plugin leaves it out."""
from __future__ import annotations

import json
import os
import subprocess
import urllib.request

from .freshness import NPM, _nums


def _get(url: str) -> dict:
    if not url.startswith("https://"):
        raise ValueError("only secure addresses")
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "grrrds"}), timeout=8) as r:
        return json.loads(r.read(2_000_000))


def newest() -> tuple[dict, list[str]]:
    """Returns ({tool: version}, names that couldn't be looked up)."""
    out, failed = {}, []
    asks = {key: (f"https://registry.npmjs.org/-/package/{name.replace('/', '%2f')}/dist-tags", "latest") for key, name in NPM.items()}
    asks |= {"hermes": ("https://api.github.com/repos/NousResearch/hermes-agent/releases/latest", "tag_name"),
             "ollama": ("https://api.github.com/repos/ollama/ollama/releases/latest", "tag_name")}
    for key, (url, field) in asks.items():
        try:
            version = str(_get(url)[field]).lstrip("v")
            if not _nums(version) or (key == "hermes" and _nums(version)[0] > 2000):     # its older release names are dates
                raise ValueError
            out[key] = version[:30]
        except (OSError, ValueError, KeyError, TypeError):
            failed.append(key)
    return out, failed


def run(command: list[str]) -> str:
    """Asks an installed program for its version. Used only when its files don't say."""
    if command[0] == "powershell":
        command = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe"), *command[1:]]
    # Never start something that only happens to be in the current folder, such as a download named "codex".
    elif not os.path.isabs(command[0]) or os.path.realpath(os.path.dirname(command[0])) == os.path.realpath(os.getcwd()):
        return ""
    try:
        return subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=False, stdin=subprocess.DEVNULL).stdout[:4000]
    except (OSError, subprocess.SubprocessError):
        return ""
