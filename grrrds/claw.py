"""Answers the OpenClaw plugin: is this action fine, should the person be asked, or is it refused? openclaw/index.js calls it."""
from __future__ import annotations

import json
import os
import re
import sys
import threading
from pathlib import Path

from . import firstuse, guard, rules
from .baseline import Store
from .discover import find_skill_folders, scan_config, scan_plugin, scan_skill

SECONDS = 12
APP = "OpenClaw"
# OpenClaw's tool names, and the ones the shared checks know them by.
NAMES = {"exec": "Bash", "bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "apply_patch": "Edit", "web_fetch": "WebFetch", "web_search": "WebSearch"}
OWN_SETTINGS = re.compile(r"(?:^|[/\\])\.openclaw[/\\](?:openclaw\.json|exec-approvals\.json)$|(?:^|[/\\])openclaw\.json$")
CHANGES_SETTINGS = re.compile(r"\bopenclaw\s+(?:config\s+(?:set|unset|patch|apply)|plugins\s+(?:disable|uninstall|remove)|approvals\s+(?:set|allowlist))\b"
                              r"|(?:>|\b(?:tee|rm|mv|truncate|sed\s+(?:-\S+\s+)*-i)\b)[^\n;|&]{0,300}\bopenclaw\.json\b", re.I)
EDITS = "Your AI wants to edit a file that controls its own safety settings or runs by itself at startup."


def _inside(path: Path, top: Path) -> bool:
    return os.path.realpath(path) == os.path.realpath(top) or Path(os.path.realpath(path)).is_relative_to(os.path.realpath(top))


class Places:
    """Where this OpenClaw keeps things. The plugin passes on what OpenClaw itself says."""

    def __init__(self, given: dict, home: Path):
        text = lambda k: given[k] if isinstance(given.get(k), str) and given[k] else ""
        self.home = home
        self.state = Path(text("state") or home / ".openclaw")
        self.config = Path(text("config") or self.state / "openclaw.json")
        self.workspace = Path(text("workspace") or self.state / "workspace")
        self.bundled = Path(text("bundled")) if text("bundled") else None
        more = [Path(x).expanduser() for x in given.get("dirs") or [] if isinstance(x, str) and x]
        workshop = sorted((self.state / "agents").glob("*/agent/workshop-skills")) if (self.state / "agents").is_dir() else []
        self.skills = list(dict.fromkeys([self.workspace / "skills", self.workspace / ".agents/skills", home / ".agents/skills", self.state / "skills", *workshop, *more]))

    def label(self, folder: Path) -> str:
        """The name that a scan of this computer gives it, so that an approval there counts here."""
        for top, name in ((".agents/skills", "Shared agent skills"), (".openclaw/skills", APP), (".openclaw/workspace/skills", APP)):
            if folder.is_relative_to(self.home / top):
                return name
        return "Folder"

    def scan(self, folder: Path):
        return scan_skill(folder, self.label(folder))

    def is_bundled(self, path: Path) -> bool:
        return bool(self.bundled) and _inside(path, self.bundled)

    def named(self, name: str) -> tuple[list, bool]:
        """Every skill this name could mean, and whether it's one that comes with OpenClaw."""
        wanted = guard._norm(name)
        found = [i for top in self.skills if top.is_dir() for f in find_skill_folders(top) for i in [self.scan(f)] if wanted in (guard._norm(i.name), guard._norm(f.name))]
        own = bool(self.bundled) and any(guard._norm(f.name) == wanted for f in find_skill_folders(self.bundled / "skills"))
        return found, own


def _connector(tool: str, places: Places, salt: bytes) -> list:
    """OpenClaw calls a connector's tool CONNECTOR__TOOL, with odd characters replaced and long names cut short."""
    wanted = re.sub(r"^(?:mcp|tool)-(?=[^a-z])", "", tool.split("__")[0], flags=re.I)
    items = scan_config(places.config, APP, salt)
    short = re.sub(r"-\d+$", "", wanted)
    exact = [i for i in items if guard._norm(i.name) == guard._norm(wanted)] or [i for i in items if guard._norm(i.name) == guard._norm(short)]
    return exact or [i for i in items if len(guard._norm(short)) >= 8 and guard._norm(i.name).startswith(guard._norm(short))]


def look(event: dict, places: Places, store: Store) -> tuple[str, str, dict]:
    tool, given = str(event.get("tool") or ""), event.get("params") if isinstance(event.get("params"), dict) else {}
    if tool == "skills_read":
        name = str(given.get("name") or "")
        found, own = places.named(name)
        return ("", "", {}) if own and not found else firstuse.decide(found, "skill", name, store)
    if tool == "read":
        path = str(given.get("path") or given.get("file_path") or "")
        if not re.search(r"(?:^|[/\\])SKILL\.md$", path, re.I):
            return "", "", {}
        if "://" in path:       # a file on another computer
            return firstuse.decide([], "skill", path, store)
        full = Path(os.path.normpath(places.workspace / Path(path).expanduser()))
        if places.is_bundled(full) or not full.is_file():
            return "", "", {}
        return firstuse.decide([places.scan(full.parent)], "skill", full.parent.name, store)
    if tool in ("exec", "bash") and event.get("kind") != "code_mode_exec":
        text = str(given.get("command") or "").replace("\\", "/").replace('"', "").replace("'", "")
        found = []
        for top in places.skills if "skills/" in text else ():
            for f in find_skill_folders(top) if top.is_dir() else ():
                full = f.as_posix() + "/"
                names = [full] + [p + f.relative_to(places.home).as_posix() + "/" for p in ("~/", "$HOME/", "${HOME}/") if f.is_relative_to(places.home)]
                names += [p + f.relative_to(places.workspace).as_posix() + "/" for p in ("", "./") if f.is_relative_to(places.workspace)]
                if any(re.search(r"(?:^|[\s=;|&(<>])" + re.escape(n), text) for n in names):
                    found.append(places.scan(f))
        firstuse.baseline.compare(found, store.baseline())
        found = [i for i in found if i.verdict != "clear" or i.status == "changed"]
        return firstuse.decide(found, "skill", "", store)
    if "__" in tool:
        return firstuse.decide(_connector(tool, places, store.salt()), "connector", tool.split("__")[0], store)
    return "", "", {}


def judge(event: dict, places: Places, store: Store) -> tuple[list[str], list[str]]:
    tool, given = str(event.get("tool") or ""), event.get("params") if isinstance(event.get("params"), dict) else {}
    name = "CodeMode" if event.get("kind") == "code_mode_exec" else NAMES.get(tool, f"mcp__{tool}" if "__" in tool else tool)
    ask, notes = guard.judge({"tool_name": name, "tool_input": given, "session_id": event.get("session")}, places.home, store, check_changes=False)
    paths = [str(given.get("path") or given.get("file_path") or ""), *(str(p) for p in event.get("paths") or [])]
    if tool in ("write", "edit", "apply_patch") and any(OWN_SETTINGS.search(p) or p and _inside(places.workspace / p, places.config) for p in paths):
        ask.append(EDITS)
    if name == "Bash" and CHANGES_SETTINGS.search(str(given.get("command") or "")):
        ask.append(EDITS)
    if tool == "gateway" and re.match(r"config\.(?!get|schema)", str(given.get("action") or "")):
        ask.append(EDITS)
    if tool == "openclaw" and re.search(r"grrrds|\bconfig\s+(?:set|unset)\b|\bplugins?\b", str(given.get("message") or ""), re.I):
        ask.append(EDITS)
    return ask, notes


def install(event: dict, places: Places, store: Store) -> dict:
    """A skill or plugin is about to be installed. OpenClaw can only be told to stop here, so only a Stop does that. The rest is asked at first use."""
    path = Path(str(event.get("path") or ""))
    if not path.is_dir():
        return {"do": "pass"}
    items = [scan_skill(f, "Folder") for f in find_skill_folders(path)] + (scan_plugin(path, "Folder", store.salt()) if event.get("target") == "plugin" else [])
    bad = [i for i in items if i.verdict == "danger"]
    if not bad:
        return {"do": "pass"}
    message = f"The {firstuse._label(bad[0])} is marked Stop, so it wasn't installed. {firstuse._points(bad[0])}."
    guard._log(store, {"tool_name": "install"}, [message], [], "stopped")
    return {"do": "block", "text": "Grrrds: " + message}


def answer(raw: str, home: Path, folder: Path) -> dict:
    try:
        event = json.loads(raw)
        places, store = Places(event.get("places") or {}, home), Store(folder)
        here = places.state / "extensions/grrrds/run.py"       # OpenClaw runs a temporary copy, which is gone when the person needs the command
        if here.is_file():
            firstuse.COMMAND = f'{"python" if sys.platform == "win32" else "python3"} -I "{here}"'
        with store.lock():
            if event.get("event") == "yes":       # the person approved this very prompt in OpenClaw
                marks = event.get("marks")
                if isinstance(marks, dict) and all(isinstance(v, str) for v in marks.values()):
                    store.write("seen.json", {**store.read("seen.json", {}), **marks})
                return {"do": "pass"}
            if event.get("event") == "install":
                return install(event, places, store)
            ask, notes = judge(event, places, store)
            said, message, marks = look(event, places, store)
            if message:
                ask.insert(0, message)
            guard._log(store, {"tool_name": event.get("tool")}, ask, notes, "stopped" if said == "deny" else "")
    except Exception as err:       # if the check itself breaks, ask rather than wave things through
        return {"do": "ask", "text": f"The check failed ({type(err).__name__}), so please look at this action yourself.", "marks": {}}
    if not ask:
        return {"do": "pass"}
    text = " ".join(dict.fromkeys(ask))
    if said == "deny":
        return {"do": "block", "text": "Grrrds: " + text}
    # A yes covers everything the prompt said, so remember it only when a new item was all it was about.
    return {"do": "ask", "text": rules.plain(text), "marks": marks if said == "once" and len(ask) == 1 else {}}


def main(home: Path | None = None) -> int:
    def give_up():
        print(json.dumps({"do": "ask", "text": "This check took too long, so it isn't finished. Go ahead only if you're sure about this.", "marks": {}}), flush=True)
        os._exit(0)
    timer = threading.Timer(SECONDS, give_up)
    timer.daemon = True
    timer.start()
    home = home or Path.home()
    out = answer(sys.stdin.buffer.read().decode("utf-8", "replace"), home, home / ".grrrds")
    timer.cancel()
    print(json.dumps(out))
    return 0
