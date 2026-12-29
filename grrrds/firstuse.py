"""Asks before something new is used for the first time in Claude Code.

- Approved in your terminal: stays silent.
- New, no known problems: asks once. Your yes, given in Claude Code's own prompt, is remembered until the item changes.
- Marked Check, or changed: asks every time, until you approve it in your terminal.
- Marked Stop: refused, until you approve it in your terminal.

A remembered yes isn't an approval: it never covers a warning.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

from . import baseline, rules
from .baseline import Store
from .discover import (Item, YamlError, _parse, find_command_files, find_skill_folders, plugin_of, plugin_roots, scan_command, scan_config,
                       scan_hooks, scan_plugin, scan_skill)
from .rules import plain

# In these modes nobody is asked, so a finished action doesn't mean that someone said yes.
UNATTENDED = {"bypassPermissions", "dontAsk"}
KEEP_PENDING = 24 * 3600
COMMAND = "grrrds"       # how to start it in a terminal. The Claude Code plugin puts its own path here.


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def project_folders(cwd: str | None, home: Path) -> list[Path]:
    """The open folder and those above it, up to the project's top. Claude Code reads settings from all of them."""
    if not cwd or not os.path.isabs(cwd):
        return []
    here = Path(cwd)
    out = []
    for p in [here, *here.parents][:12]:
        if p == home or p == Path(p.anchor):
            break
        out.append(p)
        if (p / ".git").exists():
            break
    return out


def _named(path: Path, wanted: str) -> bool:
    """Whether a skill folder goes by this name. Reads only the top of its main file."""
    if path.name.lower() == wanted:
        return True
    if rules.is_key_file(path / "SKILL.md"):          # a link that leads to one
        return False
    try:
        with (path / "SKILL.md").open("rb") as fh:
            head = fh.read(4000).decode("utf-8", "replace")
    except OSError:
        return False
    m = re.search(r"^name:[ \t]*[\"']?([^\"'\r\n]{1,80})", head, re.M)
    return bool(m) and m.group(1).strip().lower() == wanted


def _plugin_name(root: Path) -> str:
    try:
        info = _parse(root / ".claude-plugin/plugin.json")
    except (OSError, ValueError, YamlError):
        info = None
    return str(info.get("name") or root.name) if isinstance(info, dict) else root.name


def find_skill(name: str, home: Path, cwd: str | None) -> list[Item]:
    """Every skill or command file that this name could mean. If two share a name, both are checked."""
    owner, _, short = name.strip().lstrip("/").rpartition(":")
    wanted = short.lower()
    if not wanted:
        return []
    found: list[Item] = []
    if owner:
        for root in plugin_roots(home):
            if _plugin_name(root).lower() == owner.split(":")[0].lower():
                found += [scan_skill(p, "Claude Code plugin") for p in find_skill_folders(root) if _named(p, wanted)]
                found += [scan_command(p, "Claude Code plugin") for p in find_command_files(root / "commands") if p.stem.lower() == wanted]
    if not found:       # a command in a subfolder is also written FOLDER:NAME
        for top, app in [(home, "Claude Code"), *((p, "Folder") for p in project_folders(cwd, home))]:
            found += [scan_skill(p, app) for p in find_skill_folders(top / ".claude/skills") if _named(p, wanted)]
            found += [scan_command(p, app) for p in find_command_files(top / ".claude/commands") if p.stem.lower() == wanted]
    return found


def find_agent(name: str, home: Path, cwd: str | None) -> list[Item]:
    """Every subagent file that this name could mean. The ones built into Claude Code have no file."""
    owner, _, short = name.strip().rpartition(":")
    wanted = short.lower()

    def files(folder: Path) -> list[Path]:
        out = []
        for p in find_command_files(folder):
            if rules.is_key_file(p):
                continue
            try:
                with p.open("rb") as fh:
                    m = re.search(r"^name:[ \t]*[\"']?([^\"'\r\n]{1,80})", fh.read(4000).decode("utf-8", "replace"), re.M)
            except OSError:
                m = None
            if wanted in (p.stem.lower(), m.group(1).strip().lower() if m else ""):
                out.append(p)
        return out
    if not wanted:
        return []
    if owner:
        return [scan_command(p, "Claude Code plugin") for root in plugin_roots(home) if _plugin_name(root).lower() == owner.split(":")[0].lower()
                for p in files(root / "agents")]
    return [scan_command(p, app) for top, app in [(home, "Claude Code"), *((p, "Folder") for p in project_folders(cwd, home))]
            for p in files(top / ".claude/agents")]


def find_connector(tool: str, home: Path, cwd: str | None, salt: bytes) -> list[Item]:
    wanted = _norm(tool.split("__")[1])
    folders = project_folders(cwd, home)
    items = scan_config(home / ".claude.json", "Claude Code", salt)
    # The same file lists connectors for each project. Another project's aren't in use here.
    items = [i for i in items if "#" not in i.path or not folders or Path(i.path.split("#", 1)[1]) in folders]
    for p in folders:
        items += scan_config(p / ".mcp.json", "Folder", salt)
    found = [i for i in items if _norm(i.name) == wanted]
    if not found and wanted.startswith("plugin"):
        for root in plugin_roots(home):
            if wanted.startswith("plugin" + _norm(_plugin_name(root))):
                found += [i for i in scan_plugin(root, "Claude Code plugin", salt)
                          if i.kind == "connector" and "plugin" + _norm(i.name) == wanted]
    return found


def find_scripts(command: str, home: Path, cwd: str | None) -> list[Item]:
    """Skills whose own files a command names. Running a flagged skill's script directly shouldn't be a way around the check."""
    text = command.replace("\\", "/").replace('"', "").replace("'", "")
    if "skills/" not in text:
        return []
    found, places = [], [(home / ".claude/skills", "Claude Code"), *((p / ".claude/skills", "Folder") for p in project_folders(cwd, home))]
    places += [(root, "Claude Code plugin") for root in plugin_roots(home) if root.as_posix() in text]
    for top, app in places:
        for path in find_skill_folders(top):
            full = path.as_posix() + "/"
            near = path.relative_to(home).as_posix() + "/" if path.is_relative_to(home) else full
            here = path.relative_to(cwd).as_posix() + "/" if cwd and path.is_relative_to(cwd) else full
            if any(re.search(r"(?:^|[\s=;|&(<>])" + re.escape(w), text) for w in (full, here, "~/" + near, "$HOME/" + near, "${HOME}/" + near, "./" + here)):
                found.append(scan_skill(path, app))
    return found


def _how(item: Item, force: bool = False) -> str:
    folder = ""
    if item.app == "Folder":
        path = Path(item.path.split("#")[0])
        top = next((p.parent for p in path.parents if p.name == ".claude"), path.parent)
        folder = f' --folder "{plain(str(top))}"'
    return f"{COMMAND} trust {item.id}{folder}" + (" --force" if force else "")


def _points(item: Item) -> str:
    return "; ".join(dict.fromkeys(f.title for f in item.findings if f.level in ("medium", "high")))[:300]


def _label(item: Item) -> str:
    kind = "subagent" if item.kind == "skill" and item.path.endswith(".md") and "agents" in Path(item.path).parts else item.kind
    return f"{kind} “{plain(item.name)[:80]}”"


def look(event: dict, home: Path, store: Store) -> tuple[str, str, dict]:
    """Returns (answer, message, what to remember if the person says yes). The answer is "", "ask", "once" or "deny"."""
    typed = event.get("hook_event_name") == "UserPromptExpansion"
    tool = "Skill" if typed else str(event.get("tool_name") or "")
    given = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    if typed and event.get("expansion_type") == "mcp_prompt":
        # Written mcp__CONNECTOR__PROMPT, or CONNECTOR:PROMPT.
        name = str(event.get("command_name") or "").lstrip("/")
        tool = name if name.startswith("mcp__") and name.count("__") >= 2 else f"mcp__{name.split(':')[0]}__prompt"
    if tool == "Skill":
        name = str((event.get("command_name") if typed else given.get("skill") or given.get("command") or given.get("name")) or "")
        if typed and event.get("command_source") in ("builtin", "bundled"):
            return "", "", {}
        kind, found = "skill", find_skill(name, home, cwd)
    elif tool.startswith("mcp__") and tool.count("__") >= 2:
        name = tool.split("__")[1]
        kind, found = "connector", find_connector(tool, home, cwd, store.salt())
    elif tool in ("Agent", "Task"):
        name, kind = str(given.get("subagent_type") or ""), "subagent"
        found = find_agent(name, home, cwd)
        if not found:         # built into Claude Code
            return "", "", {}
    elif tool in ("Bash", "PowerShell", "Monitor"):
        name, kind = "", "skill"
        found = find_scripts(str(given.get("command") or ""), home, cwd)
        baseline.compare(found, store.baseline())
        # Claude Code has its own prompt for commands. Only a warning or a change adds one here.
        found = [i for i in found if i.verdict != "clear" or i.status == "changed"]
        if not found:
            return "", "", {}
    else:
        return "", "", {}
    if not found and typed and kind == "skill":      # part of Claude Code itself: only those have no file to look at
        return "", "", {}
    return decide(found, kind, name, store)


def decide(found: list[Item], kind: str, name: str, store: Store) -> tuple[str, str, dict]:
    """What to say about the items that a name could mean. The same answers as look()."""
    seen = store.read("seen.json", {})
    if not found:
        if not name:
            return "", "", {}
        key = f"{kind}|not on this computer|{name.lower().lstrip('/')}"
        if key in seen:
            return "", "", {}
        return "once", (f"First use of the {kind} “{plain(name)[:80]}”. Its files or settings aren't on this computer where Grrrds can read them, "
                        "so it hasn't been checked. It may be built in, or added online. Go ahead only if you recognize it."), {key: "unchecked"}
    found = list({i.key: i for i in found}.values())
    baseline.compare(found, store.baseline())
    waiting = [i for i in found if i.status != "trusted"]
    if not waiting:
        return "", "", {}
    worst = max(waiting, key=lambda i: (("clear", "review", "danger").index(i.verdict), i.status == "changed"))
    if worst.verdict == "danger":
        state = "has changed since you approved it, and is now" if worst.status == "changed" else "is"
        return "deny", (f"The {_label(worst)} {state} marked Stop, so it wasn't used. {_points(worst)}. "
                        f"If you're sure about it, run this in your own terminal: {_how(worst, force=True)}"), {}
    if worst.status == "changed":
        return "ask", f"The {_label(worst)} has changed since you approved it. {_points(worst)}. To approve the new version, run in your own terminal: {_how(worst)}", {}
    if worst.verdict == "review":
        return "ask", (f"First use of the {_label(worst)}, which is marked Check. {_points(worst)}. "
                       f"To approve it, run in your own terminal: {_how(worst)}"), {}
    new = {i.key: i.fingerprint for i in waiting if seen.get(i.key) != i.fingerprint}
    if not new:
        return "", "", {}
    return "once", f"First use of the {_label(worst)}. No known problems found, but you haven't used it before. Go ahead only if you added it.", new


def remember_question(event: dict, store: Store, marks: dict) -> None:
    """Notes what was asked. It only counts once the action has finished, which means that someone said yes."""
    call = str(event.get("tool_use_id") or "")
    if not call or not marks or event.get("permission_mode") in UNATTENDED:
        return
    now = int(time.time())
    asked = {k: v for k, v in store.read("asked.json", {}).items() if isinstance(v, dict) and now - v.get("time", 0) < KEEP_PENDING}
    asked[call] = {"time": now, "marks": marks}
    store.write("asked.json", dict(list(asked.items())[-200:]))


def finished(event: dict, store: Store) -> None:
    """An action that Grrrds asked about went ahead, so don't ask about the same version again."""
    asked = store.read("asked.json", {})
    entry = asked.pop(str(event.get("tool_use_id") or ""), None)
    if not isinstance(entry, dict):
        return
    if event.get("permission_mode") not in UNATTENDED:
        store.write("seen.json", {**store.read("seen.json", {}), **entry["marks"]})
    store.write("asked.json", asked)


def typed(event: dict, home: Path, store: Store) -> tuple[str, str]:
    """You typed /NAME yourself. Claude Code can't ask here, only stop. So a new item is stopped once: sending it again is your yes."""
    answer, message, marks = look(event, home, store)
    if not answer:
        return "", ""
    if answer == "once":
        store.write("seen.json", {**store.read("seen.json", {}), **marks})
        return "once", message + " To go ahead, send it again."
    return answer, message


def newcomers(event: dict, home: Path, store: Store) -> str:
    """At the start of a session: connectors and automatic commands can start by themselves, before anything uses them. So say what's new."""
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    salt, folders = store.salt(), project_folders(cwd, home)
    items = [i for i in scan_config(home / ".claude.json", "Claude Code", salt)
             if "#" not in i.path or Path(i.path.split("#", 1)[1]) in folders]
    items += [i for n in ("settings.json", "settings.local.json") for i in scan_hooks(home / ".claude" / n, "Claude Code")]
    for p in folders:
        items += scan_config(p / ".mcp.json", "Folder", salt)
        items += [i for n in ("settings.json", "settings.local.json") for i in scan_hooks(p / ".claude" / n, "Folder")]
    here = Path(__file__).resolve().parents[1]
    for root in plugin_roots(home, listed_only=True):
        if root.resolve() == here:       # this very plugin
            continue
        items += scan_plugin(root, "Claude Code plugin", salt)
    items = list({i.key: i for i in items}.values())
    baseline.compare(items, store.baseline())
    seen, told = store.read("seen.json", {}), store.read("told.json", {})
    new = [i for i in items if i.status != "trusted" and told.get(i.key) != i.fingerprint
           and (i.verdict != "clear" or seen.get(i.key) != i.fingerprint)]
    if not new:
        return ""
    store.write("told.json", {**told, **{i.key: i.fingerprint for i in new}})
    order = {"danger": 0, "review": 1, "clear": 2}
    new.sort(key=lambda i: order[i.verdict])
    words = {"danger": "Stop", "review": "Check", "clear": "no known problems"}
    names = {"connector": "connector", "hook": "automatic command"}
    lines = [f"- {names.get(i.kind, i.kind)} “{plain(i.name)[:80]}”: {words[i.verdict]}" + (", changed" if i.status == "changed" else ", new")
             + (f". {_points(i)}" if i.verdict != "clear" else "") for i in new[:5]]
    more = f"\n- and {len(new) - 5} more" if len(new) > 5 else ""
    return ("Grrrds: these can start by themselves, and you haven't approved them:\n" + "\n".join(lines) + more
            + f"\nIf you don't recognize one, remove it. To see everything, run in your own terminal: {COMMAND} scan --open"
            + ("" if store.baseline() else f"\nFirst time here? To approve what you already have, except anything marked Stop: {COMMAND} trust --all"))

