"""Claude Code's own part of the guard: answers its hooks, and switches them on and off in its settings.

Claude Code calls this before each tool use. The Hermes plugin leaves this file out.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import firstuse
from .baseline import Store, replace
from .discover import _hooks
from .guard import _log, judge


def _answer(kind: str, decision: str, reason: str) -> str:
    """Puts an answer in the form Claude Code expects. A typed command can only be stopped, not asked about."""
    if kind == "UserPromptExpansion":
        return json.dumps({"decision": "block", "reason": "Grrrds: " + reason})
    if kind == "SessionStart":
        return json.dumps({"systemMessage": reason})
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": "Grrrds: " + reason}})


def too_slow(raw: str) -> str:
    """Claude Code carries on without an answer that takes too long. A huge skill must not get through that way, so ask instead."""
    try:
        kind = str(json.loads(raw).get("hook_event_name") or "PreToolUse")
    except (ValueError, AttributeError, RecursionError):
        kind = "PreToolUse"
    if kind in ("PostToolUse", "SessionStart"):
        return ""
    return _answer(kind, "ask", "This check took too long, so it isn't finished. Go ahead only if you're sure about this.")


def respond(raw: str, home: Path, store_folder: Path) -> str:
    """Turns Claude Code's message into an answer. Empty means no opinion."""
    kind = ""
    try:
        event = json.loads(raw)
        kind = str(event.get("hook_event_name") or "PreToolUse")
        store = Store(store_folder)
        with store.lock():
            if kind == "PostToolUse":
                firstuse.finished(event, store)
                return ""
            if kind == "SessionStart":
                text = firstuse.newcomers(event, home, store)
                return _answer(kind, "", text) if text else ""
            if kind == "UserPromptExpansion":
                answer, message = firstuse.typed(event, home, store)
                _log(store, {"tool_name": "Skill"}, [message] if answer else [], [], "stopped" if answer == "deny" else "")
                return _answer(kind, "", message) if answer else ""
            ask, notes = judge(event, home, store)
            answer, message, marks = firstuse.look(event, home, store)
            if message:
                ask.insert(0, message)
            if answer == "once":      # a yes to this prompt covers everything it said, so remember it only when this was all it said
                firstuse.remember_question(event, store, marks if len(ask) == 1 else {})
            _log(store, event, ask, notes, "stopped" if answer == "deny" else "")
        decision = "deny" if answer == "deny" else "ask"
    except Exception as err:   # if the guard itself breaks, ask rather than wave things through
        if kind == "PostToolUse":
            return ""
        ask, decision = [f"The guard couldn't check this action ({type(err).__name__}), so please look at it yourself."], "ask"
        if kind == "UserPromptExpansion":
            ask = [f"The guard couldn't check this command ({type(err).__name__}), so it was stopped. See what's wrong with: {firstuse.COMMAND} scan"]
    if not ask:
        return ""
    return _answer(kind, decision, " ".join(dict.fromkeys(ask)))


# --- switching the guard on and off -------------------------------------------

def _settings(home: Path) -> tuple[Path, dict]:
    path = home / ".claude" / "settings.json"
    if path.is_symlink():        # kept with someone's dotfiles: change the real file and leave the link alone
        path = path.resolve()
    data = json.loads(path.read_text("utf-8-sig")) if path.exists() else {}
    hooks = data.get("hooks", {}) if isinstance(data, dict) else None
    if not isinstance(hooks, dict) or not all(isinstance(hooks.get(e, []), list) for e in EVENTS):
        raise ValueError("unexpected contents")
    return path, data


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_name("settings.json.grrrds-backup")
        backup.write_bytes(path.read_bytes())
        os.chmod(backup, path.stat().st_mode & 0o777)
    tmp = path.with_name("settings.json.grrrds-tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", "utf-8")
    if path.exists():
        os.chmod(tmp, path.stat().st_mode & 0o777)
    replace(tmp, path)


def _is_ours(group) -> bool:
    entries = group.get("hooks") if isinstance(group, dict) else None
    commands = [str(h.get("command", "")) for h in entries if isinstance(h, dict)] if isinstance(entries, list) else []
    return any("grrrds" in c and "guard run" in c for c in commands)


EVENTS = {"PreToolUse": "*", "PostToolUse": "Skill|Agent|Task|mcp__.*", "UserPromptExpansion": "", "SessionStart": ""}


def is_own(home: Path, item) -> bool:
    """Whether a found hook is exactly one that turn_on saved."""
    _, data = _settings(home)
    ours = {e: [g for g in data.get("hooks", {}).get(e, []) if _is_ours(g)] for e in EVENTS}
    return any(i.fingerprint == item.fingerprint and i.name == item.name for i in _hooks(ours, Path(item.path), "Claude Code"))


def turn_on(home: Path, command: str) -> Path:
    path, data = _settings(home)
    for event, matcher in EVENTS.items():
        groups = data.setdefault("hooks", {}).setdefault(event, [])
        groups[:] = [g for g in groups if not _is_ours(g)]
        hook = {"type": "command", "command": command, "timeout": 20}
        if event in ("PreToolUse", "UserPromptExpansion"):
            hook["onFailure"] = "block"      # newer versions of Claude Code then stop, instead of carrying on without the guard
        groups.append({"matcher": matcher, "hooks": [hook]} if matcher else {"hooks": [hook]})
    _save(path, data)
    return path


def turn_off(home: Path) -> bool:
    path, data = _settings(home)
    hooks, found = data.get("hooks", {}), False
    for event in list(hooks):
        if not isinstance(hooks[event], list):
            continue
        kept = [g for g in hooks[event] if not _is_ours(g)]
        found = found or len(kept) != len(hooks[event])
        if kept or not hooks[event]:
            hooks[event] = kept
        else:
            del hooks[event]
    if not found:
        return False
    if not hooks:
        del data["hooks"]
    _save(path, data)
    return True
