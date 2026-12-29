from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from . import __version__, attacks, baseline, claudecode, dashboard, firstuse, guard, extensions, freshness, online, report, sample, setupcheck
from .discover import discover
from .rules import plain

try:
    from . import demo
except ImportError:       # the plugins leave it out, because its made-up attacks look real to a security scan
    demo = None
try:
    from . import preview
except ImportError:      # the plugins leave this out too: it goes online
    preview = None

WORDS = report.WORDS
GUARD_SECONDS = 12       # less than the time that Claude Code allows


def run_scan(home: Path, store: baseline.Store, extra: list[Path]):
    items = discover(home, extra, store.salt()) + extensions.discover(home, store)
    gone = baseline.compare(items, store.baseline())
    order = {"danger": 0, "review": 1, "clear": 2}
    items.sort(key=lambda i: (order[i.verdict], i.name.lower()))
    return items, gone


def show(items, gone, preview=False) -> None:
    print(f"\n{report.headline(items)}  ({len(items)} checked)\n")
    for item in items:
        if item.verdict == "clear":
            continue
        print(f"{WORDS[item.verdict].upper():6} {plain(item.name)}  [{report.KINDS[item.kind]}{'' if preview else f', {item.app}'}]" + ("" if preview else f"  id {item.id}"))
        for f in item.findings:
            if f.level != "info":
                print(f"         - {f.title}" + (f"  ({plain(f.where)})" if f.where else ""))
        if item.kind == "extension" and item.verdict == "danger" and extensions.remove_command(item):
            print(f"         To remove it: {extensions.remove_command(item)}")
    clear = [i for i in items if i.verdict == "clear"]
    if clear:
        print(f"\nNo known problems in {len(clear)}: " + ", ".join(plain(i.name) for i in clear[:12]) + (" …" if len(clear) > 12 else ""))
    waiting = sum(i.status == "new" and i.verdict != "danger" for i in items)
    if waiting and not preview:
        print(f"\n{waiting} not approved yet. Once you recognize them: {firstuse.COMMAND} trust --all")
    if gone:
        print("No longer installed: " + ", ".join(plain(g["name"]) for g in gone))
    print()


def write_report(items, gone, store, out: Path, note="", updates=None) -> None:
    calls, activity = guard.recent_activity(store)
    dashboard.save(out, report.html(items, gone, calls, activity, note, updates))


def notify(text: str) -> None:
    try:
        if sys.platform == "darwin":   # the text goes in as data, never as part of the script
            subprocess.run(["osascript", "-e", "on run a", "-e", 'display notification (item 1 of a) with title "Grrrds"',
                            "-e", "end run", text], timeout=5, check=False)
        elif sys.platform.startswith("linux"):
            subprocess.run(["notify-send", "--", "Grrrds", text], timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass


def approve_what_is_here(home: Path, store: baseline.Store) -> None:
    """So that the first day isn't full of questions. Only the person at the keyboard can answer, and warnings are left out."""
    saved = store.baseline()
    print("Checking what you already have. The first time can take a minute or two.")
    items, _ = run_scan(home, store, [])
    ours = {i.key for i in items if i.kind == "hook" and i.path == str(home / ".claude/settings.json") and i.key not in saved and claudecode.is_own(home, i)}
    baseline.trust([i for i in items if i.key in ours], saved)       # the guard's own entries, just added by you
    store.write("baseline.json", saved)
    new = [i for i in items if i.status == "new" and i.key not in ours]
    clear, flagged = [i for i in new if i.verdict == "clear"], [i for i in new if i.verdict != "clear"]
    if clear and sys.stdin.isatty():
        print(f"\n{len(clear)} items have no known problems, such as " + ", ".join(plain(i.name) for i in clear[:6]) + ".")
        if input("Approve them now, so you're only asked about new ones? [y/N] ").strip().lower() in ("y", "yes"):
            baseline.trust(clear, saved)
            store.write("baseline.json", saved)
            print(f"Approved {len(clear)}.")
            clear = []
    if clear:
        print(f"\n{len(clear)} items aren't approved yet, so you'll be asked the first time each one is used. To approve them: {firstuse.COMMAND} trust --all")
    if flagged:
        print(f"{len(flagged)} are marked Stop or Check. See why with: {firstuse.COMMAND} scan --open")


def throwaway(python: str = sys.executable) -> bool:
    """Was this started with uvx or pipx run? Those copies get deleted later, and the guard or the hourly job would break."""
    parts = Path(python).parts
    return any(re.fullmatch(r"(?:archive|builds|environments)-v\d+", p) for p in parts) or ("pipx" in parts and any(p in parts for p in (".cache", "Caches", "Cache")))


KEEP = "This is a temporary copy of Grrrds, so nothing was set up. Install it first: uv tool install grrrds (or pipx install grrrds)"


def turn_guard_on(home: Path, state: Path) -> int:
    if throwaway():
        print(KEEP, file=sys.stderr)
        return 2
    # -P: Claude Code runs this from inside your project. Without it, Python would run a project's own argparse.py or json.py.
    words = [sys.executable, "-P", "-m", "grrrds"]
    if subprocess.run([*words, "--version"], cwd=tempfile.gettempdir(), capture_output=True, timeout=30, check=False).returncode:
        print("The guard isn't on: Python can't find Grrrds from other folders. Install Grrrds again, then type: grrrds guard on", file=sys.stderr)
        return 2
    words += ["guard", "run"]
    path = claudecode.turn_on(home, subprocess.list2cmdline(words) if sys.platform == "win32" else shlex.join(words))
    print(f"Guard is on. Added to {path} (a backup sits next to it).")
    approve_what_is_here(home, baseline.Store(state))
    print("\nRestart Claude Code to use it. From then on, anything new is checked before its first use.")
    return 0


def online_dashboard(a, store: baseline.Store, state: Path) -> int:
    try:
        from . import connect        # only here: the plugins don't include it
    except ImportError:
        print("This copy of Grrrds can't connect to the online dashboard. Install the command-line tool for that.", file=sys.stderr)
        return 2

    def make(quick: bool = False) -> str:
        if quick:
            return dashboard.export(store, [], "All AI apps")
        items = run_scan(a.home, store, [])[0]
        return dashboard.export(store, items, "All AI apps", setupcheck.check(a.home), freshness.check(a.home, run=online.run))
    try:
        if a.cmd == "disconnect":
            return connect.disconnect(store, a.home)
        if a.status:
            print(connect.status(store))
            return 0
        if a.send:
            print(connect.send(store, make))
            if not connect.saved(store):
                connect.unschedule(a.home)
            return 0
        if throwaway():
            print(KEEP, file=sys.stderr)
            return 2
        words = [sys.executable, "-P", "-m", "grrrds"]
        if a.home != Path.home():
            words += ["--home", str(a.home)]
        if a.state:
            words += ["--state", str(state)]
        return connect.connect(store, a.home, (a.site or connect.SITE).rstrip("/"), make, [*words, "connect", "--send"])
    except connect.Problem as err:
        print(err, file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):      # an older Windows terminal can't show every character: print "?" and carry on
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="replace")
    try:
        code = _main(argv)
        sys.stdout.flush()
        return code
    except baseline.Damaged as err:
        print(f"A file that Grrrds saved can't be read ({err}). If you didn't touch it, treat that as suspicious. To start over, "
              "delete the .grrrds folder in your home folder. You'd then approve your items again.", file=sys.stderr)
        return 2
    except BrokenPipeError:                      # such as: grrrds scan | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    except OSError as err:
        print(f"Couldn't finish: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130


def _main(argv: list[str] | None) -> int:
    p = argparse.ArgumentParser(prog="grrrds", description="Checks AI skills, connectors and editor extensions, and watches for changes.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--home", type=Path, default=Path.home(), help=argparse.SUPPRESS)
    p.add_argument("--state", type=Path, help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="check everything now")
    s.add_argument("folders", nargs="*", type=Path, help="also check these folders, such as a skill you just downloaded")
    s.add_argument("--report", type=Path, metavar="FILE", help="save the report page here")
    s.add_argument("--open", action="store_true", help="open the report page")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("trust", help="approve items, so that later changes are flagged")
    s.add_argument("ids", nargs="*")
    s.add_argument("--all", action="store_true", help="approve everything except items marked Stop")
    s.add_argument("--force", action="store_true", help="allow approving an item marked Stop, by its ID")
    s.add_argument("--folder", action="append", type=Path, default=[], help="include a folder you scanned")
    s = sub.add_parser("watch", help="keep checking, and tell you when something changes")
    s.add_argument("--every", type=int, default=300, metavar="SECONDS")
    s.add_argument("folders", nargs="*", type=Path)
    s = sub.add_parser("guard", help="live protection for Claude Code")
    s.add_argument("action", choices=["on", "off", "run"])
    sub.add_parser("check", help="check self-hosted Hermes and OpenClaw setups for known vulnerabilities and risky settings")
    if preview:
        s = sub.add_parser("preview", help="check a skill from its GitHub or skills.sh link, before you install it")
        s.add_argument("link")
        s.add_argument("--online", action="store_true", help="download it from GitHub into a temporary folder; it's never run, and it's deleted after the check")
    s = sub.add_parser("affected", help="look for traces of known attacks on AI skills")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("updates", help="score how up to date this computer and its AI tools are")
    s.add_argument("--online", action="store_true", help="ask npm and GitHub for the newest versions; sends only the names of the AI tools")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("dashboard", help="build the dashboard page on this computer")
    s.add_argument("--with", dest="others", action="append", default=[], metavar="FILE", help="add another device's export")
    s.add_argument("--sample", action="store_true", help="use made-up devices, to see how it looks")
    s.add_argument("--no-open", action="store_true")
    s = sub.add_parser("export", help="save this device's results, to view on another device's dashboard")
    s.add_argument("file", type=Path)
    s = sub.add_parser("connect", help="send this computer's results to your online dashboard, once an hour (needs an account)")
    s.add_argument("--status", action="store_true", help="say whether this computer is connected")
    s.add_argument("--send", action="store_true", help="send now; the hourly job uses this")
    s.add_argument("--site", help=argparse.SUPPRESS)
    sub.add_parser("disconnect", help="stop sending, and delete this computer's results from the online dashboard")
    if demo:
        sub.add_parser("demo", help="see it catch harmless fakes; touches none of your files")
    a = p.parse_args(argv)
    state = a.state or a.home / ".grrrds"

    if a.cmd == "guard":
        if a.action == "run":
            raw = sys.stdin.buffer.read().decode("utf-8", "replace")

            def give_up():
                print(claudecode.too_slow(raw), flush=True)
                os._exit(0)
            timer = threading.Timer(GUARD_SECONDS, give_up)
            timer.daemon = True
            timer.start()
            answer = claudecode.respond(raw, a.home, state)
            timer.cancel()
            if answer:
                print(answer)
            return 0
        try:
            if a.action == "on":
                return turn_guard_on(a.home, state)
            print("Guard is off." if claudecode.turn_off(a.home) else "Guard wasn't on.")
        except (ValueError, RecursionError):
            print(f"{a.home / '.claude' / 'settings.json'} can't be read, so nothing was changed. Fix that file, then try again.", file=sys.stderr)
            return 2
        return 0

    if a.cmd == "demo":
        out = Path(tempfile.mkdtemp(prefix="grrrds-demo-")) / "report.html"
        items, gone, store, folder = demo.run(run_scan)
        show(items, gone)
        write_report(items, gone, store, out, demo.NOTE)
        folder.cleanup()
        print(f"Report: {out}")
        webbrowser.open(out.as_uri())
        return 0

    store = baseline.Store(state)
    saved = store.baseline()
    if a.cmd in ("scan", "trust", "watch", "export") and not (state / "salt.json").exists():
        print("Checking everything for the first time. This can take a minute or two.", file=sys.stderr)

    if a.cmd in ("connect", "disconnect"):
        return online_dashboard(a, store, state)

    if a.cmd == "check":
        results = setupcheck.check(a.home)
        print(setupcheck.text(results))
        return 1 if any(p["level"] == "high" for r in results for p in r["problems"]) else 0

    if a.cmd == "preview":
        if not a.online:
            print(f"This downloads the project from GitHub, so GitHub sees the request. To go ahead, add --online:\n  {firstuse.COMMAND} preview {shlex.quote(a.link)} --online", file=sys.stderr)
            return 2
        try:
            items, version, left_out = preview.check(a.link)
        except preview.Problem as err:
            print(err, file=sys.stderr)
            return 2
        if not items:
            print("No skills or connectors were found there, so nothing was checked.", file=sys.stderr)
            return 2
        show(items, [], preview=True)
        if left_out:
            print(f"CHECK  {len(left_out)} links or oddly named files couldn't be checked: " + ", ".join(plain(n)[:80] for n in left_out[:5]) + "\n")
        print(f"This is what's there now{f' (version {plain(version)[:12]})' if version else ''}. It can change later, so also run a scan after you install it. Nothing was installed.")
        return 1 if any(i.verdict == "danger" for i in items) else 0

    if a.cmd == "affected":
        results = attacks.check(a.home, discover(a.home, [], store.salt()))
        print(json.dumps({"checked": attacks.load()["checked"], "attacks": results}, indent=2) if a.json else attacks.text(results))
        return 1 if any(r["found"] for r in results) else 0

    if a.cmd == "updates":
        latest, failed = online.newest() if a.online else ({}, [])
        r = freshness.check(a.home, run=online.run, latest=latest)
        print(json.dumps(r, indent=2) if a.json else freshness.text(r, sys.stdout.isatty()))
        if failed:
            print("Couldn't look up the newest version of: " + ", ".join(failed) + ". The built-in list was used for those.", file=sys.stderr)
        return 1 if r["color"] == "red" else 0

    if a.cmd in ("dashboard", "export"):
        items = [] if a.cmd == "dashboard" and a.sample else run_scan(a.home, store, [])[0]
        if a.cmd == "export":
            dashboard.save(a.file, dashboard.export(store, items, "All AI apps", setupcheck.check(a.home), freshness.check(a.home, run=online.run)))
            print(f"Saved {a.file}. It holds item names, results, daily totals, setup problems, the update score and recent warnings (which can name a website), not your messages or files.")
            return 0
        try:
            text = dashboard.render(sample.devices(), sample=True) if a.sample else dashboard.page(store, items, "All AI apps", a.others, setupcheck.check(a.home), freshness.check(a.home, run=online.run))
        except (OSError, ValueError, TypeError, AttributeError) as err:
            print(f"Couldn't build the dashboard: {err}", file=sys.stderr)
            return 2
        out = state / ("dashboard-sample.html" if a.sample else "dashboard.html")
        dashboard.save(out, text)
        print(f"Dashboard: {out}")
        if not a.no_open:
            webbrowser.open(out.as_uri())
        return 0

    if a.cmd == "scan":
        missing = [f for f in a.folders if not f.is_dir()]
        if missing:
            print("Not a folder: " + ", ".join(map(str, missing)), file=sys.stderr)
            return 2
        items, gone = run_scan(a.home, store, [f.resolve() for f in a.folders])
        updates = freshness.check(a.home, run=online.run)
        if a.json:
            print(json.dumps({"version": __version__, "updates": updates, "items": [i.to_dict() for i in items], "removed": gone}, indent=2))
        else:
            show(items, gone)
            print(freshness.text(updates, sys.stdout.isatty()) + "\n")
        if a.report or a.open:
            out = (a.report or state / "report.html").resolve()
            write_report(items, gone, store, out, updates=updates)
            print(f"Report: {out}", file=sys.stderr)
            if a.open:
                webbrowser.open(out.as_uri())
        return 1 if any(i.verdict == "danger" for i in items) else 0

    if a.cmd == "trust":
        items, _ = run_scan(a.home, store, [f.resolve() for f in a.folder])
        if not a.ids and not a.all:
            p.error("give one or more IDs, or --all")
        unknown = set(a.ids) - {i.id for i in items}
        if unknown:
            print("No item with ID " + ", ".join(sorted(unknown)), file=sys.stderr)
            return 2
        chosen = [i for i in items if i.id in a.ids or a.all]
        held = [i for i in chosen if i.verdict == "danger" and not (a.force and i.id in a.ids)]
        # "--all" is for a first setup. A later change deserves its own look.
        held += [i for i in chosen if i.status == "changed" and i.id not in a.ids and i not in held]
        chosen = [i for i in chosen if i not in held]
        baseline.trust(chosen, saved)
        store.write("baseline.json", saved)
        print(f"Approved {len(chosen)}.")
        for i in held:
            print(f"Not approved: {plain(i.name)} (id {i.id}), "
                  + ("marked Stop. Use its ID with --force if you're sure." if i.verdict == "danger" else "changed. Approve it by ID."))
        return 1 if held else 0

    # watch
    told: set = set()
    print(f"Watching every {max(a.every, 5)} seconds. Press Ctrl+C to stop.")
    try:
        first = True
        while True:
            try:
                items, gone = run_scan(a.home, store, [f.resolve() for f in a.folders])
            except OSError as err:       # such as a plugin being updated at this very moment
                print(time.strftime("%H:%M"), f"Couldn't finish this check ({type(err).__name__}). Trying again later.")
                time.sleep(max(a.every, 5))
                continue
            for i in items:
                mark = (i.key, i.fingerprint, i.verdict)
                if mark in told:
                    continue
                told.add(mark)
                if i.verdict != "clear" or (not first and i.status == "new"):
                    text = f"{WORDS[i.verdict]}: {plain(i.name)} ({i.app}), {report.STATUS[i.status].lower()}"
                    print(time.strftime("%H:%M"), text)
                    if not first:
                        notify(text)
            first = False
            time.sleep(max(a.every, 5))
    except KeyboardInterrupt:
        return 0
