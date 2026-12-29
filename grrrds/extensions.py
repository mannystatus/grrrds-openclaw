"""Finds and checks extensions for VS Code and the editors built on it.

An extension runs with your full access, updates by itself, and can't be stopped from outside the editor.
So this looks for known-bad ones and warning signs, and for code that changes without an update. It never runs them."""
from __future__ import annotations

import json
import os
import re
from hashlib import sha256
from pathlib import Path

from . import __version__, removed as store_list, rules
from .discover import Item, _combined, whole
from .rules import Finding, redact

EDITORS = [
    ("VS Code", ".vscode/extensions", "code"), ("VS Code Insiders", ".vscode-insiders/extensions", "code-insiders"),
    ("VS Code remote", ".vscode-server/extensions", "code"), ("VSCodium", ".vscode-oss/extensions", "codium"),
    ("Cursor", ".cursor/extensions", "cursor"), ("Cursor remote", ".cursor-server/extensions", "cursor"),
    ("Windsurf", ".windsurf/extensions", "windsurf"), ("Antigravity", ".antigravity/extensions", "antigravity"),
    ("Kiro", ".kiro/extensions", "kiro"), ("Trae", ".trae/extensions", "trae"),
    ("Positron", ".positron/extensions", "positron"), ("code-server", ".local/share/code-server/extensions", "code-server"),
]
CODE = (".js", ".cjs", ".mjs")
MAX_CODE = 40_000_000       # characters of code read per extension
MAX_CODE_FILES = 4000
ID = re.compile(r"[A-Za-z0-9][\w\-]*\.[A-Za-z0-9][\w\-.]*")

# Distinctive names only. A generic one, such as "python", would match honest extensions.
POPULAR = {x.lower().split(".", 1)[1]: x for x in (
    "esbenp.prettier-vscode", "dbaeumer.vscode-eslint", "ritwickdey.LiveServer", "eamodio.gitlens", "ms-python.vscode-pylance",
    "ms-vscode.cpptools", "rust-lang.rust-analyzer", "redhat.vscode-yaml", "PKief.material-icon-theme", "vscode-icons-team.vscode-icons",
    "GitHub.copilot", "GitHub.copilot-chat", "ms-vscode-remote.remote-ssh", "ms-vscode-remote.remote-wsl", "ms-vscode-remote.remote-containers",
    "formulahendry.code-runner", "christian-kohler.path-intellisense", "zhuangtongfa.material-theme", "dracula-theme.theme-dracula",
    "mhutchie.git-graph", "usernamehw.errorlens", "streetsidesoftware.code-spell-checker", "DavidAnson.vscode-markdownlint",
    "yzhang.markdown-all-in-one", "humao.rest-client", "bradlc.vscode-tailwindcss", "ms-azuretools.vscode-docker",
    "ms-dotnettools.csdevkit", "anthropic.claude-code", "saoudrizwan.claude-dev",
    "NomicFoundation.hardhat-solidity", "Gruntfuggly.todo-tree", "alefragnani.Bookmarks", "aaron-bond.better-comments")}

# Long unbroken runs of characters that don't show on screen. Icon fonts and emoji use these too, but one or two at a time.
_HIDDEN = re.compile("[\ufe00-\ufe0f\U000e0000-\U000e01ef\u200b-\u200f\u202a-\u202e\u2060-\u2069]{12,}|[\ue000-\uf8ff\U000f0000-\U0010fffd]{60,}")
_OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_DECODE_RUN = re.compile(r"\b(?:eval|Function)\s*\(\s*(?:\w+\.){0,3}(?:atob|Buffer\.from|inflate\w*|gunzip\w*|String\.fromCharCode)\s*\(", re.I)
_NETWORK = re.compile(r"require\([\"'](?:node:)?(?:https?|net|dgram)[\"']\)|\bfetch\s*\(|\bXMLHttpRequest\b|\baxios\b|\bWebSocket\s*\(")
_STARTS = re.compile(r"require\([\"'](?:node:)?child_process[\"']\)")
_BROWSER_DATA = re.compile(r"(?:Chrome|Chromium|Brave-Browser|Microsoft.{0,3}Edge|Firefox)[^\n]{0,200}?(?:Login Data|logins\.json|cookies\.sqlite|Local Extension Settings)"
                           r"|(?:Login Data|Local Extension Settings)[^\n]{0,200}?(?:Chrome|Brave|Edge)")
_WALLETS = re.compile(r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|Exodus[/\\]+exodus\.wallet|\bwallet\.dat\b|Electrum[/\\]+wallets", re.I)
_CHAIN = re.compile(r"\bgetSignaturesForAddress\b")
_THEME_ONLY = {"themes", "iconThemes", "productIconThemes", "snippets", "colors", "languages", "grammars"}


def _evidence(text: str, m: re.Match) -> str:
    """Bundled code is one enormous line, so show only what's around the match, with secrets hidden first."""
    before = redact(text[max(0, m.start() - 2000): m.start()]).split("\n")[-1][-30:]
    line = " ".join((before + redact(text[m.start(): m.end() + 2000])[:140]).split())
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in line)[:150]


def _known(name: str, removed: dict) -> list[Finding]:
    kind, when = removed["items"].get(name.lower(), ("", ""))
    if not kind:
        return []
    tail = f"Listed {when}. " if when else ""
    if kind == "malware":
        return [Finding("ext-malware", "high", "Removed from an extension store as malware",
                        "Uninstall it now. It may already have run, so change the passwords and tokens this computer uses, starting with GitHub, npm and cloud accounts.",
                        "", f"{tail}{name}")]
    if kind == "fake":
        return [Finding("ext-fake", "high", "Removed from the store for posing as another extension",
                        "Uninstall it, and install the real one from its own publisher.", "", f"{tail}{name}")]
    return [Finding("ext-untrusted", "medium", "Removed from the store as untrustworthy or spam",
                    "The store no longer offers it, so it won't get safety checks or fixes. Uninstall it unless you know why it was removed.", "", f"{tail}{name}")]


def _code_files(folder: Path) -> tuple[list[tuple[str, Path]], bool, bool]:
    """All code files, whether the count was cut short, and whether there are ready-made programs."""
    out, native = [], False
    for base, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            low = name.lower()
            native = native or low.endswith((".exe", ".dll", ".node", ".dylib", ".so"))
            if low.endswith(CODE):
                path = Path(base) / name
                if len(out) >= MAX_CODE_FILES:
                    return out, True, native
                out.append((path.relative_to(folder).as_posix(), path))
    return out, False, native


def scan_extension(folder: Path, app: str, removed: dict | None = None, meta: dict | None = None) -> Item | None:
    removed, meta = removed or store_list.load(), meta or {}
    try:
        raw = (folder / "package.json").read_text("utf-8-sig")
        info = whole(json.loads(raw))
        if not isinstance(info, dict):
            raise ValueError
    except (OSError, ValueError, RecursionError) as err:
        item = Item("extension", app, re.sub(r"-\d+\.\d+.*$", "", folder.name), str(folder.parent), "unreadable", {"package.json": "unreadable"})
        item.findings.append(Finding("unreadable", "medium", "Its description file couldn't be read",
                                     "It wasn't checked, so don't treat it as clear.", "package.json", type(err).__name__))
        return item
    name, version = f"{info.get('publisher') or '?'}.{info.get('name') or '?'}"[:120], str(info.get("version") or "?")[:40]
    item = Item("extension", app, name, str(folder.parent))        # the same place for every version, so updates keep their history
    found: dict[str, Finding] = {f.rule: f for f in _known(name, removed)}

    def add(rule, level, title, why, where="", evidence=""):
        if rule not in found or rules.LEVELS[level] > rules.LEVELS[found[rule].level]:
            found[rule] = Finding(rule, level, title, why, where, evidence)

    info.pop("__metadata", None)            # the editor writes its own notes in here
    item.parts = {"version": version, "package.json": sha256(json.dumps(info, sort_keys=True).encode()).hexdigest()}

    real = POPULAR.get(str(info.get("name", "")).lower())
    if real and real.lower() != name.lower() and "ext-fake" not in found:
        add("ext-lookalike", "medium", "Has the same name as a well-known extension, from another publisher",
            f"The well-known one is {real}. Check that you meant to install this one.", "package.json", name)
    pulls = [str(x) for key in ("extensionPack", "extensionDependencies") for x in (info.get(key) if isinstance(info.get(key), list) else [])]
    bad = [x for x in pulls if removed["items"].get(x.lower(), ("",))[0] in ("malware", "fake")]
    if bad:
        add("ext-pulls-malware", "high", "Installs another extension that was removed as malware or a fake",
            "Your editor adds these by itself. Uninstall both.", "package.json", ", ".join(bad)[:150])

    has_code = bool(info.get("main") or info.get("browser"))
    files, cut, native = _code_files(folder)
    seen, network, starts, secret, scrambled = 0, False, False, None, 0
    for rel, path in files:
        if rules.is_key_file(path):           # a link that leads to one
            item.parts[rel] = "not opened"
            f = rules.unopened(rel)
            add(f.rule, f.level, f.title, f.why, f.where)
            continue
        try:
            data = path.read_bytes()
        except OSError:
            item.parts[rel] = "unreadable"
            add("unreadable", "medium", "One of its files couldn't be opened", "That file wasn't checked.", rel)
            continue
        item.parts[rel] = sha256(data).hexdigest()
        if seen > MAX_CODE:
            cut = True
            continue
        text = data[:MAX_CODE].decode("utf-8", "replace")
        seen += len(text)
        if m := _HIDDEN.search(text):
            add("ext-hidden-code", "high", "Hides something in invisible characters",
                "Real extensions don't do this. It's how the GlassWorm malware hid its code. Uninstall it, then change the passwords and tokens this computer uses.",
                rel, f"{len(m.group(0))} invisible characters in a row")
        if m := _DECODE_RUN.search(text):
            add("decode-run", "high", "Runs code that has been scrambled", "Scrambling hides what the code does. It is a common way to get malware past a reader.", rel, _evidence(text, m))
        for rule, level, title, why, pattern in rules.TEXT_RULES:
            if rule in ("download-run", "disable-protection", "drop-site") and (best := rules._strongest(rule, level, why, pattern, text)):
                level, why, m = best
                add(rule, level, title, why.replace("skill", "extension"), rel, _evidence(text, m))
        if m := _WALLETS.search(text) or _BROWSER_DATA.search(text):
            secret = secret or (rel, _evidence(text, m))
        if m := _CHAIN.search(text):
            add("ext-chain", "medium", "Can take instructions from a public blockchain",
                "Tools for blockchain developers do this. In anything else it's a warning sign, because malware uses it to receive orders that can't be taken down.", rel, _evidence(text, m))
        scrambled += len(_OBFUSCATED.findall(text))
        network, starts = network or bool(_NETWORK.search(text)), starts or bool(_STARTS.search(text))
    if scrambled > 200:
        add("ext-scrambled", "medium", "Its code was deliberately made unreadable",
            "Some paid extensions do this to protect their code. So does malware, because nobody can check it.", "", f"{scrambled} scrambled names")
    if secret:
        add("ext-steals", "high" if network else "medium", "Looks for saved browser passwords or crypto wallets",
            "Almost no extension needs these." + (" It can also send data out." if network else ""), *secret)
    gives = {k for k, v in info.get("contributes", {}).items() if v} if isinstance(info.get("contributes"), dict) else set()
    if has_code and gives and gives <= _THEME_ONLY and {"themes", "iconThemes"} & gives and (network or starts):
        add("ext-theme-code", "medium", "A theme that can " + ("start programs" if starts else "use the internet"),
            "A theme only sets colors and icons, so it has little need for this.", "package.json", ", ".join(sorted(gives)))
    if native:
        add("ext-native", "info", "Includes ready-made programs", "Common in language tools. Their contents can't be read as text.")
    if cut:
        add("partly-checked", "low", "Only partly checked", "It holds more code than this reads at once.")
    if meta.get("source") == "vsix":
        add("ext-from-file", "low", "Installed from a file, not a store", "It won't get the store's checks or automatic updates. Make sure you trust where the file came from.")

    # Extensions can bring instructions for your AI. Those get the same check as a skill.
    for path in sorted(folder.rglob("*.md"))[:400]:
        if rules.is_key_file(path):
            continue
        if path.name.lower() == "skill.md" or re.search(r"\.(?:instructions|prompt|agent|chatmode)\.md$", path.name.lower()):
            try:
                text = path.read_text("utf-8", "replace")[:1_000_000]
            except OSError:
                continue
            for f in rules.combine(rules.scan_text(text, path.relative_to(folder).as_posix())):
                if f.level in ("medium", "high"):
                    add("ai-" + f.rule, f.level, f.title + " (in its AI instructions)", f.why, f.where, f.evidence)

    order = ["high", "medium", "low", "info"]
    item.findings = sorted(found.values(), key=lambda f: order.index(f.level))
    item.alias = version
    item.fingerprint = _combined(item.parts)
    return item


def _installed(top: Path) -> list[tuple[Path, dict]]:
    """The extensions an editor really loads. Old versions wait on disk until the next restart."""
    try:
        listed = json.loads((top / "extensions.json").read_text("utf-8"))
        rows = [(top / str(e["relativeLocation"]), e.get("metadata") or {}) for e in listed if isinstance(e, dict) and e.get("relativeLocation")]
        rows = [(p, m) for p, m in rows if p.parent == top and p.is_dir()]
        if rows:
            return rows
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    try:
        gone = json.loads((top / ".obsolete").read_text("utf-8"))
        gone = gone if isinstance(gone, dict) else {}
    except (OSError, ValueError, RecursionError):
        gone = {}
    return [(p, {}) for p in sorted(top.iterdir()) if p.is_dir() and (p / "package.json").is_file() and p.name not in gone]


def _signature(folder: Path, meta: dict, listed: str) -> str:
    h = sha256(f"{__version__} {listed} {meta.get('source')}".encode())
    for base, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            if name.lower().endswith((*CODE, ".md")) or name == "package.json":
                try:
                    s = os.lstat(os.path.join(base, name))
                except OSError:
                    continue
                h.update(f"{base}/{name} {s.st_ino} {s.st_size} {s.st_mtime_ns} {s.st_ctime_ns}".encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def discover(home: Path, store=None) -> list[Item]:
    from .autoscan import _pack, _unpack
    removed, items, fresh = store_list.load(), [], {}
    try:
        cache = store.read("extensions-cache.json", {}) if store else {}
    except ValueError:
        cache = {}
    for app, rel, _ in EDITORS:
        top = home / rel
        if not top.is_dir():
            continue
        for folder, meta in _installed(top):
            sign, key = _signature(folder, meta, removed["checked"]), str(folder)
            item = _unpack(cache[key]["item"]) if cache.get(key, {}).get("sign") == sign else scan_extension(folder, app, removed, meta)
            fresh[key] = {"sign": sign, "item": _pack(item)}
            items.append(item)
    if store and fresh != cache:
        store.write("extensions-cache.json", fresh)
    return list({i.key: i for i in items}.values())


def remove_command(item: Item) -> str:
    """Only for names that are safe to paste into a terminal: an extension chooses its own name."""
    program = next((p for a, _, p in EDITORS if a == item.app), "")
    return f"{program} --uninstall-extension {item.name}" if program and ID.fullmatch(item.name) else ""
