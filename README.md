# Grrrds for OpenClaw

Asks before a new skill or connector is used for the first time, and refuses ones with serious warning signs.
Everything runs on your computer.

- **New, with no known problems:** you're asked once, with OpenClaw's own approval prompt. Your yes is remembered until the item changes.
- **Marked Check, or changed since you approved it:** you're asked every time, until you approve it in your terminal.
- **Marked Stop:** refused, until you approve it in your terminal.
- **Risky actions:** you're asked before private keys are sent out, your home folder is wiped, a download is run straight away, or your AI
  changes OpenClaw's own settings.
- **Installing:** where OpenClaw lets plugins check an install, one marked Stop is refused.

"No known problems" isn't a promise of safety. A carefully worded skill can get past pattern checks. Keep your regular antivirus too.

## Needs

OpenClaw 2026.12.20 or newer, and Python 3.9 or newer (`python3`, or `python` on Windows). It installs nothing else.
Without Python it can't check anything, so it asks you about every action.

## Set up

Type these in your own terminal. OpenClaw asks you to confirm twice:

    openclaw plugins install git:github.com/mannystatus/grrrds-openclaw
    openclaw gateway restart

Then approve what you already have. Use the install path that `openclaw plugins inspect grrrds` shows as FOLDER:

    python3 -I FOLDER/run.py scan
    python3 -I FOLDER/run.py trust --all

If no approval screen is connected, OpenClaw refuses whatever Grrrds would have asked about.

## What it can't see

- A connector starts before its first tool is used. Grrrds checks it when a tool is called.
- Skills on another computer, such as a node, can't be read. You're asked once about each.
- Approvals for connectors work when the settings are in the usual place, `~/.openclaw/openclaw.json`.
- A program already running as you could edit the approvals or remove the plugin.

## What it does on your computer

- **Reads:** OpenClaw's skills and connector settings, and the action about to happen. When you run a scan yourself, also those of other AI
  apps, your code editors' extensions, and version records. It never opens `.env` or sign-in files.
- **Writes:** only its own folder, `~/.grrrds`: approvals, daily totals, and a log of tool names and reasons. Not your messages or files.
- **Runs programs:** Python, with the files in this plugin, once for each action. Your keys aren't passed to it.
- **Goes online:** never by itself. Only `updates --online`, typed by you, asks npm and GitHub for the newest versions of AI tools.
- **Telemetry:** none.

## License

Apache License 2.0. See `LICENSE`, and `NOTICE` for the fonts and lists by others. The Grrrds name and logo aren't included.
