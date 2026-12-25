"""Starts Grrrds from inside the OpenClaw plugin. Use it in your own terminal too, for example: python3 run.py scan"""
import sys
from pathlib import Path

if sys.version_info < (3, 9):
    sys.exit("Grrrds needs Python 3.9 or newer.")
ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True       # the installed files stay exactly as they were reviewed
sys.path.insert(0, str(ROOT))

from grrrds import claw, cli, firstuse  # noqa: E402

firstuse.COMMAND = f'{"python" if sys.platform == "win32" else "python3"} -I "{Path(__file__).resolve()}"'
if __name__ == "__main__":
    sys.exit(claw.main() if sys.argv[1:] == ["hook"] else cli.main())
