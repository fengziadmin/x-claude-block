"""Load the bundled package from any working directory, including a plugin cache."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

if sys.argv[1:] == ["preflight"]:
    from claudelock.hook import main
else:
    from claudelock.cli import main

raise SystemExit(main())
