"""go install tools in the hunter workflow and its patch helpers must be pinned, never @latest."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = [ROOT / ".github/workflows/zero-track-hunter.yml", ROOT / "scripts/add_chaos.py", ROOT / "scripts/add_gospider.py"]
VERSION = re.compile(r"@(v\d+\.\d+\.\d+(-[\w.]+)?|v\d+\.\d+\.\d+-\d{14}-[0-9a-f]{12}|v0\.0\.0-\d{14}-[0-9a-f]{12})\b")


def test_no_latest():
    for f in FILES:
        assert "@latest" not in f.read_text(), f"{f.name} still uses @latest"


def test_every_go_install_has_a_version():
    for f in FILES:
        for line in f.read_text().splitlines():
            if "go install" in line and "github.com/" in line:
                assert VERSION.search(line), f"{f.name}: unpinned: {line.strip()[:120]}"
