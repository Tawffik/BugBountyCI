
from pathlib import Path
import json, subprocess, sys
ROOT = Path(__file__).resolve().parents[1]

def test_archive_skips_oos(tmp_path: Path):
    urls = tmp_path / "urls"
    urls.mkdir()
    (urls / "priority_high.txt").write_text(
        "https://evil.com/.env\nhttps://api.example.com/.env\n"
    )
    # no network if we could mock - just ensure planned only in-scope after filter
    # unit: import module logic
    sys.path.insert(0, str(ROOT / "scripts"))
    sys.path.insert(0, str(ROOT))
    from pipeline.scope import in_scope_url
    assert not in_scope_url("https://evil.com/.env", "example.com")
    assert in_scope_url("https://api.example.com/.env", "example.com")
