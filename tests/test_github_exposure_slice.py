import json
import tempfile
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_github_exposure_slice import keep_github_hit, load_registry, run


def test_registry_loads():
    root = Path(__file__).resolve().parents[1]
    qs = load_registry(root / "config" / "github_exposure_queries.json")
    assert len(qs) >= 5
    assert all("{target}" in (q.get("template") or "") for q in qs)


def test_keep_github_hit_gate():
    # domain in path
    ok, _ = keep_github_hit("x/y", "acme.com/config", "https://github.com/x/y", "acme.com")
    assert ok
    # secret path under domain-scoped search
    ok2, _ = keep_github_hit("other/app", ".env", "https://github.com/other/app", "acme.com")
    assert ok2
    # weak
    ok3, _ = keep_github_hit("other/app", "src/main.js", "https://github.com/other/app", "acme.com")
    assert not ok3


def test_not_configured_writes_summary():
    with tempfile.TemporaryDirectory() as td:
        rd = Path(td)
        root = Path(__file__).resolve().parents[1]
        run(rd, "example.com", None, root / "config" / "github_exposure_queries.json")
        s = json.loads((rd / "github_exposure" / "summary.json").read_text())
        assert s["provider_status"] == "NOT_CONFIGURED"
