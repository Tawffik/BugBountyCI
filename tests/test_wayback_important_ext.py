import importlib.util
from pathlib import Path

def _load():
    path = Path(__file__).resolve().parents[1] / "scripts" / "run_wayback_important_ext_probe.py"
    spec = importlib.util.spec_from_file_location("wb_ext", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def test_is_important_extensions():
    m = _load()
    assert m._is_important("https://x.test/.env")
    assert m._is_important("https://x.test/backup.sql")
    assert m._is_important("https://x.test/static/app.js.map")
    assert m._is_important("https://x.test/actuator/env")
    assert not m._is_important("https://x.test/about")
    assert not m._is_important("https://x.test/logo.png")

def test_collect_candidates_scope_and_filter(tmp_path, monkeypatch):
    m = _load()
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "waymore.txt").write_text(
        "\n".join([
            "https://example.com/.env",
            "https://example.com/about",
            "https://evil.com/.env",
            "https://example.com/db.sql",
        ]) + "\n"
    )
    monkeypatch.setattr(m, "in_scope_url", lambda u, t: "example.com" in u)
    cands = m.collect_candidates(tmp_path, "example.com", pool_cap=50)
    assert any(".env" in u for u in cands)
    assert any("db.sql" in u for u in cands)
    assert all("evil.com" not in u for u in cands)
    assert all(m._is_important(u) for u in cands)

def test_office_and_docs_and_keys():
    m = _load()
    assert m._is_important("https://x.test/internal/report.pdf")
    assert m._is_important("https://x.test/hr/salaries.xlsx")
    assert m._is_important("https://x.test/notes.docx")
    assert m._is_important("https://x.test/export.csv")
    assert m._is_important("https://x.test/id_rsa")
    assert m._is_important("https://x.test/.aws/credentials")
    assert m._is_important("https://x.test/app/config.properties")
    assert not m._is_important("https://x.test/images/banner.jpg")
