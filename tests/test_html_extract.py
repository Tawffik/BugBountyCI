"""The page fetch has to read pages, and say which way a page it could not read failed.

Run 49555563489: `HTML extraction from live hosts` came back broken with "all 16 host(s) failed to
fetch - the pages were never read". That is the stage every later stage depends on: with no pages
read, every finding downstream is about a URL rather than about a response. The single number could
not say whether the lab had no server, the scheme was wrong, or the UA was blocked - so the fetch
moved into `scripts/html_extract.sh`, and these tests point it at a real local server.
"""
import http.server
import os
import socket
import subprocess
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "html_extract.sh"

PAGE = ('<html><body><a href="https://example.com/abs">x</a>'
        '<script src="/static/app.js"></script></body></html>')


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # keep the test output clean
        pass


def serve():
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(tmp_path, entries, extra=()):
    lst = tmp_path / "list.txt"
    lst.write_text("\n".join(entries) + "\n")
    out = tmp_path / "out.txt"
    status = tmp_path / "status.txt"
    proc = subprocess.run(["bash", str(SCRIPT), "--list", str(lst), "--out", str(out),
                           "--status", str(status), *extra], capture_output=True, text=True)
    kv = {}
    if status.exists():
        kv = dict(p.split("=", 1) for p in status.read_text().split() if "=" in p)
    return proc, out, kv


def test_a_real_page_is_fetched_and_its_links_come_out(tmp_path):
    srv, port = serve()
    try:
        proc, out, kv = run(tmp_path, [f"http://127.0.0.1:{port}"])
    finally:
        srv.shutdown()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert kv["attempted"] == "1" and kv["fetched"] == "1", kv
    body = out.read_text()
    assert "https://example.com/abs" in body
    assert f"http://127.0.0.1:{port}/static/app.js" in body


def test_a_scheme_less_entry_falls_back_to_http(tmp_path):
    """An entry with no scheme is tried https then http: guessing https is how http targets read as dead."""
    srv, port = serve()
    try:
        proc, out, kv = run(tmp_path, [f"127.0.0.1:{port}"])
    finally:
        srv.shutdown()
    assert kv["fetched"] == "1", kv
    assert "static/app.js" in out.read_text()


def test_a_refused_connection_is_counted_as_refused_not_as_empty(tmp_path):
    port = free_port()
    proc, out, kv = run(tmp_path, [f"http://127.0.0.1:{port}"])
    assert proc.returncode == 0
    assert kv["attempted"] == "1"
    assert kv["fetched"] == "0"
    assert kv["refused"] == "1", kv
    assert kv["empty"] == "0"
    assert out.read_text().strip() == ""


def test_no_list_is_a_hard_stop(tmp_path):
    proc = subprocess.run(["bash", str(SCRIPT), "--list", str(tmp_path / "missing.txt"),
                           "--out", str(tmp_path / "o"), "--status", str(tmp_path / "s")],
                          capture_output=True, text=True)
    assert proc.returncode == 3
    assert "no list" in (proc.stdout + proc.stderr)
