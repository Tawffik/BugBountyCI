"""The canary check, proved both ways against a server that answers everything with its SPA.

Confirmed against OWASP Juice Shop: /package.json.bak and /.git/config both returned 200 with
the same 9,984-byte fallback. Counting status codes reported four exposures where two are
real, and a false exposure costs more than a zero - it is what a triager rejects first.
"""
import http.server
import threading

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import soft404  # noqa: E402

FALLBACK = b"<!doctype html><title>app</title><div id=root></div>" + b" " * 200


class SpaHandler(http.server.BaseHTTPRequestHandler):
    """Every unknown path is the SPA's shell, with a 200. This is the case that fooled the funnel."""

    def do_GET(self):                       # noqa: N802 - http.server's spelling
        if self.path == "/real.txt":
            body, ctype = b"a real file, served as text\n", "text/plain"
        elif self.path == "/gone":
            self.send_error(404, "not here")
            return
        else:
            body, ctype = FALLBACK, "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve():
    srv = http.server.HTTPServer(("127.0.0.1", 0), SpaHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_port


def test_a_200_fallback_is_not_an_exposure():
    srv, base = serve()
    try:
        sigs = soft404.canaries(base, count=2)
        assert sigs, "the canary could not reach the fixture"
        verdict, row = soft404.classify(base + "/package.json.bak", sigs)
        assert verdict == "soft-404", "the SPA fallback was read as an exposure: %s" % row
        verdict, row = soft404.classify(base + "/.git/config", sigs)
        assert verdict == "soft-404", "the SPA fallback was read as an exposure: %s" % row
    finally:
        srv.shutdown()


def test_a_real_file_still_reads_as_real():
    srv, base = serve()
    try:
        sigs = soft404.canaries(base, count=2)
        verdict, row = soft404.classify(base + "/real.txt", sigs)
        assert verdict == "differs", "a real file was dismissed as a fallback: %s" % row
        assert row["length"] == len(b"a real file, served as text\n")
    finally:
        srv.shutdown()


def test_a_404_is_not_called_unreachable():
    srv, base = serve()
    try:
        sigs = soft404.canaries(base, count=2)
        verdict, row = soft404.classify(base + "/gone", sigs)
        assert verdict in ("soft-404", "differs"), "a 404 was misclassified: %s" % row
        assert row["status"] == 404
    finally:
        srv.shutdown()


def test_an_unreachable_target_is_not_a_verdict():
    verdict, row = soft404.classify("http://127.0.0.1:1/nothing", [{"status": 200, "length": 1,
                                                                   "sha256": "x", "ctype": "text/html"}])
    assert verdict == "unreachable", "a dead target must not be scored as clean: %s" % row
