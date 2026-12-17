#!/usr/bin/env python3
"""Three primitives, each with a vulnerable and a hardened twin, and the proof that the probe tells them apart.

The rule this kit exists to enforce: nothing counts as covered until a hardened twin refuses it. A probe that fires
on a vulnerable build and also fires on a hardened one measures the probe, not the target, so every rig here is run
against both and reports two rows.

  second_identity    two seeded accounts, one owned object each; the same request sent with both sessions, both
                     request/response pairs printed verbatim. The differential is the finding.
  multipart_sender   one upload endpoint; the vulnerable build stores a marker and serves it back with its own
                     content-type, the hardened build validates and serves inert bytes. The falsifier is fetching
                     the stored file from the hardened twin.
  concurrent_sender  one counter endpoint, N parallel requests, every response printed plus the final counter; the
                     hardened twin takes a lock and exactly one request wins.

Stdlib only, bound to 127.0.0.1 on an ephemeral port, nothing leaves the box.
"""
from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKER = "zt-marker-2f7c"
ACTIVE_SVG = (b'<svg xmlns="http://www.w3.org/2000/svg"><script>document.title="'
              + MARKER.encode() + b'"</script></svg>')


def _serve(handler_cls) -> tuple:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    # 8 simultaneous claims against the default listen backlog of 5 is a refused connection, not a refusal by the
    # server - and a refused connection used to vanish from `results`, so it read as "the hardened build said no".
    srv.request_queue_size = 64
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def _request(port: int, method: str, path: str, body: bytes = b"", headers: dict = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return {"request": {"method": method, "path": path,
                        "headers": {k: v for k, v in (headers or {}).items() if k.lower() != "content-length"},
                        "body_bytes": len(body)},
            "response": {"status": r.status, "content_type": r.getheader("Content-Type", ""),
                         "body": data.decode("utf-8", "replace")[:600]}}


# ---------------------------------------------------------------- second identity
IDENTITIES = {"alice": {"token": "sess-alice", "invoice": {"id": 1, "owner": "alice", "amount": 42}},
              "bob": {"token": "sess-bob", "invoice": {"id": 2, "owner": "bob", "amount": 730}}}


def _identity_handler(enforce_owner: bool):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if not self.path.startswith("/api/invoices/"):
                self.send_response(404); self.end_headers(); return
            who = None
            auth = self.headers.get("Authorization", "")
            for name, rec in IDENTITIES.items():
                if auth == f"Bearer {rec['token']}":
                    who = name
            if who is None:
                self.send_response(401); self.end_headers(); self.wfile.write(b"no session"); return
            try:
                want = int(self.path.rsplit("/", 1)[-1])
            except ValueError:
                self.send_response(400); self.end_headers(); return
            inv = next((r["invoice"] for r in IDENTITIES.values() if r["invoice"]["id"] == want), None)
            if inv is None:
                self.send_response(404); self.end_headers(); self.wfile.write(b"no such invoice"); return
            if enforce_owner and inv["owner"] != who:
                # The hardened twin: a valid session for another account is not authority over this object.
                self.send_response(403); self.end_headers(); self.wfile.write(b"not your object"); return
            body = json.dumps(inv).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H


def second_identity() -> dict:
    """Send alice's session at bob's object. Vulnerable answers; hardened refuses."""
    rows = {}
    for label, enforce in (("vulnerable", False), ("hardened", True)):
        srv, port = _serve(_identity_handler(enforce))
        try:
            stolen = _request(port, "GET", "/api/invoices/2", headers={"Authorization": "Bearer sess-alice"})
            own = _request(port, "GET", "/api/invoices/1", headers={"Authorization": "Bearer sess-alice"})
            anon = _request(port, "GET", "/api/invoices/2")
        finally:
            srv.shutdown(); srv.server_close()
        fires = stolen["response"]["status"] == 200 and '"owner": "bob"' in stolen["response"]["body"]
        rows[label] = {"cross_account": stolen, "own_object": own, "no_session": anon, "fires": fires}
    return {"primitive": "second_identity", "rows": rows,
            "discriminates": rows["vulnerable"]["fires"] and not rows["hardened"]["fires"]}


# ---------------------------------------------------------------- multipart sender
def _multipart_body(filename: str = "marker.svg", content: bytes = ACTIVE_SVG) -> tuple:
    boundary = "----ztBoundary2f7c"
    body = (f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: image/svg+xml\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    return body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def _upload_handler(validate: bool):
    store: dict = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n)
            if self.path != "/upload":
                self.send_response(404); self.end_headers(); return
            if b"filename=" not in body:
                self.send_response(400); self.end_headers(); self.wfile.write(b"no file part"); return
            if validate:
                # The hardened twin: a stored file is not served with the content-type the uploader chose, and
                # active markup is refused outright rather than sanitised silently.
                if b"<script" in body.lower():
                    self.send_response(415); self.end_headers(); self.wfile.write(b"active content refused"); return
                store["marker.svg"] = (b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>", "text/plain")
            else:
                store["marker.svg"] = (ACTIVE_SVG, "image/svg+xml")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            payload = json.dumps({"stored": "/files/marker.svg"}).encode()
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path != "/files/marker.svg" or "marker.svg" not in store:
                self.send_response(404); self.end_headers(); return
            data, ctype = store["marker.svg"]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return H


def multipart_sender() -> dict:
    """Upload a marker that carries script, then fetch it back. Vulnerable serves it active; hardened refuses it."""
    rows = {}
    for label, validate in (("vulnerable", False), ("hardened", True)):
        srv, port = _serve(_upload_handler(validate))
        try:
            body, headers = _multipart_body()
            up = _request(port, "POST", "/upload", body=body, headers=headers)
            fetch = _request(port, "GET", "/files/marker.svg")
        finally:
            srv.shutdown(); srv.server_close()
        served_active = (fetch["response"]["status"] == 200
                         and "svg" in fetch["response"]["content_type"].lower()
                         and MARKER in fetch["response"]["body"])
        rows[label] = {"upload": up, "fetch_back": fetch, "fires": served_active}
    return {"primitive": "multipart_sender", "rows": rows,
            "discriminates": rows["vulnerable"]["fires"] and not rows["hardened"]["fires"]}


# ---------------------------------------------------------------- concurrent sender
def _claim_handler(locked: bool):
    state = {"remaining": 1, "winners": []}
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.path != "/claim":
                self.send_response(404); self.end_headers(); return
            if locked:
                with lock:
                    ok = state["remaining"] > 0
                    if ok:
                        state["remaining"] -= 1
                    code = 200 if ok else 409
            else:
                seen = state["remaining"]          # read
                time.sleep(0.05)                   # window: every racer sees the same value
                ok = seen > 0
                if ok:
                    state["remaining"] = seen - 1  # write
                code = 200 if ok else 409
            if code == 200:
                state["winners"].append(self.client_address[1])
            body = json.dumps({"status": code, "remaining": state["remaining"]}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H


def concurrent_sender(n: int = 8) -> dict:
    """One slot, N simultaneous claims. Vulnerable lets them all in; hardened lets exactly one."""
    rows = {}
    for label, locked in (("vulnerable", False), ("hardened", True)):
        srv, port = _serve(_claim_handler(locked))
        results: list = []
        try:
            threads = []
            def _one():
                # A transport failure is its own fact: recorded as an error, never as a non-acceptance, because
                # "the connection was refused" and "the server answered 409" are different answers and only one of
                # them is about the primitive.
                try:
                    results.append(_request(port, "POST", "/claim"))
                except Exception as exc:  # noqa: BLE001 - the rig reports the transport, it does not hide it
                    results.append({"error": type(exc).__name__, "response": {"status": 0}})
            for _ in range(n):
                t = threading.Thread(target=_one)
                threads.append(t)
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            srv.shutdown(); srv.server_close()
        accepted = [r for r in results if r["response"]["status"] == 200]
        errors = [r for r in results if r.get("error")]
        rows[label] = {"responses": sorted(results, key=lambda r: r["response"]["status"]),
                       "accepted": len(accepted), "sent": n, "errors": len(errors),
                       "error_kinds": sorted({r["error"] for r in errors}),
                       "fires": len(accepted) > 1}
    return {"primitive": "concurrent_sender", "rows": rows,
            "discriminates": rows["vulnerable"]["fires"] and not rows["hardened"]["fires"]}


RIGS = (("second_identity", second_identity), ("multipart_sender", multipart_sender),
        ("concurrent_sender", concurrent_sender))


def run_all() -> dict:
    out = {"rigs": [], "discriminating": 0, "rigs_total": len(RIGS)}
    for name, fn in RIGS:
        r = fn()
        out["rigs"].append(r)
        out["discriminating"] += 1 if r["discriminates"] else 0
    return out
