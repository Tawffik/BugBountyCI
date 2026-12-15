#!/usr/bin/env python3
"""Offline benchmark for exposure matchers — no network.

Measures CONTENT_SUPPORTED precision on fixtures (true positives)
and SPA rejection (true negatives). Exit 0 if gates hold.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
from classify_info_disclosure_body import classify_fixed_path_body  # noqa: E402

TRUE_POS = [
    ("/.git/HEAD", "ref: refs/heads/main\n"),
    ("/.git/config", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"),
    ("/.env", "DATABASE_URL=postgres://user:secret@db:5432/app\nAPI_KEY=sk_live_abc123xyz\n"),
    ("/actuator/env", '{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment","propertySource":{}}]}'),
    ("/app.js.map", '{"version":3,"file":"app.js","sources":["src/app.ts"],"mappings":"AAAA"}'),
    ("/openapi.json", '{"openapi":"3.0.0","info":{"title":"x"},"paths":{}}'),
    ("/docker-compose.yml", "version: '3'\nservices:\n  web:\n    image: nginx\n"),
    ("/config.properties", "jdbc:mysql://db:3306/app\npassword=supersecretvalue\n"),
    ("/metrics", "# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\nhttp_requests_total{code=\"200\"} 41\n"),
    ("/ftp/legal.md", "# Legal Information\n\nThe terms of use for this service.\n"),

]
TRUE_NEG = [
    ("/.env", "<!DOCTYPE html><html><div id='root'></div></html>"),
    ("/.git/config", "<html><body>Not found</body></html>"),
    ("/actuator/env", "<!DOCTYPE html><html>SPA</html>"),
    ("/app.js.map", "<!DOCTYPE html><html>catch-all</html>"),
    ("/.env", "API_KEY=YOUR_API_KEY_HERE\n"),  # placeholder
    ("/metrics", "<!DOCTYPE html><html><head><title>app</title></head><body><div id=\"root\"></div></body></html>"),
    ("/ftp/legal.md", "<!DOCTYPE html><html><body><div id=\"app\"></div></body></html>"),

]


def main() -> int:
    tp_ok = 0
    for path, body in TRUE_POS:
        r = classify_fixed_path_body(path, body)
        if r.get("is_content_supported"):
            tp_ok += 1
        else:
            print("TP_FAIL", path, r.get("disposition"), r.get("reasons"))
    tn_ok = 0
    for path, body in TRUE_NEG:
        r = classify_fixed_path_body(path, body)
        if not r.get("is_content_supported"):
            tn_ok += 1
        else:
            print("TN_FAIL", path, r.get("disposition"))
    report = {
        "schema": "bugbountyci.exposure_matcher_benchmark.v1",
        "true_positive": {"pass": tp_ok, "total": len(TRUE_POS)},
        "true_negative": {"pass": tn_ok, "total": len(TRUE_NEG)},
        "ok": tp_ok == len(TRUE_POS) and tn_ok == len(TRUE_NEG),
    }
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
