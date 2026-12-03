#!/usr/bin/env python3
"""zt verdict <host>...  One verdict line per target, plus an Arabic phone page.

Scope column is computed from scope/authoritative_scope.yaml via check_lanes (default-deny).
Other columns come from scope/verdict_inputs.yaml, keyed by program id. A missing column is
UNKNOWN and blocks GO. GO needs: scope ALLOWED on a program whose policy page was read,
payout, standing, adversarial = pursue, preflight = pass. Adversarial dead => KILL.
Usage: python3 scope/zt.py verdict HOST [HOST...] [--html out/verdict.html]
"""
import argparse, html, os, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_lanes as cl  # noqa: E402

SCOPE = cl.DEFAULT
INPUTS = os.path.join(HERE, "verdict_inputs.yaml")
COLS = ["payout", "standing", "adversarial", "preflight"]


def scope_column(host, scope=SCOPE):
    allow, deny = cl.load(scope)
    if not cl.allowed(host, allow, deny):
        return {"status": "DENIED", "program": None}
    lim = cl.limits_for(host, scope)
    d = yaml.safe_load(open(scope, encoding="utf-8"))
    progs = {p["id"]: p for p in d["programs"]}
    pid = lim["programs"][0] if lim["programs"] else None
    p = progs.get(pid, {})
    return {"status": "ALLOWED", "program": pid, "rps": lim["rate_limit_rps"],
            "headers": lim["required_headers"], "evidence": p.get("evidence"),
            "checked": p.get("checked"), "source": p.get("source")}


def inputs_for(program, path=INPUTS):
    if not program or not os.path.exists(path):
        return {}
    d = yaml.safe_load(open(path, encoding="utf-8")) or {}
    return (d.get("programs") or {}).get(program) or {}


def verdict(host, scope=SCOPE, inputs=INPUTS):
    host = host.strip().lower()
    s = scope_column(host, scope)
    row = {"host": host, "scope": s, "cols": {}, "verdict": None, "why": []}
    if s["status"] != "ALLOWED":
        row["verdict"] = "KILL"
        row["why"].append("not in authoritative scope")
        for c in COLS:
            row["cols"][c] = "UNKNOWN"
        return row
    inp = inputs_for(s["program"], inputs)
    for c in COLS:
        v = inp.get(c)
        row["cols"][c] = v if v not in (None, "", []) else "UNKNOWN"
    if s.get("evidence") != "policy_page_read":
        row["why"].append("program policy page not read (evidence: %s)" % s.get("evidence"))
    for c in COLS:
        if row["cols"][c] == "UNKNOWN":
            row["why"].append(c + " UNKNOWN")
    adv = row["cols"]["adversarial"]
    adv_word = (adv.get("verdict") if isinstance(adv, dict) else adv)
    if adv_word == "dead":
        row["verdict"] = "KILL"; row["why"].append("adversarial verdict: dead")
    elif not row["why"] and adv_word == "pursue" and row["cols"]["preflight"] == "pass":
        row["verdict"] = "GO"
    else:
        row["verdict"] = "UNKNOWN" if any("UNKNOWN" in w or "not read" in w for w in row["why"]) else "KILL"
        if adv_word == "park":
            row["why"].append("adversarial verdict: park")
    return row


def line(r):
    s = r["scope"]
    sc = "ALLOWED " + str(s["program"]) + (" rps=%s" % s["rps"] if s.get("rps") else "") if s["status"] == "ALLOWED" else "DENIED"
    cols = " | ".join("%s=%s" % (c, (r["cols"][c].get("verdict") if isinstance(r["cols"][c], dict) else r["cols"][c])) for c in COLS)
    return "%-4s %s | %s | %s" % (r["verdict"], r["host"], sc, cols) + ((" | " + "; ".join(r["why"])) if r["why"] else "")


AR = {"payout": "الدفع", "standing": "وضعك", "adversarial": "حكم المراجعة", "preflight": "فحص التقرير"}


def _ar(w):
    if w.endswith(" UNKNOWN") and w.split()[0] in AR:
        return "ناقص: " + AR[w.split()[0]]
    if w.startswith("not in authoritative"):
        return "ليس في ملف النطاق"
    if w.startswith("program policy page not read"):
        return "صفحة سياسة البرنامج لم تُقرأ"
    if w.startswith("adversarial verdict: dead"):
        return "حكم المراجعة: ميت"
    if w.startswith("adversarial verdict: park"):
        return "حكم المراجعة: مؤجل"
    return w


def page(rows):
    css = ("body{font-family:system-ui;margin:12px;background:#fff;color:#111}"
           ".r{border:1px solid #ccc;border-radius:8px;padding:10px;margin:8px 0}"
           ".GO{border-color:#1a7f37}.KILL{border-color:#cf222e}.UNKNOWN{border-color:#9a6700}"
           ".v{font-weight:700;font-size:1.2em}.GO .v{color:#1a7f37}.KILL .v{color:#cf222e}.UNKNOWN .v{color:#9a6700}"
           ".c{font-size:.9em;margin-top:4px}")
    lab = {"payout": "الدفع", "standing": "وضعك", "adversarial": "حكم المراجعة", "preflight": "فحص التقرير"}
    out = ['<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>verdict</title><style>%s</style><body>' % css]
    for r in rows:
        s = r["scope"]
        sc = ("داخل النطاق: %s%s" % (s["program"], (" · حد %s طلب/ث" % s["rps"]) if s.get("rps") else "")) if s["status"] == "ALLOWED" else "خارج النطاق"
        hd = ("، هيدر مطلوب" if s.get("headers") else "")
        out.append('<div class="r %s"><div class="v">%s &nbsp; <span dir="ltr">%s</span></div><div class="c" dir="auto">%s%s</div>' % (r["verdict"], r["verdict"], html.escape(r["host"]), html.escape(sc), hd))
        for c in COLS:
            v = r["cols"][c]
            v = v.get("verdict", "") + " " + str(v.get("link", "")) if isinstance(v, dict) else v
            out.append('<div class="c">%s: <bdi dir="ltr">%s</bdi></div>' % (lab[c], html.escape(str(v))))
        if r["why"]:
            for w in r["why"]:
                out.append('<div class="c" dir="auto">%s</div>' % html.escape(_ar(w)))
        out.append("</div>")
    out.append("</body></html>")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["verdict"])
    ap.add_argument("hosts", nargs="+")
    ap.add_argument("--html")
    ap.add_argument("--scope", default=SCOPE)
    ap.add_argument("--inputs", default=INPUTS)
    a = ap.parse_args(argv)
    errs = cl.self_check(a.scope)
    if errs:
        print("scope file failed self-check; refusing (fail closed):", *errs, sep="\n  ")
        return 2
    rows = [verdict(h, a.scope, a.inputs) for h in a.hosts]
    for r in rows:
        print(line(r))
    if a.html:
        os.makedirs(os.path.dirname(os.path.abspath(a.html)), exist_ok=True)
        open(a.html, "w", encoding="utf-8").write(page(rows))
        print("page:", a.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
