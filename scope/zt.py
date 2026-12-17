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
import scope_paths  # noqa: E402

SCOPE = None  # resolve with cl.default_path()
INPUTS = os.path.join(HERE, "verdict_inputs.yaml")
def published_path() -> str:
    return scope_paths.published()
COLS = ["payout", "standing", "adversarial", "preflight"]


def scope_column(host, scope=None):
    scope = scope or cl.default_path()
    allow, deny = cl.load(scope)
    if not cl.allowed(host, allow, deny):
        return {"status": "DENIED", "program": None}
    pub = published_for(host)
    if pub and pub.get("in_scope") is True and pub.get("rules_read") is True:
        return {"status": "ALLOWED", "program": pub.get("program"), "rps": pub.get("rate_limit_rps"), "headers": [],
                "evidence": "policy_page_read", "checked": pub.get("as_of"), "source": pub["source"],
                "automation": pub.get("automation"), "accounts": pub.get("accounts")}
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


def global_inputs(path=INPUTS):
    if not os.path.exists(path):
        return {}
    return (yaml.safe_load(open(path, encoding="utf-8")) or {}).get("global") or {}


def published_for(host, path=None):
    path = path or published_path()
    """What a program's OWN published scope says about host, if a lane recorded it with a source.
    Returns {in_scope: bool, program, source, as_of} or None (we do not know)."""
    if not os.path.exists(path):
        return None
    d = yaml.safe_load(open(path, encoding="utf-8")) or {}
    for e in d.get("hosts") or []:
        if e.get("host", "").lower() == host and e.get("source") and e.get("as_of"):
            return e
    return None


def verdict(host, scope=None, inputs=INPUTS, published=None):
    scope = scope or cl.default_path()
    published = published or published_path()
    host = host.strip().lower()
    s = scope_column(host, scope)
    row = {"host": host, "scope": s, "cols": {}, "verdict": None, "why": []}
    if s["status"] != "ALLOWED":
        for c in COLS:
            row["cols"][c] = "UNKNOWN"
        # One vocabulary for one state. `check_lanes.explain()` already distinguishes the reasons a host is
        # refused - excluded by the programme, a programme approved with no recorded pattern, no programme at all -
        # and this page used to re-derive its own words for the same facts, so okx read CONFIGURATION DEFECT at the
        # gate and UNCONFIRMED here. The reason is taken from the gate; only the published row is added on top.
        _allow, _deny = cl.load(scope)
        _x = cl.explain(host, _allow, _deny, scope)
        if _x["kind"] in ("config-defect", "not-approved"):
            s["state"] = "config_defect" if _x["kind"] == "config-defect" else "not_approved"
            row["verdict"] = "KILL"
            row["why"].append(_x["reason"])
            return row
        pub = published_for(host, published)
        if pub is None:
            s["state"] = "unconfirmed"
            row["verdict"] = "UNKNOWN"
            row["why"].append("program scope page not recorded for this host")
        elif pub.get("in_scope") is False:
            s["state"] = "out_of_program"
            row["verdict"] = "KILL"
            row["why"].append("program published scope excludes it")
        else:
            # This branch used to set the status back to ALLOWED whenever the published scope file said
            # `in_scope: true`, and that allow-path is the defect this page carried: on 2026-12-15
            # `check_lanes.py --host gitlab.com` refused with "no programme in the authority names this host or a
            # parent of it" while `zt.py verdict gitlab.com` printed ALLOWED gitlab-h1, because the published file
            # held a 2026-12-03 row for a programme the authority carries as approved: false, in_scope: [].
            # The same allow-path was removed from the gate on 2026-12-11 (check_lanes.py:42-50) and left standing
            # here. A page that can overturn the gate is the defect whatever the data says that day, so the status
            # does not move: the disagreement is printed, and the verdict is KILL.
            s["state"] = "denied_by_authority"
            row["verdict"] = "KILL"
            row["why"].append("the authority does not name this host or a parent of it")
            row["why"].append("the published scope page names it in scope (%s, as of %s) and the authority does "
                              "not: the page cannot overturn the gate" % (pub.get("source"), pub.get("as_of")))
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
    if s["status"] != "ALLOWED":
        sc = {"unconfirmed": "UNCONFIRMED", "out_of_program": "OUT-OF-PROGRAM",
              "denied_by_authority": "DENIED-BY-AUTHORITY",
              "config_defect": "CONFIG-DEFECT"}[s["state"]]
    else:
        sc = ("ALLOWED " if s.get("evidence") == "policy_page_read" else "UNVERIFIED ") + str(s["program"]) + (" rps=%s" % s["rps"] if s.get("rps") else "")
    cols = " | ".join("%s=%s" % (c, (r["cols"][c].get("verdict") if isinstance(r["cols"][c], dict) else r["cols"][c])) for c in COLS)
    return "%-4s %s | %s | %s" % (r["verdict"], r["host"], sc, cols) + ((" | " + "; ".join(r["why"])) if r["why"] else "")


AR = {"payout": "الدفع", "standing": "وضعك", "adversarial": "حكم المراجعة", "preflight": "فحص التقرير"}


def _ar(w):
    if w.endswith(" UNKNOWN") and w.split()[0] in AR:
        return "ناقص: " + AR[w.split()[0]]
    if w.startswith("program scope page not recorded"):
        return "لم نسجّل نطاق البرنامج المنشور لهذا المضيف"
    if w.startswith("program rules page not read"):
        return "قواعد البرنامج (الحد، الأتمتة، الحسابات) لم تُقرأ"
    if w.startswith("program published scope excludes"):
        return "نطاق البرنامج المنشور لا يشمله"
    if w.startswith("the record is not an approval"):
        return "السجل مش اعتماد: البرنامج مش موافَق عليه، فكل مضيف في سجله مرفوض لحد ما صاحب المشروع يعتمده"
    if w.startswith("CONFIGURATION DEFECT"):
        return "عيب عندنا مش رفض نطاق: البرنامج موافَق عليه ومفيش مضيفين مسجّلين ليه"
    if w.startswith("the authority does not name this host"):
        return "السلطة لا تسمّي هذا المضيف ولا أبًا له"
    if w.startswith("the published scope page names it in scope"):
        return "صفحة النطاق المنشورة تسمّيه، والسلطة لا: الصفحة لا تُلغي البوابة"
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
           ".CHOICE{border-color:#0969da}.CHOICE .v{color:#0969da}.GO{border-color:#1a7f37}.KILL{border-color:#cf222e}.UNKNOWN{border-color:#9a6700}"
           ".v{font-weight:700;font-size:1.2em}.GO .v{color:#1a7f37}.KILL .v{color:#cf222e}.UNKNOWN .v{color:#9a6700}"
           ".c{font-size:.9em;margin-top:4px}")
    lab = {"payout": "الدفع", "standing": "وضعك", "adversarial": "حكم المراجعة", "preflight": "فحص التقرير"}
    out = ['<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>verdict</title><style>%s</style><body>' % css]
    for r in rows:
        s = r["scope"]
        if s["status"] != "ALLOWED":
            sc = {"unconfirmed": "غير مؤكد: لم تُسجَّل صفحة نطاق البرنامج",
                  "out_of_program": "خارج نطاق البرنامج",
                  "denied_by_authority": "مرفوض: السلطة لا تسمّي هذا المضيف، وصفحة البرنامج لا تُلغي البوابة",
                  "config_defect": "عيب عندنا: البرنامج موافَق عليه ومفيش مضيفين مسجّلين - مش رفض نطاق"}[s["state"]]
        elif s.get("evidence") != "policy_page_read":
            sc = "غير مؤكد: %s (صفحة السياسة لم تُقرأ)" % s["program"]
        else:
            sc = "داخل نطاق البرنامج المنشور: %s%s" % (s["program"], (" · حد %s طلب/ث" % s["rps"]) if s.get("rps") else "")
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
    ap.add_argument("--scope", default=None)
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
