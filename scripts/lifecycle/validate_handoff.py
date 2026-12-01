#!/usr/bin/env python3
"""Validate a Zero Track lifecycle handoff bundle (v1.1). Stdlib only.

Usage: validate_handoff.py BUNDLE.json [--scope-file scope.txt]
Exit 0 = valid. Exit 1 = invalid, one 'CODE: detail' line per problem on stdout.
Codes: SCHEMA, SCOPE_HASH, LEAD_ID, EVIDENCE_MISSING, EVIDENCE_EMPTY_HASH, REPORTED_NOT_HUMAN, UNKNOWN_ASSET_IN_LEAD, VERSION.
"""
import hashlib, json, os, re, sys

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schemas", "lifecycle.schema.json")


def scope_hash(scope):
    norm = sorted({s.strip().lower() for s in scope if s.strip()})
    return hashlib.sha256("\n".join(norm).encode()).hexdigest()


def lead_id(dedupe_key):
    return hashlib.sha256(dedupe_key.encode()).hexdigest()[:16]


def _type_ok(v, t):
    m = {"object": dict, "array": list, "string": str, "boolean": bool}
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, m[t])


def _resolve(ref, root):
    node = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def walk(v, s, root, path, out):
    if "$ref" in s:
        s = _resolve(s["$ref"], root)
    if "enum" in s and v not in s["enum"]:
        out.append(("SCHEMA", f"{path}: {v!r} not in {s['enum']}"))
        return
    t = s.get("type")
    if t:
        ts = t if isinstance(t, list) else [t]
        if not any(_type_ok(v, x) for x in ts):
            out.append(("SCHEMA", f"{path}: expected {t}"))
            return
    if isinstance(v, str):
        if len(v) < s.get("minLength", 0):
            out.append(("SCHEMA", f"{path}: too short"))
        if "pattern" in s and not re.search(s["pattern"], v):
            out.append(("SCHEMA", f"{path}: does not match {s['pattern']}"))
    if isinstance(v, dict):
        for r in s.get("required", []):
            if r not in v:
                out.append(("SCHEMA", f"{path}: missing {r}"))
        props = s.get("properties", {})
        ap = s.get("additionalProperties", True)
        for k, val in v.items():
            if k in props:
                walk(val, props[k], root, f"{path}.{k}", out)
            elif ap is False:
                out.append(("SCHEMA", f"{path}: unexpected key {k}"))
            elif isinstance(ap, dict):
                walk(val, ap, root, f"{path}.{k}", out)
    if isinstance(v, list) and "items" in s:
        for i, it in enumerate(v):
            walk(it, s["items"], root, f"{path}[{i}]", out)


def validate(bundle, local_scope=None):
    problems = []
    with open(SCHEMA_PATH) as f:
        schema = json.load(f)
    if not isinstance(bundle, dict):
        return [("SCHEMA", "bundle must be an object")]
    ver = bundle.get("schema_version")
    if isinstance(ver, str) and not ver.startswith("1."):
        return [("VERSION", f"unsupported major version {ver}")]
    walk(bundle, schema, schema, "$", problems)
    if problems:
        return problems  # semantic checks need a well-formed bundle
    tp, rm = bundle["target_profile"], bundle["run_meta"]
    want = scope_hash(tp["scope"])
    if tp["scope_hash"] != want or rm["scope_hash"] != want:
        problems.append(("SCOPE_HASH", "scope_hash does not match the scope list"))
    if local_scope is not None and scope_hash(local_scope) != tp["scope_hash"]:
        problems.append(("SCOPE_HASH", "bundle scope differs from the consumer's own scope file"))
    ev = {e["id"]: e for e in bundle["evidence"]}
    for e in bundle["evidence"]:
        if e["sha256"] == EMPTY_SHA256:
            problems.append(("EVIDENCE_EMPTY_HASH", f"evidence {e['id']} hashes empty input (no artifact was hashed)"))
    assets = {a["host"]: a["scope_status"] for a in bundle["assets"]}
    for ld in bundle["leads"]:
        if ld["id"] != lead_id(ld["dedupe_key"]):
            problems.append(("LEAD_ID", f"lead {ld['id']} is not sha256(dedupe_key)[:16]"))
        if ld["status"] in ("verified_candidate", "reported"):
            if not any(r in ev for r in ld["evidence_ref"]):
                problems.append(("EVIDENCE_MISSING", f"lead {ld['id']} has status {ld['status']} but no hashed evidence"))
        if ld["status"] == "reported" and ld.get("decided_by") != "human":
            problems.append(("REPORTED_NOT_HUMAN", f"lead {ld['id']} reported without decided_by=human"))
        h = ld.get("host")
        if h is not None and assets.get(h, "unknown") != "in_scope":
            problems.append(("UNKNOWN_ASSET_IN_LEAD", f"lead {ld['id']} points at {h}, which is not in_scope"))
    return problems


def main(argv):
    if len(argv) < 2:
        print("usage: validate_handoff.py BUNDLE.json [--scope-file FILE]")
        return 2
    local = None
    if "--scope-file" in argv:
        with open(argv[argv.index("--scope-file") + 1]) as f:
            local = [l for l in f.read().splitlines() if l.strip()]
    with open(argv[1]) as f:
        bundle = json.load(f)
    problems = validate(bundle, local)
    for code, detail in problems:
        print(f"{code}: {detail}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
