"""The handoff envelope is a named contract: schemas/bbci_sra_handoff.v1.schema.json.

This test builds the real handoff with the real script and validates it against the schema, so the two
cannot drift apart silently. It carries its own small validator on purpose: the suite installs pytest and
pyyaml only, and a contract check that needs a package nobody installs is a check that never runs.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "bbci_sra_handoff.v1.schema.json"


def _type_ok(value, expected):
    kinds = expected if isinstance(expected, list) else [expected]
    for kind in kinds:
        if kind == "null" and value is None:
            return True
        if kind == "string" and isinstance(value, str):
            return True
        if kind == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if kind == "boolean" and isinstance(value, bool):
            return True
        if kind == "array" and isinstance(value, list):
            return True
        if kind == "object" and isinstance(value, dict):
            return True
    return False


def validate(value, schema, root, path="$"):
    """Enough of JSON Schema to hold this envelope honest. Returns a list of failures."""
    errs = []
    if "$ref" in schema:
        node = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return validate(value, node, root, path)
    if "const" in schema and value != schema["const"]:
        errs.append("%s: expected const %r, got %r" % (path, schema["const"], value))
    if "type" in schema and not _type_ok(value, schema["type"]):
        errs.append("%s: expected type %r, got %s" % (path, schema["type"], type(value).__name__))
        return errs
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append("%s: shorter than %d" % (path, schema["minLength"]))
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append("%s: longer than %d" % (path, schema["maxLength"]))
        if "pattern" in schema:
            import re
            if not re.match(schema["pattern"], value):
                errs.append("%s: does not match %s" % (path, schema["pattern"]))
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append("%s: more than %d items" % (path, schema["maxItems"]))
        if "items" in schema:
            for i, item in enumerate(value):
                errs.extend(validate(item, schema["items"], root, "%s[%d]" % (path, i)))
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errs.append("%s: missing required %r" % (path, key))
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errs.append("%s: undeclared key %r" % (path, key))
        for key, sub in props.items():
            if key in value:
                errs.extend(validate(value[key], sub, root, "%s.%s" % (path, key)))
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            for key, item in value.items():
                if key not in props:
                    errs.extend(validate(item, extra, root, "%s.%s" % (path, key)))
    return errs


def _build_handoff(td):
    os.makedirs(os.path.join(td, "meta"))
    with open(os.path.join(td, "meta", "recon_export.json"), "w") as f:
        json.dump({"schema": "bugbountyci.recon_export.v1", "target": "example.com", "run_id": "t1"}, f)
    with open(os.path.join(td, "meta", "target_profile.json"), "w") as f:
        json.dump({"schema": "bugbountyci.target_profile.v1", "target": "example.com", "run_id": "t1",
                   "technologies": ["nginx"]}, f)
    with open(os.path.join(td, "meta", "engine_health.json"), "w") as f:
        json.dump({"overall": "OK", "flags": ["dalfox missing"]}, f)
    with open(os.path.join(td, "meta", "hosts.jsonl"), "w") as f:
        f.write(json.dumps({"host": "example.com"}) + "\n")
        f.write(json.dumps({"host": "api.example.com"}) + "\n")
    with open(os.path.join(td, "meta", "endpoints.jsonl"), "w") as f:
        f.write(json.dumps({"endpoint": "https://api.example.com/v1/users", "host": "api.example.com"}) + "\n")
    for name in ("urls.jsonl", "parameters.jsonl", "relationships.jsonl"):
        open(os.path.join(td, "meta", name), "w").close()
    rc = subprocess.call([sys.executable, str(ROOT / "scripts" / "export_sra_handoff.py"), "--results-dir", td])
    assert rc == 0
    with open(os.path.join(td, "meta", "sra_handoff.json"), encoding="utf-8") as f:
        return json.load(f)


def test_the_written_handoff_validates_against_the_schema():
    with tempfile.TemporaryDirectory() as td:
        doc = _build_handoff(td)
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    assert validate(doc, schema, schema) == []


def test_an_undeclared_key_is_a_failure_not_a_silent_addition():
    with tempfile.TemporaryDirectory() as td:
        doc = _build_handoff(td)
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    doc["verdict"] = "CONFIRMED"
    errs = validate(doc, schema, schema)
    assert any("undeclared key 'verdict'" in e for e in errs), errs


def test_the_schema_forbids_any_verdict_field():
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    assert schema["additionalProperties"] is False
    for banned in ("verdict", "severity", "confirmed", "status"):
        assert banned not in schema["properties"]
