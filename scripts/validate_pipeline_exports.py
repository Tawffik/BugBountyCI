#!/usr/bin/env python3
"""Validate recon export artifacts. JSONL: every non-empty row must parse; schema checked when present."""
from __future__ import annotations

import json
import os
import sys

# Cap rows scanned per file to bound runtime on huge inventories (still far beyond old i<3).
MAX_JSONL_ROWS = 50_000

REQUIRED = [
    ("meta/engine_health.json", "bugbountyci.engine_health.v1"),
    ("meta/target_profile.json", "bugbountyci.target_profile.v1"),
    ("meta/hosts.jsonl", None),
    ("meta/observations.jsonl", "bugbountyci.observation.v1"),
    ("meta/urls.jsonl", "bugbountyci.url.v1"),
    ("meta/endpoints.jsonl", "bugbountyci.endpoint.v1"),
    ("meta/parameters.jsonl", "bugbountyci.parameter.v1"),
    ("meta/vocabulary.json", "bugbountyci.vocabulary.v1"),
    ("meta/relationships.jsonl", "bugbountyci.relationship.v1"),
    ("meta/response_clusters.json", "bugbountyci.response_clusters.v1"),
    ("meta/recon_export.json", "bugbountyci.recon_export.v1"),
]


def _validate_jsonl(path: str, rel: str, schema: str | None, errors: list[str]) -> None:
    bad_parse = 0
    bad_schema = 0
    bad_type = 0
    n = 0
    truncated = False
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                n += 1
                if n > MAX_JSONL_ROWS:
                    truncated = True
                    break
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    bad_parse += 1
                    continue
                if not isinstance(row, dict):
                    bad_type += 1
                    continue
                if schema and row.get("schema") not in (None, schema):
                    # Allow missing schema on some older rows; reject wrong schema
                    if "schema" in row and row.get("schema") != schema:
                        bad_schema += 1
    except OSError as e:
        errors.append(f"READ {rel}: {e}")
        return
    if bad_parse:
        errors.append(f"PARSE_ROWS {rel}: {bad_parse}/{n}")
    if bad_type:
        errors.append(f"TYPE_ROWS {rel}: {bad_type}/{n}")
    if bad_schema:
        errors.append(f"SCHEMA_ROWS {rel}: {bad_schema}/{n} expected {schema}")
    if truncated:
        # Not an error — document scan cap for operators
        print(f"[validate] {rel}: scanned first {MAX_JSONL_ROWS} rows (file larger)")


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    rd, errors = sys.argv[1], []
    for rel, schema in REQUIRED:
        path = os.path.join(rd, rel)
        if not os.path.isfile(path):
            errors.append(f"MISSING {rel}")
            continue
        try:
            if rel.endswith(".jsonl"):
                _validate_jsonl(path, rel, schema, errors)
            else:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    data = json.load(fh)
                if schema and data.get("schema") != schema:
                    errors.append(f"SCHEMA {rel}")
                if rel == "meta/engine_health.json":
                    ov = data.get("overall")
                    if ov not in ("OK", "DEGRADED", "DEGRADED_ENGINE", "BROKEN", "PARTIAL"):
                        errors.append(f"OVERALL_ENUM engine_health.overall={ov!r}")
        except Exception as e:
            errors.append(f"PARSE {rel}: {e}")

    # Optional: exposure desk meta when present (post-#125) — never required
    ed = os.path.join(rd, "meta", "exposure_desk.json")
    if os.path.isfile(ed):
        try:
            with open(ed, encoding="utf-8", errors="replace") as fh:
                desk = json.load(fh)
            if desk.get("schema") and not str(desk.get("schema")).startswith("bugbountyci.exposure_desk"):
                errors.append("SCHEMA meta/exposure_desk.json")
        except Exception as e:
            errors.append(f"PARSE meta/exposure_desk.json: {e}")

    # RRP operator surfaces (best-effort; never fails validation)
    try:
        import subprocess

        rrp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_rrp_triage_bundle.sh")
        if os.path.isfile(rrp):
            subprocess.run(["bash", rrp, rd], check=False, timeout=120)
            print(f"[rrp] triage bundle attempted under {rd}/triage")
        else:
            print("[rrp] run_rrp_triage_bundle.sh missing — skip")
    except Exception as rrp_exc:
        print(f"[rrp] skip: {rrp_exc}")

    if errors:
        print("FAIL")
        for e in errors:
            print(" ", e)
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
