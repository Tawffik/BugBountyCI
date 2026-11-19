# Workflows

| File | Role |
|------|------|
| `zero-track-hunter.yml` | **Primary** authorized recon / Zero Track pipeline (manual dispatch or reusable `workflow_call`) |
| `ci-tests.yml` | Offline pytest + YAML parse + payload drift + actionlint on push/PR |
| `dorking-optional.yml` | Optional dorking (`workflow_dispatch` only) |
| `sengi-probe.yml` | Self-hosted `sengi` runner probe |
| `self-heal-zero-track.yml` | Assembles the recovery payload to a temp file and fails on drift; **never writes to the repo** |
| `_payload/` | gzip+base64 recovery artifact for `zero-track-hunter.yml` (not a source of truth) |
| `_legacy_disabled/` | **Not loaded by GitHub Actions** — old repair/force-push workflows and legacy hunters |

## Source of truth

`zero-track-hunter.yml` is canonical. The payload exists only so the workflow can be
recovered if it is corrupted. If you change the workflow, regenerate the payload:

```bash
python3 - <<'PY'
import base64, gzip, pathlib
src = pathlib.Path('.github/workflows/zero-track-hunter.yml').read_bytes()
b64 = base64.b64encode(gzip.compress(src, 9, mtime=0)).decode()
d = pathlib.Path('.github/workflows/_payload')
for p in d.glob('part_*.b64'):
    p.unlink()
for i, n in enumerate(range(0, len(b64), 20000)):
    (d / f'part_{i}.b64').write_text(b64[n:n+20000])
PY
python3 scripts/assemble_workflow.py --check
```

## Removed automation

These were moved to `_legacy_disabled/` because they could rewrite `main` or force-push
another repository: `apply-pipeline-fixes.yml`, `restore-zero-track.yml`,
`publish-sra.yml`, `publish-sra-full.yml`.

Do **not** dispatch legacy files as the main BugBountyCI path.