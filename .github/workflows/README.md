# Workflows

| File | Role |
|------|------|
| `zero-track-hunter.yml` | **Primary** authorized recon / Zero Track pipeline |
| `ci-tests.yml` | Offline pytest on push/PR |
| `dorking-optional.yml` | Optional dorking (`workflow_dispatch` only) |
| `sengi-probe.yml` | Runner probe |
| `self-heal-zero-track.yml` | Assemble/validate workflow payload (default no force push) |
| `restore-zero-track.yml` | YAML fix utility (path-filtered) |
| `publish-sra*.yml` | Publish related agent repo |
| `apply-pipeline-fixes.yml` | Manual repair dispatch |
| `_legacy_disabled/` | **Not loaded by GitHub Actions** — old Subdomain Monitor / Leo Messi hunter copies |

Do **not** dispatch legacy files as the main BugBountyCI path.
