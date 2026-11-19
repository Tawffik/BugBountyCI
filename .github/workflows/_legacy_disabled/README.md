# Disabled workflows

GitHub Actions only loads workflow files directly under `.github/workflows/`.
Files in this subdirectory are **not scheduled or triggered**.

Moved here during the 2026-11 automation modernization because they could
rewrite `main` or force-push another repository, and their embedded payloads
had drifted from the current pipeline:

| File | Why disabled |
|---|---|
| `apply-pipeline-fixes.yml` | Pushed automated patches to `main` on dispatch |
| `restore-zero-track.yml` | Pushed a YAML patch to `main` on push/path filters |
| `publish-sra.yml` | Force-pushed a reconstructed tarball to another repo |
| `publish-sra-full.yml` | Force-pushed a reconstructed tarball to another repo |

The living equivalents are:

- `ci-tests.yml` — tests + workflow validation on every push/PR
- `self-heal-zero-track.yml` — assembles the workflow payload into a temp file
  and reports drift; it never writes to the repository
- `zero-track-hunter.yml` — the canonical pipeline
