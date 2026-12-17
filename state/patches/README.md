# state/patches - the scheduled-hunt workflow patch

File: `.github/workflows/scheduled-hunt.yml` in this repo.

Why, in one line: the marker may name a programme by its slug (`aswatson`) while the board keys rows by
display name (`A.S. Watson`), so the lookup missed and the job exited 1 on a disagreement that is only a
naming difference.

What the patch does: keeps `by_programme` and `can_submit` keyed exactly as they are, and adds each row's
slug as an alias for the same row. Nothing is renamed, no display name becomes a key, and a miss still
fails hard with the same message - that message is how this was found.

Already applied: the workflow in this repo carries the change in the commit that added this file, so
`scheduled-hunt-slug-fallback.patch` here is the record of it. `git apply` it only against a copy that
predates that commit, or it will fail as already applied.

Verification against `radar/board.json` at origin (`Tawffik/bounty-targets` main `13efaca20`, 48 rows,
2026-12-17):

- marker naming a slug: the old lookup resolved 1 of 48, the new one resolves 44 of 48
- marker naming a display name: 44 of 48 before, 44 of 48 after, so nothing regressed
- the 4 that resolve under neither are rows with no in-scope hosts (`litellm`, `lido-lend`,
  `riot-games`, `temu-2fa`); the workflow's own host check refuses those before the lookup matters
- collision check: no row's slug equals a different row's display name. The one self-match,
  `mcp-use`/`mcp-use`, is a single row keyed twice, so `setdefault` cannot pick the wrong row.

Re-apply against a pre-patch copy, from the repo root:

```
git apply state/patches/scheduled-hunt-slug-fallback.patch
python3 -c "import yaml; yaml.safe_load(open('.github/workflows/scheduled-hunt.yml')); print('yaml ok')"
```

The patch is a unified diff with `a/`/`b/` paths, 17 added lines, 1 removed, in the workflow's embedded
Python block.
