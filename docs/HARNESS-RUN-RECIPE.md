# Running the harness on a new programme

Written so a lane that has never dispatched a Zero Track run can do it without re-deriving the four things that
stopped the first attempts on 2026-12-15. Everything here is the state of the repository on that night.

## 1. A run needs three things, and the gate refuses without them

| what | where it lives | how a run receives it |
|---|---|---|
| the programme's written scope | `Tawffik/bounty-targets/programmes/<slug>/scope.json` | read by `scripts/scope_build.py` |
| the owner's approval and the request terms | `Tawffik/scope-data/approvals.yaml` | idem |
| the built authority | `Tawffik/scope-data/authoritative_scope.yaml` | secret `BB_SCOPE_AUTHORITY_B64`, **gzip+base64** |

The authority is generated, never hand-edited:

```
python3 scripts/scope_build.py --approvals ../scope-data/approvals.yaml \
    --records ../bounty-targets/programmes --records-ref "$(git -C ../bounty-targets rev-parse --short HEAD)"
```

`published_scope.yaml` is **no longer a separate document**: the provision step derives it from the authority with
`scripts/published_scope_from_authority.py`. Do not hand-maintain it, and do not carry a copy in a secret unless
you want the run to stop - the step compares the secret against the derived rows and refuses when they disagree.

## 2. What an approval block needs

`rate_limit_rps` and `required_headers` are read by `scripts/scope_guard.py` at every request site that consults
it. An empty field is not "no limit": it is a refusal, by design.

```yaml
- id: example
  approved: true
  live: true
  evidence: policy_page_read
  approved_by: owner, relayed by <channel> <date>
  approved_on: '2026-12-15'
  source: https://<the programme page you read>
  rate_limit_rps: 0.5          # the estate default; record the published ceiling in a comment
  required_headers:
  - 'User-Agent: <a literal string that can be sent verbatim, including the programme''s own token>'
  records: [example]
  enabled: [...]               # every pattern must be named by the record, or carry an exception
  excluded: [...]              # the programme's Out of scopes list, verbatim, plus family members
  exceptions: [...]            # an enabled pattern the record does not name, with the reason
```

Two traps found that night. A wildcard does not cover its own apex, so a pipeline that dispatches on an apex needs
the apex enabled as a seed with an exception. And a record's out-of-scope list is often a partial expansion of the
page's families (`community.doctolib.com` but not `.fr/.de/.it`); the wildcard admits the rest unless every
member is denied.

Re-provision the secret after a rebuild - it is gzip+base64 now, because the raw file passed GitHub's 48 KB
secret cap:

```
python3 - <<'PY'
import base64, gzip, pathlib
raw = pathlib.Path('../scope-data/authoritative_scope.yaml').read_bytes()
pathlib.Path('/tmp/authority.b64').write_text(base64.b64encode(gzip.compress(raw, 9, mtime=0)).decode())
PY
gh secret set BB_SCOPE_AUTHORITY_B64 --repo Tawffik/BugBountyCI < /tmp/authority.b64
```

## 3. Dispatch

```
gh workflow run zero-track-hunter.yml --repo Tawffik/BugBountyCI --ref main \
  -f target=example.com -f programme=example -f hunting_mode=light \
  -f bb_recon_stage=true -f enable_git_exposure=false -f enable_source_maps=false \
  -f discord_notify=false
```

`programme` must match the id in the authority, or step 7 refuses. `bb_recon_stage=true` runs the governed stage
(S2/S3: discovery, the scope refusal before any request, live-or-refused per host, the endpoint inventory and a
coverage record). It is the only stage that consults the request-terms guard, so it is the one that can refuse by
name instead of probing blind.

## 4. Measure it

```
GITHUB_TOKEN=... python3 scripts/measure_funnel.py <run-id>
```

That prints the stages' own lines, the per-collector URL counts, the recon refusals by kind, the lead counts, and
what the exporter would ship. A number without its instrument is not a fact: "64 live" means httpx answered and
the answer matched a host that had passed the scope check.

## 5. When a run comes back with nothing, say which nothing

- **nothing found** - the stages ran, the counts are real, the target is quiet.
- **nothing looked at** - a gate, a tool or a parser stopped the stage. The coverage record and the phase gate
  both name which, and that is a result about the harness, not about the target.

Four instruments on this path were switched off on 2026-12-15 and each one made the pipeline say "nothing" about
something it had found; they are written up in `docs/HARNESS-DEFECTS-2026-12-15.md`.
