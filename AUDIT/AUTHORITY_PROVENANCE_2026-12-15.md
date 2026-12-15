# The 2026-12-12 scope authority: what produced `2e514fd4`, and where it lived

Written 2026-12-15, answering a consumer blocked on exactly this. `security-research-agent` holds a copy
of the scope authority at `sha256 = 2e514fd4…`, pinned as BugBountyCI `a789869`, dated 2026-12-12. It
needed the two fields that actually produced that hash and could not invent them.

## The answer

| field | value |
| --- | --- |
| sha256 | `2e514fd48a5e4350361010625e6513e02e09648106009c96e7e854f8d91cd9e9` |
| records_ref | `3465b9d` (Tawffik/bounty-targets, 2026-12-12 02:48, "fix: the scope authority is the generated BugBountyCI file, not the stale copy") |
| built_on | 2026-12-12 |
| authority_repo | `Tawffik/BugBountyCI` |
| authority_commit | `a78986971f501fad70b2c199a7b7e7953f21875d` (2026-12-12 02:51, "scope: rebuild after removing a wildcard from a measurement programme") |
| approvals | `scope/approvals.yaml` at `a789869` |
| builder | `scripts/scope_build.py` at `a789869` |

## What was said first, and why it was wrong

The first answer given tonight was that no BugBountyCI commit contains the authority, because
`tests/test_authoritative_scope.py` reads it from `$BB_SCOPE_DATA`, outside the repository. That is true
**from 2026-12-13** and false before it. The authority lived in this repository's tree until `00ed797`
(2026-12-13 23:03, "repo: no live-target data and no scope records in the tree") removed it and it moved
to `Tawffik/scope-data`. So the identity a pin must carry depends on which period it comes from, and a
pin that names only a scope-data commit is right for one period and wrong for the other.

The pin's `bbci_commit` was not wrong on its face. It was wrong only as the *whole* identity.

## The proof

Three commands, and the third is the one that settles it:

```bash
# 1. the file at that commit is the copy the consumer holds
$ git show a789869:scope/authoritative_scope.yaml | sha256sum
2e514fd48a5e4350361010625e6513e02e09648106009c96e7e854f8d91cd9e9  -

# 2. the inputs of that build
$ git show a789869:scripts/scope_build.py  > /tmp/rebuild/scope_build.py
$ git show a789869:scope/approvals.yaml    > /tmp/rebuild/approvals.yaml
$ git -C ../bounty-targets archive 3465b9d programmes | tar -x -C /tmp/recs

# 3. rebuild it and compare the bytes (the builder stamps today's date, so pin that back)
$ python3 /tmp/rebuild/scope_build.py --approvals /tmp/rebuild/approvals.yaml \
      --records /tmp/recs/programmes --records-ref 3465b9d --out /tmp/rebuild/out.yaml
$ sed -e "s/built_on: '2026-12-15'/built_on: '2026-12-12'/" \
      -e "s/built: 2026-12-15/built: 2026-12-12/" /tmp/rebuild/out.yaml | sha256sum
2e514fd48a5e4350361010625e6513e02e09648106009c96e7e854f8d91cd9e9  -
```

The rebuilt file is byte-identical to the one the consumer holds, so `records_ref = 3465b9d` is proven
from the records repository rather than taken from the copy's own header. The only difference a rebuild
produces on its own is the two date stamps the builder writes, which is why the last command pins them.

The record count agrees too: `bounty-targets@3465b9d` carries 43 `programmes/*/scope.json` files and the
build read 41 - the same three-record gap between files present and records read that today's build
shows (55 files, 52 read).

## What this does not prove

A byte-identical rebuild proves the file is what those inputs produce. It does not prove the inputs were
right: `3465b9d`'s records could have named hosts the programme had already dropped, and the build would
look the same. That question belongs to the records repository and to the drift check, not to this file.

## What changed because of it

`scope/PUBLISHED_SCOPE.json` now carries two entries, keyed by their own sha256, each with
`records_ref`, `built_on`, `authority_repo` and `authority_commit`:

- `2e514fd4…` - records `3465b9d`, `Tawffik/BugBountyCI@a789869`, built 2026-12-12;
- `fe7bf7d5…` - records `6d40de020`, `Tawffik/scope-data@f8f8df75`, built 2026-12-15 (current).

The pin's shape is `bugbountyci.scope_authority_pin.v3`, written out in
`scripts/publish_scope_hash.py`. Look up by sha256, by `records_ref`, by `authority_commit`, by
`bbci_commit`, or take `current`. A value that is not an index key has no attestation, and the consumer
should report that it could not measure rather than comparing against its own copy.

The programme-level difference between those two authorities - which is the number a re-pin decision
needs - is in `scope-data/PIN-DIFF-2026-12-15.md`, which is private because it names programmes and
hosts. In shape: the boundary widened by 24 host patterns, all inside one programme, and nothing was
removed or narrowed. That file also records what the approval behind that programme actually says.
