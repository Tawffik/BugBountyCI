# How much of the run's 138 names the governed stage sees, after certificate transparency

The change: `scripts/recon_stage.py` now queries certificate transparency directly and runs assetfinder and findomain in
its discovery loop (commit for CT `25721328a`, findomain in the same series). The question: on doctolib.fr, where the
governed stage saw **50** of the run's **138** names, how many does it see now, and which does it still miss.

## Measured, against the real index and the real run

`crtsh_names("doctolib.fr")` against crt.sh on 2026-12-16, compared with `subdomains/all_subs.txt` from run
49736963090 (138 names) and with the stage's own `recon/S2-hosts` (50 names):

| | names |
|---|---|
| certificate transparency returned | 86 |
| of those, already in the run's 138 | 48 |
| of those, names the run itself never found | **38** |
| stage's own sources (subfinder 50 ∪ CT 86) ∩ the run's 138 | **69** |
| still missing | 69 |

**So the answer is 69 of 138, not 138.** The change roughly doubles what the stage sees (50 → 69) and adds 38 names the
run never had, which is more than the 19 it gained inside the run's own list.

## Which names it still misses, and why

Not the CT index (it answered, 86 names), not the wildcard drop (a wildcard names no host), not the domain rule (every
name it kept ends in doctolib.fr). The remaining 69 are in the run's own per-source files, which this stage does not run:

| source file in the run | of the 69 missing names it contains |
|---|---|
| `subdomains/findomain.txt` | **63** |
| `subdomains/dns_brute.txt` | 8 |
| `subdomains/subfinder.txt` | 22 |

The counts overlap, so they do not sum to 69: most of the missing names are findomain's, a handful are brute-forced
(`admin.doctolib.fr`, `a-staging.doctolib.fr`), and 22 are names the workflow's own subfinder invocation found and the
stage's did not (different flags and resolvers on the same tool).

## What was done about it

`findomain` is now in the stage's discovery loop - it is a passive index query, so it takes no pacing flag and costs the
target nothing, and it accounts for 63 of the 69. The remaining gap is the brute/permutation pass (`alterx` over the
known names, then `dnsx`), which the workflow does and this stage does not; that is the next change, and until it lands
the honest statement is "the stage sees 69 of the run's 138, and it names the six missing classes rather than reporting
50 as if it were the surface".

The measurement above was taken on the index and the run's own files, not by re-running the whole stage: a re-run costs
a 2.5-hour dispatch, and the union arithmetic answers the question without one. findomain's own contribution is
therefore counted from the run's file, not from a fresh findomain query, and will be confirmed on the next stage run.
