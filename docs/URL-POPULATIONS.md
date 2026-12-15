# Which URL file each consumer reads

The ruling, 15 December: a consumer that hunts reads the in-scope file; a consumer that measures reads the collected
file; a consumer that does both reads both and prints two numbers. `scripts/url_source.py` is the helper that makes the
choice explicit at each call site.

## The two files

| file | what it holds | who writes it |
| --- | --- | --- |
| `urls/all.txt` | every URL collection found, in scope or not - what the run achieved | `scripts/url_collection.sh` |
| `urls/all_in_scope.txt` | the collected set after the scope filter - what we may touch | the point-of-use filter in the workflow |

Until 15 December there was only one file, and the filter wrote its result over it. On run 49539146847 the filter kept
0 of 661 URLs and 0 of 92 hosts, wrote the zero over `urls/all.txt`, and every downstream zero in that run was that one
write: JS files, LinkFinder, SecretFinder, Cariddi, TruffleHog, Mantra, and the funnel's own "Collected URLs 0".

## The consumers, classified

**Hunt - reads `urls/all_in_scope.txt`** (sends a request, generates a candidate that will be probed, or feeds a
scanner):

| consumer | what it does with the URLs |
| --- | --- |
| `pipeline/detection/cloud_exposure_engine.py` | probes paths for cloud exposure |
| `pipeline/detection/parameter_intelligence.py` | derives parameters, which the engines then probe |
| `pipeline/detection/ssrf_engine.py`, `run_ssrf.py` | sends SSRF probes |
| `pipeline/detection/pattern_predictor.py` | generates candidates from real URLs for probing |
| `pipeline/smart-fuzzing/target_profile.py`, `wordlist_builder.py` | builds fuzz targets and wordlists |
| `scripts/build_scanner_feeds.py` | feeds Dalfox, Corsy, CRLFuzz, Arjun |
| `scripts/mass_assignment_probe.py` | sends body-authorization probes |
| `scripts/run_archive_sensitive_probe.py` | requests archived sensitive paths |
| `scripts/run_wayback_important_ext_probe.py` | requests wayback paths by extension |
| `scripts/historical_404_pivot.py` | sends historical-path probes |
| `scripts/representation_differential.py` | sends the differential requests |
| `scripts/validate_historical_pivots.py` | validates pivots against live responses |
| `scripts/build_exposure_feed.py`, `build_easy_wins.py` | feeds that become requests |

**Measure - reads `urls/all.txt`** (counts, reports, exports, never sends):

| consumer | what it reports |
| --- | --- |
| `scripts/pipeline_health_report.sh` | the funnel, including "Collected URLs" |
| `scripts/build_funnel_gate.py` | the gate's own URL counts |
| `scripts/write_pipeline_exports.py` | the exported surface |
| `scripts/export_agent_handoff.py` | what the run hands on |
| `scripts/build_secrets_review.py` | the secrets review's denominators |
| `scripts/extract_cloud_hints_from_urls.py` | derives hints without requesting |

**Both - reads both, prints both numbers:** any stage that hunts and also reports a denominator. The sentence to print
is "0 findings over 661 collected, 0 in scope", never a bare 0.

**Producers - read nothing, write one of the two:** `url_collection.sh` (writes `all.txt`), the point-of-use filter
(writes `all_in_scope.txt`), `url_priority_filter.py` (writes priority layers from whichever it is given).

## What is done and what is not

Done: the filter no longer writes over its input, lab mode reaches it, and a keep of zero out of a non-empty input is a
named failure in `logs/phase_failures.txt` rather than a silent empty set.

Not done, and deliberately not smuggled into that commit: repointing the consumers above. Each one is a change to what
that consumer means - a prober pointed at the collected file can request infrastructure we were not granted, and a
counter pointed at the in-scope file reports the filter's opinion as the run's output - so each is its own review, not a
find-and-replace. `scripts/url_source.py` exists so each change is one line and the choice is visible at the call site.
