# Bug Bounty Hub → BugBountyCI integration notes

## Sources reviewed
- Bug Bounty Hub community tips (403 headers catalog, Katana vs Waymore, WAF parsing, Shodan dorks, cloud one-liners, AWS key greps)
- nomore403 / HackTricks 403 bypass methodology (baseline + bounded mutations)
- Medium: katana = present surface, waymore = historical surface

## Adopted (in code)
| Idea | Implementation | Why |
|------|----------------|-----|
| Katana ≠ Waymore | `tag_url_surface_lanes.py` + `urls/surface_*` | Operators prioritize forgotten historical paths |
| Cloud passive extract | `extract_cloud_hints_from_urls.py` | Hub one-liners without new active abuse |
| 403 method/case | `smart_403_engine` case-mix + PUT | High-signal subset; still endpoint-capped |
| AKIA in JS | Already in workflow JS secrets | Keep; no change required |
| Smart 403 bounded | Existing engine | Never bulk 5000 header fuzz |

## Explicitly NOT adopted (noise / policy)
| Idea | Reason |
|------|--------|
| 5000 header techniques bulk | CI cost, WAF bans, false 403→200 SPA |
| Blind Shodan org dorks in Actions | Needs paid API; scope risk |
| Unauthenticated metadata SSRF spray | Only via existing SSRF engine candidates |
| Treating WAF 403 as bypass success | Classifier + smart_403 FP rules |

## Superdrug lesson
Derived probes were mostly `WAF_CHALLENGE`. More techniques would not equal more CONTENT_SUPPORTED without origin/host selection quality.

## Wayback important extensions stage

`scripts/run_wayback_important_ext_probe.py`

1. Filter waymore/wayback/gau/historical lanes for high-value extensions (`.env`, `.sql`, `.map`, configs, keys, actuator, …)
2. Scope check
3. Live GET (budget 40–120)
4. Keep **200** and **404** only
5. Classify 200 bodies → `CONTENT_SUPPORTED` leads when structure matches
6. Outputs under `urls/wayback_important_*.txt` and `info_disclosure/wayback_important_ext_*`
