# Recon tool complementarity (Zero Track)

**Principle:** Fast discovery tools enumerate candidates; analysis tools run **only on that reduced set**.  
Do not replace Naabu with Nmap-all-ports, or waymore with unrestricted active crawl on every host.

**Contracts:** LEAD/inventory only · no auto-CONFIRMED · soft-fail · ERROR ≠ EMPTY · budget caps.

## Matrix — important recon stages

| Stage | Discover (fast / wide) | Analyze / complete (narrow) | Status in BugBountyCI |
| --- | --- | --- | --- |
| **Subdomains** | subfinder, assetfinder, chaos, crt, findomain | amass passive; **dnsx** resolve; dig fallback | **Merged** |
| **ASN / CIDR** | asnmap full inventory | **asn_priority_select** → naabu promote only | **Merged** (#99) |
| **Live hosts** | httpx probe | fingerprint, ranking, critical seeds, QG live | **Merged** |
| **Ports** | **naabu** open ports | httpx non-80/443; **nmap -sV** on open only | **Merged** (#105 + prior httpx) |
| **URLs** | wayback, gau, waymore, katana, gospider… | merge → **priority filter** → archive/PI/fuzz feeds | **Merged** (#98, **#104** tighten) |
| **JS** | collect JS URLs/files | LinkFinder, cariddi, gitleaks, trufflehog, mantra | **Merged** |
| **Info disclosure** | path matrix + priority URLs | body classify; archive→live probe; Desk | **Merged** (matrix; target-hard limits) |
| **GitHub / dork** | code search registry | filter + SMART_DORK_BOARD; provider status | **Merged**; **ops:** token code-search |
| **Cloud** | keyword/host clues | read-only probe; never 403=open | **Merged** |
| **API** | JS/katana/openapi clues | arjun/PI after fuzz order | **Partial / ordered** |
| **Fuzz** | ffuf/smart on hostname targets | baseline diff, operator_summary | **Merged** (Wolf often unavailable) |

## Pattern checklist (when adding tools)

1. What surface does tool A produce? (file path)
2. What does tool B need as input? (subset + cap)
3. Where is soft-fail + phase status written?
4. Does EMPTY mean clean or tool failure?
5. Does output feed the **next** stage without becoming Hunter CONFIRMED?

## Candidates not yet first-class (research only)

| Idea | Why useful | Risk if done wrong |
| --- | --- | --- |
| **dnsx → tlsx** on new IPs | Cert SANs expand hosts without full brute | Noise + scope drift |
| **naabu services → httpx -td** only on interesting ports | Tech without full live re-probe | Time budget |
| **priority_high → katana** only | Active crawl where signal exists | Scope/WAF |
| **GitHub LEAD → secrets review only** | Already directionally true | Auto-validate secrets |
| **CDN edge vs origin** (already cloud origin steps) | Bypass research | False “bypass CONFIRMED” |

## References in-repo

- `scripts/port_scan.sh` + `scripts/port_service_enrich.py`
- `scripts/url_priority_filter.py` + `scripts/asn_priority_select.py`
- `scripts/run_github_exposure_slice.py` + `scripts/run_dorking_optional.py`
- Notion: Fix Control Center; Passive Intelligence Blueprint; GitHub Dorking Manual
