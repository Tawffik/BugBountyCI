# Stage evidence, 2026-12-17: which stages have a test, which have only a gate

Asked of every stage in `docs/STAGE_IO_CONTRACT.json`: would anything go red if this stage stopped producing what it
declares? Four answers, strongest first: a test names it (`asserted`), a fault-injection case pins its gate
(`fault-pinned`), the step or the script it calls requires its output to be present (`gate-only`), or nothing does
(`no-gate`).

**The counts:** 5 asserted, 5 fault-pinned, 71 gate-only, 9 no-gate, out of 90 stages. The JSON beside this file is
the machine-readable form; `scripts/stage_evidence.py --check` exits non-zero if a stage declares an output that its
own step never names (currently 0).

**This number was wrong twice before it was right, and both corrections are the point of the exercise.**

1. The first pass looked for three gate calls (`phase_require_file`, `phase_require_statement`, `require_tools`) and
   read only the step body. It reported 63 gate-only and 17 no-gate, and 8 stages whose declared outputs their step
   never names. `s_vulnerable_components` was one of the 8: it ends with `phase_require`, a fourth spelling.
2. The second pass added `phase_require(`, `phase_statement(`, `write_phase_status` and
   `write_phase_not_applicable`, and followed `scripts/*.sh` and `scripts/*.py` references inside a step body.
   `s_pipeline_health_report` is `run: bash scripts/pipeline_health_report.sh`, and that script ends with
   `phase_require_file ... meta/pipeline_health.md`. The 8 "declared but unnamed" stages went to 0.

So the honest statement is: no stage declares an output that nothing names, and 80 of 90 stages have no test that
would fail if their contents were wrong. A gate says the file is there. It does not say what is in it.

**The nine `no-gate` stages** are the infrastructure steps with no declared outputs: checkout, the two toolchain
setups, the tool cache, snapshot save and restore, the artifact upload, the phase failure gate, and the refusal
record. The refusal record is the exception worth naming: it writes `scope-verdict.json` and `REFUSED.md` and declares
nothing in the contract, which is why defect 21 below was invisible to this instrument.

# Stage evidence, 2026-12-17

90 stages in `docs/STAGE_IO_CONTRACT.json`. Instrument: `scripts/stage_evidence.py`, which reads the
contract for the ids and declared outputs, the workflow for the gate calls inside each step, `tests/`
for a test that names the stage, and `tests/fault_transcripts/` for a fault case that pins it.

| evidence | stages |
| --- | --- |
| asserted | 5 |
| fault-pinned | 5 |
| gate-only | 71 |
| no-gate | 9 |

A gate is a claim that a file is present. It is not a claim that its contents are right, which is
why it is counted apart from a test and never added to it.

## Stages with no test

| stage | evidence | gate | declared outputs |
| --- | --- | --- | --- |
| `s_checkout_repository` | no-gate | no | none |
| `toolchain_check` | gate-only | yes | `meta/toolchain.json` |
| `s_setup_go` | no-gate | no | none |
| `s_setup_python` | no-gate | no | none |
| `s_environment_validation` | gate-only | yes | none |
| `s_setup_tor_proxy_optional_fallback_direct` | gate-only | yes | none |
| `s_install_system_dependencies` | gate-only | yes | none |
| `s_target_health_check` | gate-only | yes | none |
| `tool_cache` | no-gate | no | none |
| `s_install_go_tools` | gate-only | yes | none |
| `s_install_python_packages` | gate-only | yes | none |
| `s_verify_tools` | fault-pinned | yes | none |
| `s_check_for_newer_tool_versions` | gate-only | yes | `meta/tool_versions.md` |
| `s_create_results_directory` | gate-only | yes | `live/live.json`, `live/live.txt`, `live/ports.txt` (+18) |
| `snapshot_restore` | no-gate | no | none |
| `s_asn_cidr_discovery` | gate-only | yes | `meta/asn_skipped_reason.txt`, `meta/asn_source.txt`, `subdomains/asn_cidrs.txt` (+1) |
| `s_subdomain_takeover_check` | gate-only | yes | `nuclei/takeover.jsonl` |
| `s_scope_membership_re_check_point_of_use` | gate-only | yes | `subdomains/all_subs.txt`, `subdomains/resolved.txt` |
| `s_live_host_probing_fingerprinting` | gate-only | yes | `live/live.json`, `live/live.txt`, `live/live_direct.json` (+7) |
| `s_quality_gate_live_surface` | fault-pinned | yes | none |
| `s_waf_bypass_recon_header_rotation` | gate-only | yes | `waf_bypass/bypass_results.txt`, `waf_bypass/path_bypass.txt`, `waf_bypass/waf_fingerprint.txt` |
| `s_port_scanning` | gate-only | yes | `live/critical_seeds.txt`, `live/expensive_targets.txt`, `live/hostname_targets.txt` (+14) |
| `s_absorb_tls_san_hosts_same_run` | gate-only | yes | `meta/tls_absorb_summary.json` |
| `s_url_collection` | fault-pinned | yes | `meta/archive_cdx_diag.txt`, `meta/gau_run.json`, `meta/html_extract_status.txt` (+21) |
| `s_quality_gate_url_surface` | gate-only | yes | none |
| `s_url_surface_lanes_present_katana_vs_hist` | gate-only | yes | `meta/url_surface_lanes.json`, `urls/surface_historical_interesting.txt`, `urls/surface_historical_only.txt` (+1) |
| `s_wayback_important_extensions_live_200_40` | gate-only | yes | `info_disclosure/wayback_important_ext_summary.json`, `meta/wayback_important_ext.json`, `urls/wayback_important_200.txt` (+4) |
| `s_archive_sensitive_probe_early_tips_mile` | gate-only | yes | `info_disclosure/archive_sensitive_summary.json`, `live/blocked_surface.txt`, `info_disclosure/archive_sensitive_probes.jsonl` |
| `s_javascript_analysis` | gate-only | yes | `js/api_endpoints.txt`, `js/files.txt`, `js/files_discovered.txt` (+8) |
| `s_graphql_operations_inventory` | gate-only | yes | none |
| `s_vulnerable_components` | gate-only | yes | `detection/vulnerable_components_summary.json`, `detection/vulnerable_components.jsonl` |
| `s_js_deep_extraction_linkfinder_mantra_car` | gate-only | yes | `js_deep/cariddi_findings.txt`, `js_deep/gitleaks_findings.json`, `js_deep/linkfinder_endpoints.txt` (+6) |
| `s_early_scanners_wafw00f_subzy_arjun_feed` | gate-only | yes | `targeted/arjun_params.txt`, `targeted/corsy_findings.txt`, `targeted/crlfuzz_findings.txt` (+3) |
| `s_information_disclosure_out_of_scope` | gate-only | yes | none |
| `s_information_disclosure_scan_git_backups` | gate-only | yes | `info_disclosure/backup_cdn_public_assets.txt`, `info_disclosure/backup_files.txt`, `info_disclosure/backup_first_party.txt` (+16) |
| `s_source_map_analysis` | gate-only | yes | `live/cloud_buckets.txt`, `meta/exposure_feed.json`, `source_maps/analysis/endpoints.txt` (+5) |
| `s_ai_infrastructure_reconnaissance_strix_m` | gate-only | yes | `ai_infra/admin_panels.txt`, `ai_infra/endpoints.json`, `ai_infra/endpoints_annotated.txt` (+5) |
| `s_extended_recon_github_vhosts_cloud_stora` | fault-pinned | yes | `js/github_recon.txt`, `js/github_recon_dropped.txt`, `js/github_recon_raw.txt` (+3) |
| `s_cloud_origin_discovery_cloudfail_cloakqu` | gate-only | yes | `cloud/cloakquest.txt`, `cloud/cloudfail.txt` |
| `s_direct_to_origin_ip_probe_signals_only_n` | gate-only | yes | `cloud/cloakquest.txt`, `cloud/cloudfail.txt`, `waf_bypass/origin_bypass.txt` |
| `s_ip_spoofing_header_bypass_optional_legac` | gate-only | yes | `ai_infra/admin_panels.txt`, `js/admin.txt`, `waf_bypass/ip_spoof_bypass.txt` |
| `s_api_discovery` | gate-only | yes | `js/admin.txt`, `js/graphql.txt`, `js/swagger.txt` (+1) |
| `s_content_discovery_fuzzing` | gate-only | yes | `fuzzing/discovered.txt`, `smart-fuzzing/fallback_status.json` |
| `s_parameter_intelligence` | gate-only | yes | `detection/parameter_intelligence.json`, `meta/parameters.jsonl` |
| `s_late_fed_scanners_dalfox_corsy_crlfuzz_a` | gate-only | yes | `targeted/arjun_params.txt`, `targeted/corsy_findings.txt`, `targeted/crlfuzz_findings.txt` (+1) |
| `s_priority_host_status_blocked_surface` | gate-only | yes | `live/blocked_surface.txt`, `live/blocked_surface_summary.json`, `live/priority_host_status_summary.json` (+2) |
| `s_access_control_intelligence_v1` | fault-pinned | yes | none |
| `s_smart_403_bypass_bounded_after_access_co` | gate-only | yes | `detection/smart_403_summary.json`, `detection/smart_403_findings.jsonl` |
| `s_open_redirect_intelligence_v1` | gate-only | yes | none |
| `s_mass_assignment` | gate-only | yes | `detection/mass_assignment.json` |
| `s_security_analysis` | gate-only | yes | `cors/vulnerable.txt`, `files/sensitive.txt` |
| `s_cms_fingerprint_wordpress` | gate-only | yes | `files/cms_findings.txt` |
| `s_screenshots` | gate-only | yes | `screenshots/index.csv` |
| `s_nuclei_vulnerability_scan` | gate-only | yes | `nuclei/findings.jsonl`, `nuclei/skipped.txt` |
| `s_nikto_scan` | gate-only | yes | `nuclei/nikto_findings.txt` |
| `s_oob_setup_interactsh` | gate-only | yes | none |
| `s_ai_agent_phase_1_target_intelligence` | gate-only | yes | `ai_agent/attack_plan.json`, `meta/ai_provider_used.txt` |
| `s_ai_agent_phase_2_payload_injection` | gate-only | yes | `ai_agent/injection_findings.json`, `ai_agent/injection_findings.txt`, `meta/injection_test_summary.txt` |
| `s_ai_agent_phase_3_xxe_check` | gate-only | yes | `ai_agent/xxe_findings.txt` |
| `s_ai_agent_phase_4_graphql_attacks` | gate-only | yes | `ai_agent/graphql_findings.txt` |
| `s_ai_agent_phase_5_idor_testing` | gate-only | yes | `ai_agent/idor_findings.txt` |
| `s_ssrf_intelligence_v1` | gate-only | yes | none |
| `s_metrics_baseline` | gate-only | yes | `detection/metrics.json` |
| `s_oob_check_interactsh` | gate-only | yes | `ai_agent/oob_findings.txt` |
| `s_ai_agent_phase_6_chain_analysis` | gate-only | yes | `ai_agent/chained_analysis.json` |
| `s_ai_final_security_report` | gate-only | yes | `ai/security_report.md` |
| `count_findings` | gate-only | yes | none |
| `s_diff_against_previous_scan` | gate-only | yes | `diff/diff.md`, `diff/new_nuclei.txt`, `meta/previous_run_counts.json` |
| `s_save_current_scan_snapshot` | gate-only | yes | `js/files.txt`, `js/secrets_high.txt`, `live/interesting.txt` (+5) |
| `s_save_snapshot_cache` | no-gate | no | none |
| `s_historical_404_url_pivot_offline_correla` | gate-only | yes | `info_disclosure/historical_pivot_summary.json` |
| `s_historical_pivot_bounded_validation_hunt` | gate-only | yes | `info_disclosure/historical_validation_summary.json` |
| `s_representation_differential_accept_html` | gate-only | yes | `info_disclosure/representation_summary.json` |
| `s_pipeline_health_report` | gate-only | yes | `meta/anchor_check.json`, `meta/pipeline_health.md` |
| `s_manual_follow_up_commands_credential_sql` | gate-only | yes | `manual_followup/commands.md` |
| `s_professional_report_export` | gate-only | yes | `report/final_report.html` |
| `s_integration_quality_check_q_bar` | gate-only | yes | `meta/integration_quality.json` |
| `s_redact_secret_shaped_values_before_artif` | gate-only | yes | none |
| `s_prune_heavy_paths_before_artifact_upload` | gate-only | yes | none |
| `artifact_preflight` | gate-only | yes | none |
| `s_export_agent_handoff` | gate-only | yes | `run-summary.json` |
| `s_refusal_record` | no-gate | no | none |
| `s_upload_results_artifact` | no-gate | no | none |
| `s_discord_notification` | gate-only | yes | none |
| `s_phase_failure_gate` | no-gate | no | none |
