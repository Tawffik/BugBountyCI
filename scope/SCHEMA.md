# Schemas the lanes write to

## scope/verdict_inputs.yaml (columns for `zt verdict`)
```yaml
programs:
  <program-id>:                       # same id as in authoritative_scope.yaml / published_scope.yaml
    payout:      "text, quoted from the program's own page, with the rewards-table date"
    standing:    "text: his standing and duplicate risk on this asset"
    adversarial: {verdict: pursue|park|dead, link: "https://evidence"}
    preflight:   pass|fail            # report has no placeholder, no secret, has a proof line
```
Missing or empty field => UNKNOWN => blocks GO. `dead` => KILL. Write only your own column. Never guess.

## scope/published_scope.yaml (what the program's own page says)
Fields per host: host, program, in_scope, source (URL), as_of (date read), rules_read, rules_source, rate_limit_rps (null = none published), automation (manual_only|allowed|unknown), accounts, rules[], note.
No source or no date => ignored. Allowed only when in_scope: true and rules_read: true. in_scope: false always denies.

## scope/verdict_inputs.yaml `global:` block
Facts that apply to every program, not a column. Keys: `hackerone_alias` (handle, email, source), `payment_setup` (status handled_by_owner_ruling, blocks_go false, source: owner Telegram message id 54720747, relayed by Main, text not seen by harness), `note`. Payment setup is never a GO input. The `payout` column is the program's reward ceiling.
