# The three primitives, measured against a vulnerable and a hardened twin

Three primitives every lane named as missing: a second identity, a multipart sender, a concurrent sender. Each is a
rig with two builds - one vulnerable, one hardened - and the hardened twin is the falsifier. A probe that fires on
both measures itself; a probe that fires on neither measures nothing; a hardened twin that answers 404 because the
server is broken is not a falsified finding. All three failure modes fail the check.

Run: `python3 scripts/primitives/run_rigs.py --check` (exit 1 unless every rig discriminates).
Gated in CI by `tests/test_primitives_discriminate.py`, which also feeds the check a rig that lies.

**How this fits the deep-chain lane's live token broker.** This kit is local and lab-based on purpose: it proves the
differential logic and the falsifier shape, and it can be run in a clean checkout with no target. The broker supplies
real sessions on live programmes. The join is that an IDOR check takes its two sessions from either source, and the
live path has no hardened twin - so a live finding is only promoted when the same request with an unprivileged second
identity returns the object, and the lab rig is what says the check would have caught it if it were real. Nothing
here touches a programme; the broker lane owns that.


Instrument: `scripts/primitives/kit.py`, stdlib only, bound to 127.0.0.1 on an ephemeral port.
Every rig prints both request/response pairs; the hardened twin is the falsifier.

| primitive | vulnerable twin | hardened twin | discriminates |
| --- | --- | --- | --- |
| `second_identity` | alice's session read bob's invoice: 200 {"id": 2, "owner": "bob", "amount": 730} | same request: 403 not your object (own object still 200) | yes |
| `multipart_sender` | upload 201, fetch-back 200 image/svg+xml, marker present | upload 415, fetch-back 404 (nothing stored) | yes |
| `concurrent_sender` | 8 of 8 claims accepted | 1 of 8 claims accepted | yes |

3 of 3 rigs discriminate.
