# The three primitives, each against a vulnerable and a hardened twin

Instrument: `scripts/primitives/kit.py`, stdlib only, bound to 127.0.0.1 on an ephemeral port.
Every rig prints both request/response pairs; the hardened twin is the falsifier.

| primitive | vulnerable twin | hardened twin | discriminates |
| --- | --- | --- | --- |
| `second_identity` | alice's session read bob's invoice: 200 {"id": 2, "owner": "bob", "amount": 730} | same request: 403 not your object (own object still 200) | yes |
| `multipart_sender` | upload 201, fetch-back 200 image/svg+xml, marker present | upload 415, fetch-back 404 (nothing stored) | yes |
| `concurrent_sender` | 7 of 8 claims accepted | 1 of 8 claims accepted | yes |

3 of 3 rigs discriminate.
