# The reconciliation: five queues, and what the recon had already refused

Run 2026-12-16 after the analysis stage was found ranking first a row the disclosure desk had marked OUT OF SCOPE.
Each queue was rebuilt with `scripts/analyse_recon.py` and compared against the run that preceded the fix.

| programme | rows | actionable before | actionable after | OUT OF SCOPE | observed only | NOT MEASURED | changed |
|---|---|---|---|---|---|---|---|
| aiven | 4967 | 4967 | 4964 | 3 | 0 | 0 | 3 |
| ably | 152 | 152 | 137 | 15 | 0 | 0 | 15 |
| swisscom | 148 | 148 | 148 | 0 | 0 | 0 | 0 |
| doctolib | 450 | 448 | 443 | 5 | 0 | 2 | 5 |
| cloudinary | 296 | 296 | 260 | 22 | 14 | 0 | 36 |

**59 rows changed disposition across 4 of the five queues.**

## What the numbers say, including where they contradict the expectation

- **cloudinary was the worst and the only queue where both defects fired**: 22 rows the disclosure desk had refused,
  and 14 `[BACKUP]`-tagged delivery URLs scoring as disclosure candidates. Measured on one of them, that shape served
  a public Google font to an unauthenticated GET, so the tag is decoration.
- **ably had 15 refused rows** out of 152, a tenth of the queue.
- **doctolib had 5** out of 450, plus the 2 instruments that failed and are carried as NOT MEASURED.
- **aiven, the 4,967-row queue, had 3.** The expectation was that if the defect was in aiven its ranking would be
  fiction; it is not. Three out of 4,967 is a rounding error, and saying so matters as much as finding the ones that
  were wrong - a reconciliation that reported a catastrophe everywhere would be its own kind of decoration.
- **swisscom had none.** Its 148 rows are endpoint inventory and nothing in it had been refused.

## The rule the stage now enforces

**The recon's refusals are carried, not overridden.** A row the disclosure desk marked OUT OF SCOPE is carried as OUT
OF SCOPE with score 0 and the desk's own sentence as its reason, and it ranks last. A `[BACKUP]`-tagged URL on a
delivery host is carried as observed-only with score 5, because that shape was measured and it was a font.
