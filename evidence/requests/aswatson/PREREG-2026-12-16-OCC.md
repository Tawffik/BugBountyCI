# Pre-registration: three OCC tests on api.marionnaud.fr, 2026-12-16

Written **before** the first request goes out, so the reading cannot drift to fit the response. Programme aswatson
(Intigriti, `app.intigriti.com/programs/aswatson/watsons/detail`), scope row `api.marionnaud.fr` under `*.marionnaud.fr`,
pacing 0.5 rps, attribution headers as recorded in `scope-data/approvals.yaml`:
`User-Agent: ... intigriti-0xtefasoliman` and `X-intigriti-Username: 0xtefasoliman`.

Surface: run 49745194096 found a SAP Commerce Cloud (Hybris) OCC API at `api.marionnaud.fr` — 136 endpoints, 469
parameters, e.g. `/api/v2/basesites?fields=baseSites(uid,name,...)`, `/api/v2/mfr/basestores/mfr?fields=deliveryCountries`,
`/api/v2/mfr/breadcrumbs?pageId=CGV_&code=I0623`.

One request at a time, each with a receipt under `evidence/requests/aswatson/`. Every test states what would close it.

---

## Test 1 — CORS on the OCC API (verifies the filed lead before it goes anywhere)

The run filed "CORS Signal on api.marionnaud.fr", medium confidence, unverified. A CORS *signal* is not a finding.

Requests, in this order:
1. `GET /api/v2/basesites?fields=baseSites(uid)` with `Origin: https://occ-probe.example.invalid`.
2. If (1) returns any `access-control-allow-origin`, `OPTIONS` the same URL with that `Origin`,
   `Access-Control-Request-Method: GET`.

**What would make it a finding:** `access-control-allow-origin` reflecting `https://occ-probe.example.invalid`
(the exact origin I chose) **together with** `access-control-allow-credentials: true`. Reflected origin plus
credentials lets any site read authenticated responses.

**What closes it, and I will say so in those words:** no `access-control-allow-origin` at all; or `*` without
credentials; or a fixed origin that is not mine; or reflection without credentials. Any of those and the lead is
closed as "no CORS finding" — the signal was a header, not an exposure.

---

## Test 2 — the store boundary on an object identifier

`/api/v2/{site}/...` names a store. The estate's own risk is a code from one brand answering under another.

Requests:
1. `GET /api/v2/mfr/breadcrumbs?pageId=CGV_&code=I0623&lang=fr_FR&curr=EUR` — a code the run observed on this site.
2. `GET /api/v2/iciparisxl/breadcrumbs?pageId=CGV_&code=I0623&lang=fr_FR&curr=EUR` — the same code against a **sister
   brand's site id** in the same group.
3. `GET /api/v2/mfr/breadcrumbs?pageId=CGV_&code=ZZZZNOTAREALCODE&lang=fr_FR&curr=EUR` — fabricated control.

**What would make it a finding:** request 2 returning content for the same code (a non-empty breadcrumb for a product
that belongs to another brand's catalogue), **while** request 3 returns the empty/404 control. That combination means
the site id does not scope the lookup.

**What closes it:** 2 returns 404/empty like 3 does, or 2 returns only a site-not-found error. Then the boundary holds
for this pair and the test is recorded as negative with its control.

---

## Test 3 — the OCC field selector

`fields=` is a query language over the response object graph. Over-exposure is a request that names fields the default
omits.

Requests, on one endpoint, same headers:
1. `GET /api/v2/basesites?fields=baseSites(uid)` — minimal selector, the baseline.
2. `GET /api/v2/basesites?fields=ALL` — everything the endpoint will give this caller.
3. `GET /api/v2/basesites?fields=baseSites(uid,name,stores(uid,currencies(isocode),languages(isocode)),url)` — a nested
   selector reaching into `stores`, which the baseline does not ask for.

**What would make it a finding:** request 2 or 3 returning a field the caller should not see — credentials, tokens,
internal hostnames, other tenants' data, personal data — and specifically **fields whose names suggest secrets**
(`*password*`, `*secret*`, `*token*`, `*apikey*`, `*internal*`). Extra *public* fields (names, URLs, currency codes) are
not a finding, however many there are: the default selector being narrow is the API working as designed.

**What closes it:** 2 and 3 return only public catalogue and configuration fields, with nothing secret-shaped, and no
error that leaks an internal path or stack. Then the selector is not over-exposing and the test is negative.

**Pre-registered limit:** I am not testing whether the fields exist in the schema — only what this unauthenticated
caller receives. An authenticated over-exposure would be a different test with an account, which this estate does not
have for this programme.
