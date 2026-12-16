# Hunt plan - https://partners-staging.doctolib.fr/rspack/create/

Class **ACCESS-CONTROL-RESPONSE-DIFFERENTIAL** (Access control: a response that changes with the shape of the request). Falsifier stated before the request, because a request without one is a guess with packets.

## The request

```http
GET https://partners-staging.doctolib.fr/rspack/create/
```

Variants to send, one at a time, each with its own control:

- the URL as the recon recorded it
- a trailing dot
- a fabricated sibling path
- the same path with no query

## The falsifier

Every variant returns the same status and the same body shape as the fabricated sibling path, and no response carries an object or field the requesting identity does not own. One variant that differs is not a finding by itself; it is the reason to send the next request.

## Evidence to capture before calling it measured

- status per variant
- body shape per variant (length, top-level keys)
- the field or object that differs
- the identity the request was made as

## Why this row and not another

- the analysis queue ranked it 1: HIGH_SIGNAL in the access-control preview
- the queue's reason: the recon's own shortlist ranked it HIGH_SIGNAL; a changed response is a signal, not a vulnerability; 3 variant(s) of the same endpoint were folded into this row
- citation: `detection/hunter_queue_preview.txt:9 (+3 variants: detection/hunter_queue_preview.txt:14, detection/hunter_queue_preview.txt:19, detection/hunter_queue_preview.txt:24)`

## The trace

- queue row 1 (detection/hunter_queue_preview.txt:9 (+3 variants: detection/hunter_queue_preview.txt:14, detection/hunter_queue_preview.txt:19, detection/hunter_queue_preview.txt:24))
- class ACCESS-CONTROL-RESPONSE-DIFFERENTIAL from methodology/_knowledge/classes/CARDS/IDOR-CROSS-TENANT-READ.md
- falsifier named before the first request

> The class map is **partial**: it holds 1 class(es) written to fix this interface. A row whose class is not in the map is refused rather than hunted on instinct, which is the whole point of the map.
