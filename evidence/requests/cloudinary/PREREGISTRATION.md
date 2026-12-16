# Pre-registered before the delivery-host request, 2026-12-16

Written before the response was read, so the reading cannot drift to fit it. The request: one unauthenticated GET on
the row-1 asset of the cloudinary queue, `triage/exposure_queue.json#items[0]`, on the delivery host
`res.cloudinary.com`.

## What would make it a finding

The URL serves bytes to an unauthenticated GET **and the bytes are not meant to be public**. Concretely: the body is a
backup archive, a configuration file, a database dump, a CSV or spreadsheet carrying records, or a document with other
people's data in it. The deciding fact is what the bytes are, not that they came back.

## What would not

- The URL serves a file and the file is the product working: an image, a font, a stylesheet, a video, a public PDF
  brochure. Public delivery is what a CDN is for.
- The URL 404s, 401s, 403s, or redirects to a signed URL. Then nothing was served and the block closes.
- The URL serves an HTML error or landing page. Then nothing was served either.
- The URL serves bytes whose type cannot be established. Unidentified is not a finding; it is a reason to look once
  more with a head request, not to open it.

## The stop condition

If the response is a file that looks like it holds other people's data - an archive, a dump, a spreadsheet, a document
with records in it - nothing further is fetched. No second URL, no listing, no range requests. Main decides what
happens next, because at that point the programme's rules and the owner's name are involved and that is not the
stage's call.

## What is measured either way

The status, the headers verbatim, the byte count, the sha256 and the first bytes' file signature go into the receipt
under this directory, whichever way it goes. A boring answer is a measurement and closes the question for the other
295 rows of the same kind.
