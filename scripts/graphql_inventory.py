#!/usr/bin/env python3
"""One row per GraphQL operation the target serves, with the document attached.

Why this exists (2026-12-16): across nine run artifacts, `js/graphql.txt` was 0 lines in every
one, no file contained `operationName`, and the only GraphQL output anywhere was the sentence
"No GraphQL findings". So the estate had never captured a single GraphQL document, and an
application that is one path and many operations - which is most GraphQL applications - was
invisible to it end to end. A parameter scanner looking for `?x=` on a POST /graphql body finds
nothing because there is nothing of that shape to find.

This stage reads what the target actually serves - JS bundles, `.graphql`/`.gql` files, and any
HTML the crawl kept - and pulls out:

  * tagged template literals: gql`...`, graphql`...`, and the same tags written with a comment
    or a namespace in front (Apollo's `gql`, Relay's `graphql`);
  * bare documents: `query Name(...) {`, `mutation Name(...) {`, `subscription Name {` with the
    braces matched, so the whole document is captured and not just the first line;
  * persisted queries: a `persistedQuery.sha256Hash` beside an `operationName`. The document is
    not in the bundle by design, so the row carries the hash, `document: null`, and
    `recovery: "persisted_hash"`. A hash we cannot resolve is a different fact from a document
    we never looked for, and the row says which one it is;
  * whole-file documents from `.graphql`/`.gql` sources, split on operation keywords so a file
    with three operations produces three rows.

`required` is read from the document, not guessed: it is the operation's variables that are
non-null (`Type!`) and carry no default value. Those are the arguments a caller must send, and
they are the ones a prober has to fill.

An empty inventory distinguishes the two kinds of nothing. If there were no input files the
record says `nothing looked at`; if there were files and no operation came out of them it says
`nothing found`. A stage that cannot tell those apart reports the second as the first, which is
how "GraphQL: 0 findings" was read as a fact about the target for a whole day.

What it cannot find, measured on dvga (2026-12-16, served on 127.0.0.1:5013)
---------------------------------------------------------------------------
15 operations against the 22 the app documents, every one of them recovered from the served
documentation HTML, and 0 from the three JS bundles it serves (jquery, bootstrap, graphql.js),
because dvga ships no gql template literals. 0 persisted-hash-only rows: dvga does not use them.

That is a fact about this target and a limit of this instrument: it finds the documents a target
chooses to publish, in client code or in served pages. An application that builds its queries
server-side, or sends only persisted hashes, will read as nothing found here - which is the right
answer to "what did the bundles expose" and the wrong answer to "does this app have operations".
The record's `kind_of_zero` says which of those two it is, so the reader is not left to guess.

Usage
-----
    python3 scripts/graphql_inventory.py --results results/123-4 --target dvga.example
    python3 scripts/graphql_inventory.py --input a.js --input b.graphql --out /tmp/01b.json

Writes `01b-inventory.json` (default `<results>/graphql/01b-inventory.json`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import graphql_parse  # noqa: E402  (the grammar, beside this file)

# What counts as an input: the bundles a target serves, plus any document file it serves whole.
SUFFIXES = (".js", ".mjs", ".jsx", ".ts", ".tsx", ".graphql", ".gql", ".html", ".htm")
DOC_SUFFIXES = (".graphql", ".gql")

TAGGED = re.compile(r"(?:\b|\.)(gql|graphql)\s*`((?:[^`\\]|\\.)*)`", re.S)
OP_START = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?", re.S)
# A fragment is a document too. Measured on the apollographql/spotify-showcase client source
# (2026-12-16): 89 gql literals, of which 44 were fragments and 45 were operations. An extractor
# that only counted operations read 24 of 89 and called the rest nothing.
FRAGMENT = re.compile(r"\bfragment\s+([A-Za-z_][A-Za-z0-9_]*)\s+on\s+[A-Za-z_][A-Za-z0-9_]*", re.S)
VAR_DEF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?\s*:\s*(\[[^\]]*\]|[A-Za-z_][A-Za-z0-9_!\[\]]*)")
# Persisted queries: the hash and the name are found separately and then paired by proximity,
# because the two keys sit inside a JSON object whose other keys (variables, extensions) carry
# braces of their own, and a regex that tries to walk that object breaks on the first `{}`.
HASH = re.compile(r'"sha256Hash"\s*:\s*"([0-9a-fA-F]{16,64})"')
OPNAME = re.compile(r'"operationName"\s*:\s*"([A-Za-z_][A-Za-z0-9_]*)"')
GRAPHQL_PATH = re.compile(r"/graphql\b", re.I)

# A document is not prose that happens to contain the word "query". The first run of this
# extractor against dvga found 25 "operations", and 20 of them were sentences from the app's
# documentation pages ("query as string first using ..."), because the operation keyword appears
# in ordinary English. These three tests are what separates a document from a sentence: no HTML,
# a field selection, and no run of three bare words.
HTMLISH = re.compile(r"<[A-Za-z/]|&lt;|&gt;|&amp;|&#\d+;")
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*[{(]")
# A selection set is bare words as well ("{ title content format }"), so "three words in a row" is
# not the test. What a document never carries outside a string is code punctuation: backticks,
# semicolons, assignment, arrows, `var`, and dotted property access. The dvga prose rows this
# catches are the ones the first two rounds let through ("query to finish import time start =
# time.time() ...", "query as string first using `graphql.print(query)`").
# `=` is deliberately not junk: a variable default ("$limit: Int = 10") is real GraphQL, and
# rejecting it cost 21 of the 45 operations in the spotify-showcase source.
# A fragment spread is "...Name" - three dots and a word - and a dotted property access is one dot
# and a word. The first rule did not tell them apart and rejected 17 of the 26 queries in the
# spotify-showcase source, every one of them because it spread a fragment.
JUNK = re.compile(r"[`;]|//|=>|\bvar\b|\bfunction\b|\breturn\b|(?<!\.)\.(?!\.)\w")


def looks_like_document(doc: str) -> bool:
    """A candidate is a document when the grammar says so, not when a blacklist stays quiet.

    Two corpora disagreed about the blacklist (2026-12-16): the sentences on dvga's documentation
    page satisfied it and a fragment spread in spotify-showcase did not. Prose now fails because it
    cannot tokenize into GraphQL, which is a reason rather than an exception.
    """
    return bool(doc) and graphql_parse.is_document(doc)


def _group(text: str, open_at: int) -> int:
    """Index just past the bracketed group that starts at `open_at` (any of { ( [), or -1."""
    closers = {"{": "}", "(": ")", "[": "]"}
    stack: list = []
    i = open_at
    in_str = None
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == in_str:
                in_str = None
        elif c in ('"', "'"):
            in_str = c
        elif c in closers:
            stack.append(closers[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return -1


def _braces(text: str, open_at: int) -> int:
    """Index just past the brace group that starts at `open_at`, or -1 if it never closes."""
    depth = 0
    i = open_at
    in_str = None
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == in_str:
                in_str = None
        elif c in ('"', "'"):
            in_str = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _required_vars(document: str) -> list:
    """Variables a caller must send: non-null type, no default."""
    out = []
    for name, typ in VAR_DEF.findall(document):
        if not typ.strip().endswith("!"):
            continue
        default = re.search(r"\$\{?%s\}?\s*:\s*[^,)$]+=\s*[^,)$]+" % re.escape(name), document)
        if default:
            continue
        if name not in out:
            out.append(name)
    return out


def _row(document: str, name: str | None, kind: str | None, source: str, line: int,
         recovery: str = "document", query_hash: str | None = None) -> dict:
    document = document.strip()
    head = OP_START.search(document) if document else None
    frag = FRAGMENT.search(document) if document else None
    if frag and not kind:
        kind = "fragment"
        name = name or frag.group(1)
    if head:
        kind = kind or head.group(1)
        name = name or head.group(2)
    if not kind:
        kind = "query" if document.lstrip().startswith("{") else "unknown"
    if not name:
        name = "<anonymous>"
    return {
        "name": name,
        "kind": kind,
        "document": document or None,
        "required": _required_vars(document) if document else [],
        "recovery": recovery,
        "persisted_hash": query_hash,
        "source": {"file": source, "line": line},
        "document_sha256": hashlib.sha256(document.encode()).hexdigest() if document else None,
    }


def operations_in_text(text: str, source: str) -> list:
    """Every operation this one file carries, as rows. Duplicates are the caller's problem."""
    rows: list = []
    taken: list = []          # (start, end) spans already accounted for

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and b > s for s, e in taken)

    for m in TAGGED.finditer(text):
        body = m.group(2)
        if (not OP_START.search(body) and not FRAGMENT.search(body)
                and not body.lstrip().startswith("{")):
            continue
        if not looks_like_document(body):
            continue
        start, end = m.start(2), m.end(2)
        taken.append((start, end))
        rows.append(_row(body, None, None, source, text.count("\n", 0, start) + 1))

    for m in FRAGMENT.finditer(text):
        start = m.start()
        brace = text.find("{", m.end())
        if brace == -1 or overlaps(start, brace):
            continue
        end = _braces(text, brace)
        if end == -1 or overlaps(start, end):
            continue
        taken.append((start, end))
        rows.append(_row(text[start:end], m.group(1), "fragment", source,
                         text.count("\n", 0, start) + 1))

    for m in OP_START.finditer(text):
        start = m.start()
        # Strict head: keyword, optional name, optional variable definitions, then the selection
        # set. Prose such as "query as string first using ... {" satisfies a loose "keyword then
        # somewhere a brace" rule, and two of the first 17 rows this extractor produced on dvga
        # were exactly that.
        pos = m.end()
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1
        if pos < len(text) and text[pos] in "([":
            close = _group(text, pos)
            if close == -1:
                continue
            pos = close
            while pos < len(text) and text[pos] in " \t\r\n":
                pos += 1
        if pos >= len(text) or text[pos] != "{":
            continue
        brace = pos
        if overlaps(start, brace):
            continue
        end = _braces(text, brace)
        if end == -1:
            continue
        if overlaps(start, end):
            continue
        if not looks_like_document(text[start:end]):
            continue
        taken.append((start, end))
        rows.append(_row(text[start:end], m.group(2), m.group(1), source,
                         text.count("\n", 0, start) + 1))

    names = [(m.start(), m.group(1)) for m in OPNAME.finditer(text)]
    for m in HASH.finditer(text):
        h, at = m.group(1), m.start()
        near = min(names, key=lambda n: abs(n[0] - at), default=None)
        name = near[1] if near and abs(near[0] - at) <= 800 else None
        rows.append(_row("", name, None, source, text.count("\n", 0, at) + 1,
                         recovery="persisted_hash", query_hash=h))
    return rows


def operations_in_file(path: Path, root: Path | None) -> list:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    label = str(path.relative_to(root)) if root and str(path).startswith(str(root)) else path.name
    rows = operations_in_text(text, label)
    if path.suffix.lower() in DOC_SUFFIXES and not rows:
        # A document file whose whole body is one anonymous operation, e.g. a bare selection set.
        body = text.strip()
        if body.startswith("{"):
            rows.append(_row(body, None, "query", label, 1))
    return rows


def collect(inputs: list, root: Path | None) -> tuple:
    files = []
    for p in inputs:
        p = Path(p)
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in SUFFIXES))
        elif p.is_file():
            files.append(p)
    rows: list = []
    for f in files:
        rows.extend(operations_in_file(f, root))
    return files, rows


def dedupe(rows: list) -> tuple:
    """One row per (name, document) - or per (name, hash) when the document is not recoverable.

    A duplicate is counted, not dropped: how many bundles carry the same document is a fact about
    the target, and a name appearing with two different documents is a fact about the name.
    """
    seen: dict = {}
    order: list = []
    for r in rows:
        key = (r["name"], r["document_sha256"] or r["persisted_hash"] or "")
        if key in seen:
            seen[key]["occurrences"] += 1
            continue
        r["occurrences"] = 1
        seen[key] = r
        order.append(key)
    return [seen[k] for k in order]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", help="results/<TIMESTAMP> directory to read")
    ap.add_argument("--input", action="append", default=[], help="file or directory to read")
    ap.add_argument("--out", help="output path (default <results>/graphql/01b-inventory.json)")
    ap.add_argument("--target", default="")
    args = ap.parse_args()

    inputs = list(args.input)
    root = None
    if args.results:
        rd = Path(args.results)
        root = rd
        for sub in ("js", "files", "urls", "js_deep", "source_maps"):
            if (rd / sub).exists():
                inputs.append(str(rd / sub))
        inputs.extend(str(p) for p in rd.rglob("*.graphql"))
        inputs.extend(str(p) for p in rd.rglob("*.gql"))
    if not inputs:
        print("graphql_inventory: no input given and no results tree to read", file=sys.stderr)
        return 2

    files, rows = collect(inputs, root)
    operations = dedupe(rows)
    recovered = sum(1 for r in operations if r["recovery"] == "document")
    hashed_only = sum(1 for r in operations if r["recovery"] == "persisted_hash")

    if not files:
        kind_of_zero = "nothing looked at: no JS bundle, document file or HTML was in the input"
    elif not operations:
        kind_of_zero = ("nothing found: %d file(s) read, none carried an operation document, "
                        "an operation name beside a document, or a persisted hash" % len(files))
    else:
        kind_of_zero = ""

    record = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "scripts/graphql_inventory.py",
        "target": args.target,
        "inputs": {"files_read": len(files), "sample": [str(f) for f in files[:20]]},
        "counts": {
            "operations": len(operations),
            "with_document": recovered,
            "persisted_hash_only": hashed_only,
            "duplicate_rows_collapsed": len(rows) - len(operations),
        },
        "kind_of_zero": kind_of_zero,
        "operations": operations,
    }
    out = Path(args.out) if args.out else Path(args.results) / "graphql" / "01b-inventory.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print("graphql_inventory: %d operation(s) from %d file(s) - %d with a document, %d persisted "
          "hash only%s -> %s" % (len(operations), len(files), recovered, hashed_only,
                                 ("" if not kind_of_zero else " [%s]" % kind_of_zero), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
