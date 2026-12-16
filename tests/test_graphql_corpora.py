"""Two real corpora, both re-read on every run, and both numbers printed in the same line.

Written 2026-12-16 on main's instruction: when the acceptance rule changes, a loosening that helps
one corpus and hurts the other has to be visible in one line rather than discovered a day later.
Each corpus is stored as the documents it actually served or shipped, with the number measured
against the corpus itself - dvga's 22 documented defects, spotify-showcase's 89 gql literals
counted by grep - so a rule change is judged against the corpus, not against the last run.

The negatives are the sentences that the first two versions of this extractor accepted. They are
here because the grammar has to reject them for a reason: prose cannot tokenize into GraphQL.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIX = REPO / "tests" / "fixtures" / "graphql_corpora"
sys.path.insert(0, str(REPO / "scripts"))

import graphql_inventory as gi  # noqa: E402
import graphql_parse as gp  # noqa: E402


def corpus(name: str):
    return [json.loads(l) for l in (FIX / f"{name}.jsonl").read_text().splitlines() if l.strip()]


def expected():
    return json.loads((FIX / "expected.json").read_text())


def test_both_corpora_are_still_read_and_both_numbers_are_printed(capsys):
    exp = expected()
    lines = []
    for name in ("dvga", "spotify_showcase"):
        rows = corpus(name)
        accepted = [r for r in rows if gp.is_document(r["document"])]
        lines.append("%s: %d of %d documents accepted (expected %d)"
                     % (name, len(accepted), len(rows), exp[name]["documents"]))
        assert len(rows) == exp[name]["documents"], (
            "the %s fixture holds %d documents, expected.json says %d - re-measure the corpus"
            % (name, len(rows), exp[name]["documents"]))
        assert len(accepted) == len(rows), "the grammar rejected %d %s document(s): %r" % (
            len(rows) - len(accepted), name,
            [r["name"] for r in rows if not gp.is_document(r["document"])][:5])
    print(" | ".join(lines))


def test_the_corpus_documents_are_extracted_again_from_their_own_text():
    # Not just "the grammar accepts them": the extractor, given the text a bundle or page carried,
    # must still cut the same rows out. Six spotify-showcase literals carry a query and a fragment
    # in one document, so the corpus holds 89 documents and 95 definitions, and expected.json
    # records both - a change to the candidate-cutting regexes shows up as a moved total.
    exp = expected()
    for name in ("dvga", "spotify_showcase"):
        rows = corpus(name)
        found = sum(len(gi.operations_in_text(r["document"], "corpus.txt")) for r in rows)
        assert found == exp[name]["definitions"], (
            "%s: re-extraction found %d rows, expected.json records %d definitions"
            % (name, found, exp[name]["definitions"]))
        assert all(gi.operations_in_text(r["document"], "corpus.txt") for r in rows), (
            "%s: a corpus document produced no row" % name)


def test_prose_is_rejected_because_it_cannot_be_a_document():
    for neg in [json.loads(l) for l in (FIX / "negatives.jsonl").read_text().splitlines() if l.strip()]:
        text = neg["text"]
        assert not gp.is_document(text), "accepted %r (%s)" % (text, neg["why"])
        # The text as a whole is not a document, and that is the rule that matters. A query
        # sitting inside prose or markup is still a query and is cut out as one - that is how a
        # served documentation page is read, and dvga's 24 documents came from exactly that. What
        # must never happen is a row whose document is the sentence.
        for row in gi.operations_in_text(text, "x"):
            assert gp.is_document(row["document"]), (
                "emitted a row whose document is not a document: %r" % row["document"])


def test_a_document_with_aliases_directives_and_inline_fragments_is_a_document():
    doc = ("query Q($first: Int = 10) { a: pastes(first: $first) @include(if: true) "
           "{ id ...F ... on Paste { title } } } fragment F on Paste { content }")
    assert gp.is_document(doc)
    kinds = [d.kind for d in gp.parse_document(doc)]
    assert kinds == ["query", "fragment"], kinds
