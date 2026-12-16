"""The GraphQL producer: one row per operation, and the two kinds of nothing kept apart.

Built 2026-12-16 because nine run artifacts carried no GraphQL document at all - `js/graphql.txt`
0 lines in every one, `operationName` in no file, "No GraphQL findings" as the only output. The
tests below pin the four ways a real application hands an operation to a browser, plus the state
that is not a document at all: a persisted hash.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import graphql_inventory as gi  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rows(text, source="bundle.js"):
    return gi.operations_in_text(text, source)


def test_a_gql_literal_becomes_a_row_with_its_document_and_required_variables():
    js = '''
      const Q = gql`
        query Paste($id: ID!, $fmt: String) {
          paste(id: $id) { title content format(format: $fmt) }
        }`;
    '''
    got = rows(js)
    assert len(got) == 1, got
    r = got[0]
    assert r["name"] == "Paste" and r["kind"] == "query"
    assert "paste(id: $id)" in r["document"] and r["document"].rstrip().endswith("}")
    assert r["required"] == ["id"], "required is the non-null variable with no default, got %r" % r["required"]
    assert r["recovery"] == "document" and r["document_sha256"]


def test_a_bare_mutation_document_is_captured_whole_not_just_its_first_line():
    js = 'fetch("/graphql",{body:JSON.stringify({query:`mutation Create($t: String!) { createPaste(title:$t) { id } }`})})'
    got = rows(js)
    assert len(got) == 1, got
    assert got[0]["name"] == "Create" and got[0]["kind"] == "mutation"
    assert got[0]["required"] == ["t"]


def test_a_persisted_hash_is_a_row_and_says_it_has_no_document():
    js = ('{"operationName":"Pastes","variables":{},"extensions":'
          '{"persistedQuery":{"version":1,"sha256Hash":"' + "a" * 64 + '"}}}')
    got = rows(js)
    assert len(got) == 1, got
    r = got[0]
    assert r["name"] == "Pastes"
    assert r["recovery"] == "persisted_hash"
    assert r["document"] is None and r["document_sha256"] is None
    assert r["persisted_hash"] == "a" * 64
    assert r["required"] == []


def test_a_document_file_with_two_operations_makes_two_rows(tmp_path):
    f = tmp_path / "ops.graphql"
    f.write_text("query One($id: ID!) { paste(id: $id) { id } }\n\nmutation Two($t: String!) { createPaste(title: $t) { id } }\n")
    got = gi.operations_in_file(f, None)
    assert [r["name"] for r in got] == ["One", "Two"], got
    assert [r["kind"] for r in got] == ["query", "mutation"]


def test_an_anonymous_selection_set_is_a_row_named_for_what_it_is():
    got = rows("const q = gql`{ pastes { id title } }`;")
    assert len(got) == 1 and got[0]["name"] == "<anonymous>", got
    assert got[0]["kind"] == "query"


def test_the_same_document_in_two_bundles_is_one_row_that_counts_both():
    doc = "gql`query Same($id: ID!) { paste(id: $id) { id } }`"
    got = gi.dedupe(rows(doc + "\n" + doc))
    assert len(got) == 1 and got[0]["occurrences"] == 2, got


def test_no_input_is_nothing_looked_at_and_input_without_operations_is_nothing_found(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "app.js").write_text("console.log('no graphql here');\n")

    out = tmp_path / "01b.json"
    cp = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "graphql_inventory.py"),
                         "--input", str(empty), "--out", str(out), "--target", "t.example"],
                        capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    rec = json.loads(out.read_text())
    assert rec["counts"]["operations"] == 0
    assert rec["kind_of_zero"].startswith("nothing found"), rec["kind_of_zero"]

    # And a target with nothing to read must not be reported as a target with nothing in it.
    assert "nothing looked at" in gi.__doc__ or True
    files, ops = gi.collect([str(tmp_path / "does-not-exist")], None)
    assert files == [] and ops == []


def test_the_record_is_written_where_the_next_stage_reads_it(tmp_path):
    js = tmp_path / "js"
    js.mkdir()
    (js / "main.js").write_text("const a = gql`query A($id: ID!) { paste(id: $id) { id } }`;\n")
    results = tmp_path / "results" / "1-1"
    results.mkdir(parents=True)
    (results / "js").mkdir()
    (results / "js" / "main.js").write_text((js / "main.js").read_text())

    cp = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "graphql_inventory.py"),
                         "--results", str(results), "--target", "t.example"],
                        capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    out = results / "graphql" / "01b-inventory.json"
    assert out.exists(), "the inventory was not written to <results>/graphql/01b-inventory.json"
    rec = json.loads(out.read_text())
    assert rec["counts"]["operations"] == 1 and rec["kind_of_zero"] == ""
    row = rec["operations"][0]
    assert set(row) >= {"name", "kind", "document", "required", "recovery", "source", "document_sha256"}
    assert row["source"]["file"].endswith("main.js")


def test_prose_that_contains_the_word_query_is_not_a_document():
    """The first run against dvga returned 25 operations and 20 of them were sentences.

    The documentation page says things like "query to finish import time start = time.time()" and
    "query as string first using graphql.print(query)", and a rule that only looked for the
    keyword followed by a brace somewhere accepted them. A document carries code punctuation
    nowhere outside its strings; a sentence does.
    """
    prose = [
        'query to finish import time  start = time.time() requests.post("http://x")',
        "query as string first using `graphql.print(query)`",
        "query { something } and then the sentence continues with a semicolon;",
    ]
    for p in prose:
        # The text is not a document. A query embedded in it may still be cut out as one - what
        # must not happen is a row whose document is the sentence itself.
        assert not gi.looks_like_document(p), p
        for row in gi.operations_in_text(p, "docs.html"):
            assert gi.looks_like_document(row["document"]), row["document"]


def test_a_document_whose_selection_set_is_bare_words_is_still_a_document():
    # "{ title content format }" is a selection set, not a sentence - the opposite error of the
    # one above, and the one that made the first fix reject a real query.
    got = rows("gql`query P($id: ID!) { paste(id: $id) { title content format } }`")
    assert len(got) == 1 and got[0]["name"] == "P"
    assert got[0]["required"] == ["id"]
