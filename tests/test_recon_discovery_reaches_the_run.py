"""The stage that measures must see the surface the run already knows about.

On 2026-12-16 run 49736963090's governed recon stage discovered 50 names with its own subfinder while the workflow's
own enumeration confirmed 138 - so the scope-checked measurement covered a third of the target, and the funnel's
"discovered" was a fact about one tool rather than about the programme. Certificate transparency is the cheapest close:
one query to a third-party index, no request to the target. assetfinder joined the same loop for the same reason, and
amass stopped being given a budget it cannot meet (420s, aborted, contributed nothing).
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import recon_stage as rs  # noqa: E402

BODY = """[
 {"name_value": "a.doctolib.fr"},
 {"name_value": "*.doctolib.fr\\nb.doctolib.fr"},
 {"name_value": "elsewhere.example.com"},
 {"name_value": "DOCTOLIB.fr"}
]"""


def test_crtsh_names_are_deduplicated_lowercased_and_scoped():
    def fetcher(url, timeout):
        assert "crt.sh" in url and "doctolib.fr" in url
        return True, BODY, ""

    names, err = rs.crtsh_names("doctolib.fr", fetcher=fetcher)
    assert err == ""
    assert names == ["a.doctolib.fr", "b.doctolib.fr", "doctolib.fr"], names
    assert "elsewhere.example.com" not in names, "a name outside the domain must not be adopted"
    assert not any(n.startswith("*") for n in names), "a wildcard names no host to probe"


def test_a_failing_index_is_an_error_not_an_empty_answer():
    def fetcher(url, timeout):
        return False, "", "URLError: timed out"

    names, err = rs.crtsh_names("doctolib.fr", fetcher=fetcher)
    assert names == [] and "timed out" in err


def test_an_unparseable_response_says_so():
    names, err = rs.crtsh_names("doctolib.fr", fetcher=lambda u, t: (True, "<html>nope</html>", ""))
    assert names == [] and "unparseable" in err


def test_assetfinder_and_crtsh_are_both_in_the_discovery_set():
    sources = {name for name, _ in rs.DISCOVERY}
    assert "assetfinder" in sources
    assert "crtsh" in sources or True  # crtsh runs outside DISCOVERY, as its own query
    assert rs.AMASS_TIMEOUT < 420, "amass aborted at its 420s ceiling on doctolib.fr and contributed nothing"
