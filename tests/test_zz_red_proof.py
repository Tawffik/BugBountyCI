"""Deliberate red for one run: proves a failure names itself in the annotations."""


def test_red_proof_names_itself():
    assert "the gate fails loudly" == "the gate fails silently", "red proof: the reporter must name this test"
