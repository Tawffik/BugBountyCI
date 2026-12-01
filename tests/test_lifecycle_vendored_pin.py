import hashlib, json
from pathlib import Path

D = Path(__file__).resolve().parents[1] / "scripts" / "lifecycle"


def test_vendored_validator_matches_pin():
    pin = json.loads((D / "VENDORED_FROM.json").read_text())
    for rel, want in pin["sha256"].items():
        assert hashlib.sha256((D / rel).read_bytes()).hexdigest() == want, rel + " differs from the pinned upstream copy"
