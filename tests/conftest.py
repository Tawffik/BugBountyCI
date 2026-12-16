"""The suite runs offline.

`recon_stage` queries certificate transparency as part of discovery, which is right for a run and wrong for a test: a
test that reaches the network fails when the network is slow and passes when it is not, which is a flaky test wearing a
green tick. The stage honours BBCI_NO_CRTSH, and this turns it on for the whole session. The behaviour of the query
itself is tested directly, with an injected fetcher, in tests/test_recon_discovery_reaches_the_run.py.
"""
import os

os.environ.setdefault("BBCI_NO_CRTSH", "1")
