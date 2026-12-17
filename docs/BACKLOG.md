# Backlog - work named, not scheduled

Items here are real and are deliberately not in anyone's current pass. Each one carries the sentence that stops the
argument from being re-derived: what it would buy, and why it is not a precondition for what it is often mistaken for.

## Migrate the recon layer onto `scripts/fence_http.py`

**Not a precondition for a model call.** It would buy taint tracking for reads the katana/httpx/nuclei/dalfox binaries
do, and it would not change what a model sees.

The recon layer's reads are performed by binaries that cannot be routed through a Python fence, so the migration means
wrapping or proxying those tools, not editing a call site. What it would add is provenance for the deterministic
layer's own reads. What it would not add is anything about the AI half: the model door (`scripts/model_call.py`)
already wraps every block it sends and refuses a prompt whose target text is outside a block, and the pre-AI gate
(`scripts/data_fence_gate.py --pre-ai`) judges the readers that were actually in the path. Written 2026-12-17, after
run 50057082301 stopped at the pre-AI gate for a fence read that only a later step could have written.
