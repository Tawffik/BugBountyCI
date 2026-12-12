# DONE.md

1. **Is it finished?** `python3 done_check.py` — exits 0 or 1.
2. **What is built and running?** these artefacts, each checked on disk:
   - pipeline directory
   - CI workflows
   - scope.txt
   - engineering ledger
3. **Why did it stop?** the failing check prints the artefact and the reason.
4. **The one thing left** is the first failing check, named on the last line.

A check that cannot run is NOT DONE, never a pass.
