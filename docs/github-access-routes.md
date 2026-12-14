# Three GitHub routes, and what each one can do

Every confusion about "we have GitHub access" tonight came from treating these as one
thing. They are three, they have different powers, and using the wrong one wastes an hour.

## 1. The integration (`tools github`, account `ghconn-01M8786P5BVPW5B7QRY39VEM7W`)

Reads files and repositories, lists and comments on issues and pull requests, and opens a
pull request **from a branch that already exists**. It cannot create a commit and it
cannot push. `create-pull-request` fails on a head branch nobody has written to.

## 2. The user's browser session (cloud browser, config-h, signed in as `Tawffik`)

Can do anything he can do in the web UI: edit a file, commit to a new branch, open a PR,
change settings. This is how PR #1's branch was created - two commits, no token involved.

Its limit is the editor, not the permission: a file is typed into a CodeMirror instance,
which works at 13 KB and does not survive the 371 KB workflow file. Anything large needs
route 3.

## 3. The vault token (`GitHub token Tawffik - all repos`, `sandbox_access: true`)

Admin on `Tawffik/BugBountyCI` (`permissions.admin: true`). Pushes commits of any size.

Handling, and it is not optional: `tools vault write-file` to a 0600 file, use it through a
git credential helper or an `Authorization` header built from the file, never put it in a
URL, a command line or any output, and shred the file when done. It stays in the vault and
nowhere else.

```
git -c credential.helper='!f() { echo username=x-access-token; echo password=$(cat FILE); }; f' \
    push https://github.com/OWNER/REPO.git HEAD:refs/heads/BRANCH
```

## Actions secrets are a fourth thing

The repository already carries `BBCI_GH_TOKEN` and `WORKFLOW_PAT` (both 2026-12-08), so
the GitHub recon stages are configured in CI. A secret's value cannot be read back by
anyone, including the token that set it - so never overwrite one to "make sure": you would
destroy a value nobody can restore.

Secrets the workflow reads that are **not** on the repo: `VIRUSTOTAL_API_KEY`,
`URLSCAN_API_KEY`, `TOR_BRIDGE_LINES`, `TOKENROUTER_API_KEY`, `PDCP_API_KEY`,
`OPENAI_API_KEY`, `DISCORD_WEBHOOK`. Those stages are the ones that report
`not_configured` in CI, and that is the honest state rather than a bug.
