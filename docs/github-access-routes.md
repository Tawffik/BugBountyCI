# Four GitHub routes, and what each one can do

Every confusion about "we have GitHub access" tonight came from treating these as one
thing. They are four, they have different powers, and using the wrong one wastes an hour.

**This file 404s on `main` until the pull request that adds it merges.** A lane was sent to
it, followed the path, and found nothing - so if you are reading this in a branch, that is
why, and the branch is the only place it exists.

## 1. The integration (`tools github`, account `ghconn-01M8786P5BVPW5B7QRY39VEM7W`)

Reads files and repositories, lists and comments on issues and pull requests, and opens a
pull request **from a branch that already exists**. It cannot create a commit and it
cannot push. `create-pull-request` fails on a head branch nobody has written to.

## 2. The browser session's new-file editor (cloud browser, signed in as `Tawffik`) - this one works

Can do anything he can do in the web UI: edit a file, commit to a new branch, open a PR,
change settings. This is how PR #1's branch was created - two commits, no token involved.

**Verified from origin, not from the commit exiting clean:** a lane pushed 18,921 bytes of
markdown through this editor - paste into the page, commit, then read the file back through
the API and compare sha256. 18,921 bytes in, 18,921 bytes out, identical. When there is no
token, this is the route to reach for.

Its limit is the editor, not the permission: the file is typed into a CodeMirror instance,
which works at 13 KB and does not survive the 371 KB workflow file. Anything that large
needs route 4.

## 3. The browser session's file upload page - this one does not work

Offered as the way to land a large file without a token, and it is not. It accepted an
18.9 KB markdown file into the widget and then answered **"Something went really wrong, and
we can't process that file"**. That is not a size limit: it failed on a file small enough to
paste. Do not spend a second attempt on it.

## 4. The vault token (`GitHub token Tawffik - all repos`, `sandbox_access: true`)

Admin on `Tawffik/BugBountyCI` (`permissions.admin: true`). Pushes commits of any size, and
it is the only route that does. The pushes on this branch, and every commit after the first
one on it, went through here.

**It works only where the item allows sandbox use, and that distinction is the whole of the
confusion.** Vault values are write-only: no tool returns one, so the only way a value
reaches a shell is a private file the vault writes for a command-line tool. When an item
allows that, a push works. When it does not - or when a lane reaches for the browser fill,
which types into page inputs and never into a shell - the credential plainly exists and
there is still no path from it to `git push`. That is a **delivery** gap, not a credential
gap, and saying "we do not have the token" hides the real defect.

The entries visible by name in the vault: `GitHub token Tawffik - all repos`,
`GitHub general token`, `GitHub login`, `GitHub PAT for Tawffik/superdrug-bounty research
commit`, and three scoped tokens. A name in that list says a credential exists; it says
nothing about whether a lane can use it.

Handling, and it is not optional: `tools vault write-file` to a 0600 file, use it through a
git credential helper or an `Authorization` header built from the file, never put it in a
URL, a command line or any output, and shred the file when done. It stays in the vault and
nowhere else.

```
git -c credential.helper='!f() { echo username=x-access-token; echo password=$(cat FILE); }; f' \
    push https://github.com/OWNER/REPO.git HEAD:refs/heads/BRANCH
```

## Actions secrets are a fifth thing

The repository already carries `BBCI_GH_TOKEN` and `WORKFLOW_PAT` (both 2026-12-08), so
the GitHub recon stages are configured in CI. A secret's value cannot be read back by
anyone, including the token that set it - so never overwrite one to "make sure": you would
destroy a value nobody can restore.

Secrets the workflow reads that are **not** on the repo: `VIRUSTOTAL_API_KEY`,
`URLSCAN_API_KEY`, `TOR_BRIDGE_LINES`, `TOKENROUTER_API_KEY`, `PDCP_API_KEY`,
`OPENAI_API_KEY`, `DISCORD_WEBHOOK`. Those stages are the ones that report
`not_configured` in CI, and that is the honest state rather than a bug.
