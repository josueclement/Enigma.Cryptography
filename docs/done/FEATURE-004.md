# FEATURE-004 — Repository text/line-ending configuration (completion)

## Summary

Added a root `.gitattributes` and `.editorconfig` to pin the repository to LF-normalized
text with correct binary/Windows-script exceptions, resolving the latent CRLF divergence in
the Windows (`/mnt/c`) checkout and preventing recurrence. Files follow the `git-repo-hygiene`
stock templates, with an explicit `*.bin binary` guard added for the crypto binary fixtures.

## Files/modules touched

- **Created:** `.gitattributes` (stock template + `*.bin binary`), `.editorconfig` (stock).
- **Created:** `docs/done/FEATURE-004.md` (this record).
- **Modified:** `docs/roadmap.md` (FEATURE-004 → DONE), `docs/plan/FEATURE-004.md` (status → DONE).
- **Untouched:** existing `.gitignore` (out of scope).

## Deviations & follow-ups

- **Working tree was dirty at build time — 50 files of pure CRLF↔LF churn** (no content
  changes; `git diff --ignore-cr-at-eol` was empty) in the `/mnt/c` Windows-drive checkout.
  This is exactly what this item targets, and it blocked branching. Resolved by the **user**
  running `git restore .` (line-ending revert — user-owned per the skill) to bring the tree
  to LF before the branch was cut. No content was lost.
- **The plan's `git add --renormalize .` / `git rm --cached -r . && git reset --hard` steps
  were effectively no-ops** after the restore, since the working tree and index were already
  uniformly LF. The two config files therefore serve to *enforce* LF going forward rather
  than to convert anything now.
- **Line-ending recommendation (per `dev-workflow`):** the repo is checked out in two places
  (`/mnt/c/...` Windows and `/home/jo/...` Linux); only the Windows checkout carried CRLF
  (Windows editors). With `.editorconfig` (`end_of_line = lf`) and `.gitattributes`
  (`* text=auto eol=lf`) now in place, editors and git will keep files LF. If CRLF ever
  reappears, re-run `git restore .` (or `git add --renormalize .`).
- **Follow-up (optional, out of scope):** diff the existing `.gitignore` against the
  `git-repo-hygiene` Visual Studio template to pick up any missing ignore entries.

## Build/test evidence

- **No build/test surface.** The change is configuration + documentation only: `.gitattributes`
  never affects compilation, and the `.editorconfig` contains only `end_of_line`/`charset`/
  `insert_final_newline` (no analyzer or severity rules). Per the DoD carve-out for
  no-build/no-test work, criteria 1–2 are satisfied by well-formedness + inspection.
- **Acceptance criteria verified via `git check-attr`:**
  - `src/UnitTests/PQC/secret.bin` → `binary: set`, `text: unset` (binary fixtures protected).
  - `src/Enigma.Cryptography.Cli/Program.cs`, `README.md`, `src/UnitTests/BlockCiphers/aes-cbc.csv`
    → `text: set, eol: lf`; `src/UnitTests/PublicKey/*.pem` → `text: auto, eol: lf`.
  - `.gitattributes` and `.editorconfig` contain 0 CR bytes (pure LF).
  - Working-tree diff scoped to the 2 new files + 2 status edits only; `.gitignore` untouched.
