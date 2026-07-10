# FEATURE-004 — Repository text/line-ending configuration

**Status:** TODO · Single-phase · Suggested build branch `feature/feature-004-git-text-normalization`

## Objective

Add a `.gitattributes` and `.editorconfig` at the repo root that pin the repository to
LF-normalized text (with the correct binary and Windows-script exceptions), and document
the exact git commands to normalize all existing line endings. Result: clean,
cross-platform diffs and byte-preserved binary test fixtures.

## Context

The repo currently has **no** `.gitattributes` and **no** `.editorconfig`, and
`core.autocrlf`/`core.eol` are unset. The committed index is uniformly LF, but ~50
working-tree files physically carry CRLF (the entire `Enigma.Cryptography.Cli` project,
most top-level/docs `.md`, `Enigma.Cryptography.slnx`, and one `.csproj`) — a latent
mismatch that surfaces as churn once `autocrlf` is enabled or files are edited on another
platform. This is a crypto library, so binary test fixtures must be provably byte-preserved.

Follows the `git-repo-hygiene` skill (stock templates). Per `dev-workflow`, line-ending
*normalization* is user-owned — the config files are the tracked deliverable here; running
the normalize commands and committing them is left to the user.

## Scope

In scope: create `.gitattributes` + `.editorconfig`; document normalize commands.
Out of scope: `.gitignore` (already exists — optional future follow-up: diff against the
`git-repo-hygiene` VS template); any code-style/formatting rules beyond line endings/charset.

## Design

### File 1 — `.gitattributes` (repo root) — stock `git-repo-hygiene` template + explicit `*.bin binary`

```gitattributes
# Normalize every text file to LF in the repository.
# text=auto lets git auto-detect binaries and leave them untouched.
* text=auto eol=lf

# Explicit for your main file types (optional, but documents intent):
*.cs    text eol=lf
*.txt   text eol=lf
*.csv   text eol=lf
*.json  text eol=lf
*.xml   text eol=lf
*.md    text eol=lf
*.sh    text eol=lf
*.yml   text eol=lf

# Windows-only scripts stay CRLF:
*.bat   text eol=crlf
*.cmd   text eol=crlf

# Belt-and-suspenders: force known binaries so git never converts them.
*.bin binary
*.png binary
*.jpg binary
*.gif binary
*.ico binary
*.pdf binary
*.zip binary
*.dll binary
*.exe binary
*.snk binary
```

Notes:
- The `* text=auto eol=lf` catch-all normalizes this repo's other text types
  (`.axaml`, `.slnx`, `.csproj`, `.config`, `.pem`, `.json`) to LF — no per-extension line
  needed.
- `*.bin binary` explicitly protects the 3 PQC fixtures
  (`src/UnitTests/PQC/encapsulation.bin`, `secret.bin`, `signature.bin`). Verified: these
  are the ONLY binary files in the repo. The remaining binary rules
  (`png/jpg/gif/ico/pdf/zip/dll/exe/snk`) are inert future-proofing (no such files today)
  and were kept by explicit choice.
- `.pem` (base64) and `.csv` test vectors are LF text — safe: already LF, and line endings
  do not affect BouncyCastle key parsing or the CSV vectors.

### File 2 — `.editorconfig` (repo root) — stock template, verbatim

```editorconfig
root = true

[*]
end_of_line = lf
insert_final_newline = true
charset = utf-8

[*.{bat,cmd}]
end_of_line = crlf
```

### Normalize commands (user-run)

> Run on a **clean** working tree (commit or stash real edits first — step 3 uses
> `git reset --hard`).

```bash
# 1. Commit the config files first so they define the attributes.
git add .gitattributes .editorconfig
git commit -m "chore: add .gitattributes and .editorconfig (LF normalization)"

# 2. Re-normalize the index against the new attributes, then inspect.
git add --renormalize .
git status
# NOTE: this repo's index is already all-LF, so this likely stages nothing —
# that's expected. Commit only if something is staged:
git commit -m "chore: normalize all line endings to LF"

# 3. Refresh the working tree so the ~50 on-disk CRLF files are rewritten as LF.
#    (Working tree MUST be clean before this.)
git rm --cached -r .
git reset --hard
git status                                # clean; every file now checked out with LF
git ls-files --eol | grep -c 'w/crlf'     # expect 0
```

## Acceptance criteria

- `.gitattributes` and `.editorconfig` exist at repo root with exactly the content above.
- Both files are well-formed and end with a final newline (LF).
- No existing file is clobbered (`.gitignore` untouched).
- The 3 `.bin` fixtures resolve to binary (`git check-attr -a src/UnitTests/PQC/secret.bin`
  reports `binary`), and a representative `.cs`/`.md`/`.pem`/`.csv` resolves to `text eol=lf`.
- Completion doc `docs/done/FEATURE-004.md` records the normalize commands actually run and
  the resulting `w/crlf` count (target 0), noting execution is user-owned.

## Notes

- No build/test surface (config files): Definition-of-Done criteria 1–2 are satisfied by
  well-formedness and inspection; criteria 3–5 apply normally.
