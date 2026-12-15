---
created: 2026-12-15T12:00:00.000Z
title: Make the root sign prompt say which hash to type
area: cli
severity: minor
resolves_phase: 3
files:
  - cmd/certlease/root.go
  - docs/runbooks/root-ceremony.md
---

## Problem

Found in the 2026-12-15 lab ceremony. `certlease root sign` ends with the prompt `Type the first 8 hex digits of the bundle SHA-256 to sign with SHA256:<root>: ` (`cmd/certlease/root.go`, near the `confirm` handling). The prompt names the root's fingerprint, and the operator misread it twice: once the first characters of the root fingerprint were typed, once the hash of the previous bundle. In a successor ceremony the output prints the previous bundle's hash first, so more than one hash is on screen. Both times the confirmation did not match and nothing was signed, so the check held. But the prompt invites the wrong answer, and a ceremony is the place where an operator should not have to guess.

## Solution

Reword the prompt so that it names the hash it wants, for example by printing the full line it expects the prefix of (`bundle sha256: <hash>`) just above the prompt and having the prompt say "the first 8 hex digits of the new bundle's SHA-256 shown above (not the root fingerprint, not the previous bundle's hash)". Keep the root fingerprint in the prompt, because it says which key signs. Add the line to the golden output in `TestCeremonyGolden` and to root-ceremony.md step 4.
