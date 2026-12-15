---
phase: 03-linux-agent-and-revocation
plan: 13c
subsystem: trust
tags: [ops-key-rotation, key-rotation, builder]
status: in-progress
requires: [03-13b, 03-13r]
provides: [SuccessorOptions.OpsRotate in BuildSuccessor]
affects: [03-13d]
requirements-completed: []
actuals:
  tasks: 1         # O1 of 10
  commits: 4       # git rev-list --count 845a90a..HEAD with this record: the plan, RED, GREEN and this record
plan_head_before: 845a90a9e765f80e1f82b78dc829196e41b5523d
---

# Phase 03 Plan 13c: the ops-key rotation Summary

The plan runs in ten slices, one pull request each, merged in the order O1 to O10 (see the
plan). 03-13c stays open until O10.

## O1: the builder's ops field

Base: `845a90a9e765f80e1f82b78dc829196e41b5523d` (origin/main, PR #161). Branch
`p03/13c-ops-key-rotation`.

**What changed.** `SuccessorOptions.OpsRotate` (`*KeyEntry`) sets the successor's ops entry
in `BuildSuccessor` to the new key, its algorithm and custody, before `Validate` and the
chain rule run (internal/trust/successor.go). The builder refuses the ops key in force
(`rotatedOpsEntry`, `ErrVersionChain`, "the new ops key is the ops key in force"), because
the chain rule reads an identical entry as unchanged. Every other refusal stays with
`Validate` (a key the successor holds twice) and with 03-13b's chain rule (a key the
previous bundle holds anywhere). No chain rule was added or changed. The doc comments of
`SuccessorOptions`, `LogRotate` and `BuildSuccessor` no longer hand the ops field to a later
plan, and `BuildSuccessor`'s comment states that the generation rule belongs to the signer
and audit. Nothing outside internal/trust changed.

**Tests.** TestBuildSuccessorOpsRotate (internal/trust/successor_test.go), 8 leaves:
- `sets_ops_entry`: an Ed25519 key in custody software, so the algorithm and the custody
  both differ from the golden ops key's (P-256, vtpm). Every other field equals the same
  successor built without the rotation, the caller's entry is not edited, and the output
  passes `VerifySuccessor`.
- `same_as_prev_refused`: the exact entry in force, with the builder's own message.
- `key_of_prev_ca_refused`: `ErrDuplicateKey` from `Validate`.
- `key_of_prev_log_refused`: `ErrDuplicateKey` while the log key stays; with the log key
  rotated away in the same successor, the chain rule's `ErrVersionChain` ("ops key: the new
  key equals a key of the previous bundle"), not `ErrDuplicateKey`.
- `key_not_parsed_refused`: `ErrInvalid`.
- `with_log_rotate_ok`: both entries changed to distinct new keys; verifies as a successor.
- `ops_equal_to_new_log_key_refused`: `Validate` wins with `ErrDuplicateKey`, and the error
  is not `ErrVersionChain`.
- `with_ca_next_ok`: beside a CA next entry, verifies as a successor; the new ops key equal
  to the added CA key is `ErrDuplicateKey`.

TestBuildSuccessorLogRotate, TestOnlineKeyTransitions and TestCATransitions are unedited.
fuzz_test.go is unchanged: `FuzzCATransitions` never calls `BuildSuccessor`, so the
conditional seed does not apply.

**RED** (ac5f8f6; `SuccessorOptions.OpsRotate` declared and unused so the tests compile):
`go test -race -v -run '^(TestBuildSuccessorOpsRotate|TestBuildSuccessorLogRotate|TestOnlineKeyTransitions|TestCATransitions)$' ./internal/trust/`
exited 1, every failure an assertion, no panic and no build failure. All eight
TestBuildSuccessorOpsRotate leaves failed (the ops entry unchanged, or a successor built
where a refusal was wanted). TestBuildSuccessorLogRotate, TestOnlineKeyTransitions and
TestCATransitions passed.

**GREEN** (7b30326, no test changed): the same run exited 0, all eight leaves passing.

**Verify** (the plan's command, 60 s fuzz included, on the committed tree at 7b30326): exit 0.
The fuzz ran 549,922 execs in 60 s with no failure and left no corpus file. All 36 packages
with tests passed under `-race`; the slowest was internal/agent/apply at 862.8 s.

**Mutants** (single lines on 7b30326, never committed; `-race -timeout 5m`; the sha256 of
successor.go, 2f743d0ae8fe5f5f9a812e6468fdf507dc8b86b5e8484d590644a3a06cf848ff, equal
before each mutant and after each restore):
1. The field ignored, `next.OpsKey = entry` → `_ = entry`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry`.
2. The field applied after `checkSuccessorChain`, `next.OpsKey = entry` →
   `defer func() { next.OpsKey = entry }()` (`Validate` and the chain rule see prev's ops
   key, the caller gets the new one): `--- FAIL: TestBuildSuccessorOpsRotate/key_of_prev_ca_refused`
   (also `key_of_prev_log_refused`, `ops_equal_to_new_log_key_refused`, `with_ca_next_ok`).
   `same_as_prev_refused` passes under it, because the builder's own refusal runs first.
3. The refusal of the ops key in force skipped, `if rotate.Key == prev.OpsKey.Key {` →
   `if false {`: `--- FAIL: TestBuildSuccessorOpsRotate/same_as_prev_refused`.
4. The custody dropped, `return rotate, nil` →
   `return KeyEntry{Key: rotate.Key, Alg: rotate.Alg, Custody: prev.OpsKey.Custody}, nil`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry` (the entry comparison).
5. The algorithm dropped, `return rotate, nil` →
   `return KeyEntry{Key: rotate.Key, Alg: prev.OpsKey.Alg, Custody: rotate.Custody}, nil`:
   `--- FAIL: TestBuildSuccessorOpsRotate/sets_ops_entry` (`Validate` refuses the P-256
   algorithm for the Ed25519 key).

None survived, so no test was added after GREEN.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, `./...` for linux,
`GOOS=windows` and `GOOS=darwin`: 0 issues each.

**Deviations.**
1. The RED commit adds the `OpsRotate` field declaration to successor.go (no behaviour),
   because TestBuildSuccessorOpsRotate does not compile without it; the GREEN commit wires
   it and changes the comments.
2. Beyond the plan's list: `key_not_parsed_refused`, the chain-rule twin in
   `key_of_prev_log_refused` and the duplicate-key twin in `with_ca_next_ok`.

Changed lines (committed, against the base, before this record): 3 files, 715 insertions,
20 deletions; without the plan file 2 files, 187 insertions, 8 deletions. go.mod and go.sum
are unchanged.
