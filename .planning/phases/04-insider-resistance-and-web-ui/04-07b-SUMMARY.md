---
phase: 04-insider-resistance-and-web-ui
plan: 07b
subsystem: krl-statement
tags: [krl, audit-verify, directory, trust-bundle, format]
status: partial
requires: []
provides: [the certlease-installed/v1 KRL comment, krl.Installed and NewInstalled, krl.EncodeInstalled, krl.ParseInstalled, Parsed.Comment, audit verify's check of the statement, test/vectors/krl_installed_v1.hex, spool.State.StatedDirectory and spool.VersionedDoc]
affects: [04-07b S2, 04-07b S3a, 04-07b S3b, 04-07b S4]
requirements-completed: []
actuals:
  tasks: 2         # S1 and S3a of 5 (S2, S3b and S4 follow)
  commits: 6       # S3a, MEASURED: git rev-list --count 903542c..HEAD with the record commit, the plan commit included (S1: 7 on e72438e)
plan_head_before: 903542ca2b2688c4d50a515b461c0243f080f42e   # S3a's base
plan_head_after: 04a29ce93016499818b0c43f474874a527585951    # the commit the record commit sits on
---

# Phase 04 Plan 07b: the KRL states what is installed, Summary

The plan runs in five slices. This file holds S1 and S3a; S2, S3b and S4 follow, so the plan stays `partial`.
`requirements-completed` stays empty: AUTHZ-03 completes with 04-09.

## S1: the statement in the KRL, and audit verify

Base: `e72438e7f6a23637a1cec988b2f9df97f8d44626`. Branch `p04/07b-s1-krl-states-directory`.

**What changed.**
- A KRL's header comment can be a statement: `certlease-installed/v1`, one space and one JSON object with
  `bundle_sha256`, `directory_version` and `directory_sha256`, in that order, without spaces. With no
  directory installed the version is 0 and its hash is empty.
- `krl.NewInstalled(bundle, directoryVersion, directory)` takes the stored bytes, not their hashes, so
  what is hashed is decided in one place: the bundle's bytes, and the directory's bytes without its
  signatures. `Comment` refuses a version without bytes and bytes without a version.
- `krl.EncodeInstalled` encodes a KRL with a statement; the comment counts towards `MaxKRL`. `Encode`
  writes the same bytes as before. `Parse` returns the comment byte for byte, and `ParseInstalled` accepts
  exactly the canonical form, at most 512 bytes.
- `certlease audit verify` re-encodes each published KRL without a statement and, if the hash differs, with
  the statement of the bundle and directory in force at that entry. Anything else is refused. The log holds
  a KRL's SHA-256 and not its bytes, so the command cannot show what a refused KRL stated.
- `Report` has `LastKRLStatement` and `LastKRLStatesInstalled`. The command prints a new last line,
  `last KRL states the installed directory: ...`, and `--json` has
  `last_krl_states_installed_directory`. "Installed" is the directory at the end of the log; the bundle's
  hash does not enter into that answer.
- docs/format-registry.md lists `certlease-installed/v1`.
- Nothing writes a statement yet (S2). No signer, server or agent code changed.

**Tests.** New: `TestInstalledStatement`, `TestKRLInstalledVector`, `TestOracleInstalledStatement`,
`FuzzParseInstalled`, `TestVerifyInstalledStatement`, and leaves in `TestEncode`, `TestEncodeSizeBound`,
`TestParse` and `TestAuditVerifyDirectoryLine`. Changed: `TestVerifyKRLPublishBeyondRowRange` passes the
directory to `verifyKRLPublish`, with the same expectation; `FuzzParseKRL` has the new vector as a seed.
The two existing golden-vector tests and their files are unchanged.

`krl_installed_v1.hex` is 653 bytes, SHA-256
`0b29648aabb0bd215a45d85eac3b6b9187aa9898bd521b4aac420fb3a7a0a6cc`. It was assembled from
`krl_full_v1.hex` outside the Go encoder, and the test compares it with the encoder's output.

**RED, then GREEN.** The test commit `c0c861a` holds declarations only and fails on assertions at every new
leaf except four that state what already held (`no_statement_bytes_unchanged`,
`foreign_comment_still_parses`, `no_statement_ok` and `no_statement_after_one_ok`). The change `cd69d49`
edits no test. GREEN: exit 0, no skip, both fuzzers
passed with `-fuzztime 60s`. In that run `FuzzParseKRL` stopped executing new inputs after about 27 s
(0 per second to the end, cause not established); run again alone with `-fuzzminimizetime 10x` it executed
for the whole 60 s (2147339 inputs) and passed. `go test -race` over internal/krl, internal/audit,
internal/signer, internal/agent/state and cmd/certlease: exit 0. The same over internal/tlog and
internal/wire, which pin docs/format-registry.md: exit 0. internal/krl/testdata is unchanged.
golangci-lint for linux, windows and darwin over the three changed packages: 0 issues.

**Mutants**, each one line, each restored:
1. The reader without the re-encoding comparison: `other_order_or_spaces_refused`.
2. Audit hashes the directory's signatures for its bytes: `other_directory_hash_refused`.
3. Audit hashes the policy for the bundle: `other_bundle_hash_refused`.
4. Audit without the comparison of the stated KRL's hash: `statement_of_the_previous_directory_refused`.
   The log is still refused, by the manifest's hash; the leaf fails on the cause.
5. Audit refuses a KRL without a statement: `no_statement_after_one_ok`.
6. The stated bytes not carried to the manifest check: `states_installed_ok`.
7. The report answers yes for any statement: `report_says_whether_stated` and `last_krl_states_it`.

**One fix round on pull request 203.** No verified log changes its verdict or its report.
- New leaf `TestVerifyInstalledStatement/states_installed_with_live_revocations`: a log with a live
  revocation, the KRL that lists it and states what is installed (accepted), and a correctly signed KRL with
  the same statement that leaves it out (refused, entry index and cause asserted). The earlier leaves all had
  an empty revocation set. It passed on the code as it was; re-encoding with `krl.Set{}` in place of the set
  in `verifyKRLPublish` fails it, and only it, among that test's leaves.
- `ParseInstalled`'s errors match `ErrNoStatement` only. For JSON that decodes to no valid statement they
  also matched `ErrMalformed`; the new assertions failed on that before the change.
- Comments, ADR 0010 and T-04-33 now say what holds: a comment `Parse` accepts and that is no statement
  leaves the KRL usable (`Parse` refuses an interior NUL, as before), and the encoder gives the same bytes
  for the same set, version, time and statement. installed.go no longer names sshd among what has been run.
- After the change: `go test -race` over internal/krl and internal/audit exit 0, golangci-lint for linux,
  windows and darwin 0 issues, `FuzzParseInstalled` 60 s passed.

**Deviations.**
- The plan words mutant 2 as "compares the directory's version only" and mutant 4 as "accepts any
  well-formed statement". Audit never sees a published statement, so neither can be written; mutants 2 to 4
  above are the nearest, and the leaves' wrong values are chosen so that 2 and 3 accept them.
- 981 changed lines without `.planning/` (935 before the fix round), above the plan's estimate of 550 to
  750; more than two thirds are tests.

**Not verified.**
- sshd with a KRL that carries a comment: only `ssh-keygen -Q` and `-Q -l` are run.
- A revocation set that fits `MaxKRL` only without the statement: no test reaches audit verify's handling of
  `ErrTooLarge` for the second encoding, nor its error for another encoding failure.
- Windows OpenSSH's reading of a KRL with a comment: the ssh-keygen comparison runs on Linux. The Windows
  CI job does not run internal/krl, so it does not read the vector; it runs cmd/certlease, whose tests
  build and verify KRLs with a statement.
- Nothing is run on a real installation.

## S3a: the spool reads the stated version

Base: `903542ca2b2688c4d50a515b461c0243f080f42e`. Branch `p04/07b-s3a-spool-stated`.

**What changed.**
- `spool.State` has `StatedDirectory`, a `spool.VersionedDoc` (version, body, signatures): the directory
  version that the statement in the newest complete KRL names (`krl.ParseInstalled`), when the spool holds
  that version complete. It is read also when it lies outside the window of `MaxVersionsPerKind` versions or
  below the floor, and taken from `Directories` when it is already there. Version 0 means none.
- The reader verifies neither the KRL nor the document. The field's comment says so, and that the applier's
  verify step (S3b) is to verify both before it uses the document.
- Everything `Read` returned before is the same. A KRL that does not parse, a comment that is no statement,
  a statement of no directory, a version that is not complete in the spool and a file that cannot be read
  leave the field empty and do not fail the capture or cause its second attempt.
- `Read` now parses the newest complete KRL once per capture.
- Nothing outside internal/agent/spool reads the field, so no host behaves differently. No non-test file in
  internal/agent/apply, internal/agent/state or internal/agent/fetch changed.

**Tests.** New leaves of `TestSpool`: `stated_version_read_outside_the_window`,
`stated_version_inside_the_window_read_once`, `stated_version_below_the_floor_read`,
`newest_complete_krl_decides`, `broken_krl_gives_no_hint`, `no_statement_gives_no_hint`,
`none_installed_gives_no_hint`, `stated_version_missing_or_incomplete`,
`stated_file_refused_keeps_the_capture` and `statement_changes_nothing_else`. No expectation changed.

Fixtures of the applier suite:
- The harness's KRL states the newest bundle and directory the fixture has signed when the KRL is
  published; `states` gives another statement or none. `TestHarnessKRLStates` checks this.
- `testHost.publishDir` then publishes the next KRL with the offered KRL's revocations. `dirsAlone` turns
  that off for tests that need the directory alone.
- KRLs that tests build for functions below the spool are unchanged.
- The KRL that test/e2e/agent_status_test.go builds keeps the statement of the current one when that has
  one.

**RED, then GREEN.** The test commit `8e0ea08` holds the declarations and the tests: the ten new leaves
fail on assertions and every older leaf passes. The change `2fd9dd9` edits no test. The fixtures follow in
`a55374d` and `04a29ce`.

**Mutants**, each one line in spool.go; the file's hash was equal before the first and after the last:
1. The stated document added to `Directories`: `statement_changes_nothing_else`.
2. Only a version that the window already holds: `stated_version_read_outside_the_window`.
3. An error for the stated file returned from the capture: `stated_file_refused_keeps_the_capture`.
4. The oldest KRL's statement used: `newest_complete_krl_decides`.
5. A KRL parse error returned from the capture: `broken_krl_gives_no_hint`.
6. A stated file that is gone returned as the capture's error: `stated_version_missing_or_incomplete`.

**Runs on the final code.** `go vet` over internal/agent and test/e2e (and test/e2e with the e2e tag) and
gofmt: clean. `go test -race` over internal/agent/spool, internal/agent/fetch and, in six groups by test
name, internal/agent/apply: exit 0. golangci-lint for linux over the touched packages and for windows and
darwin over the module: 0 issues.

**Deviations.**
- `publishDir` publishes the next KRL itself instead of each test doing it.
- `TestHarnessKRLStates` is a test beside those the plan names.
- 559 changed lines without `.planning/`, above the plan's estimate of 250 to 450; more than two thirds are
  tests and fixtures.

**Not verified.**
- The branch of the e2e test that keeps a statement: the signer of this base states none. The e2e suite was
  not run locally, only vetted with its build tag.
- `TestSelfTestIPv6DisabledHost` and `TestProbeStateIO/foreign_owner_resets` skip in the local
  environment.
- Nothing is run on a real installation.
