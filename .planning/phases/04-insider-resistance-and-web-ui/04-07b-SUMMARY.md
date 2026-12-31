---
phase: 04-insider-resistance-and-web-ui
plan: 07b
subsystem: krl-statement
tags: [krl, audit-verify, directory, trust-bundle, format]
status: partial
requires: []
provides: [the certlease-installed/v1 KRL comment, krl.Installed and NewInstalled, krl.EncodeInstalled, krl.ParseInstalled, Parsed.Comment, audit verify's check of the statement, test/vectors/krl_installed_v1.hex]
affects: [04-07b S2, 04-07b S3a, 04-07b S3b, 04-07b S4]
requirements-completed: []
actuals:
  tasks: 1         # S1 of 5 (S2, S3a, S3b and S4 follow)
  commits: 7       # 6 measured by git rev-list --count e72438e..HEAD before this record commit, plus it
plan_head_before: e72438e7f6a23637a1cec988b2f9df97f8d44626
plan_head_after: 93fa8112ce50a42b18289628acda44cf84d45676    # the commit the record commit sits on
---

# Phase 04 Plan 07b: the KRL states what is installed, Summary

The plan runs in five slices. This file holds S1; S2, S3a, S3b and S4 follow, so the plan stays `partial`.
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
