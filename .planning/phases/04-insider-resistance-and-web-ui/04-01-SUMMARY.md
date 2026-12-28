---
phase: 04-insider-resistance-and-web-ui
plan: 01
subsystem: signer
tags: [threat-matrix, threat-tests, admin-quorum, timelock, subject-revoke, test-harness]
status: complete
requires: [03-14]
provides: [docs/security/threat-matrix.md, threatGate with its pure decision function and the threatMustBeGreen list (internal/signer/threat_test.go), TestThreatMatrix, TestThreatDecision, TestThreatTestNameRule and TestThreatParse, TestThreatA1 and TestThreatA1Socket (T4-A1 green), four red bodies (T4-A2, T4-A3, T4-A5, T4-A13a), fourteen skeleton bodies, signerOpts admins and quorum]
affects: [04-04, 04-05, 04-06, 04-08, 04-09, 04-11, 04-12, 04-13]
requirements-completed: []
actuals:
  tasks: 2
  commits: 3     # git rev-list --count b541fc875ccc701ff377c038dc93ae47888b802a..HEAD: H1 (3579d5e), H2 (f9e84e3) and the fix round that holds this record
plan_head_before: b541fc875ccc701ff377c038dc93ae47888b802a
plan_head_after: f9e84e369ebaa65cb34c50e67c1ba09eb7809bea   # H2; the fix-round commit holds this record and cannot name its own hash
---

# Phase 04 Plan 01: the threat matrix Summary

One pull request, three commits, test and document only: no production file and neither go.mod nor
go.sum changed. `requirements-completed` is empty on purpose: AUTHZ-03 completes with 04-09 and
04-07. The pull request was branched from main at `b541fc875ccc701ff377c038dc93ae47888b802a`.
Main had moved since the plan was written (the break-glass key, drain and log state work of
03-14); nothing the plan states as fact was contradicted, and every fixture it names
(`newLoginEnv`, `newLogEnvClock`, `newSubjectEnv`, `tickingClock`, `refuseInstall`, `refuseLogin`,
`signDirectory`, `approve`) exists with the shape the plan describes. The third commit is a fix
round on the pull request (the gate, the row rules and T4-A2); the sections below describe the
tests as they stand after it.

## H1: the document, threatGate, TestThreatMatrix and T4-A1 green

**What changed.**
- `docs/security/threat-matrix.md`: the adversaries (a malicious admin, a compromised server or
  browser session, a writer of signer.db, an operator who forks or shrinks the log), what an admin
  key can do alone today (read from `verifyAdminEvidence` in internal/signer/evidence.go,
  `verifyRevokeEvidence` and ADR 0006, 0007 and 0009), what is out of scope, how to read the
  statuses, the naming rule for tests, the pinned list of green rows, and `## Threat rows` with the
  22 rows of the plan (eight columns: ID, adversary, level, threat, test, plan, status, waits on).
- `internal/signer/threat_test.go` (package signer): `threatGate`, which parses the document once
  per test binary and acts on a row's status through the pure function `threatDecision` (green
  runs; red runs only with `CERTLEASE_THREAT_RED=1`; skeleton and planned skip; an unknown status
  fails; an unknown ID fails with the document's path), the list `threatMustBeGreen`, and
  `TestThreatMatrix`.
- `internal/signer/threat_socket_test.go` (package signer_test, linux): `TestThreatA1Socket`.
- `internal/signer/signer_test.go`: `signerOpts` gains `admins` and `quorum`, defaulting to one
  admin at quorum 1; the one changed line of `newTestSigner` is `max(opts.admins, 1)` and
  `max(opts.quorum, 1)`.

**Tests.**
- `TestThreatMatrix`: `rows_parse` (the table is well formed, see `TestThreatParse`; and each ID
  matches `T4-[ABDL][0-9]+[a-z]?` and is unique, the adversary matches the ID's letter, level,
  status and plan are well formed, a non-planned row names at least one test, and each name passes
  the naming rule), `green_rows_have_tests` (each named test is a top-level function in this
  directory's `_test.go` files, read with go/parser whatever their build tags),
  `gated_ids_have_rows` (every `threatGate` call has a string-literal ID and a row) and
  `green_rows_are_pinned` (every row in `threatMustBeGreen` is green in the document, and every
  green row is in the list, so a green test cannot stop running unnoticed). It never requires a
  red, skeleton or planned row to match main.
- `TestThreatDecision`: `threatDecision` for green, red, skeleton, planned and three unknown
  statuses, with and without the red rows enabled.
- `TestThreatTestNameRule`: a name that starts with `TestThreat` must be `TestThreat` plus the
  row's own ID without `T4-`, followed by nothing or by a suffix that starts with an upper-case
  letter; a name that does not start with `TestThreat` (04-08's `TestApprovalRoleLogin`) is
  allowed. Twelve cases, both sides (`TestThreatA1Socket` allowed; `TestThreatA10`,
  `TestThreatA13a` and `TestThreatA1socket` refused for T4-A1).
- `TestThreatParse`: the parser takes exactly one header and one rule, first in the table, and
  reports every other table line. Fifteen cases: valid, two rows, an empty, a dash and an `ID` row
  ID, a rule-like row, an indented row, a second header, a second rule, a missing rule, a missing
  header, a wrong header, a short row, a row after a blank line, a duplicate ID.
- `TestThreatA1` (three admins, quorum 2, the login RP, version 1 installed by admins 0 and 1):
  `one_admin_widening_refused` (each of the three admins alone signs a successor that adds alice
  to role dev: `directory_quorum_not_met`, installed version and bytes unchanged, one refusal leaf
  each), `same_admin_twice_refused`, and the twin `two_admins_install` with the same bytes signed
  by admins 0 and 2. Before the attack, and after each refusal, the installed version is checked,
  a login for the widened role is refused `role_not_granted`, a login for ops is issued and the
  audit export verifies. After the twin the dev login issues with principal `role:dev` and the
  export verifies. The twin is the precision proof: a broken document would also come back as
  `directory_quorum_not_met`, because the quorum is checked before the parse.
- `TestThreatA1Socket`: the same three steps over `signerclient.InstallDirectory` on the real
  socket (three admins, quorum 2), with `GetDirectory` equal to version 1 byte for byte after each
  refusal. It does not verify the audit export. It is ungated (package signer_test cannot see
  `threatGate`) and always runs on linux.

**Mutants** (each after the unmutated run of the same tests passed, `go vet` exit 0 on the mutated
packages, no `[build failed]`, `[setup failed]` or `--- SKIP:` line for a named test; each file
restored and its sha256 equal again; run with `-timeout 5m`):
1. `internal/directory/verify.go`, sha256 `93accc77...c9a3ed` before and after:
   `if len(signed) < int(pol.AdminQuorum) {` became `if len(signed)+1 < int(pol.AdminQuorum) {`.
   Killed by `--- FAIL: TestThreatA1/one_admin_widening_refused` ("install: &{Version:2 ...}, <nil>;
   want the refusal directory_quorum_not_met"); the other two leaves and `TestThreatA1Socket` fail
   too.
2. The T4-A1 row deleted from the document (sha256 `9ae70fa1...1a9ce7` before and after):
   `--- FAIL: TestThreatA1` ("the threat T4-A1 has no row in ../../docs/security/threat-matrix.md"),
   `--- FAIL: TestThreatMatrix/gated_ids_have_rows` and
   `--- FAIL: TestThreatMatrix/green_rows_are_pinned` ("T4-A1 has no row, but threatMustBeGreen
   lists it").
3. The row's `TestThreatA1Socket` replaced by `TestThreatA1Gone`:
   `--- FAIL: TestThreatMatrix/green_rows_have_tests` ("the green row T4-A1 names TestThreatA1Gone,
   which is no test function in this directory").

## H2: the red and skeleton rows

**What changed.** `internal/signer/threat_test.go` gains the helpers `newTimelockEnv` (policy with
the login RP and `timelock_seconds` 3600 in one policy edit, a `tickingClock`, version 1
installed; the body asserts the policy in force carries the timelock, so a lost policy edit cannot
look like the gap), `opsLoginReq`, `devLoginReq` and `loginRefused`; four red bodies; fourteen
skeleton bodies.

**The red bodies, run on main with `CERTLEASE_THREAT_RED=1`** (all four fail on an assertion, no
build error and no panic; the unrelated rows are skipped):
- `--- FAIL: TestThreatA2`: "RED (T4-A2): a login for the widened role was issued right after the
  install, with timelock_seconds 3600 in force; want it refused until the timelock has run out".
  The body then also expects a refusal 30 s before the timelock runs out, measured from the install
  (a delay of 60 s or 3500 s would let that login through), and an issued login 1 s after it. The
  controls before the first assertion hold (the ops login issues, the dev login is refused
  `role_not_granted`, the policy carries the timelock).
- `--- FAIL: TestThreatA3`: "RED (T4-A3): the narrowing built on version 1 was refused
  directory_version_chain; want it installed while the widening is pending". The narrowing install
  is the first assertion after the widening, so the row fails there and not on the timelock. After
  it the body expects the widened grant refused 1 s after the timelock and a day after the install
  (a defence that delays the widening for longer than the policy says but ignores the narrowing
  would still refuse at the first), and an ops login issued as a control.
- `--- FAIL: TestThreatA5`: "RED (T4-A5): a document that grants a role and removes another
  installed; want the refusal directory_mixed_change". The body first checks that the document
  parses, follows version 1, fits the policy and can be rendered, and it calls
  `installDirectoryOrRefuse` directly: `refuseInstall` would fail on `classify`, which knows no
  `directory_mixed_change` yet, and the row would then fail on the harness and not on the attack.
  After the refusal a twin installs a document that only removes role ops, so a defence that
  refuses every removal does not pass.
- `--- FAIL: TestThreatA13a`: "RED (T4-A13a): a revoked user logged in again before the directory
  that disables them was installed; want the login refused". Before it, alice logs in, her subject
  revoke succeeds and bob (not revoked) logs in. The leaf
  `TestRevokeSubject/revoke_user_login_between_revoke_and_disable` is unedited and still pins the
  opposite on purpose.

**The legs after the first assertion**, which main never reaches, were run against toy code in a
scratch copy of the tree (not committed): a delay of the dev role's login after a version 2
install, set from `TOY_DELAY`. `TestThreatA2` passes with 3600 s, and fails with 60 s and 3500 s
at the new assertion ("a login for the widened role was issued 59m30s after the install, 30s
before the timelock of 3600 s runs out") and with 7200 s at the final login. A toy refusal of a
document that grants and removes at once made `TestThreatA5` pass, twin included. `TestThreatA3`
with the narrowing built as version 3 on the staged widening, under the same toy delay, passes
through its far legs and its control. These toys only show that the legs hold together; the real
semantics belong to 04-09 and 04-11.

**The plain run** (no env): `--- PASS:` for `TestThreatMatrix`, `TestThreatDecision`,
`TestThreatTestNameRule`, `TestThreatParse`, `TestThreatA1` and `TestThreatA1Socket`; `--- SKIP:`
for TestThreatA2, A3, A5 and A13a ("is a red row owned by plan 04-09 ...; set
CERTLEASE_THREAT_RED=1 to run it") and for the fourteen skeleton tests (A4, A6 to A12, A13b, B1,
B2, D1, D2, D3: "is a skeleton row owned by plan ...; its test is not written yet"), each message
naming its plan.

**Skeleton bodies.** Each calls `threatGate`, then `t.Fatal("no body yet; <plan> defines the API")`,
so a skeleton row marked green fails instead of passing vacuously. Each has a comment stating the
attack its plan must write. D1's and D3's comments also state the twin 04-06 must write: a
legitimate restore (recover-revocations, after which the restored KRL's log index equals the
copy the server kept) with a valid anchor must start and publish. A restart from a snapshot is
exactly what such a restore does, so no body here decides between them. T4-A6 and T4-B1 no longer
wait on an owner question.

**The verify** (the plan's H2 command without its final full-suite run, written to a script) exits
0: vet and gofmt clean, the plain run skips as above, each of the four red rows fails, no body
panics, `TestThreatA1` passes under the env as well.

**Mutants** (same rules as H1; numbering continues):
4. `threatGate`'s `switch threatDecision(r.status, os.Getenv(threatRedEnv) == "1") {` became
   `switch gateRun {` (sha256 of threat_test.go `5e11cc5b...8fb2b0` before and after):
   `--- FAIL: TestThreatA2` in the plain run (`threat_test.go:664: RED (T4-A2): ...`).
5. The T4-A4 row's status `skeleton` changed to `green` in the document:
   `--- FAIL: TestThreatA4` ("no body yet; 04-09 defines the API") and
   `--- FAIL: TestThreatMatrix/green_rows_are_pinned`.
6. `threatRedEnv = "CERTLEASE_THREAT_RED"` became `"CERTLEASE_THREAT_REDX"`: the verify's loop
   stops with "red row TestThreatA2 did not fail".
7. The T4-A1 row's status `green` changed to `planned`:
   `--- FAIL: TestThreatMatrix/green_rows_are_pinned` ("T4-A1 is planned, but threatMustBeGreen
   lists it: its test no longer runs"); `TestThreatA1` shows `--- SKIP` and the package would
   otherwise report ok.
8. `threatDecision`'s `case "green": return gateRun` became `return gateSkip`:
   `--- FAIL: TestThreatDecision` (`status "green" without CERTLEASE_THREAT_RED: decision 1, want 0`).
9. `rest[0] >= 'A'` became `rest[0] >= '0'` in `threatTestNameOK`:
   `--- FAIL: TestThreatTestNameRule` (`threatTestNameOK("T4-A1", "TestThreatA10") = true, want false`).
10. `if l != trimmed {` became `if false {` in `parseThreatRows`:
    `--- FAIL: TestThreatParse/indented_row` (`problems [], want one with "indented"`).

The two files these mutants touched were equal in sha256 before and after each: threat_test.go
`5e11cc5b3adb8fcc16a78aef8b00246fd07444720134641e63d47346718fb2b0`, threat-matrix.md
`9ae70fa126feb329d1ebd970b5a5d193f77223e91a6a4bb5ecf3056b3e1a9ce7`.

## Checks run

- `go vet ./internal/signer/` and `gofmt -l internal/signer` empty.
- `go test -race -count=1 -timeout 15m ./internal/signer/` after the fix round: ok (563 s).
  `./internal/directory/` was run with `-race` before the round (20 s, ok) and is unchanged. The
  rest of `./...` is left to CI.
- golangci-lint v2 from the CI configuration over `./internal/signer/...` for GOOS linux, windows
  and darwin: 0 issues each.

## Deviations from the plan

- `plan_head_after` names the H2 commit: the record is part of the fix-round commit and cannot hold
  its own hash. `commits: 3` counts that commit.
- The H2 verify's final `go test ./...` was not run locally (two executors share the machine); the
  packages the plan touches or mutates were run with `-race`, and CI runs everything else.
- The document's adversary A text was corrected after the first push: an admin key cannot
  authorize a policy edit (the roots sign policies), one admin signature suffices for a revocation,
  and a quorum of admin signatures on an issue request mints a certificate directly.

## What stays UNVERIFIED

- That each red body tests the attack the way its owning plan will build the defence. `TestThreatA3`
  assumes a narrowing that reuses the staged widening's version number (prev the SHA-256 of the
  version in force); 04-09 decides the numbering and rewrites the body in its own RED commit if it
  chooses otherwise. `TestThreatA2` and `TestThreatA3` also assume that a pending widening takes
  effect once the clock passes the timelock without a further call; 04-09 may change that.
- The CLI and agent rows (T4-L1a, T4-L1b): no test. Their tests will not live in internal/signer,
  where `green_rows_have_tests` looks, and `threatGate` is not visible outside that package.
- That the socket leaf covers every route a compromised server has to the signer: it covers the
  directory install only.
