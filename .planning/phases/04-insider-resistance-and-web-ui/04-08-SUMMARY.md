---
phase: 04-insider-resistance-and-web-ui
plan: 08
subsystem: directory-approvals
tags: [directory, roles, approvals, authorize, signer, audit-verify, threat-matrix]
status: partial
requires: []
provides: [Role.Approvals and Role.Approvers in the directory, directory.MaxRoleApprovals, directory.ErrApprovalRequired, the fail-closed Authorize, test/vectors/directory_approvals_v1.json]
affects: [04-08 C2, 04-09, 04-13]
requirements-completed: []
actuals:
  tasks: 1         # C1 of 2 (C2 follows)
  commits: 6       # 5 measured by git rev-list --count 4666925..HEAD before the last record commit, plus it
plan_head_before: 4666925f1c69c6dc3cc9298856fbc8153cfdad87
plan_head_after: 8bcf622267317f898772b470e510164b14c32ffd    # the commit the last record commit sits on
---

# Phase 04 Plan 08: approvals per role and the change classifier, Summary

The plan runs in two slices, C1 then C2. This file holds C1; C2 (`Classify`) follows, so the plan stays
`partial`. `requirements-completed` stays empty.

## C1: role approvals and approvers

Base: `4666925f1c69c6dc3cc9298856fbc8153cfdad87`. Branch `p04/08-c1-role-approvals`.

**What changed.**
- `Role` gains `Approvals` (`approvals`, 0 to `MaxRoleApprovals` = 3) and `Approvers` (`approvers`, the
  name of a group), after `groups`, both omitted at zero.
- `Validate` refuses a count above 3, approvers without approvals, approvals without approvers, an
  approvers name that is no group, and a machine (active or disabled) that names a role with approvals.
  It does not look at the approver group's size.
- `Authorize` leaves a role with approvals out of a login for all roles, and answers an explicit request
  for one with `ErrApprovalRequired`, which wraps `ErrRoleNotGranted`. A role the user does not hold is
  refused as before, without saying that it needs approvals.
- `Diff` appends `approvals=N approvers=G` to a role's line only when approvals is above 0.
- No production code of the signer, server, CLI or agent changed.
- docs/security/threat-matrix.md: T4-A14 is green and names `TestApprovalRoleLogin`;
  `threatMustBeGreen` lists it. The plan put the row in a later tracking edit; it is in this pull
  request instead. The test calls no `threatGate`. That file and internal/signer/threat_test.go are
  outside C1's file list.

**Callers of `Authorize` and other places that read roles**, and what each does with a role that needs
approvals:

| Place | With a role that needs approvals |
|---|---|
| Signer login (internal/signer/login.go) | refuses it `role_not_granted`; a login for all roles leaves it out (tested) |
| Audit verify (internal/audit/verify.go) | calls the same `Authorize`, so it refuses a login entry that used one, explicit or implicit (tested) |
| Server login options (internal/server/login.go, both calls) | does not offer it (tested) |
| Server account page (`newAccountPage`) | starts from the same `Authorize(user, nil)`, so it drops out (tested). A user whose roles all need approvals reads "No roles yet" there, for 04-13 to word (read from the code, not tested) |
| Server login begin and approval page | do not call `Authorize`; a request naming the role reaches the passkey page and the signer refuses it, as for a role the user does not hold. A login that names no roles shows "all your roles" on the approval page (internal/server/login.go, about line 510) also when an approval role is left out, for 04-13 to word |
| `certlease login` | chooses among the server's options; `--role` with such a role says the user does not hold it, and a user with only such roles is told they hold no role |
| `userRoles`, `roleGrants`, the per-user bounds in `Validate` | still count it |
| `CheckPolicy` | checks it against the CA caps as any role |
| `AccountPrincipals` and host rendering | still render its principals, by design (tested) |
| `MachineGrant` (signer, audit) | has no check of its own; `Validate` refuses a machine that names such a role, and the signer's load and install and audit verify read directories through `Parse` |
| `certlease machine add` | checks only that the role exists; `Validate` then refuses before anything is signed |
| `certlease group remove` | looks only at the groups roles are granted to; removing an approver group is refused by `Validate` before anything is signed |

The gate is on the role at login, not on its principals: no new plain login can use the role, but a
principal that another role without approvals also grants stays reachable through that role. An issue
signed by the admin quorum takes its principals from the request, and a certificate issued before the
role gained approvals stays valid until it expires or is revoked, as when a role is taken from a user.

**Tests.** `TestValidate` (8 new leaves), `TestAuthorize` (4, the two gate leaves with 1 and 2
approvals), `TestDiff` (2), `TestDirectoryApprovalsVector`, `TestApprovalRoleLogin` (5 leaves),
`TestRoleApprovalsFitEvidence`, `TestLoginOptionsApprovalRole` (2 leaves), `TestAccountApprovalRole`.
The vector is a seed of `FuzzParseDirectory`.

The new vector's SHA-256 is `c22c82cce2cf669acd29e33bfa0c0396b7899bc07895c258ed84c9458f44f31f`. The
existing directory vectors are unchanged: `directory_v1.json`
`3785ec3e181b13953c2023e93fcc1be3e5abf29d24d4e3717cd2340fffe20d2a`, `directory_hosts_v1.json`
`15ff5d5638496cefda98dad7d70bc6e4ee77bea04078db3be9375386aeeada3a`.

**RED and GREEN.** RED (a2d0aaf, the fields declared and not encoded) failed on assertions at every new
leaf except `approvals_zero_unchanged` and `TestRoleApprovalsFitEvidence`, which pass without the
change. c67ae62 corrects one assertion of the RED commit (`audit_export_verifies` read the report's
`issue` count, which does not count login entries); run with the production files of that commit, the
three leaves of `TestApprovalRoleLogin` still failed. GREEN on 0f156fa, which edits no test. 8bcf622
adds tests of behaviour that 0f156fa already has, so they pass on it; the mutants show what each
catches.

**Verify.** gofmt and vet clean; the named tests with `-race` exit 0; `FuzzParseDirectory` 60 s, no
failure and no corpus file; `go test -race -count=1` on internal/directory, internal/signer,
internal/server and internal/trust; golangci-lint v2.14.0 for linux, windows and darwin, 0 issues. With
the tests of 8bcf622, again: gofmt and vet clean, `-race` on internal/directory, internal/signer and
internal/server, and the same lint over those three, 0 issues. The full `./...` suite is left to CI.

**Mutants** (single lines, never committed; the file's sha256 equal before and after; 1 to 5 on
0f156fa, and 2, 3, 6 and 7 with the production files of 0f156fa and the tests of 8bcf622):
1. `case r.Approvals > MaxRoleApprovals:` to `case r.Approvals > 4:`:
   `--- FAIL: TestValidate/approvals_above_max_refused`.
2. `selected = slices.DeleteFunc(effective, d.needsApproval)` to `selected = effective`:
   `--- FAIL: TestAuthorize/approval_role_not_implicit` and
   `--- FAIL: TestLoginOptionsApprovalRole/approval_role_not_offered`; with 8bcf622 also
   `--- FAIL: TestApprovalRoleLogin/audit_refuses_implicit_login_with_approval_role` and
   `--- FAIL: TestAccountApprovalRole`.
3. `if d.needsApproval(r) {` to `if false && d.needsApproval(r) {`:
   `--- FAIL: TestAuthorize/approval_role_explicit_refused` and
   `--- FAIL: TestApprovalRoleLogin/plain_login_explicit_approval_role_refused`; with 8bcf622 also
   `--- FAIL: TestApprovalRoleLogin/audit_refuses_explicit_login_to_approval_role`.
4. `if r.Approvals > 0 {` in `roleText` to `if r.Approvals >= 0 {`: `--- FAIL: TestDiff/genesis` and
   `--- FAIL: TestDiff/role_added_and_changed`.
5. `if roles[rn].Approvals > 0 {` to `if false && roles[rn].Approvals > 0 {`:
   `--- FAIL: TestValidate/machine_names_approval_role_refused`.
6. `MaxRoleApprovals = 3` to `MaxRoleApprovals = 2`: `--- FAIL: TestValidate/approvals_max_is_three`.
7. `r.Approvals > 0` to `r.Approvals > 1` in `needsApproval`:
   `--- FAIL: TestAuthorize/approval_role_not_implicit` and
   `--- FAIL: TestAuthorize/approval_role_explicit_refused`.

**UNVERIFIED.** How a directory that sets the fields behaves across older binaries (they refuse unknown
fields when parsing; none exists yet, and no command writes the fields).
