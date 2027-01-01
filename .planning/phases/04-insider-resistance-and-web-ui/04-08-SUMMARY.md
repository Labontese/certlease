---
phase: 04-insider-resistance-and-web-ui
plan: 08
subsystem: directory-approvals
tags: [directory, roles, approvals, authorize, signer, audit-verify, threat-matrix]
status: complete
requires: []
provides: [Role.Approvals and Role.Approvers in the directory, directory.MaxRoleApprovals, directory.ErrApprovalRequired, the fail-closed Authorize, test/vectors/directory_approvals_v1.json, directory.Classify]
affects: [04-09, 04-13]
requirements-completed: []
actuals:
  tasks: 2         # C1 and C2
  commits: 13      # C2, MEASURED: git rev-list --count a58a6c0..HEAD with the last record commit; the plan correction, the merge of main (59cbe6c) and the counter commit included (C1: 6 on 4666925, squashed by #202)
plan_head_before: e72438e7f6a23637a1cec988b2f9df97f8d44626   # C2's base
plan_head_after: 3a07d5564825ede77f762ce8ca5adcd5732a95f0    # the commit the last record commit sits on
---

# Phase 04 Plan 08: approvals per role and the change classifier, Summary

The plan ran in two slices, C1 then C2, with one section each below. `requirements-completed` stays empty.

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

## C2: the change classifier

Base: `e72438e7f6a23637a1cec988b2f9df97f8d44626`. Branch `p04/08-c2-classify`.

**What changed.** internal/directory/classify.go is new. Nothing calls it yet; 04-09 is its first caller.
No existing test, golden or vector changed; fuzz_test.go gains `FuzzClassify`.

**Signature.**

```go
func Classify(old, next *Directory) (widening, narrowing []string)
```

Both lists are sorted. `old` nil means genesis. It writes neither directory. An empty widening list means
`next` grants nothing that `old` did not.

**Reason format**, one line per changed object and field (`X`, `A`, `P`, `E`, `U`, `G`, `R` are names,
`a` and `b` values, `D` the first 16 bytes of a credential ID's SHA-256 in hex, `F` the changed credential
fields among `alg`, `spki`, `backup_eligible` and `backed_up`, in that order and joined by commas, `K` a key
as `type SHA256:fingerprint`):

| Object | Reasons |
|---|---|
| user | `user X: added`, `removed`, `status a -> b`, `credential id-sha256=D added`, `removed`, `changed F` |
| group | `group X: member U added`, `removed` |
| role | `role X: added`, `removed`, `principal P added`, `removed`, `extension E added`, `removed`, `user U added`, `removed`, `group G added`, `removed`, `max_ttl_seconds raised a -> b`, `lowered a -> b`, `approvals raised a -> b`, `lowered a -> b`, `approvers changed a -> b` |
| host group | `host_group X account A: added`, `removed`, `role R added`, `removed` |
| host | `host X: added`, `removed`, `status a -> b`, `host_group a -> b`, `key K added`, `removed`, `principal P added`, `removed` |
| machine | `machine X: added`, `removed`, `status a -> b`, `key changed K -> K`, `role R added`, `removed`, `max_ttl_seconds raised a -> b`, `lowered a -> b`, `resulting max TTL raised a -> b` |
| installation ID | `installation_id: changed a -> b`, `installation_id: cleared a` |

The lists are the verdict; the texts are for people. A caller should test whether `widening` is empty (a
mixed change fills both lists) and not parse the lines.

**Rules as built**, beyond the plan's list:
- An empty group, or a host group without accounts, added or removed is neutral: neither grants anything.
- A machine's resulting TTL going down has no reason of its own; the change that lowered it has one.
- The verdict is conservative: a member added to a group that no role names is a widening, and so is a
  short role added to a machine, whose certificate may gain principals while its lifetime gets shorter.

**Tests** (internal/directory/classify_test.go): `TestClassify` (47 leaves, each rule with its reverse),
`TestClassifySound` (62 mutations), `TestClassifyNarrowingOnly` (25), `TestClassifyCompound` (6,000
fixed-seed sequences: 3,887 pass `Validate`, 1,201 of those change something with an empty widening list;
then 2,000 sequences of narrowing mutations alone: 1,097 are valid and change something, and each reports a
narrowing and no widening), `TestClassifyFieldCoverage` (every directory type; it also changes each field
and checks the verdict), `TestClassifyMutationSet` (using the mutation set does not change what a later use
of it inserts) and `FuzzClassify`.

The oracle in the test asks `Authorize` (one role at a time; a role with approvals on a copy with its
approvals cleared), `Credential`, `MachineGrant`, `AccountPrincipals` and `HostPrincipals`. `Classify`
calls none of them.

**RED and GREEN.** RED (9c72faf, a stub that answers `unclassified` in both lists) failed on assertions
in all five tests: every `TestClassify` and `TestClassifyNarrowingOnly` leaf, the unchanged-directory
control of `TestClassifySound` (its mutations pass against a stub that always reports a widening),
`TestClassifyCompound` on its floor, and `TestClassifyFieldCoverage` for every type but `Credential`. GREEN
on ff09a2e, which edits no test. ee62c90 adds two leaves for behaviour ff09a2e already has, so they pass
on it; mutant 6 shows they fail without it. 1d54886 changes a doc comment.

Second RED: d4bbce2 failed on assertions in `TestClassifyMutationSet` (every `user_added` shared one
credential slice, which `credential_removed` then cleared) and in three credential leaves of `TestClassify`
(a changed credential's reason did not name the fields). 802b4f7 gives each added user its own slice (a test
file only); 24a11a9 names the fields and corrects the doc comment, and edits no test. 3a07d55 adds the leaf
`machine_disabled_and_role_removed_narrows_only` and the narrowing sequences for behaviour already there;
mutant 7 shows the leaf fails without it.

**Verify.** On 3a07d55: vet and gofmt clean; the `TestClassify` tests with `-race` exit 0;
`go test -race -count=1 ./internal/directory/` passes; `FuzzClassify` 60 s, no failure and no corpus file;
golangci-lint v2.14.0 for linux, windows and darwin on internal/directory, 0 issues. Every package that
imports internal/directory passed `go test -race -count=1` at 1d54886 (wire, audit, the six under
internal/agent, signer, server, cmd/certlease, cmd/certlease-agent); the later commits of this slice change
only internal/directory, and nothing calls `Classify`. The full `./...` suite is left to CI.

**Mutants** (single lines in classify.go as of 24a11a9, never committed; its sha256 equal before and after):
1. Added role principals not reported: `--- FAIL: TestClassify/role_principal_added_widens`.
2. The role TTL comparison inverted: `--- FAIL: TestClassify/role_ttl_raised_widens`.
3. A changed credential reported as narrowing only: `--- FAIL: TestClassify/credential_changed_both`,
   `credential_flag_alone_both` and `credential_fields_named_in_order_both`.
4. Lowered approvals not reported: `--- FAIL: TestClassify/approvals_lowered_widens`.
5. A host-group move reported as narrowing only: `--- FAIL: TestClassify/host_group_move_both`.
6. The machine's resulting TTL not compared:
   `--- FAIL: TestClassify/machine_role_removed_raises_ttl_both`,
   `machine_role_deleted_raises_ttl_both` and `approvals_set_off_machine_raises_ttl_both`.
7. The resulting TTL rule no longer requires the machine to be active in the new version:
   `--- FAIL: TestClassify/machine_disabled_and_role_removed_narrows_only`.

Mutants 1 to 6 also failed `TestClassifySound` and `TestClassifyCompound`. Mutant 7 passes both: it reports a
widening that grants nothing, which is not unsound, and no generated narrowing sequence reached the case.

**Deviations from the plan.**
- The plan's first rules called a role removed from a machine a narrowing only. That was unsound: a machine
  gets all its roles at once and the smallest TTL among them and itself, so removing a short role can raise
  the TTL it has for the roles it keeps (3600 s own, roles of 3600 and 60: from 60 to 3600). It was found before
  the build, the plan was corrected on 2026-12-31 (f98e6f6), and the slice is built to the corrected rules.
- The slice passed the plan's stop rule of about 1,500 changed lines. The work stopped there, and the limit
  was raised to 1,700 instead of cutting tests. Later changes took it past that, under a limit of 1,850: it
  is 1,726 changed lines without `.planning/`, 269 of code and 1,457 of tests, against the plan's estimate of
  650 to 1,000.
- More leaves and mutations than the plan names.

**Notes for 04-09.**
- The verdict is about what the two documents grant. It says nothing about state the signer or a host keeps
  from earlier versions, nor about access the signer or a host was holding back.
- A reduction, or a change of version only, can end such a holding back. Examples: a machine or host key held
  after a certificate revoke (`cert.MachineCertHeld` and the hold in internal/cert/hostrecent.go); an
  installed directory that the policy in force no longer authorizes; two host entries that match one host; a
  stored directory where a machine's roles give more than `cert.MaxPrincipals` principals (the signer refuses
  to issue to it, and refuses to install such a directory today), where removing a role lets it be issued to;
  the break-glass block withheld while the account is mapped.
- In all of these but the break-glass block, the grants were stated by an earlier directory version. The
  block's key comes from the trust bundle, and the agent adds the block once the account is no longer mapped
  (internal/agent/apply/apply.go, `breakglassFor`), so a pure narrowing can open it. 04-09 decides whether any
  of these must wait.
- When removing a role would raise a machine's resulting TTL (as in an urgent removal of a short role), the
  change is a narrowing only if the machine's own TTL is lowered enough in the same change, or the machine
  is disabled.

**UNVERIFIED.** Compound changes that need a shape the built directory lacks (`TestClassifyCompound` and
`FuzzClassify` edit that one directory). How often the verdict calls a harmless change a widening on real
directories: seen only once 04-09 uses it.
