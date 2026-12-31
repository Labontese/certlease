# Phase 4 threat matrix

This document lists the attacks that Phase 4 (insider resistance and the web
UI) defends against, one row per threat test. It was written before the
defences, as the roadmap asks: the threat tests come first, and each later
plan makes its rows pass.

Every row is a test at the **signer** (or, for the log rows, a test that the
owning plan names later). The signer is the last line: a compromised
`certlease-server` or a malicious admin reaches it through the same socket
and the same install, login and revoke paths as an honest client, so the
tests drive those paths directly and never go through the server or the CLI.

## Adversaries

| Letter | Adversary | What they can do |
|---|---|---|
| A | One malicious admin | Holds one admin key. What that key can do alone depends on the policy's admin quorum. A directory installs only with a quorum of admin signatures. A quorum of admin signatures on an issue request mints a certificate directly (`verifyAdminEvidence` in `internal/signer/evidence.go`; the principals come from the admin-signed request and are checked against the CA profile's rules only), which at quorum 1 is one admin alone and involves no directory change that a timelock could delay. One admin signature suffices for a revocation, whatever the quorum says. An admin key cannot authorize a policy edit or a bundle: the roots sign those. T4-A13a and T4-A14 name the letter A but are attacked by an ordinary user with a passkey; see the notes under the table. |
| B | A compromised `certlease-server` or browser session | Sends any request a well-formed client can send to the signer's socket, and replays or edits anything the browser holds. It holds no admin or CA key. |
| D | A writer of `signer.db` | Can change, delete or roll back the signer's state file between runs, but cannot sign. |
| L | An operator who forks or shrinks the log | Serves an older or a divergent copy of the audit log to a client or a host agent. |

Out of scope, because no software control can stop them:

- the root threshold acting together;
- the full admin quorum acting together;
- an attacker who controls the signer host's process while it is unlocked.

## How to read the table

Each row has an ID (`T4-` and the adversary letter), the level the test runs
at, the attack in short, the test or tests that name it, the plan that owns
the row, a status and the open owner question the row waits on, if any. A
test passes only when the attack fails.

| Status | Meaning |
|---|---|
| green | The attack is refused on main today. The test runs in CI and pins that. |
| red | The attack can already be written against today's API and it works. The test body exists and fails on an assertion; it is skipped unless `CERTLEASE_THREAT_RED=1` is set. The owning plan makes it pass and flips the row. |
| skeleton | The attack needs an API that a later plan defines. The test is always skipped, and fails if its row is marked green while it still has no body. |
| planned | The test lives in a later plan and is named by it. No test exists yet. |

The status column decides what CI does: `threatGate` in
`internal/signer/threat_test.go` reads it at test time. A deleted row fails
its test, except a planned row, which has no test yet. `TestThreatMatrix`
fails when a gated test names an ID this table lacks, when a green row names
a test that does not exist in `internal/signer`, or when the table is
malformed: it must be one header, one rule and then the rows, with no
indented or stray table line, and each row's ID, level, status and plan must
be well formed. Red, skeleton and planned rows may lag behind main: a later
plan that makes a row pass does not have to edit this document in the same
pull request, and the status changes in a tracking edit afterwards.

A green test that stops running would leave the package passing, so
`threat_test.go` also keeps a short list of the rows that must be green
(`threatMustBeGreen`), and `TestThreatMatrix` fails when a listed row is not
green here or a green row is not listed. Flipping a row to green therefore
also means adding it to that list.

**Test names.** A test name that starts with `TestThreat` must be
`TestThreat` followed by the row's own ID without `T4-`, and then by nothing
or by a suffix that starts with an upper-case letter. `TestThreatA1Socket`
is a name of T4-A1; `TestThreatA10` and `TestThreatA13a` are not. A name that
does not start with `TestThreat` is allowed: the plan that owns a row may name
its own test.

To see the red rows fail:

```
CERTLEASE_THREAT_RED=1 go test -count=1 -run '^TestThreat' ./internal/signer/
```

"Waits on" names an open owner question by its topic. No test body assumes an
answer to one.

## Threat rows

| ID | Adversary | Level | Threat | Test | Plan | Status | Waits on |
|---|---|---|---|---|---|---|---|
| T4-A1 | malicious admin | signer | one admin alone installs a widening directory while the policy asks for two | `TestThreatA1`, `TestThreatA1Socket` | 04-01 | green | none |
| T4-A2 | malicious admin | signer | a single admin's widening (quorum 1, timelock set) grants access before the timelock has run out | `TestThreatA2` | 04-09 | red | none (the test sets the timelock itself) |
| T4-A3 | malicious admin | signer | a pending widening still takes effect after the admins have installed a narrowing built on the version in force | `TestThreatA3` | 04-09 | red | none |
| T4-A4 | malicious admin | signer | a pending change survives a cancel by one admin, or is cancelled by someone who is not an admin | `TestThreatA4` | 04-09 | skeleton | none |
| T4-A5 | malicious admin | signer | one document that grants and removes at once slips its widening past the timelock (refusal `directory_mixed_change`) | `TestThreatA5` | 04-09 | red | none |
| T4-A6 | malicious admin | signer | a browser identity becomes admin X without X's own signature, even with the rest of the quorum | `TestThreatA6` | 04-12 | skeleton | none |
| T4-A7 | malicious admin | signer | a requester approves their own JIT request, directly or through a second account | `TestThreatA7` | 04-13 | skeleton | none |
| T4-A8 | malicious admin | signer | one approval yields two certificates, even after the record of its use is deleted | `TestThreatA8` | 04-13 | skeleton | none |
| T4-A9 | malicious admin | signer | a request edited after approval (principals, lifetime, roles or subject) is still honoured | `TestThreatA9` | 04-13 | skeleton | JIT key binding |
| T4-A10 | malicious admin | signer | a JIT certificate lives longer than its approval, or an expired approval is still redeemed | `TestThreatA10` | 04-13 | skeleton | JIT windows |
| T4-A11 | malicious admin | signer | an approval still counts after its approver has left the approver group | `TestThreatA11` | 04-13 | skeleton | none |
| T4-A12 | malicious admin | signer | one admin lifts a revocation at quorum 2, or anyone lifts the revocation of a CA, ops or log key | `TestThreatA12` | 04-11 | skeleton | un-revoke scope |
| T4-A13a | malicious admin | signer | a revoked user logs in again before the directory that disables them is installed | `TestThreatA13a` | 04-11 | red | none |
| T4-A13b | malicious admin | signer | a directory that keeps a revoked subject active takes effect without the timelock | `TestThreatA13b` | 04-11 | skeleton | none |
| T4-A14 | malicious admin | signer | a plain login reaches a role that requires approvals | `TestApprovalRoleLogin` | 04-08 | green | none |
| T4-B1 | compromised server | signer | a compromised server marks a request approved with no approver assertion | `TestThreatB1` | 04-13 | skeleton | none |
| T4-B2 | compromised server | signer | an assertion given for a login is accepted as an approval | `TestThreatB2` | 04-13 | skeleton | none |
| T4-D1 | signer.db writer | signer | a signer.db set back to an earlier signed state starts without an anchor at least as new (while a legitimate restore with a valid anchor must still start) | `TestThreatD1` | 04-06 | skeleton | witnessed start |
| T4-D2 | signer.db writer | signer | a writer of signer.db deletes pending changes or subject barriers, and the start does not rebuild them from the log | `TestThreatD2` | 04-09, 04-11 | skeleton | none |
| T4-D3 | signer.db writer | signer | a rolled-back signer.db that lost revocations signs a KRL or a checkpoint before its start is anchored (while a legitimate restore with a valid anchor must still publish) | `TestThreatD3` | 04-06 | skeleton | witnessed start |
| T4-L1a | log operator | CLI | the CLI accepts a forked or shrunk log, or refuses a log-key change a root-signed bundle made | named by 04-04 | 04-04 | planned | how the CLI proves the latest state |
| T4-L1b | log operator | agent | a host agent served a forked or shrunk log raises no alert | named by 04-05 | 04-05 | planned | none |

## Notes on single rows

- **T4-A1** and **T4-A14** are the rows that are green today. T4-A1 is
  pinned at the signer and over its Unix socket. The signer test verifies
  the audit export before the attack and after each step; the socket test
  checks the installed directory through `GetDirectory` and does not verify
  the export. The requirement behind it is AUTHZ-03; the rows below track
  AUTH-05, AUTHZ-04 to AUTHZ-07 and VIS-02 without satisfying them.
- **T4-A13a and T4-A14** keep the letter A, but the attacker is an ordinary
  user with a passkey, not an admin: T4-A13a is a revoked user logging in
  again, and T4-A14 is a user reaching a role that requires approvals with a
  plain login.
- **T4-A3** assumes a narrowing that reuses the staged widening's version
  number, with `prev` the SHA-256 of the version in force. The numbering is
  the owning plan's to decide; the test body may be rewritten with it.
- **T4-A13a** contradicts a test that pins today's behaviour on purpose:
  `TestRevokeSubject/revoke_user_login_between_revoke_and_disable` asserts
  that a login between a subject revoke and the disabling install is issued.
  The owning plan changes that leaf when it closes the gap.
- **T4-D1 and T4-D3** are skeletons, not red rows. A restart from a snapshot
  is also what a legitimate restore does, so a test that decides between the
  two belongs to the plan that defines the anchor. That plan writes both
  bodies, each with a twin in which a legitimate restore with a valid anchor
  starts and publishes.
- **T4-A14** is not one of the earlier research rows; 04-08 added its test
  in a file of its own. `TestApprovalRoleLogin` calls no `threatGate`, so it
  runs whatever its row says. It covers the plain login: no new plain login
  can use a role that requires approvals, and no approval flow exists yet.
  An issue signed by the admin quorum takes its principals from the request,
  and a certificate issued before the role gained approvals stays valid until
  it expires or is revoked, as when a role is taken from a user.

## What is not verified

- That each red body tests the attack the way its owning plan will build the
  defence. The owning plan may rewrite the body and rename a refusal.
- The CLI and agent rows (`T4-L1a`, `T4-L1b`): no test exists yet.
- That the socket test covers every route a compromised server has to the
  signer. It covers the directory install only.
