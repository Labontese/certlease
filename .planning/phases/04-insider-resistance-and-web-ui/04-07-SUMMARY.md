---
phase: 04-insider-resistance-and-web-ui
plan: 07
subsystem: directory-recovery
tags: [directory, resign, admin-route, trust-bundle, audit-verify]
status: partial
requires: []
provides: [GET /api/v1/admin/trust/{version} and Client.AdminTrustVersion, the last-installed-directory line and the last_directory_version and last_directory_sha256 JSON fields of certlease audit verify, the walk back over the trust bundle chain that names the policy a served directory verifies under]
affects: [04-07 R3, R4]
requirements-completed: []
actuals:
  tasks: 3         # R1, R0 and R2 of 5 (R3 and R4 follow)
  commits: 8       # R2, MEASURED: git rev-list --count 3d4d204..HEAD with the last record commit (R1 and R0: 5 on b541fc8, squashed into #198)
plan_head_before: 3d4d20498d253e49503fb58102a199770253a352   # R2's base
plan_head_after: e421b5ee670a30f0e1c8a49d72077814dc19ce77    # the commit the last record commit sits on
---

# Phase 04 Plan 07: directory recovery after an admin-set change, Summary

The plan runs in five slices, merged in the order R1, R0, R2, R3, R4. R1 and R0 share one pull request
(both are small and share no file). The sections below hold the slices merged so far; the plan stays
`partial` until R4. `requirements-completed` stays empty: AUTHZ-03 completes with 04-09.

## R1: the admin trust-by-version route

Base: `b541fc875ccc701ff377c038dc93ae47888b802a`. Branch `p04/07-r1-r0-trust-route-audit-directory`.
Light slice: tests and change in one commit (c3dbfce).

**What changed.**
- `GET /api/v1/admin/trust/{version}` (internal/server/trustversion.go, registered in server.go behind
  `requireAdmin` and the admin rate limit) answers the installed trust bundle of that version, its
  signatures, its policy and the policy signatures, in the `TrustResponse` shape with `bundle_version`
  set to the version asked for. The directory version and the custody list, which describe the signer's
  current state, are empty in every answer.
- The installed version comes from the status the server already holds (no signer read); an earlier one
  from the signer's `GetBundle` under `signerCallTimeout`, which takes the agent share by method. The
  signer's answer must be the version asked for and its policy must parse, as `bundleItems` requires for
  a host agent; otherwise 503, logged.
- A version that is not a decimal number from 1 (`0`, `01`, `+1`, `1.5`, one over 20 digits or above
  uint64) is 400 `malformed version`; one above the installed version is 404 `no such version`; a
  signer failure is 503.
- internal/serverclient/admin.go: `AdminTrustPath`, `AdminTrustVersionPath(v)`, the two refusal texts
  and `Client.AdminTrustVersion`, which wraps `AdminJSON` and returns the answer as the server sent it
  for the CLI to verify (R2).
- The comment that lists `GetBundle`'s callers (internal/server/signer.go) now names three: the state
  route, the KRL refresh (`previousOpsFloor`, 03-13c) and the new route. The plan said one caller; main
  has had the second since 03-13c.

**Tests.** `TestAdminTrustVersion` (internal/server/trustversion_test.go), 9 leaves. The fixture
gives each of the three bundle versions a bundle, bundle signatures, policy and policy signatures of
its own (the policy is the base policy with that version and a successor's prev), in this test's
environment only; the shared fake is unchanged.
`serves_installed_version` (versions 1 and 2 from the signer, each answered with exactly its own four
documents, no current state in the answer, the custody header present),
`serves_current_version` (version 3 from the status, exactly its own four documents, no signer read),
`version_above_installed_not_found`, `version_zero_or_malformed_refused` (ten spellings, no signer
read), `signer_answers_other_version_503`, `signer_policy_not_parsing_503`, `signer_failure_503` (a
bundle the signer does not have, and no status at all), `requires_admin` (no signature and a signature
by a non-admin key, both the uniform 401, no signer read), `admin_limiter_429` (the admin burst of 20
answered, the 21st is 429 with Retry-After and costs no signer read). The three 503 leaves that follow
a signer read also check the log line `admin trust bundle` (WARN, the version, the reason). The status
failing is answered 503 without a log line, as `handleTrust` and `handleHostsStatus` answer it; the
plan's "logged" is met for the signer-answer cases and no log was added there.
`TestNoNonPasskeySignInRoute` lists the new route in `otherRoutes`. `TestAdminTrustVersion`
(internal/serverclient/trustversion_test.go), 4 leaves: the path, the decoded answer over a signed GET,
a body over the response limit refused (`ErrResponseTooLarge`), a 404 as an `*HTTPError` naming
`AdminErrNoSuchVersion`.

**Verify** (the plan's command without its final `./...`): gofmt and vet clean;
`go test -race -count=1 -v -run '^(TestAdminTrustVersion|TestNoNonPasskeySignInRoute)$' ./internal/server/`
exit 0; `go test -race -count=1 ./internal/server/ ./internal/serverclient/` exit 0 (server 132 s).
CI runs the rest.

**Mutants** (added in the fix round, single lines on c3dbfce's code, never committed; the sha256 of
trustversion.go, `f6f44744ca2c2433768413b972730a453ddcd50f2752624d8a402a5ce8ca32cd`, and of server.go,
`747fc2d6178af0313373f37f9467778e91a9751721a1ac6afa35a91251e00c3c`, equal before and after each restore):
1. An earlier version answered with the current policy and policy signatures, `resp.Bundle,
   resp.BundleSigs, resp.Policy, resp.PolicySigs = b.Bundle, b.BundleSigs, b.Policy, b.PolicySigs`
   replaced by `resp.Bundle, resp.BundleSigs = b.Bundle, b.BundleSigs`:
   `--- FAIL: TestAdminTrustVersion/serves_installed_version`.
2. The admin rate limit removed from this route only, `s.rateLimited(s.adminLimit, false,
   s.requireAdmin(...))` replaced by `s.requireAdmin(...)` in its `mux.Handle` line:
   `--- FAIL: TestAdminTrustVersion/admin_limiter_429`.

## R0: audit verify names the installed directory

Base: the same. Full-care slice: RED first, then the change, then the mutants.

**What changed (cmd/certlease/audit.go only).**
- `certlease audit verify` reads the export once, through `io.TeeReader` into a `directoryTap`, and
  `audit.Verify` consumes the stream as before. The tap splits the stream into lines as the verifier's
  scanner does and, for each leaf of kind `directory_install`, keeps the entry's version and the SHA-256
  of its directory bytes, taken from the decoded leaf (`tlog.DecodeDirectoryInstallBody`): the bytes the
  checkpoint's Merkle root covers, not the line's informational `decoded.directory` field and not the
  file read a second time. The last one in log order wins, which is file order because the verifier
  refuses an entry out of order.
- After a successful verification it prints one line after the checkpoint line and before the closing
  "not checked:" note: `last installed directory: v<N>, sha256 <hex>`, or `last installed directory:
  none (this log installs no directory)`. The hash is lowercase hex over the directory bytes, the value
  `certlease directory resign` takes as `--base-sha256` (R3).
- A failed verification returns its error before any output, as before, so no directory line appears.
  A tail the verification does not cover cannot supply the line: the verifier refuses an entry the
  checkpoint does not cover, a second or non-final checkpoint line and any line it cannot parse, and the
  tap's result is read only after it succeeds. A final unterminated line is the checkpoint line (the
  verifier requires it last), never an entry, so the tap does no end-of-stream flush.
- `--json` decision: it gains `last_directory_version` (0 when none) and `last_directory_sha256` (`""`
  when none), so a script need not scrape the text line. Every existing field is unchanged and printed
  as before.
- The `OK:` line, `printVerifyOK` and every existing output line are untouched.

**Tests.** `TestAuditVerifyDirectoryLine` (cmd/certlease/audit_test.go), 6 leaves over a log of two
directory installs built with `logBuilder`: `names_last_installed_directory` (version 2 and the SHA-256
of the second document, the first document's hash absent, the line right after the checkpoint line and
before the closing note, and the same two values in `--json`), `no_directory_installed` (text and
`--json`), `failed_verify_prints_no_directory` (a control: an export of the first three entries names
version 1; then the same file with the second install's entry line added before a checkpoint that does
not cover it is refused, with no stdout in text and in `--json`), `split_reads` (the export fed to
`directoryTap` in pieces of 1, 2, 7, 100, 1000 and 4096 bytes and of the whole length less one, each
naming the same version and hash as a whole read), `large_export_names_last_installed_directory` (a
log of over 300 entries, at least three reads of the verifier's 64 KiB scanner buffer, with the
second install in the middle, through the command), `ok_line_unchanged` (the `OK:` line matched
whole, the `anchored:` line after it). The leaves that run the command call `dispatch` in process
(through the `run` helper), not a built binary. No existing test or golden was edited; none pinned
the whole output.

**RED** (0a1d4e3, tests only; the tests call `dispatch` in process, so no stub was needed; the run
below is of the first four leaves, the only ones the commit held):
`go test -race -v -run '^TestAuditVerifyDirectoryLine$' ./cmd/certlease/` exited 1, every failure an
assertion, no build failure. `names_last_installed_directory`, `no_directory_installed` and
`failed_verify_prints_no_directory` (its control) failed; `ok_line_unchanged` already passed, as it
pins what must not change.

**GREEN** (af3eaac, no test changed): the same run exited 0, all four leaves passing.

**Verify** (the plan's command without its final `./...`): gofmt and vet clean; the run above exit 0;
`go test -race -count=1 -timeout 15m ./cmd/certlease/` exit 0 (396 s). `golangci-lint` v2 over
`./cmd/certlease/... ./internal/server/... ./internal/serverclient/...` for linux, windows and darwin:
0 issues each.

**Mutants** (single lines on af3eaac, never committed; the sha256 of audit.go,
`5e183538efc9dbd42bb6c02c8cfa5752e559aa72320a865fce5279971ce4877f`, equal before the first mutant and
after each restore):
1. The first `directory_install` entry taken instead of the last, `t.version, t.sha256 = body.Version,
   trust.SHA256Hex(body.Directory)` replaced by `if t.version == 0 { t.version, t.sha256 = body.Version,
   trust.SHA256Hex(body.Directory) }`: `--- FAIL: TestAuditVerifyDirectoryLine/names_last_installed_directory`.
2. The hash taken over the base64 text instead of the decoded bytes, `trust.SHA256Hex(body.Directory)`
   replaced by `trust.SHA256Hex([]byte(base64.StdEncoding.EncodeToString(body.Directory)))`:
   `--- FAIL: TestAuditVerifyDirectoryLine/names_last_installed_directory`, and also
   `failed_verify_prints_no_directory` through its control.
3. (fix round) `Write` dropping the unfinished line between calls, `t.pending = append(t.pending, p...)`
   replaced by `t.pending = append([]byte(nil), p...)`: `--- FAIL: TestAuditVerifyDirectoryLine/split_reads`.
   `large_export_names_last_installed_directory` does not kill it: the scanner's reads fall between
   the entries that matter, so only the 1-byte to 4096-byte pieces of `split_reads` split a line.
   No mutant survived.

## Fix round of pull request 198

Tests and comments only; no product behaviour changed (audit.go, trustversion.go and server.go are
byte for byte as before, by the hashes above).
- R1: `serves_installed_version` and `serves_current_version` now compare each version's whole answer
  with that version's own bundle, bundle signatures, policy and policy signatures (mutant 1 above);
  `admin_limiter_429` is new (mutant 2); the three 503 leaves that follow a signer read check the log
  line.
- R0: `split_reads` and `large_export_names_last_installed_directory` are new (R0 mutant 3).
- The comments on `GetBundle` at the signer interface and at `budgetSigner.GetBundle` no longer say it
  serves only agents: they name the three callers. A comment in internal/signer/chain.go, outside this
  plan's file list, still describes the 03-07 purpose only and is left as it is.
- The commit-level claims of this record were checked against the tests as they stand: leaf counts (9
  and 6), what each leaf asserts, and that the R0 tests call `dispatch` in process.
- Runs after the round (the plan's verify without its final `./...`): gofmt and vet clean;
  `go test -race -count=1` over `./internal/server/` (112 s), `./internal/serverclient/` and
  `./cmd/certlease/` exit 0; `golangci-lint` v2 for linux, windows and darwin over the three
  packages, 0 issues each.

## R2: which policy signed the base

Base: `3d4d20498d253e49503fb58102a199770253a352` (R1 and R0 merged). Branch `p04/07-r2-base-walk`.
RED first (6dcb021), then the change (e23630b), then the mutants; one more leaf after them (3a1017a).
The fix round below changed the refusal texts.

**What changed (cmd/certlease only).**
- `fetchVerifiedDirectory` accepts exactly the bases it accepted before: the same signature check under
  the policy in force, and the same parse, version and installation checks, now in `servedBase`. Where
  that signature check fails it returns `refuseUnsignedBase`, which always returns an error, so no
  command reads, renders or signs on such a base.
- cmd/certlease/basewalk.go: `walkBase` walks back from the root-verified bundle in force. An earlier
  bundle and its policy count only as the verified predecessor of the one after them
  (`trust.VerifySuccessor`); a policy unchanged from the next version's is not tried again. The walk
  stops at the first earlier policy whose admins and quorum verify the base, at bundle version 1, or
  after 16 earlier versions (`maxBaseWalk`). At bundle version 1 it asks for nothing.
- The first step needs the signatures on the bundle in force, which `serverclient.Client.Trust` does not
  return. They are read again from the public route `GET /api/v1/trust` (not the admin limiter); the
  answer counts only when its documents are the root-verified bundle's and policy's canonical bytes, so
  it supplies signatures only. An answer with other documents stops the walk.
- Three refusals. An earlier policy's admin quorum signed it: the directory version, that policy
  version, the policy in force, the SHA-256 of the served bytes, what that can mean, the check against
  the signer's log and `certlease directory resign` (a command R3 adds), after the checks of
  `servedBase`, so a directory of another installation is still refused as that. No policy's quorum
  signed it back to bundle 1: `errUnsignedBase`. The walk could not tell: both possible causes and what
  stopped it (the signatures or an earlier version could not be read, a 404 that is not the route's own
  with a hint at an older certlease-server, the rate limit's own message on a 429 with no retry, a
  changed bundle, a step that does not verify, or 16 versions passed). The last two refusals keep the
  words "not signed by the policy admins"; the first says which policy's admins signed it.
- `directory sign` and `directory install` of a proposal on such a base are refused the same way.
  knownhosts.go (the login refresh's own check and text) is unchanged.

**Tests.** `TestBaseUnderEarlierPolicy` (cmd/certlease/basewalk_test.go), 20 leaves over `dirEnv` with a
chain of root-signed successor bundles; the fake in dirpipe_test.go now serves the admin trust route and
records the versions asked. Each bundle version has bytes of its own, each changed policy a version of
its own, and some steps keep the policy, so a policy version is not its bundle's version. The plan's 11
leaves: `base_in_force_unchanged` (no walk request; an edit installs),
`base_under_earlier_policy_names_version_and_resign` (an edit refused under policy 1 and under policy 2
with the policy in force 3, the versions asked, nothing signed; a raised quorum too),
`user_list_refuses_with_resign_hint`, `directory_show_refuses_with_resign_hint`,
`base_signed_by_no_policy_names_server` (walked back to version 1; no request at version 1),
`older_server_without_route_names_both_causes`, `earlier_bundle_not_chained_refused`,
`earlier_policy_not_bound_refused` (in both, the base verifies under the version 1 policy the server
sends), `walk_stops_after_16_steps` (attributed at 16 steps, not at 17, 16 requests each),
`walk_rate_limited_names_both_causes`, `base_of_other_installation_refused`. Four more:
`proposal_commands_refuse_with_resign_hint`, `signatures_in_force_unreadable_names_both_causes`,
`earlier_policy_base_of_other_installation_refused` and `second_trust_answer_supplies_signatures_only`
(the second answer of the trust route is another root-signed chain whose version 1 policy names the
base's signer: the walk takes none of its documents and says the bundle changed). Five more came with
the fix round below. No test or assertion that main had was changed; the pinned refusal in
`TestDirectoryPipeline/fake_base_refused` passes as it is.

**RED** (6dcb021, tests and the fake only, the first 14 leaves): `go test -race -v -run '^TestBaseUnderEarlierPolicy$'
./cmd/certlease/` exited 1 on assertions, no build failure. 12 leaves failed;
`base_in_force_unchanged` and `base_of_other_installation_refused` already passed, as they hold what must
not change.

**GREEN** (e23630b, no test edit): the same run with `TestDirectoryPipeline` exited 0.

**Verify** (the plan's command without its final `./...`): gofmt and vet clean;
`go test -race -count=1 -timeout 15m ./cmd/certlease/` exit 0 (387 s). `golangci-lint` v2 over
`./cmd/certlease/...` for linux, windows and darwin: 0 issues each. All of it was run again at 3a1017a:
gofmt and vet clean, the package run exit 0 (385 s), 0 lint issues on each platform.

**Mutants** (single lines on e23630b's code, never committed; the sha256 of basewalk.go,
`4c48c0395aa9a218fa00516db1c7dc80aa983b2a0485f2e23989142e7d3aa407`, equal before the first mutant and
after each restore):
1. The predecessor check skipped, the `trust.VerifySuccessor(...)` line replaced by `_, _ = prev, tr`:
   `--- FAIL: TestBaseUnderEarlierPolicy/earlier_bundle_not_chained_refused`, and also
   `earlier_policy_not_bound_refused`.
2. The step bound off by one, `bundle.Version-v > maxBaseWalk` replaced by
   `bundle.Version-v > maxBaseWalk+1`: `--- FAIL: TestBaseUnderEarlierPolicy/walk_stops_after_16_steps`.
3. The base checked under the policy in force, `directory.VerifySignatures(doc, sigs, earlier)` replaced
   by `directory.VerifySignatures(doc, sigs, pol)`:
   `--- FAIL: TestBaseUnderEarlierPolicy/base_under_earlier_policy_names_version_and_resign`, and also
   five other leaves.
4. The second answer's documents taken, the last return of `bundleInForce` replaced by
   `_, _ = doc, polDoc; return &tr, nil` (run at 3a1017a, on code the fix round has since changed):
   `--- FAIL: TestBaseUnderEarlierPolicy/second_trust_answer_supplies_signatures_only`. It was the only
   leaf to fail then, so before that leaf this mutant survived.

## Fix round of pull request 200

Which bases are accepted and which refused is unchanged; the refusals now say only what was checked.
Test first (07b8fb7), then the change (e421b5e).

- The refusal of a base an earlier policy's admins signed, and the comment in basewalk.go, no longer say
  that the policy changed after it was signed: the signatures show who signed, not when or why. The
  refusal prints the SHA-256 of the served bytes, says they can be the directory left behind by the
  policy change, an old one, or one signed with a removed admin's key, and has the operator compare the
  SHA-256 with the last installed directory that `certlease audit verify` names on an export of the
  signer's log before running `certlease directory resign`.
- `errUnsignedBase` says that no admin quorum, under the policy in force or an earlier one, signed the
  bytes: fewer admins than the quorum may have.
- A second trust answer whose bundle or policy differs from the verified documents is reported as a
  trust bundle that changed while it was read, with the advice to run the command again
  (`errTrustChanged`), not as an earlier version that does not verify.
- An earlier-policy base that does not validate here is reported under that policy's version, not as
  the installed directory. The text for a base under the policy in force is unchanged.
- .planning/STATE.md: 03-14's P11 merged as #191.

**Tests.** Five new leaves: `fewer_than_the_quorum_names_no_quorum`,
`earlier_policy_refusal_states_only_what_was_verified`,
`earlier_policy_base_that_does_not_validate_names_the_policy`,
`second_trust_answer_with_another_policy_says_changed` and `failed_step_escapes_the_servers_text`.
`second_trust_answer_supplies_signatures_only` now expects the changed-bundle text and the shared
`noPolicyText` the new wording; both came with this pull request.

**RED** (07b8fb7): the `TestBaseUnderEarlierPolicy` run exited 1 on assertions, no build failure. 6 of 20
leaves failed: the four new ones for the changed texts,
`second_trust_answer_supplies_signatures_only` and `base_signed_by_no_policy_names_server`.
`failed_step_escapes_the_servers_text` passed, as the escaping did not change; mutant 6 is its proof.

**GREEN** (e421b5e, no test edit): the same run with `TestDirectoryPipeline` exited 0.

**Verify** (at e421b5e, the plan's command without its final `./...`): gofmt and vet clean;
`go test -race -count=1 -timeout 15m ./cmd/certlease/` exit 0 (339 s); `golangci-lint` v2 over
`./cmd/certlease/...` for linux, windows and darwin, 0 issues each.

**Mutants** (one line each on e421b5e's code, never committed; the sha256 of basewalk.go,
`9a6bbee368a85561ba3b675cc4e8c4346474af75ae31dbc841d2b6f734b4bce2`, equal before the first mutant and
after the last restore):
1. `_, _ = prev, tr` for the `trust.VerifySuccessor(...)` line:
   `--- FAIL: TestBaseUnderEarlierPolicy/earlier_bundle_not_chained_refused`, and also
   `earlier_policy_not_bound_refused`.
2. `maxBaseWalk+1` for `maxBaseWalk` in the bound:
   `--- FAIL: TestBaseUnderEarlierPolicy/walk_stops_after_16_steps`.
3. `directory.VerifySignatures(doc, sigs, pol)` for `(doc, sigs, earlier)`:
   `--- FAIL: TestBaseUnderEarlierPolicy/base_under_earlier_policy_names_version_and_resign`, and also
   seven other leaves.
4. The second answer's documents taken, the comparison in `bundleInForce` turned off with `false &&`:
   `--- FAIL: TestBaseUnderEarlierPolicy/second_trust_answer_supplies_signatures_only`, and also
   `second_trust_answer_with_another_policy_says_changed`.
5. The policy left out of that comparison, `|| (false && !bytes.Equal(tr.Policy, polDoc))`:
   `--- FAIL: TestBaseUnderEarlierPolicy/second_trust_answer_with_another_policy_says_changed`.
6. The server's text unescaped, `serverclient.PeerError(err)` replaced by `err` in the failed step's
   message: `--- FAIL: TestBaseUnderEarlierPolicy/failed_step_escapes_the_servers_text`.
   No mutant survived.

## Deviations from the plan

- R1: the comment on `GetBundle`'s callers names three callers, not the plan's one (see above).
- R2: the signatures on the bundle in force are read again from `GET /api/v1/trust`; the plan does not
  say where the walk takes them from. The read is not an admin request, so the bound of 16 is unchanged.
- R2: four leaves beyond the plan's list (see above), and `servedBase` taken out of
  `fetchVerifiedDirectory` so that both paths run the same checks.
- R2: one test commit and one record commit after the first record commit, for the fourth leaf: no
  leaf pinned that the second trust answer supplies signatures only.
- R0: the plan names the entry's "decoded directory bytes"; they are taken from the leaf body rather
  than the line's base64 `directory` field, so an export written before that field existed names its
  last install too. The verifier already requires the field, where present, to be the leaf's own bytes.
- R0: `--json` carries the two new fields (the plan left that to the executor).

## Known Stubs

None.

## Threat Flags

None. The one new network surface is the admin route of the plan's threat register (T-04-17).

## What stays UNVERIFIED

- The export's read-once property is by construction (one `io.TeeReader` over the one open file); no
  test changes the file between two reads.
- The route against the real signer: tests use the fake signer. R4's end-to-end test is the first run
  through real binaries.
- R2: the walk runs only against the fake server, over successor bundles the test builds itself; no
  chain made by `certlease root sign --prev` is walked, and no step that rotates a root, a CA, the ops
  or the log key.
- R2: the 16 versions inside the admin burst of 20 is arithmetic; the 429 is faked, and so is an older
  server's 404.
- R2: no leaf reaches the route's own 404 during the walk (the answer without the older-server hint),
  or an earlier-policy base whose version is not the answer's (a check `servedBase` shares with a base
  in force).
- R2: the comparison with the signer's log that the refusal asks for is left to the operator; no test
  runs it against a real export.
