---
phase: 04-insider-resistance-and-web-ui
plan: 07
subsystem: directory-recovery
tags: [directory, resign, admin-route, trust-bundle, audit-verify]
status: partial
requires: []
provides: [GET /api/v1/admin/trust/{version} and Client.AdminTrustVersion, the last-installed-directory line and the last_directory_version and last_directory_sha256 JSON fields of certlease audit verify]
affects: [04-07 R2, R3, R4]
requirements-completed: []
actuals:
  tasks: 2         # R1 and R0 of 5 (R2, R3 and R4 follow)
  commits: 5       # MEASURED: git rev-list --count b541fc8..HEAD with the fix round's commit
plan_head_before: b541fc875ccc701ff377c038dc93ae47888b802a
plan_head_after: 6af89c7840e71df7c4bbcb7704735a4983e7c45f   # the commit the fix round sits on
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

## Deviations from the plan

- R1: the comment on `GetBundle`'s callers names three callers, not the plan's one (see above).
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
