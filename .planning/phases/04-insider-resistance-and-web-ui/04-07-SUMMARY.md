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
  commits: 3       # MEASURED: git rev-list --count b541fc8..HEAD before this record's commit
plan_head_before: b541fc875ccc701ff377c038dc93ae47888b802a
plan_head_after: af3eaacebe13d851259fb11377ac14bfb2381b09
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

**Tests.** `TestAdminTrustVersion` (internal/server/trustversion_test.go), 8 leaves:
`serves_installed_version` (versions 1 and 2 from the signer, each with its own documents, no current
state in the answer, the custody header present), `serves_current_version` (version 3 from the status,
no signer read), `version_above_installed_not_found`, `version_zero_or_malformed_refused` (ten
spellings, no signer read), `signer_answers_other_version_503`, `signer_policy_not_parsing_503`,
`signer_failure_503` (a bundle the signer does not have, and no status at all), `requires_admin` (no
signature and a signature by a non-admin key, both the uniform 401, no signer read).
`TestNoNonPasskeySignInRoute` lists the new route in `otherRoutes`. `TestAdminTrustVersion`
(internal/serverclient/trustversion_test.go), 4 leaves: the path, the decoded answer over a signed GET,
a body over the response limit refused (`ErrResponseTooLarge`), a 404 as an `*HTTPError` naming
`AdminErrNoSuchVersion`.

**Verify** (the plan's command without its final `./...`): gofmt and vet clean;
`go test -race -count=1 -v -run '^(TestAdminTrustVersion|TestNoNonPasskeySignInRoute)$' ./internal/server/`
exit 0; `go test -race -count=1 ./internal/server/ ./internal/serverclient/` exit 0 (server 132 s).
CI runs the rest.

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

**Tests.** `TestAuditVerifyDirectoryLine` (cmd/certlease/audit_test.go), 4 leaves over a log of two
directory installs built with `logBuilder`: `names_last_installed_directory` (version 2 and the SHA-256
of the second document, the first document's hash absent, the line right after the checkpoint line and
before the closing note, and the same two values in `--json`), `no_directory_installed` (text and
`--json`), `failed_verify_prints_no_directory` (a control: an export of the first three entries names
version 1; then the same file with the second install's entry line added before a checkpoint that does
not cover it is refused, with no stdout in text and in `--json`), `ok_line_unchanged` (the `OK:` line
matched whole, the `anchored:` line after it). No existing test or golden was edited; none pinned the
whole output.

**RED** (0a1d4e3, tests only; the tests drive the built CLI, so no stub was needed):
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
   No mutant survived.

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
