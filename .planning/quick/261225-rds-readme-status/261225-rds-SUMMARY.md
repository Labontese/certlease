---
phase: quick-261225-rds
plan: 01
subsystem: readme
tags: [readme, status, runbooks]
status: complete
requires: []
provides: ["a README Status section that matches main", "a README runbook list that includes break-glass"]
affects: []
key-files:
  modified:
    - README.md
    - .planning/STATE.md
decisions:
  - "No plan numbers and no phase numbers in the new README text; the README used none."
  - "The break-glass entry goes last in the runbook list. The list is a reading order (install, then operate), not alphabetical, and break-glass is the newest runbook."
requirements: []
metrics:
  completed: 2026-12-25
actuals:
  tasks: 3
  commits: 2
plan_head_before: c1bb4d660be666be37f9c386c83bb8e7c138315f
---

# Quick 261225-rds Plan 01: README status and runbook list brought up to date

README.md only, plus this folder and a row in STATE.md. No code. `plan_head_after` is the head of the pull request.

## What changed

- "## Status" now says what is on main, as a list of five built parts, then what is planned and not built. The pre-alpha warning above it, the inventory sentence and the sentence about revocation taking effect only after a fetch are kept as they were.
- The runbook list gains "Break-glass access" (`docs/runbooks/break-glass.md`). Every other runbook under `docs/runbooks` was already listed: root-ceremony, signer-install, server-install, enroll-user, host-setup, machine-identities, ca-rotation, revoke. `ceremony-transcript-template.md` is a template, and the list names no template, so it stays out.

## Sources for each claim

| Claim in the README | Source on main |
|---|---|
| Runs end to end in CI against real OpenSSH 9.5p1 and 10.5p1 | `docs/runbooks/ca-rotation.md` ("Run in CI", the `e2e-rotation` and `e2e-keyrotation` jobs), `docs/runbooks/break-glass.md` ("Run in CI (03-14)"), `docs/runbooks/machine-identities.md` (the e2e-probe job) |
| The install runbooks ran once in a lab of three virtual machines | `.planning/quick/261215-lls-lab-lessons/261215-lls-PLAN.md` (setup and evidence) and its SUMMARY; `docs/runbooks/signer-install.md` and `host-setup.md` ("Run in the lab (2026-12-15)") |
| Not yet run on a production fleet, with real hardware tokens or in a real offline ceremony | `host-setup.md` and `machine-identities.md` ("UNVERIFIED until" the homelab dogfood); `root-ceremony.md` ("UNVERIFIED in a real ceremony", the offline steps); `ca-rotation.md` ("Run in CI": no physical TPM, no YubiKey); `break-glass.md` ("Limits": real FIDO and PIV keys) |
| Each runbook marks what CI does not run as UNVERIFIED | the same runbooks; the word appears in all of them |
| Trust core: offline root-signed trust bundle, separate signer process holding the CA keys, Merkle audit log | `root-ceremony.md`, `signer-install.md`, `.planning/phases/01-trust-core` SUMMARYs; `ca-rotation.md` "Rotating the log key" (audit verify) |
| TPM backend on a software TPM, PIV backend on a fake card, not real hardware | `ca-rotation.md`, "Run in CI" (swtpm in `e2e-tpm`, the fake card in `build-piv`, "Real hardware is not exercised") |
| Passkey login puts a short-lived certificate in ssh-agent | `enroll-user.md` ("Logging in", the 2026-12-15 lab run), `.planning/phases/02-passkey-login-mvp` SUMMARYs, ROADMAP "Phase 2" complete |
| Linux host agent on seven distribution images | `host-setup.md`, "Supported platforms" ("What is tested", `e2e-distro`, seven images in the table) |
| It applies CA lists, principals and revocation lists to stock sshd | `host-setup.md` ("Enrolling a host", "How fast changes arrive"), `revoke.md` (the agent installs the KRL within one poll; the 2026-12-15 lab run) |
| It obtains host certificates | `host-setup.md` ("Run in CI (03-09): TestHostCertIssueAndServe"), 03-09 and 03-09b SUMMARYs |
| Machine identities cover automation | `machine-identities.md` ("What is tested and what is not", `TestMachineIdentityEndToEnd`), 03-11 and 03-11b SUMMARYs |
| Rotation of the user, host and machine CA keys | `ca-rotation.md` (the whole runbook) |
| CI rotates the user and host CA keys | `ca-rotation.md`: `TestCARotationNoFailedLogin` (user) and `TestHostCARotation` (host) in the `e2e-rotation` job |
| CI replaces a compromised user CA key; no test runs the machine CA or the emergency replacement of a machine or host CA key | `ca-rotation.md`: "Run in CI" (`TestEmergencyCARotation`; "UNVERIFIED: the emergency for the machine and host CA"), and the table row for the machine CA ("no test replaces a machine CA end to end") |
| Rotation of the log key and of the ops key; the ops key signs the revocation lists | `ca-rotation.md` "Rotating the log key" and "Rotating the ops key" (the ops key "signs every KRL"); `TestLogKeyRotation`, `TestOpsKeyRotation`; 03-13b and 03-13c SUMMARYs |
| Break-glass: one emergency account when the server or the signer is down | `break-glass.md` (opening and "Run in CI (03-14)": `TestBreakglassMatch` with the signer and the server stopped), 03-14 SUMMARY |
| Break-glass UNVERIFIED: real hosts, real FIDO or PIV keys, PAM lockout modules, SELinux | `break-glass.md`, "Limits" (the last bullet) |
| Planned and not built: the inventory, two-person approval of access, the admin web UI | `.planning/ROADMAP.md`: Phase 5 (INV-01 to INV-04), Phase 4 (AUTHZ-03 to AUTHZ-07, UI-02 to UI-04); `revoke.md` ("CLI only") |
| Planned and not built: agents for other platforms; the agent runs on Linux only | ROADMAP Phase 5 (PLAT-02 to PLAT-04); README line "These four run on Linux only"; `host-setup.md` "Supported platforms" |
| Planned and not built: signed releases, an external security review | ROADMAP Phase 6 (success criteria 2 and 5); README "There are no releases yet" |

## Deviations from Plan

None - plan executed as written. One process note: the pre-commit branch check in the executor's rules wants a per-agent branch name inside a worktree. The dispatch named the branch `quick/readme-status`, which is neither a protected branch nor a detached head, so the commits were made there as the dispatch says.

## Self-Check: PASSED

- `README.md` carries the new Status text and the break-glass line; no carriage returns.
- Commit 417d776 (`docs(readme): ...`) is an ancestor of HEAD.
