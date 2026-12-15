---
created: 2026-12-15T12:00:00.000Z
title: certlease-server has no version subcommand
area: server
severity: minor
resolves_phase: 3
files:
  - cmd/certlease-server/main.go
  - docs/runbooks/server-install.md
---

## Problem

Found in the 2026-12-15 lab install. `certlease-server version` prints the usage line and exits 2, because `run` accepts only `serve` (`cmd/certlease-server/main.go`). The signer runbook checks its install with `certlease-signer version`, and `certlease` and `certlease-agent` print a version too (`certlease-agent-fetch` has no `version` either), so an admin who runs the same check on the server gets what looks like a failed install. The server runbook checks the build with `go version certlease-server` on the build machine, which does not show what is installed on the host.

## Solution

Add a `version` subcommand that prints the same version line as `certlease-signer version` and exits 0, with a test beside the existing `run` tests. Then add the check to server-install.md step 1, after the `install` line.
