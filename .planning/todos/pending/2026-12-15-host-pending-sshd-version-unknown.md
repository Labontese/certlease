---
created: 2026-12-15T12:00:00.000Z
title: host pending shows "sshd unknown" on Ubuntu 26.04.1
area: agent
severity: minor
resolves_phase: 3
files:
  - internal/agent/apply/sshd.go
  - internal/agent/execsite/execsite.go
  - cmd/certlease/host.go
---

## Problem

Found in the 2026-12-15 lab install. `certlease host pending` printed `sshd unknown` in the facts line of hosts running Ubuntu 26.04.1 (OpenSSH 10.2p1, socket-activated sshd), although `sshd -T` worked on them and the agents applied the directory. The facts are the host's own word and grant nothing, so nothing is unsafe, but the line is what an admin reads when comparing a pending host.

`sshdVersion` in `internal/agent/apply/sshd.go` runs `sshd -V` and keeps the first line of stderr or stdout that starts with `OpenSSH`; it returns an empty string when there is none, and the CLI then prints `unknown`. Not checked: what `sshd -V` prints on 10.2p1 (the line may not start with `OpenSSH`, or the call may fail under the applier's sandbox).

## Solution

Run `sshd -V` as the applier's user on a 10.2p1 host and read the output, then fix `sshdVersion` or the sandbox, whichever it is. Add a test with that output as the fixture, and keep the existing fixtures for older versions.
