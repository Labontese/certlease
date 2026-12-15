---
created: 2026-12-15T12:00:00.000Z
title: certlease subcommand -h prints the top-level list; host -h is refused
area: cli
severity: minor
resolves_phase: 3
files:
  - cmd/certlease/host.go
  - cmd/certlease/commands.go
---

## Problem

Found in the 2026-12-15 lab install. Two help paths misbehave:

- `certlease <command> <subcommand> -h` prints that subcommand's flags and then the whole top-level command list, so the answer the admin wanted is buried.
- `certlease host -h` is refused with `host: unknown subcommand "-h"; want ...` (`cmd/certlease/host.go`, the `default` case of the subcommand switch) and exits as a usage error, although `-h` is how every flag set answers a request for help.

## Solution

Treat `-h` and `--help` as a request for help in the group dispatchers (`host` first, then the other groups with subcommands): print the group's subcommand list to stdout and exit 0. After a subcommand's own flag help, stop: do not print the top-level list. Test both with the existing command tests.
