---
phase: quick-261215-pqt
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - .planning/todos/pending/2026-12-14-post-quantum-ssh-keys.md
autonomous: true
requirements: []
must_haves:
  truths:
    - "The post-quantum todo states the upstream facts from primary sources (OpenSSH release notes and source, the IETF draft, x/crypto v0.61.0, Win32-OpenSSH releases, TCG, Yubico), and marks every fact it could not confirm UNVERIFIED."
    - "The todo names every place in the repo that refuses or misreports the type, and the size limits the type reaches, each checked against main."
    - "No product code changes. No ROADMAP or STATE change."
---

<objective>
Deepen the 2026-12-14 todo on ssh-mldsa44-ed25519 with researched facts: the OpenSSH version
history (10.4 experimental, 10.6 enabled, 10.6p2 CA), the build conditions in OpenSSH and Go,
the repo's closed key-type lists and size limits, Windows and hardware status, and the tests
that are still missing. The order of the solution (inventory, subject keys, CA and roots) stays.
</objective>

<tasks>
<task type="auto">
  <name>Task 1: update the todo</name>
  <files>.planning/todos/pending/2026-12-14-post-quantum-ssh-keys.md</files>
  <action>Rewrite Problem, Solution, Open questions, Tests and Sources from the research; check each repo statement against main (file paths exist, limits and functions as named).</action>
  <verify><automated>every path in files: exists; CR bytes 0</automated></verify>
</task>
</tasks>
