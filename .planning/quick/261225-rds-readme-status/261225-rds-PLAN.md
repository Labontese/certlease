---
phase: quick-261225-rds
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - README.md
  - .planning/STATE.md
autonomous: true
requirements: []
must_haves:
  truths:
    - "README.md's Status section says what is built on main and what is not, as the runbooks and SUMMARYs state it, and keeps to what CI runs and what the runbooks label UNVERIFIED."
    - "The pre-alpha warning, the inventory sentence and the sentence about revocation taking effect only after a fetch stay."
    - "The runbook list names every runbook under docs/runbooks except the ceremony transcript template, break-glass.md included."
    - "Nothing else in README.md changes. No plan or phase numbers appear in the new text."
---

<objective>
README.md's Status section still says the current work is the trust core, and its runbook list stops
before break-glass.md. Bring both up to date with main (c1bb4d6, after #191).
</objective>

<tasks>
1. Rewrite "## Status": a short intro that keeps the "not ready for real use" sentence, a list of what
   is built (trust core, passkey login, the Linux host agent with revocation lists, host certificates
   and machine identities, CA/log/ops key rotation and emergency replacement, break-glass), each with
   what CI runs and what the runbooks label UNVERIFIED, then what is planned and not built.
2. Add `docs/runbooks/break-glass.md` ("Break-glass access") to the runbook list and check the other
   runbooks are listed.
3. Record the quick task (this folder and a STATE.md row).
</tasks>
