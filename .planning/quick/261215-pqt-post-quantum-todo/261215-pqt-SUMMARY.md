---
phase: quick-261215-pqt
plan: 01
status: complete
---

# Quick task 261215-pqt: post-quantum todo, researched

The todo `2026-12-14-post-quantum-ssh-keys.md` now carries researched facts in place of the
first notes.

- Upstream: OpenSSH 10.4 had the type as experimental under an `@openssh.com` name; 10.6
  enabled the plain name; 10.6p2 allows it as a CA signature algorithm and lists it in the
  default algorithms. The OpenSSH build must define `USE_MLDSA`. x/crypto v0.61.0 supports it
  as subject and as CA behind `go1.27 && !fips140v1.0`; go.mod already pins toolchain go1.27.5
  and x/crypto v0.61.0, so the old open question on the go directive is replaced by a build
  check.
- Repo: the file list grew from 10 to 21 entries (enrollment, apply, signer trust, checkpoint
  notes, keystores, doctor, CLI key switches). Checked against main: every path exists; the
  host certificate code lists the type as skipped rather than refusing it.
- Sizes: the 4 KiB enrollment limits are tight for the type; the KRL byte cap binds at about
  760 such keys before the count cap of 1000.
- Status: inventory and subject keys are possible now; CA keys and roots are partly blocked
  (sshd before 10.6p2, no hardware that holds the whole hybrid, no checkpoint algorithm id).
  Windows hosts stay on Ed25519 or ECDSA (newest Win32-OpenSSH is 10.4 Preview).
- UNVERIFIED and labelled so: which distributions build with `USE_MLDSA`, `ssh-mldsa87-p384` in
  OpenSSH, the note about Arch, older x/crypto versions, ssh-agent support, KRL behaviour in
  older sshd, a needed checkpoint algorithm id.
