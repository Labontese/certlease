---
phase: quick-261215-pqt
plan: 01
status: complete
---

# Quick task 261215-pqt: post-quantum todo, researched

The todo `2026-12-14-post-quantum-ssh-keys.md` now carries researched facts in place of the
first notes.

- Upstream: OpenSSH 10.4 had the type as experimental under an `@openssh.com` name; 10.6
  enabled the plain name. As CA signature algorithm, 10.6p1 accepts it only when
  `CASignatureAlgorithms` names it; 10.6p2 added it to the default list (the only change between
  the tags; from source, untested). The OpenSSH build must define `USE_MLDSA`. x/crypto v0.61.0
  supports it as subject and as CA behind `go1.27 && !fips140v1.0`; go.mod already pins
  toolchain go1.27.5 and x/crypto v0.61.0, so the old open question on the go directive is
  replaced by a build check.
- Repo: the file list grew from 10 to 26 entries, each checked against main. Among them: the
  host key reader drops the type without a word on a host that also has another key; every
  proof of possession is an SSHSIG, so `sshsig` belongs to the subject key step; `certlease
  login` makes only Ed25519 keys; software roots are Ed25519 only; the agent backend tells
  certificates apart by a name suffix the new certificate type does not have.
- Sizes (measured with a real key): a hybrid host key and its proof take about 9.0 KB in the
  enrollment request, so the 16 KiB request limit refuses 2 such keys and the 64 KiB answer file
  8; the host certificate record (16 KiB) overflows from 4 hybrid keys during a renewal; the KRL
  byte cap binds at about 760 such keys. The 4 KiB enrollment limits carry no host key and need
  no change.
- Status: inventory and subject keys are possible now; CA keys and roots are partly blocked
  (sshd before 10.6, 10.6p1 needs configuration, no hardware that holds the whole hybrid, no
  checkpoint algorithm id). Windows hosts stay on Ed25519 or ECDSA (newest Win32-OpenSSH is
  10.4 Preview).
- UNVERIFIED and labelled so: which distributions build with `USE_MLDSA`, the 10.6p1
  configuration path, `ssh-mldsa87-p384` in OpenSSH, the note about Arch, older x/crypto
  versions, ssh-agent support, KRL behaviour in older sshd, a needed checkpoint algorithm id.
