package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestRunbookGoToolchain: the install runbooks build with go.mod's
// toolchain line and check it in the binaries. An older toolchain builds
// fine (the go directive is lower) but links a standard library whose
// fixed vulnerabilities the server and client reach, and nothing else
// would notice.
func TestRunbookGoToolchain(t *testing.T) {
	mod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^toolchain (go1\.[0-9]+\.[0-9]+)\s*$`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("go.mod has no toolchain line")
	}
	toolchain := string(m[1])
	goVersion := regexp.MustCompile(`go1\.[0-9]+\.[0-9]+`)
	// Each runbook names, in its go version line, the binary it builds.
	for _, rb := range []struct{ name, binary string }{
		{"signer-install.md", "certlease-signer"},
		{"server-install.md", "certlease-server"},
	} {
		name := rb.name
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", name)) //nolint:gosec // G304: a constant runbook name under docs/runbooks
		if err != nil {
			t.Fatal(err)
		}
		doc := string(data)
		for _, v := range goVersion.FindAllString(doc, -1) {
			if v != toolchain {
				t.Errorf("%s names %s, but go.mod's toolchain line is %s", name, v, toolchain)
			}
		}
		if !strings.Contains(doc, `export GOTOOLCHAIN=$(awk '$1 == "toolchain" {print $2}' go.mod)`) {
			t.Errorf("%s does not set GOTOOLCHAIN from go.mod's toolchain line before building", name)
		}
		if !regexp.MustCompile(`(?m)^go version ` + regexp.QuoteMeta(rb.binary) + `(\s|$)`).MatchString(doc) {
			t.Errorf("%s does not check the built binaries with go version %s", name, rb.binary)
		}
	}
}

// TestServerInstallTailscalePrerequisites: the "With Tailscale" path of
// server-install.md step 3 runs `tailscale cert`, which fails on a host
// without tailscaled joined to a tailnet with MagicDNS and HTTPS
// Certificates enabled, and the RP ID is the MagicDNS name. No step of the
// runbook sets these up, so "What you need" must list them.
func TestServerInstallTailscalePrerequisites(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "server-install.md"))
	if err != nil {
		t.Fatal(err)
	}
	need := ""
	for _, sec := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n## ") {
		if strings.HasPrefix(sec, "What you need") {
			need = strings.Join(strings.Fields(sec), " ")
		}
	}
	if need == "" {
		t.Fatal(`server-install.md has no section "## What you need"`)
	}
	for _, want := range []string{"**With Tailscale**", "`tailscaled`", "joined to the tailnet", "MagicDNS", "HTTPS Certificates"} {
		if !strings.Contains(need, want) {
			t.Errorf("server-install.md \"What you need\" does not contain %q", want)
		}
	}
}

// hostSetupSection returns the text of the host-setup.md section whose
// heading starts with "## "+prefix, up to the next "## " heading.
func hostSetupSection(t *testing.T, prefix string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "host-setup.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n## ") {
		if strings.HasPrefix(sec, prefix) {
			return sec
		}
	}
	t.Fatalf("host-setup.md has no section %q", "## "+prefix)
	return ""
}

// TestHostSetupHandManagedCAKeyRule (03-12d, T-03-76): step 1 of
// host-setup.md tells the operator of a host that certlease-agent does not
// manage to keep its keyroster_user_ca.pub equal to the output of
// certlease host ca-key, says when to replace it, and that such a host is
// outside the live count of host status.
func TestHostSetupHandManagedCAKeyRule(t *testing.T) {
	flat := htrbFlat(hostSetupSection(t, "1."))
	for _, want := range []string{
		"must always equal the output of `certlease host ca-key`",
		"after an abort",
		"when a draining key ends",
		"not in the live count",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("host-setup.md step 1 does not contain %q", want)
		}
	}
}

// TestHostSetupLiveCountRemedy (03-12d, T-03-447): the live count follows
// the agent's own next check, certlease-agent check writes no status (so
// it never changes the count), and a stuck host waits for the manual
// recovery.
func TestHostSetupLiveCountRemedy(t *testing.T) {
	flat := htrbFlat(hostSetupSection(t, "Running the agent"))
	for _, want := range []string{
		"not counted until the agent's own next clean check",
		"writes no status and so does not change the count",
		"A stuck host is not counted until root has recovered it ([Manual recovery](#manual-recovery))",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("host-setup.md Running the agent does not contain %q", want)
		}
	}
	if strings.Contains(flat, "as root on the host runs one") {
		t.Error("host-setup.md Running the agent still says certlease-agent check moves the count")
	}
}

// TestHostSetupSignerCheck: host principals and host ca-key render what
// the server serves, and a compromised server can serve any older
// version the admins or roots once signed. certlease directory show reads
// the same server, so the runbook must send the admin to the signer's log
// (directory installs, trust bundle) before a rendered file is trusted.
func TestHostSetupSignerCheck(t *testing.T) {
	for _, tc := range []struct{ section, want string }{
		{"1.", "trust bundle v"},
		{"1.", "enroll-user.md#confirm-on-the-signer-host"},
		{"5.", "directory installs"},
		{"5.", "trust bundle v"},
		{"5.", "enroll-user.md#confirm-on-the-signer-host"},
		{"5.", "older"},
		{"5.", "Phase 4"},
	} {
		if !strings.Contains(hostSetupSection(t, tc.section), tc.want) {
			t.Errorf("host-setup.md step %s does not contain %q", tc.section, tc.want)
		}
	}
	for _, prefix := range []string{"3.", "5."} {
		for _, para := range strings.Split(hostSetupSection(t, prefix), "\n\n") {
			if strings.Contains(para, "directory show") && !strings.Contains(para, "server's word") {
				t.Errorf("host-setup.md step %s offers directory show without saying it is the server's word:\n%s", prefix, para)
			}
		}
	}
}

// TestHostSetupEffectiveSshdConfig: sshd keeps the first value it reads
// for TrustedUserCAKeys and AuthorizedPrincipalsFile, drop-ins are often
// included first, and lines after a Match block apply only to it. sshd -t
// checks syntax only, so the runbook must not say "add to sshd_config"
// and must check the effective values with sshd -T.
func TestHostSetupEffectiveSshdConfig(t *testing.T) {
	appendTo := regexp.MustCompile("(?i)add\\s+to\\s+`/etc/ssh/sshd_config`")
	for _, prefix := range []string{"1.", "2."} {
		if appendTo.MatchString(hostSetupSection(t, prefix)) {
			t.Errorf("host-setup.md step %s still says to add the setting to sshd_config", prefix)
		}
	}
	for _, tc := range []struct{ section, want string }{
		{"1.", "Where the sshd settings go"},
		{"2.", "Where the sshd settings go"},
		{"Where the sshd settings go", "sshd_config.d"},
		{"Where the sshd settings go", "Include"},
		{"Where the sshd settings go", "Match"},
		{"Where the sshd settings go", "first value"},
		{"4.", "sudo sshd -T -C user=<account>,host=<host>,addr=<address>"},
		{"4.", "trustedusercakeys /etc/ssh/keyroster_user_ca.pub"},
		{"4.", "authorizedprincipalsfile /etc/ssh/principals/%u"},
		{"5.", "sshd -T"},
	} {
		if !strings.Contains(hostSetupSection(t, tc.section), tc.want) {
			t.Errorf("host-setup.md section %q does not contain %q", tc.section, tc.want)
		}
	}
}

// signingSection is one successor-signing (or genesis-signing) runbook
// section whose confirmation list must carry the policy block, the warning,
// the roots and the pop line (03-14b, F04, F14). Later plans add their own
// successor-signing sections to successorSigningSections.
type signingSection struct {
	id      string
	file    string          // under docs/runbooks
	section string          // the "## " section prefix
	within  *signingSection // the window lies inside this entry's window
	start   string          // optional start marker: a trimmed line's prefix
	end     string          // optional fixed end marker, exactly once
	endNext func(trimmed string) bool
	want    []string // required, in whitespace-normalised form
}

var numberedStep = regexp.MustCompile(`^[0-9]+\. \*\*`)

// rotateRootsHeading is the full heading of root-ceremony.md's rotation
// section. The prefix "Rotate the roots" no longer names it alone: the
// combined successor section (03-15) starts with the same words.
const rotateRootsHeading = "Rotate the roots (successor bundle)"

// successorSigningSections lists every runbook section with a confirmation
// list for a successor or genesis signing (03-14b). 03-12, 03-13, 03-14 and
// 03-15 extend it with the sections they add.
func successorSigningSections() []*signingSection {
	step3 := &signingSection{id: "change_the_policy_step_3", file: "root-ceremony.md", section: "Change the policy",
		start: "3. **Sign the successor bundle", end: "4. **Verify against the paper",
		want: []string{"Policy in force:", "Successor policy:", "carried over", "CHANGED", "WARNING: this successor changes",
			"Agreed policy change", "Previous root keys", "Root keys (threshold",
			"without `--confirm`", "policy version", "bundle you pinned with", "do not apply there",
			"SHA256 fingerprint", "the record holds exactly the values",
			"`admin_quorum`, `admins`, `ca_profiles` and `timelock_seconds`", "with no WARNING",
			"CA entries: unchanged", "Root set:"}}
	// The CA rotation ceremonies (03-12b): ceremony 1 and the abort carry
	// the same checks as any successor, plus the CA-change line they
	// expect and the root-set line.
	caChecks := func(caLine string, extra ...string) []string {
		return append([]string{"Policy in force:", "Successor policy: unchanged, every field carried over", "WARNING: this successor changes",
			"Previous root keys", "Root keys (threshold", "pop hosts=", "pop: none (", "webauthn rp_id ", caLine, "Root set: unchanged",
			"without `--confirm`", "do not apply there"}, extra...)
	}
	return []*signingSection{
		{id: "genesis_step_4", file: "root-ceremony.md", section: "4. Sign with root A",
			want: []string{"pop: none", "pop.hosts", "without `--confirm`"}},
		{id: "rotation_step_3", file: "root-ceremony.md", section: rotateRootsHeading,
			start: "3. **Build the successor", end: "4. **Sign with a current root",
			want: []string{"Successor policy: unchanged, every field carried over", "without `--confirm`", "do not apply there",
				"CA entries: unchanged", "Root set:"}},
		{id: "rotation_step_4", file: "root-ceremony.md", section: rotateRootsHeading,
			start: "4. **Sign with a current root", end: "5. **Verify against the paper",
			want: []string{"checks of step 3", "policy block"}},
		{id: "change_the_policy_paragraph", file: "root-ceremony.md", section: "Change the policy",
			start: "`certlease root successor-policy` changes only", end: "> **`rp_id` is a one-way setting.**",
			want: []string{"`admin_quorum`, `admins`, `ca_profiles` or `timelock_seconds`", "a cleared `pop.machines`", "with no WARNING"}},
		{id: "change_the_policy_you_need", file: "root-ceremony.md", section: "Change the policy",
			start: "You need everything from", end: "0. **Prepare.**",
			want: []string{"Agreed policy change", "never from the proposer"}},
		step3,
		{id: "change_the_policy_pop_item", file: "root-ceremony.md", section: "Change the policy", within: step3,
			start:   "- **The PoP switches.**",
			endNext: func(l string) bool { return strings.HasPrefix(l, "- **") || numberedStep.MatchString(l) },
			want:    []string{"pop: none (", "pop hosts=", "one-way", "as mandatory as the rp_id line"}},
		{id: "change_the_policy_intro", file: "root-ceremony.md", section: "Change the policy", within: step3,
			start:   "Before you confirm",
			endNext: func(l string) bool { return strings.HasPrefix(l, "- **") },
			want:    []string{"including one who did not see step 2's output", "same `--out-dir`"}},
		{id: "hardware_variant", file: "root-ceremony.md", section: "Hardware-root variant",
			want: []string{"before each touch"}},
		{id: "transcript_template", file: "ceremony-transcript-template.md", section: "Ceremony",
			want: []string{"root rotation / policy change / re-sign", "Agreed policy change (the changed field names", "someone other than its proposer",
				"checks every value", "next CA fingerprint as read from the signer console by",
				// The switch (03-12e2).
				"CA switch: role, new active fingerprint, draining fingerprint, trusted until and install by as read by", "doctor's pre-switch line",
				// The emergency replacement (03-13).
				"CA emergency: role, the retired fingerprint",
				// The log-key rotation (03-13b).
				"Log key rotation: the new log key fingerprint as read from the signer console by",
				"the old and new fingerprints and the new origin on the `Log key change: CHANGED` line of `root sign`",
				// The ops-key rotation.
				"Ops key rotation: the new ops key fingerprint as read from the signer console by",
				"the old and new fingerprints on the `Ops key change: CHANGED` line of `root sign`"}},
		{id: "ca_next_sign", file: "ca-rotation.md", section: "Ceremony 1",
			want: caChecks("none -> next", "fingerprint as read from the signer console")},
		{id: "ca_abort_sign", file: "ca-rotation.md", section: "Abort",
			want: caChecks("next -> retired")},
		// Ceremony 2, the switch (03-12e2): the two CA-change lines, the
		// advice and what it is, and the comparison with doctor's
		// pre-switch line.
		{id: "ca_switch_sign", file: "ca-rotation.md", section: "Ceremony 2",
			want: caChecks("active -> draining, trusted until", "install by", "(advice)", "is advice and never a refusal", "next -> active",
				"at or after the earliest", "stop issuing")},
		// The emergency replacement (03-13): the checks of every successor
		// signing, the two lines of each shape and the fingerprint refusal.
		{id: "ca_emergency_sign", file: "ca-rotation.md", section: "Emergency: a CA key is compromised",
			start: "### Sign the emergency successor", end: "### Install the emergency successor",
			want: caChecks("active -> retired; EMERGENCY: retired without a drain", "none -> active", "next -> active", "ca_emergency_fingerprint_mismatch")},
		// The log-key rotation (03-13b): the checks of every successor
		// signing, both key lines, the unchanged CA entries, the transcript
		// row and the fingerprint refusal.
		{id: "log_rotate_sign", file: "ca-rotation.md", section: "Rotating the log key",
			start: "### 3. Sign the successor", end: "### 4. Install with `--previous`",
			want: caChecks("CA entries: unchanged", "Log key change: CHANGED SHA256:<old> -> SHA256:<new>, new origin", "Ops key change: unchanged",
				"`Log key:` line names the new key and the same origin", "the new log key fingerprint as read from the signer console",
				"log_rotate_fingerprint_mismatch", "same CA-change section and the same two key lines")},
		// The ops-key rotation: the checks of every successor signing, both
		// key lines, the unchanged CA entries, the transcript row and the
		// fingerprint refusal.
		{id: "ops_rotate_sign", file: "ca-rotation.md", section: "Rotating the ops key",
			start: "### 3. Sign the ops successor", end: "### 4. Install, with no `--previous`",
			want: caChecks("CA entries: unchanged", "Log key change: unchanged", "Ops key change: CHANGED SHA256:<old> -> SHA256:<new>",
				"`Ops key (KRL authority):` line names the new key", "the new ops key fingerprint as read from the signer console",
				"in the transcript's `Ops key rotation` row", "ops_rotate_fingerprint_mismatch", "same CA-change section and the same two key lines")},
		{id: "host_setup_pop", file: "host-setup.md", section: "Registering a host in the directory",
			want: []string{"successor_pop", "CHANGED"}},
		{id: "machine_identities_pop", file: "machine-identities.md", section: "Renewal needs pop.machines",
			want: []string{"machines=true", "CHANGED"}},
		// The break-glass key (03-14): the break-glass line in every
		// root-ceremony.md signing and the transcript, and the three
		// successor signings of break-glass.md, each with the checks of
		// every successor signing, the break-glass line of its change and
		// the summary's key line.
		{id: "genesis_step_4_breakglass", file: "root-ceremony.md", section: "4. Sign with root A",
			want: []string{"Break-glass key: none", "`--breakglass-key`", "on paper from `breakglass init`"}},
		{id: "rotation_step_3_breakglass", file: "root-ceremony.md", section: rotateRootsHeading,
			start: "3. **Build the successor", end: "4. **Sign with a current root",
			want: []string{"Break-glass key change: unchanged", "`Break-glass key:` line names the key in force"}},
		{id: "change_the_policy_breakglass_item", file: "root-ceremony.md", section: "Change the policy", within: step3,
			start: "- **The break-glass line.**",
			want:  []string{"Break-glass key change: unchanged", "`Break-glass key:` line names the key in force"}},
		{id: "transcript_template_breakglass", file: "ceremony-transcript-template.md", section: "Ceremony",
			want: []string{"Break-glass key: the fingerprint `breakglass init` printed", "the `Break-glass key change:` line of `root sign`"}},
		{id: "breakglass_add_sign", file: "break-glass.md", section: "Add the break-glass key",
			want: caChecks("Break-glass key change: ADDED SHA256:<new> <alg> custody=<custody>", "CA entries: unchanged",
				"Log key change: unchanged", "Ops key change: unchanged", "Break-glass key: SHA256:<new> <alg> custody=<custody>",
				"WARNING: SOFTWARE BREAK-GLASS KEY - this key is not hardware-protected; keep it on offline media",
				"the one on paper", "`Break-glass key` row")},
		{id: "breakglass_replace_sign", file: "break-glass.md", section: "Replace the break-glass key",
			want: caChecks("Break-glass key change: CHANGED SHA256:<old> -> SHA256:<new>", "CA entries: unchanged",
				"Log key change: unchanged", "Ops key change: unchanged", "Break-glass key: SHA256:<new> <alg> custody=<custody>",
				"WARNING: SOFTWARE BREAK-GLASS KEY", "names no algorithm or custody", "intermediate generation")},
		{id: "breakglass_remove_sign", file: "break-glass.md", section: "Remove the break-glass key",
			want: caChecks("Break-glass key change: REMOVED SHA256:<old>", "CA entries: unchanged",
				"Log key change: unchanged", "Ops key change: unchanged", "Break-glass key: none")},
		// The combined successor ceremony (03-15): the checklist every
		// signer goes through, quoted from the combined goldens, with the
		// clock window, the network check, the two blocks, the failure table
		// and the custody alternatives around it, and the transcript rows.
		{id: "combined_successor_checklist", file: "root-ceremony.md", section: combinedHeading,
			start: "### The summary checklist", endNext: combinedNextHeading,
			want: []string{"No `--confirm`.", "Successor of trust bundle v2, sha256", "Previous root keys (threshold 1 of 2):",
				"signatures needed: 1 of the 2 previous roots AND 2 of the 3 new roots, on both documents",
				"WARNING: the bundle in force has root threshold 1.", "CA entries: unchanged",
				"Root set: CHANGED (added 3, removed 2)", "Log key change: unchanged", "Ops key change: unchanged",
				"Break-glass key change: ADDED SHA256:", "`Break-glass key:` line", "WARNING: SOFTWARE BREAK-GLASS KEY",
				"Trust bundle version 3, issued", "Root keys (threshold 2 of 3):", "A threshold other than 2 of 3",
				"`installation id: <id>`", "(new in this version)", "Policy in force: v2", "Successor policy: v3",
				"pop: CHANGED hosts=true machines=false -> hosts=true machines=true",
				"timelock_seconds: CHANGED 0 (0s) -> 86400 (24h0m0s)",
				"WARNING: this successor changes timelock_seconds; sign only if the new value is part of the agreed change",
				"webauthn: carried over", "admins: carried over", "admin_quorum: carried over",
				"ca_profiles user: carried over", "ca_profiles host: carried over", "ca_profiles machine: carried over",
				"No other `WARNING:` line", "A changed WebAuthn RP is one-way and prints no WARNING", "policy sha256:",
				"Bundle SHA-256:", "is the same at every signing"}},
		{id: "combined_successor_clock", file: "root-ceremony.md", section: combinedHeading,
			start: "### The clock window", endNext: combinedNextHeading,
			want: []string{"date -u -s <reference-utc>", "never ahead of it", "within 60 seconds", "later than bundle v2's `issued_at`",
				"within a minute of the reference clock", "`bundle_issued_in_future`", "hardware clock keeps local time"}},
		{id: "combined_successor_network_check", file: "root-ceremony.md", section: combinedHeading,
			start: "### The network check", endNext: combinedNextHeading,
			want: []string{"`LOOPBACK` and `UP`", "`DOWN`", "`LOWER_UP`", "`NO-CARRIER`", "`Soft blocked: yes` or `Hard blocked: yes`",
				"Any other output stops the block before a key exists"}},
		{id: "combined_successor_offline_block", file: "root-ceremony.md", section: combinedHeading,
			start: "### The offline block", endNext: combinedNextHeading,
			want: []string{"owner-only lines", "They are not run in CI", "UNVERIFIED", "None of the lines has `--confirm`",
				"same bundle hash", "must print nothing"}},
		{id: "combined_successor_networked_block", file: "root-ceremony.md", section: combinedHeading,
			start: "### The networked block", endNext: combinedNextHeading,
			want: []string{"unshare -r -n", "`signed by previous root SHA256:...`", "`signed by new root SHA256:...`",
				"OK: successor of trust bundle v2: previous roots 1 of 2 signed both documents (threshold 1); new roots 3 of 3 signed both documents (threshold 2, pinned)"}},
		{id: "combined_successor_failures", file: "root-ceremony.md", section: combinedHeading,
			start: "### If a step after signing fails", endNext: combinedNextHeading,
			want: []string{"`bundle_issued_in_future`", "fresh `--out-dir`", "stored keys or generations", "Fix forward",
				"`bundle_behind`", "It does not: the RP ID and the ops key are unchanged", "three `--root-pin` flags and `--threshold 2`"}},
		{id: "combined_successor_other_custody", file: "root-ceremony.md", section: combinedHeading,
			start: "### Roots and break-glass keys of other custody",
			want:  []string{"`TestRootSK`", "A FIDO or PIV root signing a successor is in no test"}},
		{id: "transcript_template_combined", file: "ceremony-transcript-template.md", section: "Combined successor ceremony",
			want: []string{"`ip -br link` output", "`rfkill list` output", "your decision to accept it",
				"Reference clock reading (UTC)", "within a minute of the reference clock",
				"New root 1", "New root 2", "New root 3", "Break-glass key", "Passphrase stored apart",
				"`timelock_seconds: CHANGED 0 (0s) -> 86400 (24h0m0s)`", "SHA-256 of `roots.pub`",
				"SHA-256 of `policy-next.json`", "SHA-256 of `successor/bundle.json` (trust bundle v3)",
				"`OK: successor of trust bundle v2: ...`"}},
	}
}

// combinedNextHeading ends a window at the next "### " heading.
func combinedNextHeading(trimmed string) bool { return strings.HasPrefix(trimmed, "### ") }

// sectionWindow returns e's window in text: its "## " section, or its
// parent entry's window, narrowed from the start marker's line up to, not
// including, the end marker's line. A marker matches as the prefix of a
// line with its leading whitespace trimmed. It refuses a section prefix
// that matches other than one section, a start or fixed end marker that
// occurs other than exactly once in the parent window, an end before its
// start, and a missing next-line end.
func sectionWindow(text string, e *signingSection) (string, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var win []string
	if e.within != nil {
		w, err := sectionWindow(text, e.within)
		if err != nil {
			return "", fmt.Errorf("parent %s: %w", e.within.id, err)
		}
		win = strings.Split(w, "\n")
	} else {
		n := 0
		for i, l := range lines {
			if !strings.HasPrefix(l, "## ") || !strings.HasPrefix(l[3:], e.section) {
				continue
			}
			n++
			j := i + 1
			for j < len(lines) && !strings.HasPrefix(lines[j], "## ") {
				j++
			}
			win = lines[i:j]
		}
		if n != 1 {
			return "", fmt.Errorf("section %q matches %d sections, want 1", "## "+e.section, n)
		}
	}
	find := func(marker string) (int, error) {
		at, n := 0, 0
		for i, l := range win {
			if strings.HasPrefix(strings.TrimLeft(l, " \t"), marker) {
				at, n = i, n+1
			}
		}
		if n != 1 {
			return 0, fmt.Errorf("marker %q occurs %d times, want 1", marker, n)
		}
		return at, nil
	}
	from, to := 0, len(win)
	if e.start != "" {
		at, err := find(e.start)
		if err != nil {
			return "", err
		}
		from = at
	}
	switch {
	case e.end != "":
		at, err := find(e.end)
		if err != nil {
			return "", err
		}
		if at < from {
			return "", fmt.Errorf("end marker %q comes before start marker %q", e.end, e.start)
		}
		to = at
	case e.endNext != nil:
		to = -1
		for i := from + 1; i < len(win); i++ {
			if e.endNext(strings.TrimLeft(win[i], " \t")) {
				to = i
				break
			}
		}
		if to < 0 {
			return "", fmt.Errorf("no end line after start marker %q", e.start)
		}
	}
	return strings.Join(win[from:to], "\n"), nil
}

func normalizeSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// policyCheckPrefixes are the output prefixes the runbooks quote for the
// policy checks (03-14b).
var policyCheckPrefixes = []string{
	"Policy in force: v", "Successor policy: unchanged, every field carried over", "WARNING: this successor changes",
	"Previous root keys (threshold", "Root keys (threshold", "pop hosts=", "pop: none (", "webauthn rp_id ", "pop.hosts is one-way",
	"Root set: ", "CA entries: unchanged", "none -> next", "next -> retired",
	// The switch (03-12e2).
	"active -> draining, trusted until", "install by ", "next -> active",
	// The emergency replacement (03-13).
	"active -> retired; EMERGENCY", "none -> active",
	// The log-key rotation (03-13b).
	"Log key change: CHANGED ", "Ops key change: unchanged",
	// The ops-key rotation.
	"Ops key change: CHANGED ", "Log key change: unchanged",
	// The break-glass key (03-14).
	"Break-glass key change: unchanged", "Break-glass key change: ADDED SHA256:", "Break-glass key change: CHANGED SHA256:",
	"Break-glass key change: REMOVED SHA256:", "Break-glass key: none", "Break-glass key: SHA256:",
	"WARNING: SOFTWARE BREAK-GLASS KEY - this key is not hardware-protected; keep it on offline media",
	// The combined successor (03-15): the lines of its checklist that no
	// other golden prints (successor_combined, T1).
	"Successor of trust bundle v2, sha256", "Previous root keys (threshold 1 of 2):",
	"signatures needed: 1 of the 2 previous roots AND 2 of the 3 new roots, on both documents",
	"Root set: CHANGED (added 3, removed 2)", "Trust bundle version 3, issued", "Root keys (threshold 2 of 3):",
	"policy sha256:", "timelock_seconds: CHANGED 0 (0s) -> 86400 (24h0m0s)",
	"WARNING: this successor changes timelock_seconds; sign only if the new value is part of the agreed change",
	"pop: CHANGED hosts=true machines=false -> hosts=true machines=true",
	"webauthn: carried over", "admins: carried over", "admin_quorum: carried over",
	"ca_profiles user: carried over", "ca_profiles host: carried over", "ca_profiles machine: carried over",
	"OK: successor of trust bundle v2: previous roots 1 of 2 signed both documents (threshold 1); new roots 3 of 3 signed both documents (threshold 2, pinned)",
}

// TestRootCeremonyPolicyChecks (03-14b, F04, F14): every successor-signing
// and genesis-signing runbook section makes the policy block, the warning
// line, the roots and the pop line mandatory checks, names where the agreed
// change comes from, and says that --confirm skips the read point. Its
// output_prefixes subtest proves that each prefix the runbooks quote for
// these checks is one the tool prints (it occurs in a ceremony golden); it
// does not prove every backticked span.
func TestRootCeremonyPolicyChecks(t *testing.T) {
	var windows []string
	for _, e := range successorSigningSections() {
		data := readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", e.file))
		w, err := sectionWindow(string(data), e)
		if err == nil {
			windows = append(windows, normalizeSpace(w))
		}
		t.Run(e.id, func(t *testing.T) {
			if err != nil {
				t.Fatalf("%s (%s): %v", e.id, e.file, err)
			}
			got := normalizeSpace(w)
			for _, want := range e.want {
				if !strings.Contains(got, want) {
					t.Errorf("%s (%s, %q): missing %q", e.id, e.file, "## "+e.section, want)
				}
			}
		})
	}
	t.Run("output_prefixes", func(t *testing.T) {
		goldens, err := filepath.Glob(filepath.Join("testdata", "ceremony", "*.golden"))
		if err != nil || len(goldens) == 0 {
			t.Fatalf("no ceremony goldens: %v", err)
		}
		var out []string
		for _, g := range goldens {
			out = append(out, normalizeSpace(string(readTestFile(t, g))))
		}
		for _, p := range policyCheckPrefixes {
			if !slices.ContainsFunc(windows, func(w string) bool { return strings.Contains(w, p) }) {
				t.Errorf("no successor-signing runbook section quotes %q", p)
			}
			if !slices.ContainsFunc(out, func(o string) bool { return strings.Contains(o, p) }) {
				t.Errorf("no ceremony golden prints %q", p)
			}
		}
	})
}

// signerStateDir is the signer's state directory, which certlease-signer
// owns (03-12b).
const signerStateDir = "/var/lib/certlease-signer"

var (
	shellBinding = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=("?)` + regexp.QuoteMeta(signerStateDir) + `("?)$`)
	// runuserScript is the script argument of a runuser segment's sh -c,
	// which the signer's own shell runs: the only single-quoted text the
	// checker treats as opaque.
	runuserScript = regexp.MustCompile(`^(runuser -u certlease-signer (?:-- )?sh -c )'[^']*'`)
	// shellRedirect is a redirect root's shell opens (>, >>, >|, <, &>,
	// &>>, with an optional fd), its target quoted or not.
	shellRedirect = regexp.MustCompile(`(?:&>>?|[0-9]*(?:>>|>\||>|<))\s*['"]?([^\s'"|;&<>]+)`)
	inlineSpan    = regexp.MustCompile("`([^`]+)`")
)

// signerDirLinkSafety checks the shell lines of text's fenced code blocks
// for a root write below the signer's state directory, which follows any
// link certlease-signer planted there (03-12b, the lesson of 03-12's
// restore block). It is an allowlist: after joining backslash-continued
// lines and splitting each line at its unquoted control operators (;, &&,
// ||, | and &), every command that names the directory, or a variable
// bound to it earlier in the block, must start with runuser -u
// certlease-signer, be an rm -f of direct children of the state directory
// ("$S/<name>", never one below incoming), or a read-only lock open; and
// no redirect root's shell opens may name the directory or the variable.
// Only the script argument of a runuser command's sh -c is opaque (the
// signer's own shell opens what it names). It returns the refused
// commands.
func signerDirLinkSafety(text string) []string {
	var bad []string
	for _, block := range fencedBlocks(text) {
		var vars []string
		for _, l := range joinContinued(block) {
			if strings.HasPrefix(l, "#") {
				continue
			}
			for _, cmd := range splitCommands(l) {
				if m := shellBinding.FindStringSubmatch(cmd); m != nil {
					vars = append(vars, m[1])
					continue
				}
				if !commandLinkSafe(cmd, vars) {
					bad = append(bad, cmd)
				}
			}
		}
	}
	return bad
}

// signerDirSpanSafety checks the inline code spans of text's prose, outside
// the fenced blocks, as signerDirLinkSafety checks a block line, with the
// variables the blocks bind (03-12b review): a span that names the state
// directory must be one of the allowed commands.
func signerDirSpanSafety(text string) []string {
	var vars []string
	var prose strings.Builder
	inBlock := false
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			inBlock = !inBlock
			continue
		}
		if inBlock {
			if m := shellBinding.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
				vars = append(vars, m[1])
			}
			continue
		}
		prose.WriteString(l + "\n")
	}
	var bad []string
	for _, m := range inlineSpan.FindAllStringSubmatch(prose.String(), -1) {
		for _, cmd := range splitCommands(strings.Join(strings.Fields(m[1]), " ")) {
			if !commandLinkSafe(cmd, vars) {
				bad = append(bad, cmd)
			}
		}
	}
	return bad
}

// fencedBlocks returns the lines of each fenced code block of text.
func fencedBlocks(text string) [][]string {
	var out [][]string
	var block []string
	inBlock := false
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			if inBlock {
				out = append(out, block)
				block = nil
			}
			inBlock = !inBlock
			continue
		}
		if inBlock {
			block = append(block, l)
		}
	}
	return out
}

// joinContinued joins backslash-continued lines, with runs of white space
// collapsed.
func joinContinued(lines []string) []string {
	var joined []string
	cur := ""
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasSuffix(t, "\\") {
			cur += strings.TrimSuffix(t, "\\") + " "
			continue
		}
		joined = append(joined, strings.Join(strings.Fields(cur+t), " "))
		cur = ""
	}
	if cur != "" {
		joined = append(joined, strings.Join(strings.Fields(cur), " "))
	}
	return joined
}

// splitCommands splits a shell line at its unquoted control operators (;,
// &&, ||, | and &), leaving the redirects >|, &>, >& and <& whole; quotes
// and backslash escapes are kept in the commands it returns.
func splitCommands(l string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if c := strings.TrimSpace(cur.String()); c != "" {
			out = append(out, c)
		}
		cur.Reset()
	}
	quote := byte(0)
	for i := 0; i < len(l); i++ {
		c := l[i]
		split := false
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(l) {
				cur.WriteByte(c)
				i++
				c = l[i]
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\\' && i+1 < len(l):
			cur.WriteByte(c)
			i++
			c = l[i]
		case c == ';':
			split = true
		case c == '|' && (i == 0 || l[i-1] != '>'):
			if i+1 < len(l) && l[i+1] == '|' {
				i++
			}
			split = true
		case c == '&' && i+1 < len(l) && l[i+1] == '&':
			i++
			split = true
		case c == '&' && (i+1 >= len(l) || l[i+1] != '>') && (i == 0 || (l[i-1] != '>' && l[i-1] != '<')):
			split = true
		}
		if split {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

// commandLinkSafe reports whether one shell command, with vars bound to the
// state directory, passes signerDirLinkSafety's allowlist.
func commandLinkSafe(cmd string, vars []string) bool {
	if cmd == "" || strings.HasPrefix(cmd, "#") {
		return true
	}
	names := func(s string) bool {
		for _, dir := range stateDirNames(vars) {
			if strings.Contains(s, dir) {
				return true
			}
		}
		return false
	}
	visible := runuserScript.ReplaceAllString(cmd, "$1''")
	if !names(visible) {
		return true
	}
	for _, dir := range stateDirNames(vars) {
		if regexp.MustCompile(`^exec [0-9]+<"?` + regexp.QuoteMeta(dir) + `/signer\.lock"?$`).MatchString(cmd) {
			return true
		}
	}
	if stateDirCreate(cmd, vars) {
		return true
	}
	if !strings.HasPrefix(cmd, "runuser -u certlease-signer ") && !directChildRemoval(cmd, vars) {
		return false
	}
	for _, m := range shellRedirect.FindAllStringSubmatch(visible, -1) {
		if names(m[1]) {
			return false
		}
	}
	return true
}

// stateDirNames are the ways a shell line names the state directory: the
// literal path, and $V and ${V} for each variable V bound to it.
func stateDirNames(vars []string) []string {
	out := []string{signerStateDir}
	for _, v := range vars {
		out = append(out, "$"+v, "${"+v+"}")
	}
	return out
}

// stateDirCreate reports whether l is root's creation of the state
// directory itself, owned by certlease-signer (signer-install.md step 4):
// its parent is root's, so no link of certlease-signer's lies on the path.
// Nothing below the directory may be named.
func stateDirCreate(l string, vars []string) bool {
	op, ok := strings.CutPrefix(l, "install -d -o certlease-signer -g certlease-signer -m 0700 ")
	if !ok {
		return false
	}
	op = strings.Trim(op, `"`)
	return slices.Contains(stateDirNames(vars), op) || op == signerStateDir+"/"
}

// directChildRemoval reports whether l is an rm -f whose every operand is a
// direct child of the state directory ("$S/<name>" for a variable S bound
// to it, or the literal path), never incoming or anything below it.
func directChildRemoval(l string, vars []string) bool {
	ops, ok := strings.CutPrefix(l, "rm -f ")
	if !ok {
		return false
	}
	for _, op := range strings.Fields(ops) {
		op = strings.Trim(op, `"`)
		name := ""
		for _, dir := range stateDirNames(vars) {
			if rest, ok := strings.CutPrefix(op, dir+"/"); ok {
				name = rest
			}
		}
		if name == "" || strings.Contains(name, "/") || name == "incoming" || strings.ContainsAny(name, "*?[") {
			return false
		}
	}
	return true
}

// TestCARotationRunbookLinkSafety (03-12b): in ca-rotation.md root runs
// nothing below the signer's state directory: the files below incoming/
// are removed, written and read only as certlease-signer, in the pinned
// forms, in the fenced blocks and in the prose's inline code spans. The
// fixture subtests pin what the checker refuses and accepts.
func TestCARotationRunbookLinkSafety(t *testing.T) {
	block := func(lines ...string) string { return "```\n" + strings.Join(lines, "\n") + "\n```\n" }
	const bind = "S=/var/lib/certlease-signer"
	for _, c := range []struct {
		name string
		text string
		bad  bool
	}{
		{"one_line_root_write_refused", block("install -o certlease-signer -g certlease-signer -m 0600 /media/transfer/ceremony/* /var/lib/certlease-signer/incoming/"), true},
		{"continuation_line_write_refused", block("install -o certlease-signer -g certlease-signer -m 0600 \\", "  /media/transfer/ceremony/* /var/lib/certlease-signer/incoming/"), true},
		{"root_redirect_refused", block(bind, `runuser -u certlease-signer -- cat /media/transfer/x >"$S/incoming/y"`), true},
		{"root_rm_under_incoming_refused", block(bind, `rm -f "$S/incoming/bundle.json"`), true},
		// A runuser prefix covers its own command only: root runs what
		// follows a control operator (03-12b review).
		{"and_list_after_runuser_refused", block(bind, `runuser -u certlease-signer -- true && rm -f "$S/incoming/x"`), true},
		{"semicolon_after_runuser_refused", block(`runuser -u certlease-signer -- true; chown root /var/lib/certlease-signer/incoming/x`), true},
		{"pipe_to_root_tee_refused", block(bind, `runuser -u certlease-signer -- cat /media/x | tee "$S/incoming/y"`), true},
		// Root's shell opens a redirect's target, quoted or not.
		{"single_quoted_redirect_target_refused", block(`runuser -u certlease-signer -- cat /media/x >'/var/lib/certlease-signer/incoming/y'`), true},
		{"noclobber_override_redirect_refused", block(bind, `runuser -u certlease-signer -- cat /media/x >|"$S/incoming/y"`), true},
		{"ampersand_redirect_refused", block(bind, `runuser -u certlease-signer -- cat /media/x &>"$S/incoming/y"`), true},
		{"inline_span_root_write_refused", block(bind, "true") + "Then run `rm -f \"$S/incoming/x\"` as root.\n", true},
		{"inline_span_literal_dir_refused", "Then run `chown root /var/lib/certlease-signer/incoming/x`.\n", true},
		{"runuser_form_accepted", block(bind,
			`runuser -u certlease-signer -- rm -f "$S/incoming/bundle.json" \`, `  "$S/incoming/policy.json"`,
			`runuser -u certlease-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$S/incoming/bundle.json" <"/media/transfer/succ/bundle.json"`,
			`runuser -u certlease-signer -- cat "$S/incoming/user-g2.json" >/media/transfer/user-g2.json`,
			`rm -f "$S/restore-recovery-pending"`, `exec 9<"$S/signer.lock"`), false},
		{"state_dir_create_accepted", block("install -d -o certlease-signer -g certlease-signer -m 0700 /var/lib/certlease-signer"), false},
		{"incoming_create_by_root_refused", block("install -d -o certlease-signer -g certlease-signer -m 0700 /var/lib/certlease-signer/incoming"), true},
		{"inline_span_runuser_accepted", block(bind, "true") + "As the signer's user\n(`runuser -u certlease-signer -- rm -f \"$S/software/user-g2.age\"`), or\nremove it.\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := append(signerDirLinkSafety(c.text), signerDirSpanSafety(c.text)...); (len(got) != 0) != c.bad {
				t.Fatalf("signerDirLinkSafety refused %q, want refused %t", got, c.bad)
			}
		})
	}
	t.Run("runbook_blocks_pass", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "ca-rotation.md")))
		if bad := append(signerDirLinkSafety(data), signerDirSpanSafety(data)...); len(bad) != 0 {
			t.Fatalf("ca-rotation.md runs, as root, below the signer's state directory:\n%s", strings.Join(bad, "\n"))
		}
		for _, want := range []string{`runuser -u certlease-signer -- sh -c 'umask 077 && set -C && cat >"$1"'`, "runuser -u certlease-signer -- rm -f",
			// The switch (03-12e2): the export comes in as the signer's
			// user, and retire-key runs behind the pinned runuser form.
			`"$S/incoming/previous.jsonl"`, switchRunuser + "certlease-signer ca-rotate retire-key"} {
			if !strings.Contains(data, want) {
				t.Errorf("ca-rotation.md lacks %q", want)
			}
		}
	})
}

// TestCARotationRunbookAbortPrev (03-12b review): the abort signs on the
// bundle in force, ceremony 1's successor in /media/transfer/succ, as the
// e2e test does (TestCANextAndAbort); ceremony 1's own --prev directory
// would fail on its SHA-256 or with no such entry.
func TestCARotationRunbookAbortPrev(t *testing.T) {
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "ca-rotation.md")))
	win, err := sectionWindow(data, &signingSection{id: "ca_abort_prev", file: "ca-rotation.md", section: "Abort"})
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(strings.ReplaceAll(win, "\\\n", " ")), " ")
	for _, want := range []string{"certlease root sign --prev /media/transfer/succ --prev-sha256 ", "--policy /media/transfer/succ/policy.json"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the abort section lacks %q", want)
		}
	}
	if strings.Contains(win, "/media/transfer/prev") {
		t.Error("the abort section signs on ceremony 1's --prev directory, not on the bundle in force")
	}
}

// TestSignerInstallGenesisLinkSafety (03-12b review): in signer-install.md
// root reads, creates and writes nothing below the signer's state directory
// in the genesis steps 4 to 6 either: their fenced blocks pass
// signerDirLinkSafety (their prose names the directory's files as nouns,
// so its inline spans are not checked), and its runuser forms for the
// read, the directory and the writes are there.
func TestSignerInstallGenesisLinkSafety(t *testing.T) {
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	for _, section := range []string{"4. Create the state directory", "5. Root ceremony", "6. Install the bundle"} {
		win, err := sectionWindow(data, &signingSection{id: section, file: "signer-install.md", section: section})
		if err != nil {
			t.Fatal(err)
		}
		if bad := signerDirLinkSafety(win); len(bad) != 0 {
			t.Errorf("signer-install.md step %s runs, as root, below the signer's state directory:\n%s", section, strings.Join(bad, "\n"))
		}
	}
	for _, want := range []string{
		"runuser -u certlease-signer -- cat /var/lib/certlease-signer/ca-pubkeys.json >/media/transfer/ca-pubkeys.json",
		`runuser -u certlease-signer -- sh -c 'umask 077 && mkdir -p "$1"' sh "$S/incoming"`,
		`runuser -u certlease-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$S/incoming/$f" <"/media/transfer/ceremony/$f"`,
	} {
		if !strings.Contains(data, want) {
			t.Errorf("signer-install.md lacks %q", want)
		}
	}
}

// TestSectionWindowRefusals (03-14b): sectionWindow refuses a duplicated
// marker, a missing marker and an end before its start.
func TestSectionWindowRefusals(t *testing.T) {
	text := "# T\n\n## Steps\n\n1. **One**\n   a\n2. **Two**\n   b\n2. **Two again**\n\n## Other\n"
	for _, c := range []struct {
		name string
		e    *signingSection
	}{
		{"duplicated_marker", &signingSection{id: "dup", section: "Steps", start: "1. **One", end: "2. **Two"}},
		{"missing_marker", &signingSection{id: "missing", section: "Steps", start: "3. **Three"}},
		{"end_before_start", &signingSection{id: "order", section: "Steps", start: "2. **Two again", end: "1. **One"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if w, err := sectionWindow(text, c.e); err == nil {
				t.Errorf("sectionWindow accepted the fixture, window %q", w)
			}
		})
	}
}

// switchRunuser is the prefix every signer command of the switch sections
// of signer-install.md runs behind (03-12e).
const switchRunuser = "runuser -u certlease-signer -g certlease-signer -G tss -- "

// switchSections are the "## " sections of signer-install.md that hold the
// switch install, the key removal and the restore from before a switch
// (03-12e).
var switchSections = []string{"Install a successor bundle: stop, install, start", "Snapshot restore: check the clock first"}

// TestSignerInstallSwitchFences (03-12e): signer-install.md tells the
// operator how to install a switch behind --previous, what each refusal
// means, how retire-key removes the old key per backend and proves before
// it removes, why serve and doctor refuse while the key is held, and how
// to recover a restore older than the last switch; it reads as written in
// its end state, naming neither 03-12e nor 03-12f outside a code span (the
// later 03-13b and 03-13d are named).
func TestSignerInstallSwitchFences(t *testing.T) {
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	flat := normalizeSpace(strings.ReplaceAll(data, "\\\n", " "))
	for _, want := range []string{
		"install_previous_required", "install_previous_not_extended", "drain_window_too_short", "drain_window_too_long",
		"ca-rotate retire-key", "active_key_unusable", "draining_key_still_usable", "ssh-add -d", "SSH_AUTH_SOCK",
		"deleted from the token", "a fresh export", "lost switch bundle", "does not hold the old key",
		"is a prefix of the newest saved export", "prepare takes the roles user, host, machine, log and ops, and refuses any other name",
		"removing an earlier log key is 03-13d's", "those cases are 03-13d's",
		"A prepared log generation that no installed bundle names cannot be removed (03-13d), and with the piv backend it holds one of the shared generation slots",
		"prepare refuses such a key for role log all the same",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("signer-install.md lacks %q", want)
		}
	}
	previous := false
	for _, block := range fencedBlocks(data) {
		for _, cmd := range joinContinued(block) {
			if strings.Contains(cmd, "certlease-signer install-bundle ") && strings.Contains(cmd, " --previous ") {
				previous = true
			}
		}
	}
	if !previous {
		t.Error("signer-install.md has no install-bundle command with --previous")
	}
	var prose strings.Builder
	inBlock := false
	for _, l := range strings.Split(data, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			inBlock = !inBlock
			continue
		}
		if !inBlock {
			prose.WriteString(l + "\n")
		}
	}
	bare := inlineSpan.ReplaceAllString(prose.String(), "")
	if strings.Contains(bare, "03-12e") {
		t.Error("signer-install.md names 03-12e outside a code span; describe the rotation as written in its end state")
	}
	// 03-12f is described in its end state too (03-12f); the exact token, so
	// that a later 03-12f2 does not trip it.
	for _, m := range planNumber.FindAllStringSubmatch(bare, -1) {
		if m[1] == "03-12f" {
			t.Error("signer-install.md names 03-12f outside a code span; describe the rotation as written in its end state")
		}
	}
}

// TestSignerInstallSwitchPreviousCopy (03-12e pre-merge review): the switch
// install block of signer-install.md removes an older incoming/previous.jsonl
// as the signer's user before it copies the newest export in (set -C refuses
// to overwrite, and a second switch is the normal case), and chains the rm,
// the copy and install-bundle with && so the install never runs against a
// stale export after a failed copy.
func TestSignerInstallSwitchPreviousCopy(t *testing.T) {
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	win, err := sectionWindow(data, &signingSection{id: "switch", file: "signer-install.md", section: switchSections[0]})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, b := range fencedBlocks(win) {
		if slices.ContainsFunc(b, func(l string) bool {
			return strings.Contains(l, "incoming/previous.jsonl") && strings.Contains(l, "set -C")
		}) {
			lines = b
		}
	}
	if lines == nil {
		t.Fatal("the switch section has no block that copies incoming/previous.jsonl in")
	}
	rm, cp, inst := -1, -1, -1
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "runuser -u certlease-signer -- rm -f ") && strings.Contains(l, `"$S/incoming/previous.jsonl"`):
			rm = i
		case strings.HasPrefix(l, "runuser -u certlease-signer -- sh -c ") && strings.Contains(l, "set -C") && strings.Contains(l, `"$S/incoming/previous.jsonl"`):
			cp = i
		case strings.HasPrefix(l, switchRunuser+"certlease-signer install-bundle"):
			inst = i
		}
	}
	if rm < 0 || cp < 0 || inst < 0 {
		t.Fatalf("the block lacks the rm as the signer's user (%d), the copy (%d) or the install (%d):\n%s", rm, cp, inst, strings.Join(lines, "\n"))
	}
	if rm >= cp || cp >= inst {
		t.Errorf("order is rm %d, copy %d, install %d; want rm, then copy, then install", rm, cp, inst)
	}
	for name, i := range map[string]int{"rm": rm, "copy": cp} {
		if !strings.HasSuffix(strings.TrimSpace(lines[i]), "&&") {
			t.Errorf("the %s line does not end in && and so does not gate the next command: %q", name, lines[i])
		}
	}
	if cp != rm+1 || inst != cp+1 {
		t.Errorf("the rm, the copy and the install are not consecutive lines (%d, %d, %d)", rm, cp, inst)
	}
}

// TestRunbookAuditVerifyPins (03-12e pre-merge review): trust.MatchPins needs
// the pinned set to equal the bundle's root set, so every `certlease audit
// verify --pin SHA256:` command of the runbooks pins both roots; one pin
// fails a valid export and sends the operator to escalate as for a fork.
func TestRunbookAuditVerifyPins(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "docs", "runbooks", "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no runbooks found: %v", err)
	}
	signerInstall := 0
	for _, f := range files {
		for i, l := range strings.Split(string(readTestFile(t, f)), "\n") {
			if !strings.Contains(l, "certlease audit verify --pin SHA256:") {
				continue
			}
			if filepath.Base(f) == "signer-install.md" {
				signerInstall++
			}
			if n := strings.Count(l, "--pin SHA256:"); n != 2 {
				t.Errorf("%s:%d pins %d roots, want both: %s", filepath.Base(f), i+1, n, strings.TrimSpace(l))
			}
		}
	}
	if signerInstall < 9 {
		t.Errorf("signer-install.md has %d audit verify --pin commands, want at least 9", signerInstall)
	}
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	lines := strings.Split(data, "\n")
	restore := 0
	for i, l := range lines {
		if strings.Contains(l, "--previous /tmp/restored.jsonl <the newest saved export>") {
			restore++
			if i == 0 || strings.Count(lines[i-1], "--pin SHA256:") != 2 {
				t.Errorf("the restore check at line %d does not pin both roots", i+1)
			}
		}
	}
	if restore != 1 {
		t.Errorf("found %d restore step 5 checks, want 1", restore)
	}
}

// TestSwitchRunbookLinkSafety (03-12e): the switch sections of
// signer-install.md, which neither TestCARotationRunbookLinkSafety nor
// TestSignerInstallGenesisLinkSafety reads, run nothing as root below the
// signer's state directory: their fenced blocks pass signerDirLinkSafety
// (their prose names the directory's files as nouns, so the inline spans
// are not checked), and retire-key and install-bundle --previous run
// behind the pinned runuser form. The fixture subtests pin the checker's
// verdict on the root and runuser forms of both commands.
func TestSwitchRunbookLinkSafety(t *testing.T) {
	block := func(lines ...string) string { return "```\n" + strings.Join(lines, "\n") + "\n```\n" }
	const (
		retire  = "certlease-signer ca-rotate retire-key --state-dir /var/lib/certlease-signer --role user"
		install = "certlease-signer install-bundle --state-dir /var/lib/certlease-signer --bundle /var/lib/certlease-signer/incoming/bundle.json --policy /var/lib/certlease-signer/incoming/policy.json --previous /root/export.jsonl"
		// exempt is the one existing line of the restore section that names
		// the state directory as root: it only prints its name.
		exempt = `echo "$S is in use by another certlease-signer process" >&2`
	)
	for _, c := range []struct {
		name string
		text string
		bad  bool
	}{
		{"root_retire_key_refused", block(retire), true},
		{"root_install_bundle_previous_refused", block(install), true},
		{"runuser_retire_key_accepted", block(switchRunuser + retire), false},
		{"runuser_install_bundle_previous_accepted", block(switchRunuser + install), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := signerDirLinkSafety(c.text); (len(got) != 0) != c.bad {
				t.Fatalf("signerDirLinkSafety refused %q, want refused %t", got, c.bad)
			}
		})
	}
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	windows := make([]string, 0, len(switchSections))
	for _, section := range switchSections {
		win, err := sectionWindow(data, &signingSection{id: section, file: "signer-install.md", section: section})
		if err != nil {
			t.Fatal(err)
		}
		windows = append(windows, win)
	}
	t.Run("switch_sections_pass_the_block_check", func(t *testing.T) {
		for i, win := range windows {
			var bad []string
			for _, cmd := range signerDirLinkSafety(win) {
				if cmd != exempt {
					bad = append(bad, cmd)
				}
			}
			if len(bad) != 0 {
				t.Errorf("signer-install.md section %q runs, as root, below the signer's state directory:\n%s", switchSections[i], strings.Join(bad, "\n"))
			}
		}
	})
	t.Run("switch_sections_pin_the_runuser_forms", func(t *testing.T) {
		retireForm, installForm := false, false
		for _, win := range windows {
			for _, b := range fencedBlocks(win) {
				for _, cmd := range joinContinued(b) {
					if strings.HasPrefix(cmd, switchRunuser+"certlease-signer ca-rotate retire-key") {
						retireForm = true
					}
					if strings.HasPrefix(cmd, switchRunuser+"certlease-signer install-bundle") && strings.Contains(cmd, "--previous") {
						installForm = true
					}
				}
			}
		}
		if !retireForm || !installForm {
			t.Fatalf("the switch sections lack the runuser form of retire-key (%t) or of install-bundle --previous (%t)", retireForm, installForm)
		}
	})
}

// TestCARotationAbortSentence (03-12e): ca-rotation.md's abort section no
// longer promises a retire-key command for an aborted key: retire-key
// removes draining keys only, and an aborted key is destroyed by hand.
func TestCARotationAbortSentence(t *testing.T) {
	data := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "ca-rotation.md")))
	win, err := sectionWindow(data, &signingSection{id: "ca_abort_sentence", file: "ca-rotation.md", section: "Abort"})
	if err != nil {
		t.Fatal(err)
	}
	flat := normalizeSpace(win)
	if strings.Contains(flat, "no retire-key command yet") {
		t.Error("the abort section still says there is no retire-key command yet")
	}
	for _, want := range []string{"destroy the aborted key by hand", "retire-key removes draining keys only"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the abort section lacks %q", want)
		}
	}
}

// caRotationRunbook reads docs/runbooks/ca-rotation.md (03-12e2).
func caRotationRunbook(t *testing.T) string {
	t.Helper()
	return string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "ca-rotation.md")))
}

// caRotationWindow is the "## " section of ca-rotation.md whose heading
// starts with section (03-12e2).
func caRotationWindow(t *testing.T, data, section string) string {
	t.Helper()
	win, err := sectionWindow(data, &signingSection{id: section, file: "ca-rotation.md", section: section})
	if err != nil {
		t.Fatal(err)
	}
	return win
}

// blockCommands are the commands of text's fenced blocks, continuations
// joined and each line split at its control operators (03-12e2).
func blockCommands(text string) []string {
	var out []string
	for _, b := range fencedBlocks(text) {
		for _, l := range joinContinued(b) {
			out = append(out, splitCommands(l)...)
		}
	}
	return out
}

// commandPrefix strips the runuser, env and sudo prefixes a runbook puts
// before a command (03-12e2).
var commandPrefix = regexp.MustCompile(`^(?:(?:runuser(?: -[ugG] \S+)* --|env(?: [A-Za-z_][A-Za-z0-9_]*=\S*)*|sudo(?: -u \S+)?) )+`)

// planNumber is a plan number of this project in prose, such as 03-12b
// (03-12e2).
var planNumber = regexp.MustCompile(`(?:^|[^0-9A-Za-z-])(0[0-9]-[0-9]{2}[a-z0-9]*)`)

// retireFile is a file name that ca-rotate retire-key prints, with its
// optional surrounding quotes (03-12e2).
var retireFile = regexp.MustCompile(`"?[^\s"<>]*retire-[a-z]+-g[0-9]+(?:-cert\.pub)?"?`)

// TestCARotationSwitchRunbook (03-12e2): ca-rotation.md describes the
// whole rotation in its end state: the phrases of each step, no plan
// number of this rotation outside a code span, both roots pinned on every
// audit verify, and the files retire-key prints written by root only in a
// private directory of its own.
func TestCARotationSwitchRunbook(t *testing.T) {
	data := caRotationRunbook(t)
	t.Run("required_phrases", func(t *testing.T) {
		flat := normalizeSpace(strings.ReplaceAll(data, "\\\n", " "))
		for _, want := range []string{
			"Before ceremony 2", "upgrade gate", "switch_floor", "live on", "certlease host forget", "--previous",
			"drain_window_too_short", "burned", "fresh output directory", "retire-key", "certlease-agent check",
			"trust_expired", "bundle_behind", "clients have refreshed", "every copy of a refused bundle", "UNVERIFIED", "residual",
		} {
			if !strings.Contains(flat, want) {
				t.Errorf("ca-rotation.md lacks %q", want)
			}
		}
	})
	t.Run("no_plan_numbers", func(t *testing.T) {
		var prose strings.Builder
		inBlock := false
		for _, l := range strings.Split(data, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "```") {
				inBlock = !inBlock
				continue
			}
			if !inBlock {
				prose.WriteString(l + "\n")
			}
		}
		bare := inlineSpan.ReplaceAllString(prose.String(), "")
		for _, m := range planNumber.FindAllStringSubmatch(bare, -1) {
			// 03-12f and 03-12f2 are described in their end state, and so
			// is the ops-key rotation, which no doc names by its plan
			// (TestOpsKeyRotationRunbook/no_doc_names_the_ops_plan);
			// 03-13b, 03-13d and 03-16 are named (03-13).
			if !slices.Contains([]string{"03-13b", "03-13d", "03-16"}, m[1]) {
				t.Errorf("ca-rotation.md names plan %s outside a code span; describe the rotation in its end state", m[1])
			}
		}
	})
	// The host-CA gate in its end state (03-12f2): every new sentence of
	// ca-rotation.md on the host role, and the sentences of
	// machine-identities.md and signer-install.md that agree with it, each
	// in its own window; and none of the earlier wordings.
	t.Run("host_ca_gate", func(t *testing.T) {
		head := data
		if i := strings.Index(data, "\n## "); i >= 0 {
			head = data[:i]
		}
		window := func(e *signingSection) string {
			w, err := sectionWindow(string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", e.file))), e)
			if err != nil {
				t.Fatalf("%s: %v", e.id, err)
			}
			return w
		}
		machine := window(&signingSection{id: "machine_identities_host_trust", file: "machine-identities.md", section: "Renew a machine certificate"})
		switchTrust := window(&signingSection{id: "signer_install_switch_trust", file: "signer-install.md", section: "Install a successor bundle", start: "### Install a CA switch"})
		for _, w := range []struct {
			name, text      string
			holds, holdsNot []string
		}{
			{"ca-rotation.md \"The host CA\"", caRotationWindow(t, data, "The host CA"), []string{
				"clients have refreshed",
				"The gate concerns every account whose ssh reads certlease's managed trust files",
				"into the `~/.ssh` of the account they run as",
				"before its first Host or Match line",
				"Such an account gains a host CA line only when it refreshes",
				"one `@cert-authority` line for each host CA the trust bundle trusts at the client's clock",
				"An account that never had these files keeps its own configuration",
				"no earlier than ceremony 1's install plus the user profile's max TTL",
				"the largest user `max_ttl_seconds` of the policy in force at ceremony 1's install and of every policy installed since",
				"every user certificate issued before ceremony 1's install under the policy then in force has expired",
				"one issued before the install under an earlier policy with a larger user cap may still be valid",
				"so a user whose only certificates were issued before that install under the policy then in force needs a new one, from a login or from an admin",
				"The wait does not show that a login refreshed",
				"Before ceremony 2's install, every account whose ssh reads the managed files has refreshed",
				"a user who always passes `--no-known-hosts` included",
				"An account has refreshed when its managed `~/.ssh/certlease_known_hosts` holds the new host CA's line",
				"the `@cert-authority` line that ends `certlease host CA generation <g>`",
				"An account that runs ssh from several computers has refreshed when the file on each of them holds the line",
				"A user refreshes with a `certlease login` without `--no-known-hosts`",
				"The file shows whether it wrote the line",
				"the login succeeds whatever its host trust outcome",
				"run as the account ssh runs as and on the computer it runs from",
				"one that ran with `--no-known-hosts` adds no host CA line: it only narrows the file",
				"(a bundle installed in between still lists it when its ceremony printed no `CA host` line",
				"A user who always passes `--no-known-hosts` runs one `certlease login` without it",
				"which exits 0 when it refreshed",
				"the file, not the exit, shows the new line",
				"Whichever way, the line is the check",
				"so a refresh that wrote only the old line is repeated until the file holds the new one",
				"It needs an admin key from the root-signed policy, loaded in ssh-agent",
				"is refreshed only by an admin who runs `certlease known-hosts sync` as that account after ceremony 1's install and before ceremony 2's install",
				"who then checks that account's file for the line",
				"it is a client that never refreshes",
				"That sync signs with the admin key through the ssh-agent the account reaches",
				"its fingerprint given with `--admin-key`",
				"every one of its processes can ask it to sign with any key it holds",
				"at an admin quorum of 1, the default, one admin signature authorises a new directory",
				"use an agent that holds the admin key alone, run the sync while nothing else runs as that account, and end the agent's reach right after",
				"(UNVERIFIED: no test runs sync for another account.)",
				"No tool counts the clients that have refreshed",
				"the gate is the operator's",
				"which a bundle that changes only the host role leaves as it is",
				"`bundle v<N> on <X>/<M> hosts` of `certlease host status`",
				"a host removed from the directory stays in M until `certlease host forget`",
				"refuses the certificate the signer issues it after the switch (`answer_unpinned_ca`",
				"an answer by a host CA outside the agent's trusted set; UNVERIFIED end to end",
				"`TestDecide/backoff_schedule`",
				"(UNVERIFIED: no test shows a kept certificate surviving that refusal)",
				"until it takes that bundle or the old certificate runs out, after which clients refuse it",
				"uses the host profile's `max_ttl_seconds`",
				"each host whose certificate certlease-agent renews keeps serving its certificate by the old host CA",
				"unless the agent replaces it earlier",
				"A certificate the agent obtains lives the smaller of 30 days and the host cap",
				"at most about 20 days after the switch, and for many hosts sooner",
				"moves to the new host CA only when an admin issues it a new one after the switch",
				"(UNVERIFIED: no test issues a host certificate by hand across a host-CA switch)",
				"holds both host CA lines and accepts either certificate",
				"holds only the old host CA's line: it reaches each host until that host moves",
				"`Host key verification failed` from then on, possibly weeks after the switch, until it refreshes",
				"Watching for failures right after the switch shows little",
				"No file that sshd reads lists a host CA key",
				"removes its line from `certlease_known_hosts` once its `trusted_until` has passed on the client's clock",
				"each agent stops accepting answers signed by it at its `trusted_until`",
				"key's `trusted_until`, the earliest moment a client stops trusting it",
				"Run in CI: `TestHostCARotation`",
				"waits for the host's heartbeat to report ceremony 1's bundle before the switch",
				"the host asks for no certificate, installs no other and its agent refuses no answer",
				"is refused with `Host key verification failed` after the renewal",
				"The test does not wait the gate's time",
				// certlease machine renew refreshes an automation account's host CA lines (03-12g).
				"a refresh writes one `@cert-authority` line for each host CA the trust bundle trusts at the client's clock, `certlease machine renew` adds the line of an active or next host CA that the file lacks",
				"An automation account that has the managed files refreshes itself with `certlease machine renew`, run as the account ssh runs as, with `$HOME` its home",
				"Every run, whether it renews the certificate or finds it not due, adds to the account's `certlease_known_hosts` the line of each active or next host CA of the trust bundle that the file lacks",
				"over the host names that the file's lines for the host CAs the bundle trusts already name, in the form a refresh writes",
				"It adds no host name, writes no revocation and never creates the file",
				"an admin's `certlease known-hosts sync` as that account is its first refresh, and it brings new host names and revocations",
				"When the certificate is written or not due but host trust could not be refreshed, it exits 4",
				"so the time between two of its runs bounds how soon that happens: check the file before ceremony 2's install",
				"nor a `certlease machine renew` that runs (a host that ssh connects onward from, or an automation account that runs it with `--no-known-hosts`)",
				"The same holds for the first sync of an automation account",
				"never gains the new host CA's line, from a refresh or from `certlease machine renew`, cannot be rotated safely",
				"one host at a host cap of 90 s and three clients on loopback",
				"A third client's file starts as the second's: `certlease machine renew`, run after ceremony 1's install and not due, adds to it exactly the new host CA's line for the host's name",
				"(with `--no-known-hosts` it changes nothing), and with that file the client reaches the host right after the switch and after the renewal",
				"UNVERIFIED: the host drain's end on a real host and client (unit-tested only), a real fleet, a client on Windows, clients older than OpenSSH 8.5, real clients that never refresh, a `certlease machine renew` that a real cron job or timer runs, and a sync run for another account",
				"The test renews from an account that also holds an administrator's configuration, not from an automation account of its own",
				// How the automation account runs it and when it has refreshed (03-12g,
				// pre-merge review).
				"with `$HOME` its home, and without `--no-known-hosts`",
				"Such an account has refreshed once a run after ceremony 1's install has left the new line in its file",
			}, []string{
				"UNVERIFIED until",
				// The wordings before certlease machine renew refreshed host CA lines (03-12g).
				"is never rewritten by a full refresh",
				"(an automation account, or a host that ssh connects onward from)",
			}},
			{"ca-rotation.md before its first \"## \" line", head, []string{
				"`TestHostCARotation` for what the host CA's gate prevents",
			}, nil},
			{"ca-rotation.md \"Run in CI\"", caRotationWindow(t, data, "Run in CI"), []string{
				"`TestHostCARotation` (the same job: what the host CA's gate prevents",
				"UNVERIFIED: the drain on real hosts of a fleet, the machine CA, the host drain's end on a real host and client (unit-tested only)",
				// The third client, which certlease machine renew refreshed (03-12g).
				"a client that refreshed and one that did not across the host's renewal, and one that `certlease machine renew` refreshed",
			}, []string{"the host CA end to end"}},
			{"ca-rotation.md \"Before ceremony 2\"", caRotationWindow(t, data, "Before ceremony 2"), []string{
				"at least the user profile's max TTL after ceremony 1's install",
				"a user who always passes `--no-known-hosts` included",
				"gets the line from an admin who runs `certlease known-hosts sync` as that account",
				"`bundle v<N> on <M>/<M> hosts` for the server's current bundle N",
				"ceremony 1's or a later one that still lists the new host CA",
				"no earlier than the gate of \"The host CA\" allows",
				"of every account whose ssh reads the managed files holds the new host CA's line",
				"`certlease ca issue --ca host` lives as long as its `--ttl`, up to the host profile's `max_ttl_seconds`, which the floor of \"Ceremony 2\" covers",
				"lies past a role's floor only when a certificate was issued under an earlier policy whose cap for its role was larger",
				// An automation account gets the line from certlease machine renew run
				// without --no-known-hosts (03-12g, pre-merge review).
				"an automation account that runs `certlease machine renew` without `--no-known-hosts` gets the line from it",
				// Who gets the line from an admin (03-12g, pre-merge review).
				"an account that has neither a login of its own nor a `certlease machine renew` that runs gets the line from an admin",
			}, []string{"has no cap on its validity", "can make the switch of the host role wait"}},
			{"ca-rotation.md \"What changes for nobody\"", caRotationWindow(t, data, "What changes for nobody"), []string{
				"a client must have refreshed first",
			}, nil},
			{"machine-identities.md \"Renew a machine certificate\"", machine, []string{
				"after ceremony 1's install and before ceremony 2's install",
				// certlease machine renew refreshes the host CA lines, and exits 4 when it cannot (03-12g).
				"the only other files it changes are the account's host trust files",
				"keeps an automation account's host CA lines current",
				"every run, renewed or not due, adds to it the line of each active or next host CA of the root-verified trust bundle that the file lacks",
				"and records that bundle's version in `host-trust.json`, as a refresh does",
				"prints one line on stderr when it adds a line and nothing when nothing changed",
				"and `--no-known-hosts` turns off the adding and the version record, not the removal",
				"It never adds a host name, never creates the file and never writes `certlease_revoked_hosts.krl` or `certlease_ssh_config`",
				"the file's first version, new host names and revocations reach the account only when an admin runs `certlease known-hosts sync` as that account",
				"Run in CI: `TestMachineHostTrust`, `TestAddHostCALines` and, end to end, `TestHostCARotation`",
				"UNVERIFIED: a run by a real cron job or timer, an account whose renewal runs as another OS account than its ssh or with another `$HOME` than its home in the account database, Windows, and a sync that an admin runs for another account",
				"4 when the certificate was written or is not due but the host CA lines could not be refreshed",
				"1 for any refusal or failure of the renewal itself, whatever happened to the host CA lines",
				"An account whose home holds no `~/.ssh/certlease_known_hosts`, or a run with `--no-known-hosts`, never gets 4",
				"one whose home holds it gets 4 on every run while the server serves an older trust bundle than the account verified before, while its managed file is damaged or its state is missing, damaged or of another installation, or while `$HOME` is unset, empty or not the account's home (such a run changes no host CA line)",
				"The end-to-end run renews from an account that also holds an administrator's configuration; the command-level tests also renew from a configuration without a user",
				"checks the answer against the root-verified trust bundle before it writes the certificate: it is a user certificate",
				"An account whose file holds no line of a host CA the trust bundle trusts, as after a drain it missed, gets no line, and 0 unless the refresh fails for another reason: only an admin's `certlease known-hosts sync` as that account gives it one again",
				// The account the renewal runs as, what exit 0 and 4 print, what exit 4
				// calls for, and what the step also does (03-12g, pre-merge review).
				"for the OS account it runs as: run it as the account whose ssh reads the file",
				"0 when the certificate was written or is not due and the host CA lines were refreshed or needed no change",
				"the reason is the `Warning: host trust not refreshed in` line on stderr; the certificate is kept",
				"item 7 for an older trust bundle, item 8 for a damaged file or a state that is missing, damaged or of another installation (start over, then an admin's `certlease known-hosts sync` as that account), and item 9 for `$HOME`",
				// The pointer sentence's lead-in (03-12g, pre-merge review).
				"What to do is in [enroll-user.md](enroll-user.md), \"Trusting hosts without TOFU\": item 7",
				"so that a server cannot later serve an older bundle unnoticed",
				"It also removes the lines of host CAs the bundle no longer trusts, as every command that verifies the bundle does",
				"It makes no request of its own for this",
				// Which accounts the $HOME case of exit 4 reaches: one the CLI can
				// look up, not one known only through NSS or LDAP, and not Windows
				// (the owner's decision of 2026-11-24, pre-merge review).
				"for one known only through NSS or LDAP (enroll-user.md, item 9) a run without `$HOME` finds no home, changes nothing and gets 0",
				"on Windows the home is `%USERPROFILE%` and is compared with no account database",
			}, []string{
				"before a host-CA rotation",
				// The wordings before certlease machine renew refreshed host CA lines (03-12g).
				"`certlease machine renew` does not refresh the host trust files",
				"It writes only the certificate",
				"is refreshed only by an admin who runs",
				"0 when the certificate was written or is not due, 1",
				"before it writes anything",
				// The wordings before a run without $HOME got 4 and before the
				// sentence said what --no-known-hosts turns off (the owner's
				// decision of 2026-11-24).
				"turns it off",
				"neither does a run without `$HOME`",
			}},
			{"signer-install.md \"Install a CA switch\"", switchTrust, []string{
				"for the host role by the clients, and by the agents, which accept host certificates signed by it until then",
				"so that no certificate the signer issued under the old key outlives the trust in that key",
			}, []string{"trusted by hosts until", "the hosts' trust in it"}},
		} {
			flat := normalizeSpace(w.text)
			for _, want := range w.holds {
				if !strings.Contains(flat, want) {
					t.Errorf("%s lacks %q", w.name, want)
				}
			}
			for _, gone := range w.holdsNot {
				if strings.Contains(flat, gone) {
					t.Errorf("%s still holds %q", w.name, gone)
				}
			}
		}
	})
	t.Run("audit_verify_pins_both_roots", func(t *testing.T) {
		n := 0
		for _, cmd := range blockCommands(data) {
			if !strings.HasPrefix(commandPrefix.ReplaceAllString(cmd, ""), "certlease audit verify") {
				continue
			}
			n++
			if c := strings.Count(cmd, "--pin SHA256:"); c != 2 {
				t.Errorf("an audit verify of ca-rotation.md pins %d roots, want both: %s", c, cmd)
			}
		}
		if n < 2 {
			t.Errorf("ca-rotation.md has %d certlease audit verify commands, want at least 2 (after ceremony 1's install and after the switch)", n)
		}
	})
	// Review item A: every export of the runbook is copied onto the transfer
	// medium by the signer's user right after it is taken, its /tmp copy is
	// removed, the audit verify reads the copy on the medium, and the
	// switch install takes no export of its own.
	t.Run("exports_leave_the_box", func(t *testing.T) {
		copyLine := regexp.MustCompile(`^runuser -u certlease-signer -- cat (/tmp/\S+) >(/media/transfer/\S+) &&$`)
		n := 0
		for _, b := range fencedBlocks(data) {
			lines := joinContinued(b)
			for i, l := range lines {
				if !strings.Contains(l, "certlease-signer export-log ") {
					continue
				}
				n++
				out := ""
				if f := strings.Fields(l); slices.Contains(f, "--out") {
					out = f[slices.Index(f, "--out")+1]
				}
				if !strings.HasSuffix(l, " &&") || i+3 >= len(lines) {
					t.Errorf("the export-log line does not end in && before its copy and removal: %s", l)
					continue
				}
				m := copyLine.FindStringSubmatch(lines[i+1])
				if m == nil || m[1] != out {
					t.Errorf("the line after export-log --out %s is not a runuser cat of it onto /media/transfer chained with &&: %s", out, lines[i+1])
					continue
				}
				if lines[i+2] != "runuser -u certlease-signer -- rm -f "+out {
					t.Errorf("the copy of %s is not followed by its removal as the signer's user: %s", out, lines[i+2])
				}
				if !strings.HasPrefix(lines[i+3], "certlease audit verify ") || !strings.HasSuffix(lines[i+3], " "+m[2]) {
					t.Errorf("the audit verify after the export does not read the copy %s on the medium: %s", m[2], lines[i+3])
				}
			}
		}
		// The second export is written under the first one's name, so the
		// text before it says to move the first aside and keep it.
		if flat := normalizeSpace(caRotationWindow(t, data, "Remove the old key and restart")); !strings.Contains(flat, "First move `/media/transfer/export.jsonl` aside under another name and keep it") {
			t.Errorf("the section that overwrites /media/transfer/export.jsonl does not say to move the earlier export aside first")
		}
		// Every block that writes the export onto the medium, ceremony 1's
		// included (a second rotation's ceremony 1 writes over the first
		// rotation's switch export), has the sentence in the prose right
		// before it (03-12f).
		for _, p := range moveAsideBeforeExports(data) {
			t.Errorf("ca-rotation.md: %s", p)
		}
		// The third is the log-key rotation's export before its prepare
		// (03-13b), the anchor of that install.
		if n != 3 {
			t.Errorf("%d export-log commands in ca-rotation.md, want 3 (after ceremony 1's install, after the switch and before a log-key rotation's prepare)", n)
		}
		for _, b := range fencedBlocks(caRotationWindow(t, data, "Install the switch")) {
			for _, l := range b {
				if strings.Contains(l, "/tmp") || strings.Contains(l, "export-log") {
					t.Errorf("the switch install block names the signer box's own export: %s", l)
				}
			}
		}
	})
	// Review item D: a refused switch install leaves the signer stopped, so
	// the runbook says how to start it again, and not after a restore case.
	t.Run("refusal_restarts_the_signer", func(t *testing.T) {
		win := caRotationWindow(t, data, "Install the switch")
		flat := normalizeSpace(win)
		for _, want := range []string{
			"On any refusal except `install_previous_not_extended`, which goes to the restore section, destroy the refused files as stated above and then start the signer again, so that issuance is not left down",
			"The signer serves the bundle in force, whose old key is still active",
			"Repeat ceremony 2 later, from a fresh output directory.",
		} {
			if !strings.Contains(flat, want) {
				t.Errorf("the Install the switch section lacks %q", want)
			}
		}
		blocks := fencedBlocks(win)
		if len(blocks) < 2 {
			t.Fatalf("%d blocks in the Install the switch section, want the install and the start", len(blocks))
		}
		if last := blocks[len(blocks)-1]; len(last) != 1 || last[0] != "systemctl start certlease-signer.service" {
			t.Errorf("the last block of the Install the switch section is not the single start command: %q", last)
		}
		if strings.Index(win, "systemctl start certlease-signer.service") < strings.Index(win, "install_previous_not_extended") {
			t.Errorf("the start command comes before the refusal list")
		}
	})
	t.Run("retire_files_in_a_private_directory", func(t *testing.T) {
		cmds := blockCommands(caRotationWindow(t, data, "Remove the old key and restart"))
		if !slices.Contains(cmds, "D=$(mktemp -d)") {
			t.Fatalf("the retire section binds no root-owned D=$(mktemp -d):\n%s", strings.Join(cmds, "\n"))
		}
		files, adds := 0, 0
		for _, cmd := range cmds {
			for _, f := range retireFile.FindAllString(cmd, -1) {
				files++
				if !strings.HasPrefix(f, `"$D/retire-`) {
					t.Errorf("the retire section names %s, not \"$D/retire-...\": %s", f, cmd)
				}
			}
			if strings.Contains(cmd, "ssh-add") {
				adds++
				if !regexp.MustCompile(`^SSH_AUTH_SOCK=\S+ ssh-add -d "\$D/retire-[a-z]+-g[0-9]+(?:-cert\.pub)?"$`).MatchString(cmd) {
					t.Errorf("an ssh-add of the retire section is not the printed form on a $D path: %s", cmd)
				}
			}
		}
		if files == 0 || adds == 0 {
			t.Errorf("the retire section names %d retire- files and runs %d ssh-add commands; want both", files, adds)
		}
	})
}

// TestCARotationScopeIsCurrent (03-12e2): the Scope of ca-rotation.md
// describes a complete rotation, not one that still waits for a switch.
func TestCARotationScopeIsCurrent(t *testing.T) {
	flat := normalizeSpace(caRotationWindow(t, caRotationRunbook(t), "Scope"))
	for _, stale := range []string{"there is no switch", "no switch yet", "not a complete rotation", "ceremony 1 and abort only"} {
		if strings.Contains(flat, stale) {
			t.Errorf("the Scope still says %q", stale)
		}
	}
	for _, want := range []string{"ceremony 2", "drain"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the Scope lacks %q", want)
		}
	}
}

// installCopy is one copy line of an install block: the signer's user
// writes target, below $S/incoming, from source, under umask 077 and
// set -C (03-12e2).
var installCopy = regexp.MustCompile(`^runuser -u certlease-signer -- sh -c 'umask 077 && set -C && cat >"\$1"' sh ("\$S/incoming/[^"/]+") <"([^"]+)" &&$`)

// TestCARotationInstallBlocks (03-12e2, the lesson of 03-12e's review of
// signer-install.md): both install blocks of ca-rotation.md, ceremony 1's
// and the switch's, remove every file they copy into incoming as the
// signer's user first, copy each file under set -C as that user, and run
// install-bundle behind the pinned runuser form on exactly the copied
// files, every line before the install ending in && and the lines
// consecutive, so that a stale file never meets the install and a failed
// copy never reaches it.
func TestCARotationInstallBlocks(t *testing.T) {
	data := caRotationRunbook(t)
	for _, c := range []struct {
		section  string
		files    []string
		previous bool
	}{
		{"Install the successor", []string{"bundle.json", "bundle.json.sigs", "policy.json", "policy.json.sigs"}, false},
		{"Install the switch", []string{"bundle.json", "bundle.json.sigs", "policy.json", "policy.json.sigs", "previous.jsonl"}, true},
		// The log-key rotation's install (03-13b).
		{"Rotating the log key", []string{"bundle.json", "bundle.json.sigs", "policy.json", "policy.json.sigs", "previous.jsonl"}, true},
	} {
		t.Run(strings.ReplaceAll(strings.ToLower(c.section), " ", "_"), func(t *testing.T) {
			var blocks [][]string
			for _, b := range fencedBlocks(caRotationWindow(t, data, c.section)) {
				if slices.ContainsFunc(b, func(l string) bool { return strings.Contains(l, `"$S/incoming/`) && strings.Contains(l, "set -C") }) {
					blocks = append(blocks, joinContinued(b))
				}
			}
			if len(blocks) != 1 {
				t.Fatalf("%d blocks copy into incoming under set -C, want exactly 1", len(blocks))
			}
			lines := blocks[0]
			rm := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "runuser -u certlease-signer -- rm -f ") })
			if rm < 0 {
				t.Fatalf("the block removes nothing as the signer's user first:\n%s", strings.Join(lines, "\n"))
			}
			want := make([]string, 0, len(c.files))
			for _, f := range c.files {
				want = append(want, `"$S/incoming/`+f+`"`)
			}
			removed := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(lines[rm], "runuser -u certlease-signer -- rm -f "), " &&"))
			if !strings.HasSuffix(lines[rm], " &&") || !slices.Equal(slices.Sorted(slices.Values(removed)), slices.Sorted(slices.Values(want))) {
				t.Fatalf("the rm line removes %q and must end in &&; want exactly %q: %q", removed, want, lines[rm])
			}
			var copied []string
			i := rm + 1
			for ; i < len(lines); i++ {
				m := installCopy.FindStringSubmatch(lines[i])
				if m == nil {
					break
				}
				copied = append(copied, m[1])
				// The export is the anchor kept off the signer box: its copy
				// into incoming reads the transfer medium, never a path
				// below /tmp or anywhere else on the box (review item A).
				if m[1] == `"$S/incoming/previous.jsonl"` && (strings.Contains(m[2], "/tmp") || !strings.HasPrefix(m[2], "/media/transfer/")) {
					t.Errorf("the previous.jsonl copy reads %q, want a path on the transfer medium and never /tmp: %s", m[2], lines[i])
				}
			}
			if !slices.Equal(slices.Sorted(slices.Values(copied)), slices.Sorted(slices.Values(want))) {
				t.Fatalf("the consecutive copy lines after the rm write %q, want %q (each a runuser copy under umask 077 and set -C ending in &&):\n%s", copied, want, strings.Join(lines, "\n"))
			}
			if i >= len(lines) || !strings.HasPrefix(lines[i], switchRunuser+"certlease-signer install-bundle ") {
				t.Fatalf("the line after the copies is not install-bundle behind %q:\n%s", switchRunuser, strings.Join(lines, "\n"))
			}
			args := strings.Fields(lines[i])
			operand := func(flag string) string {
				if j := slices.Index(args, flag); j >= 0 && j+1 < len(args) {
					return args[j+1]
				}
				return ""
			}
			for flag, wantOp := range map[string]string{"--bundle": `"$S/incoming/bundle.json"`, "--policy": `"$S/incoming/policy.json"`} {
				if got := operand(flag); got != wantOp {
					t.Errorf("install-bundle %s %s, want %s", flag, got, wantOp)
				}
			}
			if got := operand("--previous"); c.previous != (got != "") || (c.previous && got != `"$S/incoming/previous.jsonl"`) {
				t.Errorf("install-bundle --previous %q; want %t for this block, on the copied export", got, c.previous)
			}
		})
	}
}

// moveAsideSentence is the sentence that must stand before every block of
// ca-rotation.md that writes the export onto the medium, because each of
// them writes it under the same name (03-12f).
const moveAsideSentence = "First move `/media/transfer/export.jsonl` aside under another name and keep it"

// moveAsideBeforeExports returns one problem for every fenced block of text
// holding a command that writes >/media/transfer/export.jsonl whose
// preceding prose does not contain moveAsideSentence, whitespace-normalised.
// The preceding prose is the text between the block's opening fence and the
// latest of the end of the previous fenced block, the nearest heading line
// above the block and the start of the file (03-12f).
func moveAsideBeforeExports(text string) []string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var problems []string
	from, open, writes := 0, -1, false
	for i, l := range lines {
		fence := strings.HasPrefix(strings.TrimSpace(l), "```")
		switch {
		case fence && open < 0:
			open, writes = i, false
		case fence:
			if writes && !strings.Contains(normalizeSpace(strings.Join(lines[from:open], "\n")), moveAsideSentence) {
				problems = append(problems, fmt.Sprintf("the fenced block at line %d writes >/media/transfer/export.jsonl, and the prose before it lacks %q", open+1, moveAsideSentence))
			}
			open, from = -1, i+1
		case open >= 0:
			if strings.Contains(l, ">/media/transfer/export.jsonl") {
				writes = true
			}
		case strings.HasPrefix(l, "#"):
			from = i + 1
		}
	}
	return problems
}

// TestMoveAsideSentence (03-12f): moveAsideBeforeExports accepts the
// sentence in the prose right before each writing block, also when it
// wraps, and refuses its absence there, the sentence after the block, and
// the sentence above the heading of the block's section.
func TestMoveAsideSentence(t *testing.T) {
	const sentence = "First move `/media/transfer/export.jsonl` aside under another name\nand keep it: the block writes the new export under the same name."
	const block = "```\nrunuser -u certlease-signer -- cat /tmp/x.jsonl >/media/transfer/export.jsonl &&\nrunuser -u certlease-signer -- rm -f /tmp/x.jsonl\n```\n"
	// line is the 1-based line of the opening fence that follows prefix.
	line := func(prefix string) string { return fmt.Sprintf("line %d ", strings.Count(prefix, "\n")+1) }
	first := "# T\n\n## One\n\nIntro.\n" + sentence + "\n\n" + block + "\nAfter.\n\n## Two\n\nIntro.\n"
	for _, c := range []struct {
		name   string
		prefix string // the text before the block a problem must name
		text   string
		want   int
	}{
		{"sentence_present_accepted", "", first + sentence + "\n\n" + block, 0},
		{"sentence_absent_refused", first + "\n", first + "\n" + block, 1},
		{"sentence_after_block_refused", "# T\n\n## One\n\nIntro.\n\n", "# T\n\n## One\n\nIntro.\n\n" + block + "\n" + sentence + "\n", 1},
		{"sentence_in_previous_section_refused", "# T\n\n## One\n\n" + sentence + "\n\n## Two\n\nIntro.\n\n",
			"# T\n\n## One\n\n" + sentence + "\n\n## Two\n\nIntro.\n\n" + block, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := moveAsideBeforeExports(c.text)
			if len(got) != c.want {
				t.Fatalf("moveAsideBeforeExports gave %d problems, want %d: %q", len(got), c.want, got)
			}
			if c.want == 1 && !strings.Contains(got[0], line(c.prefix)) {
				t.Errorf("the problem %q does not name the block at %s", got[0], line(c.prefix))
			}
		})
	}
}

// pivSecretEntryScript is the script that steps 3 and 5 of
// docs/backends/piv.md carry word for word, in a `sudo runuser -u
// certlease-signer -- sh -c '<script>' sh <path>` line, to write a secret
// (the PIN, the management key) into a new file as the signer's user. It
// refuses a path that already exists, whatever it is, before it asks; turns
// the terminal's echo off and back on again (HUP, INT, QUIT and TERM end it
// through that exit trap, and TSTP is ignored while it asks); reads the
// secret twice, ignoring empty lines, so that a paste that ends its own line
// followed by Enter is read as one entry; and writes the file, with mode
// 0600 from umask 077, only when both entries are equal. Anything else
// prints `nothing written` and exits 1. It holds no apostrophe, so that it
// stays inside the single quotes of those lines. TestPIVSecretEntryScript
// runs it without a terminal, and TestPIVSecretEntryScriptOnTerminal on one
// (Linux only); the echo, the signals and the sudo lines are measured by hand
// (UNVERIFIED in CI).
const pivSecretEntryScript = `umask 077 && set -C && [ ! -e "$1" ] && [ ! -L "$1" ] && trap "stty echo" EXIT && trap "exit 1" HUP INT QUIT TERM && trap "" TSTP && stty -echo && printf "enter: " >&2 && a= && while [ -z "$a" ]; do IFS= read -r a || break; done && [ -n "$a" ] && printf "\nagain: " >&2 && b= && while [ -z "$b" ]; do IFS= read -r b || break; done && printf "\n" >&2 && [ "$a" = "$b" ] && printf "%s\n" "$a" >"$1" && printf "written: %s\n" "$1" >&2 || { printf "nothing written\n" >&2; exit 1; }` //nolint:gosec // G101: a shell script, not a credential

// pivEntryLine is one of the entry lines of piv.md steps 3 and 5: the script
// run as the signer's user on path.
func pivEntryLine(path string) string {
	return "sudo runuser -u certlease-signer -- sh -c '" + pivSecretEntryScript + "' sh " + path
}

// pivInstallDirLine is the one line of piv.md step 3 that root runs: it
// creates the signer's directory.
const pivInstallDirLine = "sudo install -d -o certlease-signer -g certlease-signer -m 0700 /etc/certlease-signer/piv"

// pivStateDirLine is the one line of piv.md step 4 that root runs: it
// creates the signer's state directory, which ca-init does not create and
// refuses unless the calling user owns it with mode 0700.
const pivStateDirLine = "sudo install -d -o certlease-signer -g certlease-signer -m 0700 /var/lib/certlease-signer"

// pkcs11AskpassScript is the script that step 2 of docs/backends/pkcs11.md
// carries word for word, in the third line of its block, `sudo runuser -u
// certlease-signer -- sh -c '<script>' sh /etc/certlease-signer/askpass.sh`,
// to write the askpass script that ssh-add runs as SSH_ASKPASS. As the
// signer's user, with umask 077, it refuses a path that already exists,
// whatever it is (a link to nothing, a FIFO and a link to a FIFO included),
// with the two tests `[ ! -e "$1" ] && [ ! -L "$1" ]` before the redirection
// opens the path; noclobber (set -C) stays for a path that appears between
// the tests and the redirection, which no test distinguishes. Otherwise it
// writes exactly two lines, `#!/bin/sh` and `exec cat
// /etc/certlease-signer/token-pin` (the file that the second line of the
// block writes), sets mode 0700 and prints `written:` and the path on
// stderr; a refusal or a failure prints `nothing written` and exits 1. It
// holds no apostrophe, so that it stays inside the single quotes of that
// line. TestPKCS11AskpassScript runs it with the system's sh.
const pkcs11AskpassScript = `umask 077 && set -C && [ ! -e "$1" ] && [ ! -L "$1" ] && printf "%s\n" "#!/bin/sh" "exec cat /etc/certlease-signer/token-pin" >"$1" && chmod 0700 "$1" && printf "written: %s\n" "$1" >&2 || { printf "nothing written\n" >&2; exit 1; }` //nolint:gosec // G101: a shell script, not a credential

// pkcs11InstallDirLine is the one line of pkcs11.md step 2 that root runs: it
// creates the signer's directory for the PIN file and the askpass script.
const pkcs11InstallDirLine = "sudo install -d -o certlease-signer -g certlease-signer -m 0700 /etc/certlease-signer"

// pkcs11AskpassLine is the third line of pkcs11.md step 2: the script that
// writes the askpass script, run as the signer's user on its path.
func pkcs11AskpassLine() string {
	return "sudo runuser -u certlease-signer -- sh -c '" + pkcs11AskpassScript + "' sh /etc/certlease-signer/askpass.sh"
}

// signerStateCommand matches a command that begins with certlease-signer, or
// sudo certlease-signer, and one of the subcommands that open the state
// directory through openState: ca-init, install-bundle and ca-rotate.
var signerStateCommand = regexp.MustCompile(`^(?:sudo )?certlease-signer (?:ca-init|install-bundle|ca-rotate)(?: |$)`)

// shellJoinContinued joins the lines of a fenced block as the shell does: a
// line continues on the next only when its last byte is a backslash, so after
// a backslash and a blank the command ends and the next line is a command of
// its own. Runs of white space are collapsed, as joinContinued does, which
// trims a line's end first and so joins what the shell does not.
func shellJoinContinued(lines []string) []string {
	var joined []string
	cur := ""
	for _, l := range lines {
		if strings.HasSuffix(l, `\`) {
			cur += strings.TrimSuffix(l, `\`) + " "
			continue
		}
		joined = append(joined, strings.Join(strings.Fields(cur+l), " "))
		cur = ""
	}
	if cur != "" {
		joined = append(joined, strings.Join(strings.Fields(cur), " "))
	}
	return joined
}

// bareSignerCommands returns every command of text's fenced blocks (lines
// joined by shellJoinContinued) that begins, after its leading blanks, with
// `certlease-signer ` or `sudo certlease-signer ` and one of the
// subcommands ca-init, install-bundle and ca-rotate. Those open the state
// directory through openState, which refuses a directory that the calling
// user does not own, so such a command fails for an administrator and for
// root: a guide runs it as the signer's user (`runuser -u certlease-signer`)
// on a directory that root creates.
func bareSignerCommands(text string) []string {
	var out []string
	for _, b := range fencedBlocks(text) {
		for _, c := range shellJoinContinued(b) {
			if signerStateCommand.MatchString(strings.TrimLeft(c, " \t")) {
				out = append(out, c)
			}
		}
	}
	return out
}

// pivMgmtKeyBlock is the management key's round trip of docs/backends/piv.md
// step 5, word for word, as five consecutive lines of one fenced block: it
// stops the signer, places the key at the stored path as the signer's
// user, runs one ca-rotate command, shreds the key on every exit status and
// starts the signer only after the shred and only when the command exited 0
// (03-12f). The fourth line enters the key twice without echo.
var pivMgmtKeyBlock = []string{
	"sudo systemctl stop certlease-signer.service",
	"K=/etc/certlease-signer/piv/mgmt-key",
	`sudo runuser -u certlease-signer -- rm -f "$K"`,
	pivEntryLine(`"$K"`),
	`sudo runuser -u certlease-signer -- certlease-signer ca-rotate <arguments> --state-dir /var/lib/certlease-signer; rc=$?; sudo runuser -u certlease-signer -- shred -u "$K"; test "$rc" -eq 0 && sudo systemctl start certlease-signer.service`,
}

// sudoRunuserScript is runuserScript with an optional leading sudo: the
// script argument of a runuser sh -c that the signer's own shell runs, the
// only single-quoted text pivMgmtKeyBlockProblems treats as opaque (03-12f).
var sudoRunuserScript = regexp.MustCompile(`^((?:sudo )?runuser -u certlease-signer (?:-- )?sh -c )'[^']*'`)

// pivMgmtKeyBlockProblems applies the block rules of piv.md step 5 to win
// and returns one problem per broken rule, each starting with the rule's
// name: "consecutive" when no fenced block holds the lines of
// pivMgmtKeyBlock as consecutive whole lines in order; and, for every
// command of win's fenced blocks (continuations joined, each line split at
// its control operators) that names /etc/certlease-signer/piv or $K, the
// binding of K excepted, "runuser" when it does not start with sudo runuser
// -u certlease-signer, and "redirect" when, with its sh -c script masked,
// a redirect that root's shell opens names the directory or $K. The
// directory belongs to the signer's user, who could plant a link there
// (03-12f).
func pivMgmtKeyBlockProblems(win string) []string {
	const dir, binding = "/etc/certlease-signer/piv", "K=/etc/certlease-signer/piv/mgmt-key"
	var problems []string
	blocks := fencedBlocks(win)
	found := false
	for _, b := range blocks {
		for i := 0; i+len(pivMgmtKeyBlock) <= len(b) && !found; i++ {
			found = true
			for j, want := range pivMgmtKeyBlock {
				if strings.TrimSpace(b[i+j]) != want {
					found = false
					break
				}
			}
		}
	}
	if !found {
		problems = append(problems, "consecutive: no fenced block holds the five lines of the management key's round trip as consecutive whole lines, in order")
	}
	names := func(s string) bool {
		return strings.Contains(s, dir) || strings.Contains(s, "$K") || strings.Contains(s, "${K}")
	}
	for _, b := range blocks {
		for _, l := range joinContinued(b) {
			if strings.HasPrefix(l, "#") {
				continue
			}
			for _, cmd := range splitCommands(l) {
				if cmd == binding || !names(cmd) {
					continue
				}
				if !strings.HasPrefix(cmd, "sudo runuser -u certlease-signer ") {
					problems = append(problems, "runuser: "+cmd)
					continue
				}
				for _, m := range shellRedirect.FindAllStringSubmatch(sudoRunuserScript.ReplaceAllString(cmd, "$1''"), -1) {
					if names(m[1]) {
						problems = append(problems, "redirect: "+cmd)
					}
				}
			}
		}
	}
	return problems
}

// TestCARotationBackendSteps (03-12f): the runbooks say, per backend, what
// prepare creates and how retire-key removes the old key, each phrase in
// the window it belongs to; ca-rotation.md names no backend as refused;
// and piv.md step 5 holds the management key's round trip as one block
// that runs as the signer's user and shreds the key on every exit status
// before the signer starts. The rule for emptying a generation slot, the
// abort's removal paths, what doctor shows on piv, and when a restore lets
// an unrecorded generation key go are pinned where each is stated, and so
// is the sentence of signer-install.md's tpm paragraph on what the console
// texts say about an unrecorded key file after a restore. pkcs11.md steps 2,
// 4 and 5 write the PIN files, run ssh-add and run ca-init as the signer's
// user, root-ceremony.md sections 2 and 6 send the reader to the lines that
// do, and no Markdown file below docs/ shows ca-init, install-bundle or
// ca-rotate as a bare command, which fails for a user that does not own the
// state directory.
func TestCARotationBackendSteps(t *testing.T) {
	window := func(t *testing.T, data string, e *signingSection) string {
		t.Helper()
		win, err := sectionWindow(data, e)
		if err != nil {
			t.Fatalf("%s %s: %v", e.file, e.id, err)
		}
		return win
	}
	holds := func(t *testing.T, where, win string, want []string) {
		t.Helper()
		flat := normalizeSpace(win)
		for _, w := range want {
			if !strings.Contains(flat, w) {
				t.Errorf("%s lacks %q", where, w)
			}
		}
	}
	signerInstall := func(t *testing.T) string {
		t.Helper()
		return string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "signer-install.md")))
	}
	// signerInstallPointers checks the two targets in signer-install.md that
	// the last step of a guide points to (who names the guide, and begins
	// every message): one `cat` line in section 4 and one fenced block in
	// section 6, whose command carries the group options that the guide
	// tells the reader to leave out with another backend than the TPM.
	signerInstallPointers := func(t *testing.T, who string) {
		t.Helper()
		si := signerInstall(t)
		sec4 := window(t, si, &signingSection{id: "si_4", file: "signer-install.md",
			section: "4. Create the state directory and the CA keys in the TPM"})
		cats := 0
		for _, l := range strings.Split(sec4, "\n") {
			if strings.Contains(l, "cat /var/lib/certlease-signer/ca-pubkeys.json >") {
				cats++
			}
		}
		if cats != 1 {
			t.Errorf("%s points to the `cat` line of signer-install.md's section 4, which now holds %d such lines, want 1", who, cats)
		}
		sec6 := window(t, si, &signingSection{id: "si_6", file: "signer-install.md", section: "6. Install the bundle"})
		if blocks6 := fencedBlocks(sec6); len(blocks6) != 1 {
			t.Errorf("%s points to the block of signer-install.md's section 6, which now holds %d fenced blocks, want 1", who, len(blocks6))
		} else {
			block6 := strings.Join(blocks6[0], "\n")
			for _, want := range []string{"-g certlease-signer -G tss", "certlease-signer install-bundle"} {
				if !strings.Contains(block6, want) {
					t.Errorf("%s points to the block of signer-install.md's section 6, which no longer holds %q", who, want)
				}
			}
		}
	}
	t.Run("prepare_per_backend", func(t *testing.T) {
		win := window(t, caRotationRunbook(t), &signingSection{id: "prepare", file: "ca-rotation.md", section: "1. Prepare the next key"})
		holds(t, `ca-rotation.md "1. Prepare the next key"`, win, []string{
			"tpm/user-g2.tpmkey", "tpm/user-g2.auth", "0x87 to 0x95", "15 slots", "never reused", "piv_no_free_slot", "location:",
			"line into the transcript", "ErrSlotOccupied", "slot already holds a key", "no generation row records", "ykman piv keys delete",
			"never on a restored database", "ykman piv reset", "the block of piv.md step 5", "after a refused prepare",
			"no YubiKey or physical TPM has run it", "never while a signed bundle waits to be installed",
		})
	})
	t.Run("remove_per_backend", func(t *testing.T) {
		data := caRotationRunbook(t)
		section := &signingSection{id: "remove", file: "ca-rotation.md", section: "Remove the old key and restart"}
		tpmWin := window(t, data, &signingSection{id: "remove_tpm", file: "ca-rotation.md", within: section, start: "- **tpm:**", end: "- **piv:**"})
		holds(t, `the tpm bullet of ca-rotation.md "Remove the old key and restart"`, tpmWin, []string{
			"tpm/user.tpmkey", "tpm/user.auth", "delete both files as the signer's user", "no YubiKey or physical TPM has run it",
		})
		pivWin := window(t, data, &signingSection{id: "remove_piv", file: "ca-rotation.md", within: section,
			start: "- **piv:**", end: "Start the signer only after retire-key exits 0"})
		holds(t, `the piv bullet of ca-rotation.md "Remove the old key and restart"`, pivWin, []string{
			"throwaway key", "mgmt-key-file", "never reused", "the block of piv.md step 5",
		})
	})
	t.Run("no_backend_refused_by_name", func(t *testing.T) {
		if strings.Contains(caRotationRunbook(t), "rotation_not_supported_on_backend") {
			t.Error("ca-rotation.md still says that a backend is refused rotation_not_supported_on_backend")
		}
	})
	t.Run("signer_install_per_backend", func(t *testing.T) {
		data := signerInstall(t)
		prepare := window(t, data, &signingSection{id: "prepare", file: "signer-install.md", section: "Prepare a CA key generation"})
		holds(t, `signer-install.md "Prepare a CA key generation"`, prepare, []string{
			"tpm/<role>-g<N>.tpmkey", "0x87 to 0x95", "piv_no_free_slot", "mgmt-key-file", "ErrSlotOccupied", "slot already holds a key",
			"no generation row records", "ykman piv keys delete", "never on a restored database", "ykman piv reset",
			"the block of piv.md step 5", "after a refused prepare", "never while a signed bundle waits to be installed",
		})
		remove := window(t, data, &signingSection{id: "remove", file: "signer-install.md", section: "Install a successor bundle: stop, install, start",
			start: "### Remove the old key after a switch", end: "Other refusals:"})
		holds(t, `signer-install.md "### Remove the old key after a switch"`, remove, []string{
			"throwaway key", "tpm/<role>.tpmkey", "delete both files as the signer's user",
		})
		// The restore subsection runs to the next "### " or "## " heading;
		// today it is the last of the file, so it runs to the end.
		restore := strings.Split(window(t, data, &signingSection{id: "restore", file: "signer-install.md", section: "Snapshot restore: check the clock first",
			start: "### Restore from before the last switch"}), "\n")
		for i := 1; i < len(restore); i++ {
			if strings.HasPrefix(restore[i], "### ") || strings.HasPrefix(restore[i], "## ") {
				restore = restore[:i]
				break
			}
		}
		holds(t, `signer-install.md "### Restore from before the last switch"`, strings.Join(restore, "\n"), []string{
			"ls -la /var/lib/certlease-signer/tpm/", "a restore from before a prepare",
		})
	})
	t.Run("piv_mgmt_key_round_trip", func(t *testing.T) {
		// The block rules first, on fixtures, so that a wrong rule cannot
		// pass piv.md: each refused fixture is refused by the rule named
		// only.
		fixture := func(lines ...string) string {
			return "### 5. Remove the management key from the signer host\n\n```\n" + strings.Join(lines, "\n") + "\n```\n"
		}
		b := pivMgmtKeyBlock
		for _, c := range []struct {
			name string
			text string
			rule string // the one rule that refuses it; "" for accepted
		}{
			{"the five lines as written", fixture(b...), ""},
			{"a start between the fourth and the fifth line", fixture(b[0], b[1], b[2], b[3], "sudo systemctl start certlease-signer.service", b[4]), "consecutive"},
			{"the fifth line without its shred", fixture(b[0], b[1], b[2], b[3], strings.Replace(b[4], `sudo runuser -u certlease-signer -- shred -u "$K"; `, "", 1)), "consecutive"},
			{"a sixth line with a root redirect to $K", fixture(append(slices.Clone(b), `sudo runuser -u certlease-signer -- true >"$K"`)...), "redirect"},
			{"a sixth line that removes $K as root", fixture(append(slices.Clone(b), `sudo rm -f "$K"`)...), "runuser"},
		} {
			got := pivMgmtKeyBlockProblems(c.text)
			only := len(got) > 0
			for _, p := range got {
				if !strings.HasPrefix(p, c.rule+": ") {
					only = false
				}
			}
			if (c.rule == "" && len(got) != 0) || (c.rule != "" && !only) {
				t.Errorf("block fixture %s: problems %q, want refused by the %q rule only (\"\" for accepted)", c.name, got, c.rule)
			}
		}
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md")))
		// The "## Setup" section of piv.md ends at the line "## Options",
		// so this window runs from step 5 up to that line.
		win := window(t, data, &signingSection{id: "step_5", file: "piv.md", section: "Setup", start: "### 5. Remove the management key from the signer host"})
		for _, p := range pivMgmtKeyBlockProblems(win) {
			t.Errorf("piv.md step 5: %s", p)
		}
		for _, l := range strings.Split(win, "\n") {
			if strings.TrimSpace(l) == "sudo shred -u /etc/certlease-signer/piv/mgmt-key" {
				t.Errorf("piv.md step 5 shreds the management key as root, below a directory of the signer's user: %s", l)
			}
		}
		holds(t, "piv.md step 5", win, []string{
			"on every exit status", "only after the shred", "copy-on-write", "after a refused prepare", "did not run to its end",
			"Step 3 writes both files the same way",
			"The fourth line asks for the key twice", "only after the fourth has printed `written:`",
			"a line pasted together with the fourth would be read as the key",
			"Turn the shell's history off first, as in step 3",
			"then run this block of five lines, one at a time, on the signer host",
			"press Enter after each unless the paste ended the line itself",
			"Treat a key that reached the shell's prompt as exposed, as step 3 says",
		})
		// Step 3's root form is no longer an exception that step 5 excuses,
		// and the key is no longer typed into a bare cat.
		flat := normalizeSpace(win)
		for _, old := range []struct{ phrase, msg string }{
			{"for the first setup only", `still says that step 3's root form is "for the first setup only"`},
			{"the `cat` of the fourth line", "still tells the operator to paste the key into the `cat` of the fourth line"},
			{"end it with Ctrl-D", "still tells the operator to end the entry with Ctrl-D"},
			{"in one block run on the signer host", "still says that the block is run as one block on the signer host"},
		} {
			if strings.Contains(flat, old.phrase) {
				t.Errorf("piv.md step 5 %s", old.msg)
			}
		}
		// The history advice comes before the block it is for.
		history, blockStart := strings.Index(flat, "Turn the shell's history off first, as in step 3"), strings.Index(flat, "K=/etc/certlease-signer/piv/mgmt-key")
		if history < 0 || blockStart < 0 || history > blockStart {
			t.Error("piv.md step 5 gives the history advice after the block (or not at all): `Turn the shell's history off first, as in step 3` must come before the block")
		}
	})
	t.Run("piv_build_installed", func(t *testing.T) {
		// The build section puts the PIV build where the shipped unit runs
		// the signer, and the commands of the guide call it by name.
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md")))
		build := window(t, data, &signingSection{id: "build", file: "piv.md", section: "Default binaries do not include PIV"})
		const installLine = "sudo install -m 0755 -o root -g root certlease-signer /usr/local/bin/"
		hasInstall := false
		for _, b := range fencedBlocks(build) {
			for _, l := range b {
				if strings.TrimSpace(l) == installLine {
					hasInstall = true
				}
			}
		}
		if !hasInstall {
			t.Errorf("piv.md's build section lacks the line %q in a fenced block", installLine)
		}
		holds(t, "piv.md's build section", build, []string{
			"Install this build on the signer host as `/usr/local/bin/certlease-signer`",
			"the shipped unit runs that path",
			"call `certlease-signer` by name",
		})
		unit := string(readTestFile(t, filepath.Join("..", "..", "deploy", "systemd", "certlease-signer.service")))
		var execs []string
		for _, l := range strings.Split(unit, "\n") {
			if strings.HasPrefix(l, "ExecStart=") {
				execs = append(execs, l)
			}
		}
		if len(execs) != 1 || !strings.HasPrefix(execs[0], "ExecStart=/usr/local/bin/certlease-signer ") {
			t.Errorf("the guide installs the PIV build at /usr/local/bin/certlease-signer, and the unit's ExecStart lines are %q: the unit must run that path", execs)
		}
	})
	t.Run("piv_step_3_files", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md")))
		// Step 1 ends with the removal of the key file from the
		// administrator's machine; step 3 pastes the key and reads no file.
		step1 := window(t, data, &signingSection{id: "step_1", file: "piv.md", section: "Setup",
			start: "### 1. Prepare the YubiKey: no default credentials", end: "### 2."})
		holds(t, "piv.md step 1", step1, []string{"remove its file from this machine"})
		hasShred := false
		for _, l := range strings.Split(step1, "\n") {
			if strings.TrimSpace(l) == "shred -u mgmt-key" {
				hasShred = true
			}
		}
		if !hasShred {
			t.Error("piv.md step 1 lacks the line `shred -u mgmt-key`")
		}
		// Step 3 creates the directory as root and enters both files as the
		// signer's user with the echo-off script of step 5's block. Its one
		// fenced block is compared whole, so that no other line (a root tee
		// onto the key's path) and no other owner in the directory line passes.
		step3 := window(t, data, &signingSection{id: "step_3", file: "piv.md", section: "Setup",
			start: "### 3. Store the PIN and management key for the signer", end: "### 4. Initialise the CA"})
		wantBlock := []string{
			pivInstallDirLine,
			pivEntryLine("/etc/certlease-signer/piv/pin"),
			pivEntryLine("/etc/certlease-signer/piv/mgmt-key"),
		}
		blocks := fencedBlocks(step3)
		if len(blocks) != 1 {
			t.Errorf("piv.md step 3 holds %d fenced blocks, want 1", len(blocks))
		} else {
			var got []string
			for _, l := range blocks[0] {
				got = append(got, strings.TrimSpace(l))
			}
			if !slices.Equal(got, wantBlock) {
				t.Errorf("piv.md step 3's block is\n%s\nwant exactly these lines, in order\n%s",
					strings.Join(got, "\n"), strings.Join(wantBlock, "\n"))
			}
		}
		for _, l := range strings.Split(step3, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "sudo install") && l != pivInstallDirLine {
				t.Errorf("piv.md step 3 installs a file as root below the signer's directory: %s", l)
			}
			if strings.Contains(l, "sudoedit") {
				t.Errorf("piv.md step 3 edits a file as root below the signer's directory: %s", l)
			}
		}
		holds(t, "piv.md step 3", step3, []string{
			"It does not check the owner", "Root creates only the directory",
			"The terminal's echo is off while it asks",
			"The file is written only when both entries are equal",
			"an empty line is ignored",
			"enter nothing more, and run the line again",
			"It refuses a path that already exists, whatever it is, before it asks",
			"Nothing is written as root below the signer's directory",
			"no file with the key lies in a working directory of the signer host",
			"A recorder of the terminal's input still sees them",
			"Treat a secret that reached the prompt as exposed",
			"Turn the shell's history off first",
			"press Enter after each unless the paste ended the line itself",
			"kept in the shell's history unless the history is off",
			"enter the current one, not the default",
		})
		// The history advice comes before the lines it is for, in the words
		// that say it is the shell's history.
		flat3 := normalizeSpace(step3)
		if strings.Contains(flat3, "turn the history off first") {
			t.Error("piv.md step 3 still gives the history advice after the lines in its old words: `turn the history off first`")
		}
		history, blockStart := strings.Index(flat3, "Turn the shell's history off first"), strings.Index(flat3, "sudo install -d")
		if history < 0 || blockStart < 0 || history > blockStart {
			t.Error("piv.md step 3 gives the history advice after the lines it is for (or not at all): `Turn the shell's history off first` must come before the block")
		}
	})
	t.Run("piv_step_4_ca_init", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md")))
		// Step 4 creates the state directory as root and runs ca-init as the
		// signer's user, which owns the directory. Its one fenced block is
		// compared whole, so that no bare ca-init line (the calling user's,
		// refused unless it owns the directory) and no other owner or mode in
		// the directory line passes.
		step4 := window(t, data, &signingSection{id: "step_4", file: "piv.md", section: "Setup",
			start: "### 4. Initialise the CA", end: "### 5. Remove the management key from the signer host"})
		wantBlock := []string{
			pivStateDirLine,
			"sudo runuser -u certlease-signer -- certlease-signer ca-init --state-dir /var/lib/certlease-signer \\",
			"--backend piv \\",
			"--backend-opt pin-file=/etc/certlease-signer/piv/pin \\",
			"--backend-opt mgmt-key-file=/etc/certlease-signer/piv/mgmt-key",
		}
		blocks := fencedBlocks(step4)
		if len(blocks) != 1 {
			t.Errorf("piv.md step 4 holds %d fenced blocks, want 1", len(blocks))
		} else {
			// Only leading blanks go: a blank after a continuation backslash
			// ends the command there, and the next line then runs as a
			// command of its own.
			var got []string
			for _, l := range blocks[0] {
				got = append(got, strings.TrimLeft(l, " \t"))
			}
			if !slices.Equal(got, wantBlock) {
				t.Errorf("piv.md step 4's block is\n%s\nwant exactly these lines, in order\n%s",
					strings.Join(got, "\n"), strings.Join(wantBlock, "\n"))
			}
		}
		for _, l := range strings.Split(step4, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "certlease-signer ca-init") {
				t.Errorf("piv.md step 4 runs ca-init as the calling user, who does not own the state directory: %s", l)
			}
			if strings.HasPrefix(l, "sudo certlease-signer") {
				t.Errorf("piv.md step 4 runs certlease-signer as root, which does not own the state directory: %s", l)
			}
		}
		holds(t, "piv.md step 4", step4, []string{
			"refuses a state directory that the calling user does not own or whose mode is not 0700",
			"it does not create one",
			"Root creates the directory and nothing below it",
			"it writes `/var/lib/certlease-signer/ca-pubkeys.json`",
			"copy the file out as that user, with the `cat` line of section 4",
			"is written for a root shell (`sudo -i`)",
			"the shell that opens the file on the medium is yours, not root's",
			"`install-bundle` also runs as the signer's user, with the block of that runbook's section 6",
			"which are for the TPM backend only",
		})
		if strings.Contains(normalizeSpace(step4), "also runs as the signer's user (`sudo runuser") {
			t.Error("piv.md step 4 still gives install-bundle a `sudo` form, although the block of signer-install.md's section 6 that it points to is for a root shell")
		}
		signerInstallPointers(t, "piv.md step 4")
	})
	t.Run("pkcs11_user_and_unit", func(t *testing.T) {
		// The guide's user is the user of the shipped units, and its step 3
		// describes the shipped agent unit: each check reads the file that
		// the sentence it guards is about.
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "pkcs11.md")))
		intro := window(t, data, &signingSection{id: "setup", file: "pkcs11.md", section: "Setup", start: "## Setup", end: "### 1. Prepare the token"})
		holds(t, "the introduction to pkcs11.md's Setup", intro, []string{
			"The OS user that runs `certlease-signer` is `certlease-signer`, the user of the shipped units",
			"which `deploy/sysusers.d/certlease.conf` creates",
			"install the binary and that user",
			"written for an administrator's shell, with `sudo` in front",
		})
		if strings.Contains(normalizeSpace(data), "`signer` is the OS user") {
			t.Error("pkcs11.md still calls the OS user `signer` (a placeholder) instead of `certlease-signer`, the user of the shipped units")
		}
		for _, b := range fencedBlocks(data) {
			for _, l := range b {
				for _, old := range []string{"-o signer", "-g signer", "signer:signer"} {
					if strings.Contains(l, old) {
						t.Errorf("pkcs11.md shows the placeholder user `signer` in a command (%q), not `certlease-signer`: %s", old, strings.TrimSpace(l))
					}
				}
			}
		}
		sysusers := string(readTestFile(t, filepath.FromSlash("../../deploy/sysusers.d/certlease.conf")))
		hasUser := false
		for _, l := range strings.Split(strings.ReplaceAll(sysusers, "\r\n", "\n"), "\n") {
			if strings.HasPrefix(l, "u certlease-signer ") {
				hasUser = true
			}
		}
		if !hasUser {
			t.Error("deploy/sysusers.d/certlease.conf has no line `u certlease-signer `, so pkcs11.md's sentence that it creates the user of the shipped units is no longer true")
		}
		step3 := window(t, data, &signingSection{id: "step_3", file: "pkcs11.md", section: "Setup",
			start: "### 3. Run a dedicated agent for the signer", end: "### 4. Load the token"})
		holds(t, "pkcs11.md step 3", step3, []string{
			"The repository ships a unit for this agent, `deploy/systemd/certlease-signer-agent.service`",
			"it runs the agent as `certlease-signer` on this socket and creates the socket directory",
			"Its `-P` list names three modules: set it to the one module in use",
			"The unit sets no `YUBIHSM_PKCS11_CONF`",
			"No run has loaded a PKCS#11 module through this unit yet (UNVERIFIED",
			"ssh-agent -D -a /run/certlease-signer-agent/agent.sock -P MODULE",
		})
		if strings.Contains(step3, "Plan 01-13") {
			t.Error("pkcs11.md step 3 still says that plan 01-13 ships the systemd units, although the agent's unit is in deploy/systemd")
		}
		unit := strings.ReplaceAll(string(readTestFile(t, filepath.Join("..", "..", "deploy", "systemd", "certlease-signer-agent.service"))), "\r\n", "\n")
		var execs []string
		hasUnitUser, hasRuntimeDir := false, false
		for _, l := range strings.Split(unit, "\n") {
			switch {
			case l == "User=certlease-signer":
				hasUnitUser = true
			case l == "RuntimeDirectory=certlease-signer-agent":
				hasRuntimeDir = true
			case strings.HasPrefix(l, "ExecStart="):
				execs = append(execs, l)
			}
			if strings.Contains(l, "YUBIHSM_PKCS11_CONF") {
				t.Errorf("the agent unit sets YUBIHSM_PKCS11_CONF (%s), but pkcs11.md step 3 says that the unit sets none", strings.TrimSpace(l))
			}
		}
		if !hasUnitUser {
			t.Error("the agent unit has no line `User=certlease-signer`, but pkcs11.md step 3 says that it runs the agent as `certlease-signer`")
		}
		if !hasRuntimeDir {
			t.Error("the agent unit has no line `RuntimeDirectory=certlease-signer-agent`, but pkcs11.md step 3 says that it creates the socket directory")
		}
		if len(execs) != 1 {
			t.Errorf("the agent unit has %d ExecStart= lines, want 1: %q", len(execs), execs)
		} else {
			if !strings.Contains(execs[0], " -a /run/certlease-signer-agent/agent.sock ") {
				t.Errorf("the agent unit's ExecStart= line does not run the agent on /run/certlease-signer-agent/agent.sock, the socket that pkcs11.md step 3 names: %s", execs[0])
			}
			_, list, found := strings.Cut(execs[0], " -P ")
			if !found || len(strings.Split(list, ",")) != 3 {
				t.Errorf("the agent unit's -P list does not name three modules, but pkcs11.md step 3 says that it names three and tells the reader to set it to the one in use: %s", execs[0])
			}
		}
		if !strings.Contains(normalizeSpace(signerInstall(t)), "has still not run anywhere") {
			t.Error("signer-install.md's banner no longer says that the agent unit's PKCS#11 path `has still not run anywhere`, but pkcs11.md step 3 sends the reader there for the UNVERIFIED label")
		}
	})
	t.Run("pkcs11_step_2_files", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "pkcs11.md")))
		// Step 2 creates the directory as root and writes both files as the
		// signer's user: the PIN with the echo-off entry line of piv.md
		// step 3, the askpass script with pkcs11AskpassScript. Its one fenced
		// block is compared whole, so that no other line (a root install, a
		// cat or a chown below the directory) and no other owner passes.
		step2 := window(t, data, &signingSection{id: "step_2", file: "pkcs11.md", section: "Setup",
			start: "### 2. Store the PIN for ssh-add", end: "### 3. Run a dedicated agent for the signer"})
		wantBlock := []string{
			pkcs11InstallDirLine,
			pivEntryLine("/etc/certlease-signer/token-pin"),
			pkcs11AskpassLine(),
		}
		blocks := fencedBlocks(step2)
		if len(blocks) != 1 {
			t.Errorf("pkcs11.md step 2 holds %d fenced blocks, want 1", len(blocks))
		} else {
			var got []string
			for _, l := range blocks[0] {
				got = append(got, strings.TrimLeft(l, " \t"))
			}
			if !slices.Equal(got, wantBlock) {
				t.Errorf("pkcs11.md step 2's block is\n%s\nwant exactly these lines, in order\n%s",
					strings.Join(got, "\n"), strings.Join(wantBlock, "\n"))
			}
		}
		for _, l := range strings.Split(step2, "\n") {
			l = strings.TrimSpace(l)
			for _, p := range []string{"install ", "cat >", "chown ", "chmod "} {
				if strings.HasPrefix(l, p) {
					t.Errorf("pkcs11.md step 2 writes a file as root below the signer's directory: %s", l)
				}
			}
			if strings.HasPrefix(l, "sudo install") && l != pkcs11InstallDirLine {
				t.Errorf("pkcs11.md step 2 installs a file as root below the signer's directory: %s", l)
			}
			if strings.Contains(l, "sudoedit") || strings.Contains(l, "with an editor") {
				t.Errorf("pkcs11.md step 2 edits a file as root below the signer's directory: %s", l)
			}
		}
		if !strings.Contains(pkcs11AskpassScript, "exec cat /etc/certlease-signer/token-pin") {
			t.Error("the askpass script of step 2's third line no longer prints /etc/certlease-signer/token-pin, the file that the second line writes")
		}
		if !strings.Contains(pkcs11AskpassScript, `[ ! -e "$1" ] && [ ! -L "$1" ] && printf`) {
			t.Error("the askpass script of step 2's third line no longer tests `[ ! -e \"$1\" ] && [ ! -L \"$1\" ]` before the redirection, so the guide's sentence that it refuses a path that already exists, whatever it is, before it opens it is no longer true")
		}
		holds(t, "pkcs11.md step 2", step2, []string{
			"Both belong to the signer's user and are written as that user: root creates only the directory",
			"Turn the shell's history off first",
			"asks for the PIN twice with the terminal's echo off",
			"writes the file (mode 0600) only when both entries are equal",
			"refuses a path that already exists",
			"The third line writes the askpass script (mode 0700) and prints `written:` and its path",
			"It refuses a path that already exists, whatever it is, before it opens it, and prints `nothing written`",
			"remove it first as the signer's user",
			"Nothing is written as root below the signer's directory",
			"only through `SSH_ASKPASS`",
		})
		// The history advice comes before the lines it is for.
		flat := normalizeSpace(step2)
		history, blockStart := strings.Index(flat, "Turn the shell's history off first"), strings.Index(flat, "sudo install -d")
		if history < 0 || blockStart < 0 || history > blockStart {
			t.Error("pkcs11.md step 2 gives the history advice after the lines it is for (or not at all): `Turn the shell's history off first` must come before the block")
		}
	})
	t.Run("pkcs11_step_4_load", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "pkcs11.md")))
		// Step 4 runs both ssh-add commands as the signer's user, which owns
		// the agent's socket and the askpass script. Its one fenced block is
		// compared whole.
		step4 := window(t, data, &signingSection{id: "step_4", file: "pkcs11.md", section: "Setup",
			start: "### 4. Load the token", end: "### 5. Initialise the CA"})
		wantBlock := []string{
			"sudo runuser -u certlease-signer -- env SSH_AUTH_SOCK=/run/certlease-signer-agent/agent.sock \\",
			"SSH_ASKPASS=/etc/certlease-signer/askpass.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \\",
			"ssh-add -s MODULE </dev/null",
			"sudo runuser -u certlease-signer -- env SSH_AUTH_SOCK=/run/certlease-signer-agent/agent.sock ssh-add -l -E sha256",
		}
		blocks := fencedBlocks(step4)
		if len(blocks) != 1 {
			t.Fatalf("pkcs11.md step 4 holds %d fenced blocks, want 1", len(blocks))
		}
		var got []string
		for _, l := range blocks[0] {
			got = append(got, strings.TrimLeft(l, " \t"))
		}
		if !slices.Equal(got, wantBlock) {
			t.Errorf("pkcs11.md step 4's block is\n%s\nwant exactly these lines, in order\n%s",
				strings.Join(got, "\n"), strings.Join(wantBlock, "\n"))
		}
		// The block's third line is a continued line that begins with
		// ssh-add by itself: the refusal is on the joined commands.
		for _, c := range joinContinued(blocks[0]) {
			if strings.HasPrefix(c, "SSH_AUTH_SOCK=") || strings.HasPrefix(c, "ssh-add") {
				t.Errorf("pkcs11.md step 4 runs a command as the calling user, who does not own the agent's socket or the askpass script: %s", c)
			}
		}
		line := pkcs11AskpassLine()
		wantPath := line[strings.LastIndex(line, "' sh ")+len("' sh "):]
		m := regexp.MustCompile(`SSH_ASKPASS=(\S+)`).FindStringSubmatch(strings.Join(blocks[0], "\n"))
		if m == nil || m[1] != wantPath {
			t.Errorf("pkcs11.md step 4 names the askpass script %q, want %q, the path that step 2's third line writes", m, wantPath)
		}
		holds(t, "pkcs11.md step 4", step4, []string{
			"belong to the signer's user, so both commands run as that user",
		})
	})
	t.Run("pkcs11_step_5_ca_init", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "pkcs11.md")))
		// Step 5 creates the state directory as root and runs ca-init as the
		// signer's user. Its one fenced block is compared whole, so that no
		// bare ca-init line (the calling user's, refused unless it owns the
		// directory) and no other owner or mode in the directory line passes.
		step5 := window(t, data, &signingSection{id: "step_5", file: "pkcs11.md", section: "Setup", start: "### 5. Initialise the CA"})
		wantBlock := []string{
			pivStateDirLine,
			"sudo runuser -u certlease-signer -- certlease-signer ca-init --state-dir /var/lib/certlease-signer \\",
			"--backend agent \\",
			"--backend-opt socket=/run/certlease-signer-agent/agent.sock \\",
			"--backend-opt custody=pkcs11-agent \\",
			"--key user=SHA256:... --key host=SHA256:... --key machine=SHA256:... \\",
			"--key ops=SHA256:... --key log=SHA256:...",
		}
		blocks := fencedBlocks(step5)
		if len(blocks) != 1 {
			t.Errorf("pkcs11.md step 5 holds %d fenced blocks, want 1", len(blocks))
		} else {
			// Only leading blanks go: a blank after a continuation backslash
			// ends the command there.
			var got []string
			for _, l := range blocks[0] {
				got = append(got, strings.TrimLeft(l, " \t"))
			}
			if !slices.Equal(got, wantBlock) {
				t.Errorf("pkcs11.md step 5's block is\n%s\nwant exactly these lines, in order\n%s",
					strings.Join(got, "\n"), strings.Join(wantBlock, "\n"))
			}
		}
		for _, l := range strings.Split(step5, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "certlease-signer ca-init") {
				t.Errorf("pkcs11.md step 5 runs ca-init as the calling user, who does not own the state directory: %s", l)
			}
			if strings.HasPrefix(l, "sudo certlease-signer") {
				t.Errorf("pkcs11.md step 5 runs certlease-signer as root, which does not own the state directory: %s", l)
			}
		}
		holds(t, "pkcs11.md step 5", step5, []string{
			"refuses a state directory that the calling user does not own or whose mode is not 0700",
			"it does not create one",
			"Root creates the directory and nothing below it",
			"It writes `/var/lib/certlease-signer/ca-pubkeys.json`",
			"copy the file out as that user, with the `cat` line of section 4",
			"is written for a root shell (`sudo -i`)",
			"the shell that opens the file on the medium is yours, not root's",
			"`install-bundle` also runs as the signer's user, with the block of that runbook's section 6",
			"which are for the TPM backend only",
			"Pin every role to its key by fingerprint",
			"the signer's user, which owns the agent's socket, runs `ca-init`",
			"A second run is refused and changes nothing",
		})
		if strings.Contains(normalizeSpace(step5), "also runs as the signer's user (`sudo runuser") {
			t.Error("pkcs11.md step 5 still gives install-bundle a `sudo` form, although the block of signer-install.md's section 6 that it points to is for a root shell")
		}
		signerInstallPointers(t, "pkcs11.md step 5")
	})
	t.Run("root_ceremony_signer_host", func(t *testing.T) {
		// Sections 2 and 6 of the root ceremony show no signer command of
		// their own: the signer runs them as its own user, on a state
		// directory that root creates, and the lines are in the guides that
		// the sections point to.
		rc := func(section string) string {
			return window(t, string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "root-ceremony.md"))),
				&signingSection{id: "rc", file: "root-ceremony.md", section: section})
		}
		two := rc("2. Prepare the CA public keys and the genesis policy (signer host)")
		holds(t, `root-ceremony.md "2. Prepare the CA public keys and the genesis policy (signer host)"`, two, []string{
			"writes their public keys, algorithms and custody to `ca-pubkeys.json` in the state directory",
			"It refuses a state directory that the calling user does not own, so it runs as the signer's user, on a directory that root creates",
			"section 4 of [signer-install.md](signer-install.md) for the TPM backend",
			"step 4 of [piv.md](../backends/piv.md) for a YubiKey",
			"step 5 of [pkcs11.md](../backends/pkcs11.md) for a PKCS#11 token",
			"with the `cat` line of section 4 of signer-install.md, in a root shell",
			"With another backend (a software key, see [custody.md](../security/custody.md), or plain keys in the signer's agent, for test and development only)",
			"use the lines of section 4 of signer-install.md with that backend's own `--backend`, `--backend-opt` and `--key` arguments in place of `--backend tpm`",
			"and without the group options `-g certlease-signer -G tss`",
		})
		if strings.Contains(two, "arrive with plan") {
			t.Error("root-ceremony.md section 2 still says that the signer's commands `arrive with plan` 01-07, although they exist")
		}
		for _, b := range fencedBlocks(two) {
			for _, l := range b {
				if strings.Contains(l, "certlease-signer") {
					t.Errorf("root-ceremony.md section 2 shows a signer command in a block: %s", strings.TrimSpace(l))
				}
			}
		}
		six := rc("6. Install the bundle on the signer host")
		holds(t, `root-ceremony.md "6. Install the bundle on the signer host"`, six, []string{
			"`install-bundle` refuses a state directory that the calling user does not own",
			"on copies of the four files that this user made",
			"use the block of section 6 of [signer-install.md](signer-install.md), in a root shell",
			"which are for the TPM backend only: leave them out with another backend",
			"from the paper",
		})
		if blocks := fencedBlocks(six); len(blocks) != 0 {
			t.Errorf("root-ceremony.md section 6 holds %d fenced blocks, want none: its install-bundle line is the block of signer-install.md's section 6", len(blocks))
		}
		// The targets that the two sections point to.
		hasLine := func(text, want string) bool {
			for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
				if l == want {
					return true
				}
			}
			return false
		}
		if piv := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md"))); !hasLine(piv, "### 4. Initialise the CA") {
			t.Error("root-ceremony.md section 2 points to step 4 of piv.md, which has no heading `### 4. Initialise the CA`")
		}
		if pk := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "pkcs11.md"))); !hasLine(pk, "### 5. Initialise the CA") {
			t.Error("root-ceremony.md section 2 points to step 5 of pkcs11.md, which has no heading `### 5. Initialise the CA`")
		}
		// The sentence on the other backends rests on three facts of two
		// other documents.
		custody := normalizeSpace(string(readTestFile(t, filepath.Join("..", "..", "docs", "security", "custody.md"))))
		if !strings.Contains(custody, "--backend software --backend-opt passphrase-file=FILE") {
			t.Error("root-ceremony.md section 2 sends a software key to custody.md, which no longer shows `--backend software --backend-opt passphrase-file=FILE`")
		}
		si := signerInstall(t)
		sec4 := window(t, si, &signingSection{id: "si_4", file: "signer-install.md",
			section: "4. Create the state directory and the CA keys in the TPM"})
		if !strings.Contains(sec4, "--backend tpm") {
			t.Error("root-ceremony.md section 2 tells the reader to use another backend's arguments in place of `--backend tpm`, which section 4 of signer-install.md no longer holds")
		}
		warns := 0
		for _, l := range strings.Split(si, "\n") {
			if !strings.Contains(l, "WARN software_key_in_agent") {
				continue
			}
			warns++
			if !strings.Contains(l, "Test and development only") {
				t.Errorf("root-ceremony.md section 2 calls plain keys in the signer's agent `for test and development only`, which signer-install.md's doctor table no longer says: %s", strings.TrimSpace(l))
			}
		}
		if warns != 1 {
			t.Errorf("root-ceremony.md section 2 relies on one line of signer-install.md for `WARN software_key_in_agent`, which now has %d such lines", warns)
		}
		signerInstallPointers(t, "root-ceremony.md")
	})
	t.Run("signer_commands_name_the_user", func(t *testing.T) {
		// ca-init, install-bundle and ca-rotate open the state directory
		// through openState, which refuses a directory that the calling user
		// does not own. A guide that shows one of them as a bare command, or
		// under sudo, shows a command that fails. The function first, on
		// literals, so that a wrong function cannot pass the guides.
		fence := func(lines ...string) string { return "```\n" + strings.Join(lines, "\n") + "\n```\n" }
		for _, c := range []struct {
			name string
			text string
			want int
		}{
			{"ca-rotate with its arguments", fence("certlease-signer ca-rotate prepare --state-dir /var/lib/certlease-signer --role user"), 1},
			{"install-bundle under sudo", fence("sudo certlease-signer install-bundle --state-dir X"), 1},
			{"ca-init on a continued line after runuser", fence(`runuser -u certlease-signer -- \`, "  certlease-signer ca-init --state-dir X --backend tpm"), 0},
			{"ca-init on the line after a backslash and a blank", fence("runuser -u certlease-signer -- \\ ", "  certlease-signer ca-init --state-dir X --backend tpm"), 1},
		} {
			if got := bareSignerCommands(c.text); len(got) != c.want {
				t.Errorf("bareSignerCommands on %s returns %q, want %d result(s)", c.name, got, c.want)
			}
		}
		root := filepath.Join("..", "..", "docs")
		files := 0
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || filepath.Ext(path) != ".md" {
				return nil
			}
			files++
			rel, _ := filepath.Rel(root, path)
			for _, c := range bareSignerCommands(string(readTestFile(t, path))) {
				t.Errorf("docs/%s shows `%s`, which runs as the calling user, who does not own the state directory: run it as `runuser -u certlease-signer`, on a state directory that root creates", filepath.ToSlash(rel), c)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking docs: %v", err)
		}
		if files < 10 {
			t.Errorf("the walk found %d Markdown files below docs, want at least 10", files)
		}
	})
	t.Run("piv_generation_slots_rule", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "backends", "piv.md")))
		win := window(t, data, &signingSection{id: "generation_slots", file: "piv.md", section: "Generation slots"})
		holds(t, `piv.md "Generation slots"`, win, []string{
			"Never on a restored database before the restore section of", "Never while a signed bundle waits to be installed",
			"Never a key you keep in a generation slot for another use", "no stored generation", "it is stopped for the delete",
		})
	})
	t.Run("abort_removal_paths", func(t *testing.T) {
		// No block of the abort section binds $S, so its inline commands
		// name the state directory itself.
		win := window(t, caRotationRunbook(t), &signingSection{id: "abort", file: "ca-rotation.md", section: "Abort"})
		holds(t, `ca-rotation.md "Abort: withdraw the next CA key"`, win, []string{
			"/var/lib/certlease-signer/software/user-g2.age", "/var/lib/certlease-signer/tpm/user-g2.tpmkey",
			"/var/lib/certlease-signer/tpm/user-g2.auth",
		})
		if strings.Contains(win, "$S") {
			t.Errorf(`ca-rotation.md "Abort: withdraw the next CA key" uses $S, which no block of that section binds`)
		}
	})
	t.Run("remove_piv_doctor", func(t *testing.T) {
		win := window(t, caRotationRunbook(t), &signingSection{id: "remove", file: "ca-rotation.md", section: "Remove the old key and restart"})
		holds(t, `ca-rotation.md "Remove the old key and restart"`, win, []string{
			"WARN draining_key_unchecked", "not doctor, show whether the key is still held",
		})
	})
	t.Run("software_key_after_restore", func(t *testing.T) {
		data := string(readTestFile(t, filepath.Join("..", "..", "docs", "security", "custody.md")))
		win := window(t, data, &signingSection{id: "software_ca_keys", file: "custody.md", section: "Software CA keys (KEY-06)"})
		holds(t, `custody.md "Software CA keys (KEY-06)"`, win, []string{
			"after a restore only once the restore section of", "has run to its end",
		})
	})
	t.Run("restore_lost_bundle_stop", func(t *testing.T) {
		// The bullet runs from its bold start to the next bullet of the
		// same list.
		win := window(t, signerInstall(t), &signingSection{id: "lost_bundle_install", file: "signer-install.md",
			section: "Snapshot restore: check the clock first", start: "- **A lost `bundle_install`:**",
			endNext: func(l string) bool { return strings.HasPrefix(l, "- ") }})
		holds(t, "signer-install.md's restore bullet on a lost bundle_install", win, []string{
			"stop: the bundle names a CA key generation that the restored database lacks", "is kept, not destroyed",
		})
	})
	t.Run("unrecorded_key_files_after_restore", func(t *testing.T) {
		// The software paragraph and the tpm paragraph, each read as a
		// window of its own, let an unrecorded file go only when no
		// prepare is running and after the restore section has run to its
		// end, and never record a lost key; the tpm paragraph's sentence on
		// the console texts says the same for both backends.
		data := signerInstall(t)
		section := &signingSection{id: "prepare", file: "signer-install.md", section: "Prepare a CA key generation"}
		softWin := window(t, data, &signingSection{id: "prepare_software", file: "signer-install.md", within: section,
			start: "With the software backend,", end: "With the tpm backend,"})
		holds(t, `the software paragraph of signer-install.md "Prepare a CA key generation"`, softWin, []string{
			"when no prepare is running",
			"but only after the restore section has run to its end",
			"never record a lost key with `--key`",
		})
		tpmWin := window(t, data, &signingSection{id: "prepare_tpm", file: "signer-install.md", within: section,
			start: "With the tpm backend,", end: "With the piv backend,"})
		holds(t, `the tpm paragraph of signer-install.md "Prepare a CA key generation"`, tpmWin, []string{
			"when no prepare is running",
			"but only after the restore section has run to its end",
			"never record a lost key with `--key`",
			"destroy such a file only once the restore section has run to its end, and keep it where that section stops on a lost generation",
		})
		if strings.Contains(normalizeSpace(window(t, data, section)), "both say to destroy such a file after a restore") {
			t.Errorf(`signer-install.md "Prepare a CA key generation" still says the console texts "both say to destroy such a file after a restore"`)
		}
		restore := window(t, data, &signingSection{id: "restore", file: "signer-install.md", section: "Snapshot restore: check the clock first"})
		holds(t, `signer-install.md "Snapshot restore: check the clock first"`, restore, []string{
			"but only once this restore has run to its end", "The same holds for a `<role>-g<N>.tpmkey` and `.auth` pair",
		})
	})
}

// TestLogKeyRotationRunbook (03-13b): ca-rotation.md "Rotating the log key"
// takes and verifies a new export first, the install's anchor, prepares,
// reads both key lines at the ceremony, installs with --previous, keeps the
// export taken after the seal off the box as the next --previous, names
// each refusal with whether the bundle stays usable, is burned or the
// operator stops, advises against a CA
// change in the same successor, says that the old key must open, that a
// change is undone by nothing but a new prepare and ceremony and that a lost
// log key in force has no way out, says how the auditor reads the
// checkpoint signed by: line and that export-log carries every seal, and
// stops a recovery across the change before it is applied (03-13d).
// signer-install.md names the log-key change's refusals with what the
// operator does, its prepare section no longer says that nothing installs
// a prepared log generation, and the transcript template carries the
// log-key row (pinned in successorSigningSections). Each row is one
// sentence or refusal name.
func TestLogKeyRotationRunbook(t *testing.T) {
	read := func(t *testing.T, file string) string {
		t.Helper()
		return string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", file)))
	}
	ca := &signingSection{id: "log_rotation", file: "ca-rotation.md", section: "Rotating the log key"}
	si := &signingSection{id: "log_key_change", file: "signer-install.md", section: "Install a successor bundle: stop, install, start",
		start: "### Install a log-key change"}
	prep := &signingSection{id: "prepare", file: "signer-install.md", section: "Prepare a CA key generation"}
	ci := &signingSection{id: "ci", file: "ca-rotation.md", section: "Run in CI"}
	for _, r := range []struct {
		name string
		e    *signingSection
		want string
	}{
		// ca-rotation.md, the procedure.
		{"seal_by_old_key", ca, "The old key seals the history it signed: the checkpoint that first covers the successor's install entry, the seal, is the old key's."},
		{"handover_same_transaction", ca, "In the same transaction the new key writes its `log_key_handover` entry and signs every checkpoint from then on."},
		{"no_combined_ca_change", ca, "Do not combine a log-key rotation with a CA change in one successor, even where `root sign` would build it"},
		{"old_key_must_open", ca, "The install opens the log key in force to sign the seal and refuses `bundle_key_unavailable`, writing nothing, when it does not open."},
		{"lost_log_key_no_way_out", ca, "There is no way out of a lost log key in force in this version: such a signer cannot serve either. Stop and escalate; that case is 03-13d's."},
		{"no_way_back", ca, "An installed change is never undone: the only way to another log key is a new prepare and a new ceremony."},
		{"export_first", ca, "Take a new export now, before the prepare, whatever the medium already holds."},
		{"export_anchor", ca, "so it anchors the log from this step to the install: a rewrite of the signer's database in between is refused there."},
		{"export_nothing_before", ca, "without one, nothing vouches for the log before step 1."},
		{"export_previous_check", ca, "verify that the new export extends it. This is the check that catches a rewrite before this step"},
		{"export_no_anchor_at_install", ca, "The rule against a fresh export is the install's: an export taken at or after the install attempt, or rebuilt from files on the signer box, comes from the very database the install is meant to check, so it always extends itself and is no anchor."},
		{"prepare_role_log", ca, "with `--role log` and `--out` naming a new file `log-g<N>.json` in `incoming`, `<N>` the generation it prepares"},
		{"prepare_higher_generation", ca, "prepare always makes the generation above the highest one stored for the role, also after a burned bundle, whose generation stays stored unused"},
		{"prepare_out_refuses", ca, "`--out` refuses a file that exists (`exists; name a new prepare file`) and records nothing, so name the new generation's file."},
		{"prepare_read_aloud", ca, "writes it in the transcript's `Log key rotation` row as the new log key fingerprint as read from the signer console"},
		{"prepare_newest_generation", ca, "If more than one log generation is prepared, the ceremony must use the prepare file of the newest one, and the fingerprint read from the signer console at that prepare is what ties the file to it."},
		{"install_log_line", ca, "`install-bundle` prints `installed bundle version <N>`, and its `log` line names the new key and its origin."},
		{"install_one_transaction", ca, "The install writes the bundle, its install entry sealed by the old key and the new key's handover entry in one transaction: either all of it or nothing."},
		{"refusal_previous_required", ca, "`install_previous_required`: no `--previous`. The bundle is not burned: run the block again with the export of step 1."},
		{"refusal_previous_invalid", ca, "`install_previous_invalid`: the file's last line is not a checkpoint of this log, or it does not verify under the log key that the size rule picks for its size"},
		{"refusal_previous_invalid_action", ca, "The bundle is not burned: run the block again with the export of step 1 itself, the file on the medium. If that file is the one refused, stop and escalate"},
		{"refusal_previous_not_extended", ca, "`install_previous_not_extended`: this log does not extend the export; the database was restored or changed after it. Stop, do not start the signer, keep the bundle, and follow the restore section of signer-install.md"},
		{"refusal_bundle_key_unavailable", ca, "`bundle_key_unavailable`: the log key in force does not open. There is no way out in this version (above)."},
		{"refusal_bundle_key_unavailable_previous", ca, "The same name inside `install_previous_invalid` means that the size rule gives the file's checkpoint to an earlier log key, which does not open: the file is not the export of step 1; use that one."},
		{"refusal_log_key_not_newer", ca, "`log_key_not_newer`, from the install (its message says `bundle refused` and names the change): the successor names a log key that is no stored log generation above the one in force, or one stored with another algorithm or custody (a key prepared on another signer, which this one does not store, or an earlier generation). The bundle is burned."},
		{"refusal_rotated_key_unavailable", ca, "`rotated_key_unavailable`: the new log key does not open, or its checkpoint of the handover does not verify under the key the bundle names. Nothing is written: a key that does not open is refused before the transaction starts, and a checkpoint that does not verify rolls the transaction back. The bundle is burned"},
		{"refusal_walk", ca, "`log_ends_at_seal`, `logged_bundles_not_chained`, and `log_key_not_newer` from the walk (its message says `log state mismatch` and names a leaf): the database was rewritten or cut before this install. Stop: the signer refuses to start on such a log too."},
		{"refusal_walk_action", ca, "Keep the bundle and the state directory as they are and do what signer-install.md \"Install a log-key change\" says for these."},
		{"refusal_usable", ca, "A missing or wrong `--previous` leaves the bundle usable."},
		{"refusal_burned", ca, "A burned bundle, from `log_key_not_newer` at the install or `rotated_key_unavailable`, is handled as in \"Install the switch\": destroy every copy of it, prepare again (step 2, the next generation) and repeat the ceremony from a fresh output directory."},
		{"refusal_restart", ca, "On any refusal except `install_previous_not_extended`, `bundle_key_unavailable` for the key in force and the three refusals of the walk, start the signer again on the bundle in force, so that issuance is not left down; it signs with the old log key, which the refusal left in force"},
		{"export_after_seal", ca, "That copy, taken after the seal, stays off the box for good: it is the `--previous` of the next install."},
		{"export_keep_step1", ca, "Keep the export of step 1 as well."},
		{"export_after_seal_signed_by", ca, "its `checkpoint signed by:` line names the new log key as the log key of the trust bundle in force"},
		{"auditor_ends_at_change", ca, "An export that ends at the change is vouched for by the old key alone, and the line says so"},
		{"auditor_later_export", ca, "a later one by the new key (`the log key of the trust bundle in force`)"},
		{"auditor_cut_copy_or_fork", ca, "export-log reads the database as it is and writes whatever it holds. An honest signer's database never rests at a change, because the install commits the new key's handover entry in the same transaction, so an export that ends at a change is a cut copy, a fork, or comes from a database no honest signer wrote: escalate."},
		{"every_seal_carried", ca, "export-log carries every change's seal on its checkpoint line (`seals`), and audit verify demands each one (`log_key_change_unsealed`); no seal is ever removed from the signer's database."},
		{"walk_refusals", ca, "refuses to start (`log_ends_at_seal`, `logged_bundles_not_chained`)"},
		{"recover_stops", ca, "do not apply that request to a signer that holds the trust bundle from before the change: stop, that is the lost-bundle case of 03-13d."},
		{"run_in_ci", ci, "`TestLogKeyRotation` (the same job) rotates the log key on a running signer"},
		{"run_in_ci_recover", ci, "`TestRevokeRecoverLogRotation` prepares a recovery across the change and refuses a fork across it."},
		// signer-install.md, the prepare section and the refusals.
		{"prepare_points_at_procedure", prep, "The root ceremony reads its prepare file with `certlease root sign --log-rotate`, and the install of that successor makes the new key the log key"},
		{"si_bundle_key_unavailable", si, "`bundle_key_unavailable`: at the install, the log key in force does not open in the backend, so the seal cannot be signed"},
		{"si_bundle_key_unavailable_escalate", si, "For the log key in force there is no way out in this version: the signer can neither seal a change nor serve."},
		{"si_bundle_key_unavailable_previous", si, "Inside `install_previous_invalid`, the same name means that the earlier log key an export from before an earlier change needs does not open"},
		{"si_rotated_key_unavailable", si, "`rotated_key_unavailable`: the new log key does not open, or its checkpoint of the handover entry does not verify under the key the bundle names"},
		{"si_rotated_key_nothing_written", si, "nothing was written: a key that does not open is refused before the transaction starts, and a checkpoint that does not verify rolls it back."},
		{"si_log_key_not_newer_install", si, "`log_key_not_newer`, at the install: the successor names a log key that is no stored log generation above the one in force"},
		{"si_log_ends_at_seal", si, "`log_ends_at_seal`: the latest checkpoint is the seal of a log-key change, which the install never leaves behind"},
		{"si_logged_bundles_not_chained", si, "`logged_bundles_not_chained`: the trust bundles the log records are not a chain"},
		{"si_log_key_not_newer_walk", si, "`log_key_not_newer`, in a walk: a logged bundle changes the log key to no higher log generation logged before it."},
		{"si_rewrite_keep_compare_restore", si, "Each of these three means that the database was rewritten or cut. Stop, do not edit `signer.db`, and keep the database as it is"},
		{"si_rewrite_compare", si, "Compare its audit log with the newest export kept off the box"},
		{"si_restore_after_change", si, "then restore from a backup taken after that export and after the install of the last log-key change, as the restore section below says."},
		{"si_restore_before_change", si, "A restore of a backup from before a log-key change is not covered in this version: stop and escalate (03-13d)."},
		{"si_walk_message", si, "Their `log_key_not_newer` says `log state mismatch` and names a leaf; the install's says `bundle refused`."},
		{"si_rewrite_no_way_out", si, "There is no other way out of these in this version; what a restore cannot repair is 03-13d's."},
	} {
		t.Run(r.name, func(t *testing.T) {
			win, err := sectionWindow(read(t, r.e.file), r.e)
			if err != nil {
				t.Fatalf("%s %s: %v", r.e.file, r.e.id, err)
			}
			if !strings.Contains(normalizeSpace(win), r.want) {
				t.Errorf("%s (%q) lacks %q", r.e.file, "## "+r.e.section, r.want)
			}
		})
	}
	t.Run("prepare_no_longer_installed_by_nothing", func(t *testing.T) {
		win, err := sectionWindow(read(t, prep.file), prep)
		if err != nil {
			t.Fatal(err)
		}
		for _, gone := range []string{"is installed by nothing", "arrive with later parts of 03-13b", "That is as far as a log-key rotation goes today"} {
			if strings.Contains(normalizeSpace(win), gone) {
				t.Errorf(`signer-install.md "Prepare a CA key generation" still says %q`, gone)
			}
		}
	})
	// The fix round of S8: sentences that gave the operator the opposite
	// instruction, or claimed what the code does not do, are gone.
	t.Run("corrected_sentences_gone", func(t *testing.T) {
		for _, g := range []struct {
			e    *signingSection
			gone string
		}{
			{ca, "If there is none, take one now"},
			{ca, "export-log never writes an export that ends at a change"},
			{ca, "a generation in force or replaced"},
			{ca, "the transaction was rolled back"},
			{ca, "naming `log-g2.json` in `incoming`"},
			{si, "the transaction was rolled back and nothing was written"},
		} {
			win, err := sectionWindow(read(t, g.e.file), g.e)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(normalizeSpace(win), g.gone) {
				t.Errorf("%s (%q) still says %q", g.e.file, "## "+g.e.section, g.gone)
			}
		}
	})
	// The restore warning of signer-install.md, a blockquote: a restore
	// brings back the CA and log keys of the older bundle, and a restore
	// from before a log-key change is not covered (03-13d).
	t.Run("restore_warning_keys", func(t *testing.T) {
		rw := &signingSection{id: "restore_warning", file: "signer-install.md", section: "Snapshot restore: check the clock first",
			start: "### A restore brings back the older trust bundle, policy and directory"}
		win, err := sectionWindow(read(t, rw.file), rw)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(win, "\n")
		for i, l := range lines {
			lines[i] = strings.TrimPrefix(strings.TrimLeft(l, " "), ">")
		}
		flat := normalizeSpace(strings.Join(lines, "\n"))
		for _, want := range []string{
			"The keys come back with that bundle too. A restore from before a CA switch makes the old CA key the active key again (\"Restore from before the last switch\" below).",
			"A restore from before a log-key change makes the old log key the log key in force again, because it stays in the backend: nothing removes an earlier log key in this version. That restore is not covered in this version: stop and escalate (03-13d).",
			"A restore from before an ops-key change makes the old ops key the ops key in force again. That restore is not covered in this version either: stop and escalate (03-13d).",
		} {
			if !strings.Contains(flat, want) {
				t.Errorf("signer-install.md restore warning lacks %q", want)
			}
		}
		if strings.Contains(flat, "cannot be rolled back this way") {
			t.Error("signer-install.md restore warning still says the keys cannot be rolled back this way")
		}
	})
}

// TestOpsKeyRotationRunbook: ca-rotation.md "Rotating the ops key" states
// the procedure (the export first, the prepare read aloud, the install
// with no --previous, the start publish and its refusal with systemd's
// restart bound, the server's window, the hosts' wait), each refusal with
// whether the bundle is burned or the operator stops, the rules (one
// change per ceremony, no way back, agents first, the attacker out first,
// the old key in the backend, an earlier ops key given to a host by other
// means), and its Scope and "Run in CI" name the ops key and
// TestOpsKeyRotation. signer-install.md names the ops refusals with what
// the operator does and the PIV slots an abandoned ops prepare holds;
// host-setup.md, revoke.md and ADR 0012 say what holds now; and no doc
// names the plan that built the rotation. Each row is one sentence or
// refusal name.
func TestOpsKeyRotationRunbook(t *testing.T) {
	read := func(t *testing.T, file string) string {
		t.Helper()
		return string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", file)))
	}
	ca := &signingSection{id: "ops_rotation", file: "ca-rotation.md", section: "Rotating the ops key"}
	scope := &signingSection{id: "scope", file: "ca-rotation.md", section: "Scope"}
	ci := &signingSection{id: "ci", file: "ca-rotation.md", section: "Run in CI"}
	prep := &signingSection{id: "prepare", file: "signer-install.md", section: "Prepare a CA key generation"}
	si := &signingSection{id: "ops_key_change", file: "signer-install.md", section: "Install a successor bundle: stop, install, start",
		start: "### Install an ops-key change"}
	hs := &signingSection{id: "host_ops_rotation", file: "host-setup.md", section: "Running the agent",
		start: "**An ops-key rotation**", end: "A host that is far behind reads past a version it cannot apply"}
	rv := &signingSection{id: "revoke_refusals", file: "revoke.md", section: "5. Refusals"}
	for _, r := range []struct {
		name string
		e    *signingSection
		want string
	}{
		// ca-rotation.md, the procedure.
		{"scope_names_ops_key", scope, "and so does the ops key, which signs every KRL, in \"Rotating the ops key\"."},
		{"one_ceremony", ca, "One root ceremony replaces it with the next generation, prepared in the same backend with the custody of ops generation 1."},
		{"old_key_never_opened", ca, "The install never opens the old ops key."},
		{"one_change_per_ceremony", ca, "Do not combine an ops-key rotation with a log-key rotation or a CA change in one successor, even where `root sign` would build it"},
		{"no_way_back", ca, "The signer and audit verify refuse an ops key that is not a higher generation than the one in force (`ops_key_not_newer`)."},
		{"no_way_back_new_ceremony", ca, "An installed change is never undone: the only way to another ops key is a new prepare and a new ceremony."},
		{"agents_first", ca, "An agent older than this version gets no KRL it can verify after the rotation, because every new KRL is signed by the new key, so its revocations stop until it is upgraded, and it reports `bundle_behind`."},
		{"agents_upgraded_rule", ca, "**Every agent upgraded before the rotation.**"},
		{"agents_first_order", ca, "Upgrade in the usual order, the signer and the server first, then every agent together with its fetcher, and finish before the prepare (UNVERIFIED for an older build)."},
		{"custody_unchanged", ca, "A rotation never changes custody (`rotation_custody_mismatch`), so the new ops key is created in the backend that holds the old one."},
		{"compromised_order", ca, "After a wholly compromised backend, replace the keys one ceremony each, in this order: the CA keys (the emergency above), then the ops key, then the log key."},
		{"attacker_out", ca, "The replacement helps only once the attacker no longer reaches the signer host, its backend or the unlock secret."},
		{"export_first", ca, "The export taken now, kept off the box, is the `--previous` of the audit verify after the install (step 5)"},
		{"prepare_role_ops", ca, "with `--role ops` and `--out` naming a new file `ops-g<N>.json` in `incoming`, `<N>` the generation it prepares."},
		{"prepare_read_aloud", ca, "writes it in the transcript's `Ops key rotation` row as the new ops key fingerprint as read from the signer console. Nobody copies it from a file."},
		{"install_no_previous", ca, "an ops-only change takes no export."},
		{"install_ops_line", ca, "`install-bundle` prints `installed bundle version <N>`, and its `ops` line names the new key."},
		{"install_challenge", ca, "Before it writes anything, it opens the new ops key and has it sign a challenge that must verify under the key the bundle names."},
		{"refusal_not_newer_install", ca, "`ops_key_not_newer`, from the install (its message says `bundle refused` and names the change): the successor names an ops key that is no stored ops generation above the one in force, or one stored with another algorithm or custody (a key prepared on another signer, which this one does not store, or an earlier generation). The bundle is burned."},
		{"refusal_rotated_key_unavailable", ca, "`rotated_key_unavailable`: the new ops key does not open, or its signature of the challenge does not verify under the key the bundle names. The bundle is burned; check the backend before the next prepare."},
		{"refusal_not_newer_walk", ca, "`ops_key_not_newer` from the walk (its message says `log state mismatch` and names a leaf): a logged bundle changed the ops key to no higher ops generation logged before it, so the database was rewritten. Stop: the signer refuses to start on such a log too."},
		{"refusal_burned", ca, "A burned bundle is handled as in \"Install the switch\": destroy every copy of it, prepare again (step 2, the next generation) and repeat the ceremony from a fresh output directory."},
		{"refusal_bundle_key_unavailable", ca, "`bundle_key_unavailable`: the log key in force, which every install opens to sign its entry, does not open; the message names the role and the generation. The bundle is not burned. Do not start the signer: it opens the same key at start and refuses the same way."},
		{"refusal_restart", ca, "After `ops_key_not_newer` from the install or `rotated_key_unavailable`, start the signer again on the bundle in force, so that issuance is not left down; it signs every KRL with the old ops key, which the refusal left in force"},
		{"start_publish", ca, "Before it accepts a connection, the first start under the new bundle publishes the KRL under the new ops key, whatever the age of the last publish, and logs `KRL published under the ops key in force before serving` with the ops generation and the bundle version."},
		{"start_publish_refused", ca, "If that publish fails, the signer refuses to start with `ops_krl_not_published`, naming the ops generation, its fingerprint, the bundle version and the cause"},
		{"start_refused_nothing_issued", ca, "It has accepted no connection and issued nothing."},
		{"start_publish_not_shown", ca, "Neither `systemctl start` nor doctor, the export or audit verify shows whether the start publish happened"},
		{"start_publish_check_active", ca, "systemctl is-active certlease-signer"},
		{"start_publish_check_journal", ca, "journalctl -u certlease-signer -b --no-pager | grep -F 'msg=\"KRL published under the ops key in force before serving\" ops_generation=<N> '"},
		{"start_publish_check_go_on", ca, "Go on only when the first prints `active` and the second prints one line, whose `ops_key=` is the new key's fingerprint and whose `bundle_version=` is `<V>`. Otherwise stop: the signer has not published under the new key."},
		{"start_refused_credential", ca, "A refused credential (a PIN or an auth value) is not restarted: fix the secret file, then start it."},
		{"start_krl_too_large", ca, "A `krl_too_large` refuses every start until the revocation set shrinks, as the revoked certificates expire, and the unit does not clear by itself: once it has shrunk, run `systemctl reset-failed certlease-signer` and start the signer"},
		{"start_bundle_key_unavailable", ca, "`bundle_key_unavailable` at the start means that a key of the bundle in force does not open, the new ops key or the log key in force; the message names the role and the generation."},
		{"old_key_stays", ca, "The old ops key stays in the backend: `ca-rotate retire-key` does not take the ops role (`rotation_role_not_supported`) until a command for it exists (03-13d)."},
		{"server_no_restart", ca, "certlease-server needs no restart."},
		{"server_window", ca, "One that runs across the install reads the signer's bundle again within 5 s and keeps a KRL for at most 5 s, so for about 10 s it may answer the KRL route with 503 and log one of two lines"},
		{"server_window_later", ca, "`it names the later trust bundle v<N>: an ops-key change this server's status at v<M> has not caught up with`"},
		{"server_window_earlier", ca, "`it names the earlier trust bundle v<N>: an ops-key change the signer has not yet published a KRL for`"},
		{"server_window_persists", ca, "A line that persists means that a signer serving the new bundle skipped the start publish: a binary older than this version, or one downgraded after the install."},
		{"server_window_unverified", ca, "The window of a server that runs across the install is UNVERIFIED end to end"},
		{"server_floor", ca, "A server that is restarted keeps the KRL copy it served last as its version floor and logs `KRL copy kept as the version floor across an ops-key change`"},
		{"hosts_wait", ca, "Each host applies the new bundle and the KRL the new key signed at its next poll once the server serves them, and keeps its last KRL until then."},
		{"hosts_retire", ca, "Once it has verified the new bundle, it never applies a KRL the old key signed (`krl_signer_retired`)."},
		{"earlier_key_by_other_means", ca, "A root-signed bundle that names an earlier ops key again is refused by the signer and by audit verify (`ops_key_not_newer`), but a host given such a bundle by other means than this signer accepts it"},
		{"run_in_ci", ci, "`TestOpsKeyRotation` (the same job) rotates the ops key through certlease-server and an enrolled host"},
		{"run_in_ci_unverified", ci, "UNVERIFIED: an ops-key rotation on the TPM and PIV backends end to end (the e2e test runs the agent backend), on a real host and network"},
		// signer-install.md, the prepare section and the refusals.
		{"si_prepare_ops", prep, "`--role ops` prepares the next generation of the ops key in the same way"},
		{"si_prepare_ops_piv_slot", prep, "A prepared ops generation that no installed bundle names cannot be removed (03-13d), and with the piv backend it holds one of the shared generation slots, so prepare the ops key only for a ceremony that is planned."},
		{"si_no_previous", si, "An ops-only change needs no `--previous`."},
		{"si_not_newer_install", si, "`ops_key_not_newer`, at the install (its message says `bundle refused`): the successor names an ops key that is no stored ops generation above the one in force"},
		{"si_not_newer_install_action", si, "The bundle is burned: prepare again on this signer and repeat the ceremony."},
		{"si_rotated_key_unavailable", si, "`rotated_key_unavailable`, for the ops key: the new ops key does not open, or its signature of the challenge does not verify under the key the bundle names."},
		{"si_not_newer_walk", si, "`ops_key_not_newer`, in a walk (its message says `log state mismatch` and names a leaf)"},
		{"si_ops_krl_not_published", si, "`ops_krl_not_published`, at start: the start owed a KRL under the ops key in force and could not publish it."},
		{"si_ops_krl_not_published_action", si, "Fix the cause the message names, then run `systemctl reset-failed certlease-signer` and start the signer; with `krl_too_large` that waits until the revocation set shrinks, because the unit does not clear by itself."},
		// host-setup.md: what holds now.
		{"hs_start_publish", hs, "The signer publishes one under the new key before it serves, at its first start under the newer bundle"},
		{"hs_window_of_seconds", hs, "certlease-server serves it after a window of seconds, so the host gets it at its next poll after that."},
		{"hs_hour_fallback", hs, "Only when the start publish was bypassed by an older signer does the wait last until its next revocation or its hourly republish"},
		{"hs_run_in_ci", hs, "An ops-key rotation runs end to end in CI in `TestOpsKeyRotation`"},
		{"hs_unverified_real_host", hs, "UNVERIFIED on a real host: the wait for the new key's KRL across a real network"},
		// revoke.md: the 503 row names the start refusal.
		{"revoke_503_row", rv, "or `ops_krl_not_published` (after an ops-key change the signer could not publish the KRL under the new key, so it refused to start"},
	} {
		t.Run(r.name, func(t *testing.T) {
			win, err := sectionWindow(read(t, r.e.file), r.e)
			if err != nil {
				t.Fatalf("%s %s: %v", r.e.file, r.e.id, err)
			}
			if !strings.Contains(normalizeSpace(win), r.want) {
				t.Errorf("%s (%q) lacks %q", r.e.file, "## "+r.e.section, r.want)
			}
		})
	}
	// The restart bound of the start refusal: systemd's interval, its
	// burst within its window, and the command that clears a failed unit,
	// as deploy/systemd/certlease-signer.service sets them.
	t.Run("restart_bound", func(t *testing.T) {
		const want = "systemd restarts the signer after every failed exit except a refused credential (exit 78), every 5 s, at most 5 starts within 10 minutes, after which the unit stays failed until the operator runs `systemctl reset-failed certlease-signer` and starts it."
		for _, e := range []*signingSection{ca, si} {
			win, err := sectionWindow(read(t, e.file), e)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(normalizeSpace(win), want) {
				t.Errorf("%s (%s) lacks the restart bound %q", e.file, e.id, want)
			}
		}
		unit := normalizeSpace(string(readTestFile(t, filepath.Join("..", "..", "deploy", "systemd", "certlease-signer.service"))))
		for _, line := range []string{"RestartSec=5s", "StartLimitBurst=5", "StartLimitIntervalSec=10min", "Restart=on-failure"} {
			if !strings.Contains(unit, line) {
				t.Errorf("certlease-signer.service lacks %q, which the restart bound states", line)
			}
		}
	})
	// The install block: the earlier files removed first as the signer's
	// user, each copied under set -C, then install-bundle on the copied
	// files with no --previous, every line before it ending in &&.
	t.Run("install_block_no_previous", func(t *testing.T) {
		win, err := sectionWindow(read(t, ca.file), ca)
		if err != nil {
			t.Fatal(err)
		}
		var blocks [][]string
		for _, b := range fencedBlocks(win) {
			if slices.ContainsFunc(b, func(l string) bool { return strings.Contains(l, `"$S/incoming/`) && strings.Contains(l, "set -C") }) {
				blocks = append(blocks, joinContinued(b))
			}
		}
		if len(blocks) != 1 {
			t.Fatalf("%d blocks copy into incoming under set -C, want exactly 1", len(blocks))
		}
		files := []string{`"$S/incoming/bundle.json"`, `"$S/incoming/bundle.json.sigs"`, `"$S/incoming/policy.json"`, `"$S/incoming/policy.json.sigs"`}
		lines := blocks[0]
		rm := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "runuser -u certlease-signer -- rm -f ") })
		if rm < 0 {
			t.Fatalf("the block removes nothing as the signer's user first:\n%s", strings.Join(lines, "\n"))
		}
		removed := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(lines[rm], "runuser -u certlease-signer -- rm -f "), " &&"))
		if !strings.HasSuffix(lines[rm], " &&") || !slices.Equal(slices.Sorted(slices.Values(removed)), slices.Sorted(slices.Values(files))) {
			t.Fatalf("the rm line removes %q and must end in &&; want exactly %q", removed, files)
		}
		var copied []string
		i := rm + 1
		for ; i < len(lines); i++ {
			m := installCopy.FindStringSubmatch(lines[i])
			if m == nil {
				break
			}
			copied = append(copied, m[1])
		}
		if !slices.Equal(slices.Sorted(slices.Values(copied)), slices.Sorted(slices.Values(files))) {
			t.Fatalf("the consecutive copy lines after the rm write %q, want %q", copied, files)
		}
		if i >= len(lines) || !strings.HasPrefix(lines[i], switchRunuser+"certlease-signer install-bundle ") {
			t.Fatalf("the line after the copies is not install-bundle behind %q:\n%s", switchRunuser, strings.Join(lines, "\n"))
		}
		if strings.Contains(lines[i], "--previous") {
			t.Errorf("the ops-key install passes --previous: %s", lines[i])
		}
	})
	// The sentences O10 replaced are gone.
	t.Run("replaced_sentences_gone", func(t *testing.T) {
		for _, g := range []struct {
			file, gone string
		}{
			{"host-setup.md", "at most about an hour"},
			// The fix round: wrong statements of the first text.
			{"ca-rotation.md", "a line that persists means the signer has not started under the new bundle"},
			{"ca-rotation.md", "systemd retries a transient sign failure"},
			{"signer-install.md", "systemd retries a transient sign failure"},
			{"ca-rotation.md", "On a refusal of the install itself"},
			{"ca-rotation.md", "**Agents first.**"},
			{"host-setup.md", "no ceremony on main rotates the ops key yet"},
		} {
			if strings.Contains(normalizeSpace(read(t, g.file)), g.gone) {
				t.Errorf("%s still says %q", g.file, g.gone)
			}
		}
		adr := normalizeSpace(string(readTestFile(t, filepath.Join("..", "..", "docs", "adr", "0012-log-key-change-sealed-by-old-key.md"))))
		if !strings.Contains(adr, "The ops key rotates by a plan of its own, now done: its procedure is `docs/runbooks/ca-rotation.md` \"Rotating the ops key\".") {
			t.Error("ADR 0012 does not say that the ops-key rotation is done")
		}
	})
	// No doc names the plan that built the ops-key rotation: it is
	// complete, and every doc describes it in its end state, in prose and
	// in code spans alike.
	t.Run("no_doc_names_the_ops_plan", func(t *testing.T) {
		plan := "03-13" + "c"
		root := filepath.Join("..", "..", "docs")
		n := 0
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			n++
			for i, l := range strings.Split(string(readTestFile(t, path)), "\n") {
				if strings.Contains(l, plan) {
					t.Errorf("%s:%d names %s: %s", path, i+1, plan, strings.TrimSpace(l))
				}
			}
			return nil
		})
		if err != nil || n == 0 {
			t.Fatalf("walking docs: %d files, %v", n, err)
		}
	})
}

// The combined successor ceremony (03-15, R1): root-ceremony.md's section
// "Rotate the roots and change the policy in one ceremony" holds the owner's
// command list in two marker-delimited blocks. TestCombinedSuccessorBlocks
// checks them statically: the markers, every flag against the real flag
// sets, the closed set of angle-bracket fields, the flags the ceremony must
// not use, the shape (three roots, one break-glass key) and the names that
// cross from the offline machine. It runs nothing: the rehearsal that does
// (03-15, R2a and R2b) reads the same blocks.
const (
	combinedHeading        = "Rotate the roots and change the policy in one ceremony"
	combinedOfflineBegin   = "<!-- combined-successor-offline:begin -->"
	combinedOfflineEnd     = "<!-- combined-successor-offline:end -->"
	combinedNetworkedBegin = "<!-- combined-successor-networked:begin -->"
	combinedNetworkedEnd   = "<!-- combined-successor-networked:end -->"
)

// combinedClosedFields are the only angle-bracket fields a block may hold.
var combinedClosedFields = []string{
	"<prev-sha256>", "<current-root-key>", "<new-root-1-fp>", "<new-root-2-fp>", "<new-root-3-fp>", "<reference-utc>",
}

// combinedOwnerOnly are the lines of the offline block that a CI runner
// cannot run: the network check and the clock set. They come first.
var combinedOwnerOnly = []string{"rfkill block all", "ip -br link", "rfkill list", "date -u -s <reference-utc>"}

// combinedWhitelist is every name the transfer stick holds when the offline
// machine is shut down: what the preparation put there, then what crosses
// from the offline machine. A private key file (`.age`) is never one.
var combinedWhitelist = []string{
	"prev/bundle.json", "prev/bundle.json.sigs", "prev/policy.json", "prev/policy.json.sigs", "policy-next.json",
	"certlease", "SHA256SUMS",
	"root-1.age.pub", "root-2.age.pub", "root-3.age.pub", "roots.pub", "breakglass.pub",
	"successor/bundle.json", "successor/bundle.json.sigs", "successor/policy.json", "successor/policy.json.sigs",
}

var combinedField = regexp.MustCompile(`<[a-z0-9-]+>`)

// combinedBlock returns the command lines of the fenced blocks between begin
// and end: backslash continuations joined, blank lines dropped. It refuses a
// marker that does not occur exactly once, markers out of order, and an
// empty block.
func combinedBlock(text, begin, end string) ([]string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, m := range []string{begin, end} {
		if n := strings.Count(text, m); n != 1 {
			return nil, fmt.Errorf("marker %s occurs %d times, want 1", m, n)
		}
	}
	b, e := strings.Index(text, begin), strings.Index(text, end)
	if b > e {
		return nil, fmt.Errorf("%s comes after %s", begin, end)
	}
	var lines []string
	for _, block := range fencedBlocks(text[b+len(begin) : e]) {
		for _, l := range joinContinued(block) {
			if l != "" {
				lines = append(lines, l)
			}
		}
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("no command line between %s and %s", begin, end)
	}
	return lines, nil
}

// combinedCertleaseArgs returns the arguments after the certlease binary of
// a block line, a leading `unshare -r -n` removed, or nil when the line does
// not run the binary.
func combinedCertleaseArgs(line string) []string {
	f := strings.Fields(line)
	if len(f) >= 3 && f[0] == "unshare" && f[1] == "-r" && f[2] == "-n" {
		f = f[3:]
	}
	if len(f) == 0 || filepath.Base(f[0]) != "certlease" {
		return nil
	}
	return f[1:]
}

// combinedFlagName is the name of a flag as the flag package reads it: a
// field of a block line that starts with a dash, the dashes (one or two) and
// anything from an equals sign on removed. It returns "" for a field that is
// not a flag.
func combinedFlagName(field string) string {
	if !strings.HasPrefix(field, "-") {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimLeft(field, "-"), "=")
	return name
}

// combinedDefinedFlags returns the flags the real certlease command words
// define, read from the usage its flag set prints for -h.
func combinedDefinedFlags(t *testing.T, words ...string) map[string]bool {
	t.Helper()
	_, _, stderr := run(t, append(slices.Clone(words), "-h")...)
	if strings.Contains(stderr, "unknown") {
		t.Fatalf("certlease %s is not a command: %s", strings.Join(words, " "), stderr)
	}
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s+-([A-Za-z0-9][A-Za-z0-9-]*)`).FindAllStringSubmatch(stderr, -1) {
		defined[m[1]] = true
	}
	return defined
}

// combinedSignLine is a root sign line with its --key value removed, so the
// signing lines can be compared as inputs.
func combinedSignLine(t *testing.T, line string) (string, string) {
	t.Helper()
	f := strings.Fields(line)
	for i, w := range f {
		if w == "--key" && i+1 < len(f) {
			return strings.Join(append(slices.Clone(f[:i]), f[i+2:]...), " "), f[i+1]
		}
	}
	t.Fatalf("no --key in %q", line)
	return "", ""
}

func TestCombinedSuccessorBlocks(t *testing.T) {
	text := string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", "root-ceremony.md")))
	blocks := func(t *testing.T) (offline, networked []string) {
		t.Helper()
		offline, err := combinedBlock(text, combinedOfflineBegin, combinedOfflineEnd)
		if err != nil {
			t.Fatalf("offline block: %v", err)
		}
		networked, err = combinedBlock(text, combinedNetworkedBegin, combinedNetworkedEnd)
		if err != nil {
			t.Fatalf("networked block: %v", err)
		}
		return offline, networked
	}
	t.Run("markers_once_in_order", func(t *testing.T) {
		win, err := sectionWindow(text, &signingSection{id: "combined", file: "root-ceremony.md", section: combinedHeading})
		if err != nil {
			t.Fatal(err)
		}
		last := -1
		for _, m := range []string{combinedOfflineBegin, combinedOfflineEnd, combinedNetworkedBegin, combinedNetworkedEnd} {
			if n := strings.Count(text, m); n != 1 {
				t.Errorf("marker %s occurs %d times in root-ceremony.md, want 1", m, n)
				continue
			}
			if n := strings.Count(win, m); n != 1 {
				t.Errorf("marker %s is not inside the section %q", m, combinedHeading)
				continue
			}
			at := strings.Index(win, m)
			if at < last {
				t.Errorf("marker %s is out of order", m)
			}
			last = at
		}
	})
	t.Run("owner_only_lines_first", func(t *testing.T) {
		offline, networked := blocks(t)
		if len(offline) < len(combinedOwnerOnly)+1 || !slices.Equal(offline[:len(combinedOwnerOnly)], combinedOwnerOnly) {
			t.Fatalf("the offline block does not begin with the owner-only lines %q:\n%q", combinedOwnerOnly, offline)
		}
		if offline[len(combinedOwnerOnly)] != "date -u" {
			t.Errorf("the clock read `date -u` does not follow the owner-only lines, the line is %q", offline[len(combinedOwnerOnly)])
		}
		for _, l := range offline[len(combinedOwnerOnly):] {
			if slices.Contains(combinedOwnerOnly, l) {
				t.Errorf("an owner-only line occurs twice: %q", l)
			}
		}
		for _, l := range networked {
			if slices.Contains(combinedOwnerOnly, l) {
				t.Errorf("the networked block holds the owner-only line %q", l)
			}
		}
	})
	t.Run("every_flag_defined", func(t *testing.T) {
		offline, networked := blocks(t)
		n := 0
		for _, l := range slices.Concat(offline, networked) {
			args := combinedCertleaseArgs(l)
			if args == nil {
				continue
			}
			n++
			words := 1
			if len(args) > 0 && slices.Contains([]string{"root", "breakglass", "trust"}, args[0]) {
				words = 2
			}
			if len(args) < words {
				t.Errorf("%q names no subcommand", l)
				continue
			}
			defined := combinedDefinedFlags(t, args[:words]...)
			for _, a := range args[words:] {
				name := combinedFlagName(a)
				if name == "" {
					continue
				}
				if !defined[name] {
					t.Errorf("%q: certlease %s defines no flag %q", l, strings.Join(args[:words], " "), name)
				}
			}
		}
		if n == 0 {
			t.Error("no certlease line in either block")
		}
	})
	t.Run("closed_field_set", func(t *testing.T) {
		offline, networked := blocks(t)
		used := map[string]bool{}
		for _, l := range slices.Concat(offline, networked) {
			for _, f := range combinedField.FindAllString(l, -1) {
				if !slices.Contains(combinedClosedFields, f) {
					t.Errorf("%q holds the field %s, which is not in the closed set %v", l, f, combinedClosedFields)
				}
				used[f] = true
			}
		}
		win, err := sectionWindow(text, &signingSection{id: "combined", file: "root-ceremony.md", section: combinedHeading})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range combinedClosedFields {
			if !used[f] {
				t.Errorf("no block line uses the field %s", f)
			}
			if !strings.Contains(win, "`"+f+"`") {
				t.Errorf("the section does not explain the field `%s`", f)
			}
		}
	})
	t.Run("no_forbidden_flags", func(t *testing.T) {
		offline, networked := blocks(t)
		// The installation ID is bound since genesis, there is no account
		// flag on root sign (03-14 owner decision Q1; --breakglass-account
		// is the agent's flag), and a next CA, --confirm and
		// --passphrase-fd are not part of this ceremony: the rehearsal adds
		// the last two, the owner types at the prompts.
		for _, l := range slices.Concat(offline, networked) {
			// Each field is read as the flag package reads it, so --confirm=x,
			// -confirm x and -installation-id x are caught as well.
			for _, f := range strings.Fields(l) {
				name := combinedFlagName(f)
				if slices.Contains([]string{"installation-id", "breakglass-account", "ca-next", "confirm", "passphrase-fd"}, name) {
					t.Errorf("%q uses %s", l, f)
				}
			}
		}
	})
	t.Run("three_roots_one_bg", func(t *testing.T) {
		offline, networked := blocks(t)
		var inits, signs []string
		bg := 0
		for _, l := range offline {
			args := combinedCertleaseArgs(l)
			switch {
			case len(args) >= 2 && args[0] == "root" && args[1] == "init":
				inits = append(inits, l)
			case len(args) >= 2 && args[0] == "root" && args[1] == "sign":
				signs = append(signs, l)
			case len(args) >= 2 && args[0] == "breakglass" && args[1] == "init":
				bg++
				if !strings.HasSuffix(l, " --out-dir /media/bg") {
					t.Errorf("the break-glass key goes to the stick /media/bg: %q", l)
				}
			}
		}
		if len(inits) != 3 || len(signs) != 3 || bg != 1 {
			t.Fatalf("the offline block has %d root init, %d root sign and %d breakglass init lines, want 3, 3 and 1", len(inits), len(signs), bg)
		}
		for i, l := range inits {
			want := fmt.Sprintf("/tmp/certlease/certlease root init --out /media/root%[1]d/root-%[1]d.age", i+1)
			if l != want {
				t.Errorf("root init line %d is %q, want %q", i+1, l, want)
			}
		}
		common, _ := combinedSignLine(t, signs[0])
		for i, l := range signs {
			rest, key := combinedSignLine(t, l)
			if rest != common {
				t.Errorf("root sign line %d differs from line 1 apart from --key:\n%s\n%s", i+1, rest, common)
			}
			if want := fmt.Sprintf("/media/root%[1]d/root-%[1]d.age", i+1); key != want {
				t.Errorf("root sign line %d signs with %q, want %q", i+1, key, want)
			}
		}
		for _, want := range []string{"--threshold 2 ", "--prev-sha256 <prev-sha256> ", " --breakglass-key "} {
			if !strings.Contains(common+" ", want) {
				t.Errorf("the root sign lines lack %q:\n%s", want, common)
			}
		}
		// The networked block signs once more, with the current root, on
		// the same inputs, and verifies the result under the three pins.
		var net, verify []string
		for _, l := range networked {
			args := combinedCertleaseArgs(l)
			switch {
			case len(args) >= 2 && args[0] == "root" && args[1] == "sign":
				net = append(net, l)
			case len(args) >= 2 && args[0] == "trust" && args[1] == "verify":
				verify = append(verify, l)
			}
			if args != nil && !strings.HasPrefix(l, "unshare -r -n ") {
				t.Errorf("a certlease line of the networked block runs with a network: %q", l)
			}
		}
		for _, l := range offline {
			if strings.HasPrefix(l, "unshare") {
				t.Errorf("the offline block has no network to cut off: %q", l)
			}
		}
		if len(net) != 1 || len(verify) != 1 {
			t.Fatalf("the networked block has %d root sign and %d trust verify lines, want 1 and 1", len(net), len(verify))
		}
		if _, key := combinedSignLine(t, net[0]); key != "<current-root-key>" {
			t.Errorf("the networked root sign signs with %q, want <current-root-key>", key)
		}
		flagNames := func(l string) []string {
			var names []string
			for _, f := range strings.Fields(strings.TrimPrefix(l, "unshare -r -n ")) {
				if name := combinedFlagName(f); name != "" {
					names = append(names, name)
				}
			}
			slices.Sort(names)
			return names
		}
		if got, want := flagNames(net[0]), flagNames(signs[0]); !slices.Equal(got, want) {
			t.Errorf("the networked root sign uses the flags %q, the offline ones use %q", got, want)
		}
		for _, want := range []string{
			"--prev-sha256 <prev-sha256>", "--pin <new-root-1-fp>", "--pin <new-root-2-fp>", "--pin <new-root-3-fp>", "--threshold 2 ",
		} {
			if !strings.Contains(verify[0]+" ", want) {
				t.Errorf("trust verify lacks %q: %q", want, verify[0])
			}
		}
	})
	t.Run("whitelist_named", func(t *testing.T) {
		offline, _ := blocks(t)
		// The names the offline machine copies to the transfer stick: the
		// last argument of each cp is the destination.
		var crossing []string
		for _, l := range offline {
			f := strings.Fields(l)
			if len(f) < 3 || f[0] != "cp" {
				continue
			}
			dest := f[len(f)-1]
			rel, ok := strings.CutPrefix(dest, "/media/transfer")
			if !ok {
				continue
			}
			rel = strings.Trim(rel, "/")
			for _, src := range f[1 : len(f)-1] {
				crossing = append(crossing, strings.TrimPrefix(filepath.ToSlash(filepath.Join(rel, filepath.Base(src))), "/"))
			}
		}
		slices.Sort(crossing)
		want := []string{
			"breakglass.pub", "root-1.age.pub", "root-2.age.pub", "root-3.age.pub", "roots.pub",
			"successor/bundle.json", "successor/bundle.json.sigs", "successor/policy.json", "successor/policy.json.sigs",
		}
		if !slices.Equal(crossing, want) {
			t.Errorf("the offline block copies %q to the transfer stick, want exactly %q", crossing, want)
		}
		// The stick is then listed, and a private key file is searched for.
		for _, l := range []string{"find /media/transfer -type f", "find /media/transfer -name '*.age'"} {
			if !slices.Contains(offline, l) {
				t.Errorf("the offline block lacks the check %q", l)
			}
		}
		// What the stick holds when you leave is listed once, as bullets.
		win, err := sectionWindow(text, &signingSection{id: "combined_stick", file: "root-ceremony.md", section: combinedHeading,
			start: "### What the transfer stick holds", endNext: func(l string) bool { return strings.HasPrefix(l, "### ") }})
		if err != nil {
			t.Fatal(err)
		}
		var listed []string
		for _, l := range strings.Split(win, "\n") {
			if m := regexp.MustCompile("^- `([^` ]+)`$").FindStringSubmatch(strings.TrimSpace(l)); m != nil {
				listed = append(listed, m[1])
			}
		}
		slices.Sort(listed)
		all := slices.Clone(combinedWhitelist)
		slices.Sort(all)
		if !slices.Equal(listed, all) {
			t.Errorf("the section lists %q for the transfer stick, want %q", listed, all)
		}
		for _, n := range listed {
			if strings.HasSuffix(n, ".age") {
				t.Errorf("the whitelist names a private key file: %s", n)
			}
		}
	})
}
