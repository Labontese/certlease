//go:build e2e && e2ebreakglass && e2eceremony

package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/trust"
)

// This file is the rehearsal of the owner's combined successor ceremony
// (03-15, R2a). It reads the two marker-delimited command blocks of
// docs/runbooks/root-ceremony.md at run time, never a copy of the command
// list, and executes every line of them on a chain shaped like the lab's:
// two software roots, "lab A" and "lab B", at threshold 1, a bundle 2 with
// policy 2 setting pop.hosts, installed on a scratch signer. The only lines
// it does not run are the closed owner-only list (ceremonyOwnerOnly), and the
// only changes it makes to the lines it runs are the five rewrites named
// below, each applied by one function. A line that is neither owner-only nor
// runnable under those rewrites fails the test; the fix goes into the
// runbook text, never into this file.

// ceremonyOwnerOnly is the closed list of lines the rehearsal cannot run on a
// CI runner (an unprivileged runner can neither block its radios, show the
// down state of its adapters nor set its clock). Each must appear verbatim,
// once, in the offline block; none is executed. They stay UNVERIFIED until
// the owner's own run.
var ceremonyOwnerOnly = []string{
	"rfkill block all",
	"ip -br link",
	"rfkill list",
	"date -u -s <reference-utc>",
}

// ceremonyFields is the closed set of angle-bracket fields the blocks may
// hold. <reference-utc> is only valid in the owner-only clock line.
var ceremonyFields = []string{
	"<prev-sha256>", "<current-root-key>",
	"<new-root-1-fp>", "<new-root-2-fp>", "<new-root-3-fp>",
	"<reference-utc>",
}

// ceremonyMedia are the paths of rewrite 1: the media and the work directory
// of the ceremony machine. The paths of a block line are exactly these.
var ceremonyMedia = []string{
	"/media/root1", "/media/root2", "/media/root3", "/media/bg", "/media/transfer", "/tmp/certlease",
}

// ceremonyWhitelist is what the transfer stick holds when the owner leaves
// the offline machine: the names that come from the preparation and the
// ones the offline block adds. Every other name is refused, a .age file
// above all.
var ceremonyWhitelist = []string{
	"prev/bundle.json", "prev/bundle.json.sigs", "prev/policy.json", "prev/policy.json.sigs",
	"policy-next.json", "certlease", "SHA256SUMS",
	"root-1.age.pub", "root-2.age.pub", "root-3.age.pub", "roots.pub", "breakglass.pub",
	"successor/bundle.json", "successor/bundle.json.sigs", "successor/policy.json", "successor/policy.json.sigs",
}

// ceremonyChecklist are the line prefixes (after leading white space) of the
// summary lines the runbook's checklist names; the rehearsal compares these
// lines, fingerprints, hashes and times normalised, with the same lines of
// the combined golden of cmd/certlease (TestCeremonyGolden, successor_combined).
var ceremonyChecklist = []string{
	"Successor of trust bundle v", "Previous root keys (threshold", "signatures needed:",
	"CA entries:", "Root set:", "Log key change:", "Ops key change:", "Break-glass key change:",
	"Trust bundle version", "Root keys (threshold", "SHA256:", "WARNING:", "Break-glass key:",
	"installation id:", "Policy in force:", "Successor policy:",
	"admin_quorum:", "admins:", "ca_profiles ", "timelock_seconds:", "webauthn:", "pop:",
	"signed by previous root", "signed by new root", "OK:",
}

const (
	ceremonyPrevThresholdWarning = "WARNING: the bundle in force has root threshold 1."
	ceremonySigHeader            = "-----BEGIN SSH SIGNATURE-----"
	ceremonyOKLine               = "OK: successor of trust bundle v2: previous roots 1 of 2 signed both documents (threshold 1); new roots 3 of 3 signed both documents (threshold 2, pinned)"
)

var (
	ceremonyFieldRe   = regexp.MustCompile(`<[a-z0-9-]+>`)
	ceremonyFPRe      = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`)
	ceremonyHex64Re   = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	ceremonyHex32Re   = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	ceremonyTimeRe    = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ`)
	ceremonyBundleRe  = regexp.MustCompile(`Bundle SHA-256: ([0-9a-f]{64})`)
	ceremonyRootKeyRe = regexp.MustCompile(`root-([123])\.age`)
)

// ---- the block reader ----

// ceremonyBlock returns the logical command lines of the block between the
// markers of name ("offline" or "networked") in text: the fenced block's
// lines with trailing-backslash continuations joined into one line, and runs
// of white space collapsed. Each marker must appear exactly once, and the
// markers enclose exactly one fenced block.
func ceremonyBlock(t *testing.T, text, name string) []string {
	t.Helper()
	begin, end := "<!-- combined-successor-"+name+":begin -->", "<!-- combined-successor-"+name+":end -->"
	if strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 {
		t.Fatalf("the runbook must hold %q and %q exactly once each", begin, end)
	}
	i, j := strings.Index(text, begin), strings.Index(text, end)
	if i > j {
		t.Fatalf("%q comes after %q", begin, end)
	}
	var raw []string
	fences := 0
	for _, l := range strings.Split(strings.ReplaceAll(text[i+len(begin):j], "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fences++
			continue
		}
		if fences == 1 && strings.TrimSpace(l) != "" {
			raw = append(raw, l)
		}
	}
	if fences != 2 {
		t.Fatalf("the %s block holds %d fence lines, want one fenced block (2)", name, fences)
	}
	var lines []string
	cur := ""
	for _, l := range raw {
		s := strings.TrimSpace(l)
		if strings.HasSuffix(s, "\\") {
			cur += strings.TrimSuffix(s, "\\") + " "
			continue
		}
		lines = append(lines, strings.Join(strings.Fields(cur+s), " "))
		cur = ""
	}
	if cur != "" {
		t.Fatalf("the %s block ends in a continued line", name)
	}
	return lines
}

// ---- the closed list of rewrites; each is applied by one function ----

// rewriteMediaPaths is rewrite 1: the media paths, the work directory and
// the ceremony binary's directory mapped to the test's directories. dirs
// holds the target of each path of ceremonyMedia; a path it does not map is
// left as it is (and then refused by the caller's guard).
func rewriteMediaPaths(line string, dirs map[string]string) string {
	var pairs []string
	for _, p := range ceremonyMedia {
		if d, ok := dirs[p]; ok {
			pairs = append(pairs, p, d)
		}
	}
	return strings.NewReplacer(pairs...).Replace(line)
}

// ceremonyReadsPassphrase says whether the line is a command that reads a
// passphrase: root init, breakglass init, and root sign with --key.
func ceremonyReadsPassphrase(line string) bool {
	return strings.Contains(line, "certlease root init ") || strings.Contains(line, "certlease breakglass init ") ||
		(strings.Contains(line, "certlease root sign ") && strings.Contains(line, " --key "))
}

// rewritePassphraseFD is rewrite 2: --passphrase-fd 3 added to each command
// that reads a passphrase.
func rewritePassphraseFD(line string) string {
	if !ceremonyReadsPassphrase(line) {
		return line
	}
	return line + " --passphrase-fd 3"
}

// rewriteConfirm is rewrite 3: --confirm with the printed hash prefix added
// to each root sign. The prefix is the first 8 hex digits of the "Bundle
// SHA-256:" line the summary prints.
func rewriteConfirm(line, prefix string) string {
	if !strings.Contains(line, "certlease root sign ") {
		return line
	}
	return line + " --confirm " + prefix
}

// rewriteDropUnshare is rewrite 4: unshare -r -n dropped from the networked
// block's commands.
func rewriteDropUnshare(line string) string {
	return strings.TrimPrefix(line, "unshare -r -n ")
}

// rewriteFillFields is rewrite 5: the angle-bracket fields filled with the
// test's values.
func rewriteFillFields(line string, values map[string]string) string {
	return ceremonyFieldRe.ReplaceAllStringFunc(line, func(f string) string {
		if v, ok := values[f]; ok && v != "" {
			return v
		}
		return f
	})
}

// ---- classification ----

// ceremonyClass is the class of one block line.
type ceremonyClass struct {
	ownerOnly bool
	rewrites  []string // the names of the rewrite functions the line needs
}

func (c ceremonyClass) String() string {
	if c.ownerOnly {
		return "owner-only (pinned, not run)"
	}
	if len(c.rewrites) == 0 {
		return "executed, no rewrite"
	}
	return "executed, rewrites: " + strings.Join(c.rewrites, ", ")
}

// ceremonySegmentOK says whether one segment of a line, split at "&&", is a
// command of the closed list a runnable line may hold: the file and
// checksum tools of the block, the clock read, and the ceremony binary's
// own subcommands.
func ceremonySegmentOK(seg string) bool {
	f := strings.Fields(seg)
	if len(f) == 0 {
		return false
	}
	switch f[0] {
	case "mkdir":
		return len(f) >= 3 && f[1] == "-p"
	case "cp", "cd", "chmod", "find", "sha256sum", "cat":
		return len(f) >= 2
	case "date":
		return seg == "date -u"
	case "/tmp/certlease/certlease":
		rest := strings.Join(f[1:], " ")
		for _, ok := range []string{"version", "root init ", "breakglass init ", "root sign ", "trust verify "} {
			if rest == strings.TrimSpace(ok) || strings.HasPrefix(rest, ok) {
				return true
			}
		}
	}
	return false
}

// classifyCeremonyLine puts one block line in a class: owner-only (the line
// is exactly one of the closed list), or runnable under the closed list of
// rewrites. Anything else is an error, and the fix goes into the runbook.
func classifyCeremonyLine(line string) (ceremonyClass, error) {
	if slices.Contains(ceremonyOwnerOnly, line) {
		return ceremonyClass{ownerOnly: true}, nil
	}
	var c ceremonyClass
	s := line
	if strings.HasPrefix(s, "unshare -r -n ") {
		c.rewrites = append(c.rewrites, "drop-unshare")
		s = rewriteDropUnshare(s)
	}
	for _, f := range ceremonyFieldRe.FindAllString(s, -1) {
		if !slices.Contains(ceremonyFields, f) {
			return c, fmt.Errorf("field %s is outside the closed set", f)
		}
		if f == "<reference-utc>" {
			return c, fmt.Errorf("field %s outside the owner-only clock line", f)
		}
	}
	bare := ceremonyFieldRe.ReplaceAllString(s, "FIELD")
	if bare != s {
		c.rewrites = append(c.rewrites, "fill-fields")
	}
	for _, bad := range []string{";", "|", "`", "$", "<", "\\", "sudo", "--confirm", "--passphrase-fd", "--installation-id"} {
		if strings.Contains(bare, bad) {
			return c, fmt.Errorf("%q is in neither class", bad)
		}
	}
	if strings.Count(bare, "&") != 2*strings.Count(bare, "&&") {
		return c, errors.New("a single & is in neither class")
	}
	if n := strings.Count(bare, ">"); n > 1 || (n == 1 && !strings.HasPrefix(bare, "cat ")) {
		return c, errors.New("a redirect outside cat is in neither class")
	}
	mapped := false
	for _, tok := range strings.Fields(bare) {
		if !strings.HasPrefix(tok, "/") {
			continue
		}
		ok := false
		for _, p := range ceremonyMedia {
			if tok == p || strings.HasPrefix(tok, p+"/") {
				ok, mapped = true, true
			}
		}
		if !ok {
			return c, fmt.Errorf("path %s is outside the media and work directories", tok)
		}
	}
	for _, seg := range strings.Split(bare, " && ") {
		if !ceremonySegmentOK(strings.TrimSpace(strings.SplitN(seg, ">", 2)[0])) {
			return c, fmt.Errorf("command %q is outside the closed list", seg)
		}
	}
	if mapped {
		c.rewrites = append(c.rewrites, "media-paths")
	}
	if ceremonyReadsPassphrase(bare) {
		c.rewrites = append(c.rewrites, "passphrase-fd")
	}
	if strings.Contains(bare, "certlease root sign ") {
		c.rewrites = append(c.rewrites, "confirm")
	}
	return c, nil
}

// ---- running a command ----

// ceremonyRun is one executed command.
type ceremonyRun struct {
	line, ran      string // the block line, and the command as run
	code           int
	stdout, stderr string
}

// ceremonyPassphrase is the passphrase of the root, break-glass key or lab
// root named by the key file or key directory at path (any .age suffix and
// directory are ignored); every key of the rehearsal has its own.
func ceremonyPassphrase(path string) string {
	return "rehearsal passphrase for " + strings.TrimSuffix(filepath.Base(path), ".age")
}

// ceremonyKeyArg returns the path a command's passphrase belongs to: its
// --key, --out or --out-dir value, in that order.
func ceremonyKeyArg(ran string) string {
	f := strings.Fields(ran)
	for _, flag := range []string{"--key", "--out", "--out-dir"} {
		if i := slices.Index(f, flag); i >= 0 && i+1 < len(f) {
			return f[i+1]
		}
	}
	return ""
}

// ceremonyExec runs name with args in dir with a bare environment, stdin
// empty, and stdout and stderr kept apart. A non-empty pass is written to
// descriptor 3.
func ceremonyExec(t *testing.T, dir, pass, name string, args ...string) ceremonyRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the binary under test and the runbook's own lines
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "LC_ALL=C"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if pass != "" {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		if _, err := w.WriteString(pass + "\n"); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		cmd.ExtraFiles = []*os.File{r} // descriptor 3 in the child
	}
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s %v: %v", filepath.Base(name), args, err)
		}
		code = ee.ExitCode()
	}
	return ceremonyRun{ran: name + " " + strings.Join(args, " "), code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// ---- the lab-shaped chain ----

// ceremonyLab is the lab's chain on a scratch signer: genesis bundle 1 with
// lab A and lab B (software, age) at threshold 1, an RP and an installation
// ID, bundle 2 with policy 2 setting pop.hosts, installed. env holds what a
// test needs of the signer (R2b's seam: the agent host and the certificate
// issued under bundle 2 are made from env after newCeremonyLab returns).
type ceremonyLab struct {
	env        *signerEnv
	dir        string
	labA, labB string // the age key files
	fpA, fpB   string
	roots      string // roots.pub of the two lab roots
	bundle2Dir string // bundle.json, policy.json and their .sigs of bundle 2
	v2SHA      string // the SHA-256 of bundle 2 (KR_V2_SHA256)
	v2Issued   string
}

// ceremonyChainSign runs root sign with the given inputs and the age root at
// key, the way the ceremony's own helper signs: first with a wrong
// confirmation, which signs nothing and writes bundle.json, then with the
// real hash prefix.
func ceremonyChainSign(t *testing.T, dir, outDir, key string, args ...string) {
	t.Helper()
	full := slices.Concat([]string{"root", "sign"}, args, []string{"--out-dir", outDir, "--key", key, "--passphrase-fd", "3"})
	pass := ceremonyPassphrase(key)
	probe := ceremonyExec(t, dir, pass, certleaseBin, slices.Concat(full, []string{"--confirm", "00000000"})...)
	if probe.code != 1 || !strings.Contains(probe.stdout+probe.stderr, "nothing was signed") {
		t.Fatalf("root sign with a wrong confirmation exited %d:\n%s%s", probe.code, probe.stdout, probe.stderr)
	}
	bundle, err := os.ReadFile(filepath.Join(outDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if run := ceremonyExec(t, dir, pass, certleaseBin, slices.Concat(full, []string{"--confirm", trust.SHA256Hex(bundle)[:8]})...); run.code != 0 {
		t.Fatalf("root sign exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
}

// newCeremonyLab builds the lab's chain and installs bundle 2 on a stopped
// scratch signer.
func newCeremonyLab(t *testing.T) *ceremonyLab {
	t.Helper()
	env := initSigner(t, bootstrapOpts{})
	dir := filepath.Dir(env.BundleDir)
	lab := &ceremonyLab{env: env, dir: dir, labA: filepath.Join(dir, "lab-a.age"), labB: filepath.Join(dir, "lab-b.age"),
		roots: filepath.Join(dir, "roots.pub"), bundle2Dir: filepath.Join(dir, "bundle2")}

	// The admin key and the genesis policy, with an RP.
	env.AdminAgent = startAgent(t)
	admin := filepath.Join(dir, "admin0")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "admin0", "-f", admin)
	sshAdd(t, env.AdminAgent, admin)
	env.AdminFPs = []string{fingerprint(t, admin+".pub")}
	env.AdminFingerprint = env.AdminFPs[0]
	policy1 := filepath.Join(dir, "genesis-policy.json")
	if code, out := runCertlease(t, "root", "genesis-policy", "--admin", "admin0="+admin+".pub", "--webauthn-rp-id", "certlease.example.org", "--out", policy1); code != 0 {
		t.Fatalf("root genesis-policy exited %d:\n%s", code, out)
	}

	// Lab A and lab B, age-encrypted software roots of their own passphrases.
	var rootsPub strings.Builder
	for _, k := range []struct {
		file string
		fp   *string
	}{{lab.labA, &lab.fpA}, {lab.labB, &lab.fpB}} {
		run := ceremonyExec(t, dir, ceremonyPassphrase(k.file), certleaseBin, "root", "init", "--out", k.file, "--passphrase-fd", "3")
		if run.code != 0 {
			t.Fatalf("root init %s exited %d:\n%s%s", k.file, run.code, run.stdout, run.stderr)
		}
		*k.fp = strings.TrimSpace(run.stdout)
		pub, err := os.ReadFile(k.file + ".pub") //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		rootsPub.Write(pub)
	}
	if err := os.WriteFile(lab.roots, []byte(rootsPub.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	env.RootFingerprints = []string{lab.fpA, lab.fpB}

	// Genesis bundle 1, signed by lab A and installed pinned to both lab roots.
	ceremonyChainSign(t, dir, env.BundleDir, lab.labA, "--ca-pubkeys", env.CAPubkeys, "--policy", policy1, "--roots", lab.roots, "--threshold", "1")
	genesis, err := os.ReadFile(filepath.Join(env.BundleDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.ParseBundle(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if b1.InstallationID == "" {
		t.Fatal("the genesis bundle carries no installation ID")
	}
	env.InstallationID = b1.InstallationID
	if code, out := env.signerCmd(t, env.installArgs()...); code != 0 {
		t.Fatalf("install-bundle of the genesis bundle exited %d:\n%s", code, out)
	}

	// Policy 2 sets pop.hosts; bundle 2 carries it, signed by lab A as both
	// the previous and the new threshold, verified, and installed without --pin.
	policy2 := filepath.Join(dir, "policy-2.json")
	if code, out := runCertlease(t, "root", "successor-policy", "--prev", filepath.Join(env.BundleDir, "policy.json"), "--pop-hosts", "--out", policy2); code != 0 {
		t.Fatalf("root successor-policy exited %d:\n%s", code, out)
	}
	ceremonyChainSign(t, dir, lab.bundle2Dir, lab.labA, "--prev", env.BundleDir, "--prev-sha256", trust.SHA256Hex(genesis),
		"--policy", policy2, "--roots", lab.roots, "--threshold", "1")
	if code, out := runCertlease(t, "trust", "verify", "--prev", env.BundleDir, "--prev-sha256", trust.SHA256Hex(genesis),
		"--pin", lab.fpA, "--pin", lab.fpB, "--threshold", "1",
		"--bundle", filepath.Join(lab.bundle2Dir, "bundle.json"), "--policy", filepath.Join(lab.bundle2Dir, "policy.json")); code != 0 || !strings.Contains(out, "OK: successor of trust bundle v1") {
		t.Fatalf("trust verify --prev of bundle 2 exited %d:\n%s", code, out)
	}
	if code, out := env.signerCmd(t, "install-bundle", "--state-dir", env.StateDir,
		"--bundle", filepath.Join(lab.bundle2Dir, "bundle.json"), "--policy", filepath.Join(lab.bundle2Dir, "policy.json")); code != 0 || !strings.Contains(out, "installed bundle version 2") {
		t.Fatalf("install-bundle of bundle 2 exited %d:\n%s", code, out)
	}
	v2, err := os.ReadFile(filepath.Join(lab.bundle2Dir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.ParseBundle(v2)
	if err != nil {
		t.Fatal(err)
	}
	lab.v2SHA, lab.v2Issued = trust.SHA256Hex(v2), b2.IssuedAt
	return lab
}

// ---- the ceremony: preparation, stick, blocks ----

// ceremonySnap is the state of the successor in an out directory after a
// signing: its bundle's SHA-256, issued_at and installation ID, and how many
// signatures each .sigs file holds.
type ceremonySnap struct {
	sha, issuedAt, installationID string
	bundleSigs, policySigs        int
}

func ceremonySnapshot(t *testing.T, outDir string) ceremonySnap {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b, err := trust.ParseBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	count := func(name string) int {
		d, err := os.ReadFile(filepath.Join(outDir, name)) //nolint:gosec // test file
		if errors.Is(err, fs.ErrNotExist) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(d), ceremonySigHeader)
	}
	return ceremonySnap{sha: trust.SHA256Hex(data), issuedAt: b.IssuedAt, installationID: b.InstallationID,
		bundleSigs: count("bundle.json.sigs"), policySigs: count("policy.json.sigs")}
}

// ceremonySign is one root sign of a block: the probe (a wrong confirmation,
// which signs nothing) or the real signing, with the state it left.
type ceremonySign struct {
	block string // "offline" or "networked"
	probe bool
	run   ceremonyRun
	snap  ceremonySnap
}

// ceremony is the rehearsal's state across both blocks.
type ceremony struct {
	t      *testing.T
	values map[string]string // the fields' values, and the fingerprints the blocks print
	prefix string            // the first 8 hex digits of the successor's SHA-256
	bgFP   string            // the break-glass key's fingerprint, from breakglass init
	// executed and skipped are the block lines, in order, with their results.
	executed []ceremonyRun
	skipped  []string
	signs    []ceremonySign
}

// ceremonyOutDir returns the --out-dir value of a command.
func ceremonyOutDir(ran string) string {
	f := strings.Fields(ran)
	if i := slices.Index(f, "--out-dir"); i >= 0 && i+1 < len(f) {
		return f[i+1]
	}
	return ""
}

// walk runs the lines of one block in order: each owner-only line is checked
// against the closed list and skipped, every other line is run with exactly
// the closed list of rewrites. dirs maps the block's media paths and work
// directory; machine is the directory its commands start in.
func (c *ceremony) walk(block string, lines []string, dirs map[string]string, machine string) {
	t := c.t
	t.Helper()
	for i, line := range lines {
		class, err := classifyCeremonyLine(line)
		if err != nil {
			t.Fatalf("%s block line %d %q: %v: fix the runbook text, not this test", block, i+1, line, err)
		}
		if class.ownerOnly {
			c.skipped = append(c.skipped, line)
			continue
		}
		ran := rewriteDropUnshare(line)
		ran = rewriteMediaPaths(ran, dirs)
		ran = rewriteFillFields(ran, c.values)
		for _, left := range []string{"/media/", "/tmp/certlease", "<"} {
			if strings.Contains(ran, left) {
				t.Fatalf("%s block line %d %q still holds %q after the rewrites: fix the runbook text", block, i+1, line, left)
			}
		}
		ran = rewritePassphraseFD(ran)
		pass := ""
		if ceremonyReadsPassphrase(line) {
			pass = ceremonyPassphrase(ceremonyKeyArg(ran))
		}
		if !strings.Contains(line, "certlease root sign ") {
			c.exec(line, ran, pass, machine, block)
			continue
		}
		outDir := ceremonyOutDir(ran)
		if c.prefix == "" {
			// The first signing has no bundle yet: the established idiom is a
			// wrong confirmation, which writes the bundle and signs nothing,
			// and prints the hash the real confirmation is the prefix of.
			probe := c.exec(line, rewriteConfirm(ran, "00000000"), pass, machine, block, true)
			if probe.code != 1 || !strings.Contains(probe.stdout+probe.stderr, "nothing was signed") {
				t.Fatalf("%s block line %d: the wrong confirmation exited %d:\n%s%s", block, i+1, probe.code, probe.stdout, probe.stderr)
			}
			m := ceremonyBundleRe.FindStringSubmatch(probe.stdout)
			if m == nil {
				t.Fatalf("%s block line %d: no Bundle SHA-256 line:\n%s", block, i+1, probe.stdout)
			}
			c.prefix = m[1][:8]
			c.signs[len(c.signs)-1].snap = ceremonySnapshot(t, outDir)
		}
		run := c.exec(line, rewriteConfirm(ran, c.prefix), pass, machine, block)
		c.signs = append(c.signs, ceremonySign{block: block, run: run, snap: ceremonySnapshot(t, outDir)})
	}
}

// exec runs one command line with bash and records it; a command that exits
// non-zero fails the test unless it is a probe.
func (c *ceremony) exec(line, ran, pass, machine, block string, probe ...bool) ceremonyRun {
	t := c.t
	t.Helper()
	run := ceremonyExec(t, machine, pass, "bash", "-c", ran)
	run.line, run.ran = line, ran
	if len(probe) > 0 {
		c.signs = append(c.signs, ceremonySign{block: block, probe: true, run: run})
		return run
	}
	if run.code != 0 {
		t.Fatalf("%s block line %q exited %d:\n%s%s", block, line, run.code, run.stdout, run.stderr)
	}
	c.executed = append(c.executed, run)
	if strings.Contains(line, "certlease root init ") {
		if m := ceremonyRootKeyRe.FindStringSubmatch(ran); m != nil {
			c.values["<new-root-"+m[1]+"-fp>"] = strings.TrimSpace(run.stdout)
		}
	}
	if strings.Contains(line, "certlease breakglass init ") {
		c.bgFP = strings.TrimSpace(run.stdout)
	}
	return run
}

// ceremonyCopyTree copies the directory src to dst, keeping file modes.
func ceremonyCopyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755) //nolint:gosec // G301: a test directory
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // test file
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm()) //nolint:gosec // G306: a test file, the source's mode
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ceremonyStick prepares the transfer stick as C1 does for the owner: the
// four files of bundle 2 in prev/, policy-next.json, the ceremony binary and
// its SHA256SUMS (exactly one line, for certlease, no path).
func ceremonyStick(t *testing.T, lab *ceremonyLab, stick, policyNext string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(stick, "prev"), 0o755); err != nil { //nolint:gosec // G301: a test directory
		t.Fatal(err)
	}
	for _, n := range []string{"bundle.json", "bundle.json.sigs", "policy.json", "policy.json.sigs"} {
		data, err := os.ReadFile(filepath.Join(lab.bundle2Dir, n)) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stick, "prev", n), data, 0o644); err != nil { //nolint:gosec // G306: a test file
			t.Fatal(err)
		}
	}
	next, err := os.ReadFile(policyNext) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(certleaseBin) //nolint:gosec // the binary under test
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"policy-next.json": {next, 0o644},
		"certlease":        {bin, 0o755},
		"SHA256SUMS":       {[]byte(trust.SHA256Hex(bin) + "  certlease\n"), 0o644},
	}
	for n, f := range files {
		if err := os.WriteFile(filepath.Join(stick, n), f.data, f.mode); err != nil { //nolint:gosec // G306: a test file
			t.Fatal(err)
		}
	}
}

// ceremonyChecklistLines returns the checklist lines of a ceremony display,
// white space collapsed (indentation kept) and fingerprints, hashes, the
// installation ID and times replaced by placeholders, so the lines of a
// run equal the same lines of a golden made from other keys.
func ceremonyChecklistLines(display string) []string {
	var out []string
	for _, l := range strings.Split(display, "\n") {
		trimmed := strings.TrimLeft(l, " ")
		keep := false
		for _, p := range ceremonyChecklist {
			keep = keep || strings.HasPrefix(trimmed, p)
		}
		if !keep {
			continue
		}
		l = ceremonyFPRe.ReplaceAllString(l, "SHA256:<fp>")
		l = ceremonyHex64Re.ReplaceAllString(l, "<sha256>")
		l = ceremonyHex32Re.ReplaceAllString(l, "<id>")
		l = ceremonyTimeRe.ReplaceAllString(l, "<time>")
		out = append(out, strings.Repeat(" ", len(l)-len(strings.TrimLeft(l, " ")))+strings.Join(strings.Fields(l), " "))
	}
	return out
}

// ceremonyWhitelistProblems lists what is wrong with the files below dir
// against ceremonyWhitelist: a name that is not on it, a name missing from
// it, and every .age file, which is a private key and never leaves the
// offline machine.
func ceremonyWhitelistProblems(t *testing.T, dir string) []string {
	t.Helper()
	var have, problems []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		have = append(have, rel)
		if !d.Type().IsRegular() {
			problems = append(problems, "not a regular file: "+rel)
		}
		if strings.HasSuffix(rel, ".age") {
			problems = append(problems, "private key file: "+rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range have {
		if !slices.Contains(ceremonyWhitelist, n) {
			problems = append(problems, "not on the whitelist: "+n)
		}
	}
	for _, n := range ceremonyWhitelist {
		if !slices.Contains(have, n) {
			problems = append(problems, "missing: "+n)
		}
	}
	return problems
}

// TestSuccessorCeremonyRehearsal (03-15, R2a) rehearses the owner's combined
// successor ceremony: lab A and lab B at threshold 1 are replaced by three
// new software roots at threshold 2, a break-glass key is added, pop.machines
// and a 24 h timelock are set, all in one bundle 3. It reads both command
// blocks of docs/runbooks/root-ceremony.md and executes every line of them
// except the closed owner-only list, which it pins verbatim and does not run
// (UNVERIFIED until the owner's run), through the networked trust verify.
// The second half (R2b) extends the same test: install, audit, an agent
// with the break-glass block and the logins across the change.
func TestSuccessorCeremonyRehearsal(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	runbook := read("docs/runbooks/root-ceremony.md")
	offline, networked := ceremonyBlock(t, runbook, "offline"), ceremonyBlock(t, runbook, "networked")

	// Every line is in a class before anything is built.
	if !t.Run("block_lines", func(t *testing.T) {
		for _, blk := range []struct {
			name  string
			lines []string
		}{{"offline", offline}, {"networked", networked}} {
			for i, l := range blk.lines {
				class, err := classifyCeremonyLine(l)
				if err != nil {
					t.Errorf("%s block line %d %q: %v: fix the runbook text, not this test", blk.name, i+1, l, err)
					continue
				}
				t.Logf("%s block line %02d: %s: %s", blk.name, i+1, class, l)
			}
		}
	}) {
		t.FailNow()
	}

	// The lab's chain, C1's preparation of policy 3, and the transfer stick.
	lab := newCeremonyLab(t)
	t.Run("lab_shaped_chain", func(t *testing.T) {
		v2, err := os.ReadFile(filepath.Join(lab.bundle2Dir, "bundle.json")) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		b2, err := trust.ParseBundle(v2)
		if err != nil {
			t.Fatal(err)
		}
		if b2.Version != 2 || b2.Root.Threshold != 1 || len(b2.Root.Keys) != 2 || b2.InstallationID != lab.env.InstallationID || b2.Breakglass != nil {
			t.Errorf("bundle 2: version %d, threshold %d of %d roots, installation ID %q, break-glass %v; want version 2, 1 of 2, ID %q, none",
				b2.Version, b2.Root.Threshold, len(b2.Root.Keys), b2.InstallationID, b2.Breakglass, lab.env.InstallationID)
		}
		var fps []string
		for _, k := range b2.Root.Keys {
			pub, err := trust.ParseKey(k.Key)
			if err != nil {
				t.Fatal(err)
			}
			if k.Custody != "software" {
				t.Errorf("root %s has custody %q, want software", k.Key, k.Custody)
			}
			fps = append(fps, ssh.FingerprintSHA256(pub))
		}
		if !slices.Contains(fps, lab.fpA) || !slices.Contains(fps, lab.fpB) {
			t.Errorf("bundle 2's roots are %v, want lab A %s and lab B %s", fps, lab.fpA, lab.fpB)
		}
		p2, err := os.ReadFile(filepath.Join(lab.bundle2Dir, "policy.json")) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		pol2, err := trust.ParsePolicy(p2)
		if err != nil {
			t.Fatal(err)
		}
		if pol2.Version != 2 || pol2.PoP == nil || !pol2.PoP.Hosts || pol2.PoP.Machines || pol2.WebAuthn == nil || pol2.TimelockSeconds != 0 || b2.PolicySHA256 != trust.SHA256Hex(p2) {
			t.Errorf("policy 2: version %d, pop %+v, webauthn %v, timelock %d; want version 2, hosts only, an RP, no timelock, hash %s",
				pol2.Version, pol2.PoP, pol2.WebAuthn, pol2.TimelockSeconds, b2.PolicySHA256)
		}
	})

	policy2 := filepath.Join(lab.bundle2Dir, "policy.json")
	policyNext := filepath.Join(lab.dir, "policy-next.json")
	code, out := runCertlease(t, "root", "successor-policy", "--prev", policy2, "--pop-machines", "--timelock", "24h", "--out", policyNext)
	if code != 0 {
		t.Fatalf("root successor-policy --pop-machines --timelock 24h exited %d:\n%s", code, out)
	}
	nextBytes, err := os.ReadFile(policyNext) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	policyHash := trust.SHA256Hex(nextBytes) // the recorded hash the displays are checked against
	t.Run("prepared_policy", func(t *testing.T) {
		if !strings.Contains(out, "sha256: "+policyHash) {
			t.Errorf("successor-policy printed no sha256 line for %s:\n%s", policyHash, out)
		}
		p2, err := os.ReadFile(policy2) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		pol2, err := trust.ParsePolicy(p2)
		if err != nil {
			t.Fatal(err)
		}
		// Only version, prev, pop.machines and timelock_seconds differ.
		want := *pol2
		want.Version, want.Prev = pol2.Version+1, trust.SHA256Hex(p2)
		want.PoP = &trust.PoPPolicy{Hosts: true, Machines: true}
		want.TimelockSeconds = 86400
		doc, err := want.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(doc, nextBytes) {
			t.Errorf("policy-next.json differs from policy 2 in more than version, prev, pop.machines and timelock_seconds:\n%s\nwant\n%s", nextBytes, doc)
		}
	})

	base := shortTempDir(t)
	machines := map[string]string{"offline": filepath.Join(base, "offline"), "networked": filepath.Join(base, "networked")}
	dirs := map[string]map[string]string{
		"offline": {
			"/media/root1": filepath.Join(machines["offline"], "mnt", "root1"), "/media/root2": filepath.Join(machines["offline"], "mnt", "root2"),
			"/media/root3": filepath.Join(machines["offline"], "mnt", "root3"), "/media/bg": filepath.Join(machines["offline"], "mnt", "bg"),
			"/media/transfer": filepath.Join(machines["offline"], "mnt", "transfer"), "/tmp/certlease": filepath.Join(machines["offline"], "work"),
		},
		"networked": {
			"/media/transfer": filepath.Join(machines["networked"], "transfer"), "/tmp/certlease": filepath.Join(machines["networked"], "work"),
		},
	}
	for _, d := range []string{"/media/root1", "/media/root2", "/media/root3", "/media/bg", "/media/transfer"} { // the mounted media
		if err := os.MkdirAll(dirs["offline"][d], 0o755); err != nil { //nolint:gosec // G301: a test directory
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(machines["networked"], 0o755); err != nil { //nolint:gosec // G301: a test directory
		t.Fatal(err)
	}
	stick := dirs["offline"]["/media/transfer"]
	ceremonyStick(t, lab, stick, policyNext)

	c := &ceremony{t: t, values: map[string]string{"<prev-sha256>": lab.v2SHA, "<current-root-key>": lab.labA}}

	// R2b's seam: an agent host enrolled under bundle 2 and one certificate
	// issued from lab.env go here, before the blocks run.

	// The offline machine: the whole offline block.
	c.walk("offline", offline, dirs["offline"], machines["offline"])
	t.Run("owner_only_lines", func(t *testing.T) {
		if !slices.Equal(c.skipped, ceremonyOwnerOnly) {
			t.Errorf("skipped lines %q, want exactly the closed list %q", c.skipped, ceremonyOwnerOnly)
		}
		for _, l := range ceremonyOwnerOnly {
			if n := slices.Index(offline, l); n < 0 || slices.Index(offline[n+1:], l) >= 0 {
				t.Errorf("owner-only line %q does not appear exactly once, verbatim, in the offline block", l)
			}
			if slices.Contains(networked, l) {
				t.Errorf("owner-only line %q appears in the networked block", l)
			}
			for _, r := range c.executed {
				if r.line == l || strings.Contains(r.ran, l) {
					t.Errorf("owner-only line %q was executed as %q", l, r.ran)
				}
			}
		}
	})

	var offlineSigns []ceremonySign
	for _, s := range c.signs {
		if s.block == "offline" {
			offlineSigns = append(offlineSigns, s)
		}
	}
	t.Run("offline_block", func(t *testing.T) {
		if len(offlineSigns) != 4 { // the probe and the three signings
			t.Fatalf("the offline block ran %d root sign commands (probe included), want 4", len(offlineSigns))
		}
		first := offlineSigns[1].run.stdout
		golden := ceremonyChecklistLines(read("cmd/certlease/testdata/ceremony/successor_combined.root_sign.golden"))
		if got := ceremonyChecklistLines(first); !slices.Equal(got, golden) || len(golden) < 20 {
			t.Errorf("the first signing's checklist lines differ from the combined golden's:\ngot:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(golden, "\n"))
		}
		var col0 []string
		for _, l := range strings.Split(first, "\n") {
			if strings.HasPrefix(l, "WARNING:") {
				col0 = append(col0, l)
			}
		}
		if len(col0) != 1 || !strings.Contains(col0[0], "timelock_seconds") {
			t.Errorf("WARNING lines at the start of a line = %q, want only the timelock's", col0)
		}
		for i, s := range offlineSigns {
			// The threshold-1 warning is on stderr, which no golden holds.
			if !strings.Contains(s.run.stderr, ceremonyPrevThresholdWarning) || strings.Contains(s.run.stdout, ceremonyPrevThresholdWarning) {
				t.Errorf("signing %d: the threshold-1 warning is not on stderr alone:\nstdout:\n%s\nstderr:\n%s", i, s.run.stdout, s.run.stderr)
			}
		}
		for _, k := range []string{"<new-root-1-fp>", "<new-root-2-fp>", "<new-root-3-fp>"} {
			if !strings.Contains(first, "\n  "+c.values[k]+"  ssh-ed25519") || c.values[k] == "" {
				t.Errorf("the summary's root keys do not list %s = %q", k, c.values[k])
			}
		}
		if c.bgFP == "" || !strings.Contains(first, "Break-glass key change: ADDED "+c.bgFP+" ssh-ed25519 custody=software\n") {
			t.Errorf("the summary does not add the break-glass key %q", c.bgFP)
		}
		m := ""
		if i := strings.Index(first, "Trust bundle version 3, issued "); i >= 0 {
			m = ceremonyTimeRe.FindString(first[i:])
		}
		if m == "" || m < lab.v2Issued {
			t.Errorf("bundle 3 issued at %q, not after bundle 2's %s", m, lab.v2Issued)
		}
		// The binary the block runs is the one on the stick, checked against
		// the stick's SHA256SUMS by the block's own sha256sum -c.
		checked := false
		for _, r := range c.executed {
			if strings.Contains(r.line, "sha256sum -c") && strings.Contains(r.stdout, "certlease: OK") {
				checked = true
			}
		}
		if !checked {
			t.Error("no executed line printed certlease: OK for sha256sum -c")
		}
	})

	// The copy of the transfer stick that the networked workstation uses.
	ceremonyCopyTree(t, stick, dirs["networked"]["/media/transfer"])
	c.walk("networked", networked, dirs["networked"], machines["networked"])
	t.Run("networked_block", func(t *testing.T) {
		last := c.executed[len(c.executed)-1]
		if !strings.Contains(last.line, "trust verify --prev") {
			t.Fatalf("the networked block's last command is %q, want trust verify --prev", last.line)
		}
		if !strings.Contains("\n"+last.stdout, "\n"+ceremonyOKLine+"\n") {
			t.Errorf("trust verify --prev did not end in the OK line with 1 of 2 previous and 3 of 3 new roots:\n%s", last.stdout)
		}
		golden := ceremonyChecklistLines(read("cmd/certlease/testdata/ceremony/successor_combined.trust_verify.golden"))
		if got := ceremonyChecklistLines(last.stdout); !slices.Equal(got, golden) || len(golden) < 20 {
			t.Errorf("the verify's checklist lines differ from the combined golden's:\ngot:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(golden, "\n"))
		}
		if !strings.Contains(last.stdout, "\nsigned by previous root "+lab.fpA+"\n") {
			t.Errorf("the verify does not list lab A's signature %s", lab.fpA)
		}
		for _, k := range []string{"<new-root-1-fp>", "<new-root-2-fp>", "<new-root-3-fp>"} {
			if c.values[k] == "" || !strings.Contains(last.stdout, "\nsigned by new root "+c.values[k]+"\n") {
				t.Errorf("the verify does not list a signature by %s = %q", k, c.values[k])
			}
		}
	})

	t.Run("accumulation", func(t *testing.T) {
		var signed []ceremonySign
		for _, s := range c.signs {
			if !s.probe {
				signed = append(signed, s)
			}
		}
		if len(signed) != 4 || !c.signs[0].probe || c.signs[0].snap.bundleSigs != 0 || c.signs[0].snap.policySigs != 0 {
			t.Fatalf("%d signings, want 4 after a probe that signed nothing: %+v", len(signed), c.signs[0].snap)
		}
		base := c.signs[0].snap
		firstSummary := ceremonyChecklistLines(signed[0].run.stdout)
		for i, s := range signed {
			// Three offline signatures, then lab A's fourth in the stick's copy.
			if s.snap.sha != base.sha || s.snap.issuedAt != base.issuedAt || s.snap.installationID != base.installationID ||
				s.snap.bundleSigs != i+1 || s.snap.policySigs != i+1 {
				t.Errorf("after signing %d: bundle %s issued %s id %s with %d and %d signatures; want %s %s %s with %d each",
					i+1, s.snap.sha, s.snap.issuedAt, s.snap.installationID, s.snap.bundleSigs, s.snap.policySigs, base.sha, base.issuedAt, base.installationID, i+1)
			}
			if m := ceremonyBundleRe.FindStringSubmatch(s.run.stdout); m == nil || m[1] != base.sha {
				t.Errorf("signing %d printed Bundle SHA-256 %v, want %s", i+1, m, base.sha)
			}
			if !slices.Equal(ceremonyChecklistLines(s.run.stdout), firstSummary) {
				t.Errorf("signing %d shows other checklist lines than the first", i+1)
			}
		}
		if base.installationID != lab.env.InstallationID {
			t.Errorf("the successor's installation ID is %s, want the lab's %s", base.installationID, lab.env.InstallationID)
		}
	})

	t.Run("whitelist", func(t *testing.T) {
		if p := ceremonyWhitelistProblems(t, stick); len(p) != 0 {
			t.Errorf("the transfer stick does not hold exactly the whitelist: %q", p)
		}
		// The block's own listing shows the same names, and no private key.
		var listing, ages []string
		for _, r := range c.executed {
			switch r.line {
			case "find /media/transfer -type f":
				for _, l := range strings.Fields(r.stdout) {
					rel, err := filepath.Rel(dirs["offline"]["/media/transfer"], l)
					if err != nil {
						t.Fatal(err)
					}
					listing = append(listing, filepath.ToSlash(rel))
				}
			case "find /media/transfer -name '*.age'":
				ages = strings.Fields(r.stdout)
			}
		}
		slices.Sort(listing)
		if want := slices.Sorted(slices.Values(ceremonyWhitelist)); !slices.Equal(listing, want) {
			t.Errorf("find -type f listed %q, want %q", listing, want)
		}
		if len(ages) != 0 {
			t.Errorf("find -name '*.age' printed %q", ages)
		}
		// A planted .age file in a copy of the stick fails the same check.
		planted := filepath.Join(t.TempDir(), "stick")
		ceremonyCopyTree(t, stick, planted)
		if err := os.WriteFile(filepath.Join(planted, "root-1.age"), []byte("not a key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if p := ceremonyWhitelistProblems(t, planted); !slices.Contains(p, "private key file: root-1.age") {
			t.Errorf("a planted root-1.age was not refused: %q", p)
		}
	})

	t.Run("policy_hash", func(t *testing.T) {
		want := "policy sha256: " + policyHash
		for i, s := range c.signs {
			if !strings.Contains(s.run.stdout, "\n  "+want+"\n") {
				t.Errorf("sign command %d: the display lacks %q", i, want)
			}
		}
		if last := c.executed[len(c.executed)-1]; !strings.Contains(last.stdout, "\n  "+want+"\n") {
			t.Errorf("trust verify --prev: the display lacks %q", want)
		}
	})
}
