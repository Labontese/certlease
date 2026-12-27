//go:build e2e && e2ebreakglass && e2eceremony

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/apply"
	"github.com/Labontese/certlease/internal/agent/heartbeat"
	"github.com/Labontese/certlease/internal/signerclient"
	"github.com/Labontese/certlease/internal/trust"
)

// This file is the rehearsal of the owner's combined successor ceremony
// (03-15, R2a and R2b). It reads the two marker-delimited command blocks of
// docs/runbooks/root-ceremony.md at run time, never a copy of the command
// list, and executes every line of them on a chain shaped like the lab's:
// two software roots, "lab A" and "lab B", at threshold 1, a bundle 2 with
// policy 2 setting pop.hosts, installed on a scratch signer. The only lines
// it does not run are the closed owner-only list (ceremonyOwnerOnly), and the
// only changes it makes to the lines it runs are the five rewrites named
// below, each applied by one function. A line that is neither owner-only nor
// runnable under those rewrites fails the test; the fix goes into the
// runbook text, never into this file.
//
// The owner's first root sign runs as written, with no extra step and no
// --confirm: the test answers its confirmation prompt on stdin with the
// prefix of the bundle the command has just written. Rewrite 3 applies to the
// three later signings. The lab chain's own helper (ceremonyChainSign) is not
// the owner's text and uses a wrong confirmation to learn the prefix.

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

// ceremonyFindLines are the two listings of the offline block, the only find
// commands a block line may hold (a find can delete or execute).
var ceremonyFindLines = []string{"find /media/transfer -type f", "find /media/transfer -name '*.age'"}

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
//
// The arguments are closed too. The ceremony machine's keys are on the root
// and break-glass media, so nothing but the ceremony binary may write there:
// cp and mkdir write only below the work directory and the transfer stick,
// chmod makes the binary executable and nothing else, cat writes only
// roots.pub, and find is one of the block's two listings.
func ceremonySegmentOK(seg string) bool {
	f := strings.Fields(strings.ReplaceAll(seg, ">", " > "))
	if len(f) == 0 {
		return false
	}
	under := func(p string, dirs ...string) bool {
		for _, d := range dirs {
			if p == d || strings.HasPrefix(p, d+"/") {
				return true
			}
		}
		return false
	}
	const work, stick = "/tmp/certlease", "/media/transfer"
	switch f[0] {
	case "mkdir":
		if len(f) < 3 || f[1] != "-p" {
			return false
		}
		for _, p := range f[2:] {
			if !under(p, work, stick) {
				return false
			}
		}
		return true
	case "cp":
		if len(f) < 3 || strings.HasPrefix(f[1], "-") {
			return false
		}
		return under(f[len(f)-1], work, stick) // never a destination on the root or break-glass media
	case "cd":
		return len(f) == 2 && f[1] == work
	case "chmod":
		return seg == "chmod +x "+work+"/certlease"
	case "find":
		return slices.Contains(ceremonyFindLines, seg)
	case "sha256sum":
		return seg == "sha256sum -c SHA256SUMS" || (len(f) == 2 && under(f[1], work))
	case "cat":
		if len(f) < 4 || f[len(f)-2] != ">" || f[len(f)-1] != work+"/roots.pub" || slices.Contains(f[1:len(f)-2], ">") {
			return false
		}
		for _, p := range f[1 : len(f)-2] {
			if !under(p, work) {
				return false
			}
		}
		return true
	case "date":
		return seg == "date -u"
	case work + "/certlease":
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
	for _, tok := range strings.Fields(strings.ReplaceAll(bare, ">", " > ")) {
		if i := strings.Index(tok, "="); i >= 0 { // --flag=/path names a path too
			tok = tok[i+1:]
		}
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
		if !ceremonySegmentOK(strings.TrimSpace(seg)) {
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
	block          string // "offline" or "networked" for a block line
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
	return ceremonyExecAnswer(t, dir, pass, "", nil, name, args...)
}

// ceremonyExecAnswer is ceremonyExec for a command that asks a question on
// stderr: when answer is not nil it waits for prompt to appear on stderr,
// then writes answer() and a newline to the command's stdin, as the owner
// types at the prompt.
func ceremonyExecAnswer(t *testing.T, dir, pass, prompt string, answer func() string, name string, args ...string) ceremonyRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the binary under test and the runbook's own lines
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "LC_ALL=C"}
	var stdout, stderr syncBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var stdin io.WriteCloser
	if answer != nil {
		var err error
		if stdin, err = cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
	}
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
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s %v: %v", filepath.Base(name), args, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	exited := false
	for answer != nil && !strings.Contains(stderr.String(), prompt) && !exited {
		select {
		case waitErr, exited = <-done: // a value was received: the command ended
		case <-time.After(10 * time.Millisecond):
		}
	}
	if answer != nil && !exited {
		if _, err := io.WriteString(stdin, answer()+"\n"); err != nil {
			t.Fatal(err)
		}
		_ = stdin.Close()
	}
	if !exited {
		waitErr = <-done
	}
	code := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) {
			t.Fatalf("%s %v: %v", filepath.Base(name), args, waitErr)
		}
		code = ee.ExitCode()
	}
	return ceremonyRun{ran: name + " " + strings.Join(args, " "), code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// ---- the lab-shaped chain ----

// ceremonyLab is the lab's chain on a scratch signer: genesis bundle 1 with
// lab A and lab B (software, age) at threshold 1, an RP and an installation
// ID, bundle 2 with policy 2 setting pop.hosts, installed on a signer that is
// not serving. env holds what a test needs of the signer: the two agent hosts
// and the certificate issued under bundle 2 are made from env after
// newCeremonyLab returns.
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
	if probe.code != 1 || !strings.Contains(probe.stdout+probe.stderr, "does not match the bundle hash prefix") {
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

// ceremonySign is one root sign of a block, with the state it left.
type ceremonySign struct {
	block string // "offline" or "networked"
	run   ceremonyRun
	snap  ceremonySnap
}

// ceremony is the rehearsal's state across both blocks.
type ceremony struct {
	t      *testing.T
	values map[string]string // the fields' values, and the fingerprints the blocks print
	prefix string            // the first 8 hex digits of the successor's SHA-256
	bgFP   string            // the break-glass key's fingerprint, from breakglass init
	// keys holds the SHA-256 of each key file on the root and break-glass
	// media right after the init line that made it.
	keys map[string]string
	// executed and skipped are the block lines, in order, with their results.
	executed []ceremonyRun
	skipped  []string
	signs    []ceremonySign
}

// ran returns the first executed line of block that is exactly line.
func (c *ceremony) ran(block, line string) (ceremonyRun, bool) {
	for _, r := range c.executed {
		if r.block == block && r.line == line {
			return r, true
		}
	}
	return ceremonyRun{}, false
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
			c.exec(line, ran, pass, machine, block, nil)
			continue
		}
		outDir := ceremonyOutDir(ran)
		var run ceremonyRun
		if c.prefix == "" {
			// The first signing has no bundle yet, and the owner does not know
			// its hash until the summary shows it. The line runs as written,
			// without --confirm: the test waits for the confirmation prompt
			// on stderr, reads the prefix of the bundle the command has just
			// written, and types it, as the owner does. Rewrite 3 applies to
			// the later signings.
			run = c.exec(line, ran, pass, machine, block, func() string {
				bundle, err := os.ReadFile(filepath.Join(outDir, "bundle.json")) //nolint:gosec // test file
				if err != nil {
					t.Fatalf("%s block line %d: no bundle.json at the confirmation prompt: %v", block, i+1, err)
				}
				c.prefix = trust.SHA256Hex(bundle)[:8]
				return c.prefix
			})
			if m := ceremonyBundleRe.FindStringSubmatch(run.stdout); m == nil || m[1][:8] != c.prefix {
				t.Fatalf("%s block line %d: the printed Bundle SHA-256 %v is not the prefix %s typed at the prompt", block, i+1, m, c.prefix)
			}
		} else {
			run = c.exec(line, rewriteConfirm(ran, c.prefix), pass, machine, block, nil)
		}
		c.signs = append(c.signs, ceremonySign{block: block, run: run, snap: ceremonySnapshot(t, outDir)})
	}
}

// exec runs one command line with bash and records it; a command that exits
// non-zero fails the test. A non-nil answer is typed at the command's
// confirmation prompt.
func (c *ceremony) exec(line, ran, pass, machine, block string, answer func() string) ceremonyRun {
	t := c.t
	t.Helper()
	run := ceremonyExecAnswer(t, machine, pass, "Type the first 8 hex digits", answer, "bash", "-c", ran)
	run.block, run.line, run.ran = block, line, ran
	if run.code != 0 {
		t.Fatalf("%s block line %q exited %d:\n%s%s", block, line, run.code, run.stdout, run.stderr)
	}
	c.executed = append(c.executed, run)
	var key string
	switch {
	case strings.Contains(line, "certlease root init "):
		key = ceremonyKeyArg(ran)
		if m := ceremonyRootKeyRe.FindStringSubmatch(ran); m != nil {
			c.values["<new-root-"+m[1]+"-fp>"] = strings.TrimSpace(run.stdout)
		}
	case strings.Contains(line, "certlease breakglass init "):
		key = filepath.Join(ceremonyKeyArg(ran), "breakglass.age")
		c.bgFP = strings.TrimSpace(run.stdout)
	}
	if key != "" {
		data, err := os.ReadFile(key) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		c.keys[key] = trust.SHA256Hex(data)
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
		"certlease":        {bin, 0o644}, // as a stick mounted without exec bits: the block's chmod +x has to make it run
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

// ceremonyContentProblems checks what the files on the stick are, not only
// their names: each root-N.age.pub is the public key of new root N,
// breakglass.pub is the break-glass key, roots.pub holds exactly the three
// new roots, no file but the ceremony binary holds the age header of an
// encrypted key, and successor/ is byte for byte the work directory's.
func ceremonyContentProblems(t *testing.T, stick, work string, rootFPs []string, bgFP string) []string {
	t.Helper()
	var problems []string
	fp := func(data []byte) string {
		pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			return "unparsable: " + err.Error()
		}
		return ssh.FingerprintSHA256(pub)
	}
	read := func(dir, name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) //nolint:gosec // test file
		if err != nil {
			problems = append(problems, "unreadable: "+name)
		}
		return data
	}
	for i, want := range rootFPs {
		name := fmt.Sprintf("root-%d.age.pub", i+1)
		if got := fp(read(stick, name)); got != want {
			problems = append(problems, fmt.Sprintf("%s is %s, want new root %d %s", name, got, i+1, want))
		}
	}
	if got := fp(read(stick, "breakglass.pub")); got != bgFP {
		problems = append(problems, fmt.Sprintf("breakglass.pub is %s, want the break-glass key %s", got, bgFP))
	}
	var roots []string
	for _, l := range strings.Split(string(read(stick, "roots.pub")), "\n") {
		if strings.TrimSpace(l) != "" {
			roots = append(roots, fp([]byte(l)))
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(roots)), slices.Sorted(slices.Values(rootFPs))) {
		problems = append(problems, fmt.Sprintf("roots.pub holds %v, want exactly %v", roots, rootFPs))
	}
	err := filepath.WalkDir(stick, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(stick, p)
		if err != nil {
			return err
		}
		if rel != "certlease" && bytes.Contains(read(stick, rel), []byte("age-encryption.org/")) {
			problems = append(problems, "holds an age header: "+filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"bundle.json", "bundle.json.sigs", "policy.json", "policy.json.sigs"} {
		if !bytes.Equal(read(stick, "successor/"+n), read(work, "successor/"+n)) {
			problems = append(problems, "successor/"+n+" differs from the work directory's")
		}
	}
	return problems
}

// ceremonyAudit is the part of audit verify --json the rehearsal reads.
type ceremonyAudit struct {
	OK             bool              `json:"ok"`
	Bundle         uint64            `json:"bundle_version"`
	Policy         uint64            `json:"policy_version"`
	Anchor         uint64            `json:"anchor_bundle_version"`
	InstallationID string            `json:"installation_id"`
	Kinds          map[string]uint64 `json:"kinds"`
}

// ceremonyAuditVerify runs certlease audit verify --json on export, pinned to
// pins at threshold and bound to installationID, and returns its exit code and
// output; the result is the zero value when the output is not JSON.
func ceremonyAuditVerify(t *testing.T, pins []string, threshold int, installationID, export string) (int, ceremonyAudit, string) {
	t.Helper()
	args := []string{"audit", "verify", "--json", "--threshold", strconv.Itoa(threshold), "--installation-id", installationID}
	for _, p := range pins {
		args = append(args, "--pin", p)
	}
	code, out := runCertlease(t, append(args, export)...)
	var res ceremonyAudit
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		res = ceremonyAudit{}
	}
	return code, res, out
}

// ceremonyBundle parses the bundle.json in dir.
func ceremonyBundle(t *testing.T, dir string) (*trust.Bundle, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b, err := trust.ParseBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	return b, data
}

// ceremonyKeyFP is the fingerprint of the key a bundle line names.
func ceremonyKeyFP(t *testing.T, key string) string {
	t.Helper()
	pub, err := trust.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

// TestSuccessorCeremonyRehearsal (03-15, R2a and R2b) rehearses the owner's
// combined successor ceremony: lab A and lab B at threshold 1 are replaced by
// three new software roots at threshold 2, a break-glass key is added,
// pop.machines and a 24 h timelock are set, all in one bundle 3. It reads
// both command blocks of docs/runbooks/root-ceremony.md and executes every
// line of them except the closed owner-only list, which it pins verbatim and
// does not run (UNVERIFIED until the owner's run), through the networked
// trust verify (R2a).
//
// R2b carries bundle 3 on. Two hosts, driven by certlease-agent from signed
// state as TestBreakglassMatch drives its two, apply bundle 2 before the
// blocks run: host A is the host whose agent serves the runner as its
// emergency account, host B maps the runner to a role and runs its agent with
// no --breakglass-account, as the lab does, so it serves the default account
// certlease-breakglass, which does not exist on it yet (the lab's order: the
// account comes after the install). Two hosts, because a host
// cannot serve one account both ways: bundle 3's Match block gives the runner
// the break-glass CA alone, so a user certificate logs in only where the
// runner is a mapped account. After the networked verify, each in its own
// subtest and each reading what the step really did:
//   - install_and_audit: the offline stick's three-signature successor is
//     refused, the networked copy with lab A's fourth signature installs
//     without --pin, and audit verify under the three new pins, threshold 2
//     and the installation ID reports bundle 3, policy 3 and anchor 3;
//   - agent_takes_bundle: both hosts take bundle 3 and policy 3 (the hashes
//     the ceremony compared), host A reports the break-glass account usable,
//     host B withholds the block until the account exists and then writes it;
//   - login_across_change: the user certificate issued under bundle 2 and
//     one issued under bundle 3 both log in on host B;
//   - breakglass_login: a certificate signed with the ceremony's break-glass
//     key logs in as the runner on host A, and a user certificate and a
//     certificate of another break-glass key do not.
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

	c := &ceremony{t: t, keys: map[string]string{}, values: map[string]string{"<prev-sha256>": lab.v2SHA, "<current-root-key>": lab.labA}}

	// The lab's two hosts under bundle 2 (R2b), before the blocks run: the
	// directory (host A maps krmanaged, host B maps the runner), a user
	// certificate issued under bundle 2, the signed state in each spool, and
	// each host's first apply. The signer serves until the install, which
	// stops it.
	runner := currentUser(t)
	uid, gid := os.Getuid(), os.Getgid()
	akDir := filepath.Join(t.TempDir(), "authorized_keys")
	hostA := bgAgentHost(t, lab.env, akDir, bgAccount{runner, uid, gid})
	if err := os.WriteFile(filepath.Join(hostA.root, "etc", "shadow"), []byte(runner+":$6$e2e$fixture:20000:0:99999:7:::\n"), 0o640); err != nil { //nolint:gosec // G306: shadow's packaged mode, read by the unprivileged test agent
		t.Fatal(err)
	}
	hostB := bgAgentHost(t, lab.env, akDir, bgAccount{runner, uid, gid}) // no certlease-breakglass yet
	for _, h := range []*agentHost{hostA, hostB} {
		// An enrolled host has an outbox, and writes its status.json there after
		// every apply; a host applied by hand writes none.
		outbox := filepath.Join(h.state, "outbox")
		if err := os.Mkdir(outbox, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outbox, 0o750); err != nil { //nolint:gosec // the outbox's mode, whatever the umask
			t.Fatal(err)
		}
	}
	stopSigner := serveStoppable(t, lab.env)
	installAgentDirectory(t, lab.env, bgDirectory(t, lab.env, hostA, hostB, runner))
	preCert := issueAgentCert(t, lab.env, "pre-install", "role:ops")
	hostA.refreshSpool(t)
	hostB.refreshSpool(t)
	firstA, firstB := bgStart(t, hostA, runner), hostB.start(t) // host B runs the agent as the lab does, with no --breakglass-account
	for who, run := range map[string]*agentRun{"host A": firstA, "host B": firstB} {
		if code, r, stderr := run.finish(t); code != 0 || r.BundleVersion != 2 || r.SelfTest != "pass" || r.BreakglassWithheld != "" {
			t.Fatalf("%s's first apply under bundle 2: exit %d, report %+v\nstderr:\n%s", who, code, r, stderr)
		}
	}
	nextSrc := 1
	src := func() string { // every ssh run has its own loopback source, which OpenSSH 10.x's PerSourcePenalties never touch
		nextSrc++
		if nextSrc > 254 {
			t.Fatal("out of loopback sources")
		}
		return "127.0.0." + strconv.Itoa(nextSrc)
	}
	identity := func(c agentCert) []string { return []string{"-i", c.key, "-o", "CertificateFile=" + c.cert} }
	userCAFP := fingerprint(t, lab.env.UserCAPub)
	preInfo := parseCertInfo(t, sshKeygen(t, "-L", "-f", preCert.cert))
	if !t.Run("baseline_bundle_2", func(t *testing.T) {
		for who, h := range map[string]*agentHost{"host A": hostA, "host B": hostB} {
			s := h.outboxStatus(t)
			if s == nil || s.Bundle.Version != 2 || s.Bundle.SHA256 != lab.v2SHA || s.Policy.Version != 2 || s.Breakglass != nil ||
				s.LastApply == nil || s.LastApply.Result != heartbeat.ResultOK {
				t.Errorf("%s's status under bundle 2 = %+v, want bundle 2 (%s), policy 2, no break-glass state, a successful apply", who, s, lab.v2SHA)
			}
		}
		if code, line, out := bgCheck(t, hostA, runner); code != 0 || line != "break-glass: -" {
			t.Errorf("check on host A under bundle 2 (exit %d): %q, want no break-glass line\n%s", code, line, out)
		}
		if !strings.Contains(preInfo.keyID, "/pol=2/") || preInfo.signingCAFP != userCAFP {
			t.Errorf("the certificate issued under bundle 2 has key ID %q signed by %s, want pol=2 and the user CA %s", preInfo.keyID, preInfo.signingCAFP, userCAFP)
		}
		if r := bgSSH(t, bgView(hostB), src(), runner, identity(preCert)...); r.outcome() != "accepted" {
			t.Errorf("the certificate issued under bundle 2 on host B: %s, want accepted\n%s", r.outcome(), r.out)
		}
	}) {
		t.FailNow()
	}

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
	binary, err := os.ReadFile(certleaseBin) //nolint:gosec // the binary under test
	if err != nil {
		t.Fatal(err)
	}
	// binaryChecks asserts the owner's paper checks of a machine ran and
	// printed what the stick's binary gives: sha256sum -c, and the binary's
	// SHA-256 to compare with paper.
	binaryChecks := func(t *testing.T, block string) {
		t.Helper()
		work := dirs[block]["/tmp/certlease"]
		if r, ok := c.ran(block, "cd /tmp/certlease && sha256sum -c SHA256SUMS"); !ok || !strings.Contains(r.stdout, "certlease: OK") {
			t.Errorf("%s block: no executed sha256sum -c printed certlease: OK (%v)", block, ok)
		}
		if r, ok := c.ran(block, "sha256sum /tmp/certlease/certlease"); !ok || strings.TrimSpace(r.stdout) != trust.SHA256Hex(binary)+"  "+work+"/certlease" {
			t.Errorf("%s block: the printed binary hash is %q, want %s  %s/certlease (%v)", block, r.stdout, trust.SHA256Hex(binary), work, ok)
		}
	}
	t.Run("offline_block", func(t *testing.T) {
		binaryChecks(t, "offline")
		if r, ok := c.ran("offline", "/tmp/certlease/certlease version"); !ok || strings.TrimSpace(r.stdout) == "" {
			t.Errorf("the offline block did not run certlease version and print its version (%v)", ok)
		}
		// The new keys are on their media, as init wrote them, to the last line.
		if len(c.keys) != 4 {
			t.Errorf("recorded %d key files, want the three roots and the break-glass key", len(c.keys))
		}
		for path, sum := range c.keys {
			data, err := os.ReadFile(path) //nolint:gosec // test file
			if err != nil {
				t.Errorf("key file %s is gone at the end of the offline block: %v", path, err)
				continue
			}
			if info, err := os.Stat(path); err != nil || trust.SHA256Hex(data) != sum || info.Mode().Perm() != 0o600 {
				t.Errorf("key file %s changed after its init line, or is not mode 0600 (%v)", path, err)
			}
		}
		if len(offlineSigns) != 3 {
			t.Fatalf("the offline block ran %d root sign commands, want 3", len(offlineSigns))
		}
		first := offlineSigns[0].run.stdout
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
	})

	// The copy of the transfer stick that the networked workstation uses.
	ceremonyCopyTree(t, stick, dirs["networked"]["/media/transfer"])
	c.walk("networked", networked, dirs["networked"], machines["networked"])
	t.Run("networked_block", func(t *testing.T) {
		binaryChecks(t, "networked")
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
		signed := c.signs
		if len(signed) != 4 {
			t.Fatalf("%d signings, want 4 (three offline, then lab A's)", len(signed))
		}
		base := signed[0].snap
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
		work := dirs["offline"]["/tmp/certlease"]
		rootFPs := []string{c.values["<new-root-1-fp>"], c.values["<new-root-2-fp>"], c.values["<new-root-3-fp>"]}
		problems := func(dir string) []string {
			return append(ceremonyWhitelistProblems(t, dir), ceremonyContentProblems(t, dir, work, rootFPs, c.bgFP)...)
		}
		if p := problems(stick); len(p) != 0 {
			t.Errorf("the transfer stick does not hold exactly the whitelist, or what it holds is not what the ceremony made: %q", p)
		}
		// The block's own listings were run, show the same names, and no private key.
		var listing []string
		files, ok := c.ran("offline", ceremonyFindLines[0])
		if !ok {
			t.Errorf("the offline block did not run %q", ceremonyFindLines[0])
		}
		for _, l := range strings.Fields(files.stdout) {
			rel, err := filepath.Rel(stick, l)
			if err != nil {
				t.Fatal(err)
			}
			listing = append(listing, filepath.ToSlash(rel))
		}
		slices.Sort(listing)
		if want := slices.Sorted(slices.Values(ceremonyWhitelist)); !slices.Equal(listing, want) {
			t.Errorf("find -type f listed %q, want %q", listing, want)
		}
		if ages, ok := c.ran("offline", ceremonyFindLines[1]); !ok || strings.TrimSpace(ages.stdout) != "" {
			t.Errorf("find -name '*.age' was not run (%v) or printed %q", ok, ages.stdout)
		}
		// A planted .age file, an age file under a .pub name and a changed
		// successor file, in copies of the stick, fail the same checks.
		plant := func(name string, data []byte) []string {
			planted := filepath.Join(t.TempDir(), "stick")
			ceremonyCopyTree(t, stick, planted)
			if err := os.WriteFile(filepath.Join(planted, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
			return problems(planted)
		}
		if p := plant("root-1.age", []byte("not a key")); !slices.Contains(p, "private key file: root-1.age") {
			t.Errorf("a planted root-1.age was not refused: %q", p)
		}
		if p := plant("root-1.age.pub", []byte("age-encryption.org/v1\n")); len(p) == 0 {
			t.Errorf("an age file under the name root-1.age.pub was not refused")
		}
		if p := plant("successor/bundle.json", []byte("{}")); len(p) == 0 {
			t.Errorf("a successor/bundle.json that differs from the work directory's was not refused")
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

	// ---- R2b: bundle 3 installed, audited, applied and logged in under ----

	// The install uses the networked copy, the one with lab A's signature, as
	// the runbook says; the offline stick's copy has three signatures.
	succDir := filepath.Join(dirs["networked"]["/media/transfer"], "successor")
	offlineSuccDir := filepath.Join(stick, "successor")
	newRootFPs := []string{c.values["<new-root-1-fp>"], c.values["<new-root-2-fp>"], c.values["<new-root-3-fp>"]}
	v3SHA := c.signs[len(c.signs)-1].snap.sha
	// The steps of R2b run here, in order, and each leaf below reads what its
	// step did (TestBreakglassMatch's way): a break in one step fails its own
	// leaf, and the steps after it still run on what that step left.
	// install_and_audit: stop, install-bundle without --pin, start. "Never
	// install the earlier ones, which lack the lab root's signature": the
	// offline stick's copy is tried first.
	installBundle := func(dir string) (int, string) {
		return lab.env.signerCmd(t, "install-bundle", "--state-dir", lab.env.StateDir,
			"--bundle", filepath.Join(dir, "bundle.json"), "--policy", filepath.Join(dir, "policy.json"))
	}
	stopSigner()
	refusedCode, refusedOut := installBundle(offlineSuccDir)
	installCode, installOut := installBundle(succDir)
	stopSigner = serveStoppable(t, lab.env)
	b2, _ := ceremonyBundle(t, lab.bundle2Dir)
	b3, b3Data := ceremonyBundle(t, succDir)
	signerSt, signerStErr := signerclient.Status(context.Background(), lab.env.Socket)
	export := lab.env.exportLog(t)
	id := lab.env.InstallationID
	newCode, newRes, newOut := ceremonyAuditVerify(t, newRootFPs, 2, id, export)
	oldCode, oldRes, oldOut := ceremonyAuditVerify(t, []string{lab.fpA, lab.fpB}, 1, id, export)
	lowCode, _, lowOut := ceremonyAuditVerify(t, newRootFPs, 1, id, export)

	// A certificate issued by the signer under bundle 3, and the signed state
	// of bundle 3 in each host's spool.
	postCert := issueAgentCert(t, lab.env, "post-install", "role:ops")
	postInfo := parseCertInfo(t, sshKeygen(t, "-L", "-f", postCert.cert))
	hostA.refreshSpool(t)
	hostB.refreshSpool(t)
	stopSigner() // the agents read their spools, never the signer

	t.Run("install_and_audit", func(t *testing.T) {
		if refusedCode == 0 || !strings.Contains(refusedOut, "threshold not met") || !strings.Contains(refusedOut, "previous roots") {
			t.Errorf("install-bundle of the offline stick's three-signature successor exited %d, want the previous roots' threshold refusal:\n%s", refusedCode, refusedOut)
		}
		if installCode != 0 || !strings.Contains(installOut, "installed bundle version 3") {
			t.Errorf("install-bundle of the networked successor, without --pin, exited %d:\n%s", installCode, installOut)
		}
		// What C2 checks on the signer VM: the bundle that went in is the one
		// the ceremony signed, with the three new roots at threshold 2, the
		// break-glass key, and the CA, ops and log keys and the installation ID
		// of bundle 2 unchanged.
		var rootFPs []string
		for _, k := range b3.Root.Keys {
			rootFPs = append(rootFPs, ceremonyKeyFP(t, k.Key))
		}
		if trust.SHA256Hex(b3Data) != v3SHA || b3.Version != 3 || b3.Root.Threshold != 2 ||
			!slices.Equal(slices.Sorted(slices.Values(rootFPs)), slices.Sorted(slices.Values(newRootFPs))) {
			t.Errorf("bundle 3: sha256 %s version %d threshold %d roots %v, want %s version 3 threshold 2 roots %v",
				trust.SHA256Hex(b3Data), b3.Version, b3.Root.Threshold, rootFPs, v3SHA, newRootFPs)
		}
		if b3.Breakglass == nil || ceremonyKeyFP(t, b3.Breakglass.Key) != c.bgFP || b3.Breakglass.Custody != "software" {
			t.Errorf("bundle 3's break-glass key = %+v, want the ceremony's key %s (software)", b3.Breakglass, c.bgFP)
		}
		if !slices.Equal(b3.CAs, b2.CAs) || b3.OpsKey != b2.OpsKey || b3.Log != b2.Log || b3.InstallationID != b2.InstallationID || b2.InstallationID != id {
			t.Errorf("bundle 3's CA, ops and log keys or installation ID differ from bundle 2's:\n%+v\n%+v", b3, b2)
		}
		// The signer itself serves the bundle and the policy the owner compared.
		if signerStErr != nil || signerSt.BundleVersion != 3 || trust.SHA256Hex(signerSt.Bundle) != v3SHA || trust.SHA256Hex(signerSt.Policy) != policyHash {
			t.Errorf("the signer's status (%v) is bundle %v, want bundle 3 (%s) and the prepared policy %s", signerStErr, signerSt, v3SHA, policyHash)
		}
		// The log verifies under the three new pins alone, at threshold 2 and
		// bound to the installation, anchored on bundle 3.
		if newCode != 0 || !newRes.OK || newRes.Bundle != 3 || newRes.Policy != 3 || newRes.Anchor != 3 || newRes.InstallationID != id || newRes.Kinds["bundle_install"] != 3 {
			t.Errorf("audit verify under the three new pins at threshold 2 exited %d: %+v, want ok, bundle 3, policy 3, anchor 3, installation %s and three bundle_install entries:\n%s", newCode, newRes, id, newOut)
		}
		// The pins decide the anchor (the lab roots are the root set of bundle 1
		// and of bundle 2), and the threshold is bundle 3's own.
		if oldCode != 0 || !oldRes.OK || oldRes.Anchor != 1 || oldRes.Bundle != 3 {
			t.Errorf("audit verify under lab A and lab B at threshold 1 exited %d: %+v, want ok, bundle 3 and anchor 1:\n%s", oldCode, oldRes, oldOut)
		}
		if lowCode == 0 {
			t.Errorf("audit verify under the three new pins at threshold 1 passed, want a refusal:\n%s", lowOut)
		}
	})

	// agent_takes_bundle: both hosts apply bundle 3. The emergency account does
	// not exist on host B yet, so its agent withholds the block (the lab's
	// order: the account comes after the install); C4's step creates it, and
	// the agent writes the block at its next run.
	runA, runB := bgStart(t, hostA, runner), hostB.start(t)
	codeA, repA, errA := runA.finish(t)
	codeB, repB, errB := runB.finish(t)
	statusA, statusB := hostA.outboxStatus(t), hostB.outboxStatus(t)
	checkCodeA, checkA, checkOutA := bgCheck(t, hostA, runner)
	checkCodeB, checkB, checkOutB := bgCheck(t, hostB, "") // C3's check: the default account, which does not exist yet
	dropA, dropAErr := bgRead(apply.Layout{Root: hostA.root}.DropIn())
	dropB, dropBErr := bgRead(apply.Layout{Root: hostB.root}.DropIn())
	passwd := fmt.Sprintf("%s:x:%d:%d::/nonexistent:/bin/bash\n%s:x:%d:%d::/nonexistent:/bin/bash\n", runner, uid, gid, bgOther, bgOtherUID, bgOtherUID)
	if err := os.WriteFile(filepath.Join(hostB.root, "etc", "passwd"), []byte(passwd), 0o644); err != nil { //nolint:gosec // passwd's packaged mode
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostB.root, "etc", "shadow"), []byte(bgOther+":$6$e2e$fixture:20000:0:99999:7:::\n"), 0o640); err != nil { //nolint:gosec // G306: shadow's packaged mode, read by the unprivileged test agent
		t.Fatal(err)
	}
	codeB2, repB2, errB2 := hostB.start(t).finish(t)
	statusB2 := hostB.outboxStatus(t)
	checkCodeB2, checkB2, checkOutB2 := bgCheck(t, hostB, "") // C4's check, as the runbook greps it
	dropB2, dropB2Err := bgRead(apply.Layout{Root: hostB.root}.DropIn())

	t.Run("agent_takes_bundle", func(t *testing.T) {
		takes := func(who string, s *heartbeat.Status, want string) {
			t.Helper()
			if s == nil || s.Bundle.Version != 3 || s.Bundle.SHA256 != v3SHA || s.Policy.Version != 3 || s.Policy.SHA256 != policyHash ||
				s.LastApply == nil || s.LastApply.Result != heartbeat.ResultOK || s.Breakglass == nil || heartbeat.BreakglassText(s.Breakglass) != want {
				t.Errorf("%s's status = %+v, want bundle 3 (%s), policy 3 (%s), a successful apply and break-glass %q", who, s, v3SHA, policyHash, want)
			}
		}
		hasBlock := func(who string, drop []byte, err error, account string) bool {
			t.Helper()
			if err != nil {
				t.Errorf("%s's drop-in: %v", who, err)
			}
			return strings.Contains(string(drop), "Match User "+account+"\n")
		}
		if codeA != 0 || repA.BundleVersion != 3 || repA.SelfTest != "pass" || repA.BreakglassWithheld != "" {
			t.Errorf("host A's apply of bundle 3: exit %d, report %+v\nstderr:\n%s", codeA, repA, errA)
		}
		takes("host A", statusA, "usable, account "+runner)
		if want := "break-glass: usable, account " + runner; checkCodeA != 0 || checkA != want {
			t.Errorf("check on host A (exit %d): %q, want %q\n%s", checkCodeA, checkA, want, checkOutA)
		}
		if !hasBlock("host A", dropA, dropAErr, runner) {
			t.Errorf("host A's drop-in lacks the Match block for %s:\n%s", runner, dropA)
		}
		if codeB != 0 || repB.BundleVersion != 3 || repB.SelfTest != "pass" || repB.BreakglassWithheld != "breakglass_account_missing" {
			t.Errorf("host B's apply of bundle 3: exit %d, report %+v, want breakglass_account_missing withheld\nstderr:\n%s", codeB, repB, errB)
		}
		takes("host B (account missing)", statusB, "NOT USABLE (breakglass_account_missing), account "+bgOther)
		if statusB == nil || statusB.Breakglass == nil || statusB.Breakglass.State != heartbeat.BreakglassConfigured {
			t.Errorf("host B's break-glass state = %+v, want %q while %s is missing", statusB, heartbeat.BreakglassConfigured, bgOther)
		}
		if want := "break-glass: configured: NOT USABLE (breakglass_account_missing), account " + bgOther; checkCodeB != 0 || checkB != want {
			t.Errorf("check on host B, run with no --breakglass-account (exit %d): %q, want %q\n%s", checkCodeB, checkB, want, checkOutB)
		}
		if strings.Contains(string(dropB), "Match User ") {
			t.Errorf("host B's drop-in holds a Match block while %s is missing (%v):\n%s", bgOther, dropBErr, dropB)
		}
		if codeB2 != 0 || repB2.SelfTest != "pass" || repB2.BreakglassWithheld != "" {
			t.Errorf("host B's apply after the account exists: exit %d, report %+v\nstderr:\n%s", codeB2, repB2, errB2)
		}
		takes("host B (account created)", statusB2, "usable, account "+bgOther)
		if want := "break-glass: usable, account " + bgOther; checkCodeB2 != 0 || checkB2 != want {
			t.Errorf("check on host B after the account exists, run with no --breakglass-account (exit %d): %q, want %q\n%s", checkCodeB2, checkB2, want, checkOutB2)
		}
		if !hasBlock("host B", dropB2, dropB2Err, bgOther) {
			t.Errorf("host B's drop-in lacks the Match block for %s after the account exists:\n%s", bgOther, dropB2)
		}
	})

	// login_across_change: on host B, where the runner is a mapped account.
	va, vb := bgView(hostA), bgView(hostB)
	logBefore := hostB.sshd.log.String() // the baseline's own login of preCert is in here; the proof is what follows
	preLogin := bgSSH(t, vb, src(), runner, identity(preCert)...)
	postLogin := bgSSH(t, vb, src(), runner, identity(postCert)...)

	t.Run("login_across_change", func(t *testing.T) {
		// The logins are across the change only if host B took bundle 3 first.
		if statusB2 == nil || statusB2.Bundle.Version != 3 || statusB2.Bundle.SHA256 != v3SHA {
			t.Errorf("host B's status = %+v, want bundle 3 (%s): these logins are not across the change", statusB2, v3SHA)
		}
		for _, tc := range []struct {
			what  string
			cert  agentCert
			info  certInfo
			login bgTry
			pol   string
		}{
			{"issued under bundle 2, before the install", preCert, preInfo, preLogin, "/pol=2/"},
			{"issued under bundle 3, after it", postCert, postInfo, postLogin, "/pol=3/"},
		} {
			if !strings.Contains(tc.info.keyID, tc.pol) || tc.info.signingCAFP != userCAFP {
				t.Errorf("the certificate %s has key ID %q signed by %s, want %s and the unchanged user CA %s", tc.what, tc.info.keyID, tc.info.signingCAFP, tc.pol, userCAFP)
			}
			if tc.login.outcome() != "accepted" {
				t.Errorf("the certificate %s on host B: %s, want accepted\nssh:\n%s\nsshd log:\n%s", tc.what, tc.login.outcome(), tc.login.out, hostB.sshd.log.String())
			} else if want, after := fmt.Sprintf("Accepted certificate ID %q", tc.info.keyID), strings.TrimPrefix(hostB.sshd.log.String(), logBefore); !strings.Contains(after, want) {
				t.Errorf("the sshd log of host B has no new %s line after the install:\n%s", want, after)
			}
		}
	})

	// breakglass_login: a certificate signed with the key the ceremony made,
	// from the offline machine's break-glass stick, as break-glass.md has the
	// owner issue one, logs in as the account host A's agent serves.
	bundle3 := filepath.Join(succDir, "bundle.json")
	bgStick := dirs["offline"]["/media/bg"]
	bgUserKey := newUserKey(t, "e2e-ceremony-breakglass")
	bgCertFile := bgUserKey + "-cert.pub"
	signed := ceremonyExec(t, machines["offline"], ceremonyPassphrase(bgStick), certleaseBin, "breakglass", "sign",
		"--bundle", bundle3, "--pub", bgUserKey+".pub", "--operator", "e2e-operator", "--ttl", "30m", "--out", bgCertFile,
		"--key", filepath.Join(bgStick, "breakglass.age"), "--passphrase-fd", "3")
	bgID, bgCA := "", ""
	if signed.code == 0 {
		for _, l := range strings.Split(signed.stdout, "\n") {
			if v, ok := strings.CutPrefix(l, "key id: "); ok {
				bgID = v
			}
		}
		bgCA = parseCertInfo(t, sshKeygen(t, "-L", "-f", bgCertFile)).signingCAFP
	}
	bgIdentity := []string{"-i", bgUserKey, "-o", "CertificateFile=" + bgCertFile}
	bgOnA := bgSSH(t, va, src(), runner, bgIdentity...)
	bgOnB := bgSSH(t, vb, src(), runner, bgIdentity...)
	userOnA := bgSSH(t, va, src(), runner, identity(postCert)...)
	// The user CA's own key signs a certificate for role:ops and the break-glass
	// principal (TestBreakglassMatch's control): host A's block must trust the
	// bundle's break-glass key and not the user CA.
	userBGOnA := bgSSH(t, va, src(), runner, bgUserCert(t, lab.env.RoleKeyFiles["user"], "e2e-ceremony-user-bg", "role:ops,"+bgPrincipal)...)
	// Another break-glass key: the CLI refuses to sign with it against bundle 3.
	// A certificate of a fresh CA, which nothing trusts (ssh-keygen -s), is
	// refused by host A's sshd too.
	otherDir := filepath.Join(t.TempDir(), "other-breakglass")
	if code, out := certleaseWithPassphrase(t, "", "breakglass", "init", "--out-dir", otherDir, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("breakglass init of the other key exited %d:\n%s", code, out)
	}
	otherPub := newUserKey(t, "e2e-other-breakglass-pub")
	otherSignCode, otherSignOut := certleaseWithPassphrase(t, "", "breakglass", "sign", "--bundle", bundle3, "--pub", otherPub+".pub", "--operator", "e2e-operator",
		"--ttl", "30m", "--out", otherPub+"-cert.pub", "--key", filepath.Join(otherDir, "breakglass.age"), "--passphrase-fd", "3")
	otherOnA := bgSSH(t, va, src(), runner, bgUserCert(t, newUserKey(t, "e2e-other-breakglass-ca"), "e2e-other-breakglass", bgPrincipal)...)

	t.Run("breakglass_login", func(t *testing.T) {
		if signed.code != 0 || !strings.HasPrefix(bgID, "kbg1") || bgCA != c.bgFP {
			t.Fatalf("breakglass sign with the ceremony's key exited %d with key ID %q signed by %q, want a kbg1 key ID signed by the ceremony's key %s:\n%s%s",
				signed.code, bgID, bgCA, c.bgFP, signed.stdout, signed.stderr)
		}
		if bgOnA.outcome() != "accepted" {
			t.Errorf("the break-glass certificate as %s on host A: %s, want accepted\nssh:\n%s\nsshd log:\n%s", runner, bgOnA.outcome(), bgOnA.out, hostA.sshd.log.String())
		} else if want := fmt.Sprintf("Accepted certificate ID %q", bgID); !strings.Contains(hostA.sshd.log.String(), want) {
			t.Errorf("the sshd log of host A has no %s line:\n%s", want, hostA.sshd.log.String())
		}
		// What it must not do: the break-glass key opens the emergency account
		// of one host and nothing else, and no other key opens it.
		if bgOnB.outcome() != "refused" {
			t.Errorf("the break-glass certificate as %s on host B, whose emergency account is %s: %s, want refused\n%s", runner, bgOther, bgOnB.outcome(), bgOnB.out)
		}
		// A user certificate is refused as an account the directory does not map;
		// that shows the account is closed, not that the block confines it.
		if userOnA.outcome() != "refused" {
			t.Errorf("a user certificate as %s on host A, the emergency account: %s, want refused\n%s", runner, userOnA.outcome(), userOnA.out)
		}
		// This one shows the block trusts the bundle's break-glass key and not the
		// user CA: the principal is the break-glass one, the signer is the user CA.
		if userBGOnA.outcome() != "refused" {
			t.Errorf("a certificate of the user CA with the break-glass principal as %s on host A: %s, want refused\n%s", runner, userBGOnA.outcome(), userBGOnA.out)
		}
		if otherSignCode == 0 || !strings.Contains(otherSignOut, "breakglass_key_mismatch") {
			t.Errorf("breakglass sign with another break-glass key against bundle 3 exited %d, want the breakglass_key_mismatch refusal:\n%s", otherSignCode, otherSignOut)
		}
		if otherOnA.outcome() != "refused" {
			t.Errorf("a certificate of another break-glass CA as %s on host A: %s, want refused\n%s", runner, otherOnA.outcome(), otherOnA.out)
		}
	})
}
