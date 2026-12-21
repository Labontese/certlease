//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/krl"
)

// bgPrincipal is the one principal of every break-glass certificate and
// of the break-glass principals file (03-14).
const bgPrincipal = "breakglass"

// bgOther is an account the runner is not, for the configuration whose
// Match block names someone else (the agent's default account name).
const bgOther = "certlease-breakglass"

// bgAfterInclude is a Match-permitted line the main config sets after
// its Include. Had the drop-in's closing Match block leaked past the
// Include, this line would apply to the Match account only, and sshd -T
// for any other account would show the default (10).
const bgAfterInclude = "MaxSessions 7"

// bgFiles are the trust files of one test: the main ones the drop-in's
// global lines name, and the break-glass ones its Match block names.
type bgFiles struct {
	dir                         string
	mainCA, mainKRL, mainPrinc  string // mainPrinc holds %u
	bgCA, bgKRL, bgPrinc, plain string // plain: AuthorizedKeysFile with %u
}

func newBGFiles(dir string) bgFiles {
	return bgFiles{
		dir:       dir,
		mainCA:    filepath.Join(dir, "main", "user_ca_keys"),
		mainKRL:   filepath.Join(dir, "main", "revoked.krl"),
		mainPrinc: filepath.Join(dir, "main", "principals", "%u"),
		bgCA:      filepath.Join(dir, "bg", "breakglass_ca_keys"),
		bgKRL:     filepath.Join(dir, "bg", "breakglass.krl"),
		bgPrinc:   filepath.Join(dir, "bg", "breakglass_principals"),
		plain:     filepath.Join(dir, "ak", "%u"),
	}
}

// scrub replaces the test's temporary paths in s, so that a FACT line
// names no local path: the files' directory becomes <dir>, the parent
// that also holds every sshd's own directory <tmp>.
func (f bgFiles) scrub(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, f.dir, "<dir>"), filepath.Dir(f.dir), "<tmp>")
}

// dropIn is the agent-style drop-in: global trust lines for the user CA,
// then a closing Match block that points account at the break-glass
// files, with inBlock lines added at its end.
func (f bgFiles) dropIn(account, bgCA string, inBlock ...string) string {
	lines := []string{
		"TrustedUserCAKeys " + f.mainCA,
		"RevokedKeys " + f.mainKRL,
		"AuthorizedPrincipalsFile " + f.mainPrinc,
		"Match User " + account,
		"\tTrustedUserCAKeys " + bgCA,
		"\tRevokedKeys " + f.bgKRL,
		"\tAuthorizedPrincipalsFile " + f.bgPrinc,
	}
	for _, l := range inBlock {
		lines = append(lines, "\t"+l)
	}
	return strings.Join(lines, "\n") + "\n"
}

// bgWrite writes data to path, creating its directory.
func bgWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // test fixture
		t.Fatal(err)
	}
}

// bgSSHD is a non-root sshd whose main config includes a drop-in first,
// as distribution configs include sshd_config.d.
type bgSSHD struct {
	*sshdRun
	cfg string
}

// bgStartSSHD writes the main config (the Include, then the listener,
// bgAfterInclude and extra) and the drop-in, checks them with sshd -t
// and starts sshd. An sshd -t refusal is returned, not fatal, so that a
// FACT configuration can record it.
func bgStartSSHD(t *testing.T, dropIn string, extra ...string) (*bgSSHD, error) {
	t.Helper()
	prefix := opensshPrefix(t)
	dir := t.TempDir()
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "ssh_host_ed25519_key"))
	dropInPath := filepath.Join(dir, "00-dropin.conf")
	bgWrite(t, dropInPath, []byte(dropIn))
	port := freePort(t)
	lines := []string{
		"Include " + dropInPath,
		"Port " + strconv.Itoa(port),
		"ListenAddress 127.0.0.1",
		"HostKey " + filepath.Join(dir, "ssh_host_ed25519_key"),
		"PidFile " + filepath.Join(dir, "sshd.pid"),
		"StrictModes no",
		"LogLevel VERBOSE",
		bgAfterInclude,
	}
	lines = append(lines, extra...)
	cfgPath := filepath.Join(dir, "sshd_config")
	bgWrite(t, cfgPath, []byte(strings.Join(lines, "\n")+"\n"))
	// The path is absolute: sshd re-execs itself.
	sshd := filepath.Join(prefix, "sbin", "sshd")
	if out, err := exec.Command(sshd, "-t", "-f", cfgPath).CombinedOutput(); err != nil { //nolint:gosec // G204: the harness build
		return nil, fmt.Errorf("sshd -t: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_, log, done := startDaemon(t, "sshd", envWithout("SSH_AUTH_SOCK"), sshd, "-D", "-e", "-f", cfgPath)
	pidFile := filepath.Join(dir, "sshd.pid")
	waitFor(t, "sshd port", done, log, func() bool {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		_, err = os.Stat(pidFile)
		return err == nil
	})
	return &bgSSHD{sshdRun: &sshdRun{port: port, pidFile: pidFile, log: log}, cfg: cfgPath}, nil
}

func bgMustStartSSHD(t *testing.T, dropIn string, extra ...string) *bgSSHD {
	t.Helper()
	s, err := bgStartSSHD(t, dropIn, extra...)
	if err != nil {
		t.Fatalf("%v\n%s", err, dropIn)
	}
	return s
}

// dump is sshd -T for account on a loopback connection to s, in the
// agent's connection specification (internal/agent/apply accountSpec).
func (s *bgSSHD) dump(t *testing.T, account string) (map[string]string, error) {
	t.Helper()
	spec := "user=" + account + ",host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport=" + strconv.Itoa(s.port)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(opensshPrefix(t), "sbin", "sshd"), "-T", "-f", s.cfg, "-C", spec) //nolint:gosec // G204: the harness build
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("sshd -T -C %s: %w: %s", spec, err, strings.TrimSpace(stderr.String()))
	}
	d := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		// 9.5p1 prints keywords in lower case, 10.5p1 as written
		// (MaxSessions): keys are compared in lower case.
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if k != "" {
			d[strings.ToLower(k)] = v
		}
	}
	return d, nil
}

// bgTry is one ssh run: its exit code and combined output.
type bgTry struct {
	code int
	out  string
}

// outcome is accepted (exit 0), refused (255 with sshd's authentication
// refusal and its method list, bgMethodsRE) or failed with the exit code
// and the last output line.
func (r bgTry) outcome() string {
	switch {
	case r.code == 0:
		return "accepted"
	case r.code == 255 && bgMethodsRE.MatchString(r.out):
		return "refused"
	}
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	return fmt.Sprintf("failed (exit %d: %s)", r.code, lines[len(lines)-1])
}

var bgMethodsRE = regexp.MustCompile(`Permission denied \(([^)]*)\)`)

// methods is the method list sshd sent with its refusal, or "" if none.
func (r bgTry) methods() string {
	m := bgMethodsRE.FindStringSubmatch(r.out)
	if m == nil {
		return ""
	}
	return m[1]
}

// bgSSH runs ssh as user to s from the loopback source src with a clean
// client environment and args (the identity options) before the
// destination.
func bgSSH(t *testing.T, s *bgSSHD, src, user string, args ...string) bgTry {
	t.Helper()
	all := []string{
		"-F", "none",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10",
		"-o", "BindAddress=" + src,
		"-p", strconv.Itoa(s.port),
	}
	all = append(all, args...)
	all = append(all, user+"@127.0.0.1", "true")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(opensshPrefix(t), "bin", "ssh"), all...) //nolint:gosec // G204: the harness build
	cmd.Env = envWithout("SSH_AUTH_SOCK")
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("ssh: %v\n%s", err, out)
		}
		return bgTry{code: ee.ExitCode(), out: string(out)}
	}
	return bgTry{out: string(out)}
}

// bgOpenSSHVersion is the harness build's version from ssh -V, such as
// OpenSSH_10.5p1.
func bgOpenSSHVersion(t *testing.T) string {
	t.Helper()
	out, err := exec.Command(filepath.Join(opensshPrefix(t), "bin", "ssh"), "-V").CombinedOutput() //nolint:gosec // G204: the harness build
	if err != nil {
		t.Fatalf("ssh -V: %v\n%s", err, out)
	}
	v, _, _ := strings.Cut(strings.TrimSpace(string(out)), ",")
	return v
}

// TestBreakglassSSHDFacts (03-14, B1) proves on the harness's OpenSSH
// build the sshd behaviour the break-glass design rests on (D-13), with
// a hand-written agent-style drop-in and throwaway CAs from ssh-keygen,
// before any break-glass format or agent code exists. The main config
// includes the drop-in first; the drop-in holds the global user-CA list,
// KRL and principals lines and ends with a Match User block holding the
// break-glass CA list, the principals file (breakglass) and a zero-byte
// KRL. Configuration A's block names the runner, B's another account.
//
// Asserted, each in its own subtest: under A the break-glass certificate
// logs in and a user-CA certificate is refused; under A it still logs in
// with a corrupt main KRL, with the main KRL missing, with a garbage
// first line in the main CA list and with the runner's main principals
// file emptied, while each of these breaks the user-CA login under B
// (the control); under A it is refused while the block's own KRL is
// missing or corrupt or its principals file is empty, and logs in again
// once the file is restored, so sshd reads the block's files at login;
// under B the break-glass certificate is refused and the user-CA
// certificate logs in; and sshd -T shows a line placed after the Include
// in effect for another account, with the main trust paths, and the
// break-glass paths for the runner under A. Bsk adds one more: under A a
// break-glass certificate that cert.Build signed under the break-glass
// profile, with an ed25519-sk and with an ecdsa-sk CA held by sk-dummy
// through ssh-agent, logs in, and sshd logs its kbg1 key ID.
//
// Recorded as FACT lines and never asserted: which empty KRL forms the
// block accepts; whether the owner's two lines (AuthenticationMethods
// publickey, AuthorizedKeysFile none) work inside the block; whether a
// certificate from an sk-ed25519 CA through sk-dummy logs in.
//
// Every certificate also carries the principals the other side lists
// (the user-CA certificate breakglass, the runner's main principals file
// breakglass), so each refusal comes from the CA list alone. Every ssh
// run uses its own loopback source, so OpenSSH 10.x's PerSourcePenalties
// never touch a later run. Every sshd start and ssh run happens in the
// parent body, so each subtest passes or fails alone.
func TestBreakglassSSHDFacts(t *testing.T) {
	prefix := opensshPrefix(t)
	version := bgOpenSSHVersion(t)
	runner := currentUser(t)
	f := newBGFiles(t.TempDir())

	next := 1
	src := func() string {
		next++
		if next > 254 {
			t.Fatal("out of loopback sources")
		}
		return "127.0.0." + strconv.Itoa(next)
	}

	userCA := newUserKey(t, "user_ca")
	bgCA := newUserKey(t, "breakglass_ca")
	healthyKRL, err := krl.Encode(krl.Set{}, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	userCAPub := readPub(t, userCA+".pub") + "\n"
	writeMain := func() {
		bgWrite(t, f.mainCA, []byte(userCAPub))
		bgWrite(t, f.mainKRL, healthyKRL)
		bgWrite(t, strings.ReplaceAll(f.mainPrinc, "%u", runner), []byte("p\n"+bgPrincipal+"\n"))
	}
	writeMain()
	bgWrite(t, f.bgCA, []byte(readPub(t, bgCA+".pub")+"\n"))
	bgWrite(t, f.bgKRL, nil)
	bgWrite(t, f.bgPrinc, []byte(bgPrincipal+"\n"))

	sign := func(ca, name, principals string) []string {
		key := newUserKey(t, name)
		sshKeygen(t, "-q", "-s", ca, "-I", name, "-n", principals, "-V", "-1m:+30m", key+".pub")
		return []string{"-i", key, "-o", "CertificateFile=" + key + "-cert.pub"}
	}
	userCert := sign(userCA, "e2e-user", "p,"+bgPrincipal)
	bgCert := sign(bgCA, "e2e-breakglass", bgPrincipal)

	a := bgMustStartSSHD(t, f.dropIn(runner, f.bgCA), "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthorizedKeysFile none")
	b := bgMustStartSSHD(t, f.dropIn(bgOther, f.bgCA), "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthorizedKeysFile none")

	aBG := bgSSH(t, a, src(), runner, bgCert...)
	aUser := bgSSH(t, a, src(), runner, userCert...)
	bBG := bgSSH(t, b, src(), runner, bgCert...)
	bUser := bgSSH(t, b, src(), runner, userCert...)

	// A KRL with a section of unknown type, which sshd refuses as a whole.
	corruptKRL := append(append([]byte{}, healthyKRL...), 0x7f, 0, 0, 0, 0)

	// The main files broken four ways, each read under A (break-glass
	// and user CA) and under B (user CA, the control), then restored.
	type broken struct {
		name              string
		breakIt           func()
		aBG, aUser, bUser bgTry
	}
	brokens := []*broken{
		{name: "a_main_krl_corrupt", breakIt: func() {
			bgWrite(t, f.mainKRL, corruptKRL)
		}},
		{name: "a_main_krl_missing", breakIt: func() {
			if err := os.Remove(f.mainKRL); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a_main_ca_list_garbage_first_line", breakIt: func() {
			bgWrite(t, f.mainCA, []byte("garbage\n"+userCAPub))
		}},
		{name: "a_main_principals_emptied", breakIt: func() {
			bgWrite(t, strings.ReplaceAll(f.mainPrinc, "%u", runner), nil)
		}},
	}
	for _, c := range brokens {
		c.breakIt()
		c.aBG = bgSSH(t, a, src(), runner, bgCert...)
		c.aUser = bgSSH(t, a, src(), runner, userCert...)
		c.bUser = bgSSH(t, b, src(), runner, userCert...)
		writeMain()
	}

	// The block's own files, each broken for one login under A and then
	// restored: a refusal of the break-glass certificate while broken and
	// its login once restored show that sshd reads that file at login.
	// The CA list and the other file stay intact, so each refusal comes
	// from the broken file alone.
	type blockFault struct {
		name             string
		breakIt, restore func()
		broken, restored bgTry
	}
	restoreKRL := func() { bgWrite(t, f.bgKRL, nil) }
	faults := []*blockFault{
		{name: "a_block_krl_missing_refuses", breakIt: func() {
			if err := os.Remove(f.bgKRL); err != nil {
				t.Fatal(err)
			}
		}, restore: restoreKRL},
		{name: "a_block_krl_corrupt_refuses", breakIt: func() { bgWrite(t, f.bgKRL, corruptKRL) }, restore: restoreKRL},
		{name: "a_block_principals_emptied_refuses", breakIt: func() { bgWrite(t, f.bgPrinc, nil) }, restore: func() {
			bgWrite(t, f.bgPrinc, []byte(bgPrincipal+"\n"))
		}},
	}
	for _, c := range faults {
		c.breakIt()
		c.broken = bgSSH(t, a, src(), runner, bgCert...)
		c.restore()
		c.restored = bgSSH(t, a, src(), runner, bgCert...)
	}

	aOther, aOtherErr := a.dump(t, bgOther)
	aRunner, aRunnerErr := a.dump(t, runner)

	// FACT: the empty KRL forms as the block's RevokedKeys.
	krlZero := bgSSH(t, a, src(), runner, bgCert...)
	bgWrite(t, f.bgKRL, healthyKRL)
	krlHeader := bgSSH(t, a, src(), runner, bgCert...)
	bgWrite(t, f.bgKRL, nil)

	// FACT: the owner's two lines (Q3) inside the block, against globals
	// that offer a password and accept a plain key the runner's
	// AuthorizedKeysFile lists. C's block names the runner; D's names
	// another account, so the runner shows what the globals allow.
	plainKey := newUserKey(t, "e2e-plain")
	bgWrite(t, strings.ReplaceAll(f.plain, "%u", runner), []byte(readPub(t, plainKey+".pub")+"\n"))
	q3Lines := []string{"AuthenticationMethods publickey", "AuthorizedKeysFile none"}
	q3Globals := []string{"PasswordAuthentication yes", "KbdInteractiveAuthentication yes", "AuthorizedKeysFile " + f.plain}
	plainArgs := []string{"-i", plainKey}
	passwordArgs := []string{"-i", plainKey, "-o", "PreferredAuthentications=password,keyboard-interactive"}
	q3AM, q3AK := bgQ3Facts(t, f, runner, q3Lines, q3Globals, func(s *bgSSHD) (bgTry, bgTry, bgTry) {
		return bgSSH(t, s, src(), runner, plainArgs...), bgSSH(t, s, src(), runner, passwordArgs...), bgSSH(t, s, src(), runner, bgCert...)
	})

	// FACT: a certificate signed by an sk-ed25519 CA through sk-dummy.
	skFact := "not available (the build has no libexec/sk-dummy.so)"
	provider := filepath.Join(prefix, "libexec", "sk-dummy.so")
	if _, err := os.Stat(provider); err == nil {
		t.Setenv("SSH_SK_PROVIDER", provider)
		skFact = bgSKFact(t, f, runner, provider, func(s *bgSSHD, cert []string) bgTry { return bgSSH(t, s, src(), runner, cert...) })
	}

	// Bsk: the sk FACT as an assertion, with the certificate signed by
	// cert.Build through ssh-agent, for each security-key type.
	skBuilds := bgSKBuilds(t, f, runner, provider, func(s *bgSSHD, args []string) bgTry { return bgSSH(t, s, src(), runner, args...) })

	t.Logf("FACT B1 KRL %s: as the Match block's RevokedKeys, a zero-byte file: %s; a header-only KRL (internal/krl, no sections): %s", version, krlZero.outcome(), krlHeader.outcome())
	t.Logf("FACT B1 Q3 AuthenticationMethods %s: %s", version, q3AM)
	t.Logf("FACT B1 Q3 AuthorizedKeysFile %s: %s", version, q3AK)
	t.Logf("FACT B1 sk %s: a certificate signed by an sk-ssh-ed25519@openssh.com CA through sk-dummy, in the block's CA list, for the account: %s", version, skFact)

	want := func(t *testing.T, what string, r bgTry, outcome string, s *bgSSHD) {
		t.Helper()
		if got := r.outcome(); got != outcome {
			t.Fatalf("%s: %s, want %s\nssh:\n%s\nsshd log:\n%s", what, got, outcome, r.out, s.log.String())
		}
	}
	t.Run("a_breakglass_logs_in", func(t *testing.T) {
		want(t, "the break-glass certificate for the block's account", aBG, "accepted", a)
	})
	t.Run("a_user_ca_refused", func(t *testing.T) {
		want(t, "a user-CA certificate for the block's account", aUser, "refused", a)
	})
	t.Run("b_breakglass_refused", func(t *testing.T) {
		want(t, "the break-glass certificate for an account outside the block", bBG, "refused", b)
	})
	t.Run("b_user_ca_logs_in", func(t *testing.T) {
		want(t, "a user-CA certificate for an account outside the block", bUser, "accepted", b)
	})
	for _, c := range brokens {
		t.Run(c.name, func(t *testing.T) {
			want(t, "the break-glass certificate under A", c.aBG, "accepted", a)
			want(t, "a user-CA certificate under A", c.aUser, "refused", a)
			want(t, "a user-CA certificate under B (the control: the main files are broken)", c.bUser, "refused", b)
		})
	}
	for _, c := range faults {
		t.Run(c.name, func(t *testing.T) {
			want(t, "the break-glass certificate under A with the block's file broken", c.broken, "refused", a)
			want(t, "the break-glass certificate under A with the block's file restored", c.restored, "accepted", a)
		})
	}
	for _, r := range skBuilds {
		t.Run("a_"+r.name+"_breakglass_via_build_logs_in", func(t *testing.T) {
			if r.err != nil {
				t.Fatalf("a break-glass certificate from a %s CA through cert.Build: %v", r.keyType, r.err)
			}
			want(t, "a break-glass certificate signed by cert.Build with a "+r.keyType+" CA through sk-dummy", r.try, "accepted", r.sshd)
			if accepted := fmt.Sprintf("Accepted certificate ID %q", r.keyID); !strings.Contains(r.sshd.log.String(), accepted) {
				t.Fatalf("the sshd log has no %s line:\n%s", accepted, r.sshd.log.String())
			}
		})
	}
	t.Run("include_does_not_leak", func(t *testing.T) {
		if aOtherErr != nil || aRunnerErr != nil {
			t.Fatalf("sshd -T: %v; %v", aOtherErr, aRunnerErr)
		}
		mainPaths := map[string]string{"trustedusercakeys": f.mainCA, "revokedkeys": f.mainKRL, "authorizedprincipalsfile": f.mainPrinc}
		bgPaths := map[string]string{"trustedusercakeys": f.bgCA, "revokedkeys": f.bgKRL, "authorizedprincipalsfile": f.bgPrinc}
		for who, c := range map[string]struct {
			d     map[string]string
			paths map[string]string
		}{"another account": {aOther, mainPaths}, "the block's account": {aRunner, bgPaths}} {
			if got := c.d["maxsessions"]; got != "7" {
				t.Errorf("sshd -T for %s: maxsessions %q, want 7 (%q after the Include)", who, got, bgAfterInclude)
			}
			for k, v := range c.paths {
				if c.d[k] != v {
					t.Errorf("sshd -T for %s: %s %q, want %q", who, k, c.d[k], v)
				}
			}
		}
	})
}

// bgQ3Facts starts C (the block names the runner) and D (the block names
// another account), both with the owner's two lines in the block and
// q3Globals in the main config, runs try on each (a plain key, a
// password-only attempt and the break-glass certificate) and returns the
// FACT text for AuthenticationMethods and for AuthorizedKeysFile. A
// refused config is the fact; it never fails the test.
func bgQ3Facts(t *testing.T, f bgFiles, runner string, q3Lines, q3Globals []string, try func(*bgSSHD) (bgTry, bgTry, bgTry)) (string, string) {
	t.Helper()
	c, err := bgStartSSHD(t, f.dropIn(runner, f.bgCA, q3Lines...), q3Globals...)
	if err != nil {
		refused := "sshd -t refuses the two lines in the block: " + f.scrub(err.Error())
		return refused, refused
	}
	d, err := bgStartSSHD(t, f.dropIn(bgOther, f.bgCA, q3Lines...), q3Globals...)
	if err != nil {
		failed := "sshd -t refuses the control config (block for another account): " + f.scrub(err.Error())
		return failed, failed
	}
	show := func(s *bgSSHD, k string) string {
		dmp, err := s.dump(t, runner)
		if err != nil {
			return "sshd -T failed: " + f.scrub(err.Error())
		}
		v, ok := dmp[k]
		if !ok {
			return "not shown"
		}
		return strconv.Quote(f.scrub(v))
	}
	cPlain, cPassword, cBG := try(c)
	dPlain, dPassword, _ := try(d)
	offered := func(r bgTry) string {
		if m := r.methods(); m != "" {
			return m
		}
		return "unknown (" + r.outcome() + ")"
	}
	// "no" only when both method lists were read, D's offers a password
	// method (so the globals do) and C's offers none; "yes" when C's
	// offers one; otherwise unknown, with the reason.
	passwordMethod := func(m string) bool {
		m = "," + m + ","
		return strings.Contains(m, ",password,") || strings.Contains(m, ",keyboard-interactive,")
	}
	cM, dM := cPassword.methods(), dPassword.methods()
	var passwordOffered string
	switch {
	case cM != "" && passwordMethod(cM):
		passwordOffered = "yes"
	case cM == "":
		passwordOffered = "unknown (no method list for the account: " + cPassword.outcome() + ")"
	case dM == "":
		passwordOffered = "unknown (no method list outside the block: " + dPassword.outcome() + ")"
	case !passwordMethod(dM):
		passwordOffered = "unknown (outside the block the globals offer neither: " + dM + ")"
	default:
		passwordOffered = "no"
	}
	am := fmt.Sprintf("sshd -t accepts it in the block: yes; sshd -T for the account: %s (outside the block: %s); methods offered to the account: %s (outside the block: %s); password or keyboard-interactive offered to the account: %s; the break-glass certificate with both lines: %s",
		show(c, "authenticationmethods"), show(d, "authenticationmethods"), offered(cPassword), offered(dPassword), passwordOffered, cBG.outcome())
	ak := fmt.Sprintf("sshd -t accepts it in the block: yes; sshd -T for the account: %s (outside the block: %s); a plain key the global AuthorizedKeysFile lists, for the account: %s (outside the block: %s)",
		show(c, "authorizedkeysfile"), show(d, "authorizedkeysfile"), cPlain.outcome(), dPlain.outcome())
	return am, ak
}

// bgSKBuild is one Bsk login: a break-glass certificate that cert.Build
// signed with a security-key CA held by sk-dummy through ssh-agent, and
// its login under configuration A to an sshd whose block trusts only that
// CA. err is the step that failed before the login, if any.
type bgSKBuild struct {
	name, keyType, keyID string
	sshd                 *bgSSHD
	try                  bgTry
	err                  error
}

// bgSKBuilds runs a bgSKBuild for an ed25519-sk and an ecdsa-sk CA (Bsk):
// each CA key is created by ssh-keygen through sk-dummy and loaded into a
// private ssh-agent, and cert.Build signs a kbg1 certificate under the
// break-glass profile through the agent, as certlease breakglass sign
// --agent-key will. A missing sk-dummy is an error, never a skip.
func bgSKBuilds(t *testing.T, f bgFiles, runner, provider string, login func(*bgSSHD, []string) bgTry) []bgSKBuild {
	t.Helper()
	out := []bgSKBuild{{name: "sk_ed25519", keyType: "ed25519-sk"}, {name: "sk_ecdsa", keyType: "ecdsa-sk"}}
	fail := func(err error) []bgSKBuild {
		for i := range out {
			out[i].err = err
		}
		return out
	}
	if _, err := os.Stat(provider); err != nil {
		return fail(fmt.Errorf("the build has no sk-dummy: %w", err))
	}
	prefix := opensshPrefix(t)
	sock := filepath.Join(shortTempDir(t), "agent.sock")
	_, agentLog, done := startDaemon(t, "ssh-agent", envWithout("SSH_AUTH_SOCK"), filepath.Join(prefix, "bin", "ssh-agent"),
		"-D", "-a", sock, "-P", filepath.Join(prefix, "libexec", "*"))
	waitFor(t, "ssh-agent socket", done, agentLog, func() bool { return isSocket(sock) })
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return fail(fmt.Errorf("dial the ssh-agent: %w", err))
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := agent.NewClient(conn)

	dir := filepath.Join(f.dir, "sk-build")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range out {
		r := &out[i]
		r.err = func() error {
			caFile := filepath.Join(dir, r.name+"_ca")
			cmd := exec.Command(filepath.Join(prefix, "bin", "ssh-keygen"), "-q", "-t", r.keyType, "-N", "", "-C", r.name+"_ca", "-w", provider, "-f", caFile) //nolint:gosec // G204: the harness build
			cmd.Env = envWithout("SSH_AUTH_SOCK")
			if msg, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("ssh-keygen -t %s: %w: %s", r.keyType, err, strings.TrimSpace(f.scrub(string(msg))))
			}
			sshAdd(t, sock, caFile)
			caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, caFile+".pub")))
			if err != nil {
				return err
			}
			signers, err := client.Signers()
			if err != nil {
				return fmt.Errorf("the agent's signers: %w", err)
			}
			var ca ssh.Signer
			for _, s := range signers {
				if bytes.Equal(s.PublicKey().Marshal(), caPub.Marshal()) {
					ca = s
				}
			}
			if ca == nil {
				return fmt.Errorf("the agent holds no %s key %s", r.keyType, ssh.FingerprintSHA256(caPub))
			}
			subjectFile := newUserKey(t, "e2e-breakglass-build-"+r.name)
			subject, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, subjectFile+".pub")))
			if err != nil {
				return err
			}
			now := time.Now()
			serial := uint64(7000 + i) //nolint:gosec // G115: i is 0 or 1
			c, err := cert.Build(cert.Request{
				Profile:         cert.BreakglassProfile(),
				Subject:         subject,
				Principals:      []string{cert.BreakglassPrincipal},
				Now:             now,
				ValidFor:        30 * time.Minute,
				BreakglassKeyID: cert.BreakglassKeyID{Operator: "e2e", At: uint64(now.Unix()), Serial: serial}, //nolint:gosec // G115: the clock is after 1970
				Serial:          serial,
			}, ca, rand.Reader)
			if err != nil {
				return fmt.Errorf("cert.Build: %w", err)
			}
			r.keyID = c.KeyId
			bgWrite(t, subjectFile+"-cert.pub", ssh.MarshalAuthorizedKey(c))
			caList := filepath.Join(dir, r.name+"_breakglass_ca_keys")
			bgWrite(t, caList, ssh.MarshalAuthorizedKey(caPub))
			s, err := bgStartSSHD(t, f.dropIn(runner, caList), "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthorizedKeysFile none")
			if err != nil {
				return errors.New(f.scrub(err.Error()))
			}
			r.sshd = s
			r.try = login(s, []string{"-i", subjectFile, "-o", "CertificateFile=" + subjectFile + "-cert.pub"})
			return nil
		}()
	}
	return out
}

// bgSKFact creates an sk-ed25519 CA through sk-dummy, signs a break-glass
// certificate with it, starts an sshd whose block for the runner trusts
// only that CA and returns the login's outcome, or the step that failed.
func bgSKFact(t *testing.T, f bgFiles, runner, provider string, login func(*bgSSHD, []string) bgTry) string {
	t.Helper()
	keygen := filepath.Join(opensshPrefix(t), "bin", "ssh-keygen")
	run := func(args ...string) error {
		cmd := exec.Command(keygen, args...) //nolint:gosec // G204: the harness build
		cmd.Env = envWithout("SSH_AUTH_SOCK")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ssh-keygen %s: %w: %s", args[0], err, strings.TrimSpace(f.scrub(string(out))))
		}
		return nil
	}
	skCA := filepath.Join(f.dir, "sk", "sk_ca")
	if err := os.MkdirAll(filepath.Dir(skCA), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run("-q", "-t", "ed25519-sk", "-N", "", "-C", "sk_ca", "-w", provider, "-f", skCA); err != nil {
		return "the CA key not created: " + err.Error()
	}
	key := newUserKey(t, "e2e-breakglass-sk")
	if err := run("-q", "-s", skCA, "-w", provider, "-I", "e2e-breakglass-sk", "-n", bgPrincipal, "-V", "-1m:+30m", key+".pub"); err != nil {
		return "the certificate not signed: " + err.Error()
	}
	skCAList := filepath.Join(f.dir, "sk", "breakglass_ca_keys")
	bgWrite(t, skCAList, []byte(readPub(t, skCA+".pub")+"\n"))
	s, err := bgStartSSHD(t, f.dropIn(runner, skCAList), "PasswordAuthentication no", "KbdInteractiveAuthentication no", "AuthorizedKeysFile none")
	if err != nil {
		return "sshd -t refuses the config: " + f.scrub(err.Error())
	}
	return login(s, []string{"-i", key, "-o", "CertificateFile=" + key + "-cert.pub"}).outcome()
}
