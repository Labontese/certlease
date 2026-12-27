//go:build e2e && e2ebreakglass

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

	"github.com/Labontese/certlease/internal/agent/apply"
	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/trust"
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

// bgKeysCommand is the global AuthorizedKeysCommand of TestBreakglassMatch's
// sshd. It lists no key; it is there so that sshd -T for an account outside
// the Match block reports a value other than none, which makes the block's
// AuthorizedKeysCommand none visible for the block's account.
const bgKeysCommand = "/bin/false"

// bgManaged is the account host A's directory maps, so that the runner,
// the account of A's Match block, is not a mapped account.
const bgManaged = "krmanaged"

// bgOtherUID is bgOther's uid and gid in host B's passwd.
const bgOtherUID = 61000

// bgStartIncludeSSHD is startIncludeSSHD with TestBreakglassMatch's
// globals after the Include: AuthorizedKeysFile akDir/%u, so a plain key
// logs in outside the Match block, and AuthorizedKeysCommand bgKeysCommand
// run as keysUser.
func bgStartIncludeSSHD(t *testing.T, root, akDir, keysUser string) *includeSSHD {
	t.Helper()
	prefix := opensshPrefix(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "ssh_host_ed25519_key")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-f", key)
	port := freePort(t)
	pidFile := filepath.Join(dir, "sshd.pid")
	lines := []string{
		"Include " + filepath.Join(root, "etc", "ssh", "sshd_config.d") + "/*.conf",
		"Port " + strconv.Itoa(port),
		"ListenAddress 127.0.0.1",
		"HostKey " + key,
		"PidFile " + pidFile,
		"StrictModes no",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"AuthorizedKeysFile " + filepath.Join(akDir, "%u"),
		"AuthorizedKeysCommand " + bgKeysCommand,
		"AuthorizedKeysCommandUser " + keysUser,
		"LogLevel VERBOSE",
		"LoginGraceTime " + strconv.Itoa(agentLoginGrace),
	}
	// The host's own sshd_config, below the layout's root, where the agent
	// reads it (startIncludeSSHD).
	cfgPath := filepath.Join(root, "etc", "ssh", "sshd_config")
	bgWrite(t, cfgPath, []byte(strings.Join(lines, "\n")+"\n"))
	if err := os.Chmod(cfgPath, 0o644); err != nil { //nolint:gosec // sshd_config's packaged mode, whatever the umask
		t.Fatal(err)
	}
	// The path is absolute: sshd re-execs itself.
	sshd := filepath.Join(prefix, "sbin", "sshd")
	if out, err := exec.Command(sshd, "-t", "-f", cfgPath).CombinedOutput(); err != nil { //nolint:gosec // G204: the harness build
		t.Fatalf("sshd -t: %v\n%s\n%s", err, out, strings.Join(lines, "\n"))
	}
	cmd, log, done := startDaemon(t, "sshd", envWithout("SSH_AUTH_SOCK"), sshd, "-D", "-e", "-f", cfgPath)
	waitFor(t, "sshd port", done, log, func() bool {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		_, err = os.Stat(pidFile)
		return err == nil
	})
	return &includeSSHD{sshdRun: &sshdRun{port: port, pidFile: pidFile, log: log}, cfg: cfgPath, hostKey: key + ".pub", cmd: cmd, done: done}
}

// bgAccount is one line of a host's passwd fixture.
type bgAccount struct {
	name     string
	uid, gid int
}

// bgAgentHost is newAgentHost with bgStartIncludeSSHD's sshd and a passwd
// below the root listing accounts, each with the login shell /bin/bash,
// an executable file below the root (the account check's rule).
func bgAgentHost(t *testing.T, env *signerEnv, akDir string, accounts ...bgAccount) *agentHost {
	t.Helper()
	h := newAgentHost(t, env)
	h.sshd.stop(t)
	h.sshd = bgStartIncludeSSHD(t, h.root, akDir, currentUser(t))
	shell := filepath.Join(h.root, "bin", "bash")
	if err := os.MkdirAll(filepath.Dir(shell), 0o755); err != nil { //nolint:gosec // G301: a host directory, 0755 as packaged
		t.Fatal(err)
	}
	if err := os.WriteFile(shell, []byte("#!/bin/sh\n"), 0o755); err != nil { //nolint:gosec // an executable shell fixture
		t.Fatal(err)
	}
	var passwd strings.Builder
	for _, a := range accounts {
		_, _ = fmt.Fprintf(&passwd, "%s:x:%d:%d::/nonexistent:/bin/bash\n", a.name, a.uid, a.gid)
	}
	if err := os.WriteFile(filepath.Join(h.root, "etc", "passwd"), []byte(passwd.String()), 0o644); err != nil { //nolint:gosec // passwd's packaged mode
		t.Fatal(err)
	}
	return h
}

// bgStart starts certlease-agent apply --once on h with --breakglass-account
// account; finish waits for it.
func bgStart(t *testing.T, h *agentHost, account string) *agentRun {
	t.Helper()
	a := &agentRun{cmd: exec.Command(agentBin(t), append(h.applyArgs(t), "--breakglass-account", account)...)} //nolint:gosec // G204: the binary under test
	a.cmd.Env = envWithout("SSH_AUTH_SOCK")
	a.cmd.Stdout, a.cmd.Stderr = &a.stdout, &a.stderr
	if err := a.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return a
}

// bgCheck runs certlease-agent check on h with --breakglass-account account
// (no flag when account is "", the lab's default) and returns its exit code,
// its break-glass line and its whole output.
func bgCheck(t *testing.T, h *agentHost, account string) (int, string, string) {
	t.Helper()
	prefix := opensshPrefix(t)
	args := []string{"check", "--state-dir", h.state, "--root", h.root,
		"--sshd", filepath.Join(prefix, "sbin", "sshd"), "--sshd-config", h.sshd.cfg,
		"--ssh-keygen", filepath.Join(prefix, "bin", "ssh-keygen")}
	if account != "" {
		args = append(args, "--breakglass-account", account)
	}
	code, out := runBin(t, agentBin(t), "", args...)
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "break-glass: ") {
			line = l
		}
	}
	return code, line, out
}

// bgKeyLine is the trust.FormatKey line of the OpenSSH .pub file path.
func bgKeyLine(t *testing.T, path string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return trust.FormatKey(pub)
}

// bgDirectory is the installation-bound directory of TestBreakglassMatch:
// role ops (principal role:ops), host web1 (host A, group laba mapping
// bgManaged to ops) and host web2 (host B, group labb mapping runner).
func bgDirectory(t *testing.T, env *signerEnv, a, b *agentHost, runner string) []byte {
	t.Helper()
	d := &directory.Directory{Version: 1, Prev: trust.GenesisPrev, Users: []directory.User{}, Groups: []directory.Group{},
		Roles: []directory.Role{{Name: "ops", Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{}, Users: []string{}, Groups: []string{}}},
		HostGroups: []directory.HostGroup{
			{Name: "laba", Accounts: []directory.AccountMap{{Account: bgManaged, Roles: []string{"ops"}}}},
			{Name: "labb", Accounts: []directory.AccountMap{{Account: runner, Roles: []string{"ops"}}}},
		},
		Hosts: []directory.Host{
			{Name: "web1", HostGroup: "laba", Keys: []string{bgKeyLine(t, a.sshd.hostKey)}, Principals: []string{"web1"}, Status: directory.StatusActive},
			{Name: "web2", HostGroup: "labb", Keys: []string{bgKeyLine(t, b.sshd.hostKey)}, Principals: []string{"web2"}, Status: directory.StatusActive},
		},
		InstallationID: env.InstallationID,
	}
	d.Sort()
	doc, err := d.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.Parse(doc); err != nil {
		t.Fatalf("test directory: %v", err)
	}
	return doc
}

// bgCeremony runs root sign --prev prevDir with env's genesis root and the
// break-glass flags, into out: first with a wrong confirmation, which
// signs nothing, then with the real hash prefix; trust verify --prev then
// checks the successor against the pin. It returns both displays.
func bgCeremony(t *testing.T, env *signerEnv, prevDir, out string, flags ...string) string {
	t.Helper()
	prev, err := os.ReadFile(filepath.Join(prevDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	prevSHA, rootFP := trust.SHA256Hex(prev), env.RootFingerprints[0]
	sign := append([]string{"root", "sign", "--prev", prevDir, "--prev-sha256", prevSHA,
		"--roots", filepath.Join(filepath.Dir(env.BundleDir), "roots.pub"), "--threshold", "1",
		"--policy", filepath.Join(prevDir, "policy.json"), "--out-dir", out, "--agent-key", rootFP}, flags...)
	code, display := certleaseWithAgent(t, env.RootAgent, append(sign, "--confirm", "00000000")...)
	if code != 1 || !strings.Contains(display, "nothing was signed") {
		t.Fatalf("root sign --prev %v with a wrong confirmation exited %d:\n%s", flags, code, display)
	}
	succ, err := os.ReadFile(filepath.Join(out, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := certleaseWithAgent(t, env.RootAgent, append(sign, "--confirm", trust.SHA256Hex(succ)[:8])...); code != 0 {
		t.Fatalf("root sign --prev %v exited %d:\n%s", flags, code, msg)
	}
	code, verified := runCertlease(t, "trust", "verify", "--prev", prevDir, "--prev-sha256", prevSHA, "--pin", rootFP, "--threshold", "1",
		"--bundle", filepath.Join(out, "bundle.json"), "--policy", filepath.Join(out, "policy.json"))
	if code != 0 || !strings.Contains(verified, "OK: successor of trust bundle") {
		t.Fatalf("trust verify --prev of %s exited %d:\n%s", out, code, verified)
	}
	return display + verified
}

// bgInstall installs the successor in dir on env's stopped signer and
// starts serve again; it returns the new stop function.
func bgInstall(t *testing.T, env *signerEnv, dir, version string) func() {
	t.Helper()
	if code, out := env.signerCmd(t, "install-bundle", "--state-dir", env.StateDir,
		"--bundle", filepath.Join(dir, "bundle.json"), "--policy", filepath.Join(dir, "policy.json")); code != 0 ||
		!strings.Contains(out, "installed bundle version "+version) {
		t.Fatalf("install-bundle of %s exited %d:\n%s", dir, code, out)
	}
	return serveStoppable(t, env)
}

// bgUserCert signs a new key with the user CA's private key file caKey for
// principals and returns ssh's identity options.
func bgUserCert(t *testing.T, caKey, name, principals string) []string {
	t.Helper()
	key := newUserKey(t, name)
	sshKeygen(t, "-q", "-s", caKey, "-I", name, "-n", principals, "-V", "-1m:+30m", key+".pub")
	return []string{"-i", key, "-o", "CertificateFile=" + key + "-cert.pub"}
}

// bgSign runs certlease breakglass sign for a new key named name against
// bundle with keyArgs (--key and --passphrase-fd 3, fed rotationPassphrase,
// or --agent-key with SSH_AUTH_SOCK set to sock), and returns ssh's
// identity options and the kbg1 key ID it printed.
func bgSign(t *testing.T, sock, name, bundle string, keyArgs ...string) ([]string, string) {
	t.Helper()
	key := newUserKey(t, name)
	certFile := key + "-cert.pub"
	args := append([]string{"breakglass", "sign", "--bundle", bundle, "--pub", key + ".pub", "--operator", "e2e-operator",
		"--ttl", "30m", "--out", certFile}, keyArgs...)
	var code int
	var out string
	if sock == "" {
		code, out = certleaseWithPassphrase(t, "", args...)
	} else {
		code, out = certleaseWithAgent(t, sock, args...)
	}
	if code != 0 {
		t.Fatalf("breakglass sign %v exited %d:\n%s", keyArgs, code, out)
	}
	id := ""
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "key id: "); ok {
			id = v
		}
	}
	if !strings.HasPrefix(id, "kbg1") {
		t.Fatalf("breakglass sign printed no kbg1 key ID:\n%s", out)
	}
	return []string{"-i", key, "-o", "CertificateFile=" + certFile}, id
}

// bgView is h's sshd as bgSSH and dump take it.
func bgView(h *agentHost) *bgSSHD { return &bgSSHD{sshdRun: h.sshd.sshdRun, cfg: h.sshd.cfg} }

// bgWaitSwap waits until current on h names a generation other than
// before and returns it.
func bgWaitSwap(t *testing.T, h *agentHost, before string) string {
	t.Helper()
	link := apply.Layout{Root: h.root}.Current()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if target, err := os.Readlink(link); err == nil && target != before {
			return target
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("current still names %s after 20 s", before)
	return ""
}

// bgRead reads a file the agent wrote, or nil and the error.
func bgRead(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // test fixture
}

// bgLeaf is one of TestBreakglassMatch's assertions, run as a subtest
// after every step of the parent body.
type bgLeaf struct {
	name string
	f    func(t *testing.T)
}

// TestBreakglassMatch (03-14, B9) is BREAK-01 end to end on the harness's
// OpenSSH build, with certlease-agent driving two hosts from signed state
// and every certificate from the real binaries. certlease breakglass init
// creates a software break-glass key; a root ceremony adds it to a
// successor bundle (--breakglass-key); the signer installs it and the
// agents apply it: host A's agent with --breakglass-account <runner>
// (configuration A), host B's with the default account, which is not the
// runner (configuration B). Then, with the signer stopped and no server,
// certlease breakglass sign issues a certificate offline.
//
// Asserted, each in its own subtest: on A the break-glass certificate logs
// in as the runner and sshd logs its kbg1 key ID, while a user-CA
// certificate and a plain key the global AuthorizedKeysFile lists are
// refused; sshd -T for the runner reports the three break-glass paths of
// the agent's generation and the block's three login lines, and for
// another account the main paths and the globals; neither main CA list
// lists the break-glass key; with A's main KRL and CA list corrupted the
// break-glass certificate still logs in, while the same corruption on B
// refuses a user-CA certificate (the control); with the block's principals
// file missing the certificate is refused, and once it is restored it logs
// in; on B the break-glass certificate is refused for the runner, even
// with breakglass in the runner's principals file, and a user-CA
// certificate and the plain key log in; check reports the account usable
// on A (shell and password hash) and configured on B (no password). A
// second ceremony replaces the key with an ed25519-sk key held by sk-dummy
// in ssh-agent (custody fido), signed through certlease breakglass sign
// --agent-key: while A's agent holds the intermediate generation, the
// block's CA list is empty and both keys are refused; after the widening
// wait the new key logs in and the old one is refused. A third ceremony
// removes the key (--breakglass-remove): the block and its files go, at
// once, the certificate is refused and check reports no break-glass.
//
// Recorded as a FACT line: what sshd -T reports for AuthorizedKeysCommand
// for the block's account and for another (the agent's apply requires
// none for the block's account, so a build that reported otherwise would
// fail the first apply).
//
// Every ssh run uses its own loopback source, never 127.0.0.1, which the
// agent's self-test uses, so OpenSSH 10.x's PerSourcePenalties never touch
// a later run.
func TestBreakglassMatch(t *testing.T) {
	prefix := opensshPrefix(t)
	version := bgOpenSSHVersion(t)
	runner := currentUser(t)
	provider := filepath.Join(prefix, "libexec", "sk-dummy.so")
	if _, err := os.Stat(provider); err != nil {
		t.Fatalf("the build has no sk-dummy, which the FIDO key needs: %v", err)
	}
	// ssh-keygen, ssh-add and ssh-agent find the provider through it.
	t.Setenv("SSH_SK_PROVIDER", provider)
	next := 1
	src := func() string {
		next++
		if next > 254 {
			t.Fatal("out of loopback sources")
		}
		return "127.0.0." + strconv.Itoa(next)
	}
	var leaves []bgLeaf
	leaf := func(name string, f func(t *testing.T)) { leaves = append(leaves, bgLeaf{name, f}) }
	want := func(t *testing.T, what string, r bgTry, outcome string, s *bgSSHD) {
		t.Helper()
		if got := r.outcome(); got != outcome {
			t.Fatalf("%s: %s, want %s\nssh:\n%s\nsshd log:\n%s", what, got, outcome, r.out, s.log.String())
		}
	}
	wantLogged := func(t *testing.T, s *bgSSHD, id string) {
		t.Helper()
		if accepted := fmt.Sprintf("Accepted certificate ID %q", id); !strings.Contains(s.log.String(), accepted) {
			t.Fatalf("the sshd log has no %s line:\n%s", accepted, s.log.String())
		}
	}
	keys := t.TempDir()
	akDir := filepath.Join(keys, "authorized_keys")

	// 1. The signer, host A (passwd and shadow list the runner) and host B
	// (passwd lists the runner and bgOther, no shadow), and the directory.
	env := prepareSigner(t, bootstrapOpts{PoPHosts: true})
	stop := serveStoppable(t, env)
	uid, gid := os.Getuid(), os.Getgid()
	a := bgAgentHost(t, env, akDir, bgAccount{runner, uid, gid})
	if err := os.WriteFile(filepath.Join(a.root, "etc", "shadow"), []byte(runner+":$6$e2e$fixture:20000:0:99999:7:::\n"), 0o640); err != nil { //nolint:gosec // G306: shadow's packaged mode, read by the unprivileged test agent
		t.Fatal(err)
	}
	b := bgAgentHost(t, env, akDir, bgAccount{runner, uid, gid}, bgAccount{bgOther, bgOtherUID, bgOtherUID})
	installAgentDirectory(t, env, bgDirectory(t, env, a, b, runner))
	stop()
	va, vb := bgView(a), bgView(b)
	curA, curB := apply.Layout{Root: a.root}.Current(), apply.Layout{Root: b.root}.Current()

	plain := newUserKey(t, "e2e-plain")
	bgWrite(t, filepath.Join(akDir, runner), []byte(readPub(t, plain+".pub")+"\n"))
	plainArgs := []string{"-i", plain}
	userCert := bgUserCert(t, env.RoleKeyFiles["user"], "e2e-user", "role:ops,"+bgPrincipal)

	// 2. breakglass init, and the ceremony that adds the key (v2).
	bg1Dir := filepath.Join(keys, "bg1")
	if code, out := certleaseWithPassphrase(t, "", "breakglass", "init", "--out-dir", bg1Dir, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("breakglass init exited %d:\n%s", code, out)
	}
	bg1Pub := filepath.Join(bg1Dir, "breakglass.pub")
	fp1, bg1Line := fingerprint(t, bg1Pub), bgKeyLine(t, bg1Pub)
	v2 := filepath.Join(keys, "v2")
	if out := bgCeremony(t, env, env.BundleDir, v2, "--breakglass-key", bg1Pub); !strings.Contains(out, "Break-glass key change: ADDED "+fp1+" ") {
		t.Fatalf("the ceremony that adds the break-glass key prints no ADDED line for %s:\n%s", fp1, out)
	}
	stop = bgInstall(t, env, v2, "2")
	a.refreshSpool(t)
	b.refreshSpool(t)
	stop()

	// 3. The first applies, with the signer stopped.
	if code, r, stderr := bgStart(t, a, runner).finish(t); code != 0 || r.SelfTest != "pass" || r.BreakglassWithheld != "" {
		t.Fatalf("host A's first apply: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if code, r, stderr := bgStart(t, b, bgOther).finish(t); code != 0 || r.SelfTest != "pass" || r.BreakglassWithheld != "" {
		t.Fatalf("host B's first apply: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	aRunner, aRunnerErr := va.dump(t, runner)
	aOther, aOtherErr := va.dump(t, bgManaged)
	shown := func(d map[string]string, err error, k string) string {
		if err != nil {
			return "sshd -T failed"
		}
		if v, ok := d[k]; ok {
			return strconv.Quote(v)
		}
		return "not shown"
	}
	t.Logf("FACT B9 AuthorizedKeysCommand %s: sshd -t (in the agent's apply) accepts AuthorizedKeysCommand none in the agent's Match block: yes; sshd -T -C user=<the block's account>: authorizedkeyscommand %s; for another account: %s (the global is %q)",
		version, shown(aRunner, aRunnerErr, "authorizedkeyscommand"), shown(aOther, aOtherErr, "authorizedkeyscommand"), bgKeysCommand)
	leaf("sshd_t_account_breakglass_paths_and_q3_lines", func(t *testing.T) {
		if aRunnerErr != nil {
			t.Fatal(aRunnerErr)
		}
		for k, v := range map[string]string{
			"trustedusercakeys":        filepath.Join(curA, apply.BreakglassCAFile),
			"revokedkeys":              filepath.Join(curA, apply.BreakglassKRLFile),
			"authorizedprincipalsfile": filepath.Join(curA, apply.BreakglassPrincipalsFile),
			"authenticationmethods":    "publickey",
			"authorizedkeysfile":       "none",
			"authorizedkeyscommand":    "none",
		} {
			if aRunner[k] != v {
				t.Errorf("sshd -T for the block's account: %s %q, want %q", k, aRunner[k], v)
			}
		}
	})
	leaf("sshd_t_other_account_main_paths_no_q3_lines", func(t *testing.T) {
		if aOtherErr != nil {
			t.Fatal(aOtherErr)
		}
		for k, v := range map[string]string{
			"trustedusercakeys":        filepath.Join(curA, apply.CAFile),
			"revokedkeys":              filepath.Join(curA, apply.KRLFile),
			"authorizedprincipalsfile": filepath.Join(curA, apply.PrincipalsDir, "%u"),
			"authorizedkeyscommand":    bgKeysCommand,
		} {
			if aOther[k] != v {
				t.Errorf("sshd -T for another account: %s %q, want %q", k, aOther[k], v)
			}
		}
		for _, k := range []string{"authenticationmethods", "authorizedkeysfile"} {
			if v := map[string]string{"authenticationmethods": "publickey", "authorizedkeysfile": "none"}[k]; aOther[k] == v {
				t.Errorf("sshd -T for another account: %s %q, the block's value", k, aOther[k])
			}
		}
	})
	dropA, dropAErr := bgRead(apply.Layout{Root: a.root}.DropIn())
	dropB, dropBErr := bgRead(apply.Layout{Root: b.root}.DropIn())
	leaf("dropin_match_block_names_the_flag_account", func(t *testing.T) {
		if dropAErr != nil || dropBErr != nil {
			t.Fatalf("the drop-ins: %v; %v", dropAErr, dropBErr)
		}
		for who, c := range map[string]struct {
			drop    []byte
			account string
		}{"host A": {dropA, runner}, "host B": {dropB, bgOther}} {
			if n := strings.Count(string(c.drop), "Match User "); n != 1 || !strings.Contains(string(c.drop), "Match User "+c.account+"\n") ||
				!strings.Contains(string(c.drop), "\tAuthorizedKeysCommand none\n") {
				t.Errorf("%s's drop-in, want one Match User %s block with AuthorizedKeysCommand none:\n%s", who, c.account, c.drop)
			}
		}
	})
	bg1Blob := strings.Fields(bg1Line)[1]
	// The main CA lists are read after the first applies, after the
	// replacement and after the removal; none may list a break-glass key.
	type caSnap struct {
		who, when string
		data      []byte
		keys      []string
	}
	var mainCAs []caSnap
	var mainCAErr error
	snapMainCAs := func(when string, keys ...string) {
		for _, h := range []struct{ who, cur string }{{"host A", curA}, {"host B", curB}} {
			data, err := bgRead(filepath.Join(h.cur, apply.CAFile))
			mainCAs = append(mainCAs, caSnap{h.who, when, data, keys})
			mainCAErr = errors.Join(mainCAErr, err)
		}
	}
	snapMainCAs("after the first applies", bg1Blob)
	bgFilesA := map[string][]byte{}
	var bgFilesAErr error
	for _, name := range []string{apply.BreakglassCAFile, apply.BreakglassKRLFile, apply.BreakglassPrincipalsFile} {
		data, err := bgRead(filepath.Join(curA, name))
		bgFilesA[name] = data
		bgFilesAErr = errors.Join(bgFilesAErr, err)
	}
	leaf("main_ca_list_never_lists_breakglass", func(t *testing.T) {
		if mainCAErr != nil {
			t.Fatal(mainCAErr)
		}
		if len(mainCAs) != 6 {
			t.Fatalf("%d main CA lists read, want 6 (two hosts, three times)", len(mainCAs))
		}
		for _, s := range mainCAs {
			for _, k := range s.keys {
				if strings.Contains(string(s.data), k) {
					t.Errorf("%s's main CA list %s lists a break-glass key:\n%s", s.who, s.when, s.data)
				}
			}
		}
	})
	leaf("block_files_are_the_agents", func(t *testing.T) {
		if bgFilesAErr != nil {
			t.Fatal(bgFilesAErr)
		}
		if got := string(bgFilesA[apply.BreakglassCAFile]); !strings.Contains(got, bg1Blob) {
			t.Errorf("host A's break-glass CA list does not list the key %s:\n%s", fp1, got)
		}
		if got := strings.Split(strings.TrimSpace(string(bgFilesA[apply.BreakglassPrincipalsFile])), "\n"); got[len(got)-1] != bgPrincipal {
			t.Errorf("host A's break-glass principals file ends %q, want %q", got[len(got)-1], bgPrincipal)
		}
		if n := len(bgFilesA[apply.BreakglassKRLFile]); n != 0 {
			t.Errorf("host A's break-glass KRL is %d bytes, want the zero-byte form", n)
		}
	})

	// 4. Offline: the signer and the server are stopped.
	bundleV2 := filepath.Join(v2, "bundle.json")
	bg1Cert, bg1ID := bgSign(t, "", "e2e-breakglass-1", bundleV2, "--key", filepath.Join(bg1Dir, "breakglass.age"), "--passphrase-fd", "3")
	aBG := bgSSH(t, va, src(), runner, bg1Cert...)
	aUser := bgSSH(t, va, src(), runner, userCert...)
	aPlain := bgSSH(t, va, src(), runner, plainArgs...)
	leaf("a_breakglass_logs_in", func(t *testing.T) {
		want(t, "the break-glass certificate for the block's account", aBG, "accepted", va)
		wantLogged(t, va, bg1ID)
	})
	leaf("a_user_ca_refused", func(t *testing.T) {
		want(t, "a user-CA certificate for the block's account", aUser, "refused", va)
	})
	leaf("a_plain_key_refused", func(t *testing.T) {
		want(t, "a plain key the global AuthorizedKeysFile lists, for the block's account", aPlain, "refused", va)
	})

	// The main KRL and CA list corrupted on both hosts, then restored.
	type saved struct {
		path string
		data []byte
		mode os.FileMode
	}
	save := func(path string) saved {
		data, err := os.ReadFile(path) //nolint:gosec // test fixture
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return saved{path, data, st.Mode().Perm()}
	}
	restore := func(s saved) {
		bgWrite(t, s.path, s.data)
		if err := os.Chmod(s.path, s.mode); err != nil {
			t.Fatal(err)
		}
	}
	var mains []saved
	for _, cur := range []string{curA, curB} {
		k, c := save(filepath.Join(cur, apply.KRLFile)), save(filepath.Join(cur, apply.CAFile))
		mains = append(mains, k, c)
		bgWrite(t, k.path, append(append([]byte{}, k.data...), 0x7f, 0, 0, 0, 0))
		bgWrite(t, c.path, append([]byte("garbage\n"), c.data...))
	}
	aCorruptBG := bgSSH(t, va, src(), runner, bg1Cert...)
	bCorruptUser := bgSSH(t, vb, src(), runner, userCert...)
	for _, s := range mains {
		restore(s)
	}
	leaf("a_main_files_corrupt_breakglass_logs_in", func(t *testing.T) {
		want(t, "the break-glass certificate with the main KRL and CA list corrupted", aCorruptBG, "accepted", va)
	})
	leaf("b_main_files_corrupt_user_ca_refused", func(t *testing.T) {
		want(t, "a user-CA certificate outside the block with the main KRL and CA list corrupted (the control)", bCorruptUser, "refused", vb)
	})

	// The block's principals file missing, then restored.
	princ := save(filepath.Join(curA, apply.BreakglassPrincipalsFile))
	if err := os.Remove(princ.path); err != nil {
		t.Fatal(err)
	}
	aPrincMissing := bgSSH(t, va, src(), runner, bg1Cert...)
	restore(princ)
	aPrincRestored := bgSSH(t, va, src(), runner, bg1Cert...)
	leaf("a_block_principals_missing_refuses", func(t *testing.T) {
		want(t, "the break-glass certificate with the block's principals file missing", aPrincMissing, "refused", va)
		want(t, "the break-glass certificate with the block's principals file restored", aPrincRestored, "accepted", va)
	})

	aCheckCode, aCheck, aCheckOut := bgCheck(t, a, runner)
	bCheckCode, bCheck, bCheckOut := bgCheck(t, b, bgOther)
	leaf("a_check_reports_usable", func(t *testing.T) {
		if w := "break-glass: usable, account " + runner; aCheck != w {
			t.Fatalf("check on host A (exit %d): %q, want %q\n%s", aCheckCode, aCheck, w, aCheckOut)
		}
	})
	leaf("b_check_reports_configured", func(t *testing.T) {
		if w := "break-glass: configured: NOT USABLE (breakglass_password_unusable), account " + bgOther; bCheck != w {
			t.Fatalf("check on host B (exit %d): %q, want %q\n%s", bCheckCode, bCheck, w, bCheckOut)
		}
	})

	// 5. The replacement (v3): an ed25519-sk key held by sk-dummy in
	// ssh-agent, custody fido.
	skSock := filepath.Join(shortTempDir(t), "agent.sock")
	_, skLog, skDone := startDaemon(t, "ssh-agent", envWithout("SSH_AUTH_SOCK"), filepath.Join(prefix, "bin", "ssh-agent"),
		"-D", "-a", skSock, "-P", filepath.Join(prefix, "libexec", "*"))
	waitFor(t, "ssh-agent socket", skDone, skLog, func() bool { return isSocket(skSock) })
	bg2Dir := filepath.Join(keys, "bg2")
	if err := os.MkdirAll(bg2Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	bg2 := filepath.Join(bg2Dir, "id_breakglass_sk")
	keygen := exec.Command(filepath.Join(prefix, "bin", "ssh-keygen"), "-q", "-t", "ed25519-sk", "-N", "", "-C", "breakglass-sk", "-w", provider, "-f", bg2) //nolint:gosec // G204: the harness build
	keygen.Env = envWithout("SSH_AUTH_SOCK")
	if out, err := keygen.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -t ed25519-sk: %v\n%s", err, out)
	}
	sshAdd(t, skSock, bg2)
	bg2Pub := filepath.Join(bg2Dir, "breakglass.pub")
	bgWrite(t, bg2Pub, []byte(bgKeyLine(t, bg2+".pub")+" custody=fido\n"))
	fp2, bg2Blob := fingerprint(t, bg2+".pub"), strings.Fields(bgKeyLine(t, bg2+".pub"))[1]
	v3 := filepath.Join(keys, "v3")
	if out := bgCeremony(t, env, v2, v3, "--breakglass-key", bg2Pub); !strings.Contains(out, "Break-glass key change: CHANGED "+fp1+" -> "+fp2+"\n") {
		t.Fatalf("the ceremony that replaces the break-glass key prints no CHANGED line from %s to %s:\n%s", fp1, fp2, out)
	}
	bg2Cert, bg2ID := bgSign(t, skSock, "e2e-breakglass-2", filepath.Join(v3, "bundle.json"), "--agent-key", fp2)
	stop = bgInstall(t, env, v3, "3")
	a.refreshSpool(t)
	stop()

	before := a.current(t)
	run := bgStart(t, a, runner)
	inter := bgWaitSwap(t, a, before)
	interCA, interCAErr := bgRead(filepath.Join(curA, apply.BreakglassCAFile))
	interOld := bgSSH(t, va, src(), runner, bg1Cert...)
	interNew := bgSSH(t, va, src(), runner, bg2Cert...)
	interHeld := a.current(t) == inter
	// Host B, still on v2, while A's agent waits: breakglass in the
	// runner's principals file, so that only the CA list refuses the
	// break-glass certificate there.
	bUser := bgSSH(t, vb, src(), runner, userCert...)
	bPlain := bgSSH(t, vb, src(), runner, plainArgs...)
	bPrinc := save(filepath.Join(curB, apply.PrincipalsDir, runner))
	bgWrite(t, bPrinc.path, append(append([]byte{}, bPrinc.data...), []byte(bgPrincipal+"\n")...))
	bBG := bgSSH(t, vb, src(), runner, bg1Cert...)
	restore(bPrinc)
	code, r, stderr := run.finish(t)
	if code != 0 || r.Intermediate == 0 || r.WaitedMS < int64(agentLoginGrace+30)*1000 || r.SelfTest != "pass" || r.BreakglassWithheld != "" {
		t.Fatalf("the replacement: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	replNew := bgSSH(t, va, src(), runner, bg2Cert...)
	replOld := bgSSH(t, va, src(), runner, bg1Cert...)
	snapMainCAs("after the replacement", bg1Blob, bg2Blob)
	leaf("intermediate_block_ca_list_empty", func(t *testing.T) {
		if !interHeld {
			t.Fatalf("current left the intermediate generation %s during its logins", inter)
		}
		if interCAErr != nil {
			t.Fatal(interCAErr)
		}
		if strings.Contains(string(interCA), bg1Blob) || strings.Contains(string(interCA), bg2Blob) {
			t.Fatalf("the intermediate's break-glass CA list lists a key:\n%s", interCA)
		}
		want(t, "the old key's certificate in the intermediate", interOld, "refused", va)
		want(t, "the new key's certificate in the intermediate", interNew, "refused", va)
	})
	leaf("a_new_fido_key_logs_in", func(t *testing.T) {
		want(t, "the new ed25519-sk key's certificate after the widening wait", replNew, "accepted", va)
		wantLogged(t, va, bg2ID)
	})
	leaf("a_old_key_refused_after_replacement", func(t *testing.T) {
		want(t, "the old key's certificate after the replacement", replOld, "refused", va)
	})
	leaf("b_user_ca_logs_in", func(t *testing.T) {
		want(t, "a user-CA certificate for an account outside the block", bUser, "accepted", vb)
	})
	leaf("b_plain_key_logs_in", func(t *testing.T) {
		want(t, "a plain key for an account outside the block", bPlain, "accepted", vb)
	})
	leaf("b_breakglass_refused", func(t *testing.T) {
		want(t, "the break-glass certificate for an account outside the block", bBG, "refused", vb)
	})

	// 6. The removal (v4): a narrowing, applied at once.
	v4 := filepath.Join(keys, "v4")
	if out := bgCeremony(t, env, v3, v4, "--breakglass-remove"); !strings.Contains(out, "Break-glass key change: REMOVED "+fp2+"\n") {
		t.Fatalf("the ceremony that removes the break-glass key prints no REMOVED line for %s:\n%s", fp2, out)
	}
	stop = bgInstall(t, env, v4, "4")
	a.refreshSpool(t)
	stop()
	if code, r, stderr := bgStart(t, a, runner).finish(t); code != 0 || r.WaitedMS >= int64(agentLoginGrace)*1000 || r.SelfTest != "pass" {
		t.Fatalf("the removal: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	dropRemoved, dropRemovedErr := bgRead(apply.Layout{Root: a.root}.DropIn())
	var leftOver []string
	for _, name := range []string{apply.BreakglassCAFile, apply.BreakglassKRLFile, apply.BreakglassPrincipalsFile} {
		if _, err := os.Lstat(filepath.Join(curA, name)); !errors.Is(err, os.ErrNotExist) {
			leftOver = append(leftOver, name)
		}
	}
	snapMainCAs("after the removal", bg1Blob, bg2Blob)
	// The runner gets a main principals file that lists breakglass, so
	// that after the removal only the main CA list refuses the
	// certificate; a user-CA certificate, which also carries breakglass,
	// logs in through that file (the control).
	aPrinc := filepath.Join(curA, apply.PrincipalsDir, runner)
	bgWrite(t, aPrinc, []byte(bgPrincipal+"\n"))
	removed := bgSSH(t, va, src(), runner, bg2Cert...)
	removedUser := bgSSH(t, va, src(), runner, userCert...)
	if err := os.Remove(aPrinc); err != nil {
		t.Fatal(err)
	}
	rmCheckCode, rmCheck, rmCheckOut := bgCheck(t, a, runner)
	leaf("removal_drops_block_and_files", func(t *testing.T) {
		if dropRemovedErr != nil {
			t.Fatal(dropRemovedErr)
		}
		if strings.Contains(string(dropRemoved), "Match User ") {
			t.Errorf("the drop-in after the removal still holds a Match block:\n%s", dropRemoved)
		}
		if len(leftOver) > 0 {
			t.Errorf("the generation after the removal still holds %q", leftOver)
		}
	})
	leaf("removed_key_refused", func(t *testing.T) {
		want(t, "a user-CA certificate for breakglass through the runner's main principals file (the control)", removedUser, "accepted", va)
		want(t, "the removed key's certificate, with breakglass in the runner's main principals file", removed, "refused", va)
	})
	leaf("removal_check_reports_none", func(t *testing.T) {
		if rmCheck != "break-glass: -" {
			t.Fatalf("check after the removal (exit %d): %q, want %q\n%s", rmCheckCode, rmCheck, "break-glass: -", rmCheckOut)
		}
	})

	for _, l := range leaves {
		t.Run(l.name, l.f)
	}
}
