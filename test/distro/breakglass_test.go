//go:build e2edistro && linux

package distro

import (
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/apply"
	"github.com/Labontese/certlease/internal/breakglass"
	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/trust"
)

// breakglassAccountSH is the runbook's break-glass account script
// (test/distro/breakglass-account.sh), carried in the test binary: run.sh
// copies only the files it names into the container.
//
//go:embed breakglass-account.sh
var breakglassAccountSH []byte

// The break-glass account of the matrix (03-14): the agent's default
// account, created by the runbook's script with bgPassword on its
// standard input; bgSudoers is the script's sudoers drop-in.
const (
	bgAccount  = apply.DefaultBreakglassAccount
	bgPassword = "distro break-glass password, not a secret" //nolint:gosec // G101: a test password, not a secret
	bgSudoers  = "/etc/sudoers.d/certlease-breakglass"
	bgSpec     = "user=" + bgAccount + ",host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
	otherSpec  = "user=" + account + ",host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
)

// createBreakglassAccount runs the runbook's break-glass account script
// for the image's family (run-in.sh exports it) with the password on
// standard input, and undoes the account, its home and its sudoers
// drop-in at cleanup.
func createBreakglassAccount(t *testing.T) {
	t.Helper()
	snapshotAccounts(t)
	family := os.Getenv("CERTLEASE_FAMILY")
	if family == "" {
		t.Fatal("CERTLEASE_FAMILY is required (run-in.sh exports it)")
	}
	script := filepath.Join(t.TempDir(), "breakglass-account.sh")
	if err := os.WriteFile(script, breakglassAccountSH, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(bgSudoers)
		_ = os.RemoveAll(filepath.Join("/home", bgAccount))
	})
	cmd := exec.Command("sh", script, family) //nolint:gosec // G204: the runbook's script under test
	cmd.Stdin = strings.NewReader(bgPassword + "\n")
	out, err := cmd.CombinedOutput()
	t.Logf("sh breakglass-account.sh %s:\n%s", family, out)
	if err != nil {
		t.Fatalf("sh breakglass-account.sh %s: %v", family, err)
	}
}

// session logs in as name from src with auth and runs command with stdin:
// it returns the session's output and exit status, or the error of a
// login or session that did not end with an exit status.
func (h *host) session(src, name string, auth []ssh.AuthMethod, command, stdin string) (string, int, error) {
	h.t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 10 * time.Second}
	conn, err := d.Dial("tcp", "127.0.0.1:22")
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	cfg := &ssh.ClientConfig{User: name, Auth: auth, HostKeyCallback: ssh.FixedHostKey(h.hostKey), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}}
	cc, chans, reqs, err := ssh.NewClientConn(conn, "127.0.0.1:22", cfg)
	if err != nil {
		return "", 0, fmt.Errorf("login: %w", err)
	}
	c := ssh.NewClient(cc, chans, reqs)
	defer func() { _ = c.Close() }()
	sess, err := c.NewSession()
	if err != nil {
		return "", 0, fmt.Errorf("session: %w", err)
	}
	sess.Stdin = strings.NewReader(stdin)
	out, err := sess.CombinedOutput(command)
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return string(out), 0, nil
	case errors.As(err, &ee):
		return string(out), ee.ExitStatus(), nil
	}
	return string(out), 0, fmt.Errorf("session: %w", err)
}

// refused reports whether err is sshd refusing every method offered.
func refused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

// triedRE is the method list of x/crypto/ssh's refusal: the client tries
// a method only when sshd offers it.
var triedRE = regexp.MustCompile(`attempted methods \[([^\]]*)\]`)

// triedMethods returns the methods the client tried before err, or "" if
// err is not such a refusal.
func triedMethods(err error) string {
	if err == nil {
		return ""
	}
	if m := triedRE.FindStringSubmatch(err.Error()); m != nil {
		return m[1]
	}
	return ""
}

// newSubject is a fresh Ed25519 key: its public key and a signer.
func newSubject(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return p, s
}

// certSigner is the auth method of key with certificate c.
func certSigner(t *testing.T, c *ssh.Certificate, key ssh.Signer) []ssh.AuthMethod {
	t.Helper()
	s, err := ssh.NewCertSigner(c, key)
	if err != nil {
		t.Fatal(err)
	}
	return []ssh.AuthMethod{ssh.PublicKeys(s)}
}

// authorize writes pub as the only line of name's authorized_keys, owned
// by name with the modes StrictModes yes accepts, and removes it at
// cleanup.
func authorize(t *testing.T, name string, pub ssh.PublicKey) {
	t.Helper()
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(u.HomeDir, ".ssh")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(file, ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, file} {
		if err := os.Lchown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
}

// breakglassLine is the break-glass line of certlease-agent check.
func breakglassLine(t *testing.T) string {
	t.Helper()
	_, _, stderr := agent(t, checkArgs()...)
	for _, l := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(l, "break-glass: ") {
			return l
		}
	}
	return ""
}

// TestDistroBreakglass (03-14, B10): the break-glass Match block against
// the distribution's own sshd, as root, with the agent's real drop-in. The
// genesis bundle carries a break-glass key from internal/breakglass, the
// runbook's script creates certlease-breakglass with a password and its
// sudoers line, and the agent applies with its default account. Then: the
// break-glass certificate logs in as the account and sshd logs its kbg1
// key ID; in the session sudo -n true fails and sudo -S true with the
// password succeeds; the certificate is refused as root and as the managed
// account, even with breakglass in that account's principals file; a
// certificate for the principal breakglass from the user CA is refused
// for the account, while a user-CA certificate logs in as the managed
// account (the control); with the main KRL corrupted the break-glass
// certificate still logs in and the user-CA certificate is refused; a
// password and a plain key in the account's authorized_keys are refused,
// while sshd offers the managed account a password or keyboard-interactive
// and the same key logs in as it (owner decision Q3, with its controls);
// and check reports the account usable, breakglass_account_locked after
// passwd -l, and usable again after passwd -u. Every login uses its own
// loopback source (OpenSSH 10.x PerSourcePenalties).
func TestDistroBreakglass(t *testing.T) {
	// The globals offer a password and keyboard-interactive, read before
	// any packaged line (sshd takes the first value), so that the refusal
	// of both for the account comes from the Match block alone (Q3) and
	// the managed account shows them offered (the control).
	h := newHost(t, true, hostEdit{config: prepend("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n")})
	pass := []byte("distro break-glass key passphrase")
	encrypted, pub, err := breakglass.GenerateKeyFile(rand.Reader, pass)
	if err != nil {
		t.Fatal(err)
	}
	key, err := breakglass.OpenKeyFile(encrypted, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	h.w.bundle.Breakglass = &trust.KeyEntry{Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: "software"}
	h.w.bundleDoc = h.w.canonical(h.w.bundle)
	if _, err := trust.ParseBundle(h.w.bundleDoc); err != nil {
		t.Fatalf("world bundle with the break-glass key: %v", err)
	}
	h.w.bundleSigs = h.w.sign(h.w.root, trust.NamespaceBundle, h.w.bundleDoc)
	h.w.publish(account, h.hostKey, "role:ops")
	h.enroll()
	createBreakglassAccount(t)

	code, out, _ := agent(t, applyArgs()...)
	if r := decode[apply.Report](t, out); code != 0 || r.SelfTest != "pass" || r.BreakglassWithheld != "" {
		t.Fatalf("apply --once: exit %d, %+v", code, r)
	}
	version, _ := exec.Command(sshdBin, "-V").CombinedOutput()
	d := sshdT(t, bgSpec)
	other := sshdT(t, otherSpec)
	t.Logf("FACT breakglass image=%s sshd=%s usepam=%q authenticationmethods=%q authorizedkeysfile=%q authorizedkeyscommand=%q; for %s: passwordauthentication=%q kbdinteractiveauthentication=%q",
		distro, strings.TrimSuffix(strings.Fields(strings.TrimSpace(string(version)) + " unknown")[0], ","),
		sshdT(t, "").One("usepam"), d.One("authenticationmethods"), d.One("authorizedkeysfile"), d.One("authorizedkeyscommand"),
		account, other.One("passwordauthentication"), other.One("kbdinteractiveauthentication"))
	for k, v := range map[string]string{
		"trustedusercakeys":        "/etc/ssh/certlease/current/" + apply.BreakglassCAFile,
		"revokedkeys":              "/etc/ssh/certlease/current/" + apply.BreakglassKRLFile,
		"authorizedprincipalsfile": "/etc/ssh/certlease/current/" + apply.BreakglassPrincipalsFile,
		"authenticationmethods":    "publickey",
		"authorizedkeysfile":       "none",
		"authorizedkeyscommand":    "none",
	} {
		if got := d.One(k); got != v {
			t.Errorf("sshd -T -C user=%s: %s %q, want %q", bgAccount, k, got, v)
		}
	}

	next := 19
	src := func() string {
		next++
		return "127.0.0." + strconv.Itoa(next)
	}
	subject, subjectKey := newSubject(t)
	c, err := key.Sign(rand.Reader, breakglass.Request{Bundle: h.w.bundle, Subject: subject, Operator: "distro", TTL: 30 * time.Minute, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	bg := certSigner(t, c, subjectKey)

	// The account's session: a login, then sudo with and without the
	// password.
	out, status, err := h.session(src(), bgAccount, bg, "sudo -n true", "")
	if err != nil || status == 0 {
		t.Errorf("sudo -n true as %s with the break-glass certificate: status %d, %v, want a login and a non-zero status:\n%s", bgAccount, status, err, out)
	}
	if out, status, err := h.session(src(), bgAccount, bg, "sudo -S true", bgPassword+"\n"); err != nil || status != 0 {
		t.Errorf("sudo -S true with the password: status %d, %v, want 0:\n%s", status, err, out)
	}
	if b, err := os.ReadFile(sshdLog); err != nil || !strings.Contains(string(b), "ID "+c.KeyId+" ") {
		t.Errorf("the sshd log has no line with ID %s: %v", c.KeyId, err)
	}

	// Refused as root and as the managed account; the managed account's
	// principals file lists breakglass meanwhile, so only the CA list
	// refuses it.
	if _, _, err := h.session(src(), "root", bg, "true", ""); !refused(err) {
		t.Errorf("the break-glass certificate as root: %v, want a refusal", err)
	}
	princ := "/etc/ssh/certlease/current/principals/" + account
	saved, err := os.ReadFile(princ) //nolint:gosec // G304: the generation under test
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(princ, append(append([]byte{}, saved...), cert.BreakglassPrincipal+"\n"...), 0o644); err != nil { //nolint:gosec // an existing file keeps its mode
		t.Fatal(err)
	}
	_, _, managedErr := h.session(src(), account, bg, "true", "")
	if err := os.WriteFile(princ, saved, 0o644); err != nil { //nolint:gosec // restore
		t.Fatal(err)
	}
	if !refused(managedErr) {
		t.Errorf("the break-glass certificate as %s, with breakglass in its principals file: %v, want a refusal", account, managedErr)
	}

	// A certificate for the principal breakglass under the break-glass
	// profile, signed by the user CA instead of the break-glass key.
	userSubject, userKey := newSubject(t)
	// The kbg1 key ID's issuance time is the request's Now (cert.Build).
	now := time.Now().Add(-time.Minute)
	uc, err := cert.Build(cert.Request{Profile: cert.BreakglassProfile(), Subject: userSubject, Principals: []string{cert.BreakglassPrincipal},
		Now: now, ValidFor: 30 * time.Minute, Serial: 77,
		BreakglassKeyID: cert.BreakglassKeyID{Operator: "distro", At: uint64(now.Unix()), Serial: 77}}, h.w.user, rand.Reader) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.session(src(), bgAccount, certSigner(t, uc, userKey), "true", ""); !refused(err) {
		t.Errorf("a user-CA certificate for the principal breakglass as %s: %v, want a refusal", bgAccount, err)
	}
	managed := []ssh.AuthMethod{ssh.PublicKeys(h.w.userCert(1, "role:ops"))}
	if _, status, err := h.session(src(), account, managed, "true", ""); err != nil || status != 0 {
		t.Errorf("a user-CA certificate as %s (the control): status %d, %v", account, status, err)
	}

	// The main KRL corrupted, then restored.
	krlFile := "/etc/ssh/certlease/current/" + apply.KRLFile
	krl, err := os.ReadFile(krlFile) //nolint:gosec // G304: the generation under test
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(krlFile, append(append([]byte{}, krl...), 0x7f, 0, 0, 0, 0), 0o644); err != nil { //nolint:gosec // an existing file keeps its mode
		t.Fatal(err)
	}
	_, bgStatus, bgErr := h.session(src(), bgAccount, bg, "true", "")
	_, _, userErr := h.session(src(), account, []ssh.AuthMethod{ssh.PublicKeys(h.w.userCert(2, "role:ops"))}, "true", "")
	if err := os.WriteFile(krlFile, krl, 0o644); err != nil { //nolint:gosec // restore
		t.Fatal(err)
	}
	if bgErr != nil || bgStatus != 0 {
		t.Errorf("the break-glass certificate with the main KRL corrupted: status %d, %v, want a login", bgStatus, bgErr)
	}
	if !refused(userErr) {
		t.Errorf("a user-CA certificate as %s with the main KRL corrupted (the control): %v, want a refusal", account, userErr)
	}

	// Owner decision Q3: no password and no plain key for the account.
	// Each method is tried alone: an sshd without PAM (Alpine) answers a
	// keyboard-interactive request with a failure that x/crypto/ssh reports
	// as an error, not as a refusal.
	pwOnly := []ssh.AuthMethod{ssh.Password(bgPassword)}
	kiOnly := []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i := range answers {
			answers[i] = bgPassword
		}
		return answers, nil
	})}
	try := func(name string, auth []ssh.AuthMethod) (string, error) {
		_, _, err := h.session(src(), name, auth, "true", "")
		return triedMethods(err), err
	}
	outcome := func(tried string, err error) string {
		switch {
		case tried != "":
			return "refused after [" + tried + "]"
		case err == nil:
			return "logged in"
		}
		return err.Error()
	}
	bgPw, bgPwErr := try(bgAccount, pwOnly)
	bgKi, bgKiErr := try(bgAccount, kiOnly)
	otherPw, otherPwErr := try(account, pwOnly)
	otherKi, otherKiErr := try(account, kiOnly)
	t.Logf("FACT breakglass Q3 image=%s: a password for %s: %s; keyboard-interactive: %s; for %s: a password: %s; keyboard-interactive: %s",
		distro, bgAccount, outcome(bgPw, bgPwErr), outcome(bgKi, bgKiErr), account, outcome(otherPw, otherPwErr), outcome(otherKi, otherKiErr))
	if !refused(bgPwErr) || bgPw != "none" {
		t.Errorf("a password login as %s: %v, want a refusal with no method but none tried", bgAccount, bgPwErr)
	}
	if !refused(bgKiErr) || bgKi != "none" {
		t.Errorf("a keyboard-interactive login as %s: %v, want a refusal with no method but none tried", bgAccount, bgKiErr)
	}
	if !refused(otherPwErr) || !strings.Contains(otherPw, "password") {
		t.Errorf("a password login as %s (the control): %v, want a refusal after the password was tried; without it the refusal for %s does not show Q3", account, otherPwErr, bgAccount)
	}
	plainPub, plainKey := newSubject(t)
	authorize(t, bgAccount, plainPub)
	authorize(t, account, plainPub)
	plain := []ssh.AuthMethod{ssh.PublicKeys(plainKey)}
	if _, _, err := h.session(src(), bgAccount, plain, "true", ""); !refused(err) {
		t.Errorf("a plain key in %s's authorized_keys: %v, want a refusal", bgAccount, err)
	}
	if _, status, err := h.session(src(), account, plain, "true", ""); err != nil || status != 0 {
		t.Errorf("the same plain key in %s's authorized_keys (the control): status %d, %v", account, status, err)
	}

	// The account check: usable, locked, usable again.
	usable := "break-glass: usable, account " + bgAccount
	if got := breakglassLine(t); got != usable {
		t.Errorf("check: %q, want %q", got, usable)
	}
	for _, step := range []struct{ flag, want string }{
		{"-l", "break-glass: configured: NOT USABLE (breakglass_account_locked), account " + bgAccount},
		{"-u", usable},
	} {
		if out, err := exec.Command("passwd", step.flag, bgAccount).CombinedOutput(); err != nil { //nolint:gosec // G204: the account under test
			t.Fatalf("passwd %s %s: %v: %s", step.flag, bgAccount, err, out)
		}
		if got := breakglassLine(t); got != step.want {
			t.Errorf("check after passwd %s: %q, want %q", step.flag, got, step.want)
		}
	}
}
