//go:build linux && !certlease_e2e

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/apply"
	"github.com/Labontese/certlease/internal/cert"
)

// TestBreakglassAccountFlag (03-14, review of PR #185): preflight and
// check take --breakglass-account as run and apply do, validated by
// apply.CheckBreakglassAccount before anything is resolved or read. Both
// commands then fail later (the missing sshd or state directory), after
// the flags.
func TestBreakglassAccountFlag(t *testing.T) {
	base := t.TempDir()
	missing := []string{"--root", filepath.Join(base, "root"), "--state-dir", filepath.Join(base, "state"), "--sshd", filepath.Join(base, "no-sshd"), "--sshd-config", filepath.Join(base, "no-sshd_config")}
	agent := func(cmd string, args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := dispatch(context.Background(), append(append([]string{cmd}, args...), missing...), &stdout, &stderr)
		return code, stderr.String()
	}
	for _, cmd := range []string{"preflight", "check"} {
		t.Run(cmd, func(t *testing.T) {
			if _, msg := agent(cmd, "--breakglass-account", "emerg"); strings.Contains(msg, "flag provided but not defined") || strings.Contains(msg, "--breakglass-account:") {
				t.Fatalf("%s --breakglass-account emerg: %q", cmd, msg)
			}
			for _, bad := range []string{"Not Valid", "certlease-probe"} {
				code, msg := agent(cmd, "--breakglass-account", bad)
				if code != 2 || !strings.Contains(msg, "--breakglass-account: ") || !strings.Contains(msg, "breakglass_account_invalid") || strings.Contains(msg, "no-sshd") {
					t.Fatalf("%s --breakglass-account %q: exit %d, %q", cmd, bad, code, msg)
				}
				if _, err := os.Stat(filepath.Join(base, "state")); !os.IsNotExist(err) {
					t.Fatalf("%s: the state directory exists: %v", cmd, err)
				}
			}
		})
	}
}

// fakeSSHD is a shell script that answers sshd -V, -t and -T (with or
// without -C) as an sshd with a loopback listener and no trust settings.
const fakeSSHD = `#!/bin/sh
case "$1" in
-V) echo 'OpenSSH_10.5p1, OpenSSL 3.5.0 8 Apr 2025' >&2 ;;
-t) ;;
-T) printf '%s\n' 'port 22' 'listenaddress 127.0.0.1:22' 'logingracetime 120' 'pubkeyauthentication yes' \
	'trustedusercakeys none' 'revokedkeys none' 'authorizedprincipalsfile none' \
	'authorizedprincipalscommand none' 'authorizedprincipalscommanduser none' ;;
*) exit 1 ;;
esac
`

// bgAgentHost is a host for preflight and check under a temporary root:
// the fake sshd, an sshd_config, an ssh-keygen and a state directory; with
// bg, generation 1 holds the break-glass files (a CA key line, a zero-byte
// KRL and the break-glass principal), current names it, and passwd has no
// emergency account. It returns the commands' flags.
func bgAgentHost(t *testing.T, bg bool) []string {
	t.Helper()
	base := t.TempDir()
	root, state := filepath.Join(base, "root"), filepath.Join(base, "state")
	write := func(p, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(base, "sshd"), fakeSSHD, 0o700)
	write(filepath.Join(base, "ssh-keygen"), "#!/bin/sh\nexit 1\n", 0o700)
	write(filepath.Join(root, "etc", "ssh", "sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\n", 0o600)
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if bg {
		l := apply.Layout{Root: root, StateDir: state}
		pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(l.Gen(1), apply.BreakglassCAFile), string(ssh.MarshalAuthorizedKey(pub)), 0o600)
		write(filepath.Join(l.Gen(1), apply.BreakglassKRLFile), "", 0o600)
		write(filepath.Join(l.Gen(1), apply.BreakglassPrincipalsFile), cert.BreakglassPrincipal+"\n", 0o600)
		write(filepath.Join(state, "generations", "1.json"), `{"generation":1,"files":{}}`+"\n", 0o600)
		if err := os.Symlink("gen/1", l.Current()); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"--root", root, "--state-dir", state, "--sshd", filepath.Join(base, "sshd"),
		"--sshd-config", filepath.Join(root, "etc", "ssh", "sshd_config"), "--ssh-keygen", filepath.Join(base, "ssh-keygen")}
}

// TestBreakglassLine (03-14, B7): preflight and check print the
// break-glass line on stderr, report only, and leave stdout's JSON report
// as it was: its fields are still exactly the report's, and the exit
// status is the report's (preflight refuses the temporary root's
// sshd_config, check finds the hand-made generation's file drift, and
// check without a generation is a tool error with no report).
func TestBreakglassLine(t *testing.T) {
	missing := "break-glass: configured: NOT USABLE (breakglass_account_missing), account certlease-breakglass\n"
	for _, c := range []struct {
		cmd, name string
		bg        bool
		line      string
		code      int
	}{
		{"preflight", "no_field", false, "break-glass: -\n", 3},
		{"preflight", "configured", true, missing, 3},
		{"check", "no_field", false, "break-glass: -\n", 2},
		{"check", "configured", true, missing, 3},
	} {
		cmd := c.cmd
		t.Run(cmd+"/"+c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := dispatch(context.Background(), append([]string{cmd}, bgAgentHost(t, c.bg)...), &stdout, &stderr)
			if !strings.Contains(stderr.String(), c.line) || code != c.code {
				t.Fatalf("%s: exit %d, stderr %q, want exit %d and the line %q", cmd, code, stderr.String(), c.code, c.line)
			}
			if strings.Contains(stdout.String(), "break-glass") {
				t.Fatalf("%s: the break-glass line reached stdout: %s", cmd, stdout.String())
			}
			if c.code == 2 {
				if stdout.Len() != 0 {
					t.Fatalf("%s: a tool error printed a report: %s", cmd, stdout.String())
				}
				return
			}
			dec := json.NewDecoder(&stdout)
			dec.DisallowUnknownFields()
			var err error
			if cmd == "preflight" {
				err = dec.Decode(&apply.PreflightReport{})
			} else {
				err = dec.Decode(&apply.DriftReport{})
			}
			if err != nil {
				t.Fatalf("%s: stdout is not the report: %v", cmd, err)
			}
		})
	}
}
