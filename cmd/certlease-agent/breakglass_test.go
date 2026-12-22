//go:build linux && !certlease_e2e

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
