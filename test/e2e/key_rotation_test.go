//go:build e2e && e2ekeyrotation

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/spool"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/signerclient"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// keyRotLine is logged once, as TestEmergencyCARotation's last statement,
// so that the lane's log shows the test ran to its end (03-13).
const keyRotLine = "emergency CA replacement: a fresh and a next user CA key took over, and the retired key revoked by key was refused by the host that kept the old bundle"

// keyRotFailedLogin is the start of the sshd log line (LogLevel VERBOSE)
// for a refused publickey login of user from src, which a certificate
// signed by a CA key that TrustedUserCAKeys does not list gets. A copy of
// caRotFailedLogin, which the e2ekeyrotation tag does not compile (03-13).
func keyRotFailedLogin(user, src string) string {
	return "Failed publickey for " + user + " from " + src + " port"
}

// keyRotKeyLine is the trust.FormatKey line of the OpenSSH .pub file path
// (a copy of caRotKeyLine, 03-13).
func keyRotKeyLine(t *testing.T, path string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return trust.FormatKey(pub)
}

// keyRotUserCALines are the user CA lines of the live user_ca_keys of h,
// in file order: the file also lists the machine CA keys, which are
// dropped (a copy of caRotUserCALines, 03-13).
func keyRotUserCALines(t *testing.T, h *agentHost, userCAs ...string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.root, "etc", "ssh", "certlease", "current", "user_ca_keys")) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		for _, u := range userCAs {
			if l == u {
				out = append(out, l)
			}
		}
	}
	return out
}

// keyRotCeremony runs root sign --prev prevDir (its recorded SHA-256
// prevSHA) with the root in rootAgent and the CA flags ca, into out: first
// with a wrong confirmation, which signs nothing, then with the real hash
// prefix. It returns the display. Then trust verify --prev checks the
// signed successor against the pin (a copy of caRotCeremony, 03-13).
func keyRotCeremony(t *testing.T, rootAgent, rootFP, rootsPub, prevDir, prevSHA, out string, ca ...string) string {
	t.Helper()
	sign := append([]string{"root", "sign", "--prev", prevDir, "--prev-sha256", prevSHA, "--roots", rootsPub, "--threshold", "1",
		"--policy", filepath.Join(prevDir, "policy.json"), "--out-dir", out, "--agent-key", rootFP}, ca...)
	code, display := certleaseWithAgent(t, rootAgent, append(sign, "--confirm", "00000000")...)
	if code != 1 || !strings.Contains(display, "nothing was signed") {
		t.Fatalf("root sign --prev %v with a wrong confirmation exited %d:\n%s", ca, code, display)
	}
	succ, err := os.ReadFile(filepath.Join(out, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := certleaseWithAgent(t, rootAgent, append(sign, "--confirm", trust.SHA256Hex(succ)[:8])...); code != 0 {
		t.Fatalf("root sign --prev %v exited %d:\n%s", ca, code, msg)
	}
	code, verified := runCertlease(t, "trust", "verify", "--prev", prevDir, "--prev-sha256", prevSHA, "--pin", rootFP, "--threshold", "1",
		"--bundle", filepath.Join(out, "bundle.json"), "--policy", filepath.Join(out, "policy.json"))
	if code != 0 || !strings.Contains(verified, "OK: successor of trust bundle") {
		t.Fatalf("trust verify --prev of %s exited %d:\n%s", out, code, verified)
	}
	return display + verified
}

// keyRotInstall installs the successor in dir on env's stopped signer and
// starts serve again; it returns the new stop function (a copy of
// caRotInstall, 03-13).
func keyRotInstall(t *testing.T, env *signerEnv, dir string, version string) func() {
	t.Helper()
	if code, out := env.signerCmd(t, "install-bundle", "--state-dir", env.StateDir,
		"--bundle", filepath.Join(dir, "bundle.json"), "--policy", filepath.Join(dir, "policy.json")); code != 0 ||
		!strings.Contains(out, "installed bundle version "+version) {
		t.Fatalf("install-bundle of %s exited %d:\n%s", dir, code, out)
	}
	return serveStoppable(t, env)
}

// keyRotDirectory builds an installation-bound directory as agentDirectory
// does (role ops with principal role:ops, host group lab mapping account to
// ops), with one host entry in host group lab per name in hosts, named by
// the host key in the .pub file hosts maps it to (03-13).
func keyRotDirectory(t *testing.T, env *signerEnv, account string, hosts map[string]string) []byte {
	t.Helper()
	d := &directory.Directory{Version: 1, Prev: trust.GenesisPrev, Users: []directory.User{}, Groups: []directory.Group{},
		Roles:          []directory.Role{{Name: "ops", Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{}, Users: []string{}, Groups: []string{}}},
		HostGroups:     []directory.HostGroup{{Name: "lab", Accounts: []directory.AccountMap{{Account: account, Roles: []string{"ops"}}}}},
		Hosts:          []directory.Host{},
		InstallationID: env.InstallationID,
	}
	for name, hostKeyPub := range hosts {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, hostKeyPub)))
		if err != nil {
			t.Fatal(err)
		}
		d.Hosts = append(d.Hosts, directory.Host{Name: name, HostGroup: "lab", Keys: []string{trust.FormatKey(key)}, Principals: []string{name}, Status: directory.StatusActive})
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

// keyRotSpool writes h's spool as refreshSpool does, but with the bundle
// and policy of st, a status saved earlier, in place of the signer's
// current ones: the host is held back on that bundle while it takes the
// signer's current directory and KRL (03-13).
func keyRotSpool(t *testing.T, h *agentHost, st *wire.StatusResponse) {
	t.Helper()
	ctx := context.Background()
	pol, err := trust.ParsePolicy(st.Policy)
	if err != nil {
		t.Fatal(err)
	}
	s := spool.State{
		Bundles:  map[uint64]spool.Doc{st.BundleVersion: {Body: st.Bundle, Sigs: st.BundleSigs}},
		Policies: map[uint64]spool.Doc{pol.Version: {Body: st.Policy, Sigs: st.PolicySigs}},
	}
	dir, err := signerclient.GetDirectory(ctx, h.signer.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if dir.Version > 0 {
		s.Directories = map[uint64]spool.Doc{dir.Version: {Body: dir.Directory, Sigs: dir.Sigs}}
	}
	k, err := signerclient.GetKRL(ctx, h.signer.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.KRL) > 0 {
		var m struct {
			Version uint64 `json:"krl_version"`
		}
		if err := json.Unmarshal(k.Manifest, &m); err != nil {
			t.Fatal(err)
		}
		s.KRLs = map[uint64]spool.KRLFiles{m.Version: {KRL: k.KRL, Manifest: k.Manifest, Sig: k.Sig}}
	}
	if err := spool.Write(h.spoolDr, s); err != nil {
		t.Fatal(err)
	}
}

// keyRotIntermediate waits for the intermediate generation of an apply
// started on h while current named before, and returns it: current has
// moved, and pending.json names what current names at step final, so that
// the next swap is the final one. what starts a failure message.
func keyRotIntermediate(t *testing.T, h *agentHost, what, before string) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for h.current(t) == before {
		if time.Now().After(deadline) {
			t.Fatalf("%s: current never moved to the intermediate generation", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
	mid := h.current(t)
	// The marker names that intermediate, and moves to step final right
	// after the swap.
	for {
		pending, err := os.ReadFile(filepath.Join(h.state, "pending.json"))
		var m struct {
			Intermediate uint64 `json:"intermediate"`
			Step         string `json:"step"`
		}
		if err == nil && json.Unmarshal(pending, &m) == nil && "gen/"+strconv.FormatUint(m.Intermediate, 10) == mid && m.Step == "final" {
			return mid
		}
		if time.Now().After(deadline) || h.current(t) != mid {
			t.Fatalf("%s: while current names %s, pending.json = %s (%v); want that intermediate at step final", what, mid, pending, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestEmergencyCARotation (03-13, D-14, KEY-08, REVOKE-01) replaces a
// compromised user CA key end to end, with the real binaries, a
// certlease-server and two hosts whose sshd certlease-agent drives. The
// active key is refused as a key revocation. A freshly prepared key
// replaces it in one root ceremony (a wrong fingerprint refused first):
// host A, which applies the successor, refuses the old CA's certificate
// and, after one intermediate step of LoginGraceTime plus 30 s in which
// neither key is trusted, accepts the new one. The retired key is then
// revoked by key, and host B, which kept the old bundle, refuses the old
// CA's certificate through the KRL alone. A next key is then added through
// one more intermediate step, in which host A has the new KRL and still
// trusts the fresh key only; its promotion replaces the fresh key with no
// wait, and the exported log verifies across all of it (the
// e2e-keyrotation lane, 9.5p1 and 10.5p1).
func TestEmergencyCARotation(t *testing.T) {
	// 1. Setup: the server and a stoppable signer, the admin's CLI, the
	// root, two hosts named in one directory, and c1 on both.
	login := currentUser(t)
	env := startServerEnv(t, serverOpts{PoPHosts: true, StoppableSigner: true})
	sg := env.Signer
	admin := adminCLI(t, env, sg.AdminFingerprint)
	keys := t.TempDir()
	rootAgent, rootFP, rootsPub := sg.RootAgent, sg.RootFingerprints[0], filepath.Join(filepath.Dir(sg.BundleDir), "roots.pub")
	hA := newAgentHost(t, sg)
	hB := newAgentHost(t, sg)
	installAgentDirectory(t, sg, keyRotDirectory(t, sg, login, map[string]string{"web1": hA.sshd.hostKey, "web2": hB.sshd.hostKey}))
	c1 := issueAgentCert(t, sg, "c1", "role:ops")
	for _, h := range []struct {
		name string
		h    *agentHost
	}{{"A", hA}, {"B", hB}} {
		h.h.refreshSpool(t)
		if code, r, stderr := h.h.apply(t); code != 0 || !r.Reloaded || r.SelfTest != "pass" {
			t.Fatalf("step 1: the first install on host %s: exit %d, report %+v\nstderr:\n%s", h.name, code, r, stderr)
		}
		h.h.wantAccepted(t, "step 1: c1 after the first install on host "+h.name, c1, login)
	}
	gen1, fp1 := keyRotKeyLine(t, sg.UserCAPub), fingerprint(t, sg.UserCAPub)

	// 2. The active key is refused as a key (admin request 1).
	code, out, errOut := env.certlease(t, admin, "", "revoke", "key", sg.UserCAPub, "--reason", "e2e active CA key")
	if both := out + errOut; code == 0 || !strings.Contains(both, "an active or next CA key") || !strings.Contains(both, "nothing was revoked") {
		t.Fatalf("step 2: certlease revoke key of the active user CA key exited %d, want a refusal naming an active or next CA key:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	// 3. Prepare generation 2 with the signer stopped, refuse a wrong
	// fingerprint, sign the emergency successor and install it. Host B's
	// status is saved first: it keeps that bundle from here on.
	old, err := signerclient.Status(context.Background(), sg.Socket)
	if err != nil {
		t.Fatalf("step 3: status for host B: %v", err)
	}
	env.StopSigner()
	k2 := filepath.Join(keys, "user_g2")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "user-g2", "-f", k2)
	sshAdd(t, sg.RoleAgent, k2)
	fp2, gen2 := fingerprint(t, k2+".pub"), keyRotKeyLine(t, k2+".pub")
	prepared2 := filepath.Join(keys, "user-g2.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "user", "--key", fp2, "--out", prepared2); code != 0 ||
		!strings.Contains(out, "role user generation 2 "+fp2) {
		t.Fatalf("step 3: ca-rotate prepare of generation 2 exited %d:\n%s", code, out)
	}
	v1, err := os.ReadFile(filepath.Join(sg.BundleDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(keys, "succ-wrong-fp")
	if code, out := certleaseWithAgent(t, rootAgent, "root", "sign", "--prev", sg.BundleDir, "--prev-sha256", trust.SHA256Hex(v1),
		"--roots", rootsPub, "--threshold", "1", "--policy", filepath.Join(sg.BundleDir, "policy.json"), "--out-dir", wrong,
		"--agent-key", rootFP, "--ca-emergency", "user="+prepared2, "--ca-emergency-fingerprint", "user="+rootFP, "--confirm", "00000000"); code != 1 ||
		!strings.Contains(out, "ca_emergency_fingerprint_mismatch") {
		t.Fatalf("step 3: root sign with a wrong --ca-emergency-fingerprint exited %d, want 1 and ca_emergency_fingerprint_mismatch:\n%s", code, out)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("step 3: %s exists after the refused root sign (stat error %v)", wrong, err)
	}
	succ := filepath.Join(keys, "succ-emergency-fresh")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, sg.BundleDir, trust.SHA256Hex(v1), succ,
		"--ca-emergency", "user="+prepared2, "--ca-emergency-fingerprint", "user="+fp2)
	for _, want := range []string{
		"CA user gen 1 " + fp1 + ": active -> retired; EMERGENCY: retired without a drain\n",
		"CA user gen 2 " + fp2 + ": none -> active\n",
	} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 3: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	stop := keyRotInstall(t, sg, succ, "2")
	c2 := issueAgentCert(t, sg, "c2", "role:ops")
	if got := parseCertInfo(t, sshKeygen(t, "-L", "-f", c2.cert)).signingCAFP; got != fp2 {
		t.Fatalf("step 3: c2 is signed by CA %s, want generation 2's %s", got, fp2)
	}

	// 4. Host A applies the fresh replacement through one intermediate
	// step, in which neither user CA key is trusted.
	hA.refreshSpool(t)
	before := hA.current(t)
	run := hA.start(t)
	mid := keyRotIntermediate(t, hA, "step 4", before)
	// Neither user CA key is in the intermediate's user CA file.
	if got := keyRotUserCALines(t, hA, gen1, gen2); len(got) != 0 {
		t.Fatalf("step 4: while current names %s, live user CA lines of host A %q, want none", mid, got)
	}
	hA.wantRefused(t, "step 4: c1 while current names the intermediate", c1, login, "127.0.0.2", keyRotFailedLogin(login, "127.0.0.2"))
	hA.wantRefused(t, "step 4: c2 while current names the intermediate", c2, login, "127.0.0.3", keyRotFailedLogin(login, "127.0.0.3"))
	code, r, stderr := run.finish(t)
	if code != 0 || r.Intermediate == 0 || r.WaitedMS < int64(agentLoginGrace+30)*1000 || r.SelfTest != "pass" || r.Reloaded {
		t.Fatalf("step 4: the emergency successor on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	hA.wantAccepted(t, "step 4: c2 after the final swap", c2, login)
	hA.wantRefused(t, "step 4: c1 after the final swap", c1, login, "127.0.0.4", keyRotFailedLogin(login, "127.0.0.4"))
	if got := keyRotUserCALines(t, hA, gen1, gen2); len(got) != 1 || got[0] != gen2 {
		t.Fatalf("step 4: live user CA lines of host A %q, want generation 2 only", got)
	}

	// 5. Host B, which kept the old bundle, still accepts c1.
	hB.wantAccepted(t, "step 5: c1 on host B, which kept the old bundle", c1, login)

	// 6. Revocation by key: the new active key is refused (admin request
	// 2), the retired one is revoked (admin request 3).
	code, out, errOut = env.certlease(t, admin, "", "revoke", "key", k2+".pub", "--reason", "e2e new active CA key")
	if both := out + errOut; code == 0 || !strings.Contains(both, "an active or next CA key") {
		t.Fatalf("step 6: certlease revoke key of the new active user CA key exited %d, want a refusal naming an active or next CA key:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	code, out, errOut = env.certlease(t, admin, "", "revoke", "key", sg.UserCAPub, "--reason", "e2e retired CA key")
	wantLine := "This is the user CA key of generation 1, retired in trust bundle v2: every certificate it signed is refused, valid ones too, wherever this KRL is applied; the key takes one of the KRL's 1000 explicit-key slots for good."
	if code != 0 || !strings.Contains(out, "The server reports key "+fp1+" revoked") || !strings.Contains(out, wantLine) {
		t.Fatalf("step 6: certlease revoke key of the retired user CA key exited %d, want 0 with %q:\nstdout:\n%s\nstderr:\n%s\nserver log:\n%s", code, wantLine, out, errOut, env.Stderr.String())
	}

	// 7. Host B, still on the old bundle, takes the new KRL and refuses c1
	// through it alone; host A applies the same KRL and keeps c2.
	keyRotSpool(t, hB, old)
	if code, r, stderr := hB.apply(t); code != 0 || r.SelfTest != "pass" {
		t.Fatalf("step 7: the KRL under the old bundle on host B: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hB, gen1, gen2); len(got) != 1 || got[0] != gen1 {
		t.Fatalf("step 7: live user CA lines of host B %q, want generation 1 only", got)
	}
	hB.wantRefused(t, "step 7: c1 on host B through the KRL", c1, login, "127.0.0.5", logRevoked)
	if code, out := sshKeygenQ(t, filepath.Join(hB.root, "etc", "ssh", "certlease", "current", "revoked.krl"), c1.cert); code != 1 || !strings.Contains(out, "REVOKED") {
		t.Fatalf("step 7: ssh-keygen -Q of host B's live KRL and c1 exited %d, want 1 and REVOKED:\n%s", code, out)
	}
	hA.refreshSpool(t)
	if code, r, stderr := hA.apply(t); code != 0 {
		t.Fatalf("step 7: the KRL on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	hA.wantAccepted(t, "step 7: c2 on host A after the KRL", c2, login)

	// 8. The next-key replacement: ceremony 1 adds generation 3 as next,
	// which host A takes through an intermediate step, then an emergency
	// promotes it, with no wait on host A.
	stop()
	k3 := filepath.Join(keys, "user_g3")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "user-g3", "-f", k3)
	sshAdd(t, sg.RoleAgent, k3)
	fp3, gen3 := fingerprint(t, k3+".pub"), keyRotKeyLine(t, k3+".pub")
	prepared3 := filepath.Join(keys, "user-g3.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "user", "--key", fp3, "--out", prepared3); code != 0 ||
		!strings.Contains(out, "role user generation 3 "+fp3) {
		t.Fatalf("step 8: ca-rotate prepare of generation 3 exited %d:\n%s", code, out)
	}
	v2, err := os.ReadFile(filepath.Join(succ, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	next3 := filepath.Join(keys, "succ-next")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, succ, trust.SHA256Hex(v2), next3,
		"--ca-next", "user="+prepared3, "--ca-next-fingerprint", "user="+fp3)
	if n := strings.Count(out, "CA user gen 3 "+fp3+": none -> next\n"); n != 2 {
		t.Fatalf("step 8: root sign and trust verify print the next line %d times, want once each:\n%s", n, out)
	}
	stop = keyRotInstall(t, sg, next3, "3")
	// The new bundle brings a KRL with other bytes, since the KRL states the
	// bundle, and the agent adds no access in the swap that changes the KRL.
	hA.refreshSpool(t)
	liveKRL := filepath.Join(hA.root, "etc", "ssh", "certlease", "current", "revoked.krl")
	oldKRL, err := os.ReadFile(liveKRL) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	newKRL, err := signerclient.GetKRL(context.Background(), sg.Socket)
	if err != nil {
		t.Fatalf("step 8: %v", err)
	}
	before = hA.current(t)
	run = hA.start(t)
	mid = keyRotIntermediate(t, hA, "step 8", before)
	midKRL, err := os.ReadFile(liveKRL) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(midKRL, oldKRL) || !bytes.Equal(midKRL, newKRL.KRL) {
		t.Fatalf("step 8: while current names %s, the live KRL of host A is the one before this apply: %t, the signer's new one: %t, want false and true",
			mid, bytes.Equal(midKRL, oldKRL), bytes.Equal(midKRL, newKRL.KRL))
	}
	if got := keyRotUserCALines(t, hA, gen1, gen2, gen3); len(got) != 1 || got[0] != gen2 {
		t.Fatalf("step 8: while current names %s, live user CA lines of host A %q, want generation 2 only", mid, got)
	}
	hA.wantAccepted(t, "step 8: c2 while current names the intermediate", c2, login)
	if got := hA.current(t); got != mid {
		t.Fatalf("step 8: current moved from the intermediate %s to %s during its checks", mid, got)
	}
	code, r, stderr = run.finish(t)
	if code != 0 || r.Intermediate == 0 || r.WaitedMS < int64(agentLoginGrace+30)*1000 || r.SelfTest != "pass" || r.Reloaded {
		t.Fatalf("step 8: the next key on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hA, gen2, gen3); len(got) != 2 || got[0] != gen2 || got[1] != gen3 {
		t.Fatalf("step 8: live user CA lines of host A %q, want generation 2 then generation 3", got)
	}
	stop()
	v3, err := os.ReadFile(filepath.Join(next3, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	promoted := filepath.Join(keys, "succ-emergency-next")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, next3, trust.SHA256Hex(v3), promoted, "--ca-emergency", "user")
	for _, want := range []string{
		"CA user gen 2 " + fp2 + ": active -> retired; EMERGENCY: retired without a drain\n",
		"CA user gen 3 " + fp3 + ": next -> active\n",
	} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 8: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	_ = keyRotInstall(t, sg, promoted, "4") // serve stops at the test's cleanup
	hA.refreshSpool(t)
	code, r, stderr = hA.apply(t)
	if code != 0 || r.Intermediate != 0 || r.WaitedMS >= int64(agentLoginGrace)*1000 || r.Reloaded || r.SelfTest != "pass" {
		t.Fatalf("step 8: the promoted next key on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hA, gen1, gen2, gen3); len(got) != 1 || got[0] != gen3 {
		t.Fatalf("step 8: live user CA lines of host A %q, want generation 3 only", got)
	}
	c3 := issueAgentCert(t, sg, "c3", "role:ops")
	hA.wantAccepted(t, "step 8: c3 at once", c3, login)
	hA.wantRefused(t, "step 8: c2 after its key was retired", c2, login, "127.0.0.6", keyRotFailedLogin(login, "127.0.0.6"))

	// 9. The exported log verifies, and the bundle in force lists user
	// generations 1 and 2 retired and 3 active.
	if code, out := auditVerifyPins(t, sg.RootFingerprints, sg.exportLog(t), "--installation-id", sg.InstallationID); code != 0 ||
		!strings.Contains(out, "trust bundle v4") {
		t.Fatalf("step 9: audit verify exited %d:\n%s", code, out)
	}
	st, err := signerclient.Status(context.Background(), sg.Socket)
	if err != nil {
		t.Fatalf("step 9: %v", err)
	}
	b, err := trust.ParseBundle(st.Bundle)
	if err != nil {
		t.Fatalf("step 9: %v", err)
	}
	var users []trust.CAEntry
	for _, e := range b.CAs {
		if e.Role == "user" {
			users = append(users, e)
		}
	}
	want := []struct {
		gen   uint32
		state string
		key   string
	}{{1, "retired", gen1}, {2, "retired", gen2}, {3, "active", gen3}}
	if len(users) != len(want) {
		t.Fatalf("step 9: the bundle in force lists user entries %+v, want generations 1 and 2 retired and 3 active", users)
	}
	for i, w := range want {
		if users[i].Generation != w.gen || users[i].State != w.state || users[i].Key != w.key {
			t.Fatalf("step 9: the bundle in force lists user entries %+v, want generations 1 and 2 retired and 3 active", users)
		}
	}
	t.Log(keyRotLine)
}

// logRotLine is logged once, as TestLogKeyRotation's last statement, so
// that the lane's log shows the test ran to its end (03-13b).
const logRotLine = "log-key rotation: log generation 2 took over under its seal, the export across the change verified, and the signer restarted twice on the new key"

// logRotExport is an export-log file read line by line: the leaf lines'
// kinds and bundle versions, and the checkpoint line's note and seals
// (03-13b).
type logRotExport struct {
	kinds    []string
	versions []uint64 // bundle_version of a bundle_install line, else 0
	note     string
	seals    []string
}

// readLogRotExport parses the export-log file path.
func readLogRotExport(t *testing.T, path string) logRotExport {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	var e logRotExport
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, l := range lines {
		var line struct {
			Decoded    json.RawMessage `json:"decoded"`
			Checkpoint string          `json:"checkpoint"`
			Seals      []string        `json:"seals"`
		}
		if err := json.Unmarshal([]byte(l), &line); err != nil {
			t.Fatalf("export line %d: %v", i, err)
		}
		if i == len(lines)-1 {
			e.note, e.seals = line.Checkpoint, line.Seals
			break
		}
		var d struct {
			Kind          string `json:"kind"`
			BundleVersion uint64 `json:"bundle_version"`
		}
		if err := json.Unmarshal(line.Decoded, &d); err != nil {
			t.Fatalf("export line %d: %v", i, err)
		}
		e.kinds, e.versions = append(e.kinds, d.Kind), append(e.versions, d.BundleVersion)
	}
	return e
}

// noteHead is the origin line and the size line of a signed checkpoint
// note.
func noteHead(note string) (origin, size string) {
	l := strings.SplitN(note, "\n", 3)
	if len(l) < 3 {
		return "", ""
	}
	return l[0], l[1]
}

// TestLogKeyRotation (03-13b, D-14, KEY-08) rotates the log key end to
// end with the real binaries, as docs/runbooks/ca-rotation.md "Rotating
// the log key" does: export E1, prepare log generation 2 with the signer
// stopped, root sign --log-rotate (a wrong fingerprint refused first),
// install with --previous E1 (refused without it), start, issue, export
// E2. E2's checkpoint line carries the old key's seal of the change, the
// new key's log_key_handover entry follows the change, and audit verify of
// E2, with and without --previous E1, names generation 2 as the signer of
// the final checkpoint. The signer then restarts once more and issues
// (the e2e-keyrotation lane, 9.5p1 and 10.5p1).
func TestLogKeyRotation(t *testing.T) {
	// 1. A signer under a generated root, c1, and E1, the export taken
	// before anything of the rotation (the install's --previous).
	login := currentUser(t)
	keys := t.TempDir()
	sg := prepareSigner(t, bootstrapOpts{})
	stop := serveStoppable(t, sg)
	rootFP, rootsPub := sg.RootFingerprints[0], filepath.Join(filepath.Dir(sg.BundleDir), "roots.pub")
	issueAgentCert(t, sg, "c1", login)
	e1 := sg.exportLog(t)
	fp1 := fingerprint(t, sg.LogPub)
	v1, err := os.ReadFile(filepath.Join(sg.BundleDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.ParseBundle(v1)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Prepare log generation 2 with the signer stopped, then serve on.
	stop()
	k2 := filepath.Join(keys, "log_g2")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "log-g2", "-f", k2)
	sshAdd(t, sg.RoleAgent, k2)
	fp2 := fingerprint(t, k2+".pub")
	prepared := filepath.Join(keys, "log-g2.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "log", "--key", fp2, "--out", prepared); code != 0 ||
		!strings.Contains(out, "role log generation 2 "+fp2) {
		t.Fatalf("step 2: ca-rotate prepare --role log exited %d:\n%s", code, out)
	}
	stop = serveStoppable(t, sg)

	// 3. The ceremony: a wrong fingerprint is refused before anything is
	// written; the right one signs, and root sign and trust verify each
	// print the log key's change and the unchanged ops key.
	wrong := filepath.Join(keys, "succ-wrong-fp")
	if code, out := certleaseWithAgent(t, sg.RootAgent, "root", "sign", "--prev", sg.BundleDir, "--prev-sha256", trust.SHA256Hex(v1),
		"--roots", rootsPub, "--threshold", "1", "--policy", filepath.Join(sg.BundleDir, "policy.json"), "--out-dir", wrong,
		"--agent-key", rootFP, "--log-rotate", prepared, "--log-rotate-fingerprint", rootFP, "--confirm", "00000000"); code != 1 ||
		!strings.Contains(out, "log_rotate_fingerprint_mismatch") {
		t.Fatalf("step 3: root sign with a wrong --log-rotate-fingerprint exited %d, want 1 and log_rotate_fingerprint_mismatch:\n%s", code, out)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("step 3: %s exists after the refused root sign (stat error %v)", wrong, err)
	}
	succ := filepath.Join(keys, "succ-log-rotate")
	out := keyRotCeremony(t, sg.RootAgent, rootFP, rootsPub, sg.BundleDir, trust.SHA256Hex(v1), succ,
		"--log-rotate", prepared, "--log-rotate-fingerprint", fp2)
	for _, want := range []string{"Log key change: CHANGED " + fp1 + " -> " + fp2 + ", new origin ", "Ops key change: unchanged\n", "CA entries: unchanged\n"} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 3: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	v2, err := os.ReadFile(filepath.Join(succ, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.ParseBundle(v2)
	if err != nil {
		t.Fatal(err)
	}

	// 4. The install with the signer stopped: refused without --previous,
	// then installed with --previous E1, as the switch's install is.
	stop()
	install := []string{"install-bundle", "--state-dir", sg.StateDir, "--bundle", filepath.Join(succ, "bundle.json"), "--policy", filepath.Join(succ, "policy.json")}
	if code, out := sg.signerCmd(t, install...); code == 0 || !strings.Contains(out, "install_previous_required") {
		t.Fatalf("step 4: install-bundle of the log-key change without --previous exited %d, want install_previous_required:\n%s", code, out)
	}
	if code, out := sg.signerCmd(t, append(install, "--previous", e1)...); code != 0 ||
		!strings.Contains(out, "installed bundle version 2") || !strings.Contains(out, "log         "+fp2+" ") {
		t.Fatalf("step 4: install-bundle --previous of the log-key change exited %d, want version 2 with log key %s:\n%s", code, fp2, out)
	}

	// 5. The first restart on the new key, an issuance and E2.
	stop = serveStoppable(t, sg)
	issueAgentCert(t, sg, "c2", login)
	e2 := sg.exportLog(t)
	x := readLogRotExport(t, e2)
	at := -1
	for i, k := range x.kinds {
		if k == "bundle_install" && x.versions[i] == 2 {
			at = i
		}
	}
	if at < 0 || at+1 >= len(x.kinds) || x.kinds[at+1] != "log_key_handover" {
		t.Fatalf("step 5: E2's entries %q (bundle versions %v): want bundle v2's bundle_install followed by log_key_handover", x.kinds, x.versions)
	}
	if len(x.seals) != 1 {
		t.Fatalf("step 5: E2's checkpoint line carries %d seals, want the one of the change at entry %d", len(x.seals), at)
	}
	if origin, size := noteHead(x.seals[0]); origin != b1.Log.Origin || size != strconv.Itoa(at+1) {
		t.Fatalf("step 5: E2's seal is of origin %q and size %q, want the old key's origin %q and size %d", origin, size, b1.Log.Origin, at+1)
	}
	if origin, _ := noteHead(x.note); origin != b2.Log.Origin {
		t.Fatalf("step 5: E2's final checkpoint is of origin %q, want the new key's %q", origin, b2.Log.Origin)
	}
	signedBy := "checkpoint signed by: " + fp2 + " (the log key of the trust bundle in force)\n"
	for _, extra := range [][]string{nil, {"--previous", e1}} {
		if code, out := auditVerify(t, sg, e2, extra...); code != 0 || !strings.Contains(out, "trust bundle v2") || !strings.Contains(out, signedBy) {
			t.Fatalf("step 5: audit verify %v of E2 exited %d, want 0 naming trust bundle v2 and %q:\n%s", extra, code, signedBy, out)
		}
	}

	// 6. The second restart, and an issuance.
	stop()
	_ = serveStoppable(t, sg) // serve stops at the test's cleanup
	issueAgentCert(t, sg, "c3", login)
	if code, out := auditVerify(t, sg, sg.exportLog(t), "--previous", e2); code != 0 || !strings.Contains(out, signedBy) {
		t.Fatalf("step 6: audit verify --previous E2 of the export after the second restart exited %d:\n%s", code, out)
	}
	t.Log(logRotLine)
}

// opsRotLine is logged once, as TestOpsKeyRotation's last statement, so
// that the lane's log shows the test ran to its end (03-13c).
const opsRotLine = "ops-key rotation: ops generation 2 took over through one ceremony, certlease-server kept its old-key copy as the floor across a restart, and the host followed with revocations on both sides"

// opsRotKRLBound is how long after certlease-server's restart its KRL
// route may take to answer 200 with a KRL under the new ops key: the design
// bound is about 10 s (statusTTL plus krlTTL), and 30 s is the test's
// (03-13c).
const opsRotKRLBound = 30 * time.Second

// keyRotKRLPublished is the KRL version in certlease revoke's answer line.
var keyRotKRLPublished = regexp.MustCompile(`revoked: KRL v([0-9]+) published`)

// keyRotServe starts certlease-signer serve on env's state as
// serveStoppable does, and also returns the signer's log, which the
// ops-key rotation reads for its start publish (03-13c).
func keyRotServe(t *testing.T, env *signerEnv) (stop func(), log *syncBuffer) {
	t.Helper()
	cmd, log, done := startDaemon(t, "certlease-signer", envWithout("SSH_AUTH_SOCK"), signerBin,
		"serve", "--state-dir", env.StateDir, "--socket", env.Socket, "--allow-uid", strconv.Itoa(os.Getuid()))
	waitFor(t, "signer socket", done, log, func() bool { return isSocket(env.Socket) })
	return func() {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("stop serve: %v", err)
		}
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatalf("serve did not exit after SIGTERM:\n%s", log.String())
		}
	}, log
}

// keyRotStopServer stops env's certlease-server with SIGTERM and waits
// for it to exit (03-13c).
func keyRotStopServer(t *testing.T, env *serverEnv) {
	t.Helper()
	if err := env.Cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("stop certlease-server: %v", err)
	}
	select {
	case <-env.Done:
	case <-time.After(15 * time.Second):
		t.Fatalf("certlease-server did not exit after SIGTERM:\n%s", env.Stderr.String())
	}
}

// keyRotStartServer starts certlease-server again with startServerEnv's
// arguments: the same port, agent port, TLS leaf, signer socket and state
// directory, so the enrolled host's fetcher and the admin's CLI reach it as
// before and it reads the KRL copy it kept. It waits until /healthz
// answers 200 and returns the moment the process was started (03-13c).
func keyRotStartServer(t *testing.T, env *serverEnv) time.Time {
	t.Helper()
	args := []string{"serve", "--listen", "127.0.0.1:" + strconv.Itoa(env.Port), "--tls-cert", env.CA.CertPath, "--tls-key", env.CA.KeyPath,
		"--signer-socket", env.Signer.Socket, "--state-dir", env.StateDir}
	if env.AgentPort != 0 {
		args = append(args, "--agent-listen", "127.0.0.1:"+strconv.Itoa(env.AgentPort))
	}
	started := time.Now()
	env.Cmd, env.Stderr, env.Done = startDaemon(t, "certlease-server (restarted)", envWithout("SSH_AUTH_SOCK"), serverBin, args...)
	waitFor(t, "certlease-server /healthz after the restart", env.Done, env.Stderr, func() bool {
		r, err := env.get("/healthz")
		return err == nil && r.code == http.StatusOK
	})
	return started
}

// keyRotKRLDoc decodes a KRL document (the KRL route's 200 answer, or
// certlease-server's kept copy) and verifies it under b with b's
// installation ID (03-13c).
func keyRotKRLDoc(data []byte, b *trust.Bundle) (*krl.Manifest, error) {
	doc, err := serverclient.DecodeKRLDocument(data)
	if err != nil {
		return nil, err
	}
	return krl.VerifyManifest(doc.Manifest, doc.Sig, doc.KRL, b, b.InstallationID, 0)
}

// keyRotApply is what the ops-key rotation reads of the applier's
// last_apply, the bundle version included (03-13c).
type keyRotApply struct {
	BundleVersion uint64   `json:"bundle_version"`
	KRLVersion    uint64   `json:"krl_version"`
	SelfTest      string   `json:"self_test"`
	Errors        []string `json:"errors"`
}

// keyRotLastApply is the last_apply of h's status.json, or nil.
func keyRotLastApply(t *testing.T, h *agentHost) *keyRotApply {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state, "status.json")) //nolint:gosec // test fixture
	if err != nil {
		return nil
	}
	var s struct {
		LastApply *keyRotApply `json:"last_apply"`
	}
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return s.LastApply
}

// keyRotWaitApply waits up to within for a last apply of eh that is
// clean (self-test pass, no error) on bundle version bundle with KRL
// version at least krlVersion, and returns it; it fails with what and the
// last apply.
func keyRotWaitApply(t *testing.T, eh *enrolledHost, what string, within time.Duration, bundle, krlVersion uint64) *keyRotApply {
	t.Helper()
	for deadline := time.Now().Add(within); ; time.Sleep(200 * time.Millisecond) {
		r := keyRotLastApply(t, eh.agentHost)
		if r != nil && r.BundleVersion == bundle && r.KRLVersion >= krlVersion && r.SelfTest == "pass" && len(r.Errors) == 0 {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no clean apply of bundle v%d with KRL v%d or later within %s (last apply %+v)\nrun log:\n%s\nfetch log:\n%s",
				what, bundle, krlVersion, within, r, eh.run.String(), eh.fetch.String())
		}
	}
}

// keyRotHostCertCommitted waits up to 60 s until eh's applier has
// committed its first host certificate (state/hostcert.json: one
// committed entry, no install in progress). The apply that installs it
// reloads sshd and commits only after its self-test reached the reloaded
// sshd, so no later login check meets sshd restarting (03-13c).
func keyRotHostCertCommitted(t *testing.T, eh *enrolledHost) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		var rec struct {
			Committed  []json.RawMessage `json:"committed"`
			InProgress bool              `json:"in_progress"`
		}
		b, err := os.ReadFile(filepath.Join(eh.state, "hostcert.json")) //nolint:gosec // test fixture
		if err == nil && json.Unmarshal(b, &rec) == nil && len(rec.Committed) == 1 && !rec.InProgress {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no committed host certificate within 60 s of the join (hostcert.json: %s, %v)\nrun log:\n%s\nfetch log:\n%s",
				b, err, eh.run.String(), eh.fetch.String())
		}
	}
}

// keyRotRevoked returns the KRL version in certlease revoke serial's
// answer, out.
func keyRotRevoked(t *testing.T, out string) uint64 {
	t.Helper()
	m := keyRotKRLPublished.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("certlease revoke serial printed no KRL version:\n%s", out)
	}
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestOpsKeyRotation (03-13c, D-14, KEY-08, REVOKE-01) rotates the ops
// key end to end with the real binaries, through certlease-server and one
// enrolled host whose fetcher and applier drive a real sshd, as
// docs/runbooks/ca-rotation.md does: a revocation R1 and an export E1
// before anything of the rotation; ca-rotate prepare --role ops with the
// signer stopped; root sign --ops-rotate (a wrong fingerprint refused
// first); certlease-server stopped; install-bundle with no --previous; the
// signer started, which publishes the KRL under ops generation 2 before it
// serves; certlease-server started again on its state directory, whose kept
// copy is under ops generation 1. The KRL route then answers 200 under the
// new key within the bound (the measured window logged), the host takes
// bundle v2 with that KRL, a certificate issued after the rotation logs in,
// R1 stays refused, a revocation R2 after the rotation is refused once the
// host applied it, and the exported log verifies across the change (the
// e2e-keyrotation lane, 9.5p1 and 10.5p1).
func TestOpsKeyRotation(t *testing.T) {
	// 1. Setup: certlease-server in front of a stoppable signer, with the
	// agent listener, and web1 enrolled through it. The admin routes share
	// one bucket per client address that holds 20 requests and refills one
	// a second (internal/server/ratelimit.go); every admin request of the
	// test is counted below. joinHostCert spends admin requests 1 to 7 (role
	// add, host-group add and host-group map, a GET and a POST of the
	// directory each, then host join-token), one per host pending poll
	// (every 0.5 s, the first answer naming web1 within one 5 s fetcher
	// poll) and three for host approve (GET pending hosts, GET and POST
	// directory). The fetcher polls every 5 s (hostCertPoll): a 1 s fetcher
	// would draw down the agent routes' bucket in a test this long. The
	// approved host then gets its host certificate, whose install reloads
	// sshd; the logins start once it is committed.
	login := currentUser(t)
	env := startServerEnv(t, serverOpts{PoPHosts: true, AgentListen: true, StoppableSigner: true})
	sg := env.Signer
	kr := hostCertKR(t, env)
	keys := t.TempDir()
	rootFP, rootsPub := sg.RootFingerprints[0], filepath.Join(filepath.Dir(sg.BundleDir), "roots.pub")
	eh := joinHostCert(t, env, kr, "web1")
	h := eh.agentHost
	keyRotHostCertCommitted(t, eh)
	v1 := readFile(t, filepath.Join(sg.BundleDir, "bundle.json"))
	b1, err := trust.ParseBundle(v1)
	if err != nil {
		t.Fatal(err)
	}
	fp1 := fingerprint(t, sg.OpsPub)
	c0 := issueAgentCert(t, sg, "c0", "role:ops")
	c1 := issueAgentCert(t, sg, "c1", "role:ops")
	h.wantAccepted(t, "step 1: c0 after the first apply", c0, login)
	h.wantAccepted(t, "step 1: c1 before its revocation", c1, login)

	// 2. R1 through the admin CLI (admin request 11, after joinHostCert's
	// ten and its host pending polls): the host takes its KRL under bundle
	// v1, refuses c1 and keeps c0. The KRL the server serves, and the copy
	// it kept, are under ops generation 1 and name bundle 1.
	r1 := keyRotRevoked(t, kr("revoke", "serial", c1.serial, "--reason", "e2e R1 before the ops-key rotation"))
	keyRotWaitApply(t, eh, "step 2: R1's KRL on the host", 30*time.Second, 1, r1)
	h.wantRefused(t, "step 2: c1 after R1", c1, login, "127.0.0.2", logRevoked)
	h.wantAccepted(t, "step 2: c0 after R1", c0, login)
	route := env.mustGet(t, serverclient.KRLPath)
	if m, err := keyRotKRLDoc([]byte(route.body), b1); route.code != http.StatusOK || err != nil || m.KRLVersion < r1 || m.BundleVersion != 1 {
		t.Fatalf("step 2: the KRL route answers %d (%v, manifest %+v), want 200 with KRL v%d or later under bundle v1's ops key", route.code, err, m, r1)
	}
	kept := filepath.Join(env.StateDir, "krl-served.json")
	keptM, err := keyRotKRLDoc(readFile(t, kept), b1)
	if err != nil || keptM.KRLVersion < r1 || keptM.BundleVersion != 1 {
		t.Fatalf("step 2: certlease-server's kept copy %s: %v (manifest %+v), want KRL v%d or later under bundle v1's ops key", kept, err, keptM, r1)
	}

	// 3. E1 before anything of the rotation, then ops generation 2 prepared
	// with the signer stopped (its key in the role agent).
	e1 := sg.exportLog(t)
	env.StopSigner()
	k2 := filepath.Join(keys, "ops_g2")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "ops-g2", "-f", k2)
	sshAdd(t, sg.RoleAgent, k2)
	fp2 := fingerprint(t, k2+".pub")
	prepared := filepath.Join(keys, "ops-g2.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "ops", "--key", fp2, "--out", prepared); code != 0 ||
		!strings.Contains(out, "role ops generation 2 "+fp2) {
		t.Fatalf("step 3: ca-rotate prepare --role ops exited %d:\n%s", code, out)
	}

	// 4. The ceremony: a wrong fingerprint is refused before anything is
	// written; the right one signs, and root sign and trust verify each
	// print the ops key's change and the unchanged log key.
	wrong := filepath.Join(keys, "succ-wrong-fp")
	if code, out := certleaseWithAgent(t, sg.RootAgent, "root", "sign", "--prev", sg.BundleDir, "--prev-sha256", trust.SHA256Hex(v1),
		"--roots", rootsPub, "--threshold", "1", "--policy", filepath.Join(sg.BundleDir, "policy.json"), "--out-dir", wrong,
		"--agent-key", rootFP, "--ops-rotate", prepared, "--ops-rotate-fingerprint", rootFP, "--confirm", "00000000"); code != 1 ||
		!strings.Contains(out, "ops_rotate_fingerprint_mismatch") {
		t.Fatalf("step 4: root sign with a wrong --ops-rotate-fingerprint exited %d, want 1 and ops_rotate_fingerprint_mismatch:\n%s", code, out)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("step 4: %s exists after the refused root sign (stat error %v)", wrong, err)
	}
	succ := filepath.Join(keys, "succ-ops-rotate")
	out := keyRotCeremony(t, sg.RootAgent, rootFP, rootsPub, sg.BundleDir, trust.SHA256Hex(v1), succ,
		"--ops-rotate", prepared, "--ops-rotate-fingerprint", fp2)
	for _, want := range []string{"Ops key change: CHANGED " + fp1 + " -> " + fp2 + "\n", "Log key change: unchanged\n", "CA entries: unchanged\n"} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 4: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	b2, err := trust.ParseBundle(readFile(t, filepath.Join(succ, "bundle.json")))
	if err != nil {
		t.Fatal(err)
	}

	// 5. certlease-server stopped, the install with no --previous, and the
	// signer started: it publishes the KRL under ops generation 2 before it
	// serves (03-13c O3). A missing log line is an error, not the end of the
	// test, so a run without the start publish also shows what it costs
	// end to end in the steps below.
	keyRotStopServer(t, env)
	if code, out := sg.signerCmd(t, "install-bundle", "--state-dir", sg.StateDir,
		"--bundle", filepath.Join(succ, "bundle.json"), "--policy", filepath.Join(succ, "policy.json")); code != 0 ||
		!strings.Contains(out, "installed bundle version 2") || !strings.Contains(out, "ops         "+fp2+" ") {
		t.Fatalf("step 5: install-bundle of the ops-key change exited %d, want version 2 with ops key %s:\n%s", code, fp2, out)
	}
	stop, signerLog := keyRotServe(t, sg)
	env.StopSigner = stop
	startPublish := `msg="KRL published under the ops key in force before serving" ops_generation=2 ops_key=` + fp2 + " bundle_version=2 "
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(signerLog.String(), startPublish); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("step 5: the signer's log has no start publish under ops generation 2 (%q):\n%s", startPublish, signerLog.String())
			break
		}
	}

	// 6. certlease-server started again on its state directory, whose kept
	// copy is under ops generation 1: the KRL route answers 200 with a KRL
	// under ops generation 2 within opsRotKRLBound of the restart, never
	// 503 for good. The route's bucket per client address holds 30
	// requests and refills one a second (internal/server/revoke.go), and the
	// restarted server's starts full: a poll every 600 ms, about 50 within
	// the bound, stays inside the 60 it allows. The server's log names the
	// old-key copy kept as its floor (03-13c O4).
	started := keyRotStartServer(t, env)
	var (
		m2    *krl.Manifest
		codes []int
	)
	for {
		r, err := env.get(serverclient.KRLPath)
		if err == nil {
			if r.code == http.StatusOK {
				if m, verr := keyRotKRLDoc([]byte(r.body), b2); verr == nil && m.BundleVersion == 2 {
					m2 = m
					break
				}
			}
			if len(codes) == 0 || codes[len(codes)-1] != r.code {
				codes = append(codes, r.code)
			}
		}
		if time.Since(started) > opsRotKRLBound {
			t.Fatalf("step 6: no KRL under ops generation 2 on the KRL route within %s of certlease-server's restart (answers %v)\nserver log:\n%s",
				opsRotKRLBound, codes, env.Stderr.String())
		}
		time.Sleep(600 * time.Millisecond)
	}
	window := time.Since(started)
	if _, err := keyRotKRLDoc([]byte(env.mustGet(t, serverclient.KRLPath).body), b1); !errors.Is(err, krl.ErrSigner) {
		t.Fatalf("step 6: the KRL the route serves verifies under bundle v1's ops key (%v), want krl.ErrSigner", err)
	}
	t.Logf("step 6: the KRL route answered 200 with KRL v%d under ops generation 2 %s after certlease-server's restart (earlier answers %v)",
		m2.KRLVersion, window.Round(time.Millisecond), codes)
	floor := "the copy " + kept + " this server kept (version " + strconv.FormatUint(keptM.KRLVersion, 10) +
		") is signed by the ops key of the earlier trust bundle v1, not by that of the signer's trust bundle v2"
	if !strings.Contains(env.Stderr.String(), floor) {
		t.Fatalf("step 6: certlease-server's log does not name its kept copy as the floor (%q):\n%s", floor, env.Stderr.String())
	}

	// 7. The host takes bundle v2 with that KRL, with no krl_signer_retired
	// (keyRotWaitApply wants a last apply with no error at all).
	keyRotWaitApply(t, eh, "step 7: bundle v2 and the new-key KRL on the host", 30*time.Second, 2, m2.KRLVersion)

	// 8. A certificate issued after the rotation logs in; R1 stays refused.
	c2 := issueAgentCert(t, sg, "c2", "role:ops")
	h.wantAccepted(t, "step 8: c2, issued after the rotation", c2, login)
	h.wantRefused(t, "step 8: c1 (R1) after the rotation", c1, login, "127.0.0.3", logRevoked)

	// 9. R2 through the admin CLI (admin request 1 of the restarted
	// server, whose bucket starts full): the CLI exits 0 only when the KRL
	// the server then serves verifies under its root-pinned bundle, and that
	// KRL is under ops generation 2 alone. The host refuses c2 once it
	// applied it, and keeps c0.
	out = kr("revoke", "serial", c2.serial, "--reason", "e2e R2 after the ops-key rotation")
	r2 := keyRotRevoked(t, out)
	if !strings.Contains(out, "Checked: the server serves KRL v") || !strings.Contains(out, ", signed by the ops key of your root-pinned trust bundle") {
		t.Fatalf("step 9: certlease revoke serial printed no confirmation against the root-pinned bundle:\n%s", out)
	}
	route = env.mustGet(t, serverclient.KRLPath)
	if m, err := keyRotKRLDoc([]byte(route.body), b2); route.code != http.StatusOK || err != nil || m.KRLVersion < r2 || m.BundleVersion != 2 {
		t.Fatalf("step 9: the KRL route answers %d (%v, manifest %+v), want 200 with KRL v%d or later under bundle v2's ops key", route.code, err, m, r2)
	}
	if _, err := keyRotKRLDoc([]byte(route.body), b1); !errors.Is(err, krl.ErrSigner) {
		t.Fatalf("step 9: R2's KRL verifies under bundle v1's ops key (%v), want krl.ErrSigner", err)
	}
	keyRotWaitApply(t, eh, "step 9: R2's KRL on the host", 30*time.Second, 2, r2)
	h.wantRefused(t, "step 9: c2 after R2", c2, login, "127.0.0.4", logRevoked)
	h.wantAccepted(t, "step 9: c0 after R2", c0, login)

	// 10. The export taken at the end verifies against the pinned root,
	// alone and with --previous E1, and names trust bundle v2.
	export := sg.exportLog(t)
	for _, extra := range [][]string{nil, {"--previous", e1}} {
		if code, out := auditVerify(t, sg, export, extra...); code != 0 || !strings.Contains(out, "trust bundle v2") {
			t.Fatalf("step 10: audit verify %v of the export after the rotation exited %d, want 0 naming trust bundle v2:\n%s", extra, code, out)
		}
	}
	t.Log(opsRotLine)
}
