package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
)

// resignScene is a fake certlease-server and the signer log of the same
// installation (04-07): the log's bundle chain is the chain the fake
// serves, and every logged directory is signed under the policy in force
// when it was logged, so audit.Export and audit.Verify run on it as on a
// signer's log. Every bundle, policy and directory version has content of
// its own.
type resignScene struct {
	e *dirEnv
	b *logBuilder
	// dirs and sigs are every logged directory, version 1 first.
	dirs, sigs [][]byte
}

// newResignSceneAt starts a log at start with the genesis bundle: policy
// version 1 with the admins 0, 1 and 2 at quorum 1. The configured admin
// key is admin2's.
func newResignSceneAt(t *testing.T, start time.Time) *resignScene {
	t.Helper()
	s := &resignScene{e: newChainEnv(t)}
	s.b = newLogBuilderAt(t, s.e, s.body(1), start)
	return s
}

func newResignScene(t *testing.T) *resignScene {
	t.Helper()
	return newResignSceneAt(t, time.Now().Add(-30*time.Minute))
}

// body is the bundle_install entry of the fake chain's version v.
func (s *resignScene) body(v uint64) *tlog.BundleInstallBody {
	tr := s.e.chain[v]
	return &tlog.BundleInstallBody{BundleVersion: v, Bundle: tr.Bundle, BundleSigs: tr.BundleSigs, Policy: tr.Policy, PolicySigs: tr.PolicySigs}
}

// change installs the successor of the bundle in force: with admins it
// carries the next policy version, naming exactly those at quorum.
func (s *resignScene) change(t *testing.T, quorum uint32, admins ...int) {
	t.Helper()
	s.e.rotate(t, quorum, admins...)
	s.b.install(s.body(s.e.bundle.Version))
}

// install logs the next directory version, signed by signers, and serves
// it.
func (s *resignScene) install(t *testing.T, mutate func(d *directory.Directory), signers ...int) {
	t.Helper()
	var prev []byte
	if len(s.dirs) > 0 {
		prev = s.dirs[len(s.dirs)-1]
	}
	doc := buildDir(t, prev, boundTo(s.e.bundle.InstallationID, mutate))
	sigs := s.e.sign(t, doc, signers...)
	s.b.installDirectory(uint64(len(s.dirs)+1), doc, sigs)
	s.dirs, s.sigs = append(s.dirs, doc), append(s.sigs, sigs)
	s.e.serveBase(doc, sigs)
}

// versions is the changes of the five directory versions a scene
// installs, in order.
func versions(t *testing.T) []func(d *directory.Directory) {
	t.Helper()
	base := roleBase(t, nil)
	carol, _ := pendingEntry(t, -7)
	_, hostKey := writeEntryKey(t, "web1")
	_, botKey := writeEntryKey(t, "bot1")
	return []func(d *directory.Directory){
		base,
		func(d *directory.Directory) { d.Roles[1].MaxTTLSeconds = 3000 },
		addUser("carol", credOf(carol)),
		func(d *directory.Directory) {
			d.Hosts = []directory.Host{{Name: "web1", HostGroup: "web", Keys: []string{hostKey}, Principals: []string{"web1"}, Status: directory.StatusActive}}
		},
		func(d *directory.Directory) {
			d.Roles = append(d.Roles, directory.Role{Name: "bot", Principals: []string{"role:bot"}, MaxTTLSeconds: 600, Extensions: []string{}, Users: []string{}, Groups: []string{}})
			d.Machines = []directory.Machine{{Name: "bot1", Key: botKey, Roles: []string{"bot"}, MaxTTLSeconds: 600, Status: directory.StatusActive}}
		},
	}
}

// changedScene is the common case: directory versions 1 to 3 under bundle
// version 1, versions 4 and 5 under bundle version 2 (the same policy),
// all signed by admin0, then bundle version 3 with policy version 2,
// which names admin1 and admin2 at quorum.
func changedScene(t *testing.T, quorum uint32) *resignScene {
	t.Helper()
	s := newResignScene(t)
	v := versions(t)
	for _, m := range v[:3] {
		s.install(t, m, 0)
	}
	s.change(t, 0)
	for _, m := range v[3:] {
		s.install(t, m, 0)
	}
	s.change(t, quorum, 1, 2)
	return s
}

// last is the last logged directory.
func (s *resignScene) last() []byte { return s.dirs[len(s.dirs)-1] }

// next is the re-sign of the last logged directory: the next version with
// prev = its SHA-256 and every list unchanged.
func (s *resignScene) next(t *testing.T) []byte {
	t.Helper()
	return buildDir(t, s.last(), boundTo(s.e.bundle.InstallationID, func(*directory.Directory) {}))
}

// export writes the whole log.
func (s *resignScene) export(t *testing.T) string {
	t.Helper()
	return s.b.export(-1)
}

// sha is the SHA-256 of the fake chain's bundle version v.
func (s *resignScene) sha(v uint64) string { return trust.SHA256Hex(s.e.chain[v].Bundle) }

// inForce is sha of the bundle the fake serves, what the ceremony records.
func (s *resignScene) inForce() string { return s.sha(s.e.bundle.Version) }

// serveVersion makes the fake serve, and authorize by, bundle version v.
func (s *resignScene) serveVersion(t *testing.T, v uint64) {
	t.Helper()
	tr := s.e.chain[v]
	b, err := trust.ParseBundle(tr.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	p, err := trust.ParsePolicy(tr.Policy)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	s.e.bundle, s.e.pol, s.e.trustDoc = b, p, doc
}

// resignArgs is certlease directory resign with its two required flags
// and --yes, followed by extra.
func resignArgs(export, sha string, extra ...string) []string {
	return append([]string{"directory", "resign", "--export", export, "--bundle-sha256", sha, "--yes"}, extra...)
}

// refuses runs args in an empty working directory and requires the
// refusal of a re-sign: exit 1, nothing on stdout, every string of want
// on stderr, no directory signature, no install request and no proposal.
// It returns stderr.
func (s *resignScene) refuses(t *testing.T, args []string, want ...string) string {
	t.Helper()
	wd := t.TempDir()
	t.Chdir(wd)
	code, stdout, stderr := run(t, args...)
	if code != 1 || stdout != "" {
		t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 1 and no stdout", args, code, stdout, stderr)
	}
	for _, w := range want {
		if !strings.Contains(stderr, w) {
			t.Errorf("stderr %q lacks %q", stderr, w)
		}
	}
	requireNotSigned(t, s.e, 0)
	if left, err := os.ReadDir(wd); err != nil || len(left) != 0 {
		t.Errorf("the refusal left %v in the working directory (%v)", left, err)
	}
	return stderr
}

// accepts runs args and requires exit 0; it returns stdout.
func accepts(t *testing.T, args []string) string {
	t.Helper()
	code, stdout, stderr := run(t, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d, stdout %q, stderr %q; want exit 0", args, code, stdout, stderr)
	}
	return stdout
}

// requireHolds fails unless s holds every string of want.
func requireHolds(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%q lacks %q", s, w)
		}
	}
}

// proposed reads the proposal directory dir: its document and the admins
// of the fake's policy whose signatures verify over it.
func (s *resignScene) proposed(t *testing.T, dir string) ([]byte, []string) {
	t.Helper()
	doc := readTestFile(t, filepath.Join(dir, proposalDoc))
	signers, err := checkProposalSigs(doc, readTestFile(t, filepath.Join(dir, proposalSigs)), s.e.pol)
	if err != nil {
		t.Fatal(err)
	}
	return doc, signers
}

var hex64RE = regexp.MustCompile(`[0-9a-f]{64}`)

func TestDirectoryResign(t *testing.T) {
	t.Run("writes_next_version_from_the_log", func(t *testing.T) {
		s := changedScene(t, 1)
		want := s.next(t)
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		doc, posts := s.e.installed()
		if posts != 1 || string(doc) != string(want) || s.e.agent.dirSigns() != 1 {
			t.Fatalf("%d posts, %d signatures, installed:\n%s\nwant\n%s", posts, s.e.agent.dirSigns(), doc, want)
		}
		requireHolds(t, out, "The server reports directory version 6 installed")
		// The signer's own checks, from internal/directory.
		d, err := directory.Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		s.e.mu.Lock()
		sigs := s.e.sigs
		s.e.mu.Unlock()
		if signers, err := directory.VerifySignatures(doc, sigs, s.e.pol); err != nil || len(signers) != 1 || signers[0] != s.e.fps[2] {
			t.Errorf("signers %v, %v; want admin2", signers, err)
		}
		if err := directory.CheckSuccessor(s.last(), d); err != nil {
			t.Error(err)
		}
		if err := directory.CheckInstallation(d, s.e.bundle.InstallationID); err != nil {
			t.Error(err)
		}
		if err := directory.CheckPolicy(d, s.e.pol); err != nil {
			t.Error(err)
		}
	})

	t.Run("shows_whole_content_and_earlier_policy_from_the_log", func(t *testing.T) {
		s := changedScene(t, 1)
		// The served signatures are not what the output names.
		forged, _ := strangerSigned(t, s.last())
		s.e.serveBase(s.last(), forged)
		export := s.export(t)
		args := []string{"directory", "resign", "--export", export, "--bundle-sha256", s.inForce()}
		useTerminal(t, true, "n\n")
		code, asked, stderr := run(t, args...)
		if code != 1 || !strings.Contains(asked, "Sign directory version 6? [y/N]") || !strings.Contains(stderr, "not confirmed") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want the question and a refusal", code, asked, stderr)
		}
		requireNotSigned(t, s.e, 0)
		out := accepts(t, append(args, "--yes"))
		want, err := directory.Parse(s.next(t))
		if err != nil {
			t.Fatal(err)
		}
		lines := directory.Diff(nil, want)
		if len(lines) < 10 {
			t.Fatalf("the test directory shows only %d lines", len(lines))
		}
		requireHolds(t, out, lines...)
		requireHolds(t, out,
			"Directory version 5", "SHA-256 "+trust.SHA256Hex(s.last()),
			"installed under policy version 1", "admin0 "+s.e.fps[0],
			"policy version 2 in force",
			"Only version, prev and installation_id",
			"SHA-256 of directory version 6: "+trust.SHA256Hex(s.next(t)))
		if strings.Contains(out, "admin2 "+s.e.fps[2]) {
			t.Errorf("admin2 did not sign version 5 in the log:\n%s", out)
		}
		if w := s.e.walked(); len(w) != 0 {
			t.Errorf("resign asked the server for trust bundle versions %v; the earlier policy comes from the log", w)
		}
	})

	t.Run("quorum_2_writes_proposal", func(t *testing.T) {
		s := changedScene(t, 2)
		export, want := s.export(t), s.next(t)
		wd := t.TempDir()
		t.Chdir(wd)
		for _, c := range []struct{ out, dir string }{
			{"", "certlease-directory-v6"},
			{"proposal", "proposal"},
		} {
			args := resignArgs(export, s.inForce())
			if c.out != "" {
				args = append(args, "--out", c.out)
			}
			out := accepts(t, args)
			doc, signers := s.proposed(t, filepath.Join(wd, c.dir))
			if string(doc) != string(want) || len(signers) != 1 || signers[0] != s.e.fps[2] {
				t.Fatalf("proposal signed by %v:\n%s\nwant admin2 over\n%s", signers, doc, want)
			}
			requireHolds(t, out, "Wrote proposal "+c.dir+" for directory version 6: 1 of 2 admin signatures.")
		}
		if _, posts := s.e.installed(); posts != 0 {
			t.Fatalf("%d install posts, want 0", posts)
		}
	})

	t.Run("prints_last_entry_time", func(t *testing.T) {
		// An export is not refused for its age.
		s := newResignSceneAt(t, time.Now().Add(-90*24*time.Hour))
		s.install(t, versions(t)[0], 0)
		s.change(t, 1, 1, 2)
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		at := time.UnixMicro(int64(s.b.micros)).UTC().Format(time.RFC3339Nano) //nolint:gosec // G115: after 1970
		requireHolds(t, out, "last entry at "+at)
	})

	t.Run("without_previous_says_restore_not_detected", func(t *testing.T) {
		const note = "restored from an older backup is not detected"
		s := changedScene(t, 1)
		earlier, export := s.b.export(len(s.b.leaves)-2), s.export(t)
		out := accepts(t, resignArgs(export, s.inForce(), "--out", filepath.Join(t.TempDir(), "a")))
		requireHolds(t, out, note)
		out = accepts(t, resignArgs(export, s.inForce(), "--out", filepath.Join(t.TempDir(), "b"), "--previous", earlier))
		if strings.Contains(out, note) {
			t.Errorf("--previous was given:\n%s", out)
		}
	})

	t.Run("flags_required", func(t *testing.T) {
		s := changedScene(t, 1)
		export := s.export(t)
		for _, c := range []struct {
			args []string
			want []string
		}{
			{nil, []string{"--export and --bundle-sha256 are required", "certlease-signer export-log", "certlease-signer install-bundle", "never from the server"}},
			{[]string{"--export", export}, []string{"--export and --bundle-sha256 are required"}},
			{[]string{"--bundle-sha256", s.inForce()}, []string{"--export and --bundle-sha256 are required"}},
			{[]string{"--export", export, "--bundle-sha256", "abc123"}, []string{"64 hex digits"}},
		} {
			code, stdout, stderr := run(t, append([]string{"directory", "resign", "--yes"}, c.args...)...)
			if code != 2 || stdout != "" {
				t.Errorf("%v: exit %d, stdout %q, stderr %q; want a usage error", c.args, code, stdout, stderr)
			}
			requireHolds(t, stderr, c.want...)
		}
		requireNotSigned(t, s.e, 0)
	})

	t.Run("export_that_does_not_verify_refused", func(t *testing.T) {
		const cause = "does not verify on your saved trust pins"
		s := changedScene(t, 1)
		// One entry line taken out.
		lines := strings.Split(string(readTestFile(t, s.export(t))), "\n")
		cut := filepath.Join(t.TempDir(), "cut.jsonl")
		writeTestFile(t, cut, []byte(strings.Join(append(lines[:2:2], lines[3:]...), "\n")))
		s.refuses(t, resignArgs(cut, s.inForce()), cause)

		// A log dated ahead of this clock.
		a := newResignSceneAt(t, time.Now().Add(time.Hour))
		a.install(t, versions(t)[0], 0)
		a.change(t, 1, 1, 2)
		a.refuses(t, resignArgs(a.export(t), a.inForce()), cause, "after this verifier's clock")

		// Another root pinned.
		p := changedScene(t, 1)
		p.e.cfg.TrustPins = []string{"SHA256:" + strings.Repeat("A", 43)}
		if _, err := saveConfig(p.e.cfg, true); err != nil {
			t.Fatal(err)
		}
		p.refuses(t, resignArgs(p.export(t), p.inForce()), cause)
	})

	t.Run("previous_not_extended_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		// A fork of the same length: what an earlier export of the log
		// before a restore from an older backup looks like.
		fork := s.b.clone()
		fork.installDirectory(6, s.next(t), s.e.sign(t, s.next(t), 1))
		s.b.publish()
		s.refuses(t, resignArgs(s.export(t), s.inForce(), "--previous", fork.export(-1)),
			"does not verify on your saved trust pins", "previous checkpoint")
	})

	t.Run("other_installation_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		s.e.cfg.InstallationID = otherInstallation
		if _, err := saveConfig(s.e.cfg, true); err != nil {
			t.Fatal(err)
		}
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "the export's trust bundle version 3", "another installation", otherInstallation)
	})

	t.Run("export_ending_at_log_key_change_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		s.b.rotateLog()
		leaf, err := tlog.DecodeLeaf(s.b.leaves[len(s.b.leaves)-2])
		if err != nil {
			t.Fatal(err)
		}
		body, err := tlog.DecodeBundleInstallBody(leaf.Body)
		if err != nil {
			t.Fatal(err)
		}
		s.e.chain[body.BundleVersion] = serverclient.TrustResponse{BundleVersion: body.BundleVersion,
			Bundle: body.Bundle, BundleSigs: body.BundleSigs, Policy: body.Policy, PolicySigs: body.PolicySigs}
		s.serveVersion(t, body.BundleVersion)
		cut := s.b.export(len(s.b.leaves) - 1)
		s.refuses(t, resignArgs(cut, s.inForce()), "changes the log key")
		// Control: the export with the handover entry is accepted.
		accepts(t, resignArgs(s.export(t), s.inForce(), "--out", filepath.Join(t.TempDir(), "p")))
	})

	t.Run("export_before_the_ceremony_refused", func(t *testing.T) {
		s := newResignScene(t)
		v := versions(t)
		for _, m := range v[:3] {
			s.install(t, m, 0)
		}
		s.change(t, 0)
		old := s.export(t)
		for _, m := range v[3:] {
			s.install(t, m, 0)
		}
		s.change(t, 1, 1, 2)
		// It is a genuine export that names an older directory.
		args := []string{"audit", "verify", "--threshold", "1", "--installation-id", s.e.bundle.InstallationID, "--pin", s.e.cfg.TrustPins[0], old}
		requireHolds(t, accepts(t, args), "last installed directory: v3")
		// A server that serves that directory changes nothing.
		s.e.serveBase(s.dirs[2], s.sigs[2])
		stderr := s.refuses(t, resignArgs(old, s.inForce()),
			"(version 2) is not the one whose SHA-256 you gave with --bundle-sha256", "Export the log again")
		if h := hex64RE.FindString(stderr); h != "" {
			t.Errorf("the refusal prints a SHA-256 (%s), which could be copied into the flag:\n%s", h, stderr)
		}
	})

	t.Run("export_of_an_earlier_period_with_the_same_admins_refused", func(t *testing.T) {
		s := newResignScene(t)
		v := versions(t)
		for _, m := range v[:3] {
			s.install(t, m, 0)
		}
		s.change(t, 1, 2) // admin0 removed
		old := s.export(t)
		s.change(t, 1, 0, 1, 2) // put back
		for _, m := range v[3:] {
			s.install(t, m, 0)
		}
		s.change(t, 1, 2) // and removed again
		ceremony := s.inForce()
		s.serveVersion(t, 2)
		s.e.serveBase(s.dirs[2], s.sigs[2])
		s.refuses(t, resignArgs(old, ceremony), "(version 2) is not the one whose SHA-256 you gave with --bundle-sha256")
		// Control: only the flag stands between that period and a re-sign.
		accepts(t, resignArgs(old, s.sha(2), "--out", filepath.Join(t.TempDir(), "p")))
	})

	t.Run("server_behind_the_bundle_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		s.change(t, 0)
		export, ceremony := s.export(t), s.inForce()
		s.serveVersion(t, 3) // the same admins and policy as version 4
		s.refuses(t, resignArgs(export, ceremony), "the server serves trust bundle version 3", "behind, or withholds")
	})

	t.Run("key_not_an_admin_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		s.refuses(t, resignArgs(s.export(t), s.inForce(), "--admin-key", s.e.fps[0]),
			s.e.fps[0]+" is not an admin of policy version 2")
	})

	t.Run("nothing_logged_refused", func(t *testing.T) {
		s := newResignScene(t)
		s.change(t, 1, 1, 2)
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "installs no directory")
	})

	t.Run("authorized_by_the_log_refused_when_the_server_drops_a_signature", func(t *testing.T) {
		s := newResignScene(t)
		v := versions(t)
		s.install(t, v[0], 0)
		s.install(t, v[1], 0, 2)
		s.change(t, 1, 1, 2)
		s.e.serveBase(s.last(), s.e.sign(t, s.last(), 0))
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "version 2", "nothing to re-sign")
	})

	t.Run("served_directory_not_the_logged_one_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		export := s.export(t)
		withheld := buildDir(t, s.last(), func(d *directory.Directory) { d.Users[0].Status = directory.StatusDisabled })
		const cause = "is not, byte for byte, version 5"
		s.e.serveBase(withheld, s.e.sign(t, withheld, 0))
		s.refuses(t, resignArgs(export, s.inForce()), cause)
		s.e.serveBase(s.dirs[3], s.sigs[3])
		s.refuses(t, resignArgs(export, s.inForce()), cause)
		s.e.serveBase(nil, nil)
		s.refuses(t, resignArgs(export, s.inForce()), cause)
	})

	t.Run("already_installed_says_nothing_to_sign", func(t *testing.T) {
		s := changedScene(t, 1)
		next := s.next(t)
		s.e.serveBase(next, s.e.sign(t, next, 2))
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "there is nothing to sign", trust.SHA256Hex(next), "server's word")
	})

	t.Run("lowered_limit_refused_before_signing", func(t *testing.T) {
		s := changedScene(t, 1)
		// The successor of the bundle in force also lowers the user CA's
		// max TTL below what role dev2 uses.
		next := s.e.successorOf(t, s.e.chain[3], 1, 2)
		p, err := trust.ParsePolicy(next.Policy)
		if err != nil {
			t.Fatal(err)
		}
		for i := range p.CAProfiles {
			if p.CAProfiles[i].Role == trust.RoleUser {
				p.CAProfiles[i].MaxTTLSeconds = 1800
			}
		}
		if next.Policy, err = p.Canonical(); err != nil {
			t.Fatal(err)
		}
		next.PolicySigs = s.e.rootSigned(t, next.Policy, trust.NamespacePolicy)
		b, err := trust.ParseBundle(next.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		b.PolicySHA256 = trust.SHA256Hex(next.Policy)
		if next.Bundle, err = b.Canonical(); err != nil {
			t.Fatal(err)
		}
		next.BundleSigs = s.e.rootSigned(t, next.Bundle, trust.NamespaceBundle)
		s.e.chain[b.Version] = next
		s.serveVersion(t, b.Version)
		s.b.install(s.body(b.Version))
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "exceeds the root-signed policy", "role dev2", "1800")
	})

	t.Run("refusal_reads_no_host_status", func(t *testing.T) {
		// A refusal comes before the hosts' status is read.
		s := changedScene(t, 1)
		s.e.override["GET "+serverclient.AdminHostsStatusPath] = func(w http.ResponseWriter) {
			t.Error("the hosts' status was read for a refused re-sign")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		s.refuses(t, resignArgs(s.export(t), strings.Repeat("0", 64)), "--bundle-sha256")
	})
}
