package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Labontese/certlease/internal/agent/heartbeat"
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

// changeWith is change with edit applied to the successor bundle and its
// policy before the root signs them.
func (s *resignScene) changeWith(t *testing.T, edit func(b *trust.Bundle, p *trust.Policy), quorum uint32, admins ...int) {
	t.Helper()
	next := s.e.successorOf(t, s.e.chain[s.e.bundle.Version], quorum, admins...)
	b, err := trust.ParseBundle(next.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	p, err := trust.ParsePolicy(next.Policy)
	if err != nil {
		t.Fatal(err)
	}
	edit(b, p)
	if next.Policy, err = p.Canonical(); err != nil {
		t.Fatal(err)
	}
	b.PolicySHA256 = trust.SHA256Hex(next.Policy)
	if next.Bundle, err = b.Canonical(); err != nil {
		t.Fatal(err)
	}
	next.PolicySigs = s.e.rootSigned(t, next.Policy, trust.NamespacePolicy)
	next.BundleSigs = s.e.rootSigned(t, next.Bundle, trust.NamespaceBundle)
	s.e.chain[b.Version] = next
	s.serveVersion(t, b.Version)
	s.b.install(s.body(b.Version))
}

// lowerUserTTL lowers the user CA's max TTL below what the test
// directory's roles use.
func lowerUserTTL(_ *trust.Bundle, p *trust.Policy) {
	for i := range p.CAProfiles {
		if p.CAProfiles[i].Role == trust.RoleUser {
			p.CAProfiles[i].MaxTTLSeconds = 1800
		}
	}
}

// newIDlessScene is newResignScene with a genesis bundle that names no
// installation, as one from before installations had an ID. The config
// pins the ID a successor will name.
func newIDlessScene(t *testing.T) *resignScene {
	t.Helper()
	s := &resignScene{e: newChainEnv(t)}
	tr := s.e.chain[1]
	b, err := trust.ParseBundle(tr.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	b.InstallationID = ""
	if tr.Bundle, err = b.Canonical(); err != nil {
		t.Fatal(err)
	}
	tr.BundleSigs = s.e.rootSigned(t, tr.Bundle, trust.NamespaceBundle)
	s.e.chain[1] = tr
	s.serveVersion(t, 1)
	s.b = newLogBuilderAt(t, s.e, s.body(1), time.Now().Add(-30*time.Minute))
	return s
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
		stderr := s.refuses(t, resignArgs(export, ceremony), "the server serves trust bundle version 3", "behind, or withholds")
		if hex64RE.MatchString(stderr) {
			t.Errorf("the refusal prints a SHA-256: %s", stderr)
		}
	})

	t.Run("server_ahead_of_the_export_asks_for_a_new_one", func(t *testing.T) {
		s := changedScene(t, 1)
		export, ceremony := s.export(t), s.inForce()
		s.change(t, 1, 1, 2) // a later ceremony, bundle version 4
		stderr := s.refuses(t, resignArgs(export, ceremony), "the server serves trust bundle version 4", "the export's version 3",
			"a newer trust bundle is installed", "Export the log again", "SHA-256 from the transcript of that ceremony")
		if strings.Contains(stderr, "withholds") || hex64RE.MatchString(stderr) {
			t.Errorf("the refusal blames the server or prints a SHA-256: %s", stderr)
		}
	})

	t.Run("unreadable_export_is_not_a_verification_failure", func(t *testing.T) {
		s := changedScene(t, 1)
		// A file that is not there, and a directory, which opens and
		// cannot be read.
		for _, path := range []string{filepath.Join(t.TempDir(), "none.jsonl"), t.TempDir()} {
			stderr := s.refuses(t, resignArgs(path, s.inForce()), "reading the export", path, "Nothing was signed or installed")
			if strings.Contains(stderr, "does not verify") {
				t.Errorf("%s: %s", path, stderr)
			}
		}
	})

	t.Run("config_that_pins_no_installation_names_the_export", func(t *testing.T) {
		s := changedScene(t, 1)
		id := s.e.cfg.InstallationID
		s.e.cfg.InstallationID = ""
		if _, err := saveConfig(s.e.cfg, true); err != nil {
			t.Fatal(err)
		}
		stderr := s.refuses(t, resignArgs(s.export(t), s.inForce()), "the export's trust bundle version 3 names installation "+id,
			"your saved config pins no installation ID", "certlease init --force")
		for _, not := range []string{"another installation", "server's"} {
			if strings.Contains(stderr, not) {
				t.Errorf("stderr holds %q: %s", not, stderr)
			}
		}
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
		// The successor also lowers the limit below what role dev2 uses.
		s.changeWith(t, lowerUserTTL, 1, 2)
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "exceeds the root-signed policy", "role dev2", "1800")
	})

	t.Run("lowered_limit_with_the_same_admins_is_not_nothing_to_resign", func(t *testing.T) {
		// The base is signed by the quorum in force and exceeds its policy.
		s := newResignScene(t)
		s.install(t, versions(t)[0], 2)
		s.changeWith(t, lowerUserTTL, 1, 0, 1, 2)
		s.refuses(t, resignArgs(s.export(t), s.inForce()), "exceeds the root-signed policy", "an ordinary edit can bring it within", "1800")
	})

	t.Run("names_the_policy_the_base_was_installed_under", func(t *testing.T) {
		// Version 2 was installed under policy 2, and policy 3 followed.
		s := newResignScene(t)
		v := versions(t)
		s.install(t, v[0], 0)
		s.change(t, 1, 1)
		s.install(t, v[1], 1)
		s.change(t, 1, 2)
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		requireHolds(t, out, "Directory version 2", "installed under policy version 2", "admin1 "+s.e.fps[1], "policy version 3 in force")
		if doc, posts := s.e.installed(); posts != 1 || string(doc) != string(s.next(t)) {
			t.Fatalf("%d posts, installed:\n%s", posts, doc)
		}
	})

	t.Run("installation_id_comes_from_the_bundle", func(t *testing.T) {
		s := newIDlessScene(t)
		s.install(t, versions(t)[0], 0)
		base, err := directory.Parse(s.last())
		if err != nil || base.InstallationID != "" {
			t.Fatalf("base: %v, %s", err, s.last())
		}
		s.changeWith(t, func(b *trust.Bundle, _ *trust.Policy) { b.InstallationID = s.e.cfg.InstallationID }, 1, 1, 2)
		accepts(t, resignArgs(s.export(t), s.inForce()))
		// next is the base with the bundle's ID and every list unchanged.
		doc, posts := s.e.installed()
		if d, err := directory.Parse(doc); err != nil || posts != 1 || d.InstallationID != s.e.cfg.InstallationID || string(doc) != string(s.next(t)) {
			t.Fatalf("%v, %d posts, installed:\n%s", err, posts, doc)
		}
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

	t.Run("sign_accepts_the_computed_resign", func(t *testing.T) {
		s := changedScene(t, 2)
		dir := filepath.Join(t.TempDir(), "p")
		out := accepts(t, resignArgs(s.export(t), s.inForce(), "--out", dir))
		requireHolds(t, out,
			"certlease directory sign "+dir+" "+resignNext, "certlease directory install "+dir+" "+resignNext,
			"from the ceremony transcript")
		// The co-signer's own export of the same log.
		s.b.publish()
		out = accepts(t, coSign("sign", dir, s.export(t), s.inForce(), "--yes", "--admin-key", s.e.fps[1]))
		want, err := directory.Parse(s.next(t))
		if err != nil {
			t.Fatal(err)
		}
		requireHolds(t, out, directory.Diff(nil, want)...)
		requireHolds(t, out, "last entry at ", "installed under policy version 1", "admin0 "+s.e.fps[0],
			"Signatures so far: 1 of 2.", "2 of 2 admin signatures", "Next: certlease directory install "+dir+" "+resignNext)
		doc, signers := s.proposed(t, dir)
		if string(doc) != string(s.next(t)) || len(signers) != 2 {
			t.Fatalf("proposal signed by %v:\n%s", signers, doc)
		}
		if _, posts := s.e.installed(); posts != 0 {
			t.Fatalf("%d install posts, want 0", posts)
		}
	})

	t.Run("install_accepts_the_computed_resign", func(t *testing.T) {
		s := changedScene(t, 2)
		export, want := s.export(t), s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1, 2))
		args := coSign("install", dir, export, s.inForce())
		out := accepts(t, args)
		requireHolds(t, out, "last entry at ", "restored from an older backup is not detected", "directory version 6 installed")
		if doc, posts := s.e.installed(); posts != 1 || string(doc) != string(want) || s.e.agent.dirSigns() != 0 {
			t.Fatalf("%d posts, %d signatures, installed:\n%s", posts, s.e.agent.dirSigns(), doc)
		}
		// Again, with the same export: the server serves it already.
		requireHolds(t, accepts(t, args), "already serves proposal", "nothing to do")
		if _, posts := s.e.installed(); posts != 1 {
			t.Fatalf("%d install posts after the second run, want 1", posts)
		}
		// Signing it says there is nothing to sign.
		s.refusesAfterInstall(t, coSign("sign", dir, export, s.inForce(), "--yes"), "there is nothing to sign")
	})

	t.Run("install_short_of_quorum_names_the_flags", func(t *testing.T) {
		s := changedScene(t, 2)
		want := s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1))
		code, _, stderr := run(t, coSign("install", dir, s.export(t), s.inForce())...)
		if code != 1 {
			t.Fatalf("exit %d, stderr %q; want the signer's refusal", code, stderr)
		}
		requireHolds(t, stderr, "2 distinct policy admins", "certlease directory sign "+dir+" "+resignNext)
	})

	// otherFields are changes of one scalar field each to the computed
	// re-sign. Each result is a valid directory document.
	otherFields := []struct {
		name   string
		change func(d *directory.Directory)
	}{
		{"version", func(d *directory.Directory) { d.Version++ }},
		{"prev", func(d *directory.Directory) { d.Prev = strings.Repeat("1", 64) }},
		{"installation_id", func(d *directory.Directory) { d.InstallationID = otherInstallation }},
		{"user_status", func(d *directory.Directory) { d.Users[0].Status = directory.StatusDisabled }},
		{"credential_backed_up", func(d *directory.Directory) { d.Users[0].Credentials[0].BackedUp = !d.Users[0].Credentials[0].BackedUp }},
		{"role_max_ttl", func(d *directory.Directory) { d.Roles[0].MaxTTLSeconds-- }},
		{"host_status", func(d *directory.Directory) { d.Hosts[0].Status = directory.StatusDisabled }},
		{"machine_max_ttl", func(d *directory.Directory) { d.Machines[0].MaxTTLSeconds-- }},
	}
	changed := func(t *testing.T, doc []byte, change func(d *directory.Directory)) []byte {
		t.Helper()
		d, err := directory.Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		change(d)
		out, err := d.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := directory.Parse(out); err != nil || string(out) == string(doc) {
			t.Fatalf("the changed directory: %v", err)
		}
		return out
	}
	const notComputed = "is not, byte for byte, the re-sign"
	for _, c := range []struct {
		command string
		signers []int
	}{{"sign", []int{1}}, {"install", []int{1, 2}}} {
		t.Run(c.command+"_refuses_any_other_field", func(t *testing.T) {
			s := changedScene(t, 2)
			export := s.export(t)
			for _, f := range otherFields {
				doc := changed(t, s.next(t), f.change)
				sigs := s.e.sign(t, doc, c.signers...)
				dir := writeProposalDir(t, doc, sigs)
				t.Log(f.name)
				s.refuses(t, coSign(c.command, dir, export, s.inForce(), "--yes"), notComputed)
				if got := readTestFile(t, filepath.Join(dir, proposalSigs)); string(got) != string(sigs) {
					t.Errorf("%s: the proposal's signatures changed", f.name)
				}
				if t.Failed() {
					t.Fatalf("accepted with another %s", f.name)
				}
			}
		})
	}

	t.Run("sign_refuses_proposal_on_another_base", func(t *testing.T) {
		s := changedScene(t, 2)
		export := s.export(t)
		// The same version with the same lists, on another version 5.
		other := buildDir(t, s.dirs[3], boundTo(s.e.bundle.InstallationID, func(d *directory.Directory) { d.Roles[0].MaxTTLSeconds-- }))
		doc := buildDir(t, other, func(d *directory.Directory) { d.Roles[0].MaxTTLSeconds++ })
		for _, c := range []struct {
			command string
			signers []int
		}{{"sign", []int{1}}, {"install", []int{1, 2}}} {
			dir := writeProposalDir(t, doc, s.e.sign(t, doc, c.signers...))
			s.refuses(t, coSign(c.command, dir, export, s.inForce(), "--yes"), notComputed)
		}
	})

	t.Run("sign_and_install_run_the_checks", func(t *testing.T) {
		s := changedScene(t, 2)
		export, ceremony, want := s.export(t), s.inForce(), s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1))
		s.serveVersion(t, 2)
		for _, command := range []string{"sign", "install"} {
			s.refuses(t, coSign(command, dir, export, ceremony, "--yes"), "the server serves trust bundle version 2")
			s.refuses(t, coSign(command, dir, export, s.sha(2), "--yes"), "(version 3) is not the one whose SHA-256")
		}
		s.serveVersion(t, 3)
		s.refuses(t, coSign("sign", dir, export, ceremony, "--yes", "--admin-key", s.e.fps[0]), "is not an admin of policy version 2")
	})

	t.Run("one_flag_without_the_other_is_usage", func(t *testing.T) {
		s := changedScene(t, 2)
		export, want := s.export(t), s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1))
		for _, command := range []string{"sign", "install"} {
			for _, c := range []struct {
				flags []string
				want  string
			}{
				{[]string{"--export", export}, "--export and --bundle-sha256 go together"},
				{[]string{"--bundle-sha256", s.inForce()}, "--export and --bundle-sha256 go together"},
				{[]string{"--previous", export}, "--export and --bundle-sha256 go together"},
				{[]string{"--export", export, "--previous", export}, "--export and --bundle-sha256 go together"},
				{[]string{"--export", export, "--bundle-sha256", "abc123"}, "64 hex digits"},
			} {
				code, stdout, stderr := run(t, append([]string{"directory", command, dir, "--yes"}, c.flags...)...)
				if code != 2 || stdout != "" || !strings.Contains(stderr, c.want) {
					t.Errorf("%s %v: exit %d, stdout %q, stderr %q; want a usage error holding %q", command, c.flags, code, stdout, stderr, c.want)
				}
			}
		}
		requireNotSigned(t, s.e, 0)
	})

	t.Run("without_flags_refusal_names_them", func(t *testing.T) {
		s := changedScene(t, 2)
		want := s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1))
		for _, command := range []string{"sign", "install"} {
			s.refuses(t, []string{"directory", command, dir, "--yes"}, earlierText(5, 1, 2),
				resignName+" --export FILE --bundle-sha256 HEX", "the same two flags", "certlease directory sign", "certlease directory install")
		}
	})

	t.Run("ordinary_proposal_unchanged", func(t *testing.T) {
		e := newDirEnv(t, 2, 2)
		e.installDirect(t, buildDir(t, nil, boundTo(e.bundle.InstallationID, roleBase(t, nil))))
		dir := filepath.Join(t.TempDir(), "p")
		for _, c := range []struct {
			args []string
			next string
		}{
			{[]string{"user", "disable", "alice", "--yes", "--out", dir},
				"Next: other admins run certlease directory sign " + dir + ", then one of you runs certlease directory install " + dir + ".\n"},
			{[]string{"directory", "sign", dir, "--yes", "--admin-key", e.fps[1]}, "Next: certlease directory install " + dir + "\n"},
			{[]string{"directory", "install", dir, "--yes"}, "directory version 2 installed"},
		} {
			out := accepts(t, c.args)
			requireHolds(t, out, c.next)
			for _, not := range []string{"--export", "--bundle-sha256", "last entry at"} {
				if strings.Contains(out, not) {
					t.Errorf("%v: stdout holds %q:\n%s", c.args, not, out)
				}
			}
		}
		if _, posts := e.installed(); posts != 1 {
			t.Fatalf("%d install posts, want 1", posts)
		}
	})

	t.Run("chain_refusal_asks_for_a_new_export", func(t *testing.T) {
		s := changedScene(t, 1)
		s.e.post = func(w http.ResponseWriter, _ serverclient.InstallDirectoryRequest) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"`+serverclient.AdminErrVersionChain+`"}`)
		}
		export, want := s.export(t), s.next(t)
		dir := writeProposalDir(t, want, s.e.sign(t, want, 1))
		for _, args := range [][]string{resignArgs(export, s.inForce()), coSign("install", dir, export, s.inForce())} {
			code, _, stderr := run(t, args...)
			if code != 1 {
				t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
			}
			requireHolds(t, stderr, "Make a new export", "certlease-signer export-log",
				"can be this same re-sign, installed by another admin", "there is nothing to re-sign")
			for _, not := range []string{"re-run this command", "re-run the command that produced it"} {
				if strings.Contains(stderr, not) {
					t.Errorf("%v: stderr holds %q: %s", args, not, stderr)
				}
			}
		}
		if _, posts := s.e.installed(); posts != 2 {
			t.Fatalf("%d install posts, want 2", posts)
		}
		if w := s.e.walked(); len(w) != 0 {
			t.Errorf("walked %v after the chain refusal of a re-sign", w)
		}
	})

	t.Run("host_above_the_base_warned", func(t *testing.T) {
		s := changedScene(t, 1)
		other := strings.Repeat("cd", 32)
		// web1 at the re-sign's version with other bytes, web2 far above.
		s.e.hostsStatus(t, hostRow("web1", 6, other), hostRow("web2", 9, other))
		args := []string{"directory", "resign", "--export", s.export(t), "--bundle-sha256", s.inForce()}
		useTerminal(t, true, "n\n")
		_, out, _ := run(t, args...)
		warned := []string{
			"Warning: host web1 reports directory version 6", "Warning: host web2 reports directory version 9",
			"find out why", "--previous",
		}
		requireHolds(t, out, warned...)
		if at := strings.Index(out, "Sign directory version 6?"); at < 0 || strings.Index(out, "Warning: host web2") > at {
			t.Errorf("the warning does not come before the question:\n%s", out)
		}
		if strings.Contains(out, "reset-directory") {
			t.Errorf("the warning sends the operator to reset-directory:\n%s", out)
		}
		requireNotSigned(t, s.e, 0)
		// It warns and does not refuse.
		requireHolds(t, accepts(t, append(args, "--yes")), warned...)
		if _, posts := s.e.installed(); posts != 1 {
			t.Fatalf("%d install posts, want 1", posts)
		}
	})

	t.Run("host_at_the_base_version_with_other_bytes_warned", func(t *testing.T) {
		s := changedScene(t, 1)
		s.e.hostsStatus(t, hostRow("web1", 5, strings.Repeat("cd", 32)))
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		requireHolds(t, out, "Warning: host web1 reports directory version 5")
	})

	// noWarning runs a re-sign against rows and requires that the status
	// was read and named no host.
	noWarning := func(t *testing.T, s *resignScene, rows ...serverclient.HostStatusRow) {
		t.Helper()
		b, err := json.Marshal(serverclient.HostsStatusAnswer{Hosts: rows})
		if err != nil {
			t.Fatal(err)
		}
		var called bool
		s.e.recordCall(http.MethodGet, serverclient.AdminHostsStatusPath, &called, string(b), http.StatusOK)
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		if strings.Contains(out, "Warning:") || strings.Contains(out, "did not run") || !s.e.wasCalled(&called) {
			t.Errorf("status read %t, want it read and no warning:\n%s", s.e.wasCalled(&called), out)
		}
	}

	t.Run("host_at_the_base_not_warned", func(t *testing.T) {
		s := changedScene(t, 1)
		silent := statusRow("web3", serverclient.HostStateActive, nil)
		noWarning(t, s, hostRow("web1", 5, trust.SHA256Hex(s.last())), hostRow("web2", 4, trust.SHA256Hex(s.dirs[3])), silent)
	})

	t.Run("host_with_the_new_document_not_warned", func(t *testing.T) {
		s := changedScene(t, 1)
		noWarning(t, s, hostRow("web1", 6, trust.SHA256Hex(s.next(t))))
	})

	t.Run("status_unavailable_not_refused", func(t *testing.T) {
		s := changedScene(t, 1)
		var called bool
		s.e.recordCall(http.MethodGet, serverclient.AdminHostsStatusPath, &called, `{"error":"x"}`, http.StatusServiceUnavailable)
		out := accepts(t, resignArgs(s.export(t), s.inForce()))
		requireHolds(t, out, "the check for hosts above directory version 5 did not run")
		if _, posts := s.e.installed(); posts != 1 || !s.e.wasCalled(&called) {
			t.Fatalf("%d install posts, status read %t; want 1 and true", posts, s.e.wasCalled(&called))
		}
	})

	t.Run("no_op_refusal_kept_for_edits", func(t *testing.T) {
		e := newDirEnv(t, 1, 1)
		e.installDirect(t, buildDir(t, nil, boundTo(e.bundle.InstallationID, roleBase(t, nil))))
		s, err := openAdminSession("", io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		err = editDirectory(context.Background(), s, editOpts{Yes: true}, io.Discard,
			func(*directory.Directory, *trust.Policy) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "leaves the directory as it is") {
			t.Fatalf("an edit that changes nothing: %v", err)
		}
		requireNotSigned(t, e, 0)
	})
}

// resignNext is how the next steps of a re-sign proposal name the flags.
const resignNext = "--export FILE --bundle-sha256 HEX"

// coSign is certlease directory sign or install of the re-sign proposal
// dir, followed by extra.
func coSign(command, dir, export, sha string, extra ...string) []string {
	return append([]string{"directory", command, dir, "--export", export, "--bundle-sha256", sha}, extra...)
}

// refusesAfterInstall is refuses for a scene that posted one install.
func (s *resignScene) refusesAfterInstall(t *testing.T, args []string, want string) {
	t.Helper()
	code, stdout, stderr := run(t, args...)
	if code != 1 || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("%v: exit %d, stdout %q, stderr %q; want a refusal holding %q", args, code, stdout, stderr, want)
	}
	requireNotSigned(t, s.e, 1)
}

// hostRow is the host status row of host name, whose heartbeat reports
// directory version with the SHA-256 sha.
func hostRow(name string, version uint64, sha string) serverclient.HostStatusRow {
	st := hbStatus(version, 100)
	st.Directory.SHA256 = sha
	return statusRow(name, serverclient.HostStateActive, &heartbeat.Heartbeat{Status: st})
}
