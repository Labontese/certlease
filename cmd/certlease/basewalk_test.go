package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/sshsig"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/webauthn"
)

// newChainEnv is newDirEnv with three admins at quorum 1 and a bundle
// chain that holds the genesis bundle (04-07). The configured admin key is
// admin2's, which every policy of these tests names, so the admin
// requests stay authorized across the successors.
func newChainEnv(t *testing.T) *dirEnv {
	t.Helper()
	return newChainEnvQuorum(t, 1)
}

// newChainEnvQuorum is newChainEnv with the genesis policy at quorum.
func newChainEnvQuorum(t *testing.T, quorum int) *dirEnv {
	t.Helper()
	e := newDirEnv(t, 3, quorum)
	e.cfg.AdminKey = e.fps[2]
	if _, err := saveConfig(e.cfg, true); err != nil {
		t.Fatal(err)
	}
	var genesis serverclient.TrustResponse
	if err := json.Unmarshal(e.trustDoc, &genesis); err != nil {
		t.Fatal(err)
	}
	e.chain = map[uint64]serverclient.TrustResponse{1: genesis}
	return e
}

// rootSigned returns the genesis root's SSHSIG signature over doc.
func (e *dirEnv) rootSigned(t *testing.T, doc []byte, namespace string) []byte {
	t.Helper()
	root, err := ssh.NewSignerFromKey(e.root)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, root, namespace, doc)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// reissued returns the bundle time issuedAt moved by shift.
func reissued(t *testing.T, issuedAt string, shift time.Duration) string {
	t.Helper()
	at, err := time.Parse(trust.TimeFormat, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	return at.Add(shift).Format(trust.TimeFormat)
}

// successorOf returns the root-signed successor of prev: the next bundle
// version, issued a second later, so that each version has bytes of its
// own. With admins it carries the next policy version, naming exactly
// those of e's admins at quorum; without, prev's policy unchanged.
func (e *dirEnv) successorOf(t *testing.T, prev serverclient.TrustResponse, quorum uint32, admins ...int) serverclient.TrustResponse {
	t.Helper()
	b, err := trust.ParseBundle(prev.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	next := *b
	next.Version, next.Prev = b.Version+1, trust.SHA256Hex(prev.Bundle)
	next.IssuedAt = reissued(t, b.IssuedAt, time.Second)
	out := serverclient.TrustResponse{Policy: prev.Policy, PolicySigs: prev.PolicySigs, BundleVersion: next.Version}
	if len(admins) > 0 {
		p, err := trust.ParsePolicy(prev.Policy)
		if err != nil {
			t.Fatal(err)
		}
		p.Version, p.Prev, p.AdminQuorum, p.Admins = p.Version+1, trust.SHA256Hex(prev.Policy), quorum, nil
		for _, i := range admins {
			p.Admins = append(p.Admins, trust.AdminKey{Name: fmt.Sprintf("admin%d", i), Key: trust.FormatKey(e.signers[i].PublicKey())})
		}
		if out.Policy, err = p.Canonical(); err != nil {
			t.Fatal(err)
		}
		out.PolicySigs = e.rootSigned(t, out.Policy, trust.NamespacePolicy)
	}
	next.PolicySHA256 = trust.SHA256Hex(out.Policy)
	if out.Bundle, err = next.Canonical(); err != nil {
		t.Fatal(err)
	}
	out.BundleSigs = e.rootSigned(t, out.Bundle, trust.NamespaceBundle)
	return out
}

// rotate makes the successor of the bundle in force (successorOf) the
// bundle and policy the fake serves and authorizes by.
func (e *dirEnv) rotate(t *testing.T, quorum uint32, admins ...int) {
	t.Helper()
	next := e.successorOf(t, e.chain[e.bundle.Version], quorum, admins...)
	b, err := trust.ParseBundle(next.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	p, err := trust.ParsePolicy(next.Policy)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.chain[b.Version], e.bundle, e.pol, e.trustDoc = next, b, p, doc
}

// keep is rotate with the policy unchanged.
func (e *dirEnv) keep(t *testing.T) {
	t.Helper()
	e.rotate(t, 0)
}

// chainBase is directory version 5, a number none of the asserted policy
// versions has, with the user alice, bound to installation id.
func chainBase(t *testing.T, id string) []byte {
	t.Helper()
	alice, _ := pendingEntry(t, webauthn.AlgES256)
	doc := buildDir(t, nil, boundTo(id, addUser("alice", credOf(alice))))
	for range 4 {
		doc = buildDir(t, doc, func(*directory.Directory) {})
	}
	return doc
}

// serveBase makes doc with sigs the directory the fake serves.
func (e *dirEnv) serveBase(doc, sigs []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.doc, e.sigs = doc, sigs
}

// walked returns the versions asked of the admin trust route since the
// last call.
func (e *dirEnv) walked() []uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.walks
	e.walks = nil
	return w
}

// strangerSigned returns doc signed by a fresh key no policy names, and
// that key in its trust.FormatKey form.
func strangerSigned(t *testing.T, doc []byte) ([]byte, string) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, s, directory.Namespace, doc)
	if err != nil {
		t.Fatal(err)
	}
	return sig, trust.FormatKey(s.PublicKey())
}

// requireRefusal runs args and requires exit 1, nothing on stdout, every
// string of want on stderr and none of not.
func requireRefusal(t *testing.T, args, want, not []string) {
	t.Helper()
	code, stdout, stderr := run(t, args...)
	if code != 1 || stdout != "" {
		t.Fatalf("%v: exit %d, stdout %q, stderr %q; want exit 1 and no stdout", args, code, stdout, stderr)
	}
	for _, s := range want {
		if !strings.Contains(stderr, s) {
			t.Errorf("%v: stderr %q lacks %q", args, stderr, s)
		}
	}
	for _, s := range not {
		if strings.Contains(stderr, s) {
			t.Errorf("%v: stderr %q holds %q", args, stderr, s)
		}
	}
}

// The three refusals of a base the policy in force does not cover.
const resignName = "certlease directory resign"

// earlierText is the start of the refusal that names an earlier policy.
func earlierText(dir, policy, inForce uint64) string {
	return fmt.Sprintf("directory version %d is signed by the admins of policy version %d, not by those of policy version %d in force", dir, policy, inForce)
}

var (
	noPolicyText = []string{"not signed by the policy admins", "no admin quorum of this installation, under the policy in force or an earlier one, signed these bytes"}
	cannotTell   = []string{
		"not signed by the policy admins", "a successor policy changed the admins or the admin quorum",
		"bytes the admins did not sign", "could not tell which:",
	}
)

func TestBaseUnderEarlierPolicy(t *testing.T) {
	// adminChange is a chain of two bundles that drops admin0 and admin1,
	// with the base signed by admin0 under policy version 1.
	adminChange := func(t *testing.T) *dirEnv {
		t.Helper()
		e := newChainEnv(t)
		base := chainBase(t, e.bundle.InstallationID)
		sigs := e.sign(t, base, 0)
		e.rotate(t, 1, 2)
		e.serveBase(base, sigs)
		return e
	}

	t.Run("base_in_force_unchanged", func(t *testing.T) {
		e := newChainEnv(t)
		e.keep(t)
		e.rotate(t, 1, 1, 2)
		base := chainBase(t, e.bundle.InstallationID)
		e.serveBase(base, e.sign(t, base, 2))
		if code, stdout, stderr := run(t, "directory", "show"); code != 0 || !strings.Contains(stdout, "version 5") {
			t.Fatalf("directory show: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if code, stdout, stderr := run(t, "user", "disable", "alice", "--yes"); code != 0 {
			t.Fatalf("user disable: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if doc, posts := e.installed(); posts != 1 || docVersion(doc) != 6 {
			t.Fatalf("installed version %d after %d posts, want 6 after 1", docVersion(doc), posts)
		}
		if w := e.walked(); len(w) != 0 {
			t.Fatalf("a base under the policy in force walked back over versions %v", w)
		}
	})

	t.Run("base_under_earlier_policy_names_version_and_resign", func(t *testing.T) {
		// Bundle 2 keeps policy 1, so no policy version equals its bundle's.
		e := newChainEnv(t)
		base := chainBase(t, e.bundle.InstallationID)
		byAdmin0, byAdmin1 := e.sign(t, base, 0), e.sign(t, base, 1)
		e.keep(t)
		e.rotate(t, 1, 1, 2)
		e.rotate(t, 1, 2)
		edit := []string{"user", "disable", "alice", "--yes"}
		for _, c := range []struct {
			name   string
			sigs   []byte
			policy uint64
			walked []uint64
		}{
			{"admin0", byAdmin0, 1, []uint64{3, 2}},
			{"admin1", byAdmin1, 2, []uint64{3}},
		} {
			e.serveBase(base, c.sigs)
			requireRefusal(t, edit, []string{earlierText(5, c.policy, 3), resignName}, []string{"could not tell"})
			if w := e.walked(); !slices.Equal(w, c.walked) {
				t.Errorf("%s: walked %v, want %v", c.name, w, c.walked)
			}
		}
		requireNotSigned(t, e, 0)

		// A raised quorum is the same case.
		q := newChainEnv(t)
		qbase := chainBase(t, q.bundle.InstallationID)
		one := q.sign(t, qbase, 2)
		q.rotate(t, 2, 0, 1, 2)
		q.serveBase(qbase, one)
		requireRefusal(t, edit, []string{earlierText(5, 1, 2), resignName}, nil)
		requireNotSigned(t, q, 0)
	})

	t.Run("proposal_commands_refuse_with_resign_hint", func(t *testing.T) {
		e := adminChange(t)
		next := buildDir(t, e.doc, func(d *directory.Directory) { d.Users[0].Status = directory.StatusDisabled })
		dir := writeProposalDir(t, next, e.sign(t, next, 1))
		for _, args := range [][]string{{"directory", "sign", dir, "--yes"}, {"directory", "install", dir, "--yes"}} {
			requireRefusal(t, args, []string{earlierText(5, 1, 2), resignName}, nil)
		}
		requireNotSigned(t, e, 0)
	})

	t.Run("user_list_refuses_with_resign_hint", func(t *testing.T) {
		e := adminChange(t)
		requireRefusal(t, []string{"user", "list"}, []string{earlierText(5, 1, 2), resignName}, nil)
		requireNotSigned(t, e, 0)
	})

	t.Run("directory_show_refuses_with_resign_hint", func(t *testing.T) {
		e := adminChange(t)
		requireRefusal(t, []string{"directory", "show"}, []string{earlierText(5, 1, 2), resignName}, nil)
		requireNotSigned(t, e, 0)
	})

	t.Run("base_signed_by_no_policy_names_server", func(t *testing.T) {
		e := newChainEnv(t)
		e.rotate(t, 1, 1, 2)
		e.keep(t)
		e.rotate(t, 1, 2)
		base := chainBase(t, e.bundle.InstallationID)
		sigs, _ := strangerSigned(t, base)
		e.serveBase(base, sigs)
		not := []string{resignName, "could not tell"}
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"}, noPolicyText, not)
		if w := e.walked(); !slices.Equal(w, []uint64{3, 2, 1}) {
			t.Errorf("walked %v, want every earlier version [3 2 1]", w)
		}
		requireNotSigned(t, e, 0)

		// At bundle version 1 there is nothing to walk over.
		g := newChainEnv(t)
		g.serveBase(base, sigs)
		requireRefusal(t, []string{"directory", "show"}, noPolicyText, not)
		if w := g.walked(); len(w) != 0 {
			t.Errorf("walked %v from bundle version 1", w)
		}
	})

	t.Run("fewer_than_the_quorum_names_no_quorum", func(t *testing.T) {
		// One admin of a quorum of two, under every policy: an admin did
		// sign, no quorum did.
		e := newChainEnvQuorum(t, 2)
		base := chainBase(t, e.bundle.InstallationID)
		one := e.sign(t, base, 0)
		e.rotate(t, 2, 1, 2)
		e.serveBase(base, one)
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"}, noPolicyText,
			[]string{resignName, "could not tell", "no admins of this installation"})
		requireNotSigned(t, e, 0)
	})

	t.Run("earlier_policy_refusal_states_only_what_was_verified", func(t *testing.T) {
		e := adminChange(t)
		// The walk shows who signed the bytes, not when or why. The way on
		// is the re-sign, which builds on the signer's log and not on
		// these bytes (R3).
		requireRefusal(t, []string{"directory", "show"},
			[]string{
				"SHA-256 " + trust.SHA256Hex(e.doc), "left behind", "an old directory", "a removed admin's key",
				resignName + " --export FILE --bundle-sha256 HEX", "certlease-signer export-log", "after install-bundle",
				"ceremony transcript", "never from the server",
			},
			[]string{"after it was signed", "certlease audit verify", "before running"})
	})

	t.Run("earlier_policy_base_that_does_not_validate_names_the_policy", func(t *testing.T) {
		e := newChainEnv(t)
		// Signed bytes that are no directory document.
		doc := []byte(`{"version":5}`)
		byAdmin0, byAdmin2 := e.sign(t, doc, 0), e.sign(t, doc, 2)
		e.rotate(t, 1, 2)
		e.serveBase(doc, byAdmin0)
		requireRefusal(t, []string{"directory", "show"},
			[]string{"signed by the admins of policy version 1, not by those of policy version 2 in force", "does not validate here"},
			[]string{"installed directory", resignName})
		// Under the policy in force the text is as before.
		e.serveBase(doc, byAdmin2)
		requireRefusal(t, []string{"directory", "show"},
			[]string{"the installed directory is signed by the policy admins but does not validate here"}, []string{resignName})
		requireNotSigned(t, e, 0)
	})

	t.Run("older_server_without_route_names_both_causes", func(t *testing.T) {
		e := adminChange(t)
		e.override["GET "+serverclient.AdminTrustVersionPath(1)] = func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404 page not found\n")
		}
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"reading trust bundle version 1", "older certlease-server"}, cannotTell...),
			[]string{resignName, "after it was signed"})
		requireNotSigned(t, e, 0)
	})

	t.Run("earlier_bundle_not_chained_refused", func(t *testing.T) {
		e := adminChange(t)
		// Another root-signed version 1 with the policy that signed the
		// base: its SHA-256 is not version 2's prev.
		forged := e.chain[1]
		b, err := trust.ParseBundle(forged.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		b.IssuedAt = reissued(t, b.IssuedAt, -time.Second)
		if forged.Bundle, err = b.Canonical(); err != nil {
			t.Fatal(err)
		}
		forged.BundleSigs = e.rootSigned(t, forged.Bundle, trust.NamespaceBundle)
		e.chain[1] = forged
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"trust bundle version 1, as the server sent it, does not verify as the predecessor of version 2"}, cannotTell...),
			[]string{resignName, earlierText(5, 1, 2)})
		requireNotSigned(t, e, 0)
	})

	t.Run("earlier_policy_not_bound_refused", func(t *testing.T) {
		e := adminChange(t)
		// The real version 1 bundle with a policy it does not name, whose
		// only admin signed the base.
		sigs, mallory := strangerSigned(t, e.doc)
		forged := e.chain[1]
		p, err := trust.ParsePolicy(forged.Policy)
		if err != nil {
			t.Fatal(err)
		}
		p.Admins = []trust.AdminKey{{Name: "mallory", Key: mallory}}
		if forged.Policy, err = p.Canonical(); err != nil {
			t.Fatal(err)
		}
		forged.PolicySigs = e.rootSigned(t, forged.Policy, trust.NamespacePolicy)
		e.chain[1] = forged
		e.serveBase(e.doc, sigs)
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"does not verify as the predecessor of version 2"}, cannotTell...),
			[]string{resignName, earlierText(5, 1, 2)})
		requireNotSigned(t, e, 0)
	})

	t.Run("second_trust_answer_supplies_signatures_only", func(t *testing.T) {
		e := adminChange(t)
		// A whole root-signed chain of its own, whose version 1 policy
		// names only the key that signed the base. Its version 2 is the
		// server's second answer to the trust route: the walk may take
		// its signatures, never its documents, and says that the bundle
		// changed.
		sigs, mallory := strangerSigned(t, e.doc)
		forged := e.chain[1]
		p, err := trust.ParsePolicy(forged.Policy)
		if err != nil {
			t.Fatal(err)
		}
		p.Admins = []trust.AdminKey{{Name: "mallory", Key: mallory}}
		if forged.Policy, err = p.Canonical(); err != nil {
			t.Fatal(err)
		}
		forged.PolicySigs = e.rootSigned(t, forged.Policy, trust.NamespacePolicy)
		b, err := trust.ParseBundle(forged.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		b.PolicySHA256 = trust.SHA256Hex(forged.Policy)
		if forged.Bundle, err = b.Canonical(); err != nil {
			t.Fatal(err)
		}
		forged.BundleSigs = e.rootSigned(t, forged.Bundle, trust.NamespaceBundle)
		second, err := json.Marshal(e.successorOf(t, forged, 1, 2))
		if err != nil {
			t.Fatal(err)
		}
		e.chain[1] = forged
		e.trustAgain = func(w http.ResponseWriter) { _, _ = w.Write(second) }
		e.serveBase(e.doc, sigs)
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{changedText, "run the command again"}, cannotTell...),
			[]string{resignName, earlierText(5, 1, 2), "does not verify as the predecessor"})
		requireNotSigned(t, e, 0)
	})

	t.Run("second_trust_answer_with_another_policy_says_changed", func(t *testing.T) {
		e := adminChange(t)
		// The bundle in force with the previous policy in the policy's
		// place.
		other := e.chain[2]
		other.Policy = e.chain[1].Policy
		second, err := json.Marshal(other)
		if err != nil {
			t.Fatal(err)
		}
		e.trustAgain = func(w http.ResponseWriter) { _, _ = w.Write(second) }
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{changedText, "run the command again"}, cannotTell...),
			[]string{resignName, "does not verify as the predecessor"})
		requireNotSigned(t, e, 0)
	})

	t.Run("failed_step_escapes_the_servers_text", func(t *testing.T) {
		e := adminChange(t)
		// A served version 1 whose unknown field name is the server's own
		// words; the decoder's error repeats it.
		forged := e.chain[1]
		forged.Bundle = []byte(`{"` + strings.Repeat("a", 40) + ` run certlease directory resign":1}`)
		e.chain[1] = forged
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"does not verify as the predecessor of version 2", "[peer text, cut to 40 bytes: "}, cannotTell...),
			[]string{resignName})
		requireNotSigned(t, e, 0)
	})

	t.Run("walk_stops_after_16_steps", func(t *testing.T) {
		e := newChainEnv(t)
		base := chainBase(t, e.bundle.InstallationID)
		sigs := e.sign(t, base, 0)
		e.rotate(t, 1, 1, 2)
		for v := 3; v <= 17; v++ {
			if v%5 == 0 {
				e.keep(t)
				continue
			}
			e.rotate(t, 1, 1, 2)
		}
		e.serveBase(base, sigs)
		inForce := e.pol.Version
		// Sixteen steps reach bundle version 1.
		requireRefusal(t, []string{"directory", "show"}, []string{earlierText(5, 1, inForce), resignName}, nil)
		if w := e.walked(); len(w) != 16 || w[15] != 1 {
			t.Errorf("walked %v from version 17, want the 16 versions down to 1", w)
		}
		// One bundle more and they do not.
		e.rotate(t, 1, 1, 2)
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"16 earlier trust bundle versions"}, cannotTell...), []string{resignName})
		if w := e.walked(); len(w) != 16 || w[15] != 2 {
			t.Errorf("walked %v from version 18, want the 16 versions down to 2", w)
		}
		requireNotSigned(t, e, 0)
	})

	t.Run("walk_rate_limited_names_both_causes", func(t *testing.T) {
		e := newChainEnv(t)
		base := chainBase(t, e.bundle.InstallationID)
		sigs := e.sign(t, base, 0)
		e.rotate(t, 1, 1, 2)
		e.rotate(t, 1, 2)
		e.serveBase(base, sigs)
		e.override["GET "+serverclient.AdminTrustVersionPath(1)] = func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		}
		requireRefusal(t, []string{"user", "disable", "alice", "--yes"},
			append([]string{"reading trust bundle version 1", "rate-limiting requests", "try again in 7 s"}, cannotTell...), []string{resignName})
		if w := e.walked(); !slices.Equal(w, []uint64{2, 1}) {
			t.Errorf("walked %v, want [2 1] and no retry", w)
		}
		requireNotSigned(t, e, 0)
	})

	t.Run("signatures_in_force_unreadable_names_both_causes", func(t *testing.T) {
		e := adminChange(t)
		e.trustAgain = func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
		requireRefusal(t, []string{"directory", "show"},
			append([]string{"reading the signatures of trust bundle version 2"}, cannotTell...), []string{resignName})
		if w := e.walked(); len(w) != 0 {
			t.Errorf("walked %v without the signatures of the bundle in force", w)
		}
	})

	t.Run("base_of_other_installation_refused", func(t *testing.T) {
		e := newChainEnv(t)
		e.rotate(t, 1, 2)
		base := chainBase(t, otherInstallation)
		e.serveBase(base, e.sign(t, base, 2))
		requireRefusal(t, []string{"directory", "show"}, []string{"is bound to installation " + otherInstallation}, []string{resignName})
		if w := e.walked(); len(w) != 0 {
			t.Errorf("walked %v for a base under the policy in force", w)
		}
	})

	t.Run("earlier_policy_base_of_other_installation_refused", func(t *testing.T) {
		e := newChainEnv(t)
		base := chainBase(t, otherInstallation)
		sigs := e.sign(t, base, 0)
		e.rotate(t, 1, 2)
		e.serveBase(base, sigs)
		requireRefusal(t, []string{"directory", "show"}, []string{"is bound to installation " + otherInstallation}, []string{resignName})
		requireNotSigned(t, e, 0)
	})
}

// changedText is the walk's reason when the second answer of the trust
// route holds other documents than the verified ones.
const changedText = "the trust bundle changed while it was read"

// otherInstallation is an installation ID no test bundle has.
const otherInstallation = "00000000000000000000000000000001"
