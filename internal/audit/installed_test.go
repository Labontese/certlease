package audit

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// statedFixture is a hostFixture (directory v1 installed) with the
// revokeFixture that publishes over the same log.
type statedFixture struct {
	*hostFixture
	krls *revokeFixture
}

func newStatedFixture(t testing.TB) *statedFixture {
	t.Helper()
	hf := newHostFixture(t, 86400)
	return &statedFixture{hostFixture: hf, krls: hf.rf()}
}

// installed is what the signer states at this point of the log: the bundle
// and the directory in force.
func (sf *statedFixture) installed() krl.Installed {
	return krl.NewInstalled(sf.docs.bundle, sf.dirVersion, sf.dirRaw)
}

// publishStating logs a krl_publish entry whose KRL states in, or nothing
// when in is nil, and returns its index.
func (sf *statedFixture) publishStating(in *krl.Installed) int {
	sf.t.Helper()
	publishStating(sf.krls, sf.docs.version, in)
	return len(sf.leaves) - 1
}

// publishStating is rf.publish under trust bundle version bundle, with in as
// the KRL's statement (nil: none).
func publishStating(rf *revokeFixture, bundle uint64, in *krl.Installed) {
	rf.t.Helper()
	rf.publish(func(o *publishOpts) {
		o.bundle = bundle
		if in == nil {
			return
		}
		set, err := krl.PublishSet(o.entries, o.issuedAt)
		if err != nil {
			rf.t.Fatal(err)
		}
		if o.data, err = krl.EncodeInstalled(set, o.version, time.Unix(int64(o.issuedAt), 0), *in); err != nil { //nolint:gosec // G115: a test time
			rf.t.Fatal(err)
		}
	})
}

// directoryBody is the body of the n-th last directory_install entry (1:
// the last).
func (sf *statedFixture) directoryBody(n int) *tlog.DirectoryInstallBody {
	sf.t.Helper()
	for i := len(sf.leaves) - 1; i >= 0; i-- {
		l, err := tlog.DecodeLeaf(sf.leaves[i])
		if err != nil {
			sf.t.Fatal(err)
		}
		if l.Kind != tlog.KindDirectoryInstall {
			continue
		}
		if n--; n > 0 {
			continue
		}
		b, err := tlog.DecodeDirectoryInstallBody(l.Body)
		if err != nil {
			sf.t.Fatal(err)
		}
		return b
	}
	sf.t.Fatal("no such directory_install entry")
	return nil
}

// accepted verifies the log, which must hold, with the last KRL stating in
// (nil: nothing) and the report saying states.
func (sf *statedFixture) accepted(t *testing.T, in *krl.Installed, states bool) {
	t.Helper()
	requireStated(t, sf.krls, in, states)
}

func requireStated(t *testing.T, rf *revokeFixture, in *krl.Installed, states bool) {
	t.Helper()
	rep, err := rf.verifyAll()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.LastKRLStatesInstalled != states {
		t.Fatalf("LastKRLStatesInstalled = %v, want %v", rep.LastKRLStatesInstalled, states)
	}
	if (in == nil) != (rep.LastKRLStatement == nil) || (in != nil && *in != *rep.LastKRLStatement) {
		t.Fatalf("LastKRLStatement = %+v, want %+v", rep.LastKRLStatement, in)
	}
	// Report.LastKRL is the KRL that was published, statement and all:
	// revoke recover compares it with the one certlease-server served.
	if rep.LastKRL == nil {
		t.Fatal("no LastKRL")
	}
	p, err := krl.Parse(rep.LastKRL.KRL)
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	if in != nil {
		if want, err = in.Comment(); err != nil {
			t.Fatal(err)
		}
	}
	if p.Comment != want {
		t.Fatalf("LastKRL's comment is %q, want %q", p.Comment, want)
	}
	if _, err := krl.VerifyManifest(rep.LastKRL.Manifest, rep.LastKRL.Sig, rep.LastKRL.KRL, rep.Bundle, auditInstallationID, 0); err != nil {
		t.Fatalf("LastKRL's manifest: %v", err)
	}
}

// refused asserts that the krl_publish entry at index is refused because
// its KRL is neither the one stating nothing nor the one stating what is
// installed there, which the error names.
func (sf *statedFixture) refused(t *testing.T, index int, installed krl.Installed) {
	t.Helper()
	_, err := sf.krls.verifyAll()
	entry := fmt.Sprintf("audit: entry %d (krl_publish): its KRL SHA-256 is not that of the KRL re-derived from the log's revocations", index)
	cause := fmt.Sprintf("neither stating nothing nor stating what is installed here (trust bundle sha256 %s, directory v%d sha256 %q)",
		installed.BundleSHA256, installed.DirectoryVersion, installed.DirectorySHA256)
	if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), cause) {
		t.Fatalf("Verify: %v\nwant %q and %q", err, entry, cause)
	}
}

// TestVerifyInstalledStatement (04-07b, T-04-27): audit verify derives each
// KRL's statement from the last bundle_install and directory_install entry
// before it and accepts exactly that statement or none.
func TestVerifyInstalledStatement(t *testing.T) {
	t.Run("states_installed_ok", func(t *testing.T) {
		sf := newStatedFixture(t)
		in := sf.installed()
		sf.publishStating(&in)
		sf.accepted(t, &in, true)
	})
	t.Run("states_no_directory_ok", func(t *testing.T) {
		rf := newRevokeFixture(t)
		body, err := tlog.DecodeBundleInstallBody(mustLeafBody(t, rf.leaves[0]))
		if err != nil {
			t.Fatal(err)
		}
		in := krl.NewInstalled(body.Bundle, 0, nil)
		publishStating(rf, 1, &in)
		requireStated(t, rf, &in, true)
	})
	// The KRL with a statement is re-derived from the log's revocations
	// too: the other cases revoke nothing, so only this one tells a KRL
	// that lists them from one that leaves them out.
	t.Run("states_installed_with_live_revocations", func(t *testing.T) {
		sf := newStatedFixture(t)
		c := sf.krls.issue()
		sf.krls.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial},
			[]tlog.RevokedEntry{serialEntry(c)}, nil)
		in := sf.installed()
		sf.publishStating(&in)
		sf.accepted(t, &in, true)
		rep, err := sf.krls.verifyAll()
		if err != nil {
			t.Fatal(err)
		}
		p, err := krl.Parse(rep.LastKRL.KRL)
		if err != nil || !p.RevokesSerial(c.SignatureKey.Marshal(), c.Serial) {
			t.Fatalf("the accepted KRL does not revoke serial %d: %+v, %v", c.Serial, p, err)
		}
		// The same statement over a KRL that leaves the revocation out,
		// with its manifest signed by the ops key.
		sf.krls.publish(func(o *publishOpts) {
			if o.data, err = krl.EncodeInstalled(krl.Set{}, o.version, time.Unix(int64(o.issuedAt), 0), in); err != nil { //nolint:gosec // G115: a test time
				t.Fatal(err)
			}
		})
		sf.refused(t, len(sf.leaves)-1, in)
	})
	t.Run("no_statement_ok", func(t *testing.T) {
		sf := newStatedFixture(t)
		sf.publishStating(nil)
		sf.accepted(t, nil, false)
	})
	t.Run("no_statement_after_one_ok", func(t *testing.T) {
		sf := newStatedFixture(t)
		in := sf.installed()
		sf.publishStating(&in)
		sf.publishStating(nil)
		sf.accepted(t, nil, false)
	})
	t.Run("other_directory_version_refused", func(t *testing.T) {
		sf := newStatedFixture(t)
		other := sf.installed()
		other.DirectoryVersion++
		sf.refused(t, sf.publishStating(&other), sf.installed())
	})
	t.Run("other_directory_hash_refused", func(t *testing.T) {
		// The installed version with the hash of other bytes: the previous
		// directory's, and the signatures' of the installed one.
		for name, other := range map[string]func(sf *statedFixture) []byte{
			"previous directory": func(sf *statedFixture) []byte { return sf.directoryBody(2).Directory },
			"signatures":         func(sf *statedFixture) []byte { return sf.directoryBody(1).Sigs },
		} {
			t.Run(name, func(t *testing.T) {
				sf := newStatedFixture(t)
				sf.publish()
				in := sf.installed()
				in.DirectorySHA256 = trust.SHA256Hex(other(sf))
				if in == sf.installed() {
					t.Fatal("the other bytes have the installed directory's hash")
				}
				sf.refused(t, sf.publishStating(&in), sf.installed())
			})
		}
	})
	t.Run("other_bundle_hash_refused", func(t *testing.T) {
		for name, other := range map[string]func(sf *statedFixture, previous []byte) []byte{
			"previous bundle": func(_ *statedFixture, previous []byte) []byte { return previous },
			"policy":          func(sf *statedFixture, _ []byte) []byte { return sf.docs.policy },
		} {
			t.Run(name, func(t *testing.T) {
				sf := newStatedFixture(t)
				previous := sf.docs.bundle
				sf.installPolicy(func(*trust.Policy) {})
				in := sf.installed()
				in.BundleSHA256 = trust.SHA256Hex(other(sf, previous))
				sf.refused(t, sf.publishStating(&in), sf.installed())
			})
		}
	})
	t.Run("statement_of_the_previous_directory_refused", func(t *testing.T) {
		sf := newStatedFixture(t)
		previous := sf.installed()
		sf.publishStating(&previous)
		sf.publish() // directory v2
		sf.refused(t, sf.publishStating(&previous), sf.installed())
	})
	t.Run("unauthorized_directory_still_stated_ok", func(t *testing.T) {
		sf := newStatedFixture(t)
		// The successor policy's user profile no longer covers role ops
		// (3600 s), so the directory stays installed and unauthorized.
		sf.installPolicy(func(p *trust.Policy) {
			p.CAProfiles = append([]trust.CAProfile(nil), p.CAProfiles...)
			p.CAProfiles[0].MaxTTLSeconds = 600
		})
		d, err := directory.Parse(sf.dirRaw)
		if err != nil {
			t.Fatal(err)
		}
		if err := authorizeDirectory(sf.dirRaw, sf.directoryBody(1).Sigs, d, sf.pol); err == nil {
			t.Fatal("the directory is still authorized under the successor policy")
		}
		in := sf.installed()
		sf.publishStating(&in)
		sf.accepted(t, &in, true)
	})
	t.Run("statement_follows_bundle_install", func(t *testing.T) {
		sf := newStatedFixture(t)
		old := sf.installed()
		sf.publishStating(&old)
		sf.installPolicy(func(*trust.Policy) {})
		in := sf.installed()
		if in.BundleSHA256 == old.BundleSHA256 {
			t.Fatal("the successor bundle has the old hash")
		}
		sf.publishStating(&in)
		sf.accepted(t, &in, true)
		sf.refused(t, sf.publishStating(&old), in)
	})
	t.Run("report_says_whether_stated", func(t *testing.T) {
		sf := newStatedFixture(t)
		rep, err := sf.krls.verifyAll()
		if err != nil {
			t.Fatal(err)
		}
		if rep.LastKRL != nil || rep.LastKRLStatement != nil || rep.LastKRLStatesInstalled {
			t.Fatalf("a log without a KRL: %+v, %v", rep.LastKRLStatement, rep.LastKRLStatesInstalled)
		}
		first := sf.installed()
		sf.publishStating(&first)
		sf.accepted(t, &first, true)
		// Installed after the last KRL: it states the directory before.
		sf.publish()
		sf.accepted(t, &first, false)
		second := sf.installed()
		sf.publishStating(&second)
		sf.accepted(t, &second, true)
		// A new bundle leaves the directory installed.
		sf.installPolicy(func(*trust.Policy) {})
		rep, err = sf.krls.verifyAll()
		if err != nil || !rep.LastKRLStatesInstalled || rep.LastKRLStatement == nil || *rep.LastKRLStatement != second {
			t.Fatalf("after a bundle_install: %v, %v", rep, err)
		}
	})
}
