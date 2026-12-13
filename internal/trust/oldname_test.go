package trust

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// oldTag returns tag with the product name it carried before 03-13r. The
// rename is a clean break: nothing signed under an old tag is accepted.
func oldTag(tag string) string { return strings.Replace(tag, "certlease", "keyroster", 1) }

// oldNameVerdict is one root verifier's answer to a correctly signed
// bundle and policy, and how it names the roots it counted.
type oldNameVerdict struct {
	verifier, who string
	roots         int
	err           error
}

// oldNameVerify signs the golden bundle and policy under the given
// namespaces and runs every verifier of root signatures over them. The
// inputs are the same for every caller apart from the two namespaces.
func oldNameVerify(t *testing.T, bundleNS, policyNS string) []oldNameVerdict {
	t.Helper()
	root := edKey(t, seedRootA)
	policy := mustCanonical(t, goldenPolicy(t))
	policySigs := signAll(t, policyNS, policy, root)
	genesis := mustCanonical(t, goldenBundle(t, policy))
	genesisSigs := signAll(t, bundleNS, genesis, root)
	f := newSuccessorFixture(t)
	next := mustCanonical(t, f.next(t, f.rootA))

	_, _, genesisErr := VerifyGenesisBundle(genesis, genesisSigs, policy, policySigs, goldenPins(t), 1)
	_, selfErr := VerifySelfSigned(genesis, genesisSigs, policy, policySigs)
	_, _, nextErr := VerifySuccessor(f.prev, f.prevBytes, f.policy, next, signAll(t, bundleNS, next, f.rootA),
		f.policy, signAll(t, policyNS, f.policy, f.rootA))
	return []oldNameVerdict{
		{"VerifyGenesisBundle", "", 2, genesisErr},
		{"VerifySelfSigned", " (its own roots)", 2, selfErr},
		{"VerifySuccessor", " (previous roots)", 1, nextErr},
	}
}

// TestOldNameRefused (03-13r): a trust bundle and a policy signed under the
// old namespaces, and a bundle whose log origin has the old prefix, are
// refused; each twin under the current tag is accepted.
func TestOldNameRefused(t *testing.T) {
	// refused requires every verifier to answer that the document what
	// carries no signature that counts. A signature under ns is otherwise
	// good: it counts as soon as it is checked under ns itself.
	refused := func(t *testing.T, what, ns string, verdicts []oldNameVerdict) {
		t.Helper()
		for _, v := range verdicts {
			want := fmt.Sprintf("%v: %s%s signed by 0 of %d roots, need 1", ErrThreshold, what, v.who, v.roots)
			if !errors.Is(v.err, ErrThreshold) || v.err.Error() != want {
				t.Errorf("%s, %s signed under %s: %v, want %q", v.verifier, what, ns, v.err, want)
			}
		}
		root := edKey(t, seedRootA)
		doc := []byte("doc\n")
		got, err := CountPinnedSigners(doc, signAll(t, ns, doc, root), ns, map[string]ssh.PublicKey{fp(root): root.PublicKey()})
		if err != nil || len(got) != 1 {
			t.Errorf("a signature under %s, checked under it: %v, %v; want one signer", ns, got, err)
		}
	}
	accepted := func(t *testing.T, verdicts []oldNameVerdict) {
		t.Helper()
		for _, v := range verdicts {
			if v.err != nil {
				t.Errorf("%s: %v, want accepted", v.verifier, v.err)
			}
		}
	}

	t.Run("bundle_old_namespace_refused", func(t *testing.T) {
		ns := oldTag(NamespaceBundle)
		refused(t, "bundle", ns, oldNameVerify(t, ns, NamespacePolicy))
	})
	t.Run("bundle_new_namespace_accepted", func(t *testing.T) {
		accepted(t, oldNameVerify(t, NamespaceBundle, NamespacePolicy))
	})
	t.Run("policy_old_namespace_refused", func(t *testing.T) {
		ns := oldTag(NamespacePolicy)
		refused(t, "policy", ns, oldNameVerify(t, NamespaceBundle, ns))
	})
	t.Run("policy_new_namespace_accepted", func(t *testing.T) {
		accepted(t, oldNameVerify(t, NamespaceBundle, NamespacePolicy))
	})

	// withOrigin verifies the golden bundle with the given log origin,
	// signed under the current namespaces.
	withOrigin := func(t *testing.T, origin string) error {
		t.Helper()
		root := edKey(t, seedRootA)
		policy := mustCanonical(t, goldenPolicy(t))
		b := goldenBundle(t, policy)
		b.Log.Origin = origin
		doc := mustCanonical(t, b)
		_, _, err := VerifyGenesisBundle(doc, signAll(t, NamespaceBundle, doc, root), policy, signAll(t, NamespacePolicy, policy, root), goldenPins(t), 1)
		return err
	}
	origin := LogOrigin(p256Key(t, seedLog).PublicKey())
	t.Run("bundle_old_log_origin_refused", func(t *testing.T) {
		old := oldTag(origin)
		err := withOrigin(t, old)
		if want := fmt.Sprintf("bundle: %v: %q, want %q", ErrLogOrigin, old, origin); !errors.Is(err, ErrLogOrigin) || err.Error() != want {
			t.Fatalf("bundle with the log origin %s: %v, want %q", old, err, want)
		}
	})
	t.Run("bundle_new_log_origin_accepted", func(t *testing.T) {
		if err := withOrigin(t, origin); err != nil {
			t.Fatalf("bundle with the log origin %s: %v, want accepted", origin, err)
		}
	})
}
