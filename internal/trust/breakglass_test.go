package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// skEd25519Key returns the canonical sk-ssh-ed25519@openssh.com public key
// whose Ed25519 part has seed byte n repeated, with application "ssh:"
// (03-14).
func skEd25519Key(t *testing.T, n byte) string {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name string
		Key  []byte
		App  string
	}{ssh.KeyAlgoSKED25519, pub, "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return FormatKey(k)
}

// skECDSA256Key returns the canonical sk-ecdsa-sha2-nistp256@openssh.com
// public key whose P-256 point is that of p256Key(t, n), with application
// "ssh:" (03-14, Bsk).
func skECDSA256Key(t *testing.T, n byte) string {
	t.Helper()
	pub, ok := p256Key(t, n).PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("p256Key is not an ECDSA key")
	}
	point, err := pub.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name  string
		Curve string
		Key   []byte
		App   string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", point.Bytes(), "ssh:"}))
	if err != nil {
		t.Fatal(err)
	}
	return FormatKey(k)
}

// skEntries are break-glass entries of both security-key types (03-14,
// Bsk) for seed n in custody.
func skEntries(t *testing.T, n byte, custody string) []*KeyEntry {
	t.Helper()
	return []*KeyEntry{
		{Key: skEd25519Key(t, n), Alg: ssh.KeyAlgoSKED25519, Custody: custody},
		{Key: skECDSA256Key(t, n), Alg: ssh.KeyAlgoSKECDSA256, Custody: custody},
	}
}

// TestBundleBreakglass (03-14): the bundle's optional break-glass entry is
// the last field, absent from every earlier bundle's bytes, and Validate
// admits only an Ed25519, ECDSA P-256, sk-ed25519 or sk-ecdsa256 key (the
// two security-key types from Bsk, and only with custody fido), of the
// algorithm it names, under the root custody rule, equal to no other key
// of the bundle. No other entry of the bundle takes a security-key type.
func TestBundleBreakglass(t *testing.T) {
	policy := mustCanonical(t, goldenPolicy(t))
	with := func(e *KeyEntry) *Bundle {
		b := goldenBundle(t, policy)
		b.Breakglass = e
		return b
	}
	refused := func(t *testing.T, e *KeyEntry, want error) {
		t.Helper()
		err := with(e).Validate()
		if !errors.Is(err, want) {
			t.Fatalf("Validate with break-glass entry %+v = %v, want %v", e, err, want)
		}
	}

	t.Run("field_round_trips", func(t *testing.T) {
		b := goldenBreakglassBundle(t, policy)
		data := mustCanonical(t, b)
		last := `,"breakglass":{"key":"` + b.Breakglass.Key + `","alg":"ssh-ed25519","custody":"software"}}` + "\n"
		if !bytes.HasSuffix(data, []byte(last)) {
			t.Fatalf("the canonical bundle does not end with the break-glass entry %q:\n%s", last, data)
		}
		got, err := ParseBundle(data)
		if err != nil {
			t.Fatalf("ParseBundle: %v", err)
		}
		if got.Breakglass == nil || *got.Breakglass != *b.Breakglass {
			t.Fatalf("parsed break-glass entry %+v, want %+v", got.Breakglass, b.Breakglass)
		}
		re, err := got.Canonical()
		if err != nil || !bytes.Equal(re, data) {
			t.Fatalf("the parsed bundle re-encodes to %q (%v), want %q", re, err, data)
		}
	})

	t.Run("absent_keeps_bytes", func(t *testing.T) {
		for _, name := range []string{"bundle_genesis_v1.json", "bundle_rotation_v1.json"} {
			data, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // G304: fixed test vector path
			if err != nil {
				t.Fatal(err)
			}
			b, err := ParseBundle(data)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if b.Breakglass != nil {
				t.Fatalf("%s: a break-glass entry %+v appeared", name, b.Breakglass)
			}
			re, err := b.Canonical()
			if err != nil || !bytes.Equal(re, data) {
				t.Fatalf("%s re-encodes to other bytes (%v)", name, err)
			}
			if bytes.Contains(re, []byte("breakglass")) {
				t.Fatalf("%s re-encodes with a breakglass field", name)
			}
		}
	})

	t.Run("empty_object_refused", func(t *testing.T) {
		data, err := os.ReadFile(filepath.Join(vectorDir, "bundle_genesis_v1.json")) //nolint:gosec // G304: fixed test vector path
		if err != nil {
			t.Fatal(err)
		}
		withField := func(v string) []byte {
			return append(bytes.TrimSuffix(data, []byte("}\n")), []byte(`,"breakglass":`+v+"}\n")...)
		}
		// The control: a valid entry at the same place parses, so a refusal
		// below is the empty value's, not the field's.
		e := breakglassEntry(t, seedBreakglass, "software")
		if _, err := ParseBundle(withField(`{"key":"` + e.Key + `","alg":"ssh-ed25519","custody":"software"}`)); err != nil {
			t.Fatalf("the control, a valid break-glass entry, is refused: %v", err)
		}
		for _, v := range []string{`{}`, `null`} {
			_, err := ParseBundle(withField(v))
			if !errors.Is(err, ErrNotCanonical) || strings.Contains(err.Error(), "unknown field") {
				t.Fatalf(`"breakglass":%s: %v, want ErrNotCanonical for the value, not an unknown field`, v, err)
			}
		}
		// Empty strings are canonical, and Validate refuses them.
		if _, err := ParseBundle(withField(`{"key":"","alg":"","custody":""}`)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("an entry of empty strings: %v, want ErrInvalid", err)
		}
	})

	t.Run("rsa_refused", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		refused(t, &KeyEntry{Key: FormatKey(pub), Alg: ssh.KeyAlgoRSA, Custody: "software"}, ErrAlgorithm)
	})

	// Bsk (owner decision Q2): a FIDO break-glass key of either
	// security-key type, with custody fido, is accepted and round-trips.
	t.Run("sk_accepted_with_fido", func(t *testing.T) {
		for _, e := range skEntries(t, seedBreakglass, "fido") {
			b := with(e)
			if err := b.Validate(); err != nil {
				t.Fatalf("Validate with break-glass entry %+v: %v", e, err)
			}
			got, err := ParseBundle(mustCanonical(t, b))
			if err != nil {
				t.Fatalf("ParseBundle with break-glass entry %+v: %v", e, err)
			}
			if got.Breakglass == nil || *got.Breakglass != *e {
				t.Fatalf("parsed break-glass entry %+v, want %+v", got.Breakglass, e)
			}
		}
	})

	t.Run("sk_with_software_custody_refused", func(t *testing.T) {
		for _, custody := range []string{"software", "piv", "pkcs11"} {
			for _, e := range skEntries(t, seedBreakglass, custody) {
				refused(t, e, ErrCustody)
			}
		}
	})

	t.Run("sk_alg_not_the_key_type_refused", func(t *testing.T) {
		for _, alg := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoSKECDSA256} {
			e := &KeyEntry{Key: skEd25519Key(t, seedBreakglass), Alg: alg, Custody: "fido"}
			refused(t, e, ErrAlgorithm)
		}
	})

	// Security-key types stay a break-glass matter: a CA entry, the ops key
	// and the log key are online keys and refuse them, with an online
	// custody, so only the algorithm can refuse.
	t.Run("sk_ca_entry_refused", func(t *testing.T) {
		for _, sk := range skEntries(t, seedBreakglass, "agent") {
			b := goldenBundle(t, policy)
			b.CAs[0].Key, b.CAs[0].Alg, b.CAs[0].Custody = sk.Key, sk.Alg, sk.Custody
			if err := b.Validate(); !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("Validate with the %s key as the user CA = %v, want ErrAlgorithm", sk.Alg, err)
			}
			b = goldenBundle(t, policy)
			b.OpsKey = *sk
			if err := b.Validate(); !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("Validate with the %s key as the ops key = %v, want ErrAlgorithm", sk.Alg, err)
			}
			b = goldenBundle(t, policy)
			pub, err := ParseKey(sk.Key)
			if err != nil {
				t.Fatal(err)
			}
			b.Log = LogEntry{Key: sk.Key, Alg: sk.Alg, Custody: sk.Custody, Origin: LogOrigin(pub)}
			if err := b.Validate(); !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("Validate with the %s key as the log key = %v, want ErrAlgorithm", sk.Alg, err)
			}
		}
	})

	t.Run("alg_not_the_key_type_refused", func(t *testing.T) {
		e := breakglassEntry(t, seedBreakglass, "software")
		e.Alg = ssh.KeyAlgoECDSA256
		refused(t, e, ErrAlgorithm)
	})

	t.Run("custody_rule_refused", func(t *testing.T) {
		// fido is for sk-* keys only, and vtpm is an online custody.
		refused(t, breakglassEntry(t, seedBreakglass, "fido"), ErrCustody)
		refused(t, breakglassEntry(t, seedBreakglass, "vtpm"), ErrCustody)
	})

	t.Run("custodies_accepted", func(t *testing.T) {
		for _, custody := range []string{"software", "piv", "pkcs11"} {
			for _, e := range []*KeyEntry{
				breakglassEntry(t, seedBreakglass, custody),
				{Key: keyOf(p256Key(t, seedBreakglass)), Alg: ssh.KeyAlgoECDSA256, Custody: custody},
			} {
				if err := with(e).Validate(); err != nil {
					t.Fatalf("Validate with break-glass entry %+v: %v", e, err)
				}
			}
		}
	})

	t.Run("equal_to_ca_key_refused", func(t *testing.T) {
		refused(t, &KeyEntry{Key: keyOf(p256Key(t, seedUserCA)), Alg: ssh.KeyAlgoECDSA256, Custody: "piv"}, ErrDuplicateKey)
	})

	t.Run("equal_to_root_key_refused", func(t *testing.T) {
		refused(t, breakglassEntry(t, seedRootA, "software"), ErrKeyIsRoot)
	})

	t.Run("equal_to_ops_or_log_key_refused", func(t *testing.T) {
		refused(t, &KeyEntry{Key: keyOf(p256Key(t, seedOps)), Alg: ssh.KeyAlgoECDSA256, Custody: "piv"}, ErrDuplicateKey)
		refused(t, &KeyEntry{Key: keyOf(p256Key(t, seedLog)), Alg: ssh.KeyAlgoECDSA256, Custody: "piv"}, ErrDuplicateKey)
	})

	// The entry carries the key, its algorithm and its custody only (owner
	// decision Q1): an account member, first or last, is an unknown field.
	t.Run("account_member_refused", func(t *testing.T) {
		data, err := os.ReadFile(filepath.Join(vectorDir, "bundle_breakglass_v1.json")) //nolint:gosec // G304: fixed test vector path
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseBundle(data); err != nil {
			t.Fatalf("the control, the break-glass vector, is refused: %v", err)
		}
		e := breakglassEntry(t, seedBreakglass, "software")
		entry := `"breakglass":{"key":"` + e.Key + `","alg":"ssh-ed25519","custody":"software"}`
		if !bytes.Contains(data, []byte(entry)) {
			t.Fatalf("the break-glass vector does not hold the entry %q", entry)
		}
		for _, edited := range []string{
			`"breakglass":{"key":"` + e.Key + `","alg":"ssh-ed25519","custody":"software","account":"root"}`,
			`"breakglass":{"account":"root","key":"` + e.Key + `","alg":"ssh-ed25519","custody":"software"}`,
		} {
			_, err := ParseBundle(bytes.Replace(data, []byte(entry), []byte(edited), 1))
			if err == nil || !strings.Contains(err.Error(), `unknown field "account"`) {
				t.Fatalf("ParseBundle with %s = %v, want an unknown field \"account\"", edited, err)
			}
		}
	})
}

// TestBreakglassAdminKeys (03-14, T-03-518): no policy admin is a
// break-glass key. A genesis bundle's policy may not name its break-glass
// key, and in a successor neither the policy in force nor the new one may
// name the previous or the new break-glass key, so the key never moves
// between the offline break-glass role and the online admin role.
func TestBreakglassAdminKeys(t *testing.T) {
	// The seed of an admin key no other fixture uses.
	const seedOtherAdmin = 82
	adminKey := func(t *testing.T, n byte) string { return keyOf(edKey(t, n)) }
	bgOf := func(t *testing.T, n byte) *KeyEntry { return breakglassEntry(t, n, "piv") }
	withAdmin := func(name, key string) func(p *Policy) {
		return func(p *Policy) { p.Admins = append(p.Admins, AdminKey{Name: name, Key: key}) }
	}
	refused := func(t *testing.T, next *Bundle, err error) {
		t.Helper()
		if !errors.Is(err, ErrDuplicateKey) || !strings.Contains(err.Error(), "break-glass") {
			t.Fatalf("BuildSuccessor = %+v, %v; want ErrDuplicateKey naming the break-glass key", next, err)
		}
	}

	t.Run("genesis_admin_is_breakglass_refused", func(t *testing.T) {
		rootA := edKey(t, seedRootA)
		pins := goldenPins(t)
		genesis := func(t *testing.T, pol *Policy) error {
			t.Helper()
			policy := mustCanonical(t, pol)
			doc := mustCanonical(t, goldenBreakglassBundle(t, policy))
			_, _, err := VerifyGenesisBundle(doc, signAll(t, NamespaceBundle, doc, rootA), policy, signAll(t, NamespacePolicy, policy, rootA), pins, 1)
			return err
		}
		if err := genesis(t, goldenPolicy(t)); err != nil {
			t.Fatalf("the control, the break-glass genesis bundle, is refused: %v", err)
		}
		pol := goldenPolicy(t)
		withAdmin("bg", adminKey(t, seedBreakglass))(pol)
		if err := genesis(t, pol); !errors.Is(err, ErrDuplicateKey) || !strings.Contains(err.Error(), "break-glass") {
			t.Fatalf("VerifyGenesisBundle with the break-glass key as an admin = %v, want ErrDuplicateKey naming the break-glass key", err)
		}
	})

	t.Run("admin_change_beside_breakglass_ok", func(t *testing.T) {
		r := bgRotation(t, bgOf(t, seedBreakglass))
		pol := r.policyV2(t, withAdmin("bob", adminKey(t, seedOtherAdmin)))
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy = pol })
		if err != nil {
			t.Fatalf("BuildSuccessor: %v", err)
		}
		if err := r.verify(t, r.prevBytes, r.policy, mustCanonical(t, next), pol, r.a); err != nil {
			t.Fatalf("VerifySuccessor: %v", err)
		}
	})

	t.Run("breakglass_is_admin_refused", func(t *testing.T) {
		r := bgRotation(t, nil)
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = bgOf(t, seedAdmin) })
		refused(t, next, err)
	})

	t.Run("breakglass_is_new_admin_refused", func(t *testing.T) {
		r := bgRotation(t, nil)
		pol := r.policyV2(t, withAdmin("carol", adminKey(t, seedBreakglass)))
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy, o.Breakglass = pol, bgOf(t, seedBreakglass) })
		refused(t, next, err)
	})

	t.Run("breakglass_was_previous_admin_refused", func(t *testing.T) {
		r := bgRotation(t, nil)
		pol := r.policyV2(t, func(p *Policy) { p.Admins = []AdminKey{{Name: "dave", Key: adminKey(t, seedOtherAdmin)}} })
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy, o.Breakglass = pol, bgOf(t, seedAdmin) })
		refused(t, next, err)
	})

	t.Run("previous_breakglass_as_new_admin_refused", func(t *testing.T) {
		r := bgRotation(t, bgOf(t, seedBreakglass))
		pol := r.policyV2(t, withAdmin("erin", adminKey(t, seedBreakglass)))
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy, o.BreakglassRemove = pol, true })
		refused(t, next, err)
	})

	t.Run("carried_breakglass_as_new_admin_refused", func(t *testing.T) {
		r := bgRotation(t, bgOf(t, seedBreakglass))
		pol := r.policyV2(t, withAdmin("erin", adminKey(t, seedBreakglass)))
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy = pol })
		refused(t, next, err)
	})

	// VerifySuccessor, which shares the chain rule, refuses a hand-built
	// successor that BuildSuccessor would not have built.
	t.Run("verify_successor_refuses_admin_as_breakglass", func(t *testing.T) {
		r := bgRotation(t, nil)
		pol := r.policyV2(t, withAdmin("carol", adminKey(t, seedBreakglass)))
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Policy = pol })
		if err != nil {
			t.Fatalf("BuildSuccessor of the successor without a break-glass key: %v", err)
		}
		next.Breakglass = bgOf(t, seedBreakglass)
		err = r.verify(t, r.prevBytes, r.policy, mustCanonical(t, next), pol, r.a)
		if !errors.Is(err, ErrDuplicateKey) || !strings.Contains(err.Error(), "break-glass") {
			t.Fatalf("VerifySuccessor = %v, want ErrDuplicateKey naming the break-glass key", err)
		}
	})
}

// bgRotation is newRotation with bg as the previous bundle's break-glass
// entry (03-14).
func bgRotation(t *testing.T, bg *KeyEntry) *rotation {
	t.Helper()
	r := newRotation(t)
	r.prev.Breakglass = bg
	r.prevBytes = mustCanonical(t, r.prev)
	return r
}

// buildBG builds r's successor under the previous roots, threshold and
// policy with o's break-glass options, edited by edit when it is not nil
// (03-14).
func (r *rotation) buildBG(t *testing.T, edit func(o *SuccessorOptions)) (*Bundle, error) {
	t.Helper()
	o := SuccessorOptions{Roots: rootKeysOf(r.a, r.b), Threshold: 1, Policy: r.policy, IssuedAt: rotationIssued}
	if edit != nil {
		edit(&o)
	}
	return BuildSuccessor(r.prev, r.prevBytes, r.policy, o)
}

// verifyBG signs next with root A, which is a previous and a new root at
// threshold 1, and runs VerifySuccessor on it (03-14).
func (r *rotation) verifyBG(t *testing.T, next *Bundle) error {
	t.Helper()
	return r.verify(t, r.prevBytes, r.policy, mustCanonical(t, next), r.policy, r.a)
}

// TestBuildSuccessorBreakglass (03-14): BuildSuccessor carries, adds,
// replaces and removes the break-glass entry, and the chain rule, which
// VerifySuccessor shares, refuses a key that crosses roles, a relabelled
// key, and prev's own key as the new one.
func TestBuildSuccessorBreakglass(t *testing.T) {
	bg1 := func() *KeyEntry { return breakglassEntry(t, seedBreakglass, "piv") }
	bg2 := func() *KeyEntry {
		return &KeyEntry{Key: keyOf(p256Key(t, seedBreakglassNext)), Alg: ssh.KeyAlgoECDSA256, Custody: "software"}
	}
	accepted := func(t *testing.T, r *rotation, next *Bundle, err error, want *KeyEntry) {
		t.Helper()
		if err != nil {
			t.Fatalf("BuildSuccessor: %v", err)
		}
		switch {
		case want == nil && next.Breakglass != nil:
			t.Fatalf("the successor's break-glass entry %+v, want none", next.Breakglass)
		case want != nil && (next.Breakglass == nil || *next.Breakglass != *want):
			t.Fatalf("the successor's break-glass entry %+v, want %+v", next.Breakglass, want)
		}
		if err := r.verifyBG(t, next); err != nil {
			t.Fatalf("VerifySuccessor refuses the built successor: %v", err)
		}
	}

	t.Run("add_ok", func(t *testing.T) {
		r := bgRotation(t, nil)
		set := bg1()
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = set })
		accepted(t, r, next, err, bg1())
		if next.Breakglass == set {
			t.Fatal("the successor shares its break-glass entry with the options")
		}
	})

	t.Run("carried_without_options", func(t *testing.T) {
		r := bgRotation(t, bg1())
		next, err := r.buildBG(t, nil)
		accepted(t, r, next, err, bg1())
		if next.Breakglass == r.prev.Breakglass {
			t.Fatal("the successor shares its break-glass entry with the previous bundle")
		}
	})

	t.Run("replace_ok", func(t *testing.T) {
		r := bgRotation(t, bg1())
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = bg2() })
		accepted(t, r, next, err, bg2())
	})

	t.Run("remove_ok", func(t *testing.T) {
		r := bgRotation(t, bg1())
		next, err := r.buildBG(t, func(o *SuccessorOptions) { o.BreakglassRemove = true })
		accepted(t, r, next, err, nil)
	})

	t.Run("remove_without_breakglass_refused", func(t *testing.T) {
		r := bgRotation(t, nil)
		if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.BreakglassRemove = true }); !errors.Is(err, ErrVersionChain) {
			t.Fatalf("removing an absent break-glass key: %v, want ErrVersionChain", err)
		}
	})

	t.Run("set_and_remove_refused", func(t *testing.T) {
		r := bgRotation(t, bg1())
		if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass, o.BreakglassRemove = bg2(), true }); !errors.Is(err, ErrInvalid) {
			t.Fatalf("setting and removing the break-glass key: %v, want ErrInvalid", err)
		}
	})

	t.Run("same_as_prev_refused", func(t *testing.T) {
		r := bgRotation(t, bg1())
		for _, custody := range []string{"piv", "software"} {
			e := breakglassEntry(t, seedBreakglass, custody)
			if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = e }); !errors.Is(err, ErrVersionChain) {
				t.Fatalf("the break-glass key in force as the new one (custody %s): %v, want ErrVersionChain", custody, err)
			}
		}
	})

	t.Run("prev_ca_key_as_breakglass_refused", func(t *testing.T) {
		// Every CA entry is carried, so Validate refuses it as a duplicate.
		r := bgRotation(t, nil)
		ca := &KeyEntry{Key: keyOf(p256Key(t, seedUserCA)), Alg: ssh.KeyAlgoECDSA256, Custody: "piv"}
		if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = ca }); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("the user CA key as the break-glass key: %v, want ErrDuplicateKey", err)
		}
	})

	t.Run("prev_key_in_other_role_as_breakglass_refused", func(t *testing.T) {
		// Keys prev held and the successor drops: a retired root and a
		// rotated ops key. Only the chain rule's prevKeys sees them.
		r := bgRotation(t, nil)
		root := breakglassEntry(t, seedSuccRootB, "software")
		_, err := r.buildBG(t, func(o *SuccessorOptions) { o.Roots, o.Breakglass = rootKeysOf(r.a, r.c), root })
		if !errors.Is(err, ErrVersionChain) {
			t.Fatalf("a retired root key as the break-glass key: %v, want ErrVersionChain", err)
		}
		ops := &KeyEntry{Key: r.prev.OpsKey.Key, Alg: ssh.KeyAlgoECDSA256, Custody: "piv"}
		_, err = r.buildBG(t, func(o *SuccessorOptions) {
			o.OpsRotate = &KeyEntry{Key: keyOf(edKey(t, seedOpsNext)), Alg: ssh.KeyAlgoED25519, Custody: "software"}
			o.Breakglass = ops
		})
		if !errors.Is(err, ErrVersionChain) {
			t.Fatalf("the rotated ops key as the break-glass key: %v, want ErrVersionChain", err)
		}
	})

	t.Run("prev_breakglass_key_as_new_ca_refused", func(t *testing.T) {
		r := bgRotation(t, bg1())
		ca := CAEntry{Role: RoleUser, Key: bg1().Key, Alg: ssh.KeyAlgoED25519, Custody: "software", Generation: 2}
		for _, edit := range map[string]func(o *SuccessorOptions){
			"removed":  func(o *SuccessorOptions) { o.BreakglassRemove = true },
			"replaced": func(o *SuccessorOptions) { o.Breakglass = bg2() },
		} {
			_, err := r.buildBG(t, func(o *SuccessorOptions) {
				edit(o)
				o.CANext = []CAEntry{ca}
			})
			if !errors.Is(err, ErrVersionChain) {
				t.Fatalf("the previous break-glass key as a new user CA key: %v, want ErrVersionChain", err)
			}
		}
	})

	t.Run("prev_breakglass_key_as_new_ops_key_refused", func(t *testing.T) {
		r := bgRotation(t, bg1())
		_, err := r.buildBG(t, func(o *SuccessorOptions) {
			o.BreakglassRemove = true
			o.OpsRotate = &KeyEntry{Key: bg1().Key, Alg: ssh.KeyAlgoED25519, Custody: "software"}
		})
		if !errors.Is(err, ErrVersionChain) {
			t.Fatalf("the previous break-glass key as the new ops key: %v, want ErrVersionChain", err)
		}
	})

	t.Run("prev_breakglass_key_as_new_root_refused", func(t *testing.T) {
		r := bgRotation(t, bg1())
		_, err := r.buildBG(t, func(o *SuccessorOptions) {
			o.BreakglassRemove = true
			o.Roots = append(rootKeysOf(r.a), RootKey{Key: bg1().Key, Custody: "piv"})
		})
		if !errors.Is(err, ErrVersionChain) {
			t.Fatalf("the previous break-glass key as a new root key: %v, want ErrVersionChain", err)
		}
	})

	t.Run("custody_relabel_refused", func(t *testing.T) {
		// The builder refuses the key in force as the new key, so the
		// relabelled successor is made by hand, as a hand-built document
		// would reach the verifier.
		r := bgRotation(t, bg1())
		next, err := r.buildBG(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.verifyBG(t, next); err != nil {
			t.Fatalf("the control, the carried entry, is refused: %v", err)
		}
		next.Breakglass.Custody = "software"
		if err := r.verifyBG(t, next); !errors.Is(err, ErrCustody) {
			t.Fatalf("the break-glass key in force relabelled software: %v, want ErrCustody", err)
		}
	})

	// Bsk: the chain and custody rules hold for FIDO break-glass keys.
	t.Run("sk_add_carry_replace_remove_ok", func(t *testing.T) {
		for i, sk := range skEntries(t, seedBreakglass, "fido") {
			r := bgRotation(t, nil)
			next, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = sk })
			accepted(t, r, next, err, sk)

			r = bgRotation(t, sk)
			next, err = r.buildBG(t, nil)
			accepted(t, r, next, err, sk)

			// Replaced by the other security-key type of another seed, and
			// by a plain key.
			other := skEntries(t, seedBreakglassNext, "fido")[1-i]
			next, err = r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = other })
			accepted(t, r, next, err, other)
			next, err = r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = bg2() })
			accepted(t, r, next, err, bg2())

			next, err = r.buildBG(t, func(o *SuccessorOptions) { o.BreakglassRemove = true })
			accepted(t, r, next, err, nil)
		}
	})

	t.Run("sk_same_as_prev_refused", func(t *testing.T) {
		for _, sk := range skEntries(t, seedBreakglass, "fido") {
			r := bgRotation(t, sk)
			if _, err := r.buildBG(t, nil); err != nil {
				t.Fatalf("the control, carrying the %s break-glass key, is refused: %v", sk.Alg, err)
			}
			e := *sk
			if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = &e }); !errors.Is(err, ErrVersionChain) {
				t.Fatalf("the %s break-glass key in force as the new one: %v, want ErrVersionChain", sk.Alg, err)
			}
		}
	})

	t.Run("sk_prev_breakglass_key_as_new_root_refused", func(t *testing.T) {
		for _, sk := range skEntries(t, seedBreakglass, "fido") {
			r := bgRotation(t, sk)
			if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.BreakglassRemove = true }); err != nil {
				t.Fatalf("the control, removing the %s break-glass key, is refused: %v", sk.Alg, err)
			}
			_, err := r.buildBG(t, func(o *SuccessorOptions) {
				o.BreakglassRemove = true
				o.Roots = append(rootKeysOf(r.a), RootKey{Key: sk.Key, Custody: "fido"})
			})
			if !errors.Is(err, ErrVersionChain) {
				t.Fatalf("the previous %s break-glass key as a new root key: %v, want ErrVersionChain", sk.Alg, err)
			}
		}
	})

	t.Run("sk_custody_relabel_refused", func(t *testing.T) {
		for _, sk := range skEntries(t, seedBreakglass, "fido") {
			r := bgRotation(t, sk)
			next, err := r.buildBG(t, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.verifyBG(t, next); err != nil {
				t.Fatalf("the control, the carried %s entry, is refused: %v", sk.Alg, err)
			}
			for _, custody := range []string{"software", "piv"} {
				next.Breakglass.Custody = custody
				if err := r.verifyBG(t, next); !errors.Is(err, ErrCustody) {
					t.Fatalf("the %s break-glass key in force relabelled %s: %v, want ErrCustody", sk.Alg, custody, err)
				}
			}
		}
	})

	t.Run("with_root_rotation_installation_id_and_ca_next_ok", func(t *testing.T) {
		// 03-15's v4 shape: new roots, an installation ID added, a changed
		// policy, a user CA next entry and the break-glass key, in one
		// successor.
		r := bgRotation(t, nil)
		policy := r.policyV2(t, func(*Policy) {})
		const id = "00112233445566778899aabbccddeeff"
		caNext := CAEntry{Role: RoleUser, Key: keyOf(p256Key(t, seedCANext)), Alg: ssh.KeyAlgoECDSA256, Custody: "vtpm", Generation: 2}
		next, err := BuildSuccessor(r.prev, r.prevBytes, r.policy, SuccessorOptions{
			Roots: rootKeysOf(r.c, r.d), Threshold: 1, Policy: policy, IssuedAt: rotationIssued, InstallationID: id,
			CANext: []CAEntry{caNext}, Breakglass: bg1(),
		})
		if err != nil {
			t.Fatalf("BuildSuccessor: %v", err)
		}
		if next.Breakglass == nil || *next.Breakglass != *bg1() || next.InstallationID != id || len(next.CAs) != 4 {
			t.Fatalf("the successor's break-glass entry %+v, installation ID %q, %d CA entries", next.Breakglass, next.InstallationID, len(next.CAs))
		}
		if err := r.verify(t, r.prevBytes, r.policy, mustCanonical(t, next), policy, r.a, r.c); err != nil {
			t.Fatalf("VerifySuccessor: %v", err)
		}
	})
}

// fidoEntry is the entry of the key key in custody fido (03-14, Bsk).
func fidoEntry(t *testing.T, key string) *KeyEntry {
	t.Helper()
	pub, err := ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &KeyEntry{Key: key, Alg: pub.Type(), Custody: "fido"}
}

// TestSKPointAlias (03-14, Bsk): an sk-ssh-ed25519 or
// sk-ecdsa-sha2-nistp256 key is the point of a plain Ed25519 or P-256 key
// with an application string, and whoever holds the plain private key
// makes signatures that verify as the sk key. So every rule that keeps two
// keys of the installation apart treats an sk key as the plain key over
// the same point, whatever its application string, in both directions.
func TestSKPointAlias(t *testing.T) {
	const seedOtherAdmin = 82
	policy := mustCanonical(t, goldenPolicy(t))

	t.Run("plain_private_key_makes_sk_signatures", func(t *testing.T) {
		data := []byte("a certificate to be signed")
		app, msg := sha256.Sum256([]byte("ssh:")), sha256.Sum256(data)
		rest := []byte{0x01, 0, 0, 0, 7} // user present, counter 7
		signed := slices.Concat(app[:], rest, msg[:])
		edPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedRootA}, ed25519.SeedSize))
		d := sha256.Sum256(append([]byte("keyroster-test-p256"), seedRootB))
		ecPriv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, ecPriv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			key string
			sig *ssh.Signature
		}{
			{skEd25519Key(t, seedRootA), &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: ed25519.Sign(edPriv, signed), Rest: rest}},
			{skECDSA256Key(t, seedRootB), &ssh.Signature{Format: ssh.KeyAlgoSKECDSA256, Blob: ssh.Marshal(struct{ R, S *big.Int }{r, s}), Rest: rest}},
		} {
			pub, err := ParseKey(c.key)
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Verify(data, c.sig); err != nil {
				t.Fatalf("the %s signature made with the plain private key does not verify: %v", pub.Type(), err)
			}
			if err := pub.Verify([]byte("other data"), c.sig); err == nil {
				t.Fatalf("the control, the %s signature over other data, verifies", pub.Type())
			}
		}
	})

	t.Run("validate_sk_breakglass_over_bundle_key_refused", func(t *testing.T) {
		for _, c := range []struct {
			key  string
			want error
		}{
			{skECDSA256Key(t, seedUserCA), ErrDuplicateKey},
			{skECDSA256Key(t, seedHostCA), ErrDuplicateKey},
			{skECDSA256Key(t, seedMachCA), ErrDuplicateKey},
			{skECDSA256Key(t, seedOps), ErrDuplicateKey},
			{skECDSA256Key(t, seedLog), ErrDuplicateKey},
			{skEd25519Key(t, seedRootA), ErrKeyIsRoot},
			{skECDSA256Key(t, seedRootB), ErrKeyIsRoot},
		} {
			b := goldenBundle(t, policy)
			b.Breakglass = fidoEntry(t, c.key)
			if err := b.Validate(); !errors.Is(err, c.want) {
				t.Fatalf("Validate with the break-glass key %s = %v, want %v", c.key, err, c.want)
			}
		}
	})

	t.Run("sk_root_over_plain_root_refused", func(t *testing.T) {
		b := goldenBundle(t, policy)
		lines := ""
		for _, rk := range b.Root.Keys {
			lines += rk.Key + " custody=" + rk.Custody + "\n"
		}
		if _, err := ParseRootsFile([]byte(lines)); err != nil {
			t.Fatalf("the control, the golden roots file, is refused: %v", err)
		}
		for _, sk := range []string{skEd25519Key(t, seedRootA), skECDSA256Key(t, seedRootB)} {
			b := goldenBundle(t, policy)
			b.Root.Keys = append(b.Root.Keys, RootKey{Key: sk, Custody: "fido"})
			if err := b.Validate(); !errors.Is(err, ErrDuplicateKey) {
				t.Fatalf("Validate with the root %s beside the plain root over its point = %v, want ErrDuplicateKey", sk, err)
			}
			if _, err := ParseRootsFile([]byte(lines + sk + " custody=fido\n")); !errors.Is(err, ErrDuplicateKey) {
				t.Fatalf("ParseRootsFile with the root %s beside the plain root over its point = %v, want ErrDuplicateKey", sk, err)
			}
		}
	})

	t.Run("policy_sk_admin_over_plain_admin_refused", func(t *testing.T) {
		pol := goldenPolicy(t)
		pol.Admins = append(pol.Admins, AdminKey{Name: "bob", Key: skEd25519Key(t, seedOtherAdmin)})
		if err := pol.Validate(); err != nil {
			t.Fatalf("the control, an sk admin over a fresh point, is refused: %v", err)
		}
		pol.Admins[len(pol.Admins)-1].Key = skEd25519Key(t, seedAdmin)
		if err := pol.Validate(); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("Validate with an sk admin over the point of admin alice = %v, want ErrDuplicateKey", err)
		}
	})

	t.Run("genesis_admin_over_breakglass_or_root_refused", func(t *testing.T) {
		rootA := edKey(t, seedRootA)
		genesis := func(t *testing.T, bg *KeyEntry, admin string) error {
			t.Helper()
			pol := goldenPolicy(t)
			pol.Admins = append(pol.Admins, AdminKey{Name: "bob", Key: admin})
			policy := mustCanonical(t, pol)
			b := goldenBundle(t, policy)
			b.Breakglass = bg
			doc := mustCanonical(t, b)
			_, _, err := VerifyGenesisBundle(doc, signAll(t, NamespaceBundle, doc, rootA), policy, signAll(t, NamespacePolicy, policy, rootA), goldenPins(t), 1)
			return err
		}
		plainBG, skBG := breakglassEntry(t, seedBreakglass, "software"), fidoEntry(t, skEd25519Key(t, seedBreakglass))
		if err := genesis(t, skBG, keyOf(edKey(t, seedOtherAdmin))); err != nil {
			t.Fatalf("the control, an sk break-glass key and a fresh admin, is refused: %v", err)
		}
		for _, c := range []struct {
			bg    *KeyEntry
			admin string
			want  error
		}{
			{plainBG, skEd25519Key(t, seedBreakglass), ErrDuplicateKey},
			{skBG, keyOf(edKey(t, seedBreakglass)), ErrDuplicateKey},
			{nil, skEd25519Key(t, seedRootA), ErrKeyIsRoot},
		} {
			if err := genesis(t, c.bg, c.admin); !errors.Is(err, c.want) {
				t.Fatalf("VerifyGenesisBundle with break-glass %+v and the admin %s = %v, want %v", c.bg, c.admin, err, c.want)
			}
		}
	})

	t.Run("chain_breakglass_over_previous_key_refused", func(t *testing.T) {
		plainP256 := &KeyEntry{Key: keyOf(p256Key(t, seedBreakglass)), Alg: ssh.KeyAlgoECDSA256, Custody: "software"}
		for _, c := range []struct{ prev, next *KeyEntry }{
			{breakglassEntry(t, seedBreakglass, "software"), fidoEntry(t, skEd25519Key(t, seedBreakglass))},
			{plainP256, fidoEntry(t, skECDSA256Key(t, seedBreakglass))},
			{fidoEntry(t, skEd25519Key(t, seedBreakglass)), breakglassEntry(t, seedBreakglass, "software")},
			{fidoEntry(t, skECDSA256Key(t, seedBreakglass)), plainP256},
		} {
			r := bgRotation(t, c.prev)
			if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = fidoEntry(t, skEd25519Key(t, seedBreakglassNext)) }); err != nil {
				t.Fatalf("the control, replacing %s by a fresh key, is refused: %v", c.prev.Alg, err)
			}
			if _, err := r.buildBG(t, func(o *SuccessorOptions) { o.Breakglass = c.next }); !errors.Is(err, ErrVersionChain) {
				t.Fatalf("replacing the break-glass key %s by %s over its point: %v, want ErrVersionChain", c.prev.Alg, c.next.Alg, err)
			}
		}
	})

	t.Run("chain_previous_sk_breakglass_as_plain_root_refused", func(t *testing.T) {
		r := bgRotation(t, fidoEntry(t, skEd25519Key(t, seedBreakglass)))
		_, err := r.buildBG(t, func(o *SuccessorOptions) {
			o.BreakglassRemove = true
			o.Roots = append(rootKeysOf(r.a), RootKey{Key: keyOf(edKey(t, seedBreakglassNext)), Custody: "software"})
		})
		if err != nil {
			t.Fatalf("the control, removing the break-glass key and adding a fresh root, is refused: %v", err)
		}
		_, err = r.buildBG(t, func(o *SuccessorOptions) {
			o.BreakglassRemove = true
			o.Roots = append(rootKeysOf(r.a), RootKey{Key: keyOf(edKey(t, seedBreakglass)), Custody: "software"})
		})
		if !errors.Is(err, ErrVersionChain) {
			t.Fatalf("the plain key over the previous sk break-glass point as a new root: %v, want ErrVersionChain", err)
		}
	})
}

// skOverApp is the security-key public key over the point of the plain
// Ed25519 or P-256 key pub, with application app (03-14, Bsk).
func skOverApp(t *testing.T, pub ssh.PublicKey, app string) ssh.PublicKey {
	t.Helper()
	var blob []byte
	switch k := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		blob = ssh.Marshal(struct {
			Name string
			Key  []byte
			App  string
		}{ssh.KeyAlgoSKED25519, k, app})
	case *ecdsa.PublicKey:
		point, err := k.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		blob = ssh.Marshal(struct {
			Name, Curve string
			Key         []byte
			App         string
		}{ssh.KeyAlgoSKECDSA256, "nistp256", point.Bytes(), app})
	default:
		t.Fatalf("no security-key type over a %s key", pub.Type())
	}
	sk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// TestSKPointAliasStoredSide (03-14, Bsk): the rules of TestSKPointAlias
// with the sk key on the side a check keeps and the plain key over its
// point looked up.
func TestSKPointAliasStoredSide(t *testing.T) {
	const seedFresh = 83
	policy := mustCanonical(t, goldenPolicy(t))
	fido := func(key string) RootKey { return RootKey{Key: key, Custody: "fido"} }

	t.Run("validate_sk_root_over_bundle_key_refused", func(t *testing.T) {
		b := goldenBundle(t, policy)
		b.Root.Keys = append(b.Root.Keys, fido(skEd25519Key(t, seedFresh)))
		if err := b.Validate(); err != nil {
			t.Fatalf("the control, an sk root over a fresh point, is refused: %v", err)
		}
		for _, c := range []struct {
			root string
			bg   *KeyEntry
		}{
			{skECDSA256Key(t, seedUserCA), nil},
			{skECDSA256Key(t, seedOps), nil},
			{skECDSA256Key(t, seedLog), nil},
			{skEd25519Key(t, seedBreakglass), breakglassEntry(t, seedBreakglass, "software")},
		} {
			b := goldenBundle(t, policy)
			b.Root.Keys, b.Breakglass = append(b.Root.Keys, fido(c.root)), c.bg
			if err := b.Validate(); !errors.Is(err, ErrKeyIsRoot) {
				t.Fatalf("Validate with the root %s over the point of a plain bundle key = %v, want ErrKeyIsRoot", c.root, err)
			}
		}
	})

	t.Run("sk_key_kept_first_then_plain_refused", func(t *testing.T) {
		b := goldenBundle(t, policy)
		b.Root.Keys = append([]RootKey{fido(skEd25519Key(t, seedRootA))}, b.Root.Keys...)
		if err := b.Validate(); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("Validate with an sk root listed before the plain root over its point = %v, want ErrDuplicateKey", err)
		}
		lines := ""
		for _, rk := range b.Root.Keys {
			lines += rk.Key + " custody=" + rk.Custody + "\n"
		}
		if _, err := ParseRootsFile([]byte(lines)); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("ParseRootsFile with an sk root before the plain root over its point = %v, want ErrDuplicateKey", err)
		}
		pol := goldenPolicy(t)
		pol.Admins = append([]AdminKey{{Name: "adam", Key: skEd25519Key(t, seedAdmin)}}, pol.Admins...)
		if err := pol.Validate(); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("Validate with an sk admin before the plain admin over its point = %v, want ErrDuplicateKey", err)
		}
	})

	t.Run("carried_custody_across_sk_and_plain_refused", func(t *testing.T) {
		plain, sk := RootKey{Key: keyOf(edKey(t, seedRootA)), Custody: "software"}, fido(skEd25519Key(t, seedRootA))
		roots := func(k RootKey) *Bundle { return &Bundle{Root: RootSet{Keys: []RootKey{k}}} }
		if err := checkCarriedCustody(roots(plain), roots(fido(skEd25519Key(t, seedFresh)))); err != nil {
			t.Fatalf("the control, a new sk root over a fresh point, is refused: %v", err)
		}
		for _, c := range []struct{ prev, next RootKey }{{sk, plain}, {plain, sk}} {
			if err := checkCarriedCustody(roots(c.prev), roots(c.next)); !errors.Is(err, ErrCustody) {
				t.Fatalf("checkCarriedCustody from custody %s to %s over one point = %v, want ErrCustody", c.prev.Custody, c.next.Custody, err)
			}
		}
	})

	t.Run("root_set_sk_root_then_plain_admin_refused", func(t *testing.T) {
		s := RootKeySet{}
		if err := s.Add([]RootKey{fido(skEd25519Key(t, seedFresh))}); err != nil {
			t.Fatal(err)
		}
		pol := goldenPolicy(t)
		if err := CheckAdminsNotRootSet(pol, s); err != nil {
			t.Fatalf("the control, the golden admins, is refused: %v", err)
		}
		pol.Admins = append(pol.Admins, AdminKey{Name: "bob", Key: keyOf(edKey(t, seedFresh))})
		if err := CheckAdminsNotRootSet(pol, s); !errors.Is(err, ErrKeyIsRoot) {
			t.Fatalf("CheckAdminsNotRootSet with a plain admin over a retired sk root's point = %v, want ErrKeyIsRoot", err)
		}
	})
}

// TestSigningIdentity (03-14, Bsk): an sk key's signing identity is the
// plain key over its point, whatever its application string; every other
// key, and bytes that are no key or no well-formed sk-ed25519 or
// sk-ecdsa256 key, are their own identity; nil is the empty identity,
// without a panic.
func TestSigningIdentity(t *testing.T) {
	noPanic := func(t *testing.T, what string, f func() string) (got string) {
		t.Helper()
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s panics: %v", what, r)
			}
		}()
		return f()
	}
	ed, ec := edKey(t, seedRootA).PublicKey(), p256Key(t, seedRootB).PublicKey()
	for _, plain := range []ssh.PublicKey{ed, ec} {
		for _, app := range []string{"ssh:", "ssh:other"} {
			sk := skOverApp(t, plain, app)
			if SigningIdentity(sk) != string(plain.Marshal()) || SigningIdentityOfWire(sk.Marshal()) != string(plain.Marshal()) {
				t.Errorf("the identity of %s with application %q is not the plain %s key over its point", sk.Type(), app, plain.Type())
			}
		}
	}
	if SigningIdentity(skOverApp(t, ed, "ssh:")) == SigningIdentity(skOverApp(t, edKey(t, seedRootB).PublicKey(), "ssh:")) {
		t.Error("two sk keys over different points share an identity")
	}
	own := []ssh.PublicKey{ed, ec}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []any{&p384.PublicKey, &p521.PublicKey, &rk.PublicKey} {
		pub, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		own = append(own, pub)
	}
	for _, k := range own {
		if SigningIdentity(k) != string(k.Marshal()) || SigningIdentityOfWire(k.Marshal()) != string(k.Marshal()) {
			t.Errorf("the %s key is not its own identity", k.Type())
		}
	}
	sk := skOverApp(t, ed, "ssh:").Marshal()
	point, err := p384.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{
		"truncated sk-ed25519": sk[:len(sk)-3],
		"sk-ecdsa on nistp384": ssh.Marshal(struct {
			Name, Curve string
			Key         []byte
			App         string
		}{ssh.KeyAlgoSKECDSA256, "nistp384", point.Bytes(), "ssh:"}),
		"no key": []byte("no key"),
		"nil":    nil,
	} {
		if got := noPanic(t, "SigningIdentityOfWire("+name+")", func() string { return SigningIdentityOfWire(blob) }); got != string(blob) {
			t.Errorf("SigningIdentityOfWire(%s) = %x, want the bytes themselves", name, got)
		}
	}
	if got := noPanic(t, "SigningIdentity(nil)", func() string { return SigningIdentity(nil) }); got != SigningIdentityOfWire(nil) {
		t.Errorf("SigningIdentity(nil) = %x, want SigningIdentityOfWire(nil)", got)
	}
}
