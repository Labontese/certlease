package directory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/sshsig"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/webauthn"
)

var updateVectors = flag.Bool("update", false, "rewrite the golden vectors in test/vectors")

const vectorDir = "../../test/vectors"

// seedKey returns the Ed25519 private key whose 32-byte seed is
// first, first+1, ..., first+31: fixed, so fixtures are reproducible.
func seedKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// credential returns a directory credential for an Ed25519 key with seed
// first and the 16-byte ID idFirst, idFirst+1, ...
func credential(t testing.TB, first, idFirst byte) Credential {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(seedKey(first).Public())
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	for i := range id {
		id[i] = idFirst + byte(i)
	}
	return Credential{ID: base64.RawURLEncoding.EncodeToString(id), Alg: webauthn.AlgEdDSA, SPKI: base64.StdEncoding.EncodeToString(spki)}
}

// fixture is the directory of test/vectors/directory_v1.json: alice (one
// credential), group ops-team = [alice], role ops (role:ops, 3600 s, users
// [alice]) and host group lab mapping account zima to [ops].
func fixture(t testing.TB) *Directory {
	t.Helper()
	return &Directory{
		Version:    1,
		Prev:       trust.GenesisPrev,
		Users:      []User{{Name: "alice", Status: StatusActive, Credentials: []Credential{credential(t, 0x00, 0x01)}}},
		Groups:     []Group{{Name: "ops-team", Members: []string{"alice"}}},
		Roles:      []Role{{Name: "ops", Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{}, Users: []string{"alice"}, Groups: []string{}}},
		HostGroups: []HostGroup{{Name: "lab", Accounts: []AccountMap{{Account: "zima", Roles: []string{"ops"}}}}},
	}
}

func mustCanonical(t testing.TB, d *Directory) []byte {
	t.Helper()
	b, err := d.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDirectoryGoldenVector pins the directory encoding byte for byte: the
// fixture's canonical bytes equal test/vectors/directory_v1.json, and the
// file parses and re-encodes to itself. Rewrite it only for a deliberate
// format change (go test -run TestDirectoryGoldenVector -update).
func TestDirectoryGoldenVector(t *testing.T) {
	built := mustCanonical(t, fixture(t))
	path := filepath.Join(vectorDir, "directory_v1.json")
	if *updateVectors {
		if err := os.WriteFile(path, built, 0o644); err != nil { //nolint:gosec // G306: public test vector
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: fixed test vector path
	if err != nil {
		t.Fatalf("%v (create it with -update only for a deliberate format change)", err)
	}
	if !bytes.Equal(got, built) {
		t.Fatalf("%s differs from the fixture's canonical encoding\ngot:  %s\nwant: %s", path, got, built)
	}
	d, err := Parse(got)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if re := mustCanonical(t, d); !bytes.Equal(re, got) {
		t.Fatalf("%s does not re-encode to itself", path)
	}
	t.Logf("directory_v1.json sha256 %s", trust.SHA256Hex(got))
}

// approvalsFixture is the directory of
// test/vectors/directory_approvals_v1.json (04-08): fixture plus bob and
// carol (one credential each) in group approvers, and role prod (role:prod,
// 900 s, users [alice]), which needs two approvals from that group. The one
// account of host group lab is deploy, which accepts ops and prod.
func approvalsFixture(t testing.TB) *Directory {
	t.Helper()
	d := fixture(t)
	d.Users = append(d.Users,
		User{Name: "bob", Status: StatusActive, Credentials: []Credential{credential(t, 0x40, 0x41)}},
		User{Name: "carol", Status: StatusActive, Credentials: []Credential{credential(t, 0x60, 0x61)}},
	)
	d.Groups = append(d.Groups, Group{Name: "approvers", Members: []string{"bob", "carol"}})
	d.Roles = append(d.Roles, Role{Name: "prod", Principals: []string{"role:prod"}, MaxTTLSeconds: 900,
		Extensions: []string{}, Users: []string{"alice"}, Groups: []string{}, Approvals: 2, Approvers: "approvers"})
	d.HostGroups[0].Accounts = []AccountMap{{Account: "deploy", Roles: []string{"ops", "prod"}}}
	d.Sort()
	return d
}

// TestDirectoryApprovalsVector (04-08) pins the approval fields byte for
// byte: approvalsFixture's canonical bytes equal
// test/vectors/directory_approvals_v1.json, and the file parses, keeps both
// fields and re-encodes to itself. Host rendering does not look at
// approvals: account deploy still accepts role:prod.
func TestDirectoryApprovalsVector(t *testing.T) {
	built := mustCanonical(t, approvalsFixture(t))
	path := filepath.Join(vectorDir, "directory_approvals_v1.json")
	if *updateVectors {
		if err := os.WriteFile(path, built, 0o644); err != nil { //nolint:gosec // G306: public test vector
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: fixed test vector path
	if err != nil {
		t.Fatalf("%v (create it with -update only for a deliberate format change)", err)
	}
	if !bytes.Equal(got, built) {
		t.Fatalf("%s differs from the fixture's canonical encoding\ngot:  %s\nwant: %s", path, got, built)
	}
	d, err := Parse(got)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if re := mustCanonical(t, d); !bytes.Equal(re, got) {
		t.Fatalf("%s does not re-encode to itself", path)
	}
	if !bytes.Contains(got, []byte(`"groups":[],"approvals":2,"approvers":"approvers"}`)) || bytes.Count(got, []byte(`"approvals":`)) != 1 {
		t.Fatalf("approvals and approvers are not the last two fields of role prod only:\n%s", got)
	}
	p, err := AccountPrincipals(d, "lab", "deploy")
	if err != nil || !slices.Equal(p, []string{"role:ops", "role:prod"}) {
		t.Fatalf("AccountPrincipals(lab, deploy) = %q, %v; want role:ops and role:prod", p, err)
	}
	t.Logf("directory_approvals_v1.json sha256 %s", trust.SHA256Hex(got))
}

// TestValidate covers the structural rules, each refusal against the valid
// fixture as control.
func TestValidate(t *testing.T) {
	if _, err := Parse(mustCanonical(t, fixture(t))); err != nil {
		t.Fatalf("control: the fixture is refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Directory)
	}{
		{"unsorted_list", func(d *Directory) {
			d.Users = append(d.Users, User{Name: "aaron", Status: StatusDisabled, Credentials: []Credential{}})
		}},
		{"duplicate_credential_across_users", func(d *Directory) {
			d.Users = append(d.Users, User{Name: "bob", Status: StatusActive, Credentials: []Credential{d.Users[0].Credentials[0]}})
		}},
		// The decoders skip CR and LF even in strict mode, so these are
		// second text forms of the same bytes (T-02-77).
		{"credential_id_with_newline", func(d *Directory) {
			id := d.Users[0].Credentials[0].ID
			d.Users[0].Credentials[0].ID = id[:4] + "\n" + id[4:]
		}},
		{"duplicate_credential_across_users_newline_variant", func(d *Directory) {
			c := d.Users[0].Credentials[0]
			c.ID = c.ID[:4] + "\r\n" + c.ID[4:]
			d.Users = append(d.Users, User{Name: "bob", Status: StatusActive, Credentials: []Credential{c}})
		}},
		{"credential_spki_with_newline", func(d *Directory) {
			spki := d.Users[0].Credentials[0].SPKI
			d.Users[0].Credentials[0].SPKI = spki[:8] + "\n" + spki[8:]
		}},
		{"active_user_without_credentials", func(d *Directory) { d.Users[0].Credentials = []Credential{} }},
		{"unknown_role_referenced", func(d *Directory) { d.HostGroups[0].Accounts[0].Roles = []string{"nope"} }},
		{"unknown_group_referenced", func(d *Directory) { d.Roles[0].Groups = []string{"nope"} }},
		{"unknown_user_referenced", func(d *Directory) { d.Groups[0].Members = []string{"nope"} }},
		{"wildcard_principal", func(d *Directory) { d.Roles[0].Principals = []string{"*"} }},
		{"comma_principal", func(d *Directory) { d.Roles[0].Principals = []string{"role:a,role:b"} }},
		{"rsa_1024_credential", func(d *Directory) {
			k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the point is a too-short key
			if err != nil {
				t.Fatal(err)
			}
			spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			d.Users[0].Credentials[0].Alg, d.Users[0].Credentials[0].SPKI = webauthn.AlgRS256, base64.StdEncoding.EncodeToString(spki)
		}},
		{"unsupported_algorithm", func(d *Directory) { d.Users[0].Credentials[0].Alg = -35 }},
		{"version_zero", func(d *Directory) { d.Version = 0 }},
		{"v1_with_prev", func(d *Directory) { d.Prev = trust.SHA256Hex([]byte("x")) }},
		{"bad_status", func(d *Directory) { d.Users[0].Status = "enabled" }},
		{"role_ttl_below_minimum", func(d *Directory) { d.Roles[0].MaxTTLSeconds = 59 }},
		{"bad_account", func(d *Directory) { d.HostGroups[0].Accounts[0].Account = "Zima" }},
		{"null_list", func(d *Directory) { d.Groups = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.edit(d)
			err := d.Validate()
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate = %v, want ErrInvalid", err)
			}
			t.Logf("refused: %v", err)
		})
	}

	// The approval fields (04-08). Each refusal breaks one thing in a
	// directory that validates, and names it.
	roleProd := func(d *Directory) *Role {
		return &d.Roles[slices.IndexFunc(d.Roles, func(r Role) bool { return r.Name == "prod" })]
	}
	roundTrip := func(t *testing.T, d *Directory) *Directory {
		t.Helper()
		got, err := Parse(mustCanonical(t, d))
		if err != nil {
			t.Fatalf("control: %v", err)
		}
		return got
	}
	refused := func(t *testing.T, d *Directory, why string) {
		t.Helper()
		err := d.Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), why) {
			t.Fatalf("Validate = %v, want ErrInvalid naming %q", err, why)
		}
	}
	t.Run("approvals_zero_omitted", func(t *testing.T) {
		zero := mustCanonical(t, fixture(t))
		if bytes.Contains(zero, []byte(`"approvals"`)) || bytes.Contains(zero, []byte(`"approvers"`)) {
			t.Fatalf("a role without approvals encodes the fields:\n%s", zero)
		}
		set := mustCanonical(t, approvalsFixture(t))
		if !bytes.Contains(set, []byte(`"approvals":2,"approvers":"approvers"`)) {
			t.Fatalf("a role with approvals does not encode the fields:\n%s", set)
		}
		for _, explicit := range []string{`"approvals":0`, `"approvers":""`} {
			doc := bytes.Replace(zero, []byte(`"groups":[]}`), []byte(`"groups":[],`+explicit+`}`), 1)
			if _, err := Parse(doc); bytes.Equal(doc, zero) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse with %s = %v, want ErrInvalid", explicit, err)
			}
		}
	})
	t.Run("approvals_above_max_refused", func(t *testing.T) {
		d := approvalsFixture(t)
		roundTrip(t, d)
		roleProd(d).Approvals = 4
		refused(t, d, "approvals 4 is above")
	})
	t.Run("approvals_max_is_three", func(t *testing.T) {
		// The numbers themselves: a request has room for the requester's
		// assertion and three more.
		d := approvalsFixture(t)
		roleProd(d).Approvals = 3
		if err := d.Validate(); err != nil {
			t.Fatalf("Validate with 3 approvals = %v, want nil", err)
		}
		roleProd(d).Approvals = 4
		refused(t, d, "approvals 4 is above 3")
	})
	t.Run("approvers_without_approvals_refused", func(t *testing.T) {
		d := approvalsFixture(t)
		roundTrip(t, d)
		roleProd(d).Approvals = 0
		refused(t, d, "approvers needs approvals")
	})
	t.Run("approvals_without_approvers_refused", func(t *testing.T) {
		d := approvalsFixture(t)
		roundTrip(t, d)
		roleProd(d).Approvers = ""
		refused(t, d, "needs approvers")
	})
	t.Run("approvers_unknown_group_refused", func(t *testing.T) {
		d := approvalsFixture(t)
		roundTrip(t, d)
		roleProd(d).Approvers = "nope"
		refused(t, d, `unknown group "nope"`)
	})
	t.Run("approvers_group_smaller_than_approvals_ok", func(t *testing.T) {
		// Removing an approver must always validate, so no rule looks at
		// the group's size: here the largest count with one member, and
		// with none.
		for _, members := range [][]string{{"bob"}, {}} {
			d := approvalsFixture(t)
			d.Groups[0].Members = members
			roleProd(d).Approvals = MaxRoleApprovals
			got := roundTrip(t, d)
			if r := roleProd(got); r.Approvals != MaxRoleApprovals || r.Approvers != "approvers" || got.Groups[0].Name != "approvers" || len(got.Groups[0].Members) != len(members) {
				t.Fatalf("role prod after a round trip = %+v, group %+v", r, got.Groups[0])
			}
		}
	})
	t.Run("machine_names_approval_role_refused", func(t *testing.T) {
		for _, status := range []string{StatusActive, StatusDisabled} {
			d := hostsFixture(t)
			d.Roles = append(d.Roles, Role{Name: "prod", Principals: []string{"role:prod"}, MaxTTLSeconds: 900,
				Extensions: []string{}, Users: []string{"alice"}, Groups: []string{}, Approvals: 1, Approvers: "ops-team"})
			d.Sort()
			d.Machines[0].Status = status
			roundTrip(t, d) // an approval role no machine names is fine
			d.Machines[0].Roles = []string{"ops", "prod"}
			refused(t, d, "role prod requires approvals")
		}
	})
}

// TestCanonicalOrder (AUTH-01 edge: ordering): the same content built in
// two insertion orders gives identical canonical bytes after Sort.
func TestCanonicalOrder(t *testing.T) {
	t.Run("insertion_order_canonical", func(t *testing.T) {
		a, b := fixture(t), fixture(t)
		bob := User{Name: "bob", Status: StatusActive, Credentials: []Credential{credential(t, 0x40, 0x41), credential(t, 0x20, 0x21)}}
		dev := Role{Name: "dev", Principals: []string{"u:bob", "role:dev"}, MaxTTLSeconds: 600, Extensions: []string{}, Users: []string{"bob", "alice"}, Groups: []string{}}
		a.Users = append(a.Users, bob)
		a.Roles = append(a.Roles, dev)
		a.Groups[0].Members = []string{"alice", "bob"}
		// b: the same entries added in the reverse order.
		bob2 := bob
		bob2.Credentials = []Credential{bob.Credentials[1], bob.Credentials[0]}
		dev2 := dev
		dev2.Principals, dev2.Users = []string{"role:dev", "u:bob"}, []string{"alice", "bob"}
		b.Users = []User{bob2, b.Users[0]}
		b.Roles = []Role{dev2, b.Roles[0]}
		b.Groups[0].Members = []string{"bob", "alice"}
		a.Sort()
		b.Sort()
		ca, cb := mustCanonical(t, a), mustCanonical(t, b)
		if !bytes.Equal(ca, cb) {
			t.Fatalf("two insertion orders give different bytes:\n%s\n%s", ca, cb)
		}
		if _, err := Parse(ca); err != nil {
			t.Fatalf("the sorted directory is refused: %v", err)
		}
	})
	t.Run("credential_id_noncanonical_refused", func(t *testing.T) {
		d := fixture(t)
		canonical := d.Users[0].Credentials[0].ID
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		last := bytes.IndexByte([]byte(alphabet), canonical[len(canonical)-1])
		// 16 bytes are 22 characters; the last one carries 2 data bits and 4
		// bits that must be zero. Setting one of those gives a second text
		// form of the same bytes, which only the strict decoding refuses.
		other := canonical[:len(canonical)-1] + string(alphabet[last|1])
		lax, err := base64.RawURLEncoding.DecodeString(other)
		strict, _ := base64.RawURLEncoding.DecodeString(canonical)
		if err != nil || !bytes.Equal(lax, strict) {
			t.Fatalf("%q is not a second encoding of the same bytes (%v)", other, err)
		}
		if err := d.Validate(); err != nil {
			t.Fatalf("control: the canonical id is refused: %v", err)
		}
		d.Users[0].Credentials[0].ID = other
		if err := d.Validate(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Validate with a non-canonical credential id = %v, want ErrInvalid", err)
		}
	})
}

// admin returns an admin signer with seed first.
func admin(t testing.TB, first byte) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(seedKey(first))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func policyWith(quorum uint32, admins ...ssh.Signer) *trust.Policy {
	p := &trust.Policy{Version: 1, AdminQuorum: quorum}
	for i, a := range admins {
		p.Admins = append(p.Admins, trust.AdminKey{Name: string(rune('a' + i)), Key: trust.FormatKey(a.PublicKey())})
	}
	return p
}

func sign(t testing.TB, s ssh.Signer, doc []byte) []byte {
	t.Helper()
	sig, err := sshsig.Sign(rand.Reader, s, Namespace, doc)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// TestVerifySignatures: the admin quorum counts distinct policy admins.
func TestVerifySignatures(t *testing.T) {
	doc := mustCanonical(t, fixture(t))
	a, b, stranger := admin(t, 0x60), admin(t, 0x70), admin(t, 0x80)
	for _, tc := range []struct {
		name string
		pol  *trust.Policy
		sigs []byte
		want error
	}{
		{"quorum_one_admin", policyWith(1, a, b), sign(t, a, doc), nil},
		{"quorum_two_admins", policyWith(2, a, b), append(sign(t, a, doc), sign(t, b, doc)...), nil},
		{"non_admin_not_counted", policyWith(1, a, b), sign(t, stranger, doc), ErrQuorum},
		{"quorum_same_admin_twice", policyWith(2, a, b), append(sign(t, a, doc), sign(t, a, doc)...), ErrQuorum},
		{"other_document", policyWith(1, a), sign(t, a, []byte("another document")), ErrQuorum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifySignatures(doc, tc.sigs, tc.pol)
			if tc.want == nil && err != nil {
				t.Fatalf("VerifySignatures = %v, want success", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("VerifySignatures = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestCheckSuccessor: version 1 with the all-zero prev, then version + 1
// with prev = SHA-256 of the installed bytes.
func TestCheckSuccessor(t *testing.T) {
	v1 := fixture(t)
	raw1 := mustCanonical(t, v1)
	// An installed v1 that no longer parses (here: a role TTL below the
	// minimum, as if a later release tightened Validate) still has a
	// version and a SHA-256, which is all the chain rule needs.
	stale := fixture(t)
	stale.Roles[0].MaxTTLSeconds = MinRoleTTLSeconds - 1
	rawStale := mustCanonical(t, stale)
	if _, err := Parse(rawStale); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the stale directory parses (%v); the case would test nothing", err)
	}
	next := func(version uint64, prev string) *Directory {
		d := fixture(t)
		d.Version, d.Prev = version, prev
		return d
	}
	for _, tc := range []struct {
		name      string
		installed []byte
		next      *Directory
		want      error
	}{
		{"first_v1", nil, v1, nil},
		{"first_not_v1", nil, next(2, trust.SHA256Hex(raw1)), ErrChain},
		{"v2_right_prev", raw1, next(2, trust.SHA256Hex(raw1)), nil},
		{"wrong_prev", raw1, next(2, trust.SHA256Hex([]byte("other"))), ErrChain},
		{"v3_after_v1", raw1, next(3, trust.SHA256Hex(raw1)), ErrChain},
		{"v1_again", raw1, v1, ErrChain},
		{"v2_after_unparsable_installed", rawStale, next(2, trust.SHA256Hex(rawStale)), nil},
		{"v3_after_unparsable_installed", rawStale, next(3, trust.SHA256Hex(rawStale)), ErrChain},
		{"wrong_prev_after_unparsable_installed", rawStale, next(2, trust.SHA256Hex(raw1)), ErrChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckSuccessor(tc.installed, tc.next)
			if tc.want == nil && err != nil {
				t.Fatalf("CheckSuccessor = %v, want success", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("CheckSuccessor = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestCheckPolicy: role TTLs within the user CA cap, role extensions among
// the user profile's default and allowed extensions.
func TestCheckPolicy(t *testing.T) {
	pol := &trust.Policy{CAProfiles: []trust.CAProfile{
		{Role: trust.RoleUser, MaxTTLSeconds: 3600, DefaultExtensions: []string{"permit-pty"}, AllowedExtensions: []string{"permit-agent-forwarding"}},
		{Role: trust.RoleHost, MaxTTLSeconds: 86400},
	}}
	ok := fixture(t)
	ok.Roles[0].Extensions = []string{"permit-agent-forwarding", "permit-pty"}
	if err := CheckPolicy(ok, pol); err != nil {
		t.Fatalf("control: %v", err)
	}
	over := fixture(t)
	over.Roles[0].MaxTTLSeconds = 3601
	if err := CheckPolicy(over, pol); !errors.Is(err, ErrPolicy) {
		t.Fatalf("role TTL above the user cap: %v, want ErrPolicy", err)
	}
	ext := fixture(t)
	ext.Roles[0].Extensions = []string{"permit-X11-forwarding"}
	if err := CheckPolicy(ext, pol); !errors.Is(err, ErrPolicy) {
		t.Fatalf("extension the user profile does not allow: %v, want ErrPolicy", err)
	}
}

// TestAuthorize covers the grant computation (D-08).
func TestAuthorize(t *testing.T) {
	d := fixture(t)
	d.Users = append(d.Users,
		User{Name: "bob", Status: StatusActive, Credentials: []Credential{credential(t, 0x40, 0x41)}},
		User{Name: "carol", Status: StatusDisabled, Credentials: []Credential{}},
	)
	d.Roles = append(d.Roles,
		Role{Name: "dev", Principals: []string{"role:dev", "u:alice"}, MaxTTLSeconds: 600, Extensions: []string{"permit-agent-forwarding"}, Users: []string{"alice", "carol"}, Groups: []string{}},
		Role{Name: "net", Principals: []string{"role:net"}, MaxTTLSeconds: 1800, Extensions: []string{}, Users: []string{}, Groups: []string{"ops-team"}},
	)
	d.Groups[0].Members = []string{"alice", "bob"}
	d.Sort()
	if err := d.Validate(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	for _, tc := range []struct {
		name  string
		user  string
		roles []string
		want  Grant
		err   error
	}{
		{"all_roles", "alice", nil, Grant{Roles: []string{"dev", "net", "ops"}, Principals: []string{"role:dev", "role:net", "role:ops", "u:alice"}, MaxTTLSeconds: 600, Extensions: []string{"permit-agent-forwarding"}}, nil},
		{"subset", "alice", []string{"ops", "net"}, Grant{Roles: []string{"net", "ops"}, Principals: []string{"role:net", "role:ops"}, MaxTTLSeconds: 1800, Extensions: []string{}}, nil},
		{"role_via_group", "bob", nil, Grant{Roles: []string{"net"}, Principals: []string{"role:net"}, MaxTTLSeconds: 1800, Extensions: []string{}}, nil},
		{"role_not_granted", "bob", []string{"ops"}, Grant{}, ErrRoleNotGranted},
		{"user_disabled", "carol", nil, Grant{}, ErrUserDisabled},
		{"unknown_user", "mallory", nil, Grant{}, ErrUnknownUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := d.Authorize(tc.user, tc.roles)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("Authorize = %v, want %v", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(g.Roles, tc.want.Roles) || !slices.Equal(g.Principals, tc.want.Principals) ||
				g.MaxTTLSeconds != tc.want.MaxTTLSeconds || !slices.Equal(g.Extensions, tc.want.Extensions) {
				t.Fatalf("Authorize = %+v, want %+v", g, tc.want)
			}
		})
	}
	// Approval roles (04-08): a plain login never gets one. alice holds ops
	// and prod, bob prod only, carol neither.
	ad := approvalsFixture(t)
	prod := &ad.Roles[1]
	prod.Users, prod.Extensions = []string{"alice", "bob"}, []string{"permit-agent-forwarding"}
	if err := ad.Validate(); err != nil || prod.Name != "prod" {
		t.Fatalf("approval fixture: %v (role %s)", err, prod.Name)
	}
	opsOnly := Grant{Roles: []string{"ops"}, Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{}}
	requireGrant := func(t *testing.T, dir *Directory, user string, roles []string, want Grant) {
		t.Helper()
		g, err := dir.Authorize(user, roles)
		if err != nil || !slices.Equal(g.Roles, want.Roles) || !slices.Equal(g.Principals, want.Principals) ||
			g.MaxTTLSeconds != want.MaxTTLSeconds || !slices.Equal(g.Extensions, want.Extensions) {
			t.Fatalf("Authorize(%s, %q) = %+v, %v; want %+v", user, roles, g, err, want)
		}
	}
	// One approval is already approval: both gate leaves run with 1 as well
	// as with the fixture's 2, and put the fixture's number back.
	counts := []uint32{1, 2}
	fixed := prod.Approvals
	t.Run("approval_role_not_implicit", func(t *testing.T) {
		defer func() { prod.Approvals = fixed }()
		for _, n := range counts {
			prod.Approvals = n
			requireGrant(t, ad, "alice", nil, opsOnly)
		}
	})
	t.Run("approval_role_explicit_refused", func(t *testing.T) {
		defer func() { prod.Approvals = fixed }()
		for _, n := range counts {
			prod.Approvals = n
			for _, roles := range [][]string{{"prod"}, {"ops", "prod"}, {"prod", "ops"}} {
				g, err := ad.Authorize("alice", roles)
				if !errors.Is(err, ErrApprovalRequired) || !errors.Is(err, ErrRoleNotGranted) || len(g.Roles) != 0 || len(g.Principals) != 0 {
					t.Fatalf("%d approvals: Authorize(alice, %q) = %+v, %v; want ErrApprovalRequired and nothing granted", n, roles, g, err)
				}
			}
		}
		// A role the user does not hold is only that, approvals or not.
		if _, err := ad.Authorize("carol", []string{"prod"}); !errors.Is(err, ErrRoleNotGranted) || errors.Is(err, ErrApprovalRequired) {
			t.Fatalf("Authorize(carol, prod) = %v, want ErrRoleNotGranted alone", err)
		}
		requireGrant(t, ad, "alice", []string{"ops"}, opsOnly)
	})
	t.Run("only_approval_roles_holds_no_role", func(t *testing.T) {
		g, err := ad.Authorize("bob", nil)
		if !errors.Is(err, ErrRoleNotGranted) || errors.Is(err, ErrApprovalRequired) || len(g.Roles) != 0 {
			t.Fatalf("Authorize(bob) = %+v, %v; want ErrRoleNotGranted alone", g, err)
		}
	})
	t.Run("approvals_zero_unchanged", func(t *testing.T) {
		requireGrant(t, fixture(t), "alice", nil, opsOnly)
		requireGrant(t, fixture(t), "alice", []string{"ops"}, opsOnly)
	})
	id, _ := base64.RawURLEncoding.DecodeString(d.Users[0].Credentials[0].ID)
	if c, ok := d.Credential("alice", id); !ok || c.Alg != webauthn.AlgEdDSA {
		t.Fatalf("Credential(alice, her id) = %+v, %v", c, ok)
	}
	if _, ok := d.Credential("bob", id); ok {
		t.Fatal("Credential(bob, alice's id) found a credential")
	}
}

// rolesFixture is the fixture with n more roles r00, r01, ... each
// granting principal role:rNN: the even ones to alice directly, the odd
// ones through group ops-team, of which alice is a member.
func rolesFixture(t testing.TB, n int) *Directory {
	t.Helper()
	d := fixture(t)
	for i := range n {
		r := Role{Name: fmt.Sprintf("r%02d", i), Principals: []string{fmt.Sprintf("role:r%02d", i)}, MaxTTLSeconds: 600,
			Extensions: []string{}, Users: []string{}, Groups: []string{}}
		if i%2 == 0 {
			r.Users = []string{"alice"}
		} else {
			r.Groups = []string{"ops-team"}
		}
		d.Roles = append(d.Roles, r)
	}
	d.Sort()
	return d
}

// TestValidateRoleBounds (D-08): a user's effective roles, direct and
// through groups, count each role once and are at most MaxRolesPerUser,
// and the union of their principals is at most cert.MaxPrincipals.
func TestValidateRoleBounds(t *testing.T) {
	t.Run("at_cap_direct_group_and_both", func(t *testing.T) {
		// ops (direct) and 15 more: a role granted both directly and
		// through two groups counts once.
		d := rolesFixture(t, MaxRolesPerUser-1)
		d.Groups = append(d.Groups, Group{Name: "ops-two", Members: []string{"alice"}})
		d.Roles[0].Users, d.Roles[0].Groups = []string{"alice"}, []string{"ops-team", "ops-two"}
		d.Sort()
		if err := d.Validate(); err != nil {
			t.Fatalf("Validate with %d roles = %v, want nil", MaxRolesPerUser, err)
		}
		g, err := d.Authorize("alice", nil)
		if err != nil || len(g.Roles) != MaxRolesPerUser || len(g.Principals) != MaxRolesPerUser {
			t.Fatalf("Authorize = %+v, %v; want %d roles and principals", g, err, MaxRolesPerUser)
		}
	})
	t.Run("above_cap", func(t *testing.T) {
		d := rolesFixture(t, MaxRolesPerUser)
		err := d.Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "user alice has more than 16 roles") {
			t.Fatalf("Validate with %d roles = %v, want ErrInvalid naming alice's roles", MaxRolesPerUser+1, err)
		}
		// Authorize on a directory that was never validated refuses too.
		if _, err := d.Authorize("alice", nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Authorize with %d roles = %v, want ErrInvalid", MaxRolesPerUser+1, err)
		}
	})
	t.Run("principals_at_cap_shared_counted_once", func(t *testing.T) {
		d := rolesFixture(t, 2)
		d.Roles[0].Principals = principalList("p", 31)                       // ops
		d.Roles[1].Principals = append(principalList("p", 30), "role:extra") // r00
		d.Roles[2].Principals = append(principalList("p", 1), "role:extra")  // r01
		d.Sort()
		if err := d.Validate(); err != nil {
			t.Fatalf("Validate with %d distinct principals = %v, want nil", cert.MaxPrincipals, err)
		}
	})
	t.Run("principals_above_cap", func(t *testing.T) {
		d := rolesFixture(t, 1)
		d.Roles[0].Principals = principalList("p", 32)
		d.Roles[1].Principals = principalList("q", 1)
		d.Sort()
		err := d.Validate()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "user alice would get 33 principals") {
			t.Fatalf("Validate with 33 principals = %v, want ErrInvalid naming alice's principals", err)
		}
	})
}

// principalList returns n principals prefix:00, prefix:01, ...
func principalList(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s:%02d", prefix, i)
	}
	return out
}

// largeDirectory is a directory of n disabled users (no credentials), a
// group listing all of them and MaxRolesPerUser roles, half granting every
// user directly and half through the group: the shape of a directory near
// the 1 MiB cap at n = 9000.
func largeDirectory(n int) *Directory {
	d := &Directory{Version: 1, Prev: trust.GenesisPrev, Users: []User{}, Groups: []Group{}, Roles: []Role{}, HostGroups: []HostGroup{}}
	names := make([]string, n)
	for i := range n {
		names[i] = fmt.Sprintf("u%05d", i)
		d.Users = append(d.Users, User{Name: names[i], Status: StatusDisabled, Credentials: []Credential{}})
	}
	d.Groups = append(d.Groups, Group{Name: "everyone", Members: names})
	for i := range MaxRolesPerUser {
		r := Role{Name: fmt.Sprintf("r%02d", i), Principals: []string{fmt.Sprintf("role:r%02d", i)}, MaxTTLSeconds: 600,
			Extensions: []string{}, Users: []string{}, Groups: []string{}}
		if i%2 == 0 {
			r.Users = names
		} else {
			r.Groups = []string{"everyone"}
		}
		d.Roles = append(d.Roles, r)
	}
	return d
}

// TestValidateLinear (T-02-12): Validate's per-user role computation is
// linear in the directory, not quadratic: 20000 users, a group of all of
// them and 16 roles granting each of them validate in well under a second
// (the quadratic computation took tens of seconds on this shape). Skipped
// under the race detector, whose slowdown makes a time bound meaningless.
func TestValidateLinear(t *testing.T) {
	if raceEnabled {
		t.Skip("timing bound not meaningful under -race")
	}
	d := largeDirectory(20000)
	start := time.Now()
	if err := d.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Validate of %d users took %v, want well under 1 s (linear)", len(d.Users), took)
	}
}

// TestAuthorizeOneUser (T-02-12, R1): Authorize, which the signer runs
// under its lock for every login, computes the roles of the one user it
// authorizes, not those of every user. On the large directory its fastest
// run takes less than a twentieth of Validate's fastest run; Validate
// computes every user's roles, and computing all of them per login took
// about a third of Validate (22-33 ms against 71-88 ms at b4b3d02). Both
// calls are timed as the fastest of five interleaved rounds. The fastest
// Authorize discards a sample hit by a scheduler or GC stall (one 9.5 ms
// sample failed cli-windows); the fastest Validate keeps one stalled
// Validate from loosening the bound enough to let the all-users
// computation pass. Skipped under the race detector, like
// TestValidateLinear.
func TestAuthorizeOneUser(t *testing.T) {
	if raceEnabled {
		t.Skip("timing bound not meaningful under -race")
	}
	const rounds = 5
	d := largeDirectory(20000)
	// Authorize runs on a copy whose last user is active: Validate, which
	// runs on d, refuses an active user without a credential.
	authz := *d
	authz.Users = slices.Clone(d.Users)
	last := &authz.Users[len(authz.Users)-1]
	last.Status = StatusActive // Authorize does not look at credentials
	validates := make([]time.Duration, 0, rounds)
	authorizes := make([]time.Duration, 0, rounds)
	for range rounds {
		start := time.Now()
		if err := d.Validate(); err != nil {
			t.Fatalf("Validate = %v, want nil", err)
		}
		validates = append(validates, time.Since(start))
		start = time.Now()
		g, err := authz.Authorize(last.Name, nil)
		took := time.Since(start)
		if err != nil || len(g.Roles) != MaxRolesPerUser {
			t.Fatalf("Authorize(%s) = %+v, %v; want all %d roles", last.Name, g, err, MaxRolesPerUser)
		}
		authorizes = append(authorizes, took)
	}
	authorize, validate := slices.Min(authorizes), slices.Min(validates)
	if authorize > validate/20 {
		t.Fatalf("Authorize of one user took at fastest %v (runs %v), Validate of %d users at fastest %v (runs %v): want less than a twentieth",
			authorize, authorizes, len(d.Users), validate, validates)
	}
	t.Logf("Authorize at fastest %v (runs %v), Validate of %d users at fastest %v (runs %v)",
		authorize, authorizes, len(d.Users), validate, validates)
}

// TestUserRolesMatchesRoleGrants: Authorize's one-user computation
// (userRoles) gives every user of 2000 pseudo-random directories exactly
// the roles Validate's all-users computation (roleGrants) gives them, and
// both refuse the same directories for a user above MaxRolesPerUser.
func TestUserRolesMatchesRoleGrants(t *testing.T) {
	state := uint64(0x9e3779b97f4a7c15)
	next := func(n int) int { // xorshift64: deterministic, no math/rand
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return int(state % uint64(n)) //nolint:gosec // G115: n is small and positive
	}
	pick := func(names []string) []string {
		out := []string{}
		for _, n := range names {
			if next(3) == 0 {
				out = append(out, n)
			}
		}
		return out
	}
	refusals := 0
	for range 2000 {
		d := &Directory{}
		users := principalList("u", 1+next(8))
		for _, u := range users {
			d.Users = append(d.Users, User{Name: u, Status: StatusDisabled})
		}
		groups := principalList("g", next(5))
		for _, g := range groups {
			d.Groups = append(d.Groups, Group{Name: g, Members: pick(users)})
		}
		for _, r := range principalList("r", next(MaxRolesPerUser+6)) {
			d.Roles = append(d.Roles, Role{Name: r, Users: pick(users), Groups: pick(groups)})
		}
		all, allErr := d.roleGrants()
		failed := false
		for _, u := range users {
			one, err := d.userRoles(u)
			if err != nil {
				failed = true
				if allErr == nil {
					t.Fatalf("userRoles(%s) = %v, but roleGrants accepts the directory %+v", u, err, d)
				}
				continue
			}
			if !slices.Equal(one, all[u]) && allErr == nil {
				t.Fatalf("userRoles(%s) = %v, roleGrants gives %v for %+v", u, one, all[u], d)
			}
		}
		if (allErr != nil) != failed {
			t.Fatalf("roleGrants = %v, but userRoles refused no user of %+v", allErr, d)
		}
		if failed {
			refusals++
		}
	}
	if refusals == 0 || refusals == 2000 {
		t.Fatalf("%d of 2000 directories refused, want some of each", refusals)
	}
}
