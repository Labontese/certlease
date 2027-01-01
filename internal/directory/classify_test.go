package directory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/webauthn"
)

const otherInstallationID = "0f0e0d0c0b0a09080706050403020100"

// classifyBase is the directory the classifier tests change (04-08). It has
// an object of every kind a mutation removes: two credentials on alice, a
// disabled user, a role with two approvals, a role only machines name, two
// host groups, a disabled host, a host with two keys, a disabled machine,
// and machine ci with roles of 3600 and 60 seconds.
func classifyBase(t testing.TB) *Directory {
	t.Helper()
	user := func(name, status string, creds ...Credential) User {
		return User{Name: name, Status: status, Credentials: creds}
	}
	role := func(name string, ttl uint64, users, groups []string, principals ...string) Role {
		return Role{Name: name, Principals: principals, MaxTTLSeconds: ttl, Users: users, Groups: groups}
	}
	host := func(name, group, status string, principals []string, keys ...string) Host {
		return Host{Name: name, HostGroup: group, Keys: keys, Principals: principals, Status: status}
	}
	machine := func(name, key, status string, ttl uint64, roles ...string) Machine {
		return Machine{Name: name, Key: key, Roles: roles, MaxTTLSeconds: ttl, Status: status}
	}
	d := &Directory{
		Version: 1,
		Prev:    trust.GenesisPrev,
		Users: []User{
			user("alice", StatusActive, credential(t, 0x00, 0x01), credential(t, 0x20, 0x21)),
			user("bob", StatusActive, credential(t, 0x40, 0x41)),
			user("carol", StatusActive, credential(t, 0x60, 0x61)),
			user("dan", StatusDisabled, credential(t, 0x80, 0x81)),
		},
		Groups: []Group{
			{Name: "approvers", Members: []string{"bob", "carol"}},
			{Name: "ops-team", Members: []string{"alice", "bob"}},
			{Name: "spare", Members: []string{"carol"}},
		},
		Roles: []Role{
			role("deploy", 3600, []string{"alice"}, []string{"ops-team"}, "role:deploy", "role:web"),
			role("ops", 3600, []string{"alice"}, nil, "role:ops"),
			role("prod", 900, nil, []string{"ops-team"}, "role:prod"),
			role("short", 60, nil, nil, "role:short"),
			role("view", 600, []string{"bob"}, nil, "role:view"),
		},
		HostGroups: []HostGroup{
			{Name: "lab", Accounts: []AccountMap{
				{Account: "deploy", Roles: []string{"deploy", "prod"}},
				{Account: "shell", Roles: []string{"ops"}},
			}},
			{Name: "web", Accounts: []AccountMap{{Account: "www", Roles: []string{"deploy"}}}},
		},
		InstallationID: testInstallationID,
		Hosts: []Host{
			host("old1", "lab", StatusDisabled, []string{"old1"}, entryKey(t, 0xa2)),
			host("web1", "lab", StatusActive, []string{"web1", "web1.lab.example"}, entryKey(t, 0xa0), entryKey(t, 0xa3)),
			host("web2", "web", StatusActive, []string{"web2"}, entryKey(t, 0xa1)),
		},
		Machines: []Machine{
			machine("backup", entryKey(t, 0xb1), StatusActive, 1800, "ops"),
			machine("ci", entryKey(t, 0xb0), StatusActive, 3600, "deploy", "short"),
			machine("idle", entryKey(t, 0xb2), StatusDisabled, 3600, "deploy", "short"),
		},
	}
	d.Roles[1].Extensions = []string{"permit-port-forwarding"}
	d.Roles[2].Approvals, d.Roles[2].Approvers = 2, "approvers"
	d.Sort()
	if err := d.Validate(); err != nil {
		t.Fatalf("control: the base directory is refused: %v", err)
	}
	return d
}

func cloneDirectory(t testing.TB, d *Directory) *Directory {
	t.Helper()
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var out Directory
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func userNamed(d *Directory, name string) *User {
	return &d.Users[slices.IndexFunc(d.Users, func(u User) bool { return u.Name == name })]
}

func roleNamed(d *Directory, name string) *Role {
	return &d.Roles[slices.IndexFunc(d.Roles, func(r Role) bool { return r.Name == name })]
}

func without(list []string, v string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == v })
}

// The oracle. It asks the functions the signer and the hosts use what a
// directory lets somebody do, and never looks at what changed.

// oracleGrant is one thing a directory grants: how long it may last (0 where
// no lifetime applies), how many approvals it takes and who may give them.
type oracleGrant struct {
	ttl       uint64
	approvals uint32
	approvers map[string]bool
}

type oracleGrants map[string]oracleGrant

func (g oracleGrants) add(v oracleGrant, parts ...string) { g[strings.Join(parts, " | ")] = v }

// signerCredentials are the credentials the signer would verify an assertion
// of u against, each as one string; none for a user that is not active.
func signerCredentials(t testing.TB, d *Directory, u User) []string {
	t.Helper()
	if u.Status != StatusActive {
		return nil
	}
	var out []string
	for _, c := range u.Credentials {
		id, err := base64.RawURLEncoding.DecodeString(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		cred, ok := d.Credential(u.Name, id)
		if !ok {
			t.Fatalf("Credential(%s, %s) not found", u.Name, c.ID)
		}
		out = append(out, fmt.Sprintf("%s id=%s alg=%d spki=%x", u.Name, c.ID, cred.Alg, cred.SPKI))
	}
	return out
}

// grantsOf is everything d grants: per active user and credential what
// Authorize gives for each role alone (a role that takes approvals as it
// would be once approved, with its count and its eligible approvers), per
// active machine MachineGrant, per host group account AccountPrincipals, and
// per active host and key its certificate names and the principals files
// HostPrincipals renders for it.
func grantsOf(t testing.TB, d *Directory) oracleGrants {
	t.Helper()
	out := oracleGrants{}
	lifetimes := func(v oracleGrant, g Grant, parts ...string) {
		v.ttl = g.MaxTTLSeconds
		for _, p := range g.Principals {
			out.add(v, append(parts, "principal", p)...)
		}
		for _, e := range g.Extensions {
			out.add(v, append(parts, "extension", e)...)
		}
	}
	for _, u := range d.Users {
		creds := signerCredentials(t, d, u)
		for _, cred := range creds {
			out.add(oracleGrant{}, "credential", cred)
		}
		if len(creds) == 0 {
			continue
		}
		for _, r := range d.Roles {
			var v oracleGrant
			g, err := d.Authorize(u.Name, []string{r.Name})
			switch {
			case errors.Is(err, ErrApprovalRequired):
				approved := cloneDirectory(t, d)
				roleNamed(approved, r.Name).Approvals = 0
				g, err = approved.Authorize(u.Name, []string{r.Name})
				v.approvals, v.approvers = r.Approvals, map[string]bool{}
				for _, group := range d.Groups {
					if group.Name != r.Approvers {
						continue
					}
					for _, member := range group.Members {
						for _, c := range signerCredentials(t, d, *userNamed(d, member)) {
							v.approvers[c] = true
						}
					}
				}
			case errors.Is(err, ErrRoleNotGranted):
				continue
			}
			if err != nil {
				t.Fatalf("Authorize(%s, %s): %v", u.Name, r.Name, err)
			}
			for _, cred := range creds {
				lifetimes(v, g, "user", cred, "role", r.Name)
			}
		}
	}
	for i := range d.Machines {
		m := &d.Machines[i]
		if m.Status != StatusActive {
			continue
		}
		g, err := d.MachineGrant(m)
		if err != nil {
			t.Fatalf("MachineGrant(%s): %v", m.Name, err)
		}
		lifetimes(oracleGrant{}, g, "machine", m.Name, m.Key)
	}
	for _, hg := range d.HostGroups {
		for _, a := range hg.Accounts {
			principals, err := AccountPrincipals(d, hg.Name, a.Account)
			if err != nil {
				t.Fatalf("AccountPrincipals(%s, %s): %v", hg.Name, a.Account, err)
			}
			for _, p := range principals {
				out.add(oracleGrant{}, "host group", hg.Name, a.Account, p)
			}
		}
	}
	for _, h := range d.Hosts {
		if h.Status != StatusActive {
			continue
		}
		var files []string
		for _, hg := range d.HostGroups {
			if hg.Name != h.HostGroup {
				continue
			}
			for _, a := range hg.Accounts {
				file, err := HostPrincipals(d, h.Name, a.Account)
				if err != nil {
					t.Fatalf("HostPrincipals(%s, %s): %v", h.Name, a.Account, err)
				}
				for _, line := range strings.Split(string(file), "\n") {
					if line != "" && !strings.HasPrefix(line, "#") {
						files = append(files, a.Account+" accepts "+line)
					}
				}
			}
		}
		for _, k := range h.Keys {
			for _, p := range h.Principals {
				out.add(oracleGrant{}, "host certificate", h.Name, k, p)
			}
			for _, f := range files {
				out.add(oracleGrant{}, "host", h.Name, k, f)
			}
		}
	}
	return out
}

// uncovered lists what next grants and old did not: a grant old lacks, one
// that may last longer, takes fewer approvals or has an approver old did not
// have.
func uncovered(old, next oracleGrants) []string {
	var out []string
	for k, n := range next {
		o, ok := old[k]
		switch {
		case !ok:
			out = append(out, "new: "+k)
		case n.ttl > o.ttl:
			out = append(out, fmt.Sprintf("lasts %d, was %d: %s", n.ttl, o.ttl, k))
		case n.approvals < o.approvals:
			out = append(out, fmt.Sprintf("takes %d approvals, was %d: %s", n.approvals, o.approvals, k))
		case o.approvals > 0:
			for a := range n.approvers {
				if !o.approvers[a] {
					out = append(out, "new approver "+a+": "+k)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// unsound fails the test when Classify reports no widening from old to next
// and the oracle finds one. It returns what Classify reported and what the
// oracle found.
func unsound(t testing.TB, old, next *Directory) (widening, narrowing, gained []string) {
	t.Helper()
	widening, narrowing = Classify(old, next)
	gained = uncovered(grantsOf(t, old), grantsOf(t, next))
	if len(widening) == 0 && len(gained) > 0 {
		t.Errorf("no widening reported, but:\n  %s\nchange:\n  %s", strings.Join(gained, "\n  "), strings.Join(Diff(old, next), "\n  "))
	}
	return widening, narrowing, gained
}

// The mutations.

// mutation is one kind of change to a directory.
type mutation struct {
	name    string
	narrows bool // whatever it is applied to, it only takes access away
	gains   bool // applied somewhere, it grants something the oracle sees
	edits   func(d *Directory) []func()
}

// apply makes the change number n (modulo how many d offers) to d.
func (m mutation) apply(d *Directory, n int) {
	if edits := m.edits(d); len(edits) > 0 {
		edits[n%len(edits)]()
		d.Sort()
	}
}

// ptrs are pointers to the elements of s.
func ptrs[T any](s []T) []*T {
	out := make([]*T, len(s))
	for i := range s {
		out[i] = &s[i]
	}
	return out
}

// where is one edit per item ok accepts.
func where[T any](items []*T, ok func(*T) bool, edit func(*T)) []func() {
	var out []func()
	for _, v := range items {
		if ok(v) {
			out = append(out, func() { edit(v) })
		}
	}
	return out
}

func every[T any](*T) bool { return true }

// drop is one edit per element of list, removing it.
func drop[T any](list *[]T) []func() {
	out := make([]func(), len(*list))
	for i := range out {
		out[i] = func() { *list = slices.Delete(*list, i, i+1) }
	}
	return out
}

// pairs is one edit per a of as and b of bs that ok accepts.
func pairs[A, B any](as []A, bs []B, ok func(A, B) bool, edit func(A, B)) []func() {
	var out []func()
	for _, a := range as {
		for _, b := range bs {
			if ok(a, b) {
				out = append(out, func() { edit(a, b) })
			}
		}
	}
	return out
}

// listsOf is the string list of each item.
func listsOf[T any](items []*T, list func(*T) *[]string) []*[]string {
	out := make([]*[]string, len(items))
	for i, v := range items {
		out[i] = list(v)
	}
	return out
}

// listAdds is one edit per list and value of values it lacks.
func listAdds(lists []*[]string, values []string) []func() {
	return pairs(lists, values, func(l *[]string, v string) bool { return !slices.Contains(*l, v) },
		func(l *[]string, v string) { *l = append(slices.Clone(*l), v) })
}

// listRemoves is one edit per list and value in it.
func listRemoves(lists []*[]string) []func() {
	var out []func()
	for _, l := range lists {
		for _, v := range *l {
			out = append(out, func() { *l = without(*l, v) })
		}
	}
	return out
}

func accountMaps(d *Directory) []*AccountMap {
	var out []*AccountMap
	for _, h := range ptrs(d.HostGroups) {
		out = append(out, ptrs(h.Accounts)...)
	}
	return out
}

func userCredentials(d *Directory) []*Credential {
	var out []*Credential
	for _, u := range ptrs(d.Users) {
		out = append(out, ptrs(u.Credentials)...)
	}
	return out
}

// objects counts what d holds by name or ID.
func objects(d *Directory) int {
	return len(d.Users) + len(userCredentials(d)) + len(d.Groups) + len(d.Roles) +
		len(d.HostGroups) + len(accountMaps(d)) + len(d.Hosts) + len(d.Machines)
}

// ownTTL is what a machine's own max TTL has to be for a change of its roles
// not to lengthen its certificates.
func ownTTL(d *Directory, m *Machine) uint64 {
	g, err := d.MachineGrant(m)
	if err != nil {
		return m.MaxTTLSeconds
	}
	return g.MaxTTLSeconds
}

// removeRole removes the role name and every reference to it. With lower,
// each machine that named it gets its resulting TTL as its own first.
func removeRole(d *Directory, name string, lower bool) {
	for _, m := range ptrs(d.Machines) {
		if slices.Contains(m.Roles, name) {
			if lower {
				m.MaxTTLSeconds = ownTTL(d, m)
			}
			m.Roles = without(m.Roles, name)
		}
	}
	for _, a := range accountMaps(d) {
		a.Roles = without(a.Roles, name)
	}
	d.Roles = slices.DeleteFunc(d.Roles, func(r Role) bool { return r.Name == name })
}

// removeMachineRole is one edit per machine that ok accepts and role it
// names.
func removeMachineRole(d *Directory, lower bool, ok func(m *Machine) bool) []func() {
	var out []func()
	for _, m := range ptrs(d.Machines) {
		if !ok(m) {
			continue
		}
		for _, r := range m.Roles {
			out = append(out, func() {
				if lower {
					m.MaxTTLSeconds = ownTTL(d, m)
				}
				m.Roles = without(m.Roles, r)
			})
		}
	}
	return out
}

// classifyMutations is the mutation set: every rule of Classify, both ways.
func classifyMutations(t testing.TB) []mutation {
	t.Helper()
	// Values only: each use of a mutation builds its own slices, so that no
	// later edit of one directory reaches another.
	eveCredential := credential(t, 0xc0, 0xc1)
	newCredential := credential(t, 0xc8, 0xc9)
	otherSPKI := credential(t, 0xd0, 0xd1).SPKI
	hostKey, newHostKey, machineKey := entryKey(t, 0xe0), entryKey(t, 0xe1), entryKey(t, 0xe2)

	userNames := func(d *Directory) []string { return names(d.Users, func(u User) string { return u.Name }) }
	groupNames := func(d *Directory) []string { return names(d.Groups, func(g Group) string { return g.Name }) }
	roleNames := func(d *Directory) []string { return names(d.Roles, func(r Role) string { return r.Name }) }
	plainRoles := func(d *Directory) []string {
		var out []string
		for _, r := range d.Roles {
			if r.Approvals == 0 {
				out = append(out, r.Name)
			}
		}
		return out
	}
	principals := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Roles), func(r *Role) *[]string { return &r.Principals })
	}
	extensions := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Roles), func(r *Role) *[]string { return &r.Extensions })
	}
	roleUsers := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Roles), func(r *Role) *[]string { return &r.Users })
	}
	roleGroups := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Roles), func(r *Role) *[]string { return &r.Groups })
	}
	members := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Groups), func(g *Group) *[]string { return &g.Members })
	}
	accountRoles := func(d *Directory) []*[]string {
		return listsOf(accountMaps(d), func(a *AccountMap) *[]string { return &a.Roles })
	}
	hostKeys := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Hosts), func(h *Host) *[]string { return &h.Keys })
	}
	hostPrincipals := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Hosts), func(h *Host) *[]string { return &h.Principals })
	}
	machineRoles := func(d *Directory) []*[]string {
		return listsOf(ptrs(d.Machines), func(m *Machine) *[]string { return &m.Roles })
	}
	// once is the single edit of a new object, none when d has it already or
	// lacks what the object needs.
	once := func(skip bool, edit func()) []func() {
		if skip {
			return nil
		}
		return []func(){edit}
	}
	gain := func(name string, edits func(d *Directory) []func()) mutation {
		return mutation{name: name, gains: true, edits: edits}
	}
	narrow := func(name string, edits func(d *Directory) []func()) mutation {
		return mutation{name: name, narrows: true, edits: edits}
	}
	other := func(name string, edits func(d *Directory) []func()) mutation {
		return mutation{name: name, edits: edits}
	}

	return []mutation{
		gain("user_added", func(d *Directory) []func() {
			return once(slices.Contains(userNames(d), "eve"), func() {
				d.Users = append(d.Users, User{Name: "eve", Status: StatusActive, Credentials: []Credential{eveCredential}})
			})
		}),
		narrow("user_removed", func(d *Directory) []func() {
			return where(ptrs(d.Users), every, func(u *User) {
				name := u.Name
				for _, g := range ptrs(d.Groups) {
					g.Members = without(g.Members, name)
				}
				for _, r := range ptrs(d.Roles) {
					r.Users = without(r.Users, name)
				}
				d.Users = slices.DeleteFunc(d.Users, func(u User) bool { return u.Name == name })
			})
		}),
		narrow("user_disabled", func(d *Directory) []func() {
			return where(ptrs(d.Users), func(u *User) bool { return u.Status == StatusActive }, func(u *User) { u.Status = StatusDisabled })
		}),
		gain("user_enabled", func(d *Directory) []func() {
			return where(ptrs(d.Users), func(u *User) bool { return u.Status == StatusDisabled }, func(u *User) { u.Status = StatusActive })
		}),
		gain("credential_added", func(d *Directory) []func() {
			if slices.ContainsFunc(userCredentials(d), func(c *Credential) bool { return c.ID == newCredential.ID }) {
				return nil
			}
			return where(ptrs(d.Users), every, func(u *User) { u.Credentials = append(u.Credentials, newCredential) })
		}),
		narrow("credential_removed", func(d *Directory) []func() {
			var out []func()
			for _, u := range ptrs(d.Users) {
				out = append(out, drop(&u.Credentials)...)
			}
			return out
		}),
		gain("credential_changed", func(d *Directory) []func() {
			return where(userCredentials(d), every, func(c *Credential) { c.SPKI = otherSPKI })
		}),
		other("credential_flag_changed", func(d *Directory) []func() {
			return where(userCredentials(d), every, func(c *Credential) { c.BackedUp = !c.BackedUp })
		}),
		other("group_added", func(d *Directory) []func() {
			return once(slices.Contains(groupNames(d), "extra"), func() {
				d.Groups = append(d.Groups, Group{Name: "extra", Members: userNames(d)})
			})
		}),
		narrow("group_removed", func(d *Directory) []func() {
			return where(ptrs(d.Groups), every, func(g *Group) {
				name := g.Name
				for _, r := range ptrs(d.Roles) {
					r.Groups = without(r.Groups, name)
				}
				d.Groups = slices.DeleteFunc(d.Groups, func(g Group) bool { return g.Name == name })
			})
		}),
		gain("group_member_added", func(d *Directory) []func() { return listAdds(members(d), userNames(d)) }),
		narrow("group_member_removed", func(d *Directory) []func() { return listRemoves(members(d)) }),
		gain("role_added", func(d *Directory) []func() {
			return once(len(d.Users) == 0 || slices.Contains(roleNames(d), "extra"), func() {
				d.Roles = append(d.Roles, Role{Name: "extra", Principals: []string{"role:extra"}, MaxTTLSeconds: 3600,
					Extensions: []string{}, Users: []string{d.Users[0].Name}, Groups: []string{}})
			})
		}),
		narrow("role_removed", func(d *Directory) []func() {
			return where(ptrs(d.Roles), every, func(r *Role) { removeRole(d, r.Name, true) })
		}),
		other("role_removed_machine_ttl_kept", func(d *Directory) []func() {
			return where(ptrs(d.Roles), every, func(r *Role) { removeRole(d, r.Name, false) })
		}),
		gain("role_principal_added", func(d *Directory) []func() {
			return listAdds(principals(d), []string{"role:added", "role:ops"})
		}),
		narrow("role_principal_removed", func(d *Directory) []func() { return listRemoves(principals(d)) }),
		gain("role_principal_moved", func(d *Directory) []func() {
			var out []func()
			for _, from := range ptrs(d.Roles) {
				for _, p := range from.Principals {
					out = append(out, where(ptrs(d.Roles), func(to *Role) bool { return !slices.Contains(to.Principals, p) },
						func(to *Role) {
							from.Principals = without(from.Principals, p)
							to.Principals = append(to.Principals, p)
						})...)
				}
			}
			return out
		}),
		gain("role_user_added", func(d *Directory) []func() { return listAdds(roleUsers(d), userNames(d)) }),
		narrow("role_user_removed", func(d *Directory) []func() { return listRemoves(roleUsers(d)) }),
		gain("role_group_added", func(d *Directory) []func() { return listAdds(roleGroups(d), groupNames(d)) }),
		narrow("role_group_removed", func(d *Directory) []func() { return listRemoves(roleGroups(d)) }),
		gain("role_extension_added", func(d *Directory) []func() {
			return listAdds(extensions(d), []string{"permit-port-forwarding", "permit-pty"})
		}),
		narrow("role_extension_removed", func(d *Directory) []func() { return listRemoves(extensions(d)) }),
		gain("role_ttl_raised", func(d *Directory) []func() {
			return where(ptrs(d.Roles), every, func(r *Role) { r.MaxTTLSeconds *= 2 })
		}),
		narrow("role_ttl_lowered", func(d *Directory) []func() {
			return where(ptrs(d.Roles), func(r *Role) bool { return r.MaxTTLSeconds >= 2*MinRoleTTLSeconds },
				func(r *Role) { r.MaxTTLSeconds /= 2 })
		}),
		narrow("approvals_set", func(d *Directory) []func() {
			return pairs(ptrs(d.Roles), groupNames(d), func(r *Role, _ string) bool { return r.Approvals == 0 },
				func(r *Role, g string) { r.Approvals, r.Approvers = 1, g })
		}),
		narrow("approvals_raised", func(d *Directory) []func() {
			return where(ptrs(d.Roles), func(r *Role) bool { return r.Approvals > 0 && r.Approvals < MaxRoleApprovals },
				func(r *Role) { r.Approvals++ })
		}),
		gain("approvals_lowered", func(d *Directory) []func() {
			return where(ptrs(d.Roles), func(r *Role) bool { return r.Approvals > 1 }, func(r *Role) { r.Approvals-- })
		}),
		gain("approvals_cleared", func(d *Directory) []func() {
			return where(ptrs(d.Roles), func(r *Role) bool { return r.Approvals > 0 },
				func(r *Role) { r.Approvals, r.Approvers = 0, "" })
		}),
		gain("approvers_changed", func(d *Directory) []func() {
			return pairs(ptrs(d.Roles), groupNames(d), func(r *Role, g string) bool { return r.Approvals > 0 && r.Approvers != g },
				func(r *Role, g string) { r.Approvers = g })
		}),
		gain("host_group_added", func(d *Directory) []func() {
			has := slices.ContainsFunc(d.HostGroups, func(h HostGroup) bool { return h.Name == "added" })
			return once(has || len(d.Roles) == 0, func() {
				d.HostGroups = append(d.HostGroups, HostGroup{Name: "added",
					Accounts: []AccountMap{{Account: "root", Roles: []string{d.Roles[0].Name}}}})
			})
		}),
		other("empty_host_group_added", func(d *Directory) []func() {
			has := slices.ContainsFunc(d.HostGroups, func(h HostGroup) bool { return h.Name == "empty" })
			return once(has, func() {
				d.HostGroups = append(d.HostGroups, HostGroup{Name: "empty", Accounts: []AccountMap{}})
			})
		}),
		narrow("host_group_removed", func(d *Directory) []func() {
			return where(ptrs(d.HostGroups), every, func(g *HostGroup) {
				name := g.Name
				d.Hosts = slices.DeleteFunc(d.Hosts, func(h Host) bool { return h.HostGroup == name })
				d.HostGroups = slices.DeleteFunc(d.HostGroups, func(g HostGroup) bool { return g.Name == name })
			})
		}),
		gain("account_added", func(d *Directory) []func() {
			if len(d.Roles) == 0 {
				return nil
			}
			return where(ptrs(d.HostGroups), func(h *HostGroup) bool {
				return !slices.ContainsFunc(h.Accounts, func(a AccountMap) bool { return a.Account == "extra" })
			}, func(h *HostGroup) {
				h.Accounts = append(h.Accounts, AccountMap{Account: "extra", Roles: []string{d.Roles[0].Name}})
			})
		}),
		narrow("account_removed", func(d *Directory) []func() {
			var out []func()
			for _, h := range ptrs(d.HostGroups) {
				out = append(out, drop(&h.Accounts)...)
			}
			return out
		}),
		gain("account_role_added", func(d *Directory) []func() { return listAdds(accountRoles(d), roleNames(d)) }),
		narrow("account_role_removed", func(d *Directory) []func() { return listRemoves(accountRoles(d)) }),
		gain("host_added", func(d *Directory) []func() {
			has := slices.ContainsFunc(d.Hosts, func(h Host) bool { return h.Name == "web9" })
			return once(has || len(d.HostGroups) == 0, func() {
				d.Hosts = append(d.Hosts, Host{Name: "web9", HostGroup: d.HostGroups[0].Name, Keys: []string{hostKey},
					Principals: []string{"web9"}, Status: StatusActive})
			})
		}),
		narrow("host_removed", func(d *Directory) []func() { return drop(&d.Hosts) }),
		narrow("host_disabled", func(d *Directory) []func() {
			return where(ptrs(d.Hosts), func(h *Host) bool { return h.Status == StatusActive }, func(h *Host) { h.Status = StatusDisabled })
		}),
		gain("host_enabled", func(d *Directory) []func() {
			return where(ptrs(d.Hosts), func(h *Host) bool { return h.Status == StatusDisabled }, func(h *Host) { h.Status = StatusActive })
		}),
		gain("host_key_added", func(d *Directory) []func() { return listAdds(hostKeys(d), []string{newHostKey}) }),
		narrow("host_key_removed", func(d *Directory) []func() { return listRemoves(hostKeys(d)) }),
		gain("host_principal_added", func(d *Directory) []func() {
			return listAdds(hostPrincipals(d), []string{"added.lab.example"})
		}),
		narrow("host_principal_removed", func(d *Directory) []func() { return listRemoves(hostPrincipals(d)) }),
		gain("host_moved", func(d *Directory) []func() {
			return pairs(ptrs(d.Hosts), ptrs(d.HostGroups), func(h *Host, g *HostGroup) bool { return h.HostGroup != g.Name },
				func(h *Host, g *HostGroup) { h.HostGroup = g.Name })
		}),
		gain("machine_added", func(d *Directory) []func() {
			roles := plainRoles(d)
			has := slices.ContainsFunc(d.Machines, func(m Machine) bool { return m.Name == "bot" })
			return once(has || len(roles) == 0, func() {
				d.Machines = append(d.Machines, Machine{Name: "bot", Key: machineKey, Roles: []string{roles[0]},
					MaxTTLSeconds: 600, Status: StatusActive})
			})
		}),
		narrow("machine_removed", func(d *Directory) []func() { return drop(&d.Machines) }),
		narrow("machine_disabled", func(d *Directory) []func() {
			return where(ptrs(d.Machines), func(m *Machine) bool { return m.Status == StatusActive }, func(m *Machine) { m.Status = StatusDisabled })
		}),
		gain("machine_enabled", func(d *Directory) []func() {
			return where(ptrs(d.Machines), func(m *Machine) bool { return m.Status == StatusDisabled }, func(m *Machine) { m.Status = StatusActive })
		}),
		gain("machine_key_changed", func(d *Directory) []func() {
			return where(ptrs(d.Machines), func(m *Machine) bool { return m.Key != machineKey }, func(m *Machine) { m.Key = machineKey })
		}),
		gain("machine_role_added", func(d *Directory) []func() { return listAdds(machineRoles(d), plainRoles(d)) }),
		gain("machine_role_removed", func(d *Directory) []func() { return removeMachineRole(d, false, every) }),
		narrow("machine_role_removed_own_ttl_lowered", func(d *Directory) []func() { return removeMachineRole(d, true, every) }),
		narrow("machine_role_removed_while_disabled", func(d *Directory) []func() {
			return removeMachineRole(d, false, func(m *Machine) bool { return m.Status == StatusDisabled })
		}),
		gain("machine_ttl_raised", func(d *Directory) []func() {
			return where(ptrs(d.Machines), every, func(m *Machine) { m.MaxTTLSeconds *= 2 })
		}),
		narrow("machine_ttl_lowered", func(d *Directory) []func() {
			return where(ptrs(d.Machines), func(m *Machine) bool { return m.MaxTTLSeconds >= 2*MinMachineTTLSeconds },
				func(m *Machine) { m.MaxTTLSeconds /= 2 })
		}),
		other("installation_id_set", func(d *Directory) []func() {
			return once(d.InstallationID != "", func() { d.InstallationID = testInstallationID })
		}),
		other("installation_id_changed", func(d *Directory) []func() {
			return once(d.InstallationID == "", func() { d.InstallationID = otherInstallationID })
		}),
		other("installation_id_cleared", func(d *Directory) []func() {
			return once(d.InstallationID == "", func() { d.InstallationID = "" })
		}),
		other("version_and_prev_changed", func(d *Directory) []func() {
			return []func(){func() { d.Version++; d.Prev = trust.SHA256Hex(fmt.Append(nil, d.Version)) }}
		}),
	}
}

var soundBaseNames = []string{"built", "directory_v1.json", "directory_hosts_v1.json", "directory_approvals_v1.json"}

// soundBases are classifyBase and the three vectors.
func soundBases(t *testing.T) map[string]*Directory {
	t.Helper()
	out := map[string]*Directory{"built": classifyBase(t)}
	for _, name := range soundBaseNames[1:] {
		data, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // G304: fixed test vector path
		if err != nil {
			t.Fatal(err)
		}
		d, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = d
	}
	return out
}

// everyApplication calls f with each valid directory m makes from a base,
// and fails when there is none.
func everyApplication(t *testing.T, bases map[string]*Directory, m mutation, f func(base, next *Directory)) {
	t.Helper()
	applied := 0
	for _, name := range soundBaseNames {
		base := bases[name]
		for i := range len(m.edits(cloneDirectory(t, base))) {
			next := cloneDirectory(t, base)
			m.apply(next, i)
			if next.Validate() != nil {
				continue
			}
			applied++
			f(base, next)
		}
	}
	if applied == 0 {
		t.Fatalf("%s gives no valid directory from any base", m.name)
	}
}

// TestClassifyMutationSet (04-08): using the mutation set does not change
// what it inserts. Every edit that adds an object is applied, then every edit
// of every mutation to the result, and the first edit must yield what it did
// before. A shared slice would let one sequence spoil the next.
func TestClassifyMutationSet(t *testing.T) {
	base := classifyBase(t)
	all := classifyMutations(t)
	made := func(m mutation, i int) *Directory {
		d := cloneDirectory(t, base)
		m.apply(d, i)
		return d
	}
	text := func(d *Directory) string {
		data, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	type insert struct {
		m    mutation
		i    int
		want string
	}
	var inserts []insert
	var inserting []string
	for _, m := range all {
		for i := range len(m.edits(cloneDirectory(t, base))) {
			if d := made(m, i); objects(d) > objects(base) {
				inserts = append(inserts, insert{m, i, text(d)})
				inserting = append(inserting, m.name)
			}
		}
	}
	wantInserting := []string{"user_added", "credential_added", "group_added", "role_added", "host_group_added",
		"empty_host_group_added", "account_added", "host_added", "machine_added"}
	if got := slices.Compact(inserting); !slices.Equal(got, wantInserting) {
		t.Fatalf("control: mutations that add an object = %q, want %q", got, wantInserting)
	}
	for _, in := range inserts {
		for _, m := range all {
			for j := range len(m.edits(made(in.m, in.i))) {
				m.apply(made(in.m, in.i), j)
				if text(made(in.m, in.i)) != in.want {
					t.Fatalf("%s edit %d yields another directory after %s edit %d was applied to it", in.m.name, in.i, m.name, j)
				}
			}
		}
	}
	for _, in := range inserts {
		if text(made(in.m, in.i)) != in.want {
			t.Errorf("%s edit %d yields another directory after the set was used", in.m.name, in.i)
		}
	}
}

// TestClassifySound (04-08): every single mutation of the set, everywhere it
// applies to the three vectors and classifyBase, is either reported as a
// widening or grants nothing new by the oracle.
func TestClassifySound(t *testing.T) {
	bases := soundBases(t)
	for _, name := range soundBaseNames {
		if w, n := Classify(bases[name], cloneDirectory(t, bases[name])); len(w) != 0 || len(n) != 0 {
			t.Errorf("control %s: Classify of an unchanged directory = %q, %q; want nothing", name, w, n)
		}
	}
	for _, m := range classifyMutations(t) {
		t.Run(m.name, func(t *testing.T) {
			sawGain := false
			everyApplication(t, bases, m, func(base, next *Directory) {
				_, _, gained := unsound(t, base, next)
				sawGain = sawGain || len(gained) > 0
			})
			if m.gains && !sawGain {
				t.Errorf("the oracle saw no new grant from any %s: it cannot check this rule", m.name)
			}
		})
	}
}

// TestClassifyNarrowingOnly (04-08): a mutation that only takes access away
// gives no widening reason and at least one narrowing reason.
func TestClassifyNarrowingOnly(t *testing.T) {
	bases := soundBases(t)
	for _, m := range classifyMutations(t) {
		if !m.narrows {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			everyApplication(t, bases, m, func(base, next *Directory) {
				w, n, gained := unsound(t, base, next)
				if len(w) != 0 || len(n) == 0 || len(gained) != 0 {
					t.Errorf("widening %q, narrowing %q, oracle %q; want only narrowing\nchange: %q", w, n, gained, Diff(base, next))
				}
			})
		})
	}
}

// TestClassifyCompound (04-08): sequences of 2 to 6 mutations, chosen by a
// fixed-seed generator, hold the same property. Half are drawn from the
// mutations that can leave the widening list empty, and the test fails
// unless enough pairs change something and have it empty. Then sequences of
// narrowing mutations alone, which never report a widening and report a
// narrowing whenever they change something.
func TestClassifyCompound(t *testing.T) {
	const sequences, wantQuiet = 6000, 1000
	const narrowingSequences, wantNarrowing = 2000, 1000
	all := classifyMutations(t)
	var quiet, narrowing []mutation
	for _, m := range all {
		if !m.gains || m.name == "machine_role_removed" {
			quiet = append(quiet, m)
		}
		if m.narrows {
			narrowing = append(narrowing, m)
		}
	}
	state := uint64(0x9e3779b97f4a7c15)
	random := func(n int) int { // xorshift64: deterministic, no math/rand
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return int(state % uint64(n)) //nolint:gosec // G115: n is small and positive
	}
	base := classifyBase(t)
	unchanged := mustCanonical(t, base)
	valid, checked := 0, 0
	for i := range sequences {
		pool := all
		if i%2 == 0 {
			pool = quiet
		}
		next := cloneDirectory(t, base)
		for range 2 + random(5) {
			pool[random(len(pool))].apply(next, random(1<<16))
		}
		if next.Validate() != nil {
			continue
		}
		valid++
		w, _, _ := unsound(t, base, next)
		if t.Failed() {
			t.Fatalf("sequence %d", i)
		}
		if len(w) == 0 && string(mustCanonical(t, next)) != string(unchanged) {
			checked++
		}
	}
	t.Logf("%d sequences, %d valid, %d changed with no widening", sequences, valid, checked)
	if checked < wantQuiet {
		t.Fatalf("%d pairs change something and report no widening, want at least %d", checked, wantQuiet)
	}

	narrowed := 0
	for i := range narrowingSequences {
		next := cloneDirectory(t, base)
		for range 2 + random(5) {
			narrowing[random(len(narrowing))].apply(next, random(1<<16))
		}
		if next.Validate() != nil || string(mustCanonical(t, next)) == string(unchanged) {
			continue
		}
		narrowed++
		if w, n, _ := unsound(t, base, next); len(w) != 0 || len(n) == 0 {
			t.Fatalf("narrowing sequence %d: widening %q, narrowing %q; want only narrowing\nchange: %q", i, w, n, Diff(base, next))
		}
		if t.Failed() {
			t.Fatalf("narrowing sequence %d", i)
		}
	}
	t.Logf("%d narrowing sequences, %d valid and changed", narrowingSequences, narrowed)
	if narrowed < wantNarrowing {
		t.Fatalf("%d narrowing sequences checked, want at least %d", narrowed, wantNarrowing)
	}
}

// keyShown is a host or machine key as a reason names it.
func keyShown(t *testing.T, k string) string {
	t.Helper()
	pub, err := trust.ParseKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pub.Type() + " " + ssh.FingerprintSHA256(pub)
}

// TestClassify (04-08) pins both lists, reason texts included, for each
// rule, and for the reverse of the same change.
func TestClassify(t *testing.T) {
	type lists struct{ widening, narrowing []string }
	check := func(t *testing.T, what string, old, next *Directory, want lists) {
		t.Helper()
		w, n := Classify(old, next)
		if !slices.Equal(w, want.widening) {
			t.Errorf("%s: widening = %q, want %q", what, w, want.widening)
		}
		if !slices.Equal(n, want.narrowing) {
			t.Errorf("%s: narrowing = %q, want %q", what, n, want.narrowing)
		}
	}
	widen := func(r ...string) lists { return lists{widening: r} }
	narrows := func(r ...string) lists { return lists{narrowing: r} }
	both := func(r ...string) lists { return lists{widening: r, narrowing: r} }
	neutral := lists{}

	base := classifyBase(t)
	added := credential(t, 0xc0, 0xc1)
	newUser := User{Name: "eve", Status: StatusActive, Credentials: []Credential{added}}
	alice := userNamed(base, "alice")
	credA, credB := idDigest(alice.Credentials[0].ID), idDigest(alice.Credentials[1].ID)
	newKey, backupKey := entryKey(t, 0xe0), base.Machines[0].Key
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256SPKI, err := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	machine := func(d *Directory, name string) *Machine {
		m, ok := d.MachineByName(name)
		if !ok {
			t.Fatalf("no machine %s", name)
		}
		return m
	}
	hostNamed := func(d *Directory, name string) *Host {
		h, ok := d.HostByName(name)
		if !ok {
			t.Fatalf("no host %s", name)
		}
		return h
	}

	for _, tc := range []struct {
		name             string
		before, edit     func(d *Directory) // before changes both sides
		forward, reverse lists
	}{
		{name: "user_added_widens",
			edit:    func(d *Directory) { d.Users = append(d.Users, newUser) },
			forward: widen("user eve: added"), reverse: narrows("user eve: removed")},
		{name: "user_disabled_narrows",
			edit:    func(d *Directory) { userNamed(d, "carol").Status = StatusDisabled },
			forward: narrows("user carol: status active -> disabled"), reverse: widen("user carol: status disabled -> active")},
		{name: "user_enabled_widens",
			edit:    func(d *Directory) { userNamed(d, "dan").Status = StatusActive },
			forward: widen("user dan: status disabled -> active"), reverse: narrows("user dan: status active -> disabled")},
		{name: "credential_added_widens",
			edit:    func(d *Directory) { u := userNamed(d, "bob"); u.Credentials = append(u.Credentials, added) },
			forward: widen("user bob: credential id-sha256=" + idDigest(added.ID) + " added"),
			reverse: narrows("user bob: credential id-sha256=" + idDigest(added.ID) + " removed")},
		{name: "credential_removed_narrows",
			edit:    func(d *Directory) { u := userNamed(d, "alice"); u.Credentials = u.Credentials[:1] },
			forward: narrows("user alice: credential id-sha256=" + credB + " removed"),
			reverse: widen("user alice: credential id-sha256=" + credB + " added")},
		{name: "credential_changed_both",
			edit:    func(d *Directory) { userNamed(d, "alice").Credentials[0].SPKI = added.SPKI },
			forward: both("user alice: credential id-sha256=" + credA + " changed spki"),
			reverse: both("user alice: credential id-sha256=" + credA + " changed spki")},
		{name: "credential_flag_alone_both",
			edit:    func(d *Directory) { userNamed(d, "alice").Credentials[0].BackedUp = true },
			forward: both("user alice: credential id-sha256=" + credA + " changed backed_up"),
			reverse: both("user alice: credential id-sha256=" + credA + " changed backed_up")},
		{name: "credential_fields_named_in_order_both",
			edit: func(d *Directory) {
				c := &userNamed(d, "alice").Credentials[0]
				c.Alg, c.SPKI = webauthn.AlgES256, base64.StdEncoding.EncodeToString(p256SPKI)
				c.BackupEligible, c.BackedUp = true, true
			},
			forward: both("user alice: credential id-sha256=" + credA + " changed alg, spki, backup_eligible, backed_up"),
			reverse: both("user alice: credential id-sha256=" + credA + " changed alg, spki, backup_eligible, backed_up")},
		{name: "group_member_added_widens",
			edit:    func(d *Directory) { d.Groups[0].Members = []string{"alice", "bob", "carol"} },
			forward: widen("group approvers: member alice added"), reverse: narrows("group approvers: member alice removed")},
		{name: "empty_containers_neutral",
			edit: func(d *Directory) {
				d.Groups = append(d.Groups, Group{Name: "nobody", Members: []string{}})
				d.HostGroups = append(d.HostGroups, HostGroup{Name: "none", Accounts: []AccountMap{}})
			},
			forward: neutral, reverse: neutral},
		{name: "role_added_widens",
			edit: func(d *Directory) {
				d.Roles = append(d.Roles, Role{Name: "db", Principals: []string{"role:db"}, MaxTTLSeconds: 600,
					Extensions: []string{}, Users: []string{"alice"}, Groups: []string{}})
			},
			forward: widen("role db: added"), reverse: narrows("role db: removed")},
		{name: "role_principal_added_widens",
			edit:    func(d *Directory) { r := roleNamed(d, "ops"); r.Principals = append(r.Principals, "role:db") },
			forward: widen("role ops: principal role:db added"), reverse: narrows("role ops: principal role:db removed")},
		{name: "role_principal_removed_narrows",
			edit:    func(d *Directory) { roleNamed(d, "deploy").Principals = []string{"role:deploy"} },
			forward: narrows("role deploy: principal role:web removed"), reverse: widen("role deploy: principal role:web added")},
		{name: "role_user_added_widens",
			edit:    func(d *Directory) { roleNamed(d, "ops").Users = []string{"alice", "carol"} },
			forward: widen("role ops: user carol added"), reverse: narrows("role ops: user carol removed")},
		{name: "role_group_added_widens",
			edit:    func(d *Directory) { roleNamed(d, "ops").Groups = []string{"spare"} },
			forward: widen("role ops: group spare added"), reverse: narrows("role ops: group spare removed")},
		{name: "role_ttl_raised_widens",
			edit:    func(d *Directory) { roleNamed(d, "prod").MaxTTLSeconds = 1800 },
			forward: widen("role prod: max_ttl_seconds raised 900 -> 1800"),
			reverse: narrows("role prod: max_ttl_seconds lowered 1800 -> 900")},
		// Machine backup names ops: lowering the role below the machine's own
		// 1800 shortens its certificates, and raising it again lengthens them.
		{name: "role_ttl_lowered_narrows_only",
			edit:    func(d *Directory) { roleNamed(d, "ops").MaxTTLSeconds = 900 },
			forward: narrows("role ops: max_ttl_seconds lowered 3600 -> 900"),
			reverse: widen("machine backup: resulting max TTL raised 900 -> 1800", "role ops: max_ttl_seconds raised 900 -> 3600")},
		// The space is there to show that free text is quoted in a reason.
		{name: "role_extension_added_widens",
			edit:    func(d *Directory) { roleNamed(d, "deploy").Extensions = []string{"permit pty"} },
			forward: widen(`role deploy: extension "permit pty" added`), reverse: narrows(`role deploy: extension "permit pty" removed`)},
		{name: "approvals_lowered_widens",
			edit:    func(d *Directory) { roleNamed(d, "prod").Approvals = 1 },
			forward: widen("role prod: approvals lowered 2 -> 1"), reverse: narrows("role prod: approvals raised 1 -> 2")},
		{name: "approvals_raised_narrows",
			edit:    func(d *Directory) { roleNamed(d, "prod").Approvals = 3 },
			forward: narrows("role prod: approvals raised 2 -> 3"), reverse: widen("role prod: approvals lowered 3 -> 2")},
		{name: "approvals_set_narrows_only",
			edit:    func(d *Directory) { r := roleNamed(d, "view"); r.Approvals, r.Approvers = 1, "approvers" },
			forward: narrows("role view: approvals raised 0 -> 1"), reverse: widen("role view: approvals lowered 1 -> 0")},
		{name: "approvals_cleared_widens_only",
			edit:    func(d *Directory) { r := roleNamed(d, "prod"); r.Approvals, r.Approvers = 0, "" },
			forward: widen("role prod: approvals lowered 2 -> 0"), reverse: narrows("role prod: approvals raised 0 -> 2")},
		{name: "approvers_changed_widens",
			edit:    func(d *Directory) { roleNamed(d, "prod").Approvers = "spare" },
			forward: widen("role prod: approvers changed approvers -> spare"),
			reverse: widen("role prod: approvers changed spare -> approvers")},
		{name: "account_added_widens",
			edit: func(d *Directory) {
				d.HostGroups[1].Accounts = append(d.HostGroups[1].Accounts, AccountMap{Account: "zz", Roles: []string{}})
			},
			forward: widen("host_group web account zz: added"), reverse: narrows("host_group web account zz: removed")},
		{name: "account_role_added_widens",
			edit:    func(d *Directory) { d.HostGroups[1].Accounts[0].Roles = []string{"deploy", "ops"} },
			forward: widen("host_group web account www: role ops added"),
			reverse: narrows("host_group web account www: role ops removed")},
		{name: "host_added_widens",
			edit: func(d *Directory) {
				d.Hosts = append(d.Hosts, Host{Name: "web3", HostGroup: "web", Keys: []string{newKey}, Principals: []string{"web3"}, Status: StatusActive})
			},
			forward: widen("host web3: added"), reverse: narrows("host web3: removed")},
		{name: "host_enabled_widens",
			edit:    func(d *Directory) { hostNamed(d, "old1").Status = StatusActive },
			forward: widen("host old1: status disabled -> active"), reverse: narrows("host old1: status active -> disabled")},
		{name: "host_key_added_widens",
			edit:    func(d *Directory) { h := hostNamed(d, "web2"); h.Keys = append(h.Keys, newKey) },
			forward: widen("host web2: key " + keyShown(t, newKey) + " added"),
			reverse: narrows("host web2: key " + keyShown(t, newKey) + " removed")},
		{name: "host_principal_added_widens",
			edit:    func(d *Directory) { hostNamed(d, "web2").Principals = []string{"web2", "www.lab.example"} },
			forward: widen("host web2: principal www.lab.example added"),
			reverse: narrows("host web2: principal www.lab.example removed")},
		{name: "host_group_move_both",
			edit:    func(d *Directory) { hostNamed(d, "web2").HostGroup = "lab" },
			forward: both("host web2: host_group web -> lab"), reverse: both("host web2: host_group lab -> web")},
		{name: "machine_added_widens",
			edit: func(d *Directory) {
				d.Machines = append(d.Machines, Machine{Name: "bot", Key: newKey, Roles: []string{"ops"}, MaxTTLSeconds: 600, Status: StatusActive})
			},
			forward: widen("machine bot: added"), reverse: narrows("machine bot: removed")},
		{name: "machine_enabled_widens",
			edit:    func(d *Directory) { machine(d, "idle").Status = StatusActive },
			forward: widen("machine idle: status disabled -> active"), reverse: narrows("machine idle: status active -> disabled")},
		{name: "machine_key_changed_both",
			edit:    func(d *Directory) { machine(d, "backup").Key = newKey },
			forward: both("machine backup: key changed " + keyShown(t, backupKey) + " -> " + keyShown(t, newKey)),
			reverse: both("machine backup: key changed " + keyShown(t, newKey) + " -> " + keyShown(t, backupKey))},
		{name: "machine_ttl_raised_widens",
			edit: func(d *Directory) { machine(d, "backup").MaxTTLSeconds = 2400 },
			forward: widen("machine backup: max_ttl_seconds raised 1800 -> 2400",
				"machine backup: resulting max TTL raised 1800 -> 2400"),
			reverse: narrows("machine backup: max_ttl_seconds lowered 2400 -> 1800")},
		// The machine's own TTL is above the role's: raising it changes no
		// certificate, and it is still reported.
		{name: "machine_ttl_raised_above_role_widens",
			before:  func(d *Directory) { machine(d, "backup").MaxTTLSeconds = 7200 },
			edit:    func(d *Directory) { machine(d, "backup").MaxTTLSeconds = 9000 },
			forward: widen("machine backup: max_ttl_seconds raised 7200 -> 9000"),
			reverse: narrows("machine backup: max_ttl_seconds lowered 9000 -> 7200")},
		{name: "machine_role_removed_narrows",
			edit:    func(d *Directory) { machine(d, "ci").Roles = []string{"short"} },
			forward: narrows("machine ci: role deploy removed"), reverse: widen("machine ci: role deploy added")},
		{name: "machine_role_removed_raises_ttl_both",
			edit: func(d *Directory) { machine(d, "ci").Roles = []string{"deploy"} },
			forward: lists{widening: []string{"machine ci: resulting max TTL raised 60 -> 3600"},
				narrowing: []string{"machine ci: role short removed"}},
			reverse: widen("machine ci: role short added")},
		{name: "machine_role_removed_own_ttl_lowered_narrows_only",
			edit: func(d *Directory) {
				m := machine(d, "ci")
				m.Roles, m.MaxTTLSeconds = []string{"deploy"}, 60
			},
			forward: narrows("machine ci: max_ttl_seconds lowered 3600 -> 60", "machine ci: role short removed"),
			reverse: widen("machine ci: max_ttl_seconds raised 60 -> 3600", "machine ci: role short added")},
		{name: "machine_role_removed_while_disabled_narrows_only",
			edit:    func(d *Directory) { machine(d, "idle").Roles = []string{"deploy"} },
			forward: narrows("machine idle: role short removed"), reverse: widen("machine idle: role short added")},
		// A machine disabled in the same change gets no certificate, so its
		// longer TTL is no widening.
		{name: "machine_disabled_and_role_removed_narrows_only",
			edit: func(d *Directory) {
				m := machine(d, "ci")
				m.Roles, m.Status = []string{"deploy"}, StatusDisabled
			},
			forward: narrows("machine ci: role short removed", "machine ci: status active -> disabled"),
			reverse: widen("machine ci: role short added", "machine ci: status disabled -> active")},
		// The other two ways a short role can leave a machine: the role is
		// deleted, or it starts to take approvals, which no machine can get.
		{name: "machine_role_deleted_raises_ttl_both",
			edit: func(d *Directory) { removeRole(d, "short", false) },
			forward: lists{widening: []string{"machine ci: resulting max TTL raised 60 -> 3600"},
				narrowing: []string{"machine ci: role short removed", "machine idle: role short removed", "role short: removed"}},
			reverse: widen("machine ci: role short added", "machine idle: role short added", "role short: added")},
		{name: "approvals_set_off_machine_raises_ttl_both",
			edit: func(d *Directory) {
				machine(d, "ci").Roles, machine(d, "idle").Roles = []string{"deploy"}, []string{"deploy"}
				r := roleNamed(d, "short")
				r.Approvals, r.Approvers = 1, "approvers"
			},
			forward: lists{widening: []string{"machine ci: resulting max TTL raised 60 -> 3600"},
				narrowing: []string{"machine ci: role short removed", "machine idle: role short removed", "role short: approvals raised 0 -> 1"}},
			reverse: widen("machine ci: role short added", "machine idle: role short added", "role short: approvals lowered 1 -> 0")},
		{name: "installation_id_changed_widens",
			edit:    func(d *Directory) { d.InstallationID = otherInstallationID },
			forward: widen("installation_id: changed " + testInstallationID + " -> " + otherInstallationID),
			reverse: widen("installation_id: changed " + otherInstallationID + " -> " + testInstallationID)},
		{name: "installation_id_set_neutral",
			before:  func(d *Directory) { d.InstallationID = "" },
			edit:    func(d *Directory) { d.InstallationID = testInstallationID },
			forward: neutral, reverse: widen("installation_id: cleared " + testInstallationID)},
		{name: "version_prev_neutral",
			edit:    func(d *Directory) { d.Version, d.Prev = 2, trust.SHA256Hex([]byte("v1")) },
			forward: neutral, reverse: neutral},
		{name: "identical_neutral", edit: func(*Directory) {}, forward: neutral, reverse: neutral},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := cloneDirectory(t, base)
			if tc.before != nil {
				tc.before(old)
			}
			next := cloneDirectory(t, old)
			tc.edit(next)
			next.Sort()
			for _, d := range []*Directory{old, next} {
				if err := d.Validate(); err != nil {
					t.Fatalf("control: %v", err)
				}
			}
			before := [2]string{string(mustCanonical(t, old)), string(mustCanonical(t, next))}
			check(t, "forward", old, next, tc.forward)
			check(t, "reverse", next, old, tc.reverse)
			if after := [2]string{string(mustCanonical(t, old)), string(mustCanonical(t, next))}; after != before {
				t.Errorf("Classify changed a directory it was given")
			}
		})
	}

	t.Run("genesis_all_widens", func(t *testing.T) {
		everything := []string{
			"group approvers: member bob", "group approvers: member carol", "group ops-team: member alice",
			"group ops-team: member bob", "group spare: member carol",
			"host old1:", "host web1:", "host web2:",
			"host_group lab account deploy:", "host_group lab account shell:", "host_group web account www:",
			"machine backup:", "machine ci:", "machine idle:",
			"role deploy:", "role ops:", "role prod:", "role short:", "role view:",
			"user alice:", "user bob:", "user carol:", "user dan:",
		}
		all := func(verb string) []string {
			out := make([]string, len(everything))
			for i, what := range everything {
				out[i] = what + " " + verb
			}
			return out
		}
		check(t, "genesis", nil, base, widen(all("added")...))
		empty := &Directory{Version: 2, Prev: trust.SHA256Hex([]byte("v1")), InstallationID: testInstallationID}
		empty.Sort()
		check(t, "everything removed", base, empty, narrows(all("removed")...))
	})
}

// classifyRules is every field of every directory type, its JSON name, the
// rule Classify has for it and a change of that field with the lists it
// must fill.
var classifyRules = map[reflect.Type][]struct {
	field, json, rule string
	widens, narrows   bool
	change            func(d *Directory)
}{
	reflect.TypeFor[Directory](): {
		{"Version", "version", "ignored", false, false, func(d *Directory) { d.Version++ }},
		{"Prev", "prev", "ignored", false, false, func(d *Directory) { d.Prev = trust.SHA256Hex([]byte("x")) }},
		{"Users", "users", "matched by name", true, false, func(d *Directory) { d.Users = append(d.Users, User{Name: "zed"}) }},
		{"Groups", "groups", "members compared by group name", true, false, func(d *Directory) {
			d.Groups = append(d.Groups, Group{Name: "zed", Members: []string{"alice"}})
		}},
		{"Roles", "roles", "matched by name", true, false, func(d *Directory) { d.Roles = append(d.Roles, Role{Name: "zed"}) }},
		{"HostGroups", "host_groups", "accounts compared by host group name", true, false, func(d *Directory) {
			d.HostGroups = append(d.HostGroups, HostGroup{Name: "zed", Accounts: []AccountMap{{Account: "root"}}})
		}},
		{"InstallationID", "installation_id", "a change of a set ID widens", true, false, func(d *Directory) { d.InstallationID = otherInstallationID }},
		{"Hosts", "hosts", "matched by name", true, false, func(d *Directory) { d.Hosts = append(d.Hosts, Host{Name: "zed"}) }},
		{"Machines", "machines", "matched by name", true, false, func(d *Directory) { d.Machines = append(d.Machines, Machine{Name: "zed"}) }},
	},
	reflect.TypeFor[User](): {
		{"Name", "name", "match key: a rename removes and adds", true, true, func(d *Directory) { d.Users[0].Name = "zed" }},
		{"Status", "status", "enabling widens", false, true, func(d *Directory) { d.Users[0].Status = StatusDisabled }},
		{"Credentials", "credentials", "matched by ID", true, false, func(d *Directory) {
			d.Users[0].Credentials = append(d.Users[0].Credentials, Credential{ID: "zed"})
		}},
	},
	reflect.TypeFor[Credential](): {
		{"ID", "id", "match key: a change removes and adds", true, true, func(d *Directory) { d.Users[0].Credentials[0].ID = "zed" }},
		{"Alg", "alg", "a change is both", true, true, func(d *Directory) { d.Users[0].Credentials[0].Alg = -7 }},
		{"SPKI", "spki", "a change is both", true, true, func(d *Directory) { d.Users[0].Credentials[0].SPKI = "zed" }},
		{"BackupEligible", "backup_eligible", "a change is both", true, true, func(d *Directory) { d.Users[0].Credentials[0].BackupEligible = true }},
		{"BackedUp", "backed_up", "a change is both", true, true, func(d *Directory) { d.Users[0].Credentials[0].BackedUp = true }},
	},
	reflect.TypeFor[Group](): {
		{"Name", "name", "match key: a rename removes and adds members", true, true, func(d *Directory) { d.Groups[0].Name = "zed" }},
		{"Members", "members", "a new member widens", false, true, func(d *Directory) { d.Groups[0].Members = d.Groups[0].Members[1:] }},
	},
	reflect.TypeFor[Role](): {
		{"Name", "name", "match key: a rename removes and adds", true, true, func(d *Directory) { d.Roles[0].Name = "zed" }},
		{"Principals", "principals", "a new one widens", true, false, func(d *Directory) { d.Roles[0].Principals = append(d.Roles[0].Principals, "zed") }},
		{"MaxTTLSeconds", "max_ttl_seconds", "raising widens", true, false, func(d *Directory) { d.Roles[0].MaxTTLSeconds++ }},
		{"Extensions", "extensions", "a new one widens", true, false, func(d *Directory) { d.Roles[0].Extensions = []string{"zed"} }},
		{"Users", "users", "a new one widens", true, false, func(d *Directory) { d.Roles[0].Users = append(d.Roles[0].Users, "zed") }},
		{"Groups", "groups", "a new one widens", true, false, func(d *Directory) { d.Roles[0].Groups = append(d.Roles[0].Groups, "zed") }},
		{"Approvals", "approvals", "lowering widens", true, false, func(d *Directory) { roleNamed(d, "prod").Approvals = 1 }},
		{"Approvers", "approvers", "another group widens while both need approvals", true, false, func(d *Directory) { roleNamed(d, "prod").Approvers = "zed" }},
	},
	reflect.TypeFor[HostGroup](): {
		{"Name", "name", "match key: a rename removes and adds accounts", true, true, func(d *Directory) { d.HostGroups[0].Name = "zed" }},
		{"Accounts", "accounts", "matched by account", true, false, func(d *Directory) {
			d.HostGroups[0].Accounts = append(d.HostGroups[0].Accounts, AccountMap{Account: "zed"})
		}},
	},
	reflect.TypeFor[AccountMap](): {
		{"Account", "account", "match key: a rename removes and adds", true, true, func(d *Directory) { d.HostGroups[0].Accounts[0].Account = "zed" }},
		{"Roles", "roles", "a new one widens", true, false, func(d *Directory) {
			d.HostGroups[0].Accounts[0].Roles = append(d.HostGroups[0].Accounts[0].Roles, "zed")
		}},
	},
	reflect.TypeFor[Host](): {
		{"Name", "name", "match key: a rename removes and adds", true, true, func(d *Directory) { d.Hosts[0].Name = "zed" }},
		{"HostGroup", "host_group", "a move is both", true, true, func(d *Directory) { d.Hosts[0].HostGroup = "web" }},
		{"Keys", "keys", "a new one widens", true, false, func(d *Directory) { d.Hosts[0].Keys = append(d.Hosts[0].Keys, "zed") }},
		{"Principals", "principals", "a new one widens", true, false, func(d *Directory) { d.Hosts[0].Principals = append(d.Hosts[0].Principals, "zed") }},
		{"Status", "status", "enabling widens", false, true, func(d *Directory) { d.Hosts[1].Status = StatusDisabled }},
	},
	reflect.TypeFor[Machine](): {
		{"Name", "name", "match key: a rename removes and adds", true, true, func(d *Directory) { d.Machines[0].Name = "zed" }},
		{"Key", "key", "a change is both", true, true, func(d *Directory) { d.Machines[0].Key = "zed" }},
		{"Roles", "roles", "a new one widens", true, false, func(d *Directory) { d.Machines[0].Roles = append(d.Machines[0].Roles, "view") }},
		{"MaxTTLSeconds", "max_ttl_seconds", "raising widens", true, false, func(d *Directory) { d.Machines[0].MaxTTLSeconds++ }},
		{"Status", "status", "enabling widens", false, true, func(d *Directory) { d.Machines[0].Status = StatusDisabled }},
	},
}

// walkDirectoryTypes calls visit for every struct type reachable from t,
// once.
func walkDirectoryTypes(t reflect.Type, seen map[reflect.Type]bool, visit func(reflect.Type)) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		walkDirectoryTypes(t.Elem(), seen, visit)
	case reflect.Map:
		walkDirectoryTypes(t.Key(), seen, visit)
		walkDirectoryTypes(t.Elem(), seen, visit)
	case reflect.Struct:
		if seen[t] {
			return
		}
		seen[t] = true
		visit(t)
		for i := range t.NumField() {
			walkDirectoryTypes(t.Field(i).Type, seen, visit)
		}
	}
}

// TestClassifyFieldCoverage (04-08): every field of every directory type has
// a rule in classifyRules, under its JSON name, and changing it fills the
// lists the rule says. A field added without a rule fails here.
func TestClassifyFieldCoverage(t *testing.T) {
	base := classifyBase(t)
	seen := map[reflect.Type]bool{}
	walkDirectoryTypes(reflect.TypeFor[Directory](), seen, func(typ reflect.Type) {
		t.Run(typ.Name(), func(t *testing.T) {
			var got, want []string
			for i := range typ.NumField() {
				f := typ.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				got = append(got, f.Name+" "+name)
			}
			for _, r := range classifyRules[typ] {
				want = append(want, r.field+" "+r.json)
				next := cloneDirectory(t, base)
				r.change(next)
				w, n := Classify(base, next)
				if (len(w) > 0) != r.widens || (len(n) > 0) != r.narrows {
					t.Errorf("%s (%s): widening %q, narrowing %q; want widening %t, narrowing %t", r.field, r.rule, w, n, r.widens, r.narrows)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("fields of %s = %q, classifyRules has %q", typ.Name(), got, want)
			}
		})
	})
	for typ := range classifyRules {
		if !seen[typ] {
			t.Errorf("classifyRules has %s, which no directory holds", typ)
		}
	}
}
