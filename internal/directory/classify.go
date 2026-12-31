package directory

import (
	"fmt"
	"slices"
	"strings"
)

// Classify compares two versions of a directory and lists, with a reason
// each, how next widens access over old and how it narrows it (04-08). Both
// lists are sorted; a nil old means genesis. It reads only the two
// documents, writes neither, and expects what Validate guarantees of them.
//
// A widening is anything that can grant something new: a user added or
// enabled, a credential, group member, role, role principal, user, group or
// extension added, a role's TTL raised or approvals lowered, another
// approver group while both versions require approvals, a host group account
// or its role added, a host added or enabled, a host key or principal added,
// a machine added or enabled, a machine role added, a machine's TTL raised,
// and an installation ID changed or cleared. The reverse is a narrowing,
// except for the approver group and the installation ID, which are only ever
// a widening. A credential changed under its ID, a machine key changed and a
// host moved to another host group are both. A machine gets all its roles at
// once, for the smallest of its own TTL and theirs, so a machine active in
// both versions whose resulting TTL is higher is a widening of its own,
// whatever raised it: removing a short role can do that. The version, prev
// and a first installation ID are neither.
//
// The verdict is about what the two documents grant. It says nothing about
// state the signer or a host keeps from earlier versions, nor about access
// the signer or a host was holding back, which a change reported as a
// narrowing, or as neither, can let through: a grant an earlier version
// already states, or one no version states, as with the break-glass block,
// whose key comes from the trust bundle.
func Classify(old, next *Directory) (widening, narrowing []string) {
	if old == nil {
		old = &Directory{}
	}
	c := &classification{}
	c.installation(old.InstallationID, next.InstallationID)
	c.users(old.Users, next.Users)
	c.groups(old.Groups, next.Groups)
	c.roles(old.Roles, next.Roles)
	c.hostGroups(old.HostGroups, next.HostGroups)
	c.hosts(old.Hosts, next.Hosts)
	c.machines(old, next)
	slices.Sort(c.widening)
	slices.Sort(c.narrowing)
	return c.widening, c.narrowing
}

// classification collects the reasons of one Classify.
type classification struct{ widening, narrowing []string }

func (c *classification) widen(reason string)  { c.widening = append(c.widening, reason) }
func (c *classification) narrow(reason string) { c.narrowing = append(c.narrowing, reason) }

func (c *classification) both(reason string) {
	c.widen(reason)
	c.narrow(reason)
}

// set compares two lists of values: one only next holds is a widening, one
// only old holds a narrowing. show is how a reason names a value.
func (c *classification) set(what string, old, next []string, show func(string) string) {
	was, is := setOf(old), setOf(next)
	for _, v := range next {
		if !was[v] {
			c.widen(what + " " + show(v) + " added")
		}
	}
	for _, v := range old {
		if !is[v] {
			c.narrow(what + " " + show(v) + " removed")
		}
	}
}

func setOf(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, v := range list {
		set[v] = true
	}
	return set
}

func asIs(s string) string { return s }

// limit compares a limit: raised is a widening, lowered a narrowing.
func (c *classification) limit(what string, old, next uint64) {
	switch {
	case next > old:
		c.widen(fmt.Sprintf("%s raised %d -> %d", what, old, next))
	case next < old:
		c.narrow(fmt.Sprintf("%s lowered %d -> %d", what, old, next))
	}
}

// status compares the status of a user, host or machine.
func (c *classification) status(what, old, next string) {
	if old == next {
		return
	}
	reason := what + " status " + old + " -> " + next
	if next == StatusActive {
		c.widen(reason)
	} else {
		c.narrow(reason)
	}
}

// eachEntry matches two lists of objects by key: one only next holds is a
// widening, one only old holds a narrowing, and changed compares the two
// versions of one both hold. label is how a reason names the object.
func eachEntry[T any](c *classification, old, next []T, key func(T) string, label func(string) string, changed func(what string, o, n T)) {
	was, is := byName(old, key), byName(next, key)
	for _, k := range unionNames(was, is) {
		o, inOld := was[k]
		n, inNext := is[k]
		switch {
		case !inOld:
			c.widen(label(k) + " added")
		case !inNext:
			c.narrow(label(k) + " removed")
		default:
			changed(label(k), o, n)
		}
	}
}

// named labels an object of kind by its name.
func named(kind string) func(string) string {
	return func(name string) string { return kind + " " + name + ":" }
}

// installation: a first ID is neither; a set one that is changed or cleared
// binds the directory to something else.
func (c *classification) installation(old, next string) {
	switch {
	case old == "" || old == next:
	case next == "":
		c.widen("installation_id: cleared " + old)
	default:
		c.widen("installation_id: changed " + old + " -> " + next)
	}
}

func (c *classification) users(old, next []User) {
	eachEntry(c, old, next, func(u User) string { return u.Name }, named("user"), func(what string, o, n User) {
		c.status(what, o.Status, n.Status)
		label := func(id string) string { return what + " credential id-sha256=" + credentialIDDigest(id) }
		eachEntry(c, o.Credentials, n.Credentials, func(cr Credential) string { return cr.ID }, label, func(what string, o, n Credential) {
			if o != n {
				c.both(what + " changed " + changedCredentialFields(o, n))
			}
		})
	})
}

// changedCredentialFields names, in the order of Credential, the fields in
// which two credentials of one ID differ.
func changedCredentialFields(o, n Credential) string {
	var names []string
	for _, f := range []struct {
		name    string
		differs bool
	}{
		{"alg", o.Alg != n.Alg},
		{"spki", o.SPKI != n.SPKI},
		{"backup_eligible", o.BackupEligible != n.BackupEligible},
		{"backed_up", o.BackedUp != n.BackedUp},
	} {
		if f.differs {
			names = append(names, f.name)
		}
	}
	return strings.Join(names, ", ")
}

// groups compares members by group name: a group itself grants nothing, so
// one without members is neither added nor removed.
func (c *classification) groups(old, next []Group) {
	name := func(g Group) string { return g.Name }
	was, is := byName(old, name), byName(next, name)
	for _, g := range unionNames(was, is) {
		c.set("group "+g+": member", was[g].Members, is[g].Members, asIs)
	}
}

func (c *classification) roles(old, next []Role) {
	eachEntry(c, old, next, func(r Role) string { return r.Name }, named("role"), func(what string, o, n Role) {
		c.set(what+" principal", o.Principals, n.Principals, asIs)
		c.set(what+" extension", o.Extensions, n.Extensions, displayText)
		c.set(what+" user", o.Users, n.Users, asIs)
		c.set(what+" group", o.Groups, n.Groups, asIs)
		c.limit(what+" max_ttl_seconds", o.MaxTTLSeconds, n.MaxTTLSeconds)
		switch {
		case n.Approvals < o.Approvals:
			c.widen(fmt.Sprintf("%s approvals lowered %d -> %d", what, o.Approvals, n.Approvals))
		case n.Approvals > o.Approvals:
			c.narrow(fmt.Sprintf("%s approvals raised %d -> %d", what, o.Approvals, n.Approvals))
		}
		// With approvals on one side only, the line above says it all.
		if o.Approvals > 0 && n.Approvals > 0 && o.Approvers != n.Approvers {
			c.widen(what + " approvers changed " + o.Approvers + " -> " + n.Approvers)
		}
	})
}

// hostGroups compares accounts by host group and account name: like a group,
// a host group without accounts grants nothing.
func (c *classification) hostGroups(old, next []HostGroup) {
	name := func(h HostGroup) string { return h.Name }
	was, is := byName(old, name), byName(next, name)
	for _, h := range unionNames(was, is) {
		label := named("host_group " + h + " account")
		eachEntry(c, was[h].Accounts, is[h].Accounts, func(a AccountMap) string { return a.Account }, label, func(what string, o, n AccountMap) {
			c.set(what+" role", o.Roles, n.Roles, asIs)
		})
	}
}

func (c *classification) hosts(old, next []Host) {
	eachEntry(c, old, next, func(h Host) string { return h.Name }, named("host"), func(what string, o, n Host) {
		c.status(what, o.Status, n.Status)
		if o.HostGroup != n.HostGroup {
			c.both(what + " host_group " + o.HostGroup + " -> " + n.HostGroup)
		}
		c.set(what+" key", o.Keys, n.Keys, keyText)
		c.set(what+" principal", o.Principals, n.Principals, asIs)
	})
}

func (c *classification) machines(old, next *Directory) {
	oldTTL, nextTTL := roleTTLs(old.Roles), roleTTLs(next.Roles)
	eachEntry(c, old.Machines, next.Machines, func(m Machine) string { return m.Name }, named("machine"), func(what string, o, n Machine) {
		c.status(what, o.Status, n.Status)
		if o.Key != n.Key {
			c.both(what + " key changed " + keyText(o.Key) + " -> " + keyText(n.Key))
		}
		c.set(what+" role", o.Roles, n.Roles, asIs)
		c.limit(what+" max_ttl_seconds", o.MaxTTLSeconds, n.MaxTTLSeconds)
		before, after := resultingTTL(o, oldTTL), resultingTTL(n, nextTTL)
		if o.Status == StatusActive && n.Status == StatusActive && after > before {
			c.widen(fmt.Sprintf("%s resulting max TTL raised %d -> %d", what, before, after))
		}
	})
}

func roleTTLs(roles []Role) map[string]uint64 {
	out := make(map[string]uint64, len(roles))
	for _, r := range roles {
		out[r.Name] = r.MaxTTLSeconds
	}
	return out
}

// resultingTTL is the TTL a certificate of m gets: the smallest of m's own
// and of its roles'. Classify computes it itself and does not ask
// MachineGrant, against which it is tested.
func resultingTTL(m Machine, roles map[string]uint64) uint64 {
	ttl := m.MaxTTLSeconds
	for _, name := range m.Roles {
		if t, ok := roles[name]; ok {
			ttl = min(ttl, t)
		}
	}
	return ttl
}
