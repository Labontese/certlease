package signer

import (
	"slices"
	"testing"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// approvalDirectory is loginDirectory version 1 plus role prod (role:prod,
// 3600 s), which alice holds and which needs one approval from group
// approvers = [carol].
func approvalDirectory(pk *passkeys) *directory.Directory {
	d := loginDirectory(pk, 1, trust.GenesisPrev)
	d.Groups = append(d.Groups, directory.Group{Name: "approvers", Members: []string{"carol"}})
	d.Roles = append(d.Roles, directory.Role{Name: "prod", Principals: []string{"role:prod"}, MaxTTLSeconds: 3600,
		Users: []string{"alice"}, Approvals: 1, Approvers: "approvers"})
	d.Sort()
	return d
}

// TestApprovalRoleLogin (T4-A14, 04-08): a directory with a role that needs
// approvals installs at the signer, and no plain login reaches that role:
// asked for, it is refused role_not_granted; not asked for, it is left out;
// and the audit export of both verifies.
func TestApprovalRoleLogin(t *testing.T) {
	pk := newPasskeys(t)
	fx := NewFixture(t, 1, 1)
	e := newLoginEnv(t, pk, fx, true, false)
	doc, sigs := signDirectory(t, approvalDirectory(pk), fx.Admins[:fx.Quorum]...)
	e.installDirectory(t, doc, sigs)

	t.Run("plain_login_explicit_approval_role_refused", func(t *testing.T) {
		// Each request is complete and approved by alice's passkey: the
		// approval the role needs is the only thing it lacks.
		for _, tc := range []struct{ roles, principals []string }{
			{[]string{"prod"}, []string{"role:prod"}},
			{[]string{"ops", "prod"}, []string{"role:ops", "role:ops-ro", "role:prod"}},
		} {
			req := e.loginReq(t, "alice")
			req.Roles, req.Principals = tc.roles, tc.principals
			e.refuseLogin(t, approve(t, pk.eddsa, req, nil), "role_not_granted")
		}
	})
	implicit := func(t *testing.T) {
		t.Helper()
		// No roles asked: loginReq asks for role ops' principals.
		c := e.mustLogin(t, approve(t, pk.eddsa, e.loginReq(t, "alice"), nil))
		if !slices.Equal(c.ValidPrincipals, loginPrincipals) {
			t.Fatalf("principals %q, want %q", c.ValidPrincipals, loginPrincipals)
		}
		kid, err := cert.ParseKeyID(c.KeyId)
		if err != nil || !slices.Equal(kid.Roles, []string{"ops"}) {
			t.Fatalf("key ID %q: roles %q, %v; want ops alone", c.KeyId, kid.Roles, err)
		}
	}
	t.Run("implicit_login_omits_approval_role", implicit)
	t.Run("audit_export_verifies", func(t *testing.T) {
		implicit(t)
		if rep := e.verifyExport(); rep.Counts[tlog.KindLoginIssue] < 1 {
			t.Fatalf("the export verifies %d login entries, want the implicit login", rep.Counts[tlog.KindLoginIssue])
		}
	})
}

// TestRoleApprovalsFitEvidence (04-08): the largest number of approvals a
// role may require, plus the requester's own assertion, fits the evidence
// of one request.
func TestRoleApprovalsFitEvidence(t *testing.T) {
	if need := 1 + directory.MaxRoleApprovals; need > wire.MaxEvidence {
		t.Fatalf("a request needs %d assertions at directory.MaxRoleApprovals = %d, wire.MaxEvidence is %d",
			need, directory.MaxRoleApprovals, wire.MaxEvidence)
	}
}
