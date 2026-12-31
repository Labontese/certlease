package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/audit"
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

// ignoringSigner is a signer with approvalDirectory installed whose copy in
// memory then has no approvals, as a signer that ignored them would act. The
// installed document and the log keep them.
func ignoringSigner(t *testing.T, pk *passkeys) *logEnv {
	t.Helper()
	fx := NewFixture(t, 1, 1)
	e := newLoginEnv(t, pk, fx, true, false)
	doc, sigs := signDirectory(t, approvalDirectory(pk), fx.Admins[:fx.Quorum]...)
	e.installDirectory(t, doc, sigs)
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	i := slices.IndexFunc(e.s.directory.Roles, func(r directory.Role) bool { return r.Name == "prod" })
	if i < 0 || e.s.directory.Roles[i].Approvals != 1 {
		t.Fatalf("the installed directory has no role prod that needs an approval: %+v", e.s.directory.Roles)
	}
	e.s.directory.Roles[i].Approvals = 0
	return e
}

// refusedEntry is what audit verify says about e's export, which it must
// refuse at the login_issue entry leaf.
func refusedEntry(t *testing.T, e *logEnv, leaf uint64) error {
	t.Helper()
	var buf bytes.Buffer
	if _, err := audit.Export(context.Background(), &buf, e.db); err != nil {
		t.Fatal(err)
	}
	_, err := audit.Verify(&buf, audit.Options{Pins: []string{e.fx.RootPin()}, Threshold: 1})
	if at := fmt.Sprintf("audit: entry %d (%s): ", leaf, tlog.KindLoginIssue); err == nil || !strings.HasPrefix(err.Error(), at) {
		t.Fatalf("audit.Verify = %v, want a refusal starting %q", err, at)
	}
	return err
}

// TestApprovalRoleLogin (T4-A14, 04-08): a directory with a role that needs
// approvals installs at the signer, and no plain login reaches that role:
// asked for, it is refused role_not_granted; not asked for, it is left out;
// the audit export of both verifies; and audit verify refuses what a signer
// that ignored approvals would have logged.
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
	// Each login has a log of its own: verify stops at the first entry it
	// refuses.
	t.Run("audit_refuses_explicit_login_to_approval_role", func(t *testing.T) {
		e := ignoringSigner(t, pk)
		req := e.loginReq(t, "alice")
		req.Roles, req.Principals = []string{"prod"}, []string{"role:prod"}
		resp, err := e.s.LoginIssue(context.Background(), Peer{UID: 1000}, approve(t, pk.eddsa, req, nil))
		if err != nil {
			t.Fatalf("control: the signer without approvals refused: %v", err)
		}
		if err := refusedEntry(t, e, resp.LeafIndex); !errors.Is(err, directory.ErrApprovalRequired) {
			t.Fatalf("audit.Verify = %v, want ErrApprovalRequired", err)
		}
	})
	t.Run("audit_refuses_implicit_login_with_approval_role", func(t *testing.T) {
		e := ignoringSigner(t, pk)
		req := e.loginReq(t, "alice")
		req.Principals = []string{"role:ops", "role:ops-ro", "role:prod"}
		resp, err := e.s.LoginIssue(context.Background(), Peer{UID: 1000}, approve(t, pk.eddsa, req, nil))
		if err != nil {
			t.Fatalf("control: the signer without approvals refused: %v", err)
		}
		// Audit grants ops alone, so the logged principals are too many.
		err = refusedEntry(t, e, resp.LeafIndex)
		if want := `differ from what directory v1 grants for roles ["ops"]`; !strings.Contains(err.Error(), want) {
			t.Fatalf("audit.Verify = %v, want it to say %q", err, want)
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
