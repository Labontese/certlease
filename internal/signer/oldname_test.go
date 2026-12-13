package signer

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/wire"
)

// TestOldNameRefused (03-13r): a revoke request that an admin signed under
// the namespace with the old product name is refused, for its namespace,
// and changes nothing; its twin under the current namespace revokes.
func TestOldNameRefused(t *testing.T) {
	t.Run("revoke_request_old_namespace_refused", func(t *testing.T) {
		e := newRevokeEnv(t, 1, 1, testInstallationID)
		old := strings.Replace(wire.RevokeSSHSIGNamespace, "certlease", "keyroster", 1)
		// Only the namespace differs from the twin.
		e.refusedRevoke(e.revokeRequest(e.serial, wire.CARoleUser, old, e.fx.Admins[0]), "evidence_wrong_namespace")
		// As a client from before 03-13r signs it: the signing bytes start
		// with the old tag too.
		req := e.revokeRequest(e.serial, wire.CARoleUser, old)
		req.Evidence = []wire.Evidence{sshsigEvidence(t, e.fx.Admins[0], old,
			bytes.Replace(req.SigningBytes(), []byte(wire.RevokeRequestDomain), []byte(old), 1))}
		e.refusedRevoke(req, "evidence_wrong_namespace")
	})
	t.Run("revoke_request_new_namespace_accepted", func(t *testing.T) {
		e := newRevokeEnv(t, 1, 1, testInstallationID)
		e.revoked(e.revokeRequest(e.serial, wire.CARoleUser, wire.RevokeSSHSIGNamespace, e.fx.Admins[0]), 0)
	})
}
