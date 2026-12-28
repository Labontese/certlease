package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// handleAdminTrustVersion serves GET AdminTrustPath/{version} (04-07): the
// installed trust bundle of that version with its signatures, its policy
// and the policy's signatures, in the TrustResponse shape with
// bundle_version set to the version asked for. The CLI walks back over
// these bundles to learn which earlier policy signed a served directory
// and verifies every step itself, so nothing here is trusted.
//
// A version from 1 to the installed one is answered: the installed
// version from the status the server already holds, an earlier one from
// the signer (GetBundle, which takes the agent share by method, like the
// state route's reads). A version of 0, a malformed one or one above the
// installed version is refused (400, 404). A signer failure, an answer of
// another version or one whose policy does not parse is 503, logged. The
// directory version and the custody list, which describe the signer's
// current state, are left out of every answer.
func (s *Server) handleAdminTrustVersion(w http.ResponseWriter, r *http.Request) {
	text := r.PathValue("version")
	want, err := strconv.ParseUint(text, 10, 64)
	if err != nil || !versionRE.MatchString(text) {
		s.writeJSON(w, nil, http.StatusBadRequest, serverclient.APIError{Error: serverclient.AdminErrBadVersion})
		return
	}
	v, err := s.currentStatus(r.Context())
	if err != nil {
		s.signerUnavailable(w, false)
		return
	}
	cur := v.raw.BundleVersion
	if want > cur {
		s.writeJSON(w, v, http.StatusNotFound, serverclient.APIError{Error: serverclient.AdminErrNoSuchVersion})
		return
	}
	resp := serverclient.TrustResponse{
		Bundle: v.raw.Bundle, BundleSigs: v.raw.BundleSigs, Policy: v.raw.Policy, PolicySigs: v.raw.PolicySigs,
		BundleVersion: want, Custody: []serverclient.KeyCustody{},
	}
	if want < cur {
		b, err := s.earlierBundle(r.Context(), want)
		if err != nil {
			s.log.Warn("admin trust bundle", "version", want, "err", err)
			s.signerUnavailable(w, false)
			return
		}
		resp.Bundle, resp.BundleSigs, resp.Policy, resp.PolicySigs = b.Bundle, b.BundleSigs, b.Policy, b.PolicySigs
	}
	s.writeJSON(w, v, http.StatusOK, resp)
}

// earlierBundle reads the installed bundle of version ver from the signer
// under signerCallTimeout and checks what the server can check without a
// root pin: the signer's answer is version ver and its policy parses, as
// bundleItems requires for a host agent.
func (s *Server) earlierBundle(ctx context.Context, ver uint64) (*wire.GetBundleResponse, error) {
	cctx, cancel := context.WithTimeout(ctx, signerCallTimeout)
	defer cancel()
	b, err := s.signer.GetBundle(cctx, ver)
	if err != nil {
		return nil, err
	}
	if b.Version != ver {
		return nil, fmt.Errorf("the signer answered bundle version %d for version %d", b.Version, ver)
	}
	if _, err := trust.ParsePolicy(b.Policy); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return b, nil
}
