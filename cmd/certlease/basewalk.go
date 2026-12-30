package main

// A served directory that the admins of the policy in force did not sign
// is never accepted as a base (04-07). The CLI words the refusal by walking
// back the trust bundle chain from the root-verified bundle in force, which
// shows whether the admin quorum of an earlier policy signed the bytes.
// Such signatures show who signed, not when or why: the bytes can be the
// directory left behind by a root-signed successor policy that changed the
// admins or their quorum, an old directory served again, or one signed with
// a removed admin's key.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/trust"
)

// maxBaseWalk is the most earlier trust bundle versions the walk reads.
// Each is one admin request, and the server's admin limit allows a burst
// of 20: the rest are for the command's own admin requests.
const maxBaseWalk = 16

// refuseUnsignedBase is fetchVerifiedDirectory's answer to the served
// directory ans, which the admins of pol, the policy in force, did not
// sign. It always returns an error. A base that an earlier policy's admins
// signed gets the checks a base of the policy in force gets (servedBase),
// then the refusal that names that policy.
func refuseUnsignedBase(ctx context.Context, s *adminSession, bundle *trust.Bundle, pol *trust.Policy, ans serverclient.DirectoryAnswer) error {
	earlier, err := walkBase(ctx, s, bundle, pol, ans.Directory, ans.Sigs)
	if err != nil {
		return fmt.Errorf("the server's directory is not signed by the policy admins in force; refusing to build on it. "+
			"It can be that a successor policy changed the admins or the admin quorum, or that the server serves bytes the admins did not sign. "+
			"The CLI could not tell which: %w", err)
	}
	if earlier == nil {
		return errUnsignedBase
	}
	d, err := servedBase(ans, bundle, fmt.Sprintf("the server's directory is signed by the admins of policy version %d, not by those of policy version %d in force,",
		earlier.Version, pol.Version))
	if err != nil {
		return err
	}
	return fmt.Errorf("the server's directory version %d is signed by the admins of policy version %d, not by those of policy version %d in force; "+
		"refusing to build on it. Its bytes have SHA-256 %s. It can be the directory left behind when a successor policy changed the admins or "+
		"the admin quorum, but also an old directory served again, or one signed with a removed admin's key. To have the admins in force sign "+
		"the last directory the signer's log records, run certlease directory resign --export FILE --bundle-sha256 HEX: FILE is an export of "+
		"that log (on the signer host: certlease-signer export-log) taken after install-bundle, and HEX the bundle SHA-256 in the ceremony "+
		"transcript, never from the server or the export. To co-sign or install a re-sign, pass the same two flags to certlease directory sign "+
		"or certlease directory install",
		d.Version, earlier.Version, pol.Version, trust.SHA256Hex(ans.Directory))
}

// walkBase returns the latest earlier policy of this installation whose
// admins, at its quorum, signed doc, or nil with a nil error when it read
// the chain back to bundle version 1 and none did. An error says what
// stopped the walk before it could tell.
//
// The walk is anchored in bundle, which the caller verified against the
// root pins: an earlier bundle and its policy count only as the verified
// predecessor of the one after them (trust.VerifySuccessor, which holds
// the bundle to the next one's prev and the policy to the bundle's
// policy_sha256), so a server cannot insert one.
func walkBase(ctx context.Context, s *adminSession, bundle *trust.Bundle, pol *trust.Policy, doc, sigs []byte) (*trust.Policy, error) {
	if bundle.Version == 1 {
		return nil, nil
	}
	next, err := bundleInForce(ctx, s, bundle, pol)
	if err != nil {
		return nil, fmt.Errorf("reading the signatures of trust bundle version %d: %w", bundle.Version, err)
	}
	for v := bundle.Version - 1; v >= 1; v-- {
		if bundle.Version-v > maxBaseWalk {
			return nil, fmt.Errorf("the walk stops after %d earlier trust bundle versions, and none down to version %d shows a policy whose admins signed the directory",
				maxBaseWalk, v+1)
		}
		tr, err := s.client.AdminTrustVersion(ctx, v, s.signer)
		if err != nil {
			var he *serverclient.HTTPError
			older := ""
			if errors.As(err, &he) && he.Code == http.StatusNotFound && !he.APIErrorIs(serverclient.AdminErrNoSuchVersion) {
				older = " (an older certlease-server has no such route)"
			}
			return nil, fmt.Errorf("reading trust bundle version %d%s: %w", v, older, adminError(err, s, pol))
		}
		var earlier *trust.Policy
		prev, err := trust.ParseBundle(tr.Bundle)
		if err == nil {
			_, _, err = trust.VerifySuccessor(prev, tr.Bundle, tr.Policy, next.Bundle, next.BundleSigs, next.Policy, next.PolicySigs)
		}
		if err == nil {
			earlier, err = trust.ParsePolicy(tr.Policy)
		}
		if err != nil {
			return nil, fmt.Errorf("trust bundle version %d, as the server sent it, does not verify as the predecessor of version %d: %w", v, v+1, serverclient.PeerError(err))
		}
		// An unchanged policy was already tried.
		if !bytes.Equal(tr.Policy, next.Policy) {
			if _, err := directory.VerifySignatures(doc, sigs, earlier); err == nil {
				return earlier, nil
			}
		}
		next = tr
	}
	return nil, nil
}

// errTrustChanged stops the walk when the second answer of the trust route
// does not hold the documents the root pins verified: the bundle was
// rotated in between, or the server answers differently.
var errTrustChanged = errors.New("the trust bundle changed while it was read (the server's second answer holds other documents than the verified ones); run the command again")

// bundleInForce is the root-verified bundle and policy in force as
// documents with their signatures, what the first step of the walk
// verifies. The signatures are read from the server again, and the answer
// counts only when its documents are the verified objects' canonical bytes,
// so it supplies signatures only: a second answer cannot put another
// document in their place.
func bundleInForce(ctx context.Context, s *adminSession, bundle *trust.Bundle, pol *trust.Policy) (*serverclient.TrustResponse, error) {
	var tr serverclient.TrustResponse
	if err := s.client.GetJSON(ctx, serverclient.TrustPath, &tr); err != nil {
		return nil, err
	}
	doc, err := bundle.Canonical()
	if err != nil {
		return nil, err
	}
	polDoc, err := pol.Canonical()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(tr.Bundle, doc) || !bytes.Equal(tr.Policy, polDoc) {
		return nil, errTrustChanged
	}
	return &tr, nil
}
