package main

// A served directory that the admins of the policy in force did not sign
// is either bytes no admins signed, or the installed directory left behind
// by a root-signed successor policy that changed the admins or their
// quorum (04-07). The CLI tells the two apart by walking back the trust
// bundle chain from the root-verified bundle in force. It accepts no base
// this way: the walk only words the refusal.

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
			"Either a successor policy changed the admins or the admin quorum after it was signed, or the server serves bytes the admins did not sign. "+
			"The CLI could not tell which: %w", err)
	}
	if earlier == nil {
		return errUnsignedBase
	}
	d, err := servedBase(ans, bundle)
	if err != nil {
		return err
	}
	return fmt.Errorf("the server's directory version %d is signed by the admins of policy version %d, not by those of policy version %d in force: "+
		"a successor policy changed the admins or the admin quorum after it was signed. Refusing to build on it; "+
		"certlease directory resign has the admins in force sign it again", d.Version, earlier.Version, pol.Version)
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

// bundleInForce is the root-verified bundle and policy in force as
// documents with their signatures, what the first step of the walk
// verifies. The documents are the verified objects' canonical bytes; only
// the signatures are read from the server again, so a second answer cannot
// put another document in their place (and a bundle rotated in between
// fails the step).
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
	return &serverclient.TrustResponse{Bundle: doc, BundleSigs: tr.BundleSigs, Policy: polDoc, PolicySigs: tr.PolicySigs}, nil
}
