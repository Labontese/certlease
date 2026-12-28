//go:build linux

package signer_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/signerclient"
	"github.com/Labontese/certlease/internal/sshsig"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/webauthn"
	"github.com/Labontese/certlease/internal/webauthn/webauthntest"
	"github.com/Labontese/certlease/internal/wire"
)

// TestThreatA1Socket (T4-A1, 04-01): the one-admin refusal of TestThreatA1,
// over the signer's real Unix socket, as a compromised certlease-server
// would send it. Under admin quorum 2 of 3 a directory that widens a role
// by one principal is refused directory_quorum_not_met when one admin signs
// it, and when one admin signs it twice; GetDirectory still reports version
// 1 byte for byte; the same bytes signed by two distinct admins install.
//
// This file is package signer_test, where the unexported threatGate is not
// visible, so the test is not gated: it pins today's behaviour and always
// runs on linux. TestThreatMatrix checks that it exists, as a test the
// green row names.
func TestThreatA1Socket(t *testing.T) {
	ts := newTestSigner(t, signerOpts{admins: 3, quorum: 2})
	ctx := context.Background()

	auth, err := webauthntest.New(webauthn.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	c := auth.Credential()
	alice := directory.User{Name: "alice", Status: directory.StatusActive, Credentials: []directory.Credential{{
		ID: base64.RawURLEncoding.EncodeToString(c.ID), Alg: c.Alg, SPKI: base64.StdEncoding.EncodeToString(c.SPKI)}}}
	build := func(version uint64, prev string, principals ...string) []byte {
		t.Helper()
		d := &directory.Directory{Version: version, Prev: prev, Users: []directory.User{alice},
			Roles: []directory.Role{{Name: "ops", Principals: principals, MaxTTLSeconds: 3600, Users: []string{"alice"}}}}
		d.Sort()
		doc, err := d.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	sign := func(doc []byte, admins ...ssh.Signer) []byte {
		t.Helper()
		var sigs []byte
		for _, a := range admins {
			sig, err := sshsig.Sign(rand.Reader, a, directory.Namespace, doc)
			if err != nil {
				t.Fatal(err)
			}
			sigs = append(sigs, sig...)
		}
		return sigs
	}
	admins := ts.fx.Admins

	// Version 1 installs under admins 0 and 1, so quorum 2 is in force and
	// the socket path installs.
	doc1 := build(1, trust.GenesisPrev, "role:ops")
	sigs1 := sign(doc1, admins[0], admins[1])
	if resp, err := signerclient.InstallDirectory(ctx, ts.Socket, &wire.InstallDirectoryRequest{Directory: doc1, Sigs: sigs1}); err != nil || resp.Version != 1 {
		t.Fatalf("install of version 1 by two admins: %+v, %v", resp, err)
	}
	still := func(t *testing.T) {
		t.Helper()
		got, err := signerclient.GetDirectory(ctx, ts.Socket)
		if err != nil || got.Version != 1 || !bytes.Equal(got.Directory, doc1) || !bytes.Equal(got.Sigs, sigs1) || !got.Authorized {
			t.Fatalf("GetDirectory = %+v, %v; want version 1, byte for byte, authorized", got, err)
		}
	}
	still(t)

	doc2 := build(2, trust.SHA256Hex(doc1), "role:ops", "role:ops-admin")
	t.Run("one_admin_widening_refused", func(t *testing.T) {
		for _, a := range admins {
			_, err := signerclient.InstallDirectory(ctx, ts.Socket, &wire.InstallDirectoryRequest{Directory: doc2, Sigs: sign(doc2, a)})
			wantErrorResponse(t, err, wire.CodeRefused, "directory_quorum_not_met")
		}
		still(t)
	})
	t.Run("same_admin_twice_refused", func(t *testing.T) {
		_, err := signerclient.InstallDirectory(ctx, ts.Socket, &wire.InstallDirectoryRequest{Directory: doc2, Sigs: sign(doc2, admins[0], admins[0])})
		wantErrorResponse(t, err, wire.CodeRefused, "directory_quorum_not_met")
		still(t)
	})
	t.Run("two_admins_install", func(t *testing.T) {
		sigs2 := sign(doc2, admins[1], admins[2])
		if resp, err := signerclient.InstallDirectory(ctx, ts.Socket, &wire.InstallDirectoryRequest{Directory: doc2, Sigs: sigs2}); err != nil || resp.Version != 2 {
			t.Fatalf("install of the same bytes by two admins: %+v, %v", resp, err)
		}
		got, err := signerclient.GetDirectory(ctx, ts.Socket)
		if err != nil || got.Version != 2 || !bytes.Equal(got.Directory, doc2) {
			t.Fatalf("GetDirectory after the install = %+v, %v; want version 2", got, err)
		}
	})
}
