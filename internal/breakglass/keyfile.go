// Package breakglass is the offline break-glass tool's code (03-14, D-13,
// BREAK-01): the age-encrypted software break-glass key (GenerateKeyFile,
// OpenKeyFile, Key) and the only path that signs break-glass
// certificates (Key.Sign, SignWithAgent), which signs through cert.Build
// under cert.BreakglassProfile and nothing else. No exported function or
// method hands out a signer or a private key.
//
// The key file is built as a root key file is (rootceremony.GenerateRoot:
// an Ed25519 key, encrypted to a passphrase with age's scrypt recipient,
// armored), and it is told apart from one by its plaintext: the key is
// stored under the PEM label "CERTLEASE BREAK-GLASS KEY", with the key
// comment "certlease break-glass", where a root key file holds an
// "OPENSSH PRIVATE KEY" with the comment "certlease root". OpenKeyFile
// refuses a root key file, and root sign's rootceremony.OpenRoot refuses a
// break-glass key file, because x/crypto parses no PEM label but its own.
//
// Key generation lives in this file alone; sign.go, which signs, is on the
// signing path that never generates keys (TestNoGenerateKeyOnSigningPath).
package breakglass

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/rootceremony"
)

// The plaintext's PEM label and key comment, both of which differ from a
// root key file's.
const (
	pemLabel   = "CERTLEASE BREAK-GLASS KEY"
	keyComment = "certlease break-glass"
)

// opensshLabel is the label x/crypto's key parser reads.
const opensshLabel = "OPENSSH PRIVATE KEY"

// maxPlaintext bounds the decrypted key file. An OpenSSH Ed25519 private
// key in PEM form is about 400 bytes.
const maxPlaintext = 16 << 10

// errKeyClosed reports use of a Key after Close.
var errKeyClosed = errors.New("breakglass: the break-glass key is closed")

// GenerateKeyFile creates a software break-glass key (03-14): a fresh
// Ed25519 key, encrypted to passphrase (rootceremony.ValidatePassphrase's
// rules) with age's scrypt recipient at age's default work factor and
// armored. It returns the encrypted file and the public key. The
// plaintext is zeroed before it returns (best effort: the passphrase
// string age derives its key from cannot be zeroed).
func GenerateKeyFile(rnd io.Reader, passphrase []byte) (encrypted []byte, pub ssh.PublicKey, err error) {
	if err := rootceremony.ValidatePassphrase(passphrase); err != nil {
		return nil, nil, err
	}
	edPub, priv, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return nil, nil, fmt.Errorf("breakglass: generate the break-glass key: %w", err)
	}
	defer clear(priv)
	block, err := ssh.MarshalPrivateKey(priv, keyComment)
	if err != nil {
		return nil, nil, fmt.Errorf("breakglass: marshal the break-glass key: %w", err)
	}
	block.Type = pemLabel
	plain := pem.EncodeToMemory(block)
	clear(block.Bytes)
	defer clear(plain)

	recipient, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return nil, nil, fmt.Errorf("breakglass: %w", err)
	}
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, err := age.Encrypt(aw, recipient)
	if err != nil {
		return nil, nil, fmt.Errorf("breakglass: encrypt the break-glass key: %w", err)
	}
	if _, err := w.Write(plain); err != nil {
		return nil, nil, fmt.Errorf("breakglass: encrypt the break-glass key: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, nil, fmt.Errorf("breakglass: encrypt the break-glass key: %w", err)
	}
	if err := aw.Close(); err != nil {
		return nil, nil, fmt.Errorf("breakglass: armor the break-glass key: %w", err)
	}
	if pub, err = ssh.NewPublicKey(edPub); err != nil {
		return nil, nil, fmt.Errorf("breakglass: %w", err)
	}
	return out.Bytes(), pub, nil
}

// Key is a software break-glass key decrypted into memory. It signs only
// break-glass certificates (Key.Sign); it never hands out its signer or
// private key. Close zeroes the key.
type Key struct {
	priv   ed25519.PrivateKey
	signer ssh.Signer
	pub    ssh.PublicKey
}

// OpenKeyFile decrypts a key file written by GenerateKeyFile with
// passphrase. It refuses a wrong passphrase, a file that is not armored
// age with a single scrypt recipient, a plaintext that is not a
// break-glass key (a root key file among them) and any key that is not
// Ed25519.
func OpenKeyFile(encrypted, passphrase []byte) (*Key, error) {
	identity, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return nil, fmt.Errorf("breakglass: %w", err)
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(encrypted)), identity)
	if err != nil {
		return nil, fmt.Errorf("breakglass: decrypt the break-glass key (wrong passphrase or not a break-glass key file): %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxPlaintext+1))
	defer clear(plain)
	if err != nil {
		return nil, fmt.Errorf("breakglass: decrypt the break-glass key: %w", err)
	}
	if len(plain) > maxPlaintext {
		return nil, errors.New("breakglass: the decrypted key file is too large")
	}
	block, rest := pem.Decode(plain)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("breakglass: the decrypted file is not one PEM block")
	}
	defer clear(block.Bytes)
	if block.Type != pemLabel {
		return nil, fmt.Errorf("breakglass: the file holds a %q block, not a break-glass key (a root key file holds %q); refusing it", block.Type, opensshLabel)
	}
	block.Type = opensshLabel
	reencoded := pem.EncodeToMemory(block)
	defer clear(reencoded)
	raw, err := ssh.ParseRawPrivateKey(reencoded)
	if err != nil {
		return nil, fmt.Errorf("breakglass: parse the break-glass key: %w", err)
	}
	var priv ed25519.PrivateKey
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		priv = *k
	case ed25519.PrivateKey:
		priv = k
	default:
		return nil, fmt.Errorf("breakglass: refusing a %T break-glass key: software break-glass keys are Ed25519 only", raw)
	}
	if len(priv) != ed25519.PrivateKeySize {
		clear(priv)
		return nil, errors.New("breakglass: malformed Ed25519 break-glass key")
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		clear(priv)
		return nil, fmt.Errorf("breakglass: %w", err)
	}
	return &Key{priv: priv, signer: signer, pub: signer.PublicKey()}, nil
}

// PublicKey returns the key's public key.
func (k *Key) PublicKey() ssh.PublicKey {
	return k.pub
}

// Close zeroes the private key and drops the signer; the key cannot sign
// afterwards. The signer shares the key's memory, so zeroing priv also
// clears the signer's copy.
func (k *Key) Close() {
	clear(k.priv)
	k.priv = nil
	k.signer = nil
}
