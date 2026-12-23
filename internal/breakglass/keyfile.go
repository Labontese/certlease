// Package breakglass is the offline break-glass tool's code (03-14). This
// is a stub so that the tests compile; the next commit implements it.
package breakglass

import (
	"crypto/ed25519"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

const pemLabel = "CERTLEASE BREAK-GLASS KEY"

var errNotImplemented = errors.New("breakglass: not implemented")

// GenerateKeyFile is a stub.
func GenerateKeyFile(_ io.Reader, _ []byte) (encrypted []byte, pub ssh.PublicKey, err error) {
	return nil, nil, nil
}

// Key is a stub.
type Key struct {
	priv   ed25519.PrivateKey
	signer ssh.Signer
	pub    ssh.PublicKey
}

// OpenKeyFile is a stub.
func OpenKeyFile(_, _ []byte) (*Key, error) {
	return nil, errNotImplemented
}

// PublicKey is a stub.
func (k *Key) PublicKey() ssh.PublicKey {
	return k.pub
}

// Close is a stub.
func (k *Key) Close() {
	k.priv = nil
	k.signer = nil
}
