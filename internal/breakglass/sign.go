package breakglass

import (
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/trust"
)

// DefaultTTL is a stub.
const DefaultTTL = time.Hour

// The refusals are stubs.
var (
	ErrNoBreakglass     = errors.New("stub")
	ErrKeyMismatch      = errors.New("stub")
	ErrCustodyMismatch  = errors.New("stub")
	ErrTTLTooLong       = errors.New("stub")
	ErrSubjectBundleKey = errors.New("stub")
)

// Request is a stub.
type Request struct {
	Bundle   *trust.Bundle
	Subject  ssh.PublicKey
	Operator string
	TTL      time.Duration
	Now      time.Time
}

// Sign is a stub.
func (k *Key) Sign(_ io.Reader, _ Request) (*ssh.Certificate, error) {
	return nil, errNotImplemented
}

// SignWithAgent is a stub.
func SignWithAgent(_ io.Reader, _ ssh.Signer, _ Request) (*ssh.Certificate, error) {
	return nil, errNotImplemented
}
