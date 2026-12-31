package krl

import (
	"errors"
	"time"
)

// The statement of what a signer has installed (04-07b): the header comment
// of a KRL it publishes.

// MaxInstalled is the longest comment ParseInstalled reads.
const MaxInstalled = 512

// ErrNoStatement reports a comment that states nothing (ParseInstalled).
var ErrNoStatement = errors.New("krl: no installed statement")

// Installed is what a statement says: the installed trust bundle and
// directory.
type Installed struct {
	BundleSHA256     string `json:"bundle_sha256"`
	DirectoryVersion uint64 `json:"directory_version"`
	DirectorySHA256  string `json:"directory_sha256"`
}

// NewInstalled states the installed trust bundle and directory.
func NewInstalled(bundle []byte, directoryVersion uint64, directory []byte) Installed {
	return Installed{}
}

// Comment returns the statement as the KRL comment that carries it.
func (in Installed) Comment() (string, error) {
	return "", errors.New("not implemented")
}

// ParseInstalled reads a KRL comment.
func ParseInstalled(comment string) (Installed, error) {
	return Installed{}, errors.New("not implemented")
}

// EncodeInstalled is Encode with in as the KRL's comment.
func EncodeInstalled(s Set, version uint64, generated time.Time, in Installed) ([]byte, error) {
	return Encode(s, version, generated)
}
