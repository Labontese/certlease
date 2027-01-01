package krl

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The statement of what a signer has installed (04-07b): the header comment
// of a KRL it publishes, "certlease-installed/v1", one space and one JSON
// object with the keys bundle_sha256, directory_version and
// directory_sha256, in that order and without spaces. The KRL manifest binds
// the KRL's bytes, and so the statement, to the installation and the KRL
// version under the ops key's signature. ssh-keygen -Q answers the same with
// and without it; sshd has not been run with one.
//
// A statement is built from the stored documents (NewInstalled), so that the
// signer and certlease audit verify cannot disagree on what is hashed.

// installedPrefix names the format of a statement and ends in the space
// before its JSON object.
const installedPrefix = "certlease-installed/v1 "

// MaxInstalled is the longest comment ParseInstalled reads.
const MaxInstalled = 512

// ErrNoStatement reports a comment that states nothing (ParseInstalled,
// HeaderComment).
var ErrNoStatement = errors.New("krl: no installed statement")

// Installed is what a statement says: the SHA-256 of the installed trust
// bundle, and the version and SHA-256 of the installed directory, the hashes
// in lowercase hex. With no directory installed the version is 0 and its
// hash is empty.
type Installed struct {
	BundleSHA256     string `json:"bundle_sha256"`
	DirectoryVersion uint64 `json:"directory_version"`
	DirectorySHA256  string `json:"directory_sha256"`
}

// NewInstalled states the installed documents: bundle is the trust bundle's
// stored bytes, directory the directory's stored bytes without its
// signatures, and directoryVersion its version; nil and 0 when no directory
// is installed. Comment refuses a version without bytes and bytes without a
// version.
func NewInstalled(bundle []byte, directoryVersion uint64, directory []byte) Installed {
	in := Installed{DirectoryVersion: directoryVersion}
	if len(bundle) > 0 {
		in.BundleSHA256 = SHA256Hex(bundle)
	}
	if len(directory) > 0 {
		in.DirectorySHA256 = SHA256Hex(directory)
	}
	return in
}

// Comment returns the statement as the KRL comment that carries it, or
// ErrMalformed when in is not one: a hash that is not 64 lowercase hex
// digits, or a directory version 0 with a hash.
func (in Installed) Comment() (string, error) {
	switch {
	case !isSHA256Hex(in.BundleSHA256):
		return "", fmt.Errorf("%w: statement: bundle_sha256 is not 64 lowercase hex digits", ErrMalformed)
	case in.DirectoryVersion == 0 && in.DirectorySHA256 != "":
		return "", fmt.Errorf("%w: statement: version 0 means that no directory is installed, so directory_sha256 must be empty", ErrMalformed)
	case in.DirectoryVersion != 0 && !isSHA256Hex(in.DirectorySHA256):
		return "", fmt.Errorf("%w: statement: directory_sha256 of directory version %d is not 64 lowercase hex digits", ErrMalformed, in.DirectoryVersion)
	}
	object, err := json.Marshal(in)
	if err != nil {
		return "", fmt.Errorf("%w: statement: %w", ErrMalformed, err)
	}
	return installedPrefix + string(object), nil
}

func isSHA256Hex(s string) bool {
	return len(s) == 2*sha256Len && strings.Trim(s, "0123456789abcdef") == ""
}

// ParseInstalled reads a KRL comment (Parsed.Comment). It accepts exactly
// what Comment returns; for anything else the error matches ErrNoStatement,
// and never ErrMalformed, which says that a KRL or a set is unusable. A
// comment that Parse accepts and that is no statement leaves the KRL usable:
// the revocations do not depend on it.
func ParseInstalled(comment string) (Installed, error) {
	none := func(format string, args ...any) (Installed, error) {
		return Installed{}, fmt.Errorf("%w: "+format, append([]any{ErrNoStatement}, args...)...)
	}
	if len(comment) > MaxInstalled {
		return none("%d bytes, above %d", len(comment), MaxInstalled)
	}
	object, ok := strings.CutPrefix(comment, installedPrefix)
	if !ok {
		return none("the comment does not start with %q", installedPrefix)
	}
	var in Installed
	dec := json.NewDecoder(strings.NewReader(object))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return none("%w", err)
	}
	canonical, err := in.Comment()
	if err != nil {
		// Comment's ErrMalformed is not passed on, only its text.
		return none("%s", err.Error())
	}
	// Another key order or case, spaces, a key twice and trailing bytes all
	// decode, and none of them encodes back to the same bytes.
	if canonical != comment {
		return none("not in the canonical form")
	}
	return in, nil
}

// EncodeInstalled is Encode with in as the KRL's comment: the same set,
// version and time differ from Encode's bytes in the comment alone. The
// comment counts towards MaxKRL.
func EncodeInstalled(s Set, version uint64, generated time.Time, in Installed) ([]byte, error) {
	comment, err := in.Comment()
	if err != nil {
		return nil, err
	}
	return encode(s, version, generated, comment)
}
