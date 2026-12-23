package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/breakglass"
	"github.com/Labontese/certlease/internal/rootceremony"
	"github.com/Labontese/certlease/internal/trust"
)

// The files breakglass init writes into its --out-dir (03-14).
const (
	breakglassKeyFile = "breakglass.age"
	breakglassPubFile = "breakglass.pub"
)

// softwareBreakglassBanner is printed whenever a software break-glass key
// is created or signs (03-14), as softwareRootBanner is for roots.
const softwareBreakglassBanner = `SOFTWARE BREAK-GLASS KEY: this key is held in software, in an
age-encrypted file protected only by its passphrase. Anyone who copies the
file and learns the passphrase can open the emergency account on every host
until a root ceremony removes the key. Keep the file on offline media, never
on a networked machine.
`

// runBreakglassInit creates an age-encrypted software break-glass key
// (03-14): DIR/breakglass.age (mode 0600, created exclusively) and
// DIR/breakglass.pub with custody=software, the line root sign
// --breakglass-key reads. It prints the key's fingerprint on stdout, for
// the paper log.
func runBreakglassInit(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("breakglass init", flag.ContinueOnError)
	fset.SetOutput(stderr)
	outDir := fset.String("out-dir", "", "directory for breakglass.age and breakglass.pub; neither may exist (required)")
	passFD := fset.Int("passphrase-fd", -1, "read the passphrase from this inherited file descriptor instead of the terminal")
	if err := fset.Parse(args); err != nil {
		return errUsage
	}
	if fset.NArg() != 0 || *outDir == "" {
		_, _ = fmt.Fprintln(stderr, "breakglass init: --out-dir is required")
		return errUsage
	}
	keyPath, pubPath := filepath.Join(*outDir, breakglassKeyFile), filepath.Join(*outDir, breakglassPubFile)
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite a break-glass key", p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	pass, err := rootceremony.ReadPassphrase(*passFD, "Passphrase for the new break-glass key: ", true)
	if err != nil {
		return err
	}
	defer clear(pass)
	encrypted, pub, err := breakglass.GenerateKeyFile(rand.Reader, pass)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return err
	}
	if err := writeExclusive(keyPath, encrypted, 0o600); err != nil {
		return err
	}
	if err := writeExclusive(pubPath, []byte(trust.FormatKey(pub)+" custody=software\n"), 0o644); err != nil {
		// Nobody has seen this key yet; do not leave it without its label.
		_ = os.Remove(keyPath)
		return err
	}
	_, _ = io.WriteString(stderr, softwareBreakglassBanner)
	_, _ = fmt.Fprintf(stderr, "break-glass key: %s\npublic key: %s\n", keyPath, pubPath)
	_, _ = fmt.Fprintln(stdout, ssh.FingerprintSHA256(pub))
	return nil
}
