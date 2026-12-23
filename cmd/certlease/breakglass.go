package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/Labontese/certlease/internal/breakglass"
	"github.com/Labontese/certlease/internal/rootceremony"
	"github.com/Labontese/certlease/internal/trust"
)

func init() {
	register(command{
		Name:    "breakglass",
		Summary: "offline break-glass key and certificates (init, sign)",
		Run:     runBreakglass,
	})
}

// defaultBreakglassAccount is the emergency account an agent serves when
// its --breakglass-account flag is not given (apply.DefaultBreakglassAccount,
// owner decision Q1 of 2026-12-19). The bundle names no account, so the
// offline tool can only name this default (03-14).
const defaultBreakglassAccount = "certlease-breakglass"

// Hook replaced by tests: the issuance clock of breakglass sign.
var breakglassNow = time.Now

func runBreakglass(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: certlease breakglass init|sign [flags]")
		return errUsage
	}
	switch args[0] {
	case "init":
		return runBreakglassInit(ctx, args[1:], stdout, stderr)
	case "sign":
		return runBreakglassSign(ctx, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "certlease breakglass: unknown subcommand %q\n", args[0])
		return errUsage
	}
}

// runBreakglassSign signs a break-glass certificate offline (03-14): for
// the operator's key --pub, principal breakglass, permit-pty only, valid
// for at most 1 h, with a kbg1 key ID naming --operator, signed by the
// break-glass key of the bundle --bundle, held in the age file --key
// (custody software) or in ssh-agent (--agent-key). It writes the
// certificate to --out, which must not exist, and prints what sshd will
// log and the paper log records.
func runBreakglassSign(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("breakglass sign", flag.ContinueOnError)
	fset.SetOutput(stderr)
	keyPath := fset.String("key", "", "age-encrypted software break-glass key breakglass.age that signs (this or --agent-key)")
	agentKey := fset.String("agent-key", "", "SHA256 fingerprint of the break-glass key in ssh-agent that signs: a PIV, PKCS#11 or FIDO key (this or --key)")
	passFD := fset.Int("passphrase-fd", -1, "with --key: read the passphrase from this inherited file descriptor instead of the terminal")
	bundlePath := fset.String("bundle", "", "the trust bundle in force, bundle.json, which names the break-glass key (required)")
	pubPath := fset.String("pub", "", "the operator's public key, which the certificate is for (required)")
	operator := fset.String("operator", "", "who uses the certificate, as the kbg1 key ID's sub field records it (required)")
	ttl := fset.Duration("ttl", breakglass.DefaultTTL, "validity, at most 1h0m0s")
	outPath := fset.String("out", "", "certificate output file; must not exist (required)")
	if err := fset.Parse(args); err != nil {
		return errUsage
	}
	if fset.NArg() != 0 || *bundlePath == "" || *pubPath == "" || *operator == "" || *outPath == "" {
		_, _ = fmt.Fprintln(stderr, "breakglass sign: --bundle, --pub, --operator, --out and one of --key or --agent-key are required")
		return errUsage
	}
	if (*keyPath == "") == (*agentKey == "") {
		_, _ = fmt.Fprintln(stderr, "breakglass sign: give exactly one of --key and --agent-key")
		return errUsage
	}
	if *passFD >= 0 && *keyPath == "" {
		_, _ = fmt.Fprintln(stderr, "breakglass sign: --passphrase-fd needs --key")
		return errUsage
	}
	if _, err := os.Lstat(*outPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite it; nothing was signed", *outPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b, err := readParsed(*bundlePath, trust.ParseBundle)
	if err != nil {
		return fmt.Errorf("%w; nothing was signed", err)
	}
	subject, err := readPublicKey(*pubPath)
	if err != nil {
		return fmt.Errorf("--pub %s: %w; nothing was signed", *pubPath, err)
	}
	if _, ok := subject.(*ssh.Certificate); ok {
		return fmt.Errorf("--pub %s holds a certificate, not a key; nothing was signed", *pubPath)
	}
	req := breakglass.Request{Bundle: b, Subject: subject, Operator: *operator, TTL: *ttl, Now: breakglassNow()}
	// Refusals the bundle alone decides come before the passphrase is
	// asked for; internal/breakglass checks them again.
	if b.Breakglass == nil {
		return fmt.Errorf("%w (bundle v%d); nothing was signed", breakglass.ErrNoBreakglass, b.Version)
	}
	bg, err := trust.ParseKey(b.Breakglass.Key)
	if err != nil {
		return err
	}

	var c *ssh.Certificate
	if *keyPath != "" {
		if b.Breakglass.Custody != "software" {
			return fmt.Errorf("%w: bundle v%d declares custody=%s for %s; use --agent-key; nothing was signed",
				breakglass.ErrCustodyMismatch, b.Version, b.Breakglass.Custody, ssh.FingerprintSHA256(bg))
		}
		key, err := openBreakglassKey(*keyPath, *passFD)
		if err != nil {
			return err
		}
		defer key.Close()
		_, _ = io.WriteString(stderr, softwareBreakglassBanner)
		if c, err = key.Sign(rand.Reader, req); err != nil {
			return fmt.Errorf("%w; nothing was signed", err)
		}
	} else {
		if got := ssh.FingerprintSHA256(bg); got != *agentKey {
			return fmt.Errorf("%w: --agent-key %s, the break-glass key of bundle v%d is %s; nothing was signed", breakglass.ErrKeyMismatch, *agentKey, b.Version, got)
		}
		s, closeAgent, err := breakglassAgentSigner(bg)
		if err != nil {
			return fmt.Errorf("%w; nothing was signed", err)
		}
		defer closeAgent()
		if c, err = breakglass.SignWithAgent(rand.Reader, s, req); err != nil {
			return fmt.Errorf("%w; nothing was signed", err)
		}
	}
	if err := writeNew(*outPath, ssh.MarshalAuthorizedKey(c)); err != nil {
		return err
	}
	after, before := time.Unix(int64(c.ValidAfter), 0).UTC(), time.Unix(int64(c.ValidBefore), 0).UTC() //nolint:gosec // G115: cert.Build sets both from a Unix time
	_, _ = fmt.Fprintf(stdout, "certificate: %s\nkey id: %s\nserial: %d\nprincipal: %s\nvalid: %s to %s\n",
		*outPath, c.KeyId, c.Serial, c.ValidPrincipals[0], after.Format(time.RFC3339), before.Format(time.RFC3339))
	_, _ = fmt.Fprintf(stdout, "account: %s (the agent's default; a host whose agent sets --breakglass-account serves that account instead)\n", defaultBreakglassAccount)
	_, _ = fmt.Fprintf(stdout, "break-glass key: %s (bundle v%d, custody=%s)\nsubject key: %s\n",
		ssh.FingerprintSHA256(c.SignatureKey), b.Version, b.Breakglass.Custody, ssh.FingerprintSHA256(c.Key))
	return nil
}

// openBreakglassKey reads the passphrase (terminal or inherited
// descriptor) and decrypts the break-glass key file in memory.
func openBreakglassKey(path string, passFD int) (*breakglass.Key, error) {
	encrypted, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the key file
	if err != nil {
		return nil, err
	}
	pass, err := rootceremony.ReadPassphrase(passFD, "Passphrase for "+path+": ", false)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	key, err := breakglass.OpenKeyFile(encrypted, pass)
	if err != nil {
		return nil, fmt.Errorf("%s: %w; nothing was signed", path, err)
	}
	return key, nil
}

// breakglassAgentSigner returns the ssh-agent signer for the break-glass
// key pub, compared by its exact encoding.
func breakglassAgentSigner(pub ssh.PublicKey) (ssh.Signer, func(), error) {
	conn, err := dialAgent()
	if err != nil {
		return nil, nil, err
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	for _, s := range signers {
		if bytes.Equal(s.PublicKey().Marshal(), pub.Marshal()) {
			return s, func() { _ = conn.Close() }, nil
		}
	}
	_ = conn.Close()
	return nil, nil, fmt.Errorf("ssh-agent does not hold the break-glass key %s", ssh.FingerprintSHA256(pub))
}
