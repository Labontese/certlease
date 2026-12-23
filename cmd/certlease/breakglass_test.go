package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/rootceremony"
	"github.com/Labontese/certlease/internal/trust"
)

const breakglassPassphrase = "correct horse battery staple break-glass"

// breakglassTestNow is the fixed issuance time of breakglass sign's tests.
var breakglassTestNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// initBreakglass runs certlease breakglass init into dir and returns the
// key file, the public key file and the fingerprint it printed.
func initBreakglass(t *testing.T, dir string) (keyPath, pubPath, fp string) {
	t.Helper()
	code, stdout, stderr := run(t, "breakglass", "init", "--out-dir", dir, "--passphrase-fd", passphraseFD(t, breakglassPassphrase))
	if code != 0 {
		t.Fatalf("breakglass init: exit %d: %s", code, stderr)
	}
	return filepath.Join(dir, "breakglass.age"), filepath.Join(dir, "breakglass.pub"), strings.TrimSpace(stdout)
}

// writeBreakglassBundle writes test/vectors/bundle_genesis_v1.json with
// pub in custody as its break-glass key (none for a nil pub) to path.
func writeBreakglassBundle(t *testing.T, path string, pub ssh.PublicKey, custody string) *trust.Bundle {
	t.Helper()
	b, err := trust.ParseBundle(readGoldenVector(t, "bundle_genesis_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if pub != nil {
		b.Breakglass = &trust.KeyEntry{Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: custody}
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	data, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, data)
	return b
}

// setBreakglassNow fixes breakglass sign's clock until the test ends.
func setBreakglassNow(t *testing.T) {
	t.Helper()
	prev := breakglassNow
	breakglassNow = func() time.Time { return breakglassTestNow }
	t.Cleanup(func() { breakglassNow = prev })
}

// TestBreakglassInit (03-14): breakglass init writes the encrypted key and
// a public key line root sign --breakglass-key reads, and never overwrites.
func TestBreakglassInit(t *testing.T) {
	dir := t.TempDir()
	keyPath, pubPath, fp := initBreakglass(t, dir)
	t.Run("writes_key_and_pub", func(t *testing.T) {
		enc := readTestFile(t, keyPath)
		if !bytes.HasPrefix(enc, []byte("-----BEGIN AGE ENCRYPTED FILE-----\n")) || bytes.Contains(enc, []byte("PRIVATE KEY")) {
			t.Fatalf("%s is not an armored age file without a plaintext key", keyPath)
		}
		if runtime.GOOS != "windows" {
			st, err := os.Stat(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode %v, want 0600", keyPath, st.Mode().Perm())
			}
		}
		line := readTestFile(t, pubPath)
		roots, err := trust.ParseRootsFile(line)
		if err != nil || len(roots) != 1 || roots[0].Custody != "software" || !strings.HasSuffix(string(line), " custody=software\n") {
			t.Fatalf("%s = %q: %v", pubPath, line, err)
		}
		pub, err := trust.ParseKey(roots[0].Key)
		if err != nil || pub.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(pub) != fp {
			t.Fatalf("the public key %v, printed fingerprint %q: %v", pub, fp, err)
		}
	})
	t.Run("refuses_existing_files", func(t *testing.T) {
		before := readTestFile(t, keyPath)
		if code, _, stderr := run(t, "breakglass", "init", "--out-dir", dir, "--passphrase-fd", passphraseFD(t, breakglassPassphrase)); code != 1 || !strings.Contains(stderr, "already exists") {
			t.Fatalf("a second init into %s: exit %d: %s", dir, code, stderr)
		}
		if !bytes.Equal(readTestFile(t, keyPath), before) {
			t.Fatal("the key file changed")
		}
		only := t.TempDir()
		writeTestFile(t, filepath.Join(only, "breakglass.pub"), []byte("x\n"))
		if code, _, stderr := run(t, "breakglass", "init", "--out-dir", only, "--passphrase-fd", passphraseFD(t, breakglassPassphrase)); code != 1 || !strings.Contains(stderr, "already exists") {
			t.Fatalf("init beside an existing breakglass.pub: exit %d: %s", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(only, "breakglass.age")); !os.IsNotExist(err) {
			t.Fatal("breakglass.age written beside an existing breakglass.pub")
		}
	})
	t.Run("short_passphrase_refused", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "bg")
		if code, _, stderr := run(t, "breakglass", "init", "--out-dir", out, "--passphrase-fd", passphraseFD(t, "too short")); code != 1 || !strings.Contains(stderr, "passphrase") {
			t.Fatalf("init with a short passphrase: exit %d: %s", code, stderr)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatal("init with a short passphrase wrote its out-dir")
		}
	})
	t.Run("out_dir_required", func(t *testing.T) {
		if code, _, _ := run(t, "breakglass", "init"); code != 2 {
			t.Fatalf("init without --out-dir: exit %d, want 2", code)
		}
	})
}

// TestBreakglassSign (03-14): breakglass sign with the age key and with a
// key in ssh-agent, the certificate ssh-keygen reads, and every refusal.
func TestBreakglassSign(t *testing.T) {
	setBreakglassNow(t)
	dir := t.TempDir()
	keyPath, bgPubPath, bgFP := initBreakglass(t, dir)
	bgPub, err := readPublicKey(bgPubPath)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.json")
	writeBreakglassBundle(t, bundle, bgPub, "software")

	// The operator's key, and a key held in a test ssh-agent standing in for
	// a PIV break-glass key (B9 runs FIDO through sk-dummy).
	_, opPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opPub, err := ssh.NewPublicKey(opPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	opPath := filepath.Join(dir, "operator.pub")
	writeTestFile(t, opPath, ssh.MarshalAuthorizedKey(opPub))
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	useKeyring(t, agentPriv)
	agentFP := keyFingerprint(t, agentPriv)
	agentPub, err := ssh.NewPublicKey(agentPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	pivBundle := filepath.Join(dir, "bundle-piv.json")
	writeBreakglassBundle(t, pivBundle, agentPub, "piv")

	n := 0
	outFile := func() string { n++; return filepath.Join(dir, "cert-"+strconv.Itoa(n)+".pub") }
	signArgs := func(bundlePath, out string, extra ...string) []string {
		return append([]string{"breakglass", "sign", "--bundle", bundlePath, "--pub", opPath, "--operator", "owner", "--out", out}, extra...)
	}
	withAge := func(extra ...string) []string {
		return append([]string{"--key", keyPath, "--passphrase-fd", passphraseFD(t, breakglassPassphrase)}, extra...)
	}
	readCert := func(t *testing.T, path string) *ssh.Certificate {
		t.Helper()
		pub, _, _, _, err := ssh.ParseAuthorizedKey(readTestFile(t, path))
		if err != nil {
			t.Fatal(err)
		}
		c, ok := pub.(*ssh.Certificate)
		if !ok {
			t.Fatalf("%s holds no certificate", path)
		}
		return c
	}
	refused := func(t *testing.T, args []string, code int, want string) {
		t.Helper()
		out := args[slices.Index(args, "--out")+1]
		got, _, stderr := run(t, args...)
		if got != code || !strings.Contains(stderr, want) {
			t.Fatalf("exit %d, want %d with %q: %s", got, code, want, stderr)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) && !strings.Contains(want, "already exists") {
			t.Fatalf("%s written by a refused signing", out)
		}
	}

	t.Run("age_key_signs", func(t *testing.T) {
		out := outFile()
		code, stdout, stderr := run(t, signArgs(bundle, out, withAge("--ttl", "30m")...)...)
		if code != 0 {
			t.Fatalf("breakglass sign --key: exit %d: %s", code, stderr)
		}
		c := readCert(t, out)
		id, err := cert.ParseBreakglassKeyID(c.KeyId)
		if err != nil || id.Operator != "owner" || id.At != uint64(breakglassTestNow.Unix()) || id.Serial != c.Serial || c.Serial == 0 { //nolint:gosec // G115: a small test time
			t.Fatalf("key ID %q, serial %d: %v", c.KeyId, c.Serial, err)
		}
		if ssh.FingerprintSHA256(c.SignatureKey) != bgFP || !bytes.Equal(c.Key.Marshal(), opPub.Marshal()) {
			t.Fatal("the certificate names another CA or subject key")
		}
		for _, want := range []string{
			"key id: " + c.KeyId + "\n", "serial: " + strconv.FormatUint(c.Serial, 10) + "\n", "principal: breakglass\n",
			"valid: 2026-12-23T09:55:00Z to 2026-12-23T10:30:00Z\n", "account: certlease-breakglass (",
			"break-glass key: " + bgFP + " (bundle v1, custody=software)\n", "subject key: " + ssh.FingerprintSHA256(opPub) + "\n",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, stdout)
			}
		}
		if !strings.Contains(stderr, "SOFTWARE BREAK-GLASS KEY") {
			t.Errorf("stderr lacks the software key banner: %s", stderr)
		}
		keygen := sshKeygenOracle(t)
		if keygen == "" {
			return
		}
		listing, err := exec.Command(keygen, "-L", "-f", out).CombinedOutput() //nolint:gosec // G204: the oracle on a test file
		if err != nil {
			t.Fatalf("ssh-keygen -L: %v\n%s", err, listing)
		}
		fields := strings.Fields(string(listing))
		text := strings.Join(fields, " ")
		for _, want := range []string{
			"Type: ssh-ed25519-cert-v01@openssh.com user certificate",
			`Key ID: "` + c.KeyId + `"`,
			"Serial: " + strconv.FormatUint(c.Serial, 10),
			"Signing CA: ED25519 " + bgFP,
			"Principals: breakglass Critical Options: (none) Extensions: permit-pty",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("ssh-keygen -L lacks %q:\n%s", want, listing)
			}
		}
		if !strings.Contains(text, "Valid: from 2026-12-23T") {
			t.Errorf("ssh-keygen -L shows no validity:\n%s", listing)
		}
	})
	t.Run("agent_key_signs_with_default_ttl", func(t *testing.T) {
		out := outFile()
		code, stdout, stderr := run(t, signArgs(pivBundle, out, "--agent-key", agentFP)...)
		if code != 0 {
			t.Fatalf("breakglass sign --agent-key: exit %d: %s", code, stderr)
		}
		c := readCert(t, out)
		if ssh.FingerprintSHA256(c.SignatureKey) != agentFP || c.ValidBefore-c.ValidAfter != 3600+300 {
			t.Fatalf("CA %s, valid %d to %d", ssh.FingerprintSHA256(c.SignatureKey), c.ValidAfter, c.ValidBefore)
		}
		if strings.Contains(stderr, "SOFTWARE BREAK-GLASS KEY") || !strings.Contains(stdout, "custody=piv") {
			t.Fatalf("stdout %q, stderr %q", stdout, stderr)
		}
	})
	t.Run("key_mismatch_refused", func(t *testing.T) {
		refused(t, signArgs(bundle, outFile(), "--agent-key", agentFP), 1, "breakglass_key_mismatch")
		refused(t, signArgs(pivBundle, outFile(), "--agent-key", bgFP), 1, "breakglass_key_mismatch")
	})
	t.Run("custody_mismatch_refused", func(t *testing.T) {
		for _, custody := range []string{"piv", "pkcs11"} {
			path := filepath.Join(dir, "bundle-software-as-"+custody+".json")
			writeBreakglassBundle(t, path, bgPub, custody)
			refused(t, signArgs(path, outFile(), withAge()...), 1, "breakglass_custody_mismatch")
		}
	})
	t.Run("ttl_too_long_refused", func(t *testing.T) {
		refused(t, signArgs(pivBundle, outFile(), "--agent-key", agentFP, "--ttl", "61m"), 1, "breakglass_ttl_too_long")
	})
	t.Run("subject_bundle_key_refused", func(t *testing.T) {
		b, err := trust.ParseBundle(readTestFile(t, pivBundle))
		if err != nil {
			t.Fatal(err)
		}
		for i, key := range []string{b.Root.Keys[0].Key, b.CAs[0].Key, b.OpsKey.Key} {
			path := filepath.Join(dir, "bundle-key-"+strconv.Itoa(i)+".pub")
			writeTestFile(t, path, []byte(key+"\n"))
			args := signArgs(pivBundle, outFile(), "--agent-key", agentFP)
			args[slices.Index(args, "--pub")+1] = path
			refused(t, args, 1, "breakglass_subject_key_in_bundle")
		}
	})
	t.Run("no_breakglass_refused", func(t *testing.T) {
		path := filepath.Join(dir, "bundle-none.json")
		writeBreakglassBundle(t, path, nil, "")
		refused(t, signArgs(path, outFile(), "--agent-key", agentFP), 1, "no_breakglass_key")
		refused(t, signArgs(path, outFile(), withAge()...), 1, "no_breakglass_key")
	})
	t.Run("out_exists_refused", func(t *testing.T) {
		out := outFile()
		writeTestFile(t, out, []byte("keep\n"))
		refused(t, signArgs(pivBundle, out, "--agent-key", agentFP), 1, "already exists")
		if string(readTestFile(t, out)) != "keep\n" {
			t.Fatal("an existing out file was overwritten")
		}
	})
	t.Run("bundle_not_canonical_refused", func(t *testing.T) {
		path := filepath.Join(dir, "bundle-loose.json")
		writeTestFile(t, path, append(readTestFile(t, pivBundle), '\n'))
		refused(t, signArgs(path, outFile(), "--agent-key", agentFP), 1, "nothing was signed")
	})
	t.Run("root_key_file_refused", func(t *testing.T) {
		enc, _, err := rootceremony.GenerateRoot(rand.Reader, []byte(breakglassPassphrase))
		if err != nil {
			t.Fatal(err)
		}
		rootFile := filepath.Join(dir, "root.age")
		writeTestFile(t, rootFile, enc)
		args := signArgs(bundle, outFile(), withAge()...)
		args[slices.Index(args, "--key")+1] = rootFile
		refused(t, args, 1, "not a break-glass key")
	})
	t.Run("refused_as_root_by_root_sign", func(t *testing.T) {
		// The worst mix-up: the break-glass public key listed as a root
		// and breakglass.age given to root sign as that root's key.
		c := newCeremonyInputs(t)
		writeTestFile(t, c.roots, readTestFile(t, bgPubPath))
		typeHashPrefix(t, c.out)
		code, _, stderr := run(t, "root", "sign", "--ca-pubkeys", c.caPubkeys, "--policy", c.policy, "--roots", c.roots,
			"--threshold", "1", "--out-dir", c.out, "--key", keyPath, "--passphrase-fd", passphraseFD(t, breakglassPassphrase))
		if code != 1 || !strings.Contains(stderr, `"CERTLEASE BREAK-GLASS KEY"`) || !strings.Contains(stderr, "nothing was signed") {
			t.Fatalf("root sign --key breakglass.age: exit %d, want 1 refusing the break-glass key file: %s", code, stderr)
		}
		for _, sigs := range []string{"bundle.json.sigs", "policy.json.sigs"} {
			if _, err := os.Lstat(filepath.Join(c.out, sigs)); !os.IsNotExist(err) {
				t.Fatalf("%s written", sigs)
			}
		}
	})
	t.Run("usage_errors", func(t *testing.T) {
		for _, args := range [][]string{
			signArgs(bundle, outFile()),
			signArgs(bundle, outFile(), withAge("--agent-key", agentFP)...),
			signArgs(bundle, outFile(), "--agent-key", agentFP, "--passphrase-fd", "3"),
			{"breakglass", "sign", "--bundle", bundle, "--pub", opPath, "--out", outFile(), "--agent-key", agentFP},
			{"breakglass"},
			{"breakglass", "rotate"},
		} {
			if code, _, stderr := run(t, args...); code != 2 {
				t.Errorf("%q: exit %d, want 2: %s", args, code, stderr)
			}
		}
	})
}
