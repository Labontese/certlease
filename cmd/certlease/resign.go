package main

// certlease directory resign (04-07): after a root-signed successor policy
// changed the admins or their quorum, the installed directory is not
// authorized, and no edit may build on it. A re-sign is the next version
// with every list unchanged, signed by the admins in force. While a host's
// stored directory is unauthorized it takes, standalone, what the new
// admins sign at its stored version or higher, so the base must be right
// before anything is signed, and the server cannot say which one is: the
// base is the last directory_install entry of an export of the signer's
// own log, and the trust bundle SHA-256 from the ceremony says that the
// export is new enough. The served directory is only compared with it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/heartbeat"
	"github.com/Labontese/certlease/internal/audit"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/serverclient"
	"github.com/Labontese/certlease/internal/sshsig"
	"github.com/Labontese/certlease/internal/trust"
)

// resignFlags are the flags of a re-sign: the signer's log to build on,
// the trust bundle it must end under and, optionally, an earlier log it
// must extend.
type resignFlags struct{ export, bundleSHA, previous string }

func addResignFlags(fset *flag.FlagSet) *resignFlags {
	f := &resignFlags{}
	fset.StringVar(&f.export, "export", "", "an export of the signer's log, written on the signer host (certlease-signer export-log) after install-bundle")
	fset.StringVar(&f.bundleSHA, "bundle-sha256", "", "the SHA-256 of the trust bundle in force, which certlease-signer install-bundle printed and the ceremony transcript records; never from the server or the export")
	fset.StringVar(&f.previous, "previous", "", "an earlier export, or signed checkpoint, that the export's log must extend, as in certlease audit verify")
	return f
}

// checkSHA requires --bundle-sha256 to be a SHA-256, and lowercases it.
func (f *resignFlags) checkSHA(command string, stderr io.Writer) error {
	f.bundleSHA = strings.ToLower(f.bundleSHA)
	if b, err := hex.DecodeString(f.bundleSHA); err != nil || len(b) != 32 {
		_, _ = fmt.Fprintf(stderr, "%s: --bundle-sha256 wants the 64 hex digits of a SHA-256\n", command)
		return errUsage
	}
	return nil
}

// chosen says whether directory sign or install runs in re-sign mode, which
// the operator's flags choose and never the server's answer: --export and
// --bundle-sha256 go together, and --previous only with them.
func (f *resignFlags) chosen(command string, stderr io.Writer) (bool, error) {
	if f.export == "" && f.bundleSHA == "" && f.previous == "" {
		return false, nil
	}
	if f.export == "" || f.bundleSHA == "" {
		_, _ = fmt.Fprintf(stderr, "%s: --export and --bundle-sha256 go together, for a re-sign proposal (--previous only with them)\n", command)
		return false, errUsage
	}
	return true, f.checkSHA(command, stderr)
}

// resignNextFlags is how the printed next steps of a re-sign proposal name
// the flags: each admin passes their own export and the SHA-256 from the
// ceremony.
const resignNextFlags = " --export FILE --bundle-sha256 HEX"

// errResignChain is the signer's version-chain refusal of a re-sign.
// Running the same command again would build on the same export.
var errResignChain = errors.New("the signer refused the re-sign: another version was installed after the export was made, " +
	"so it does not follow the installed directory. That version can be this same re-sign, installed by another admin. " +
	"Make a new export on the signer host (certlease-signer export-log) and run certlease directory resign with it, " +
	"which says there is nothing to re-sign if the re-sign is installed; a proposal made from the old export is of no further use")

// resignation is a re-sign that passed every check (checkResign).
type resignation struct {
	// base is the last directory the export installs, with the signatures
	// the log holds, under the served, root-verified bundle and policy in
	// force. Its Signers are empty: those who signed it are signers.
	base *verifiedDirectory
	// earlier is the policy the log installed base under, and signers
	// its admins whose logged signatures verify over base.
	earlier *trust.Policy
	signers []string
	// next is the re-sign of base, and doc its canonical bytes.
	next *directory.Directory
	doc  []byte
	// lastEntry is the time of the export's last entry.
	lastEntry    time.Time
	withPrevious bool
	// installed: the server already serves doc.
	installed bool
}

// checkResign makes the nine checks of a re-sign, in this order, for
// directory resign and, with a re-sign proposal, directory sign and
// install. No directory is signed, and the server is only read from, until
// all pass. signs: the command signs, so the admin key must be one of the
// policy in force.
func checkResign(ctx context.Context, s *adminSession, f *resignFlags, signs bool) (*resignation, error) {
	const nothing = "Nothing was signed or installed"
	// 1. The export verifies on the saved pins, by this clock, and extends
	// --previous.
	if err := trust.CheckPins(s.cfg.TrustPins, s.cfg.TrustThreshold); err != nil {
		return nil, fmt.Errorf("the saved config's trust pins: %w; run certlease init again", err)
	}
	opts := audit.Options{Pins: s.cfg.TrustPins, Threshold: s.cfg.TrustThreshold, Now: uint64(max(auditClock().UnixMicro(), 0))} //nolint:gosec // G115: >= 0
	if f.previous != "" {
		var err error
		if opts.Previous, err = readPrevious(f.previous); err != nil {
			return nil, err
		}
	}
	rep, tap, err := readExport(f.export, opts)
	var fileErr *fs.PathError
	if errors.As(err, &fileErr) {
		return nil, fmt.Errorf("reading the export: %w. %s", err, nothing)
	}
	if err != nil {
		return nil, fmt.Errorf("the export %s does not verify on your saved trust pins: %w. %s", f.export, err, nothing)
	}
	// 2. It is this installation's.
	if err := serverclient.CheckInstallationPin(s.cfg.InstallationID, rep.Bundle.InstallationID, rep.Bundle.Version); err != nil {
		text := fmt.Sprintf("the export's trust bundle version %d names installation %s, but your saved config pins %s: "+
			"it is the log of another installation, or your config is not this installation's. %s",
			rep.Bundle.Version, installationText(rep.Bundle.InstallationID), installationText(s.cfg.InstallationID), nothing)
		// The sentinel's own text says the server named the ID; here the
		// export did.
		if errors.Is(err, serverclient.ErrInstallationNotPinned) {
			text = fmt.Sprintf("the export's trust bundle version %d names installation %s, and your saved config pins no installation ID. "+
				"Compare the ID with the installation ID on record (the ceremony transcript's Installation ID line, or the one your admin gives you), then run "+
				"`certlease init --force --server <URL> --tls-pin <pin> --root-pin <fp> [--root-pin ...] --threshold <n> --user <name> [--admin-key <your admin key>]` "+
				"(--force replaces the whole config; a config with no user takes the same line without --user and --admin-key). %s",
				rep.Bundle.Version, installationText(rep.Bundle.InstallationID), nothing)
		}
		return nil, &cliError{text: text, err: err}
	}
	// 3. A retired log key can sign a log up to the change that retired
	// it, and no further.
	if rep.EndsAtChange {
		return nil, fmt.Errorf("the export ends at trust bundle version %d, which changes the log key, so only the retired key vouches for it; "+
			"a genuine export does not end there, since install-bundle logs the new key's handover with the bundle. "+
			"Export the log again on the signer host. %s", rep.Bundle.Version, nothing)
	}
	// 4. The export is as new as the ceremony. Neither this refusal nor
	// the next prints a SHA-256: it could be copied into the flag.
	sum, err := bundleSHA256(rep.Bundle)
	if err != nil {
		return nil, err
	}
	if sum != f.bundleSHA {
		return nil, fmt.Errorf("the trust bundle in force at the end of the export (version %d) is not the one whose SHA-256 you gave with --bundle-sha256. "+
			"Export the log again on the signer host after certlease-signer install-bundle; if the export is from after it, "+
			"compare the value with the ceremony transcript. %s", rep.Bundle.Version, nothing)
	}
	// 5. So is the server, and its policy is the one in force.
	bundle, pol, err := verifiedTrust(ctx, s.client, s.cfg, s.stderr)
	if err != nil {
		return nil, err
	}
	served, err := bundleSHA256(bundle)
	if err != nil {
		return nil, err
	}
	if served != f.bundleSHA {
		why := "the server is behind, or withholds the newest bundle"
		if bundle.Version > rep.Bundle.Version {
			why = "a newer trust bundle is installed than the one the export and --bundle-sha256 are from. " +
				"Export the log again on the signer host and pass the SHA-256 from the transcript of that ceremony"
		}
		return nil, fmt.Errorf("the server serves trust bundle version %d, which is not the bundle you named with --bundle-sha256 (the export's version %d): %s. %s",
			bundle.Version, rep.Bundle.Version, why, nothing)
	}
	// 6. The key that signs is an admin of it.
	if signs && !isAdmin(pol, s.adminFP) {
		return nil, fmt.Errorf("the admin key %s is not an admin of policy version %d in force; pass --admin-key with one that is. %s", s.adminFP, pol.Version, nothing)
	}
	// 7. The log's last directory, with the log's signatures, is not
	// authorized. The served signatures are not read: a server can leave
	// one out.
	last := tap.last
	if last.doc == nil {
		return nil, fmt.Errorf("the export installs no directory, so there is nothing to re-sign. %s", nothing)
	}
	logged, err := directory.Parse(last.doc)
	if err != nil {
		return nil, fmt.Errorf("the last directory the export installs: %w", err)
	}
	if _, err := directory.VerifySignatures(last.doc, last.sigs, pol); err == nil && directory.CheckPolicy(logged, pol) == nil {
		return nil, fmt.Errorf("the admin quorum of policy version %d in force signed the last directory the export installs, version %d, "+
			"and it is within that policy: there is nothing to re-sign. %s", pol.Version, logged.Version, nothing)
	}
	// The re-sign: the next version, every list as logged.
	next, err := directory.Parse(last.doc) // a copy of logged
	if err != nil {
		return nil, err
	}
	next.Version, next.Prev, next.InstallationID = logged.Version+1, trust.SHA256Hex(last.doc), bundle.InstallationID
	next.Sort()
	doc, err := next.Canonical()
	if err != nil {
		return nil, err
	}
	// 8. The server serves those bytes, or already the re-sign of them.
	var ans serverclient.DirectoryAnswer
	if err := s.client.AdminJSON(ctx, http.MethodGet, serverclient.AdminDirectoryPath, nil, &ans, s.signer); err != nil {
		return nil, adminError(err, s, pol)
	}
	installed := bytes.Equal(ans.Directory, doc)
	if !installed && !bytes.Equal(ans.Directory, last.doc) {
		return nil, fmt.Errorf("the directory the server serves is not, byte for byte, version %d, the last the export installs: "+
			"the server is behind or serves other bytes, or an install followed the export. Export the log again on the signer host. %s",
			logged.Version, nothing)
	}
	// 9. It passes the signer's checks that are made here: structure,
	// installation and policy limits. The signer has further rules
	// (reserved names, what a host can render) that are not checked here.
	if err := next.Validate(); err != nil {
		return nil, fmt.Errorf("directory version %d would not be valid: %w. %s", next.Version, err, nothing)
	}
	if err := directory.CheckInstallation(next, bundle.InstallationID); err != nil {
		return nil, fmt.Errorf("directory version %d: %w. %s", next.Version, err, nothing)
	}
	if err := directory.CheckPolicy(next, pol); err != nil {
		return nil, fmt.Errorf("directory version %d, the re-sign of version %d, exceeds the root-signed policy version %d in force, so the signer would refuse it: %w. "+
			"A re-sign changes no list. If the admins in force signed version %d, an ordinary edit can bring it within the policy; "+
			"otherwise another root-signed policy with a fitting limit is needed. %s",
			next.Version, logged.Version, pol.Version, err, logged.Version, nothing)
	}
	// Who signed the base: under the policy the log installed it under.
	earlier, err := trust.ParsePolicy(last.policy)
	if err != nil {
		return nil, fmt.Errorf("the policy version %d of the export: %w", last.policyVersion, err)
	}
	signers, err := directory.VerifySignatures(last.doc, last.sigs, earlier)
	if err != nil {
		return nil, fmt.Errorf("directory version %d under policy version %d of the export: %w", logged.Version, earlier.Version, err)
	}
	return &resignation{
		base: &verifiedDirectory{Version: logged.Version, Doc: last.doc, Sigs: last.sigs, Dir: logged,
			Bundle: bundle, Policy: pol, SHA256: trust.SHA256Hex(last.doc)},
		earlier: earlier, signers: signers, next: next, doc: doc,
		lastEntry:    time.UnixMicro(int64(rep.LastTimeMicros)).UTC(), //nolint:gosec // G115: for display only
		withPrevious: f.previous != "", installed: installed,
	}, nil
}

// checkResignProposal is checkResign for directory sign and install: the
// proposal's bytes must also be the re-sign computed here. That one
// comparison covers version, prev and every other field.
func checkResignProposal(ctx context.Context, s *adminSession, p *proposal, f *resignFlags, signs bool) (*resignation, error) {
	r, err := checkResign(ctx, s, f, signs)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p.doc, r.doc) {
		return nil, fmt.Errorf("proposal %s is not, byte for byte, the re-sign of version %d computed from your export "+
			"(directory version %d, every list unchanged). Nothing was signed or installed. If the proposal was made from another export, "+
			"find out which of the two logs is right before using either", p.dir, r.base.Version, r.next.Version)
	}
	return r, nil
}

// warnHostsAboveBase warns of each host whose status reports a directory
// above the base of the re-sign, or the base's version with other bytes
// (04-07, Q-F03b): the re-sign, one above the base, may not reach it. A
// host that reports the re-sign itself is not named. The status comes
// through the server, so this helps an operator of an honest server and is
// no control against another; it refuses nothing.
func warnHostsAboveBase(ctx context.Context, s *adminSession, r *resignation, stdout io.Writer) {
	ans, err := fetchHostsStatus(ctx, s, r.base.Policy)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "The hosts' status could not be read, so the check for hosts above directory version %d did not run: %s\n",
			r.base.Version, safe(err.Error()))
		return
	}
	next := heartbeat.Doc{Version: r.next.Version, SHA256: trust.SHA256Hex(r.doc)}
	for _, row := range ans.Hosts {
		if row.Heartbeat == nil {
			continue
		}
		d := row.Heartbeat.Status.Directory
		if d == next || d.Version < r.base.Version || d.Version == r.base.Version && d.SHA256 == r.base.SHA256 {
			continue
		}
		_, _ = fmt.Fprintf(stdout, "Warning: host %s reports directory version %d (SHA-256 %s): above version %d, the base of this re-sign, "+
			"or other bytes at that version. Stop and find out why before you go on: the signer may have been restored from an older backup "+
			"and have lost an install (run this again with --previous and an earlier export), or the host was given a directory the signer never installed.\n",
			safe(row.Name), d.Version, safe(d.SHA256), r.base.Version)
	}
}

// bundleSHA256 is the SHA-256 of b's canonical bytes, the one
// certlease-signer install-bundle prints.
func bundleSHA256(b *trust.Bundle) (string, error) {
	doc, err := b.Canonical()
	if err != nil {
		return "", err
	}
	return trust.SHA256Hex(doc), nil
}

// isAdmin says whether fp is the fingerprint of an admin key of pol.
func isAdmin(pol *trust.Policy, fp string) bool {
	return slices.ContainsFunc(pol.Admins, func(a trust.AdminKey) bool {
		pub, err := trust.ParseKey(a.Key)
		return err == nil && ssh.FingerprintSHA256(pub) == fp
	})
}

// printExport prints how new the export is.
func (r *resignation) printExport(stdout io.Writer) {
	_, _ = fmt.Fprintf(stdout, "The export of the signer's log: last entry at %s.\n", r.lastEntry.Format(time.RFC3339Nano))
	if !r.withPrevious {
		_, _ = io.WriteString(stdout, "Without --previous, a signer restored from an older backup is not detected.\n")
	}
}

// print prints what an admin is asked to sign, all of it, and where it
// comes from.
func (r *resignation) print(stdout io.Writer) {
	r.printExport(stdout)
	var b strings.Builder
	fmt.Fprintf(&b, "Directory version %d, the last the export installs (SHA-256 %s), was installed under policy version %d and is signed by:\n",
		r.base.Version, r.base.SHA256, r.earlier.Version)
	for _, fp := range r.signers {
		fmt.Fprintf(&b, "  %s %s\n", adminNameOf(r.earlier, fp), fp)
	}
	fmt.Fprintf(&b, "Directory version %d signs it again under policy version %d in force. Its whole content:\n", r.next.Version, r.base.Policy.Version)
	for _, line := range directory.Diff(nil, r.next) {
		b.WriteString("  " + line + "\n")
	}
	fmt.Fprintf(&b, "Only version, prev and installation_id may differ from version %d; every list is copied from the signer's log.\n", r.base.Version)
	fmt.Fprintf(&b, "SHA-256 of directory version %d: %s\n", r.next.Version, trust.SHA256Hex(r.doc))
	_, _ = io.WriteString(stdout, b.String())
}

// nothingToSign refuses to sign a re-sign the server already serves.
func (r *resignation) nothingToSign() error {
	return fmt.Errorf("there is nothing to sign: the server already serves directory version %d (SHA-256 %s), the re-sign of version %d. "+
		"That the signer has installed it is the server's word; the signer's audit log is the proof",
		r.next.Version, trust.SHA256Hex(r.doc), r.base.Version)
}

// runDirectoryResign is certlease directory resign --export FILE
// --bundle-sha256 HEX [--previous FILE] [--yes] [--out DIR]
// [--admin-key FP] (04-07): it checks (checkResign), prints the whole
// version to be signed, asks, and installs it or, above quorum 1 or with
// --out, writes a proposal for the other admins.
func runDirectoryResign(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("directory resign", flag.ContinueOnError)
	fset.SetOutput(stderr)
	ef := addEditFlags(fset)
	rf := addResignFlags(fset)
	if pos, err := parseInterspersed(fset, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	if rf.export == "" || rf.bundleSHA == "" {
		_, _ = fmt.Fprintln(stderr, "directory resign: --export and --bundle-sha256 are required. --export FILE is an export of the signer's log, "+
			"written on the signer host with certlease-signer export-log after install-bundle; --bundle-sha256 HEX is the SHA-256 "+
			"certlease-signer install-bundle printed, as the ceremony transcript records it, never from the server or the export")
		return errUsage
	}
	if err := rf.checkSHA("directory resign", stderr); err != nil {
		return err
	}
	s, err := openAdminSession(*ef.adminKey, stderr)
	if err != nil {
		return err
	}
	defer s.close()
	r, err := checkResign(ctx, s, rf, true)
	if err != nil {
		return err
	}
	if r.installed {
		return r.nothingToSign()
	}
	version := r.next.Version
	proposal := ""
	if r.base.Policy.AdminQuorum > 1 || *ef.out != "" {
		if proposal, err = proposalTarget(*ef.out, version); err != nil {
			return err
		}
	}
	r.print(stdout)
	warnHostsAboveBase(ctx, s, r, stdout)
	if err := confirmSign(*ef.yes, version, stdout); err != nil {
		return err
	}
	sig, err := sshsig.Sign(rand.Reader, s.signer, directory.Namespace, r.doc)
	if err != nil {
		return fmt.Errorf("sign directory version %d with %s: %w", version, s.adminFP, err)
	}
	if proposal != "" {
		return writeProposal(stdout, proposal, r.base, version, r.doc, sig, resignNextFlags)
	}
	return installVersion(ctx, s, r.base, editOpts{Chain: errResignChain}, stdout, version, r.doc, sig)
}
