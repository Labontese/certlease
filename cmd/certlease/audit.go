package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/audit"
	"github.com/Labontese/certlease/internal/tlog"
	"github.com/Labontese/certlease/internal/trust"
)

func init() {
	register(command{
		Name:    "audit",
		Summary: "audit log operations (verify)",
		Run:     runAudit,
	})
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: certlease audit verify --pin SHA256:... [--pin ...] --threshold N [--installation-id ID | --any-installation] [--previous FILE] [--json] EXPORT.jsonl")
		return errUsage
	}
	switch args[0] {
	case "verify":
		return runAuditVerify(ctx, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "certlease audit: unknown subcommand %q\n", args[0])
		return errUsage
	}
}

// verifyResult is the --json output of audit verify.
type verifyResult struct {
	OK       bool              `json:"ok"`
	Entries  uint64            `json:"entries"`
	Root     string            `json:"root"`
	Issued   int               `json:"issued"`
	Refusals uint64            `json:"refusals"` // logged individually + summarized
	Logged   uint64            `json:"refusals_logged"`
	Summed   uint64            `json:"refusals_summarized"`
	Kinds    map[string]uint64 `json:"kinds"`
	ByCA     map[string]int    `json:"issued_by_ca"`
	Bundle   uint64            `json:"bundle_version"`
	Policy   uint64            `json:"policy_version"`
	LogKey   string            `json:"log_key"`               // fingerprint, from the root-signed bundle
	Anchor   uint64            `json:"anchor_bundle_version"` // the trust bundle whose root set the pins name
	// PendingNegativeProbes counts the negative probe certificates that no
	// published KRL lists yet (03-10c, owner answer P2); omitted when zero.
	PendingNegativeProbes int `json:"pending_negative_probes,omitempty"`
	// InstallationID is the installation ID of the trust bundle in force
	// at the end of the log, "" when it names none (03-14c, F05).
	InstallationID string `json:"installation_id"`
	// LastEntryMicros is the last entry's leaf time (03-14c, F10).
	LastEntryMicros uint64 `json:"last_entry_time_micros"`
	// CheckpointKey is the fingerprint of the log key that signed the
	// final checkpoint, and EndsAtChange says the export ends at a
	// log-key change, whose seal that checkpoint is (03-13b).
	CheckpointKey string `json:"checkpoint_key"`
	EndsAtChange  bool   `json:"ends_at_change"`
	// LastDirectoryVersion and LastDirectorySHA256 are the version and the
	// lowercase hex SHA-256 of the bytes of the last directory the log
	// installs, "" and 0 when it installs none (04-07), a reading aid:
	// certlease directory resign reads the export itself.
	LastDirectoryVersion uint64 `json:"last_directory_version"`
	LastDirectorySHA256  string `json:"last_directory_sha256"`
	// LastKRLStatesInstalled says that the last KRL of the log states the
	// directory installed at its end (04-07b).
	LastKRLStatesInstalled bool `json:"last_krl_states_installed_directory"`
}

// auditClock is the clock of audit verify and revoke recover, which they
// pass to audit.Verify as Options.Now (03-14c, F10); tests set it.
var auditClock = time.Now

func runAuditVerify(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var pins stringList
	fs.Var(&pins, "pin", "SHA256 fingerprint of an offline root key, obtained out of band (repeatable, required; the only trust anchor). The pins name the root set of one trust bundle in the log (the anchor), for example the current roots after a rotation; the log key and CA keys come from the root-signed bundles chained to it")
	threshold := fs.Int("threshold", 0, "root signatures the anchor bundle needs (required; must equal that bundle's threshold)")
	previousPath := fs.String("previous", "", "an earlier signed checkpoint, or an earlier export, that this log must extend")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	installationID := fs.String("installation-id", "", "the installation ID this export must be the log of: 32 lowercase hex digits, from the ceremony transcript's Installation ID line (03-14c, F05)")
	var anyInstallation bool
	fs.BoolVar(&anyInstallation, "any-installation", false, "verify without binding the result to one installation; the output still names the installation (03-14c, Q-C7)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 || len(pins) == 0 || *threshold < 1 {
		_, _ = fmt.Fprintln(stderr, "audit verify: at least one --pin, --threshold N (N >= 1) and exactly one export file are required")
		return errUsage
	}
	if *installationID != "" && !trust.IsInstallationID(*installationID) {
		_, _ = fmt.Fprintln(stderr, "audit verify: --installation-id wants 32 lowercase hex digits")
		return errUsage
	}
	if *installationID != "" && anyInstallation {
		_, _ = fmt.Fprintln(stderr, "audit verify: --installation-id and --any-installation exclude each other")
		return errUsage
	}
	opts := audit.Options{Pins: pins, Threshold: *threshold, InstallationID: *installationID,
		Now: uint64(max(auditClock().UnixMicro(), 0))} //nolint:gosec // G115: >= 0
	if *previousPath != "" {
		var err error
		if opts.Previous, err = readPrevious(*previousPath); err != nil {
			return err
		}
	}
	rep, tap, err := readExport(fs.Arg(0), opts)
	if err != nil {
		return err
	}
	// Q-C7 (03-14c, F05): an installation-bound log is never verified
	// unbound by default. This runs before either output, so --json
	// prints nothing either.
	if rep.Bundle != nil && rep.Bundle.InstallationID != "" && *installationID == "" && !anyInstallation {
		return fmt.Errorf("audit verify: the trust bundle in force (v%d) names installation %s: pass --installation-id with the installation ID you have on record (the ceremony transcript's Installation ID line), or --any-installation to verify without binding the result to one installation",
			rep.Bundle.Version, rep.Bundle.InstallationID)
	}
	res := verifyResultOf(rep)
	res.LastDirectoryVersion, res.LastDirectorySHA256 = tap.version, tap.sha256
	if *asJSON {
		enc := json.NewEncoder(stdout)
		return enc.Encode(res)
	}
	if err := printVerifyOK(stdout, res, rep); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "anchored: the pinned roots are the root set of trust bundle v%d\n", res.Anchor); err != nil {
		return err
	}
	var installation string
	switch {
	case res.InstallationID == "":
		installation = "installation id: none (the trust bundle in force names none)\n"
	case *installationID != "":
		installation = "installation id: " + res.InstallationID + " (checked against --installation-id)\n"
	default:
		installation = "installation id: " + res.InstallationID + " (not checked: --any-installation)\n"
	}
	if _, err := io.WriteString(stdout, installation); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "last entry time: %s (entry %d)\n",
		time.UnixMicro(int64(res.LastEntryMicros)).UTC().Format(time.RFC3339Nano), res.Entries-1); err != nil { //nolint:gosec // G115: for display only
		return err
	}
	if err := printCheckpointSigner(stdout, res); err != nil {
		return err
	}
	if err := printLastDirectory(stdout, res); err != nil {
		return err
	}
	if _, err := io.WriteString(stdout,
		"not checked: that each issuance was authorized by the policy's admins (the log keeps their evidence, not the signed request it covers)\n"); err != nil {
		return err
	}
	return printKRLStates(stdout, rep)
}

// printKRLStates prints the line saying whether the last KRL of the log
// states the directory installed at its end, and if not, what it states
// instead (04-07b).
func printKRLStates(w io.Writer, rep *audit.Report) error {
	st := rep.LastKRLStatement
	var says string
	switch {
	case rep.LastKRL == nil:
		says = "no (this log publishes no KRL)"
	case st == nil:
		says = "no (it states nothing)"
	case rep.LastKRLStatesInstalled && st.DirectoryVersion == 0:
		says = "yes (that none is installed)"
	case rep.LastKRLStatesInstalled:
		says = fmt.Sprintf("yes (v%d)", st.DirectoryVersion)
	case st.DirectoryVersion == 0:
		says = "no (it states that none is installed)"
	default:
		says = fmt.Sprintf("no (it states directory v%d)", st.DirectoryVersion)
	}
	_, err := fmt.Fprintf(w, "last KRL states the installed directory: %s\n", says)
	return err
}

// printVerifyOK prints the OK line and, when the log holds host
// certificates (03-09), the line "host certificates: N" after it, then,
// when it holds machine certificates (03-11b, b-C12), "machine
// certificates: N", then,
// when it holds probe certificates (03-10c, owner answer P2), the line
// "probe certificates: N, negative probes no published KRL lists yet: M".
// issued counts admin issuances (issue entries) only; login certificates,
// directory installs, host and probe certificates are the counts of their
// own kinds. The two certificate counts need no JSON field, since Kinds
// carries them; the pending negatives do (pending_negative_probes),
// because no count of Kinds says which negatives a published KRL lists.
func printVerifyOK(w io.Writer, res verifyResult, rep *audit.Report) error {
	if _, err := fmt.Fprintf(w, "OK: %d entries, root %s, issued %d (user %d, host %d, machine %d), login certificates %d, directory installs %d, refusals %d, trust bundle v%d, policy v%d, log key %s\n",
		res.Entries, res.Root, res.Issued, res.ByCA["user"], res.ByCA["host"], res.ByCA["machine"],
		rep.Counts[tlog.KindLoginIssue], rep.Counts[tlog.KindDirectoryInstall],
		res.Refusals, res.Bundle, res.Policy, res.LogKey); err != nil {
		return err
	}
	if n := rep.Counts[tlog.KindHostIssue]; n > 0 {
		if _, err := fmt.Fprintf(w, "host certificates: %d\n", n); err != nil {
			return err
		}
	}
	if n := rep.Counts[tlog.KindMachineIssue]; n > 0 {
		if _, err := fmt.Fprintf(w, "machine certificates: %d\n", n); err != nil {
			return err
		}
	}
	if n := rep.Counts[tlog.KindProbeIssue]; n > 0 {
		if _, err := fmt.Fprintf(w, "probe certificates: %d, negative probes no published KRL lists yet: %d\n", n, res.PendingNegativeProbes); err != nil {
			return err
		}
	}
	// CA key generations (03-12), before the caller's anchored line.
	if n := rep.Counts[tlog.KindCAGeneration]; n > 0 {
		if _, err := fmt.Fprintf(w, "CA generations: %d\n", n); err != nil {
			return err
		}
	}
	return nil
}

// printCheckpointSigner prints the line naming the log key that signed the
// final checkpoint (03-13b, owner decision 2026-12-11). An export that
// ends at a log-key change is vouched for by the old key alone: its final
// checkpoint is the change's seal, and the new key signed nothing in it.
func printCheckpointSigner(w io.Writer, res verifyResult) error {
	var err error
	if res.EndsAtChange {
		_, err = fmt.Fprintf(w, "checkpoint signed by: %s (the previous log key: this export ends at trust bundle v%d, which changes the log key to %s, "+
			"so its final checkpoint is the old key's seal and the new key has signed nothing in this export)\n", res.CheckpointKey, res.Bundle, res.LogKey)
	} else {
		_, err = fmt.Fprintf(w, "checkpoint signed by: %s (the log key of the trust bundle in force)\n", res.CheckpointKey)
	}
	return err
}

// printLastDirectory prints the line naming the last directory the log
// installs, or that it installs none (04-07). It is a reading aid:
// certlease directory resign reads the export itself.
func printLastDirectory(w io.Writer, res verifyResult) error {
	if res.LastDirectorySHA256 == "" {
		_, err := io.WriteString(w, "last installed directory: none (this log installs no directory)\n")
		return err
	}
	_, err := fmt.Fprintf(w, "last installed directory: v%d, sha256 %s\n", res.LastDirectoryVersion, res.LastDirectorySHA256)
	return err
}

// readExport verifies the export in path (audit.Verify under opts) and
// returns its report with what the export installs last, noted by the tap
// from the very lines that were verified: the file is read once (04-07).
// audit verify and a re-sign (checkResign) read an export this way.
func readExport(path string, opts audit.Options) (*audit.Report, *directoryTap, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	tap := &directoryTap{}
	rep, err := audit.Verify(io.TeeReader(f, tap), opts)
	if err != nil {
		return nil, nil, err
	}
	return rep, tap, nil
}

// directoryTap is the io.Writer an export is teed into while audit.Verify
// reads it (04-07): it splits the stream into lines as audit.Verify's
// scanner does and keeps, for the last directory_install entry in log
// order, what a re-sign builds on, with the entry's version and the SHA-256
// of its directory bytes, all taken from the leaf itself
// (tlog.DecodeDirectoryInstallBody), the bytes the checkpoint's Merkle
// root covers. So they come from the same bytes that were verified, read
// once, and never from a second read of the file.
//
// Only a verification that succeeds is followed by the tap's result. That
// verification has read to the end of the file, has refused any line it
// cannot parse, any entry out of order and any entry the checkpoint does
// not cover, and requires the checkpoint line to be the last, which is
// never an entry, so no line left in the tap's buffer at the end is one
// that matters. A line the tap itself cannot read is therefore one
// audit.Verify has refused, and it is skipped.
type directoryTap struct {
	pending []byte
	version uint64
	sha256  string
	// policy is the policy of the last bundle_install entry taken, and
	// last the last directory_install entry.
	policy []byte
	last   loggedDirectory
}

// loggedDirectory is a directory_install entry as the log holds it (doc is
// nil when the log holds none): the directory bytes, the signatures it was
// installed with, the policy version the entry records and that policy's
// bytes, from the bundle_install entry in force at that point.
type loggedDirectory struct {
	doc, sigs     []byte
	policyVersion uint64
	policy        []byte
}

func (t *directoryTap) Write(p []byte) (int, error) {
	t.pending = append(t.pending, p...)
	for {
		i := bytes.IndexByte(t.pending, '\n')
		if i < 0 {
			return len(p), nil
		}
		t.note(t.pending[:i])
		t.pending = t.pending[i+1:]
	}
}

// note takes one export line: a bundle_install entry puts its policy in
// force, a directory_install entry becomes the last.
func (t *directoryTap) note(line []byte) {
	var l audit.ExportLine
	if json.Unmarshal(line, &l) != nil || l.Leaf == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(l.Leaf)
	if err != nil {
		return
	}
	leaf, err := tlog.DecodeLeaf(raw)
	if err != nil {
		return
	}
	switch leaf.Kind {
	case tlog.KindBundleInstall:
		if body, err := tlog.DecodeBundleInstallBody(leaf.Body); err == nil {
			t.policy = body.Policy
		}
	case tlog.KindDirectoryInstall:
		if body, err := tlog.DecodeDirectoryInstallBody(leaf.Body); err == nil {
			t.version, t.sha256 = body.Version, trust.SHA256Hex(body.Directory)
			t.last = loggedDirectory{doc: body.Directory, sigs: body.Sigs, policyVersion: body.PolicyVersion, policy: t.policy}
		}
	}
}

// verifyResultOf is the summary of rep that the text and JSON outputs
// share (the log key is "" when rep has none).
func verifyResultOf(rep *audit.Report) verifyResult {
	res := verifyResult{
		OK:       true,
		Entries:  rep.Size,
		Root:     base64.StdEncoding.EncodeToString(rep.Root),
		Issued:   rep.Serials,
		Refusals: rep.Counts[tlog.KindRefusal] + rep.SummarizedRefusals,
		Logged:   rep.Counts[tlog.KindRefusal],
		Summed:   rep.SummarizedRefusals,
		Kinds:    map[string]uint64{},
		ByCA:     rep.IssuedByCA,
		Bundle:   rep.BundleVersion,
		Policy:   rep.PolicyVersion,
		Anchor:   rep.AnchorVersion,

		PendingNegativeProbes: rep.PendingNegativeProbes,

		LastKRLStatesInstalled: rep.LastKRLStatesInstalled,
	}
	if rep.LogKey != nil {
		res.LogKey = ssh.FingerprintSHA256(rep.LogKey)
	}
	if rep.CheckpointKey != nil {
		res.CheckpointKey = ssh.FingerprintSHA256(rep.CheckpointKey)
	}
	res.EndsAtChange = rep.EndsAtChange
	if rep.Bundle != nil {
		res.InstallationID = rep.Bundle.InstallationID
	}
	res.LastEntryMicros = rep.LastTimeMicros
	for k, n := range rep.Counts {
		res.Kinds[k.String()] = n
	}
	return res
}

// readPrevious returns the signed checkpoint in path: either a checkpoint
// note as written by certlease, or an earlier export, whose final
// checkpoint line is used. The note is verified later, against the log key
// of the root-signed bundle.
func readPrevious(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("{")) {
		return data, nil
	}
	last := trimmed[bytes.LastIndexByte(trimmed, '\n')+1:]
	var line audit.ExportLine
	if err := json.Unmarshal(last, &line); err != nil || line.Checkpoint == "" {
		return nil, fmt.Errorf("--previous %s: the last line of the export is not a checkpoint line", path)
	}
	return []byte(line.Checkpoint), nil
}
