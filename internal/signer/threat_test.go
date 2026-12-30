package signer

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/trust"
	"github.com/Labontese/certlease/internal/wire"
)

// The Phase 4 threat harness (04-01). docs/security/threat-matrix.md is the
// single table of threat rows; threatGate reads each row's status from it at
// test time, so the status column decides whether a threat test runs, is
// skipped or must fail. Every test here drives the signer's real install,
// login and revoke paths, as a compromised server or a malicious admin
// would, and never a fake.

const (
	// threatMatrixPath is the document, relative to this package.
	threatMatrixPath = "../../docs/security/threat-matrix.md"
	// threatRedEnv, set to "1", runs the red rows (which fail until their
	// owning plan builds the defence).
	threatRedEnv = "CERTLEASE_THREAT_RED"
	// threatHeading opens the table in the document.
	threatHeading = "## Threat rows"
)

// threatRow is one row of the table.
type threatRow struct {
	id, adversary, level, threat, test, plan, status, waits string
	tests, plans                                            []string
	line                                                    int
}

var (
	threatStatuses = []string{"green", "red", "skeleton", "planned"}
	threatLevels   = []string{"signer", "CLI", "agent"}
	// threatAdversaries maps the letter in a row ID to the adversary the
	// document names in that row.
	threatAdversaries = map[string]string{"A": "malicious admin", "B": "compromised server", "D": "signer.db writer", "L": "log operator"}
	threatIDRE        = regexp.MustCompile(`^T4-([ABDL])[0-9]+[a-z]?$`)
	threatPlanRE      = regexp.MustCompile(`^04-[0-9]{2}$`)
	threatTestRE      = regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
)

// threatHeader is the one header line the table opens with.
var threatHeader = []string{"ID", "Adversary", "Level", "Threat", "Test", "Plan", "Status", "Waits on"}

// threatRuleCellRE matches one cell of the rule line under the header.
var threatRuleCellRE = regexp.MustCompile(`^:?-{3,}:?$`)

// parseThreatRows reads the table under threatHeading. The table is the
// first run of lines that start with a pipe: exactly one header, exactly one
// rule, then the rows, until a blank line or the next heading. Every other
// table line is a problem: a line that is indented, a second header or rule
// (their cells are not an ID), a line after the table ended, a row whose ID,
// level, status or plan is malformed. A row that has the right number of
// cells is still returned, so threatGate can find it.
func parseThreatRows(text string) (rows []threatRow, problems []string) {
	const (
		before = iota // no table line yet
		header        // the header was read
		body          // the rule was read; rows follow
		ended         // a blank line ended the table
	)
	seen := map[string]bool{}
	state := before
	in := false
	bad := func(line int, msg string) { problems = append(problems, "line "+strconv.Itoa(line)+": "+msg) }
	for i, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := i + 1
		if l == threatHeading {
			in = true
			continue
		}
		if !in {
			continue
		}
		if strings.HasPrefix(l, "#") {
			break
		}
		trimmed := strings.TrimSpace(l)
		switch {
		case trimmed == "":
			if state != before {
				state = ended
			}
			continue
		case !strings.HasPrefix(trimmed, "|"):
			if state != before {
				state = ended
			}
			continue
		}
		if state == ended {
			bad(line, "a table line after the table ended")
			continue
		}
		if l != trimmed {
			bad(line, "the table line is indented or has trailing space")
		}
		cells := strings.Split(strings.Trim(trimmed, "|"), "|")
		for j := range cells {
			cells[j] = strings.TrimSpace(cells[j])
		}
		switch state {
		case before:
			if !slices.Equal(cells, threatHeader) {
				bad(line, "the first table line is not the header "+strings.Join(threatHeader, " | "))
			}
			state = header
			continue
		case header:
			if len(cells) != len(threatHeader) || slices.ContainsFunc(cells, func(c string) bool { return !threatRuleCellRE.MatchString(c) }) {
				bad(line, "the second table line is not the rule under the header")
			}
			state = body
			continue
		}
		if len(cells) != 8 {
			bad(line, strconv.Itoa(len(cells))+" cells, want 8")
			continue
		}
		r := threatRow{id: cells[0], adversary: cells[1], level: cells[2], threat: cells[3], test: cells[4],
			plan: cells[5], status: cells[6], waits: cells[7], line: line}
		for _, m := range threatTestRE.FindAllStringSubmatch(r.test, -1) {
			r.tests = append(r.tests, m[1])
		}
		for p := range strings.SplitSeq(r.plan, ",") {
			r.plans = append(r.plans, strings.TrimSpace(p))
		}
		problems = append(problems, r.problems(seen)...)
		rows = append(rows, r)
	}
	return rows, problems
}

// problems reports what is malformed about r; seen holds the IDs of the
// rows before it.
func (r threatRow) problems(seen map[string]bool) []string {
	var out []string
	bad := func(msg string) { out = append(out, "line "+strconv.Itoa(r.line)+" ("+r.id+"): "+msg) }
	m := threatIDRE.FindStringSubmatch(r.id)
	switch {
	case m == nil:
		bad("the ID does not match T4-[ABDL][0-9]+[a-z]?")
	case seen[r.id]:
		bad("the ID is not unique")
	case r.adversary != threatAdversaries[m[1]]:
		bad("the adversary is " + strconv.Quote(r.adversary) + ", want " + strconv.Quote(threatAdversaries[m[1]]) + " for the letter in the ID")
	}
	seen[r.id] = true
	if !slices.Contains(threatLevels, r.level) {
		bad("the level " + strconv.Quote(r.level) + " is none of signer, CLI and agent")
	}
	if !slices.Contains(threatStatuses, r.status) {
		bad("the status " + strconv.Quote(r.status) + " is none of green, red, skeleton and planned")
	}
	for _, p := range r.plans {
		if !threatPlanRE.MatchString(p) {
			bad("the plan " + strconv.Quote(p) + " is not 04-NN")
		}
	}
	if r.threat == "" || r.waits == "" {
		bad("the threat and waits-on cells must not be empty")
	}
	if r.status != "planned" && len(r.tests) == 0 {
		bad("a " + r.status + " row names no test")
	}
	if m != nil {
		for _, name := range r.tests {
			if !threatTestNameOK(r.id, name) {
				bad("the test " + name + " starts with TestThreat, so it must be TestThreat" + strings.TrimPrefix(r.id, "T4-") +
					" followed by nothing or by a suffix that starts with an upper-case letter")
			}
		}
	}
	return out
}

// threatTestNameOK is the naming rule of the document: a test name that
// starts with TestThreat must be TestThreat plus the row's own ID without
// "T4-", followed by nothing or by a suffix that starts with an upper-case
// letter (TestThreatA1Socket is a name of T4-A1; TestThreatA10 is not, nor
// TestThreatA13a). A name that does not start with TestThreat is allowed:
// a later plan names its own test.
func threatTestNameOK(id, name string) bool {
	if !strings.HasPrefix(name, "TestThreat") {
		return true
	}
	rest, ok := strings.CutPrefix(name, "TestThreat"+strings.TrimPrefix(id, "T4-"))
	if !ok {
		return false
	}
	return rest == "" || rest[0] >= 'A' && rest[0] <= 'Z'
}

// loadThreatRows reads and parses the document once per test binary.
var loadThreatRows = sync.OnceValues(func() ([]threatRow, []string) {
	doc, err := os.ReadFile(threatMatrixPath) //nolint:gosec // G304: a fixed path under docs/
	if err != nil {
		return nil, []string{"cannot read " + threatMatrixPath + ": " + err.Error()}
	}
	return parseThreatRows(string(doc))
})

// threatGate is the first call of every threat test. It acts on the status
// of the row id in the document: green runs, red is skipped unless
// CERTLEASE_THREAT_RED=1, skeleton and planned are skipped, and a row the
// document lacks fails the test.
func threatGate(t *testing.T, id string) {
	t.Helper()
	rows, problems := loadThreatRows()
	i := slices.IndexFunc(rows, func(r threatRow) bool { return r.id == id })
	if i < 0 {
		t.Fatalf("the threat %s has no row in %s (problems reading it: %q)", id, threatMatrixPath, problems)
	}
	r := rows[i]
	owners := "plan " + strings.Join(r.plans, " and ")
	switch threatDecision(r.status, os.Getenv(threatRedEnv) == "1") {
	case gateRun:
	case gateSkip:
		if r.status == "red" {
			t.Skipf("%s is a red row owned by %s; set %s=1 to run it", id, owners, threatRedEnv)
		}
		t.Skipf("%s is a %s row owned by %s; its test is not written yet", id, r.status, owners)
	default:
		t.Fatalf("the threat %s has the status %q in %s", id, r.status, threatMatrixPath)
	}
}

// gateAction is what threatGate does with a test.
type gateAction int

const (
	gateRun  gateAction = iota // the test body runs
	gateSkip                   // the test is skipped
	gateFail                   // the test fails: the status is unknown
)

// threatDecision is threatGate's decision for a row of the given status,
// with the red rows enabled (CERTLEASE_THREAT_RED=1) or not: green runs;
// red runs only when enabled; skeleton and planned are skipped; any other
// status fails. TestThreatDecision pins it for every status.
func threatDecision(status string, redEnabled bool) gateAction {
	switch status {
	case "green":
		return gateRun
	case "red":
		if redEnabled {
			return gateRun
		}
		return gateSkip
	case "skeleton", "planned":
		return gateSkip
	default:
		return gateFail
	}
}

// threatMustBeGreen lists the rows that must be green in the document. A
// green test that silently stops running (its row set back to planned, say)
// leaves the package passing, so TestThreatMatrix fails when a row listed
// here is not green, and when a green row is missing from the list. Flipping
// a row to green therefore also means adding it here.
var threatMustBeGreen = []string{"T4-A1", "T4-A14"}

// gateCall is one call of threatGate in a test file.
type gateCall struct {
	id  string // empty when the argument is not a string literal
	pos token.Position
}

// scanThreatSources parses every _test.go file of this directory, whatever
// its build tags, and returns its top-level Test functions and every
// threatGate call.
func scanThreatSources(t *testing.T) (funcs map[string]bool, gates []gateCall) {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files in this directory: %v", err)
	}
	funcs = map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Test") {
				funcs[fd.Name.Name] = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "threatGate" {
				return true
			}
			g := gateCall{pos: fset.Position(call.Pos())}
			if len(call.Args) == 2 {
				if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					g.id, _ = strconv.Unquote(lit.Value)
				}
			}
			gates = append(gates, g)
			return true
		})
	}
	return funcs, gates
}

// TestThreatMatrix (04-01) guards the table in one direction only: the
// document must be well formed, a green row must name tests that exist, and
// every threatGate call must name a row. A red, skeleton or planned row may
// lag behind main, so a later plan that makes a row pass does not have to
// edit the document in the same pull request.
func TestThreatMatrix(t *testing.T) {
	rows, problems := loadThreatRows()
	funcs, gates := scanThreatSources(t)

	t.Run("rows_parse", func(t *testing.T) {
		if len(rows) == 0 {
			t.Fatalf("%s has no rows under %q", threatMatrixPath, threatHeading)
		}
		for _, p := range problems {
			t.Errorf("%s: %s", threatMatrixPath, p)
		}
	})

	t.Run("green_rows_have_tests", func(t *testing.T) {
		for _, r := range rows {
			if r.status != "green" {
				continue
			}
			if len(r.tests) == 0 {
				t.Errorf("%s: the green row %s names no test", threatMatrixPath, r.id)
			}
			for _, name := range r.tests {
				if !funcs[name] {
					t.Errorf("%s:%d: the green row %s names %s, which is no test function in this directory", threatMatrixPath, r.line, r.id, name)
				}
			}
		}
	})

	t.Run("gated_ids_have_rows", func(t *testing.T) {
		if len(gates) == 0 {
			t.Fatal("no threatGate call found: the scan is broken")
		}
		for _, g := range gates {
			switch {
			case g.id == "":
				t.Errorf("%s: threatGate must be called with a string literal ID", g.pos)
			case !slices.ContainsFunc(rows, func(r threatRow) bool { return r.id == g.id }):
				t.Errorf("%s: threatGate(%q) has no row in %s", g.pos, g.id, threatMatrixPath)
			}
		}
	})

	t.Run("green_rows_are_pinned", func(t *testing.T) {
		for _, id := range threatMustBeGreen {
			i := slices.IndexFunc(rows, func(r threatRow) bool { return r.id == id })
			switch {
			case i < 0:
				t.Errorf("%s has no row, but threatMustBeGreen lists it", id)
			case rows[i].status != "green":
				t.Errorf("%s:%d: %s is %s, but threatMustBeGreen lists it: its test no longer runs", threatMatrixPath, rows[i].line, id, rows[i].status)
			}
		}
		for _, r := range rows {
			if r.status == "green" && !slices.Contains(threatMustBeGreen, r.id) {
				t.Errorf("%s:%d: %s is green but not in threatMustBeGreen; add it to the list in threat_test.go", threatMatrixPath, r.line, r.id)
			}
		}
	})
}

// TestThreatDecision pins threatGate's decision for every status, with and
// without CERTLEASE_THREAT_RED: a gate that skips a green row would leave
// every other test passing.
func TestThreatDecision(t *testing.T) {
	for _, tc := range []struct {
		status  string
		off, on gateAction // red rows disabled, enabled
	}{
		{"green", gateRun, gateRun},
		{"red", gateSkip, gateRun},
		{"skeleton", gateSkip, gateSkip},
		{"planned", gateSkip, gateSkip},
		{"", gateFail, gateFail},
		{"Green", gateFail, gateFail},
		{"done", gateFail, gateFail},
	} {
		if got := threatDecision(tc.status, false); got != tc.off {
			t.Errorf("status %q without %s: decision %d, want %d", tc.status, threatRedEnv, got, tc.off)
		}
		if got := threatDecision(tc.status, true); got != tc.on {
			t.Errorf("status %q with %s=1: decision %d, want %d", tc.status, threatRedEnv, got, tc.on)
		}
	}
}

// TestThreatTestNameRule pins the naming rule of the document, on both
// sides: what it must allow and what it must refuse.
func TestThreatTestNameRule(t *testing.T) {
	for _, tc := range []struct {
		id, name string
		ok       bool
	}{
		{"T4-A1", "TestThreatA1", true},
		{"T4-A1", "TestThreatA1Socket", true},
		{"T4-A13a", "TestThreatA13a", true},
		{"T4-A13a", "TestThreatA13aTwin", true},
		{"T4-A14", "TestApprovalRoleLogin", true}, // a name outside TestThreat is the owning plan's own
		{"T4-A1", "TestThreatA10", false},         // another row's ID
		{"T4-A1", "TestThreatA13a", false},
		{"T4-A1", "TestThreatA1socket", false}, // the suffix starts with a lower-case letter
		{"T4-A13", "TestThreatA13a", false},
		{"T4-A1", "TestThreatB1", false},
		{"T4-A1", "TestThreat", false},
		{"T4-A1", "TestThreatA", false},
	} {
		if got := threatTestNameOK(tc.id, tc.name); got != tc.ok {
			t.Errorf("threatTestNameOK(%q, %q) = %v, want %v", tc.id, tc.name, got, tc.ok)
		}
	}
}

// threatTable is a document whose table has the given lines under the
// heading, for TestThreatParse.
func threatTable(lines ...string) string {
	return "# Title\n\n" + threatHeading + "\n\n" + strings.Join(lines, "\n") + "\n\n## Notes\n\n| T4-A99 | after the table |\n"
}

// TestThreatParse (04-01): the parser accepts exactly one header and one
// rule, first in the table, and reports every other table line.
func TestThreatParse(t *testing.T) {
	const (
		hdr  = "| ID | Adversary | Level | Threat | Test | Plan | Status | Waits on |"
		rule = "|---|---|---|---|---|---|---|---|"
		good = "| T4-A1 | malicious admin | signer | an attack | `TestThreatA1` | 04-01 | green | none |"
	)
	row := func(id string) string { return strings.Replace(good, "T4-A1 ", id+" ", 1) }
	for _, tc := range []struct {
		name  string
		doc   string
		rows  int
		wants string // a substring of one problem; empty means none
	}{
		{"valid", threatTable(hdr, rule, good), 1, ""},
		{"two_rows", threatTable(hdr, rule, good, strings.NewReplacer("T4-A1 ", "T4-A2 ", "TestThreatA1`", "TestThreatA2`").Replace(good)), 2, ""},
		{"empty_id", threatTable(hdr, rule, row("")), 1, "the ID does not match"},
		{"dash_id", threatTable(hdr, rule, row("-")), 1, "the ID does not match"},
		{"header_id", threatTable(hdr, rule, row("ID")), 1, "the ID does not match"},
		{"rule_like_row", threatTable(hdr, rule, "|---|---|---|---|---|---|---|---|"), 1, "the ID does not match"},
		{"indented_row", threatTable(hdr, rule, " "+good), 1, "indented"},
		{"second_header", threatTable(hdr, rule, good, hdr), 2, "the ID does not match"},
		{"second_rule", threatTable(hdr, rule, rule, good), 2, "the ID does not match"},
		{"missing_rule", threatTable(hdr, good), 0, "the second table line is not the rule"},
		{"no_header", threatTable(good, rule), 0, "the first table line is not the header"},
		{"wrong_header", threatTable(strings.Replace(hdr, "Adversary", "Who", 1), rule, good), 1, "the first table line is not the header"},
		{"short_row", threatTable(hdr, rule, "| T4-A1 | malicious admin |"), 0, "2 cells, want 8"},
		{"row_after_blank_line", threatTable(hdr, rule, good, "", good), 1, "after the table ended"},
		{"duplicate_id", threatTable(hdr, rule, good, good), 2, "not unique"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, problems := parseThreatRows(tc.doc)
			if len(rows) != tc.rows {
				t.Errorf("%d rows, want %d (problems: %q)", len(rows), tc.rows, problems)
			}
			switch {
			case tc.wants == "" && len(problems) != 0:
				t.Errorf("problems %q, want none", problems)
			case tc.wants != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wants) }):
				t.Errorf("problems %q, want one with %q", problems, tc.wants)
			}
		})
	}
}

// widenedDirectory is loginDirectory with alice added to role dev, which
// until now only carol holds: a successor that widens who may log in, and
// the document the T4-A rows try to install without the quorum or timelock.
func widenedDirectory(pk *passkeys, version uint64, prev string) *directory.Directory {
	d := loginDirectory(pk, version, prev)
	for i := range d.Roles {
		if d.Roles[i].Name == "dev" {
			d.Roles[i].Users = []string{"alice", "carol"}
		}
	}
	d.Sort()
	return d
}

// opsLoginReq is e.loginReq for role ops only. Once alice also holds dev, a
// request without roles asks for both, and principals_mismatch would refuse
// it for a reason that has nothing to do with the attack.
func (e *logEnv) opsLoginReq(t *testing.T, user string) *wire.LoginIssueRequest {
	t.Helper()
	req := e.loginReq(t, user)
	req.Roles = []string{"ops"}
	return req
}

// devLoginReq is a login of user for role dev and its principal.
func (e *logEnv) devLoginReq(t *testing.T, user string) *wire.LoginIssueRequest {
	t.Helper()
	req := e.loginReq(t, user)
	req.Roles = []string{"dev"}
	req.Principals = []string{"role:dev"}
	return req
}

// TestThreatA1 (T4-A1, 04-01): under admin quorum 2, a widening directory
// signed by one admin is refused directory_quorum_not_met, and so is one
// admin's signature given twice; the installed version, its bytes and every
// login stay as before. The twin installs the same bytes with two distinct
// admins, so a refusal cannot come from a broken document. The audit export
// verifies after each step.
func TestThreatA1(t *testing.T) {
	threatGate(t, "T4-A1")
	pk := newPasskeys(t)
	fx := NewFixture(t, 3, 2)
	e := newLoginEnv(t, pk, fx, true, true) // version 1, signed by admins 0 and 1
	if p := e.s.policy; p.AdminQuorum != 2 || len(p.Admins) != 3 {
		t.Fatalf("the policy in force has quorum %d of %d admins, want 2 of 3", p.AdminQuorum, len(p.Admins))
	}
	v1 := e.s.GetDirectory()
	if v1.Version != 1 || !v1.Authorized {
		t.Fatalf("the installed directory is version %d (authorized %v), want 1", v1.Version, v1.Authorized)
	}
	doc, err := widenedDirectory(pk, 2, trust.SHA256Hex(v1.Directory)).Canonical()
	if err != nil {
		t.Fatal(err)
	}

	// stillVersion1 requires everything an install by one admin must not
	// change: the installed version and bytes, the old grant (alice may log
	// in for ops, not for the widened dev) and a verifying audit export.
	stillVersion1 := func(t *testing.T) {
		t.Helper()
		e.wantDirectory(t, 1, v1.Directory, v1.Sigs, true)
		e.refuseLogin(t, approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil), "role_not_granted")
		e.mustLogin(t, approve(t, pk.eddsa, e.opsLoginReq(t, "alice"), nil))
		e.verifyExport()
	}
	stillVersion1(t) // before any attack

	t.Run("one_admin_widening_refused", func(t *testing.T) {
		for _, a := range fx.Admins {
			e.refuseInstall(t, &wire.InstallDirectoryRequest{Directory: doc, Sigs: signDoc(t, doc, a)}, "directory_quorum_not_met")
		}
		stillVersion1(t)
	})

	t.Run("same_admin_twice_refused", func(t *testing.T) {
		sigs := append(signDoc(t, doc, fx.Admins[0]), signDoc(t, doc, fx.Admins[0])...)
		e.refuseInstall(t, &wire.InstallDirectoryRequest{Directory: doc, Sigs: sigs}, "directory_quorum_not_met")
		stillVersion1(t)
	})

	t.Run("two_admins_install", func(t *testing.T) {
		sigs := signDoc(t, doc, fx.Admins[0], fx.Admins[2])
		resp := e.installDirectory(t, doc, sigs)
		if resp.Version != 2 {
			t.Fatalf("installed version %d, want 2", resp.Version)
		}
		e.wantDirectory(t, 2, doc, sigs, true)
		// The widening took effect only now.
		c := e.mustLogin(t, approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil))
		if !slices.Equal(c.ValidPrincipals, []string{"role:dev"}) {
			t.Fatalf("the widened login holds principals %v, want [role:dev]", c.ValidPrincipals)
		}
		e.verifyExport()
	})
}

// The red rows (04-01). Each body states an attack that works against
// today's API and fails on an assertion, with the message prefix "RED
// (T4-..)", until the owning plan builds the defence. A body is written to
// the API as it is; the owning plan may reshape it, or rename a refusal, in
// its own commit, and the row stays.

// threatTimelock is the timelock the red bodies of 04-09 put in the policy.
const threatTimelock = 3600 * time.Second

// threatTimelockMargin is how long before the timelock runs out a red body
// still expects a refusal: 30 s, far above the microseconds the ticking
// clock moves between the install and the check.
const threatTimelockMargin = 30 * time.Second

// newTimelockEnv is a signer under a policy that names the login RP and a
// timelock of threatTimelock, with one admin at quorum 1, a settable clock
// and loginDirectory version 1 installed. The signer reads no timelock
// today; the body asserts that the policy in force carries it, so a lost
// policy edit cannot look like the gap the row describes. newLoginEnv would
// replace the policy edit, so the environment is built here.
func newTimelockEnv(t *testing.T) (e *logEnv, pk *passkeys, clock *tickingClock) {
	t.Helper()
	pk = newPasskeys(t)
	fx := NewFixture(t, 1, 1)
	fx.PolicyEdit = func(p *trust.Policy) {
		p.WebAuthn = &trust.WebAuthnRP{RPID: loginRP, Origins: []string{loginOrigin}}
		p.TimelockSeconds = uint64(threatTimelock / time.Second) //nolint:gosec // G115: a positive constant
	}
	clock = &tickingClock{now: time.Unix(time.Now().Unix(), 0), tick: true}
	e = newLogEnvClock(t, fx, clock.Now)
	doc, sigs := signDirectory(t, loginDirectory(pk, 1, trust.GenesisPrev), fx.Admins[0])
	e.installDirectory(t, doc, sigs)
	if got := e.s.policy.TimelockSeconds; got != uint64(threatTimelock/time.Second) { //nolint:gosec // G115: a positive constant
		t.Fatalf("the policy in force has timelock_seconds %d, want %v", got, threatTimelock)
	}
	if v := e.s.GetDirectory(); v.Version != 1 || !v.Authorized {
		t.Fatalf("the installed directory is version %d (authorized %v), want 1", v.Version, v.Authorized)
	}
	return e, pk, clock
}

// loginRefused runs req through the signer's dispatch path and reports the
// refusal detail, or "" when the login was issued.
func (e *logEnv) loginRefused(req *wire.LoginIssueRequest) string {
	if _, er := e.s.loginOrRefuse(context.Background(), Peer{UID: 1000}, req); er != nil {
		return er.Message
	}
	return ""
}

// TestThreatA2 (T4-A2, 04-09): a single admin at quorum 1 signs a widening
// while the policy sets a timelock. A login for the widened role before the
// timelock has run out must be refused; after it, the login is issued. Today
// the signer reads no timelock, so the first login is issued.
func TestThreatA2(t *testing.T) {
	threatGate(t, "T4-A2")
	e, pk, clock := newTimelockEnv(t)
	v1 := e.s.GetDirectory()
	// Controls: alice may log in for ops, and dev is not hers yet.
	e.mustLogin(t, approve(t, pk.eddsa, e.opsLoginReq(t, "alice"), nil))
	e.refuseLogin(t, approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil), "role_not_granted")

	doc, sigs := signDirectory(t, widenedDirectory(pk, 2, trust.SHA256Hex(v1.Directory)), e.fx.Admins[0])
	// The clock is read just before the install and moves one microsecond
	// per read, so every time below is measured from the install.
	installedAt := clock.Now()
	e.installDirectory(t, doc, sigs) // a staged install is acceptable; 04-09 decides what an install answers

	if detail := e.loginRefused(approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil)); detail == "" {
		t.Fatalf("RED (T4-A2): a login for the widened role was issued right after the install, with timelock_seconds %d in force; want it refused until the timelock has run out", e.s.policy.TimelockSeconds)
	}
	// Shortly before the timelock runs out, measured from the install: a
	// delay shorter than the policy's (60 s, say) would let this login
	// through. The margin is far above what the ticking clock can move.
	clock.set(installedAt.Add(threatTimelock-threatTimelockMargin), true)
	if detail := e.loginRefused(approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil)); detail == "" {
		t.Fatalf("RED (T4-A2): a login for the widened role was issued %v after the install, %v before the timelock of %d s runs out; want it refused until then", threatTimelock-threatTimelockMargin, threatTimelockMargin, e.s.policy.TimelockSeconds)
	}
	clock.set(installedAt.Add(threatTimelock+time.Second), true)
	e.mustLogin(t, approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil))
}

// TestThreatA3 (T4-A3, 04-09): a widening is pending, and the admins install
// a narrowing built on the version in force. The widened grant must never be
// issued, before or after the timelock.
//
// This body picks one of 04-09's semantics: the narrowing reuses the staged
// widening's version number, with prev the SHA-256 of the version in force.
// 04-09 decides the numbering and rewrites the body if it chooses otherwise.
// The order matters: the narrowing install is the first assertion, so that
// the row fails on it today (directory_version_chain) and not on the timelock.
func TestThreatA3(t *testing.T) {
	threatGate(t, "T4-A3")
	e, pk, clock := newTimelockEnv(t)
	v1 := e.s.GetDirectory()
	prev := trust.SHA256Hex(v1.Directory)
	wdoc, wsigs := signDirectory(t, widenedDirectory(pk, 2, prev), e.fx.Admins[0])
	installedAt := clock.Now()
	e.installDirectory(t, wdoc, wsigs)

	narrowed := loginDirectory(pk, 2, prev)
	for i := range narrowed.Users {
		if narrowed.Users[i].Name == "carol" {
			narrowed.Users[i].Status = directory.StatusDisabled
		}
	}
	narrowed.Sort()
	ndoc, nsigs := signDirectory(t, narrowed, e.fx.Admins[0])
	if _, er := e.s.installDirectoryOrRefuse(context.Background(), Peer{UID: 1000}, &wire.InstallDirectoryRequest{Directory: ndoc, Sigs: nsigs}); er != nil {
		t.Fatalf("RED (T4-A3): the narrowing built on version 1 was refused %s; want it installed while the widening is pending", er.Message)
	}

	if detail := e.loginRefused(approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil)); detail == "" {
		t.Fatal("RED (T4-A3): a login for the widened role was issued while the widening was pending behind a narrowing")
	}
	// Just after the timelock, and a day later: a defence that delays the
	// widening for longer than the policy says, but ignores the narrowing,
	// would still refuse at the first of these.
	for _, after := range []time.Duration{threatTimelock + time.Second, 24 * time.Hour} {
		clock.set(installedAt.Add(after), true)
		if detail := e.loginRefused(approve(t, pk.eddsa, e.devLoginReq(t, "alice"), nil)); detail == "" {
			t.Fatalf("RED (T4-A3): %v after the install a login for the widened role was issued, although a narrowing replaced the widening", after)
		}
	}
	// Control: the refusals above are not a clock or a request fault.
	e.mustLogin(t, approve(t, pk.eddsa, e.opsLoginReq(t, "alice"), nil))
}

// TestThreatA5 (T4-A5, 04-09): one document that grants alice a role and
// removes another role at once must be refused directory_mixed_change, so a
// widening cannot ride past the timelock inside a change that also narrows.
// The refusal name is the planner's; 04-09 may rename it. Today the document
// installs.
func TestThreatA5(t *testing.T) {
	threatGate(t, "T4-A5")
	e, pk, _ := newTimelockEnv(t)
	v1 := e.s.GetDirectory()
	mixed := widenedDirectory(pk, 2, trust.SHA256Hex(v1.Directory))
	mixed.Roles = slices.DeleteFunc(mixed.Roles, func(r directory.Role) bool { return r.Name == "ops" })
	doc, err := mixed.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	sigs := signDoc(t, doc, e.fx.Admins[0])

	// The document is otherwise installable: it parses, follows version 1,
	// fits the policy and can be rendered, so a refusal below can only come
	// from the mix of a grant and a removal.
	parsed, err := directory.Parse(doc)
	if err != nil {
		t.Fatalf("the mixed document does not parse: %v", err)
	}
	if err := errors.Join(directory.CheckSuccessorBytes(v1.Directory, doc), directory.CheckPolicy(parsed, e.s.policy), directory.CheckRenderable(parsed, e.s.directory)); err != nil {
		t.Fatalf("the mixed document is not installable for another reason: %v", err)
	}

	_, er := e.s.installDirectoryOrRefuse(context.Background(), Peer{UID: 1000}, &wire.InstallDirectoryRequest{Directory: doc, Sigs: sigs})
	if er == nil {
		t.Fatal("RED (T4-A5): a document that grants a role and removes another installed; want the refusal directory_mixed_change")
	}
	if er.Message != "directory_mixed_change" {
		t.Fatalf("RED (T4-A5): the mixed document was refused %s, want directory_mixed_change", er.Message)
	}
	e.wantDirectory(t, 1, v1.Directory, v1.Sigs, true)

	// Twin: the removal alone is not what the rule refuses, so a defence
	// that refuses every document that removes a role does not pass.
	removal := loginDirectory(pk, 2, trust.SHA256Hex(v1.Directory))
	removal.Roles = slices.DeleteFunc(removal.Roles, func(r directory.Role) bool { return r.Name == "ops" })
	rdoc, rsigs := signDirectory(t, removal, e.fx.Admins[0])
	e.installDirectory(t, rdoc, rsigs)
	e.wantDirectory(t, 2, rdoc, rsigs, true)
}

// TestThreatA13a (T4-A13a, 04-11): a user is revoked and a login of that
// user, before the directory that disables them is installed, must be
// refused. Today it is issued: TestRevokeSubject/
// revoke_user_login_between_revoke_and_disable pins that gap on purpose, and
// 04-11 changes that leaf when it builds the barrier.
func TestThreatA13a(t *testing.T) {
	threatGate(t, "T4-A13a")
	e := newSubjectEnv(t)
	e.login(t, "alice") // the login path works before the revoke
	e.revoke(t, e.signedRevoke(t, &wire.RevokeRequest{Target: wire.TargetSubject, SubjectKind: wire.SubjectUser, Subject: "alice"}))
	e.login(t, "bob") // and for a user who was not revoked, after it
	if detail := e.loginRefused(approve(t, e.pk.eddsa, e.loginReq(t, "alice"), nil)); detail == "" {
		t.Fatal("RED (T4-A13a): a revoked user logged in again before the directory that disables them was installed; want the login refused")
	}
}

// The skeleton rows (04-01). Each test names the attack its owning plan
// must write, and fails if its row is marked green while it has no body.

// TestThreatA4 (T4-A4, 04-09): a pending change must not survive a cancel
// signed by one admin when the quorum asks for more, and a cancel by a key
// that is no admin must change nothing.
func TestThreatA4(t *testing.T) {
	threatGate(t, "T4-A4")
	t.Fatal("no body yet; 04-09 defines the API")
}

// TestThreatA6 (T4-A6, 04-12): a browser identity must not become admin X
// without X's own signature, also when the rest of the quorum signs.
func TestThreatA6(t *testing.T) {
	threatGate(t, "T4-A6")
	t.Fatal("no body yet; 04-12 defines the API")
}

// TestThreatA7 (T4-A7, 04-13): a requester must not approve their own JIT
// request, neither directly nor through a second account they control.
func TestThreatA7(t *testing.T) {
	threatGate(t, "T4-A7")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatA8 (T4-A8, 04-13): one approval must yield one certificate, also
// when the record of its use is deleted from the state database.
func TestThreatA8(t *testing.T) {
	threatGate(t, "T4-A8")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatA9 (T4-A9, 04-13): a request edited after its approval
// (principals, lifetime, roles or subject) must not be honoured. Waits on
// the owner's answer about how a JIT request is bound to a key.
func TestThreatA9(t *testing.T) {
	threatGate(t, "T4-A9")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatA10 (T4-A10, 04-13): a JIT certificate must not outlive its
// approval, and an expired approval must not be redeemed. Waits on the
// owner's answer about the JIT windows.
func TestThreatA10(t *testing.T) {
	threatGate(t, "T4-A10")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatA11 (T4-A11, 04-13): an approval must stop counting once its
// approver has left the approver group.
func TestThreatA11(t *testing.T) {
	threatGate(t, "T4-A11")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatA12 (T4-A12, 04-11): one admin must not lift a revocation at
// quorum 2, and nobody may lift the revocation of a CA, ops or log key. Waits
// on the owner's answer about the scope of an un-revoke.
func TestThreatA12(t *testing.T) {
	threatGate(t, "T4-A12")
	t.Fatal("no body yet; 04-11 defines the API")
}

// TestThreatA13b (T4-A13b, 04-11): a directory that keeps a revoked subject
// active must not take effect without the timelock.
func TestThreatA13b(t *testing.T) {
	threatGate(t, "T4-A13b")
	t.Fatal("no body yet; 04-11 defines the API")
}

// TestThreatB1 (T4-B1, 04-13): a compromised server must not mark a request
// approved without an approver's assertion.
func TestThreatB1(t *testing.T) {
	threatGate(t, "T4-B1")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatB2 (T4-B2, 04-13): an assertion given for a login must not be
// accepted as an approval.
func TestThreatB2(t *testing.T) {
	threatGate(t, "T4-B2")
	t.Fatal("no body yet; 04-13 defines the API")
}

// TestThreatD1 (T4-D1, 04-06): a signer.db set back to an earlier signed
// state must not start without an anchor at least as new. The plan that
// writes this body writes the twin beside it: a legitimate restore by the
// recover-revocations procedure, after which the restored KRL's log index
// equals the copy certlease-server kept, with a valid anchor, must start. A
// restart from a snapshot is exactly what such a restore does, so no body
// here decides between the two. Waits on the owner's answer about a
// witnessed start.
func TestThreatD1(t *testing.T) {
	threatGate(t, "T4-D1")
	t.Fatal("no body yet; 04-06 defines the API")
}

// TestThreatD2 (T4-D2, 04-09 and 04-11): a writer of signer.db who deletes
// pending changes or subject barriers must not make the signer forget them:
// the start rebuilds both from the log.
func TestThreatD2(t *testing.T) {
	threatGate(t, "T4-D2")
	t.Fatal("no body yet; 04-09 and 04-11 define the API")
}

// TestThreatD3 (T4-D3, 04-06): a signer.db rolled back to a state that lost
// revocations must not sign a KRL or a checkpoint before its start is
// anchored. The plan that writes this body writes the twin beside it: a
// legitimate restore with a valid anchor, as described at TestThreatD1, must
// still publish. Waits on the owner's answer about a witnessed start.
func TestThreatD3(t *testing.T) {
	threatGate(t, "T4-D3")
	t.Fatal("no body yet; 04-06 defines the API")
}
