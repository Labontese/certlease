package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Labontese/certlease/internal/agent/heartbeat"
)

// bgaSelf is this file, which cited_tests_exist does not read.
const bgaSelf = "breakglassaccount_runbook_test.go"

// bgaFamilies are the four families of test/distro/breakglass-account.sh,
// each a labelled command block of the runbook section.
var bgaFamilies = []string{"debian", "rhel", "alpine", "arch"}

// bgaInvocation is how the runbook runs a saved block: as root, under
// sh -eu, as CI runs the script under set -eu.
const bgaInvocation = "sh -eu breakglass-account.sh"

// bgaArm returns the lines of the script's arm for family: the lines
// between the label line `<family>)` and `;;`, their leading tab removed.
func bgaArm(t *testing.T, script, family string) []string {
	t.Helper()
	var arm []string
	in := false
	for _, l := range strings.Split(script, "\n") {
		switch {
		case !in && l == family+")":
			in = true
		case in && strings.TrimSpace(l) == ";;":
			return arm
		case in:
			arm = append(arm, strings.TrimPrefix(l, "\t"))
		}
	}
	t.Fatalf("breakglass-account.sh has no complete arm %s)", family)
	return nil
}

// bgaBlock returns the lines of the fenced block that follows the line
// `breakglass-account <family>` in sec.
func bgaBlock(t *testing.T, sec, family string) []string {
	t.Helper()
	lines := strings.Split(sec, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) != "breakglass-account "+family {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if !strings.HasPrefix(lines[j], "```") {
				continue
			}
			for k := j + 1; k < len(lines); k++ {
				if strings.HasPrefix(lines[k], "```") {
					return lines[j+1 : k]
				}
			}
			break
		}
	}
	t.Fatalf("the section has no fenced block after the line breakglass-account %s", family)
	return nil
}

// TestBreakglassAccountRunbook (03-14, B10): host-setup.md's section 'The
// break-glass account' says why the account exists and what it must be,
// its account commands are the ones CI runs
// (test/distro/breakglass-account.sh), it names the agent's check lines
// and every code of the account check with its fix, and it labels what CI
// exercises.
func TestBreakglassAccountRunbook(t *testing.T) {
	doc := htrbDoc(t, "host-setup.md")
	sec := htrbSection(doc, "## The break-glass account")
	if sec == "" {
		t.Fatal("host-setup.md has no section ## The break-glass account")
	}
	flat := htrbFlat(sec)
	t.Run("section_between_neighbours", func(t *testing.T) {
		manual, bg, removing := strings.Index(doc, "\n## Manual recovery\n"), strings.Index(doc, "\n## The break-glass account\n"), strings.Index(doc, "\n## Removing a host\n")
		if manual < 0 || bg < 0 || removing < 0 || manual >= bg || bg >= removing {
			t.Fatalf("headings at %d, %d, %d: want Manual recovery, then The break-glass account, then Removing a host", manual, bg, removing)
		}
		if end := strings.Index(doc, sec) + len(sec); !strings.HasPrefix(doc[end:], "\n## Removing a host\n") {
			t.Fatalf("the section does not end where ## Removing a host begins: %q", doc[end:min(end+60, len(doc))])
		}
	})
	t.Run("commands_match_ci", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join("..", "..", "test", "distro", "breakglass-account.sh"))
		if err != nil {
			t.Fatal(err)
		}
		for _, fam := range bgaFamilies {
			arm, block := bgaArm(t, string(b), fam), bgaBlock(t, sec, fam)
			if strings.Join(arm, "\n") != strings.Join(block, "\n") {
				t.Errorf("the runbook's block breakglass-account %s:\n%s\nis not the script's arm %s):\n%s", fam, strings.Join(block, "\n"), fam, strings.Join(arm, "\n"))
			}
			if len(block) == 0 || block[0] != "name="+defaultBreakglassAccount {
				t.Errorf("the block breakglass-account %s does not begin with name=%s, the agent's default account", fam, defaultBreakglassAccount)
			}
			if !strings.Contains(strings.Join(block, "\n"), "visudo -cf ") {
				t.Errorf("the block breakglass-account %s does not check the sudoers file with visudo -cf", fam)
			}
		}
	})
	t.Run("every_code_documented", func(t *testing.T) {
		for _, c := range heartbeat.BreakglassProblems() {
			item := htrbBetween(sec, "- `"+c+"`:", "\n- ")
			if i := strings.Index(item, "\n\n"); i >= 0 {
				item = item[:i] // the list's last item ends at the blank line
			}
			if item == "" {
				t.Errorf("no item - `%s`:", c)
				continue
			}
			if !strings.Contains(item, "Fix:") {
				t.Errorf("the item %s has no Fix: sentence", c)
			}
		}
	})
	t.Run("check_lines", func(t *testing.T) {
		usable := heartbeat.BreakglassText(&heartbeat.Breakglass{State: heartbeat.BreakglassUsable, Account: defaultBreakglassAccount})
		configured := heartbeat.BreakglassText(&heartbeat.Breakglass{State: heartbeat.BreakglassConfigured, Account: defaultBreakglassAccount, Problems: []string{"<codes>"}})
		htrbWant(t, "the check lines", sec, "`break-glass: "+heartbeat.BreakglassText(nil)+"`", "`break-glass: "+usable+"`",
			"`break-glass: configured: "+configured+"`", "`certlease-agent check`", "`certlease-agent preflight`", "`certlease host status`", "never counts as drift")
	})
	t.Run("block_lines_q3", func(t *testing.T) {
		htrbWant(t, "the block's login lines", sec, "`AuthenticationMethods publickey`", "`AuthorizedKeysFile none`", "`AuthorizedKeysCommand none`", "owner decision Q3", "`kbg1`")
	})
	t.Run("account_rules", func(t *testing.T) {
		htrbWant(t, "the account's rules", sec, "`/etc/passwd`", "NSS", "LDAP", "`breakglass_account_missing`", "uid 0", "A login shell",
			"`/etc/shadow`", "`certlease-breakglass ALL=(ALL) ALL`", "The agent does not read sudoers")
	})
	t.Run("password_on_stdin", func(t *testing.T) {
		htrbWant(t, "the password", sec, "standard input", "`chpasswd`", "never on a command line", "with echo off", "offline")
	})
	t.Run("invocation", func(t *testing.T) {
		// The blocks rely on being run as a file under sh -eu: pasted into
		// a shell, read takes the next pasted line and exit ends the shell.
		if !strings.Contains(sec, "\n```sh\n"+bgaInvocation+"\n```\n") {
			t.Errorf("the section has no fenced block holding exactly %q", bgaInvocation)
		}
		htrbWant(t, "the invocation", sec, "as the file `breakglass-account.sh`", "run it as root", "Do not paste a block into a shell", "UNVERIFIED: the terminal path")
	})
	t.Run("fail_closed", func(t *testing.T) {
		// Each block stops at its first failure even without set -e: every
		// line that can fail ends in || exit 1, the read in || : (so that
		// echo comes back on), and the sudoers file moves into place only
		// through visudo -cf && chmod && mv.
		for _, fam := range bgaFamilies {
			block := bgaBlock(t, sec, fam)
			var visudo bool
			for _, l := range block {
				switch {
				case strings.HasPrefix(l, "name="), l == "unset password", strings.HasPrefix(l, "if [ -t 0 ]; then "):
				case l == "IFS= read -r password || :":
				case strings.HasPrefix(l, "visudo -cf "):
					visudo = strings.Contains(l, " && chmod 0440 ") && strings.Contains(l, " && mv ") && strings.HasSuffix(l, " || exit 1")
				case !strings.HasSuffix(l, " || exit 1"):
					t.Errorf("the block breakglass-account %s: the line %q does not end in || exit 1", fam, l)
				}
			}
			if !visudo {
				t.Errorf("the block breakglass-account %s has no line visudo -cf ... && chmod 0440 ... && mv ... || exit 1", fam)
			}
			if !slices.Contains(block, `test -n "$password" || exit 1`) {
				t.Errorf("the block breakglass-account %s does not stop on an empty password", fam)
			}
		}
	})
	t.Run("sudo_install", func(t *testing.T) {
		htrbWant(t, "the sudo install", sec, "`apt-get install sudo`", "`dnf install sudo`", "`apk add sudo`", "`pacman -S sudo`")
	})
	t.Run("another_name", func(t *testing.T) {
		htrbWant(t, "another account name", sec, "`--breakglass-account NAME`", "systemctl edit certlease-agent", "not be the probe account")
	})
	t.Run("ci_labels", func(t *testing.T) {
		htrbWant(t, "the CI labels", sec, "Run in CI", "`TestDistroBreakglass`", "`TestBreakglassMatch`", "UNVERIFIED", "PAM faillock", "03-16")
	})
	t.Run("no_address_but_loopback", func(t *testing.T) {
		for _, a := range regexp.MustCompile(`([0-9]{1,3}\.){3}[0-9]{1,3}`).FindAllString(flat, -1) {
			if !strings.HasPrefix(a, "127.") {
				t.Errorf("the section names the address %s", a)
			}
		}
	})
	t.Run("cited_tests_exist", func(t *testing.T) {
		self, err := filepath.Abs(bgaSelf)
		if err != nil {
			t.Fatal(err)
		}
		var src strings.Builder
		err = filepath.WalkDir(filepath.Join("..", ".."), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == ".git" || d.Name() == ".planning") {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, "_test.go") {
				if abs, err := filepath.Abs(p); err == nil && abs == self {
					return nil
				}
				data, err := os.ReadFile(p) //nolint:gosec // G304: a test file of this repository
				if err != nil {
					return err
				}
				src.Write(data)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		all := src.String()
		if strings.Contains(all, "func TestBreakglassAccountRunbook(") {
			t.Fatal("the runbook test itself was read: a cited subtest name it quotes would satisfy the check")
		}
		cites := regexp.MustCompile("`(Test[A-Za-z0-9_]+)((?:/[a-z0-9_]+)*)`").FindAllStringSubmatch(sec, -1)
		if len(cites) == 0 {
			t.Fatal("the section cites no test")
		}
		for _, m := range cites {
			if !strings.Contains(all, "func "+m[1]+"(") {
				t.Errorf("the section cites %s, which no _test.go file defines", m[1])
			}
			for _, sub := range strings.Split(strings.TrimPrefix(m[2], "/"), "/") {
				if sub != "" && !strings.Contains(all, `"`+sub+`"`) {
					t.Errorf("the section cites %s%s, but no test names a subtest %q", m[1], m[2], sub)
				}
			}
		}
	})
}
