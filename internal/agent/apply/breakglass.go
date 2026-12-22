//go:build linux

package apply

import (
	"context"
	"path"

	"github.com/Labontese/certlease/internal/agent/execsite"
	"github.com/Labontese/certlease/internal/agent/heartbeat"
)

// The account check's own codes (03-14), beside the account guard's four
// (apply.go): the heartbeat's closed set is heartbeat.BreakglassProblems.
const (
	// CodeBreakglassShellMissing: the account's shell is not an existing
	// executable regular file under the root, or is a nologin or false
	// shell, so a login gets no shell.
	CodeBreakglassShellMissing = "breakglass_shell_missing"
	// CodeBreakglassLocked: the password field is locked (it starts with
	// "!"), so sudo refuses it, and so does sshd without PAM.
	CodeBreakglassLocked = "breakglass_account_locked"
	// CodeBreakglassPasswordUnusable: no password hash for sudo (empty,
	// "*", absent, or a shadow file that does not read or parse).
	CodeBreakglassPasswordUnusable = "breakglass_password_unusable"
	// CodeBreakglassExcluded: AllowUsers, DenyUsers, AllowGroups or
	// DenyGroups definitely exclude the account (ExcludedDefinite).
	CodeBreakglassExcluded = "breakglass_account_excluded"
)

// breakglassDecision is the account guard's one decision for the
// generation current names (03-14): that generation (nil for a current
// that is not the agent's or does not read), the account the drop-in's
// Match block names ("" for none), the guard's code when it withholds the
// block, and, for a withholding by foreignTrustBeforeBlock, where the
// foreign setting is. It writes and logs nothing: breakglassInForce
// records and logs it, and the account check reports the same code.
func (e *engine) breakglassDecision() (cur *Generation, account, withheld, where string) {
	cur, l, err := e.readCurrent()
	if err != nil || l.kind != linkAgent {
		return nil, "", "", ""
	}
	account, withheld = e.breakglassFor(cur)
	if account != "" {
		if where = e.foreignTrustBeforeBlock(account); where != "" {
			account, withheld = "", CodeBreakglassConfigNotEffective
		}
	}
	return cur, account, withheld, where
}

// breakglassStatus is the account check (03-14, planner decision
// "Configured is not usable"): nil while the generation current names
// holds no break-glass CA list; otherwise usable, or configured with the
// problems found, in heartbeat.BreakglassProblems' order:
//   - the guard's code when it withholds the block (breakglassDecision);
//     breakglass_account_missing and breakglass_account_privileged end the
//     check there, as the passwd line is missing or not to be trusted;
//   - the shell: the passwd line's shell must be an existing executable
//     regular file (checkProbeAccount's rule), not nologin or false;
//   - the password class (passwordClass): hash is usable, locked is
//     breakglass_account_locked, and everything else leaves sudo without a
//     password (breakglass_password_unusable);
//   - sshd -T -C user=<account> on the first loopback target of dump: a
//     definite exclusion is breakglass_account_excluded, and while the
//     block is not withheld it must be in force (blockEffectiveIn), else
//     breakglass_config_not_effective, as is a dump that failed (nil).
//
// It reads, runs sshd -T -C and writes nothing. The agent never reads
// sudoers (backlog).
func (e *engine) breakglassStatus(ctx context.Context, dump Dump) *heartbeat.Breakglass {
	cur, _, withheld, _ := e.breakglassDecision()
	if !holdsBreakglass(cur) {
		return nil
	}
	account := e.breakglassAccount()
	problems := map[string]bool{}
	if withheld != "" {
		problems[withheld] = true
	}
	if withheld != CodeBreakglassMissing && withheld != CodeBreakglassPrivileged {
		e.checkBreakglassAccount(ctx, account, dump, withheld == "", problems)
	}
	b := &heartbeat.Breakglass{State: heartbeat.BreakglassUsable, Account: account}
	for _, c := range heartbeat.BreakglassProblems() {
		if problems[c] {
			b.Problems = append(b.Problems, c)
		}
	}
	if len(b.Problems) > 0 {
		b.State = heartbeat.BreakglassConfigured
	}
	return b
}

// checkBreakglassAccount adds the shell, password and sshd problems of
// account to problems (breakglassStatus); block is whether the drop-in's
// Match block should be in force for it.
func (e *engine) checkBreakglassAccount(ctx context.Context, account string, dump Dump, block bool, problems map[string]bool) {
	// checkProbeAccount's good shell is nologin; here only a login shell
	// is: an existing executable that is neither nologin nor false.
	reason, line := checkProbeAccount(e.l.Root, account)
	if fields, ok := parsePasswdLine(line); reason != shellNotNologin || !ok || path.Base(fields[6]) == "false" {
		problems[CodeBreakglassShellMissing] = true
	}
	switch passwordClass(e.cfg.openShadow, e.l.Root, account, line).Class {
	case pwHash:
	case pwLocked:
		problems[CodeBreakglassLocked] = true
	default:
		problems[CodeBreakglassPasswordUnusable] = true
	}
	if dump == nil {
		problems[CodeBreakglassConfigNotEffective] = true
		return
	}
	laddr, lport, err := firstLoopback(dump)
	if err != nil {
		problems[CodeBreakglassConfigNotEffective] = true
		return
	}
	d, err := e.sshdDump(ctx, accountSpec(account, laddr, lport))
	if err != nil {
		problems[CodeBreakglassConfigNotEffective] = true
		return
	}
	if _, definite := ExcludedDefinite(d, account, e.l.Root); definite {
		problems[CodeBreakglassExcluded] = true
	}
	if block && blockEffectiveIn(e.l, d, account) != nil {
		problems[CodeBreakglassConfigNotEffective] = true
	}
}

// CheckBreakglass is the account check of the emergency account cfg
// serves on the host at l (breakglassStatus), for certlease-agent
// preflight and check: nil while no break-glass CA list is in force. It
// takes no lock and writes nothing; an sshd -T that fails is
// breakglass_config_not_effective.
func CheckBreakglass(ctx context.Context, cfg Config, l Layout) *heartbeat.Breakglass {
	if cfg.Exec == nil {
		cfg.Exec = execsite.ExecRunner{}
	}
	if cfg.Clock == nil {
		cfg.Clock = SystemClock{}
	}
	e := &engine{cfg: cfg, l: l, clock: cfg.Clock, stateFd: -1}
	cur, _, _, _ := e.breakglassDecision()
	if !holdsBreakglass(cur) {
		return nil
	}
	dump, err := e.sshdDump(ctx, "")
	if err != nil {
		dump = nil
	}
	return e.breakglassStatus(ctx, dump)
}

// BreakglassLine is the break-glass line certlease-agent preflight and
// check print on stderr (03-14), report only: "break-glass: -" while no
// break-glass CA list is in force, "break-glass: usable, account <a>", or
// "break-glass: configured: NOT USABLE (<problems>), account <a>".
func BreakglassLine(b *heartbeat.Breakglass) string {
	if b != nil && b.State == heartbeat.BreakglassConfigured {
		return "break-glass: configured: " + heartbeat.BreakglassText(b)
	}
	return "break-glass: " + heartbeat.BreakglassText(b)
}
