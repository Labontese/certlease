//go:build linux

package apply

import (
	"context"

	"github.com/Labontese/certlease/internal/agent/heartbeat"
)

// The account check's own codes (03-14).
const (
	CodeBreakglassShellMissing     = "breakglass_shell_missing"
	CodeBreakglassLocked           = "breakglass_account_locked"
	CodeBreakglassPasswordUnusable = "breakglass_password_unusable"
	CodeBreakglassExcluded         = "breakglass_account_excluded"
)

// CheckBreakglass is the emergency account's check (03-14; a stub until
// the check lands).
func CheckBreakglass(_ context.Context, _ Config, _ Layout) *heartbeat.Breakglass { return nil }

// BreakglassLine is the line preflight and check print (a stub until the
// check lands).
func BreakglassLine(_ *heartbeat.Breakglass) string { return "" }
