//go:build linux

package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/certlease/internal/agent/execsite"
	"github.com/Labontese/certlease/internal/agent/heartbeat"
	probecert "github.com/Labontese/certlease/internal/agent/probe"
	"github.com/Labontese/certlease/internal/agent/spool"
	"github.com/Labontese/certlease/internal/agent/state"
	certpkg "github.com/Labontese/certlease/internal/cert"
	"github.com/Labontese/certlease/internal/directory"
	"github.com/Labontese/certlease/internal/krl"
	"github.com/Labontese/certlease/internal/trust"
)

// The break-glass files in every generation (03-14, B6a).

// bgTrio is the three break-glass file names.
var bgTrio = []string{BreakglassCAFile, BreakglassPrincipalsFile, BreakglassKRLFile}

// bgKey is the i-th test break-glass key (seeds no other fixture uses).
func bgKey(t testing.TB, i byte) ssh.PublicKey {
	t.Helper()
	return seedKey(t, 160+i).PublicKey()
}

func bgEntry(pub ssh.PublicKey) *trust.KeyEntry {
	return &trust.KeyEntry{Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: "software"}
}

// bgLine is the CA-list line of a break-glass key.
func bgLine(pub ssh.PublicKey) string { return trust.FormatKey(pub) + "\n" }

// bgPrincipals is the rendered break-glass principals file.
const bgPrincipals = breakglassHeader + certpkg.BreakglassPrincipal + "\n"

// bgBaseSpec is the main content the break-glass generations share: CA 0
// and account acc0 with principal p0.
func bgBaseSpec() spec {
	var s spec
	s.cas[0] = true
	s.princ[0][0] = true
	return s
}

// bgVerified is the model universe's verified state for s, with the
// break-glass key bg (nil: no field) and a main KRL of version krlVersion.
func bgVerified(t testing.TB, u *universe, s spec, bg ssh.PublicKey, krlVersion uint64) *state.Verified {
	t.Helper()
	v := u.verified(t, s)
	if bg != nil {
		v.Bundle.Breakglass = bgEntry(bg)
	}
	if krlVersion != 1 {
		kb, err := krl.Encode(krl.Set{}, krlVersion, time.Unix(1793000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		v.Next.KRL = kb
	}
	return v
}

// bgRender renders s with the break-glass key bg for the model's host.
func bgRender(t testing.TB, u *universe, s spec, bg ssh.PublicKey, krlVersion uint64) *Generation {
	t.Helper()
	g, err := Render(bgVerified(t, u, s, bg, krlVersion), []ssh.PublicKey{u.host}, RenderAt{Now: newFakeClock().Now()})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// trioWhole is the break-glass trio as sshd acts on it: a key line in
// breakglass_ca_keys needs breakglass.krl and a breakglass_principals file
// that holds the break-glass principal. An empty CA list without its KRL,
// or a KRL without a CA list, trusts no key and counts as whole.
// Intermediate, which 03-14 leaves unchanged, itself yields an empty CA
// list without a KRL for a removal that does not collapse, so file
// presence alone cannot be the rule; B6b's Match block must follow a key
// line in breakglass_ca_keys, not the presence of the file.
func trioWhole(g *Generation) error {
	keys := 0
	for _, l := range lines(g.Files[BreakglassCAFile]) {
		if _, ok := caKey(l); ok {
			keys++
		}
	}
	if keys == 0 {
		return nil
	}
	if _, ok := g.Files[BreakglassKRLFile]; !ok {
		return fmt.Errorf("%s lists %d keys without %s", BreakglassCAFile, keys, BreakglassKRLFile)
	}
	if !lineSet(g.Files[BreakglassPrincipalsFile], principalLine)[certpkg.BreakglassPrincipal] {
		return fmt.Errorf("%s lists %d keys while %s lacks the principal %s", BreakglassCAFile, keys, BreakglassPrincipalsFile, certpkg.BreakglassPrincipal)
	}
	return nil
}

// bgTrusts reports whether g's break-glass CA list holds pub.
func bgTrusts(g *Generation, pub ssh.PublicKey) bool {
	return lineSet(g.Files[BreakglassCAFile], caKey)["key:"+string(pub.Marshal())]
}

// wantTrio fails unless g holds exactly the rendered trio for pub.
func wantTrio(t *testing.T, what string, g *Generation, pub ssh.PublicKey) {
	t.Helper()
	if got, ok := g.Files[BreakglassCAFile]; !ok || string(got) != bgLine(pub) {
		t.Errorf("%s: %s = %q (present %t), want the break-glass key's line only", what, BreakglassCAFile, got, ok)
	}
	if got, ok := g.Files[BreakglassPrincipalsFile]; !ok || string(got) != bgPrincipals {
		t.Errorf("%s: %s = %q (present %t), want %q", what, BreakglassPrincipalsFile, got, ok, bgPrincipals)
	}
	if got, ok := g.Files[BreakglassKRLFile]; !ok || len(got) != 0 {
		t.Errorf("%s: %s present %t with %d bytes, want present with zero bytes", what, BreakglassKRLFile, ok, len(got))
	}
}

// wantNoTrio fails if g holds any break-glass file.
func wantNoTrio(t *testing.T, what string, g *Generation) {
	t.Helper()
	for _, n := range bgTrio {
		if _, ok := g.Files[n]; ok {
			t.Errorf("%s: holds %s without a break-glass key in the bundle", what, n)
		}
	}
}

func cloneGen(g *Generation) *Generation {
	return &Generation{N: g.N, Files: maps.Clone(g.Files), Host: g.Host, HostStatus: g.HostStatus}
}

// bgRenderPaths renders the break-glass key bg (nil: none) through every
// render path: Render for an active entry and under an unauthorized
// directory, and RenderFallback with no directory and for a disabled,
// removed, rotated and disagreeing host, each from lastGood.
func bgRenderPaths(t *testing.T, u *universe, bg ssh.PublicKey, lastGood *Generation) map[string]*Generation {
	t.Helper()
	at := RenderAt{Now: newFakeClock().Now()}
	other := seedKey(t, 162).PublicKey() // a host key no entry lists
	mine := []ssh.PublicKey{u.host}
	out := map[string]*Generation{}
	v := bgVerified(t, u, bgBaseSpec(), bg, 1)
	g, err := Render(v, mine, at)
	if err != nil {
		t.Fatal(err)
	}
	out["active"] = g
	v = bgVerified(t, u, bgBaseSpec(), bg, 1)
	v.DirectoryUnauthorized = errors.New("directory_unauthorized")
	if out["directory_unauthorized"], err = Render(v, mine, at); err != nil {
		t.Fatal(err)
	}
	fallback := func(name string, v *state.Verified, keys []ssh.PublicKey, lastHost, wantStatus string) {
		t.Helper()
		_, refusal := Render(v, keys, at)
		if refusal == nil {
			t.Fatalf("%s: Render accepted", name)
		}
		g, status, err := RenderFallback(v, keys, lastHost, lastGood, refusal, at)
		if err != nil || status != wantStatus {
			t.Fatalf("%s: RenderFallback: status %q, %v; want %q", name, status, err, wantStatus)
		}
		out[name] = g
	}
	v = bgVerified(t, u, bgBaseSpec(), bg, 1)
	v.Directory = nil
	fallback("no_directory", v, mine, "web1", lastGood.HostStatus)
	v = bgVerified(t, u, bgBaseSpec(), bg, 1)
	v.Directory.Hosts[0].Status = directory.StatusDisabled
	fallback("host_disabled", v, mine, "web1", HostDisabled)
	fallback("host_removed", bgVerified(t, u, bgBaseSpec(), bg, 1), []ssh.PublicKey{other}, "gone", HostRemoved)
	fallback("host_keys_rotated", bgVerified(t, u, bgBaseSpec(), bg, 1), []ssh.PublicKey{other}, "web1", HostKeysRotated)
	v = bgVerified(t, u, bgBaseSpec(), bg, 1)
	v.Directory.Hosts = append(v.Directory.Hosts, directory.Host{Name: "web2", HostGroup: "lab", Keys: []string{trust.FormatKey(other)}, Principals: []string{"web2"}, Status: directory.StatusActive})
	fallback("host_keys_disagree", v, []ssh.PublicKey{u.host, other}, "web1", HostKeysDisagree)
	return out
}

// TestRenderBreakglass covers the break-glass files in every render path,
// their absence without the bundle's field, and their installation: the
// generation directory holds them and reads them back, within each
// class's cap and outside the account count.
func TestRenderBreakglass(t *testing.T) {
	u := newUniverse(t)
	k1 := bgKey(t, 0)
	t.Run("files_in_every_render_path", func(t *testing.T) {
		lg := bgRender(t, u, bgBaseSpec(), k1, 1)
		paths := bgRenderPaths(t, u, k1, lg)
		for _, name := range slices.Sorted(maps.Keys(paths)) {
			wantTrio(t, name, paths[name], k1)
		}
	})
	t.Run("no_field_no_files", func(t *testing.T) {
		// last-good holds the trio: no fallback carries it over.
		lg := bgRender(t, u, bgBaseSpec(), k1, 1)
		if _, ok := lg.Files[BreakglassCAFile]; !ok {
			t.Fatal("last-good rendered with a break-glass key holds no break-glass CA list")
		}
		paths := bgRenderPaths(t, u, nil, lg)
		for _, name := range slices.Sorted(maps.Keys(paths)) {
			wantNoTrio(t, name, paths[name])
		}
	})
	t.Run("main_ca_file_never_lists_breakglass", func(t *testing.T) {
		lg := bgRender(t, u, bgBaseSpec(), k1, 1)
		paths := bgRenderPaths(t, u, k1, lg)
		for _, name := range slices.Sorted(maps.Keys(paths)) {
			g := paths[name]
			if lineSet(g.Files[CAFile], caKey)["key:"+string(k1.Marshal())] {
				t.Errorf("%s: %s lists the break-glass key", name, CAFile)
			}
			if lineSet(g.Files[BreakglassCAFile], caKey)["key:"+string(u.cas[0].Marshal())] {
				t.Errorf("%s: %s lists the user CA key", name, BreakglassCAFile)
			}
			if !bgTrusts(g, k1) {
				t.Errorf("%s: %s does not list the break-glass key", name, BreakglassCAFile)
			}
		}
	})
	t.Run("keep_principals_skips_breakglass", func(t *testing.T) {
		// After the field is removed, a fallback that keeps last-good's
		// principals keeps principals/* only, never the break-glass
		// principals file without its CA list and KRL.
		lg := bgRender(t, u, bgBaseSpec(), k1, 1)
		lg.Files[BreakglassPrincipalsFile] = []byte(bgPrincipals)
		paths := bgRenderPaths(t, u, nil, lg)
		for _, name := range []string{"no_directory", "host_keys_rotated", "host_keys_disagree"} {
			g := paths[name]
			wantNoTrio(t, name, g)
			if !bytes.Equal(g.Files[PrincipalsDir+"/acc0"], lg.Files[PrincipalsDir+"/acc0"]) {
				t.Errorf("%s: principals/acc0 = %q, want last-good's %q", name, g.Files[PrincipalsDir+"/acc0"], lg.Files[PrincipalsDir+"/acc0"])
			}
		}
	})
	t.Run("trio_installs_and_reads_back", func(t *testing.T) {
		h := newTestHost(t, newFixture(t))
		e := h.engine()
		g := bgRender(t, u, bgBaseSpec(), k1, 1)
		g.Files[BreakglassCAFile] = []byte(bgLine(k1))
		g.Files[BreakglassPrincipalsFile] = []byte(bgPrincipals)
		g.Files[BreakglassKRLFile] = []byte{}
		g.N = 900
		if err := e.installGeneration(g); err != nil {
			t.Fatalf("install: %v", err)
		}
		back, err := readGeneration(h.l.Gen(900))
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		for _, n := range fileNames(g, back) {
			a, okA := g.Files[n]
			b, okB := back.Files[n]
			if okA != okB || !bytes.Equal(a, b) {
				t.Errorf("%s: installed %t (%d bytes), read back %t (%d bytes)", n, okA, len(a), okB, len(b))
			}
		}
	})
	t.Run("cap_counts_principals_dir_only", func(t *testing.T) {
		fixed := PrincipalsDir + "/" + certpkg.ReservedAccountName
		g := fullGeneration("role:ops", true)
		g.Files[BreakglassCAFile] = []byte(bgLine(k1))
		g.Files[BreakglassPrincipalsFile] = []byte(bgPrincipals)
		g.Files[BreakglassKRLFile] = []byte{}
		if err := checkLimitsFixed(g, fixed); err != nil {
			t.Fatalf("MaxAccounts accounts, the probe file and the break-glass files: %v", err)
		}
		over := cloneGen(g)
		over.Files[PrincipalsDir+"/extra"] = []byte("# x\n")
		if err := checkLimitsFixed(over, fixed); !errors.Is(err, ErrGenerationTooLarge) {
			t.Fatalf("MaxAccounts plus two principals/ files beside the break-glass files: %v", err)
		}
	})
	t.Run("cap_counts_unknown_top_level_names", func(t *testing.T) {
		// Only the names GenerationFiles registers are exempt from the
		// account count: an unknown top-level file counts as an account,
		// as before 03-14.
		fixed := PrincipalsDir + "/" + certpkg.ReservedAccountName
		g := fullGeneration("role:ops", true)
		g.Files[BreakglassCAFile] = []byte(bgLine(k1))
		g.Files[BreakglassPrincipalsFile] = []byte(bgPrincipals)
		g.Files[BreakglassKRLFile] = []byte{}
		if err := checkLimitsFixed(g, fixed); err != nil {
			t.Fatalf("MaxAccounts accounts, the probe file and the break-glass files: %v", err)
		}
		over := cloneGen(g)
		over.Files["unknown_top_level"] = []byte("# x\n")
		if err := checkLimitsFixed(over, fixed); !errors.Is(err, ErrGenerationTooLarge) {
			t.Fatalf("at the account cap plus an unknown top-level file: %v, want generation_too_large", err)
		}
	})
	t.Run("caps_by_class", func(t *testing.T) {
		// Each break-glass file has its class's cap: a CA list above the
		// principals cap and a KRL above the CA-list cap install and read
		// back; a principals file above its cap, and a CA list above its
		// cap, are refused.
		h := newTestHost(t, newFixture(t))
		g := &Generation{N: 901, Files: map[string][]byte{
			CAFile:                   []byte(bgLine(k1)),
			KRLFile:                  {},
			BreakglassCAFile:         bytes.Repeat([]byte("#\n"), (maxPrincipalsFile+2)/2),
			BreakglassPrincipalsFile: []byte(bgPrincipals),
			BreakglassKRLFile:        bytes.Repeat([]byte{0}, maxCAFile+1),
		}}
		if err := h.engine().installGeneration(g); err != nil {
			t.Fatalf("install: %v", err)
		}
		back, err := readGeneration(h.l.Gen(901))
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		for _, n := range bgTrio {
			if !bytes.Equal(back.Files[n], g.Files[n]) {
				t.Errorf("%s read back %d bytes, want %d", n, len(back.Files[n]), len(g.Files[n]))
			}
		}
		for _, c := range []struct {
			name string
			size int
		}{{BreakglassPrincipalsFile, maxPrincipalsFile + 1}, {BreakglassCAFile, maxCAFile + 1}} {
			over := cloneGen(g)
			over.Files[c.name] = bytes.Repeat([]byte("#\n"), (c.size+1)/2)
			if err := checkLimits(over); !errors.Is(err, ErrGenerationTooLarge) {
				t.Errorf("%s of %d bytes: %v, want generation_too_large", c.name, len(over.Files[c.name]), err)
			}
		}
	})
}

// bgGens is the generations the rollback leaves combine: no break-glass
// key, key 1 and key 2, each with the base content and with a main
// principal added, and each with main KRL version 1 and 2.
func bgGens(t *testing.T, u *universe) []*Generation {
	t.Helper()
	more := bgBaseSpec()
	more.princ[0][1] = true
	var out []*Generation
	for _, bg := range []ssh.PublicKey{nil, bgKey(t, 0), bgKey(t, 1)} {
		for _, s := range []spec{bgBaseSpec(), more} {
			for _, v := range []uint64{1, 2} {
				out = append(out, bgRender(t, u, s, bg, v))
			}
		}
	}
	return out
}

// TestRollbackBreakglass covers the rollback targets and every reader of a
// revocation-list file: none drops or alters breakglass.krl, and each
// keeps the break-glass trio whole (trioWhole).
func TestRollbackBreakglass(t *testing.T) {
	u := newUniverse(t)
	k1, k2 := bgKey(t, 0), bgKey(t, 1)
	gens := bgGens(t, u)
	none, g1, g2 := bgRender(t, u, bgBaseSpec(), nil, 1), bgRender(t, u, bgBaseSpec(), k1, 1), bgRender(t, u, bgBaseSpec(), k2, 1)
	t.Run("rollback_keeps_breakglass_krl", func(t *testing.T) {
		if _, ok := RollbackTarget(none, g1).Files[BreakglassKRLFile]; !ok {
			t.Fatal("RollbackTarget to a last-good with a break-glass key holds no break-glass KRL")
		}
		bounds := [][]*Generation{nil}
		for _, b := range gens {
			bounds = append(bounds, []*Generation{b})
		}
		for i, cur := range gens {
			for j, lg := range gens {
				want, has := lg.Files[BreakglassKRLFile]
				keeps := func(what string, got *Generation) {
					b, ok := got.Files[BreakglassKRLFile]
					if ok != has || !bytes.Equal(b, want) {
						t.Fatalf("%s(cur %d, lg %d): %s present %t (%d bytes), want last-good's: present %t (%d bytes)", what, i, j, BreakglassKRLFile, ok, len(b), has, len(want))
					}
					if newerKRL(cur.Files[KRLFile], lg.Files[KRLFile]) && !bytes.Equal(got.Files[KRLFile], cur.Files[KRLFile]) {
						t.Fatalf("%s(cur %d, lg %d): the newer main KRL is not kept", what, i, j)
					}
				}
				keeps("RollbackTarget", RollbackTarget(cur, lg))
				for _, b := range bounds {
					keeps("RollbackKeeping", RollbackKeeping(cur, lg, b))
				}
			}
		}
	})
	t.Run("rollback_keeping_intersects_breakglass_lines", func(t *testing.T) {
		// Key 2 in force, key 1 last-good: neither key, the principal kept.
		r := RollbackKeeping(g2, g1, nil)
		if bgTrusts(r, k1) || bgTrusts(r, k2) {
			t.Fatalf("RollbackKeeping(key 2, key 1) trusts a break-glass key: %q", r.Files[BreakglassCAFile])
		}
		if got := string(r.Files[BreakglassPrincipalsFile]); got != intermediateHeader+certpkg.BreakglassPrincipal+"\n" {
			t.Fatalf("RollbackKeeping(key 2, key 1) principals = %q", got)
		}
		// A bound without the field: no key and no principal.
		r = RollbackKeeping(g1, g1, []*Generation{none})
		if bgTrusts(r, k1) || string(r.Files[BreakglassPrincipalsFile]) != intermediateHeader {
			t.Fatalf("RollbackKeeping(key 1, key 1, bound without the field): CA %q, principals %q", r.Files[BreakglassCAFile], r.Files[BreakglassPrincipalsFile])
		}
		// Nothing dropped: last-good's own bytes.
		if r = RollbackKeeping(g1, g1, nil); !sameBytes(r, g1) || !bgTrusts(r, k1) {
			t.Fatal("RollbackKeeping(key 1, key 1) is not last-good's bytes")
		}
	})
	t.Run("trio_whole_rollback_target", func(t *testing.T) {
		if !bgTrusts(RollbackTarget(g1, g1), k1) {
			t.Fatal("RollbackTarget(key 1, key 1) does not trust key 1")
		}
		for i, cur := range gens {
			for j, lg := range gens {
				r := RollbackTarget(cur, lg)
				if err := trioWhole(r); err != nil {
					t.Fatalf("RollbackTarget(cur %d, lg %d): %v", i, j, err)
				}
				for _, k := range []ssh.PublicKey{k1, k2} {
					if bgTrusts(r, k) != bgTrusts(lg, k) {
						t.Fatalf("RollbackTarget(cur %d, lg %d): trusts %s %t, last-good %t", i, j, ssh.FingerprintSHA256(k), bgTrusts(r, k), bgTrusts(lg, k))
					}
				}
			}
		}
	})
	t.Run("trio_whole_rollback_keeping", func(t *testing.T) {
		if !bgTrusts(RollbackKeeping(g1, g1, nil), k1) {
			t.Fatal("RollbackKeeping(key 1, key 1) does not trust key 1")
		}
		for i, cur := range gens {
			for j, lg := range gens {
				for k, b := range append([]*Generation{nil}, gens...) {
					var bounds []*Generation
					if b != nil {
						bounds = []*Generation{b}
					}
					r := RollbackKeeping(cur, lg, bounds)
					if err := trioWhole(r); err != nil {
						t.Fatalf("RollbackKeeping(cur %d, lg %d, bound %d): %v", i, j, k, err)
					}
					for _, key := range []ssh.PublicKey{k1, k2} {
						if bgTrusts(r, key) && (!bgTrusts(cur, key) || !bgTrusts(lg, key) || (b != nil && !bgTrusts(b, key))) {
							t.Fatalf("RollbackKeeping(cur %d, lg %d, bound %d) trusts a break-glass key one side lacks", i, j, k)
						}
					}
				}
			}
		}
	})
	t.Run("trio_whole_keep_krl_in_force", func(t *testing.T) {
		newer := bgRender(t, u, bgBaseSpec(), nil, 2)
		g := cloneGen(g1)
		if !keepKRLInForce(g, newer) || !bytes.Equal(g.Files[KRLFile], newer.Files[KRLFile]) {
			t.Fatal("keepKRLInForce did not keep the newer main KRL in force")
		}
		wantTrio(t, "keepKRLInForce(key 1, in force without the field)", g, k1)
		for i, a := range gens {
			for j, inForce := range gens {
				g := cloneGen(a)
				keepKRLInForce(g, inForce)
				if err := trioWhole(g); err != nil {
					t.Fatalf("keepKRLInForce(%d, in force %d): %v", i, j, err)
				}
				for _, n := range bgTrio {
					x, okx := a.Files[n]
					y, oky := g.Files[n]
					if okx != oky || !bytes.Equal(x, y) {
						t.Fatalf("keepKRLInForce(%d, in force %d) changed %s", i, j, n)
					}
				}
			}
		}
	})
	t.Run("trio_whole_krl_only", func(t *testing.T) {
		g := cloneGen(g1)
		krlOnly(g, g1)
		wantTrio(t, "krlOnly(key 1, ref key 1)", g, k1)
		for i, a := range gens {
			for j, ref := range gens {
				g := cloneGen(a)
				krlOnly(g, ref)
				if err := trioWhole(g); err != nil {
					t.Fatalf("krlOnly(%d, ref %d): %v", i, j, err)
				}
				for _, k := range []ssh.PublicKey{k1, k2} {
					if bgTrusts(g, k) && !bgTrusts(ref, k) {
						t.Fatalf("krlOnly(%d, ref %d) trusts a break-glass key the reference lacks", i, j)
					}
				}
			}
		}
	})
	t.Run("trio_whole_krl_kept_from_current", func(t *testing.T) {
		// dropDue's KRL-alone pass (PR #107 review) keeps every KRL file of
		// current byte for byte, and its CA and principal lines are the
		// accepted render's bounded by current. Both ways the field and
		// current can disagree: accepted with the field and current
		// without the trio, and the reverse.
		for _, c := range []struct {
			name  string
			field bool
		}{{"accepted_field_current_without", true}, {"accepted_without_current_field", false}} {
			t.Run(c.name, func(t *testing.T) {
				f := newFixture(t)
				h := newTestHost(t, f)
				if c.field {
					// The drop-in's Match block must be in force (B6b).
					h.cfg.Exec = matchRunner{h: h}
				}
				old := seedKey(t, seedDrainOld)
				h.useBundle(3, f.withBundle(3, func(b *trust.Bundle) {
					f.drainingCA(trust.RoleUser, old, drainAt)(b)
					if c.field {
						b.Breakglass = bgEntry(k1)
					}
				}))
				h.installed("role:ops")
				cur := h.l.Current()
				if c.field {
					if b, err := os.ReadFile(filepath.Join(cur, BreakglassCAFile)); err != nil || string(b) != bgLine(k1) { //nolint:gosec // test fixture
						t.Fatalf("the first install's %s = %q (%v), want key 1's line", BreakglassCAFile, b, err)
					}
					for _, n := range bgTrio {
						if err := os.Remove(filepath.Join(cur, n)); err != nil {
							t.Fatal(err)
						}
					}
					// The drop-in the agent renders for current without the
					// trio: no Match block (B6b). The fake sshd reads the
					// drop-in on disk, so its view follows.
					w, err := h.engine().wantDropIn()
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(h.l.DropIn(), w.Bytes, 0o644); err != nil { //nolint:gosec // test fixture: sshd reads the drop-in
						t.Fatal(err)
					}
				} else {
					for n, b := range map[string]string{BreakglassCAFile: bgLine(k1), BreakglassPrincipalsFile: bgPrincipals, BreakglassKRLFile: ""} {
						if err := os.WriteFile(filepath.Join(cur, n), []byte(b), 0o644); err != nil { //nolint:gosec // test fixture: sshd reads generation files
							t.Fatal(err)
						}
					}
					g, err := readGeneration(h.l.Gen(h.current()))
					if err != nil || !bgTrusts(g, k1) {
						t.Fatalf("the hand-built current reads back without key 1 (%v)", err)
					}
				}
				before := h.current()
				h.clock.advance(2 * time.Hour)
				h.publishUnverifiedKRL()
				if _, err := h.apply(); !errors.Is(err, state.ErrKRL) {
					t.Fatalf("the refused capture past the end: %v, want krl_not_verified", err)
				}
				if h.current() == before || h.lastGood() != h.current() {
					t.Fatalf("current %d (before %d), last-good %d: want the drop landed and committed", h.current(), before, h.lastGood())
				}
				g, err := readGeneration(h.l.Gen(h.current()))
				if err != nil {
					t.Fatal(err)
				}
				if err := trioWhole(g); err != nil {
					t.Fatalf("after the drop: %v", err)
				}
				if bgTrusts(g, k1) {
					t.Fatal("after the drop the break-glass CA list holds key 1, which current or the accepted state lacks")
				}
				if strings.Contains(string(g.Files[CAFile]), trust.FormatKey(old.PublicKey())) {
					t.Fatal("the drop did not land")
				}
			})
		}
		// The field in current and in the accepted render: the drop keeps
		// the whole trio with key 1, its KRL taken from current.
		t.Run("both_with_field", func(t *testing.T) {
			f := newFixture(t)
			h := newTestHost(t, f)
			h.cfg.Exec = matchRunner{h: h} // the drop-in's Match block must be in force (B6b)
			old := seedKey(t, seedDrainOld)
			h.useBundle(3, f.withBundle(3, func(b *trust.Bundle) {
				f.drainingCA(trust.RoleUser, old, drainAt)(b)
				b.Breakglass = bgEntry(k1)
			}))
			h.installed("role:ops")
			before := h.current()
			h.clock.advance(2 * time.Hour)
			h.publishUnverifiedKRL()
			if _, err := h.apply(); !errors.Is(err, state.ErrKRL) {
				t.Fatalf("the refused capture past the end: %v, want krl_not_verified", err)
			}
			if h.current() == before || h.lastGood() != h.current() {
				t.Fatalf("current %d (before %d), last-good %d: want the drop landed and committed", h.current(), before, h.lastGood())
			}
			g, err := readGeneration(h.l.Gen(h.current()))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(g.Files[CAFile]), trust.FormatKey(old.PublicKey())) {
				t.Fatal("the drop did not land")
			}
			wantTrio(t, "after the drop", g, k1)
		})
	})
	t.Run("trio_whole_probe_gate", func(t *testing.T) {
		// The probe gate's failure key covers the break-glass CA list and
		// principals (a hold re-probes when they change) and skips the
		// KRLs; the content a held or settled addition moves to is
		// Intermediate's, which keeps the trio whole.
		var p probecert.Pair
		keys := map[string]bool{}
		for _, g := range []*Generation{none, g1, g2} {
			keys[failureKey(g, p, "line")] = true
		}
		if len(keys) != 3 {
			t.Fatalf("the failure key tells %d of three break-glass states apart", len(keys))
		}
		for i, from := range gens {
			for j, to := range gens {
				m, _ := Intermediate(from, to)
				if err := trioWhole(m); err != nil {
					t.Fatalf("Intermediate(%d, %d): %v", i, j, err)
				}
			}
		}
	})
	t.Run("trio_whole_change_report", func(t *testing.T) {
		line := strings.TrimSuffix(bgLine(k1), "\n")
		add := diff(none, g1)
		for _, want := range []string{"+ " + BreakglassKRLFile, "    0 bytes -> 0 bytes", "+ " + BreakglassCAFile, "    + " + line, "+ " + BreakglassPrincipalsFile, "    + " + certpkg.BreakglassPrincipal} {
			if !slices.Contains(add, want) {
				t.Errorf("the addition's report lacks %q: %q", want, add)
			}
		}
		remove := diff(g1, none)
		for _, want := range []string{"- " + BreakglassKRLFile, "- " + BreakglassCAFile, "    - " + line, "- " + BreakglassPrincipalsFile} {
			if !slices.Contains(remove, want) {
				t.Errorf("the removal's report lacks %q: %q", want, remove)
			}
		}
	})
}

// bgReads is a generation as sshd reads it for the emergency account under
// the Match block: the block's KRL (sshd refuses every key when it is
// missing, B1), its CA list and its principals file.
type bgReads struct {
	n     uint64
	krlOK bool
	krl   *krl.Parsed
	cas   map[string]bool
	princ map[string]bool
}

func loadBGReads(t testing.TB, g *Generation) bgReads {
	t.Helper()
	r := bgReads{n: g.N, cas: map[string]bool{}, princ: map[string]bool{}}
	b, ok := g.Files[BreakglassKRLFile]
	r.krlOK = ok
	if len(b) > 0 {
		p, err := krl.Parse(b)
		if err != nil {
			r.krlOK = false
		} else {
			r.krl = p
		}
	}
	for _, l := range lines(g.Files[BreakglassCAFile]) {
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l)); err == nil {
			r.cas[string(pub.Marshal())] = true
		}
	}
	for _, l := range lines(g.Files[BreakglassPrincipalsFile]) {
		if k, ok := principalLine(l); ok {
			r.princ[k] = true
		}
	}
	return r
}

// bgCert is a certificate presented for the emergency account.
type bgCert struct {
	name      string
	ca        ssh.PublicKey
	serial    uint64
	key       ssh.PublicKey
	principal string
}

// bgAccepts is sshd's four reads in its order (TestSwapInterleaving): the
// KRL for the certificate, the KRL for its CA key, the CA list, the
// principals file.
func bgAccepts(r [4]bgReads, c bgCert) bool {
	ca := c.ca.Marshal()
	certRevoked := r[0].krl != nil && (r[0].krl.RevokesSerial(ca, c.serial) || r[0].krl.RevokesKey(c.key.Marshal()))
	caRevoked := r[1].krl != nil && r[1].krl.RevokesKey(ca)
	return r[0].krlOK && !certRevoked && r[1].krlOK && !caRevoked && r[2].cas[string(ca)] && r[3].princ[c.principal]
}

// bgCheck is check for the emergency account's reads: every accepting
// read set inside a window shorter than LoginGraceTime must be accepted
// by one generation current during it.
func bgCheck(reads []bgReads, at []time.Duration, certs []bgCert) (int, []string) {
	n := len(reads)
	checked := 0
	var bad []string
	for a := range n {
		for b := a; b < n; b++ {
			for c := b; c < n; c++ {
				for d := c; d < n; d++ {
					if d > a && at[d]-at[a+1] >= modelLGT {
						continue
					}
					checked++
					for _, ct := range certs {
						if !bgAccepts([4]bgReads{reads[a], reads[b], reads[c], reads[d]}, ct) {
							continue
						}
						ok := false
						for g := a; g <= d && !ok; g++ {
							ok = bgAccepts([4]bgReads{reads[g], reads[g], reads[g], reads[g]}, ct)
						}
						if !ok {
							bad = append(bad, fmt.Sprintf("reads from generations %d,%d,%d,%d accept %s, which none of generations %d..%d accepts", reads[a].n, reads[b].n, reads[c].n, reads[d].n, ct.name, reads[a].n, reads[d].n))
						}
					}
				}
			}
		}
	}
	return checked, bad
}

// bgModelRender writes the generation for s with the break-glass key bg.
func (m *modelHost) bgModelRender(s spec, bg ssh.PublicKey) *Generation {
	m.t.Helper()
	g := bgRender(m.t, m.u, s, bg, 1)
	g.N = m.e.allocGeneration()
	if err := m.e.installGeneration(g); err != nil {
		m.t.Fatal(err)
	}
	m.gens[g.N] = g
	return g
}

// bgInterleaving moves current, through the shipped Transition, between
// every ordered pair of no break-glass key, key 1 and key 2, and back:
// every read set of the emergency account inside a LoginGraceTime window
// is accepted by a generation current during it, each endpoint accepts
// exactly its own key's certificate, and no generation accepts a user-CA
// certificate or another principal.
func bgInterleaving(t *testing.T, u *universe) {
	k1, k2 := bgKey(t, 0), bgKey(t, 1)
	user := u.userKeys[1]
	certs := []bgCert{
		{"key 1's certificate", k1, 1, user, certpkg.BreakglassPrincipal},
		{"key 2's certificate", k2, 1, user, certpkg.BreakglassPrincipal},
		{"a user-CA certificate", u.cas[0], 1, user, certpkg.BreakglassPrincipal},
		{"key 1's certificate for principal p0", k1, 2, user, "p0"},
	}
	sides := []ssh.PublicKey{nil, k1, k2}
	sideName := []string{"no break-glass key", "key 1", "key 2"}
	m := newModelHost(t, u)
	total := 0
	for a := range sides {
		for b := range sides {
			if a == b {
				continue
			}
			m.sched = schedule{}
			ga := m.bgModelRender(bgBaseSpec(), sides[a])
			m.start(ga)
			gb := m.bgModelRender(bgBaseSpec(), sides[b])
			m.mustTo(gb)
			m.mustTo(ga)
			var reads []bgReads
			for _, mg := range m.sched.gens {
				g, err := readGeneration(m.h.l.Gen(mg.n))
				if err != nil {
					t.Fatal(err)
				}
				g.N = mg.n
				reads = append(reads, loadBGReads(t, g))
			}
			n, bad := bgCheck(reads, m.sched.at, certs)
			total += n
			if len(bad) > 0 {
				t.Fatalf("%s to %s and back: %d violations, first: %s", sideName[a], sideName[b], len(bad), bad[0])
			}
			for _, side := range []struct {
				g *Generation
				i int
			}{{ga, a}, {gb, b}} {
				g, err := readGeneration(m.h.l.Gen(side.g.N))
				if err != nil {
					t.Fatal(err)
				}
				r := loadBGReads(t, g)
				for i, c := range certs {
					want := side.i != 0 && i < 2 && bytes.Equal(c.ca.Marshal(), sides[side.i].Marshal())
					if got := bgAccepts([4]bgReads{r, r, r, r}, c); got != want {
						t.Fatalf("generation %d (%s) accepts %s: %t, want %t", side.g.N, sideName[side.i], c.name, got, want)
					}
				}
			}
			m.e.cleanup()
		}
	}
	if total == 0 {
		t.Fatal("no read set was checked")
	}
	t.Logf("%d read sets checked", total)
}

// The drop-in's break-glass Match block (03-14, B6b).

// bgAccount is the emergency account of the Match block tests, and
// bgLogin its passwd line: a uid that is not 0 and a login shell.
const (
	bgAccount = DefaultBreakglassAccount
	bgLogin   = bgAccount + ":x:991:991::/home/" + bgAccount + ":/bin/bash"
)

// bgPaths are the block's three trust values under current, by sshd -T
// keyword.
func bgPaths(l Layout) map[string]string {
	cur := l.Current()
	return map[string]string{
		"trustedusercakeys":        filepath.Join(cur, BreakglassCAFile),
		"revokedkeys":              filepath.Join(cur, BreakglassKRLFile),
		"authorizedprincipalsfile": filepath.Join(cur, BreakglassPrincipalsFile),
	}
}

// matchRunner is h's fake runner with sshd -T -C answered as both OpenSSH
// builds answer it for the drop-in's Match User block (B1's facts) under
// sshd's first-obtained-value rule: in the Match pass a keyword keeps the
// first value a matching Match block sets, and that value replaces the
// global one. The fake's match map for the spec's user stands for a Match
// block sshd reads before the agent's, so its values win; each other
// keyword the agent's block on disk sets replaces the global value. With
// noInclude sshd reads no drop-in, so no block. The fake runner alone
// ignores the drop-in's Match blocks.
type matchRunner struct{ h *testHost }

func (m matchRunner) Run(ctx context.Context, cmd execsite.Cmd) (Result, error) {
	res, err := m.h.run.Run(ctx, cmd)
	args := cmd.Args()[1:]
	if err != nil || cmd.Path() != m.h.cfg.SSHD || len(args) != 5 || args[0] != "-T" || args[3] != "-C" {
		return res, err
	}
	user := ""
	for _, kv := range strings.Split(args[4], ",") {
		if v, ok := strings.CutPrefix(kv, "user="); ok {
			user = v
		}
	}
	m.h.run.mu.Lock()
	earlier, noInclude := maps.Clone(m.h.run.match[user]), m.h.run.noInclude
	m.h.run.mu.Unlock()
	block := map[string]string{}
	if b, _ := os.ReadFile(m.h.l.DropIn()); !noInclude {
		block = matchSettings(b, user)
	}
	maps.Copy(block, earlier)
	if len(block) == 0 {
		return res, err
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(res.Stdout), "\n"), "\n") {
		if k, _, _ := strings.Cut(l, " "); block[k] == "" {
			out = append(out, l)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(block)) {
		out = append(out, k+" "+block[k])
	}
	res.Stdout = []byte(strings.Join(out, "\n") + "\n")
	return res, nil
}

// matchSettings is what the Match User blocks of b set for user: each
// lowercase keyword's first value.
func matchSettings(b []byte, user string) map[string]string {
	out := map[string]string{}
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0 || strings.HasPrefix(f[0], "#"):
		case strings.EqualFold(f[0], "match"):
			in = len(f) == 3 && strings.EqualFold(f[1], "user") && f[2] == user
		case in && len(f) == 2 && out[strings.ToLower(f[0])] == "":
			out[strings.ToLower(f[0])] = f[1]
		}
	}
	return out
}

// bgH is a host for the Match block tests: installed with directory
// version 1 (deploy mapped to role:ops) and the genesis bundle, which has
// no break-glass key; passwd holds root, the probe account and passwd; sshd
// -T -C answers for the drop-in's Match block (matchRunner); loaded is the
// drop-in sshd read at its last reload.
type bgH struct {
	*testHost
	bundle *trust.Bundle
	doc    []byte
	mu     sync.Mutex
	loaded []byte
}

// newBGHost is a bgH, with the probe gate on when gate is set; passwd ""
// is bgLogin.
func newBGHost(t *testing.T, gate bool, passwd string) *bgH {
	t.Helper()
	h := newTestHost(t, newFixture(t))
	if gate {
		h.gateOn()
	}
	if passwd == "" {
		passwd = bgLogin
	}
	h.writePasswd("root:x:0:0:root:/root:/bin/bash\n" + probeLogin + "\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n" + passwd + "\n")
	h.cfg.Exec = matchRunner{h: h}
	b := &bgH{testHost: h, bundle: h.f.bundle, doc: h.f.bundleDoc}
	h.run.onReload = func(string) { b.reloaded() }
	h.installed("role:ops")
	return b
}

// reloaded records the drop-in on disk as the one sshd read.
func (b *bgH) reloaded() {
	d, _ := os.ReadFile(b.l.DropIn())
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loaded = d
}

func (b *bgH) loadedNow() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.loaded
}

// offer offers the next bundle version: a successor whose break-glass key
// is pub, or one that removes the field for nil.
func (b *bgH) offer(pub ssh.PublicKey) {
	b.t.Helper()
	o := trust.SuccessorOptions{Roots: b.bundle.Root.Keys, Threshold: 1, Policy: b.f.policyDoc, InstallationID: testInstallation,
		IssuedAt: fmt.Sprintf("2026-10-%02dT00:00:00Z", b.bundle.Version+1)}
	if pub != nil {
		o.Breakglass = bgEntry(pub)
	} else {
		o.BreakglassRemove = true
	}
	nb, err := trust.BuildSuccessor(b.bundle, b.doc, b.f.policyDoc, o)
	if err != nil {
		b.t.Fatal(err)
	}
	doc := mustCanonical(b.t, nb)
	b.state.Bundles[nb.Version] = spool.Doc{Body: doc, Sigs: b.f.rootSign(trust.NamespaceBundle, doc)}
	b.bundle, b.doc = nb, doc
}

// dropIn is the drop-in on disk ("" for none).
func (b *bgH) dropIn() string {
	d, _ := os.ReadFile(b.l.DropIn())
	return string(d)
}

// bgMissing names what dropIn points the emergency account at that the
// generation in force lacks, under the owner's rule of 2026-12-21: the
// break-glass CA list must be there, and its KRL or principals file may be
// missing only beside a CA list that holds no key ("" when nothing is).
func bgMissing(l Layout, dropIn []byte) string {
	p := bgPaths(l)
	named := func(path string) bool { return bytes.Contains(dropIn, []byte(" "+path+"\n")) }
	ca, err := os.ReadFile(p["trustedusercakeys"])
	if named(p["trustedusercakeys"]) && err != nil {
		return "the break-glass CA list, which the generation in force lacks"
	}
	keys := 0
	for _, line := range lines(ca) {
		if _, ok := caKey(line); ok {
			keys++
		}
	}
	for _, k := range []string{"revokedkeys", "authorizedprincipalsfile"} {
		if _, err := os.Stat(p[k]); named(p[k]) && err != nil && keys > 0 {
			return fmt.Sprintf("%s, missing beside %d break-glass keys", p[k], keys)
		}
	}
	return ""
}

// consistent is "" while neither the drop-in on disk nor the one sshd read
// last names a break-glass file the generation in force lacks, else what
// names one.
func (b *bgH) consistent(what string) string {
	if m := bgMissing(b.l, []byte(b.dropIn())); m != "" {
		return what + ": the drop-in on disk names " + m
	}
	if m := bgMissing(b.l, b.loadedNow()); m != "" {
		return what + ": the drop-in sshd read last names " + m
	}
	return ""
}

// watch checks consistent at every fault point of the next runs, with a
// crash at the k-th (0: none); it returns the log and the problems.
func (b *bgH) watch(k int) (*faultLog, func() []string) {
	var mu sync.Mutex
	var bad []string
	fl := &faultLog{k: k, onHit: func(p string) {
		if m := b.consistent("at the fault point " + p); m != "" {
			mu.Lock()
			bad = append(bad, m)
			mu.Unlock()
		}
	}}
	b.cfg.Fault = fl.hook
	return fl, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(bad)
	}
}

// hasBlock reports whether d holds a Match block for account.
func hasBlock(d, account string) bool { return strings.Contains(d, "Match User "+account+"\n") }

// wantBlock fails unless the drop-in on disk and the one sshd read are the
// agent's with the block for bgAccount, and current trusts pub there.
func (b *bgH) wantBlock(t *testing.T, what string, pub ssh.PublicKey) {
	t.Helper()
	want := string(DropIn(b.l, DropInSpec{Breakglass: bgAccount}))
	if got := b.dropIn(); got != want || string(b.loadedNow()) != want || !hasBlock(got, bgAccount) {
		t.Fatalf("%s: the drop-in on disk\n%s\nand as sshd read it\n%s\nwant\n%s", what, got, b.loadedNow(), want)
	}
	if got := b.file(BreakglassCAFile); got != bgLine(pub) {
		t.Fatalf("%s: %s = %q, want the key's line", what, BreakglassCAFile, got)
	}
}

// wantNoBlock fails unless neither drop-in holds a Match block.
func (b *bgH) wantNoBlock(t *testing.T, what string) {
	t.Helper()
	if d := b.dropIn(); strings.Contains(d, "Match") || strings.Contains(string(b.loadedNow()), "Match") {
		t.Fatalf("%s: a Match block in the drop-in\n%s\nor as sshd read it\n%s", what, d, b.loadedNow())
	}
}

// bgBlockLines splits a drop-in into its lines before the Match User line,
// the Match line and the block's lines, each trimmed.
func bgBlockLines(d string) (outside []string, match string, inside []string) {
	for _, l := range strings.Split(strings.TrimRight(d, "\n"), "\n") {
		switch l = strings.TrimSpace(l); {
		case strings.HasPrefix(l, "Match "):
			match = l
		case match != "":
			inside = append(inside, l)
		default:
			outside = append(outside, l)
		}
	}
	return outside, match, inside
}

// withoutAccounts disables the host in the directory and applies it, so
// the generation in force holds no principals/ account.
func (b *bgH) withoutAccounts(t *testing.T) {
	t.Helper()
	s := b.spec("role:ops")
	s.status = directory.StatusDisabled
	b.publishDir(s)
	b.mustApply()
	if g := b.inForce(t); len(principalAccounts(g)) != 0 {
		t.Fatalf("the disabled host still has principals/ accounts: %v", principalAccounts(g))
	}
}

// inForce is the generation current names.
func (b *bgH) inForce(t *testing.T) *Generation {
	t.Helper()
	dir, err := filepath.EvalSymlinks(b.l.Current())
	if err != nil {
		t.Fatal(err)
	}
	g, err := readGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestDropInBreakglass covers the drop-in's bytes: its closing Match block
// names the break-glass files only, with the owner's two lines (Q3), after
// the HostCertificate lines; no block without the field; the agent's own
// block is not a foreign trust setting while another Match block's trust
// line still is; and a host-certificate write keeps the block.
func TestDropInBreakglass(t *testing.T) {
	k1 := bgKey(t, 0)
	t.Run("no_field_no_block", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		if got := b.dropIn(); got != string(DropIn(b.l, DropInSpec{})) || strings.Contains(got, "Match") {
			t.Fatalf("drop-in without the field:\n%s", got)
		}
		if _, err := os.Lstat(filepath.Join(b.l.Current(), BreakglassCAFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s without the field: %v", BreakglassCAFile, err)
		}
	})
	t.Run("block_after_hostcert_lines", func(t *testing.T) {
		t.Parallel()
		l := Layout{Root: "/r", StateDir: "/s"}
		cur := l.Current()
		got := string(DropIn(l, DropInSpec{HostCertificates: []string{"/h/b-cert.pub", "/h/a-cert.pub"}, Breakglass: "emerg"}))
		want := string(DropIn(l, DropInSpec{HostCertificates: []string{"/h/a-cert.pub", "/h/b-cert.pub"}})) +
			"Match User emerg\n" +
			"\tTrustedUserCAKeys " + filepath.Join(cur, BreakglassCAFile) + "\n" +
			"\tRevokedKeys " + filepath.Join(cur, BreakglassKRLFile) + "\n" +
			"\tAuthorizedPrincipalsFile " + filepath.Join(cur, BreakglassPrincipalsFile) + "\n" +
			"\tAuthenticationMethods publickey\n" +
			"\tAuthorizedKeysFile none\n" +
			"\tAuthorizedKeysCommand none\n"
		if got != want {
			t.Fatalf("drop-in\n%s\nwant\n%s", got, want)
		}
	})
	t.Run("dropin_match_names_breakglass_files_only", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		outside, match, inside := bgBlockLines(b.dropIn())
		if match != "Match User "+bgAccount {
			t.Fatalf("the Match line %q, want the emergency account's", match)
		}
		got := map[string]string{}
		for _, l := range inside {
			if k, v, _ := strings.Cut(l, " "); slices.Contains(trustKeywords, strings.ToLower(k)) {
				got[strings.ToLower(k)] = v
			}
		}
		if !maps.Equal(got, bgPaths(b.l)) {
			t.Fatalf("the block's trust lines %v, want %v", got, bgPaths(b.l))
		}
		for _, l := range outside {
			for _, n := range bgTrio {
				if strings.Contains(l, n) {
					t.Fatalf("the line %q outside the block names %s", l, n)
				}
			}
		}
		main := map[string]string{}
		for _, l := range outside {
			if k, v, _ := strings.Cut(l, " "); slices.Contains(trustKeywords, strings.ToLower(k)) {
				main[strings.ToLower(k)] = v
			}
		}
		if !maps.Equal(main, ourValues(b.l)) {
			t.Fatalf("the global trust lines %v, want %v", main, ourValues(b.l))
		}
	})
	t.Run("password_and_plain_key_lines_in_block", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		outside, _, inside := bgBlockLines(b.dropIn())
		for _, l := range []string{"AuthenticationMethods publickey", "AuthorizedKeysFile none"} {
			if !slices.Contains(inside, l) {
				t.Errorf("the block lacks %q: %q", l, inside)
			}
		}
		for _, l := range outside {
			if k, _, _ := strings.Cut(strings.ToLower(l), " "); k == "authenticationmethods" || k == "authorizedkeysfile" {
				t.Errorf("%q outside the block", l)
			}
		}
	})
	t.Run("authorized_keys_command_none_in_block", func(t *testing.T) {
		// The owner's decision of 2026-12-22: a third line beside Q3's two,
		// so no keys command can authorize the emergency account.
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		outside, _, inside := bgBlockLines(b.dropIn())
		if !slices.Contains(inside, "AuthorizedKeysCommand none") {
			t.Errorf("the block lacks AuthorizedKeysCommand none: %q", inside)
		}
		for _, l := range outside {
			if k, _, _ := strings.Cut(strings.ToLower(l), " "); k == "authorizedkeyscommand" {
				t.Errorf("%q outside the block", l)
			}
		}
	})
	t.Run("foreign_match_trust_keyword_still_refused", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		if !hasBlock(b.dropIn(), bgAccount) {
			t.Fatalf("no block after the addition:\n%s", b.dropIn())
		}
		other := filepath.Join(b.l.DropInDir(), "50-other.conf")
		preflight := func(what string, want bool) {
			t.Helper()
			r, err := Preflight(context.Background(), b.cfg, b.l)
			if err != nil || r.Refused() != want {
				t.Fatalf("%s: preflight refused %t, want %t (%v): %+v", what, r.Refused(), want, err, r)
			}
		}
		preflight("with the agent's block alone", false)
		b.writeRootFile(strings.TrimPrefix(other, b.l.Root+"/"), []byte("Match User deploy\n\tTrustedUserCAKeys /etc/ssh/other_ca.pub\n"), 0o644)
		preflight("with another file's Match trust line", true)
		hits, _ := trustSettingHits(b.l, b.cfg.SSHDConfig, nil)
		if len(hits) != 1 || hits[0].File != other || hits[0].Line != 2 || !hits[0].InMatch {
			t.Fatalf("trust settings outside the agent's drop-in: %+v, want the other file's line 2 inside its Match", hits)
		}
	})
	t.Run("hostcert_write_keeps_block", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		e := lockedEngine(b.testHost)
		if err := e.writeDropInSpec(specOf(b.l.HostCertDir(), nil)); err != nil {
			t.Fatal(err)
		}
		if got := b.dropIn(); got != string(DropIn(b.l, DropInSpec{Breakglass: bgAccount})) || !hasBlock(got, bgAccount) {
			t.Fatalf("a host-certificate write dropped the block:\n%s", got)
		}
	})
}

// bgCrashes runs one change once per fault point of its apply, crashing
// there, each time on a fresh host from setup. At every fault point, after
// the crash, and through the next start's recovery and apply, neither the
// drop-in on disk nor the one sshd read last names a break-glass file the
// generation in force lacks; done checks the end state. It returns the
// points crashed at.
func bgCrashes(t *testing.T, setup func(t *testing.T) *bgH, done func(t *testing.T, b *bgH, what string)) []string {
	t.Helper()
	var points []string
	for k := 1; k < 200; k++ {
		b := setup(t)
		fl, bad := b.watch(k)
		_, err := b.apply()
		crashed := isCrash(err)
		if err != nil && !crashed {
			t.Fatalf("run %d: %v", k, err)
		}
		what := "the run without a crash"
		if crashed {
			what = "the crash at " + fl.points[k-1]
		}
		var problems []string
		if m := b.consistent("after " + what); m != "" {
			problems = append(problems, m)
		}
		_, bad2 := b.watch(0)
		if _, err := b.apply(); err != nil {
			t.Fatalf("the run after %s: %v", what, err)
		}
		if m := b.consistent("after the recovery from " + what); m != "" {
			problems = append(problems, m)
		}
		problems = append(append(problems, bad()...), bad2()...)
		if len(problems) > 0 {
			t.Fatalf("%s: %s", what, problems[0])
		}
		done(t, b, what)
		if !crashed {
			return points
		}
		points = append(points, fl.points[k-1])
	}
	t.Fatal("more than 199 fault points")
	return nil
}

// TestApplyBreakglass covers the Match block through apply.Apply against
// the fake sshd: addition, replacement and removal; the widening wait and
// the probe gate; the account guard; the sshd -T -C check; and the order
// against the generation in force at every crash point, after a rollback
// and after start-up recovery.
func TestApplyBreakglass(t *testing.T) {
	k1, k2 := bgKey(t, 0), bgKey(t, 1)
	t.Run("apply_adds_replaces_removes", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		_, bad := b.watch(0)
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		b.offer(k2)
		if r := b.mustApply(); r.Intermediate == 0 {
			t.Fatalf("the replacement made no intermediate: %+v", r)
		}
		b.wantBlock(t, "replaced", k2)
		b.offer(nil)
		b.mustApply()
		b.wantNoBlock(t, "removed")
		if _, err := os.Lstat(filepath.Join(b.l.Current(), BreakglassCAFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s after the removal: %v", BreakglassCAFile, err)
		}
		if p := bad(); len(p) > 0 {
			t.Fatal(p[0])
		}
		if d, err := b.check(); err != nil || d.Drift() {
			t.Fatalf("check after the removal: %+v, %v", d, err)
		}
	})
	t.Run("addition_waits_grace_margin", func(t *testing.T) {
		t.Parallel()
		for name, noAccounts := range map[string]bool{"host_with_accounts": false, "host_without_accounts": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, "")
				if noAccounts {
					b.withoutAccounts(t)
				}
				b.offer(k1)
				r := b.mustApply()
				if floor := (120*time.Second + graceMargin).Milliseconds(); r.Intermediate == 0 || r.WaitedMS < floor {
					t.Fatalf("the addition waited %d ms (intermediate %d), want at least %d", r.WaitedMS, r.Intermediate, floor)
				}
				b.wantBlock(t, "after the wait", k1)
			})
		}
	})
	t.Run("addition_held_by_failing_probe_gate", func(t *testing.T) {
		t.Parallel()
		t.Run("host_with_accounts", func(t *testing.T) {
			t.Parallel()
			b := newBGHost(t, true, "")
			b.offer(k1)
			r, err := b.apply()
			if !errors.Is(err, ErrProbeHeld) || b.heldNow() == "" || !strings.HasPrefix(r.Detail, "probe_held:") {
				t.Fatalf("the addition is not held: %v, detail %q, held %q", err, r.Detail, b.heldNow())
			}
			if g := b.inForce(t); bgTrusts(g, k1) {
				t.Fatal("a held addition put the break-glass key in force")
			}
			if m := b.consistent("after the hold"); m != "" {
				t.Fatal(m)
			}
		})
	})
	t.Run("addition_lands_on_host_without_accounts", func(t *testing.T) {
		// The owner's decision of 2026-12-21: the probe gate holds a
		// break-glass addition only where the probe can run. On a host
		// with no principals/ account the addition is trust-only: it waits
		// and must pass sshd -T -C, but no probe holds it.
		t.Parallel()
		b := newBGHost(t, true, "")
		b.withoutAccounts(t)
		_, bad := b.watch(0)
		b.offer(k1)
		r, err := b.apply()
		if err != nil || b.heldNow() != "" || r.ProbePositive != probeSkipped[classTrustOnly] {
			t.Fatalf("the addition: %v, detail %q, held %q, probe %q", err, r.Detail, b.heldNow(), r.ProbePositive)
		}
		if floor := (120*time.Second + graceMargin).Milliseconds(); r.Intermediate == 0 || r.WaitedMS < floor {
			t.Fatalf("the addition waited %d ms (intermediate %d), want at least %d", r.WaitedMS, r.Intermediate, floor)
		}
		if g := b.inForce(t); !bgTrusts(g, k1) {
			t.Fatal("the break-glass key is not in force after the first apply")
		}
		b.wantBlock(t, "after the addition", k1)
		if p := bad(); len(p) > 0 {
			t.Fatal(p[0])
		}
	})
	t.Run("removal_not_held", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		b.gateOn()
		b.writePasswd("root:x:0:0:root:/root:/bin/bash\n" + probeLogin + "\n" + bgLogin + "\n")
		b.offer(nil)
		r, err := b.apply()
		if err != nil || b.heldNow() != "" || strings.HasPrefix(r.Detail, "probe_held:") {
			t.Fatalf("the removal: %v, detail %q, held %q", err, r.Detail, b.heldNow())
		}
		b.wantNoBlock(t, "removed")
	})
	withheld := func(t *testing.T, b *bgH, code string) {
		t.Helper()
		b.offer(k1)
		r := b.mustApply()
		if g := b.inForce(t); !bgTrusts(g, k1) {
			t.Fatal("the break-glass files are not in force")
		}
		b.wantNoBlock(t, "withheld")
		if r.BreakglassWithheld != code {
			t.Fatalf("breakglass_withheld %q, want %q", r.BreakglassWithheld, code)
		}
	}
	t.Run("uid0_account_no_block", func(t *testing.T) {
		t.Parallel()
		for name, passwd := range map[string]string{
			"uid_0":     bgAccount + ":x:0:0::/root:/bin/bash",
			"duplicate": bgLogin + "\n" + bgAccount + ":x:0:0::/root:/bin/bash",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				withheld(t, newBGHost(t, false, passwd), CodeBreakglassPrivileged)
			})
		}
	})
	t.Run("directory_granted_account_no_block", func(t *testing.T) {
		t.Parallel()
		t.Run("mapped", func(t *testing.T) {
			t.Parallel()
			b := newBGHost(t, false, "")
			b.cfg.BreakglassAccount = "deploy"
			withheld(t, b, CodeBreakglassMapped)
		})
		t.Run("mapped_to_no_role", func(t *testing.T) {
			t.Parallel()
			b := newBGHost(t, false, "")
			s := b.spec("role:ops")
			s.bare = []string{bgAccount}
			b.publishDir(s)
			withheld(t, b, CodeBreakglassMapped)
		})
	})
	t.Run("probe_account_flag_refused", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string][2]string{
			"probe_account":     {certpkg.ReservedAccountName, ""},
			"invalid":           {"Not Valid", ""},
			"probe_named_alike": {"", DefaultBreakglassAccount},
			"same_names":        {"emerg", "emerg"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				h := newTestHost(t, newFixture(t))
				h.cfg.BreakglassAccount, h.cfg.ProbeAccount = c[0], c[1]
				h.publishDir(h.spec("role:ops"))
				_, err := h.apply()
				if !errors.Is(err, ErrBreakglassAccountInvalid) || !errors.Is(err, ErrConfig) {
					t.Fatalf("--breakglass-account %q with --probe-account %q: %v", c[0], c[1], err)
				}
				if h.exists(h.l.Current()) || h.exists(h.l.DropIn()) {
					t.Fatal("a refused start wrote current or the drop-in")
				}
			})
		}
	})
	// A Match block sshd reads before the agent's (the fake's match map)
	// sets keyword for the account: sshd keeps that first value, the
	// agent's block is not in force, and the addition rolls back.
	notEffective := func(t *testing.T, keyword, value string) {
		t.Helper()
		b := newBGHost(t, false, "")
		b.run.match = map[string]map[string]string{bgAccount: {keyword: value}}
		_, bad := b.watch(0)
		b.offer(k1)
		r, err := b.apply()
		if !errors.Is(err, ErrDropInNotEffective) || !strings.Contains(err.Error(), bgAccount) || !strings.Contains(err.Error(), keyword) || !r.Rollback {
			t.Fatalf("an ineffective block (%s %s first): %v, rollback %t", keyword, value, err, r.Rollback)
		}
		b.wantNoBlock(t, "after the rollback")
		if p := bad(); len(p) > 0 {
			t.Fatal(p[0])
		}
	}
	t.Run("match_not_effective_refused", func(t *testing.T) {
		t.Parallel()
		notEffective(t, "trustedusercakeys", "/etc/ssh/other_ca.pub")
	})
	t.Run("keys_command_not_none_refused", func(t *testing.T) {
		t.Parallel()
		notEffective(t, "authorizedkeyscommand", "/usr/local/bin/keys")
	})
	t.Run("addition_refused_by_foreign_match_trust_line", func(t *testing.T) {
		// D-07 on a break-glass addition (review of PR #185): the drop-in
		// gains its block after the swap, so the preflight checks the
		// drop-in with the block before anything is swapped.
		t.Parallel()
		b := newBGHost(t, false, "")
		other := filepath.Join(b.l.DropInDir(), "50-other.conf")
		b.writeRootFile(strings.TrimPrefix(other, b.l.Root+"/"), []byte("Match User deploy\n\tTrustedUserCAKeys "+bgPaths(b.l)["trustedusercakeys"]+"\n"), 0o644)
		before := b.current()
		b.offer(k1)
		_, err := b.apply()
		var pe *PreflightError
		if !errors.As(err, &pe) || b.current() != before {
			t.Fatalf("the addition beside a foreign Match trust line: %v, current %d (before %d)", err, b.current(), before)
		}
		if g := b.inForce(t); holdsBreakglass(g) {
			t.Fatal("the refused addition put the break-glass files in force")
		}
		b.wantNoBlock(t, "after the refusal")
	})
	t.Run("earlier_foreign_match_withholds", func(t *testing.T) {
		// The owner's decision of 2026-12-22: sshd keeps the first value a
		// matching Match block sets, so a foreign block read before the
		// agent's that may match the account and sets one of the three
		// login keywords withholds the block. A User list that excludes
		// the account, and a block read after the agent's, do not.
		t.Parallel()
		for name, c := range map[string]struct {
			file, body string
			withhold   bool
		}{
			"address_conditioned":       {"00-a.conf", "Match User " + bgAccount + " Address 192.0.2.0/24\n\tAuthenticationMethods any\n", true},
			"group":                     {"00-a.conf", "Match Group wheel\n\tAuthorizedKeysFile .ssh/authorized_keys\n", true},
			"keys_command_wildcard":     {"00-a.conf", "Match User certlease-*\n\tAuthorizedKeysCommand /usr/local/bin/keys\n", true},
			"other_user":                {"00-a.conf", "Match User deploy\n\tAuthenticationMethods any\n\tAuthorizedKeysFile .ssh/authorized_keys\n", false},
			"user_negated":              {"00-a.conf", "Match User *,!" + bgAccount + "\n\tAuthenticationMethods any\n", false},
			"after_agent_block":         {"50-z.conf", "Match User " + bgAccount + " Address 192.0.2.0/24\n\tAuthenticationMethods any\nMatch Group wheel\n\tAuthorizedKeysFile .ssh/authorized_keys\n", false},
			"sshd_config_after_include": {"", "Match Group wheel\n\tAuthorizedKeysFile .ssh/authorized_keys\n", false},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, "")
				p, body := filepath.Join(b.l.DropInDir(), c.file), []byte(c.body)
				if c.file == "" {
					// The harness's sshd_config, then the block.
					p, body = b.cfg.SSHDConfig, []byte("Include "+filepath.Join(b.l.DropInDir(), "*.conf")+"\n"+c.body)
				}
				b.writeRootFile(strings.TrimPrefix(p, b.l.Root+"/"), body, 0o644)
				if c.withhold {
					withheld(t, b, "breakglass_config_not_effective")
					return
				}
				b.offer(k1)
				if r := b.mustApply(); r.BreakglassWithheld != "" {
					t.Fatalf("breakglass_withheld %q, want none", r.BreakglassWithheld)
				}
				b.wantBlock(t, "with "+name, k1)
			})
		}
	})
	t.Run("missing_local_account_no_block", func(t *testing.T) {
		// The owner's decision of 2026-12-22: the emergency account must
		// be local.
		t.Parallel()
		withheld(t, newBGHost(t, false, "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin"), "breakglass_account_missing")
	})
	t.Run("check_named_account_no_drift", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "emerg:x:998:998::/nonexistent:/usr/sbin/nologin")
		b.cfg.BreakglassAccount = "emerg"
		b.offer(k1)
		b.mustApply()
		if !hasBlock(b.dropIn(), "emerg") {
			t.Fatalf("no block for the named account:\n%s", b.dropIn())
		}
		if d, err := b.check(); err != nil || d.Drift() {
			t.Fatalf("check with --breakglass-account emerg: %+v, %v", d, err)
		}
	})
	t.Run("crash_after_dropin_before_swap_never_names_missing_file", func(t *testing.T) {
		t.Parallel()
		points := bgCrashes(t, func(t *testing.T) *bgH {
			b := newBGHost(t, false, "")
			b.offer(k1)
			return b
		}, func(t *testing.T, b *bgH, what string) {
			b.wantBlock(t, "after "+what, k1)
		})
		t.Logf("crashed at %d points: %v", len(points), points)
	})
	t.Run("crash_on_removal_never_names_missing_file", func(t *testing.T) {
		t.Parallel()
		points := bgCrashes(t, func(t *testing.T) *bgH {
			b := newBGHost(t, false, "")
			b.offer(k1)
			b.mustApply()
			b.wantBlock(t, "before the removal", k1)
			b.offer(nil)
			return b
		}, func(t *testing.T, b *bgH, what string) {
			b.wantNoBlock(t, "after "+what)
			if _, err := os.Lstat(filepath.Join(b.l.Current(), BreakglassCAFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("after %s: %s still in force (%v)", what, BreakglassCAFile, err)
			}
		})
		t.Logf("crashed at %d points: %v", len(points), points)
	})
	t.Run("rollback_of_addition_never_names_missing_file", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, "")
		// The self-test fails once sshd reads the block: the fake stalls
		// from that reload until the next one.
		b.run.onReload = func(string) {
			b.reloaded()
			b.sshd.setStall(hasBlock(string(b.loadedNow()), bgAccount))
		}
		_, bad := b.watch(0)
		b.offer(k1)
		r, err := b.apply()
		if err == nil || !r.Rollback || r.RollbackSelfTest != "pass" {
			t.Fatalf("the addition did not roll back: %v, %+v", err, r)
		}
		b.wantNoBlock(t, "after the rollback")
		if g := b.inForce(t); bgTrusts(g, k1) {
			t.Fatal("the rollback left the break-glass key in force")
		}
		if p := bad(); len(p) > 0 {
			t.Fatal(p[0])
		}
	})
	t.Run("crash_on_rollback_of_addition_never_names_missing_file", func(t *testing.T) {
		// Review of PR #185: an addition whose self-test fails, crashed at
		// each fault point of its run (the rollback's included), then the
		// next run's recovery and apply.
		t.Parallel()
		var points []string
		for k := 1; k < 200; k++ {
			b := newBGHost(t, false, "")
			b.run.onReload = func(string) {
				b.reloaded()
				b.sshd.setStall(hasBlock(string(b.loadedNow()), bgAccount))
			}
			b.offer(k1)
			fl, bad := b.watch(k)
			_, err := b.apply()
			crashed := isCrash(err)
			what := "the run without a crash"
			if crashed {
				what = "the crash at " + fl.points[k-1]
			}
			problems := bad()
			if m := b.consistent("after " + what); m != "" {
				problems = append(problems, m)
			}
			_, bad2 := b.watch(0)
			if r, err := b.apply(); err != nil && !r.Rollback {
				t.Fatalf("the run after %s: %v", what, err)
			}
			if m := b.consistent("after the run after " + what); m != "" {
				problems = append(problems, m)
			}
			if problems = append(problems, bad2()...); len(problems) > 0 {
				t.Fatalf("%s: %s", what, problems[0])
			}
			b.wantNoBlock(t, "after the run after "+what)
			if g := b.inForce(t); bgTrusts(g, k1) {
				t.Fatalf("after the run after %s: the break-glass key is in force", what)
			}
			if !crashed {
				t.Logf("crashed at %d points: %v", len(points), points)
				return
			}
			points = append(points, fl.points[k-1])
		}
		t.Fatal("more than 199 fault points")
	})
	// handBuilt writes the break-glass trio for key 1 into dir, and drops
	// its revoked.krl unless krl is set.
	handBuilt := func(t *testing.T, dir string, krl bool) {
		t.Helper()
		for n, c := range map[string]string{BreakglassCAFile: bgLine(k1), BreakglassPrincipalsFile: bgPrincipals, BreakglassKRLFile: ""} {
			writeFile(t, filepath.Join(dir, n), []byte(c))
		}
		if !krl {
			if err := os.Remove(filepath.Join(dir, KRLFile)); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("dropdue_removal_never_names_missing_file", func(t *testing.T) {
		// Review of PR #185: dropDue lands a removal of the break-glass
		// files: a draining CA past its end while current holds the list
		// and the accepted bundle has no field.
		t.Parallel()
		f := newFixture(t)
		h := newTestHost(t, f)
		h.writePasswd("root:x:0:0:root:/root:/bin/bash\n" + probeLogin + "\n" + bgLogin + "\n")
		h.cfg.Exec = matchRunner{h: h}
		b := &bgH{testHost: h}
		h.run.onReload = func(string) { b.reloaded() }
		old := seedKey(t, seedDrainOld)
		h.useBundle(3, f.withBundle(3, func(bu *trust.Bundle) { f.drainingCA(trust.RoleUser, old, drainAt)(bu) }))
		h.installed("role:ops")
		handBuilt(t, h.l.Gen(h.current()), true)
		w, err := h.engine().wantDropIn()
		if err != nil || !hasBlock(string(w.Bytes), bgAccount) {
			t.Fatalf("the drop-in for the hand-built current has no block (%v):\n%s", err, w.Bytes)
		}
		writeFile(t, h.l.DropIn(), w.Bytes)
		b.reloaded()
		_, bad := b.watch(0)
		before := h.current()
		h.clock.advance(2 * time.Hour)
		h.publishUnverifiedKRL()
		if _, err := h.apply(); !errors.Is(err, state.ErrKRL) {
			t.Fatalf("the refused capture past the end: %v, want krl_not_verified", err)
		}
		if h.current() == before || h.lastGood() != h.current() {
			t.Fatalf("current %d (before %d), last-good %d: want the drop landed and committed", h.current(), before, h.lastGood())
		}
		if g := b.inForce(t); holdsBreakglass(g) {
			t.Fatal("the drop kept the break-glass CA list in force")
		}
		b.wantNoBlock(t, "after the drop")
		if p := bad(); len(p) > 0 {
			t.Fatal(p[0])
		}
	})
	t.Run("recover_to_last_good_removes_block", func(t *testing.T) {
		// Review of PR #185: --recover-to-last-good from a current that
		// holds the break-glass list to a last-good without it, through
		// the direct swap (no revoked.krl) and through Transition.
		t.Parallel()
		for name, krl := range map[string]bool{"direct_swap": false, "transition": true} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, "")
				lg := b.current()
				foreign := copyGen(t, b.l.Gen(lg), func(dir string) { handBuilt(t, dir, krl) })
				repoint(t, b.l.Current(), foreign)
				writeFile(t, b.l.DropIn(), DropIn(b.l, DropInSpec{Breakglass: bgAccount}))
				b.reloaded()
				if m := b.consistent("before the recovery"); m != "" {
					t.Fatal(m)
				}
				_, bad := b.watch(0)
				b.cfg.RecoverToLastGood = true
				if r, err := b.apply(); err != nil || b.current() != lg {
					t.Fatalf("recover: %+v, %v, current %d, want %d", r, err, b.current(), lg)
				}
				b.wantNoBlock(t, "after the recovery")
				if p := bad(); len(p) > 0 {
					t.Fatal(p[0])
				}
			})
		}
	})
	// The fourth round (orchestrator decision 2026-12-22): the break-glass
	// files are in the generation even while the block is withheld, so a
	// foreign line naming them trusts the break-glass CA for another
	// account. D-07 runs before a swap that brings the CA list in, and
	// before a write that adds the block.
	foreignBG := func(b *bgH) {
		other := filepath.Join(b.l.DropInDir(), "50-other.conf")
		b.writeRootFile(strings.TrimPrefix(other, b.l.Root+"/"), []byte("Match User deploy\n\tTrustedUserCAKeys "+bgPaths(b.l)["trustedusercakeys"]+"\n"), 0o644)
	}
	const noBGAccount = "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin"
	t.Run("withheld_addition_refused_by_foreign_line", func(t *testing.T) {
		t.Parallel()
		b := newBGHost(t, false, noBGAccount)
		foreignBG(b)
		before := b.current()
		b.offer(k1)
		_, err := b.apply()
		var pe *PreflightError
		if !errors.As(err, &pe) || b.current() != before {
			t.Fatalf("a withheld addition beside a foreign line naming the break-glass CA list: %v, current %d (before %d)", err, b.current(), before)
		}
		if g := b.inForce(t); holdsBreakglass(g) {
			t.Fatal("the refused addition put the break-glass files in force")
		}
		b.wantNoBlock(t, "after the refusal")
	})
	t.Run("hostcerts_released_block", func(t *testing.T) {
		// A withheld block stops being withheld (passwd fixed): HostCerts
		// writes it only while no foreign trust line is read.
		t.Parallel()
		for name, foreign := range map[string]bool{"foreign_line": true, "no_foreign_line": false} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, noBGAccount)
				b.offer(k1)
				if r := b.mustApply(); r.BreakglassWithheld != "breakglass_account_missing" {
					t.Fatalf("breakglass_withheld %q, want breakglass_account_missing", r.BreakglassWithheld)
				}
				if foreign {
					foreignBG(b)
				}
				b.writePasswd("root:x:0:0:root:/root:/bin/bash\n" + probeLogin + "\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n" + bgLogin + "\n")
				if err := os.Mkdir(b.l.Outbox(), 0o750); err != nil {
					t.Fatal(err)
				}
				r, err := HostCerts(context.Background(), b.cfg, b.l)
				if err != nil {
					t.Fatalf("HostCerts: %v (%+v)", err, r)
				}
				doc, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				recorded := strings.Contains(string(doc), `"breakglass_withheld":"breakglass_config_not_effective"`)
				if foreign {
					b.wantNoBlock(t, "HostCerts beside a foreign line")
					if !recorded {
						t.Fatalf("HostCerts' report %s does not record breakglass_config_not_effective", doc)
					}
					return
				}
				b.wantBlock(t, "HostCerts with no foreign line", k1)
				if recorded {
					t.Fatalf("HostCerts' report %s records breakglass_config_not_effective", doc)
				}
			})
		}
	})
	t.Run("dropdue_never_adds_breakglass_files", func(t *testing.T) {
		// dropDue lands a drop while the accepted bundle has the field and
		// current lacks the files: the drop brings no break-glass file in.
		t.Parallel()
		f := newFixture(t)
		h := newTestHost(t, f)
		h.cfg.Exec = matchRunner{h: h}
		old := seedKey(t, seedDrainOld)
		h.useBundle(3, f.withBundle(3, func(bu *trust.Bundle) {
			f.drainingCA(trust.RoleUser, old, drainAt)(bu)
			bu.Breakglass = bgEntry(k1)
		}))
		h.installed("role:ops")
		for _, n := range bgTrio {
			if err := os.Remove(filepath.Join(h.l.Current(), n)); err != nil {
				t.Fatal(err)
			}
		}
		w, err := h.engine().wantDropIn()
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, h.l.DropIn(), w.Bytes)
		before := h.current()
		h.clock.advance(2 * time.Hour)
		h.publishUnverifiedKRL()
		if _, err := h.apply(); !errors.Is(err, state.ErrKRL) {
			t.Fatalf("the refused capture past the end: %v, want krl_not_verified", err)
		}
		if h.current() == before {
			t.Fatal("the drop did not land")
		}
		g, err := readGeneration(h.l.Gen(h.current()))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range bgTrio {
			if _, ok := g.Files[n]; ok {
				t.Fatalf("the drop brought %s in", n)
			}
		}
	})
}

// The account check and its report (03-14, B7).

// bgShadowHash is a shadow line for account with a password hash.
func bgShadowHash(account string) string { return account + ":$6$salt$hash:20000::::::\n" }

// usableBG is a bgH whose emergency account passes every check: bgLogin,
// an executable /bin/bash under the root and a password hash in shadow.
func usableBG(t *testing.T) *bgH {
	t.Helper()
	b := newBGHost(t, false, "")
	b.writeRootFile("bin/bash", []byte("#!/bin/sh\n"), 0o755)
	b.writeRootFile("etc/shadow", []byte(bgShadowHash(bgAccount)), 0o640)
	return b
}

// bgStatus writes the status of b, giving it an outbox first.
func bgStatus(t *testing.T, b *bgH) *heartbeat.Status {
	t.Helper()
	if _, err := os.Lstat(b.l.Outbox()); errors.Is(err, os.ErrNotExist) {
		withOutbox(t, b.testHost)
	}
	return writeStatus(t, b.testHost, StatusUpdate{})
}

// wantBG fails unless the status b writes and CheckBreakglass (what
// preflight and check print) both report state for account with exactly
// problems, in order.
func wantBG(t *testing.T, b *bgH, state, account string, problems ...string) {
	t.Helper()
	for what, got := range map[string]*heartbeat.Breakglass{
		"the status":      bgStatus(t, b).Breakglass,
		"CheckBreakglass": CheckBreakglass(context.Background(), b.cfg, b.l),
	} {
		if got == nil || got.State != state || got.Account != account || !slices.Equal(got.Problems, problems) {
			t.Fatalf("%s reports breakglass %+v, want state %s, account %s, problems %v", what, got, state, account, problems)
		}
	}
}

// TestBreakglassAccount (03-14, B7): the agent's check of the emergency
// account it serves, as the heartbeat and certlease-agent preflight and
// check report it. One leaf per problem code; a code the account guard
// records when it withholds the drop-in's Match block is the same code
// here; usable needs every check passed; no break-glass CA list in force,
// no object.
func TestBreakglassAccount(t *testing.T) {
	k1 := bgKey(t, 0)
	ctx := context.Background()
	t.Run("usable", func(t *testing.T) {
		t.Parallel()
		b := usableBG(t)
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		wantBG(t, b, heartbeat.BreakglassUsable, bgAccount)
	})
	t.Run("no_field_omitted", func(t *testing.T) {
		t.Parallel()
		b := usableBG(t)
		if s := bgStatus(t, b); s.Breakglass != nil {
			t.Fatalf("a status without the field reports breakglass %+v", s.Breakglass)
		}
		if got := CheckBreakglass(ctx, b.cfg, b.l); got != nil {
			t.Fatalf("CheckBreakglass without the field: %+v", got)
		}
		b.offer(k1)
		b.mustApply()
		b.offer(nil)
		b.mustApply()
		if s := bgStatus(t, b); s.Breakglass != nil {
			t.Fatalf("a status after the removal reports breakglass %+v", s.Breakglass)
		}
	})
	// guarded applies the break-glass key to b, wants the guard to withhold
	// the block with code, and the check to report it as the only problem.
	guarded := func(t *testing.T, b *bgH, account, code string) {
		t.Helper()
		b.offer(k1)
		r := b.mustApply()
		b.wantNoBlock(t, "withheld")
		if r.BreakglassWithheld != code {
			t.Fatalf("breakglass_withheld %q, want %q", r.BreakglassWithheld, code)
		}
		wantBG(t, b, heartbeat.BreakglassConfigured, account, code)
	}
	t.Run("breakglass_account_missing", func(t *testing.T) {
		t.Parallel()
		guarded(t, newBGHost(t, false, "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin"), bgAccount, CodeBreakglassMissing)
	})
	t.Run("breakglass_account_privileged", func(t *testing.T) {
		t.Parallel()
		for name, passwd := range map[string]string{
			"uid_0":     bgAccount + ":x:0:0::/root:/bin/bash",
			"duplicate": bgLogin + "\n" + bgAccount + ":x:992:992::/root:/bin/bash",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, passwd)
				b.writeRootFile("bin/bash", []byte("#!/bin/sh\n"), 0o755)
				b.writeRootFile("etc/shadow", []byte(bgShadowHash(bgAccount)), 0o640)
				guarded(t, b, bgAccount, CodeBreakglassPrivileged)
			})
		}
	})
	t.Run("breakglass_account_mapped", func(t *testing.T) {
		t.Parallel()
		b := usableBG(t)
		b.writeRootFile("etc/shadow", []byte(bgShadowHash("deploy")), 0o640)
		b.cfg.BreakglassAccount = "deploy"
		guarded(t, b, "deploy", CodeBreakglassMapped)
	})
	t.Run("breakglass_config_not_effective", func(t *testing.T) {
		t.Parallel()
		t.Run("earlier_foreign_match", func(t *testing.T) {
			t.Parallel()
			b := usableBG(t)
			b.writeRootFile(strings.TrimPrefix(filepath.Join(b.l.DropInDir(), "00-a.conf"), b.l.Root+"/"),
				[]byte("Match Group wheel\n\tAuthorizedKeysFile .ssh/authorized_keys\n"), 0o644)
			guarded(t, b, bgAccount, CodeBreakglassConfigNotEffective)
		})
		t.Run("sshd_overrides_block", func(t *testing.T) {
			// The block was in force at the apply; sshd now reports another
			// value for the account (a file changed since).
			t.Parallel()
			b := usableBG(t)
			b.offer(k1)
			b.mustApply()
			b.run.mu.Lock()
			b.run.match = map[string]map[string]string{bgAccount: {"authorizedkeysfile": ".ssh/authorized_keys"}}
			b.run.mu.Unlock()
			wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, CodeBreakglassConfigNotEffective)
		})
	})
	// Review of PR #187: the block is in force, but the break-glass files
	// it names let no certificate in, or sshd offers the account no public
	// key login. Each is breakglass_config_not_effective.
	t.Run("files_in_force_trust_no_key", func(t *testing.T) {
		t.Parallel()
		// Each case replaces one file of the generation in force, or
		// removes it (nil content).
		for name, edit := range map[string]struct {
			file    string
			content []byte
		}{
			"no_key_line":        {BreakglassCAFile, []byte("# certlease: no key\n\n")},
			"unparsable_line":    {BreakglassCAFile, []byte("not-a-key\n")},
			"krl_missing":        {BreakglassKRLFile, nil},
			"principals_missing": {BreakglassPrincipalsFile, nil},
			"principal_absent":   {BreakglassPrincipalsFile, []byte(breakglassHeader + "deploy\n")},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := usableBG(t)
				b.offer(k1)
				b.mustApply()
				b.wantBlock(t, "added", k1)
				wantBG(t, b, heartbeat.BreakglassUsable, bgAccount)
				p := filepath.Join(b.l.Current(), edit.file)
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if edit.content != nil {
					writeFile(t, p, edit.content)
				}
				wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, CodeBreakglassConfigNotEffective)
			})
		}
	})
	t.Run("rollback_keeping_rotation_trusts_no_key", func(t *testing.T) {
		// A key 1 to key 2 rotation whose self-test fails rolls back
		// through RollbackKeeping, which keeps only the lines current and
		// last-good share: the break-glass CA list in force is there but
		// empty, so the block stays and no break-glass login can succeed.
		t.Parallel()
		k2 := bgKey(t, 1)
		b := usableBG(t)
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		// The fake sshd stalls the self-test while current trusts key 2.
		b.cfg.Fault = func(string) error {
			dir, err := filepath.EvalSymlinks(b.l.Current())
			if err != nil {
				return err
			}
			g, err := readGeneration(dir)
			b.sshd.setStall(err == nil && bgTrusts(g, k2))
			return nil
		}
		b.offer(k2)
		r, err := b.apply()
		if err == nil || !r.Rollback {
			t.Fatalf("the rotation did not roll back: %v, %+v", err, r)
		}
		b.cfg.Fault = nil
		b.sshd.setStall(false)
		g := b.inForce(t)
		if _, ok := g.Files[BreakglassCAFile]; !ok || bgTrusts(g, k1) || bgTrusts(g, k2) {
			t.Fatalf("after the rollback the break-glass CA list in force is %q, want present and trusting neither key", g.Files[BreakglassCAFile])
		}
		wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, CodeBreakglassConfigNotEffective)
	})
	t.Run("pubkey_authentication_off", func(t *testing.T) {
		// A foreign Match all, or a later global line, turns public key
		// login off for the account while the block is in force.
		t.Parallel()
		b := usableBG(t)
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		b.run.mu.Lock()
		b.run.match = map[string]map[string]string{bgAccount: {"pubkeyauthentication": "no"}}
		b.run.mu.Unlock()
		wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, CodeBreakglassConfigNotEffective)
	})
	// checked applies the break-glass key to b, wants the block written,
	// and the check to report problems.
	checked := func(t *testing.T, b *bgH, problems ...string) {
		t.Helper()
		b.offer(k1)
		b.mustApply()
		b.wantBlock(t, "added", k1)
		wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, problems...)
	}
	t.Run("breakglass_shell_missing", func(t *testing.T) {
		t.Parallel()
		for name, shell := range map[string]string{"nologin": "/usr/sbin/nologin", "false": "/bin/false", "absent": "/bin/zsh", "not_executable": "/bin/sh"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newBGHost(t, false, bgAccount+":x:991:991::/home/"+bgAccount+":"+shell)
				b.writeRootFile("usr/sbin/nologin", []byte("#!/bin/false\n"), 0o755)
				b.writeRootFile("bin/false", []byte("#!/bin/false\n"), 0o755)
				b.writeRootFile("bin/sh", []byte("#!/bin/false\n"), 0o644)
				b.writeRootFile("etc/shadow", []byte(bgShadowHash(bgAccount)), 0o640)
				checked(t, b, CodeBreakglassShellMissing)
			})
		}
	})
	t.Run("breakglass_account_locked", func(t *testing.T) {
		t.Parallel()
		for name, field := range map[string]string{"locked_hash": "!$6$salt$hash", "never_set": "!!"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := usableBG(t)
				b.writeRootFile("etc/shadow", []byte(bgAccount+":"+field+":20000::::::\n"), 0o640)
				checked(t, b, CodeBreakglassLocked)
			})
		}
	})
	t.Run("breakglass_password_unusable", func(t *testing.T) {
		t.Parallel()
		for name, shadow := range map[string]string{
			"no_shadow":  "",
			"star":       bgAccount + ":*:20000::::::\n",
			"empty":      bgAccount + "::20000::::::\n",
			"malformed":  bgAccount + "\n",
			"other_only": bgShadowHash("deploy"),
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := usableBG(t)
				if shadow == "" {
					if err := os.Remove(filepath.Join(b.l.Root, "etc", "shadow")); err != nil {
						t.Fatal(err)
					}
				} else {
					b.writeRootFile("etc/shadow", []byte(shadow), 0o640)
				}
				checked(t, b, CodeBreakglassPasswordUnusable)
			})
		}
	})
	t.Run("breakglass_account_excluded", func(t *testing.T) {
		t.Parallel()
		b := usableBG(t)
		b.offer(k1)
		b.mustApply()
		b.run.mu.Lock()
		b.run.extraFor = map[string]string{bgAccount: "denyusers certlease-*\n"}
		b.run.mu.Unlock()
		wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount, CodeBreakglassExcluded)
	})
	t.Run("problems_in_order", func(t *testing.T) {
		t.Parallel()
		b := usableBG(t)
		b.writeRootFile("etc/shadow", []byte(bgAccount+":!$6$salt$hash:20000::::::\n"), 0o640)
		b.offer(k1)
		b.mustApply()
		b.run.mu.Lock()
		b.run.extraFor = map[string]string{bgAccount: "denyusers certlease-*\n"}
		b.run.match = map[string]map[string]string{bgAccount: {"authenticationmethods": "any"}}
		b.run.mu.Unlock()
		b.writeRootFile("bin/bash", []byte("#!/bin/sh\n"), 0o644)
		wantBG(t, b, heartbeat.BreakglassConfigured, bgAccount,
			CodeBreakglassShellMissing, CodeBreakglassLocked, CodeBreakglassExcluded, CodeBreakglassConfigNotEffective)
	})
	t.Run("swapping_status_carries_previous", func(t *testing.T) {
		// A swap's status runs no program (publishPending), so it carries
		// the previous object.
		t.Parallel()
		b := usableBG(t)
		b.offer(k1)
		b.mustApply()
		wantBG(t, b, heartbeat.BreakglassUsable, bgAccount)
		b.writePasswd("root:x:0:0:root:/root:/bin/bash\n" + probeLogin + "\n")
		s, err := WriteStatus(ctx, b.cfg, b.l, StatusUpdate{Swapping: true})
		if err != nil || s.Breakglass == nil || s.Breakglass.State != heartbeat.BreakglassUsable {
			t.Fatalf("a swap's status: %v, breakglass %+v, want the previous usable", err, s)
		}
	})
	t.Run("codes_in_closed_set", func(t *testing.T) {
		t.Parallel()
		set := heartbeat.BreakglassProblems()
		for _, c := range []string{CodeBreakglassMissing, CodeBreakglassShellMissing, CodeBreakglassLocked, CodeBreakglassPasswordUnusable,
			CodeBreakglassExcluded, CodeBreakglassConfigNotEffective, CodeBreakglassPrivileged, CodeBreakglassMapped} {
			if !slices.Contains(set, c) {
				t.Errorf("%s is not in heartbeat.BreakglassProblems() %v", c, set)
			}
		}
		if len(set) != 8 {
			t.Errorf("heartbeat.BreakglassProblems() has %d codes, want the 8 of the agent", len(set))
		}
	})
	t.Run("preflight_and_check_line", func(t *testing.T) {
		t.Parallel()
		for want, b := range map[string]*heartbeat.Breakglass{
			"break-glass: -": nil,
			"break-glass: usable, account certlease-breakglass": {State: heartbeat.BreakglassUsable, Account: bgAccount},
			"break-glass: configured: NOT USABLE (breakglass_account_locked, breakglass_account_excluded), account emerg": {
				State: heartbeat.BreakglassConfigured, Account: "emerg", Problems: []string{CodeBreakglassLocked, CodeBreakglassExcluded}},
		} {
			if got := BreakglassLine(b); got != want {
				t.Errorf("BreakglassLine(%+v) = %q, want %q", b, got, want)
			}
		}
	})
}
