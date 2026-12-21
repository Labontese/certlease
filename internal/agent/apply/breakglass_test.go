//go:build linux

package apply

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	probecert "github.com/Labontese/certlease/internal/agent/probe"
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
