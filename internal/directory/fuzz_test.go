package directory

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// FuzzClassify (04-08): the input selects a sequence of mutations on the
// classifier's base directory for each side of the pair, two bytes each
// (which mutation, which of its edits), at most six. Classify does not
// panic, and reports a widening wherever the oracle finds one.
func FuzzClassify(f *testing.F) {
	mutations := classifyMutations(f)
	base := classifyBase(f)
	choose := func(name string, edit byte) []byte {
		i := slices.IndexFunc(mutations, func(m mutation) bool { return m.name == name })
		if i < 0 {
			f.Fatalf("no mutation %s", name)
		}
		return []byte{byte(i), edit} //nolint:gosec // G115: fewer than 256 mutations
	}
	f.Add([]byte{}, []byte{})
	f.Add([]byte{}, choose("machine_role_removed", 3))
	f.Add(choose("approvals_cleared", 0), choose("approvers_changed", 1))
	f.Add(choose("user_added", 0), append(choose("role_principal_moved", 2), choose("host_moved", 0)...))
	f.Add(choose("installation_id_cleared", 0), choose("role_removed", 3))
	f.Fuzz(func(t *testing.T, before, after []byte) {
		side := func(choices []byte) *Directory {
			d := cloneDirectory(t, base)
			for i := 0; i+1 < len(choices) && i < 12; i += 2 {
				mutations[int(choices[i])%len(mutations)].apply(d, int(choices[i+1]))
			}
			return d
		}
		old, next := side(before), side(after)
		if old.Validate() != nil || next.Validate() != nil {
			return
		}
		unsound(t, old, next)
	})
}

// FuzzParseDirectory (T-02-13): Parse never panics, refuses only with
// ErrInvalid, and accepts only the canonical encoding: a parsed
// directory's Canonical() is exactly the input.
func FuzzParseDirectory(f *testing.F) {
	valid := mustCanonical(f, fixture(f))
	f.Add(valid)
	for _, name := range []string{"directory_v1.json", "directory_hosts_v1.json", "directory_approvals_v1.json"} {
		if golden, err := os.ReadFile(filepath.Join(vectorDir, name)); err == nil { //nolint:gosec // G304: fixed test vector path
			f.Add(golden)
		}
	}
	hosts := mustCanonical(f, hostsFixture(f))
	f.Add(hosts)
	f.Add(bytes.Replace(hosts, []byte(`"web1.lab.example"`), []byte(`"WEB1.lab.example"`), 1))
	f.Add(bytes.Replace(hosts, []byte(`"principals":["web1",`), []byte(`"principals":["2001:db8::1",`), 1))
	f.Add(bytes.Replace(hosts, []byte(`,"machines":`), []byte(`,"machines":[],"x":`), 1))
	f.Add(append([]byte("{ "), valid[1:]...))
	f.Add(append([]byte(`{"comment":"x",`), valid[1:]...))
	f.Add(bytes.Replace(valid, []byte(`"version":1`), []byte(`"version":0`), 1))
	f.Add(bytes.Replace(valid, []byte(`"status":"active"`), []byte(`"status":"disabled"`), 1))
	f.Add(append(append([]byte(nil), valid...), '\n'))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse error = %v, want ErrInvalid", err)
			}
			return
		}
		c, err := d.Canonical()
		if err != nil {
			t.Fatalf("a parsed directory does not encode: %v", err)
		}
		if !bytes.Equal(c, data) {
			t.Fatalf("Parse accepted a non-canonical encoding:\n in  %q\n out %q", data, c)
		}
	})
}
