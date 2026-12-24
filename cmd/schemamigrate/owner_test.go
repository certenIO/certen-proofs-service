package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	schema "github.com/certen/proofs-service/lift/db"
)

// catalogFile is one migration: its file name (version and slug, which fix the order) and the SHA-256 of its bytes.
type catalogFile struct{ Name, SHA256 string }

func readCatalogDir(dir string) ([]catalogFile, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.sql"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []catalogFile
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out = append(out, catalogFile{filepath.Base(n), hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// compareCopy returns every way a copy of the catalog differs from this one, the owner's. The copy may be behind (the
// owner applies a migration first); it may not hold a file the owner lacks, nor differ in a name, an order or a byte.
func compareCopy(owner, copy []catalogFile) []string {
	if len(owner) == 0 || len(copy) == 0 {
		return []string{fmt.Sprintf("empty catalog: %d at the owner, %d in the copy", len(owner), len(copy))}
	}
	var bad []string
	for i, c := range copy {
		if i >= len(owner) {
			bad = append(bad, fmt.Sprintf("%s is only in the copy: its holder would demand a schema the owner never applies", c.Name))
			continue
		}
		if c.Name != owner[i].Name {
			bad = append(bad, fmt.Sprintf("position %d: %s at the owner, %s in the copy", i, owner[i].Name, c.Name))
			continue
		}
		if c.SHA256 != owner[i].SHA256 {
			bad = append(bad, fmt.Sprintf("%s: SHA-256 %s at the owner, %s in the copy", c.Name, owner[i].SHA256, c.SHA256))
		}
	}
	return bad
}

// ValidatorEnv names a checkout of certen-validator, whose db/migrations is a copy of this catalog that its verify-only
// start checks against.
const ValidatorEnv = "CERTEN_VALIDATOR_DIR"

// The validator's copy of the catalog is this one, file for file, byte for byte, in the same order.
func TestTheValidatorCatalogIsACopyOfThisOne(t *testing.T) {
	dir := strings.TrimSpace(os.Getenv(ValidatorEnv))
	if dir == "" {
		t.Fatalf("%s is required: it names a checkout of certen-validator, whose catalog copy is checked here (a skipped gate is not a green gate)", ValidatorEnv)
	}
	owner, err := readCatalogDir("../../lift/db/migrations")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := readCatalogDir(filepath.Join(dir, "db", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range compareCopy(owner, cp) {
		t.Error(b)
	}
	embedded, err := schema.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(embedded) != len(owner) {
		t.Fatalf("the binary embeds %d migrations, the directory holds %d", len(embedded), len(owner))
	}
	for i, m := range embedded {
		if m.Name != owner[i].Name || hex.EncodeToString(m.SHA256[:]) != owner[i].SHA256 {
			t.Errorf("embedded %s differs from the file %s", m.Name, owner[i].Name)
		}
	}
	// T-44: a copy that holds every migration holds this catalog's fingerprints too, one per reviewed PostgreSQL major and
	// the baseline, file for file and byte for byte.
	if len(cp) == len(owner) {
		for _, b := range compareCopyFingerprints("../../lift/db", filepath.Join(dir, "db")) {
			t.Error(b)
		}
	}
	t.Logf("the validator's %d migrations equal the first %d of the owner's %d", len(cp), len(cp), len(owner))
}

// compareCopyFingerprints returns every way the *.fingerprint files of a copy's catalog directory differ from the owner's:
// a name on one side only, a different byte, or none at all.
func compareCopyFingerprints(ownerDir, copyDir string) []string {
	read := func(dir string) (map[string]string, error) {
		names, err := filepath.Glob(filepath.Join(dir, "*.fingerprint"))
		out := map[string]string{}
		for _, n := range names {
			b, rerr := os.ReadFile(n)
			if rerr != nil {
				return nil, rerr
			}
			sum := sha256.Sum256(b)
			out[filepath.Base(n)] = hex.EncodeToString(sum[:])
		}
		return out, err
	}
	owner, err := read(ownerDir)
	if err != nil {
		return []string{err.Error()}
	}
	cp, err := read(copyDir)
	if err != nil {
		return []string{err.Error()}
	}
	if len(owner) == 0 || len(cp) == 0 {
		return []string{fmt.Sprintf("no fingerprint files: %d at the owner, %d in the copy", len(owner), len(cp))}
	}
	var bad []string
	for n, sum := range owner {
		if c, ok := cp[n]; !ok {
			bad = append(bad, fmt.Sprintf("fingerprint %s is missing from the copy", n))
		} else if c != sum {
			bad = append(bad, fmt.Sprintf("fingerprint %s: SHA-256 %s at the owner, %s in the copy", n, sum, c))
		}
	}
	for n := range cp {
		if _, ok := owner[n]; !ok {
			bad = append(bad, fmt.Sprintf("fingerprint %s is only in the copy", n))
		}
	}
	sort.Strings(bad)
	return bad
}

func TestCopyFingerprintComparisonReportsEachDrift(t *testing.T) {
	files := map[string]string{"schema.fingerprint": "aa\n", "schema.pg16.fingerprint": "bb\n", "baseline.fingerprint": "cc\n"}
	write := func(t *testing.T, f map[string]string) string {
		dir := t.TempDir()
		for n, b := range f {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	owner := write(t, files)
	if bad := compareCopyFingerprints(owner, write(t, files)); len(bad) != 0 {
		t.Fatalf("equal fingerprints were reported: %v", bad)
	}
	for name, tc := range map[string]struct {
		change func(map[string]string)
		want   string
	}{
		"a changed byte":         {func(f map[string]string) { f["schema.pg16.fingerprint"] = "bX\n" }, "SHA-256"},
		"a major missing":        {func(f map[string]string) { delete(f, "schema.pg16.fingerprint") }, "missing from the copy"},
		"a major only in a copy": {func(f map[string]string) { f["schema.pg17.fingerprint"] = "dd\n" }, "only in the copy"},
		"no fingerprints at all": {func(f map[string]string) { clear(f) }, "no fingerprint files"},
	} {
		f := map[string]string{}
		for n, b := range files {
			f[n] = b
		}
		tc.change(f)
		if bad := strings.Join(compareCopyFingerprints(owner, write(t, f)), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: got %q, want a report containing %q", name, bad, tc.want)
		}
	}
}

func TestCatalogCopyComparisonReportsEachDrift(t *testing.T) {
	owner := []catalogFile{{"00000_a.sql", "aa"}, {"00001_b.sql", "bb"}, {"00002_c.sql", "cc"}}
	if bad := compareCopy(owner, owner[:2]); len(bad) != 0 {
		t.Fatalf("a copy behind the owner was refused: %v", bad)
	}
	for name, tc := range map[string]struct {
		copy []catalogFile
		want string
	}{
		"a changed byte":               {[]catalogFile{{"00000_a.sql", "aa"}, {"00001_b.sql", "bX"}}, "SHA-256"},
		"a migration only in the copy": {append(append([]catalogFile{}, owner...), catalogFile{"00003_d.sql", "dd"}), "only in the copy"},
		"a renamed migration":          {[]catalogFile{{"00000_a.sql", "aa"}, {"00001_x.sql", "bb"}}, "position 1"},
		"a swapped order":              {[]catalogFile{{"00001_b.sql", "bb"}, {"00000_a.sql", "aa"}}, "position 0"},
		"an empty copy":                {nil, "empty catalog"},
	} {
		bad := compareCopy(owner, tc.copy)
		if len(bad) == 0 || !strings.Contains(strings.Join(bad, "\n"), tc.want) {
			t.Errorf("%s: got %v, want a report containing %q", name, bad, tc.want)
		}
	}
}
