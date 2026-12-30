package lift_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/liftcheck"
)

// ours are the files under lift/ that are not lifted.
var ours = map[string]bool{
	liftcheck.File: true, "README.md": true, "provenance_test.go": true, "deps_test.go": true, "writers_test.go": true,
	"owned_test.go": true, "owners_test.go": true, "db/OWNERS.tsv": true, "db/owner_test.go": true, // the schema's owner (C14 WP3)
	"pkg/finality/repo_root_test.go":           true,
	"pkg/chain/strategy/observer_test.go":      true,
	"pkg/kernel/outcome/repository_test.go":    true,
	"liftcheck/liftcheck.go":                   true,
	"pkg/finality/basefinal/walk_test.go":      true,
	"pkg/finality/basefinal/recapture_test.go": true,
	"pkg/finality/olderhead/olderhead.go":      true, // T-357
	"pkg/finality/olderhead/olderhead_test.go": true,
	"pkg/finality/ethsepolia/upto.go":          true,
	"pkg/finality/ethsepolia/upto_test.go":     true,
	"pkg/finality/arbfinal/build/kept.go":      true, // T-523
	"pkg/finality/arbfinal/build/kept_test.go": true,
	"pkg/finality/arbfinal/build/upto.go":      true,
	"pkg/finality/arbfinal/build/upto_test.go": true,
	"pkg/finality/ethsepolia/aim.go":           true, // T-496
	"pkg/finality/ethsepolia/aim_test.go":      true,
	"pkg/finality/ethsepolia/aim_keep_test.go": true,
	"testdata/planted/bls/p.go":                true,
	"testdata/planted/cometbft/p.go":           true,
	"testdata/planted/indirect/p.go":           true,
	"testdata/planted/validator/p.go":          true,
	"testdata/planted/intest/p.go":             true,
	"testdata/planted/intest/p_test.go":        true,
}

var (
	commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sum    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// checkProvenance returns every way the files and the table disagree.
func checkProvenance(files map[string][]byte, rows []liftcheck.Row) []string {
	var bad []string
	say := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	listed := map[string]bool{}
	for _, r := range rows {
		if listed[r.Path] {
			say("%s is listed twice", r.Path)
		}
		listed[r.Path] = true
		b, ok := files[r.Path]
		if !ok {
			say("%s is listed but absent", r.Path)
			continue
		}
		origin := liftcheck.RepoName(r.Repo) != "" && r.Source != "" && commit.MatchString(r.Commit) && sum.MatchString(r.SourceSHA256)
		switch {
		case r.Kind == liftcheck.Owned:
			if !origin && r.Repo+r.Source+r.Commit+r.SourceSHA256 != "" {
				say("%s: an owned file names all of its origin (repository, path, commit, SHA-256) or none of it", r.Path)
			}
		case !origin:
			say("%s: source repository, path, commit or SHA-256 is missing", r.Path)
		}
		if liftcheck.Sum(b) != r.SHA256 {
			say("%s: its bytes are not the listed ones", r.Path)
		}
		if liftcheck.OwnedPath(r.Path) && r.Kind != liftcheck.Owned {
			say("%s is owned here: the schema catalog is not lifted (kind %q)", r.Path, r.Kind)
		}
		if (r.Kind == liftcheck.Different) != (liftcheck.ChangedHere[r.Path] != "") {
			say("%s: a file is of the kind %q when liftcheck.ChangedHere says why it differs, and only then (kind %q)", r.Path, liftcheck.Different, r.Kind)
		}
		switch r.Kind {
		case liftcheck.Different:
			if liftcheck.Sum(liftcheck.Restore(r.Repo, r.Source, b)) == r.SourceSHA256 {
				say("%s: does not differ from its source, so it is a copy", r.Path)
			}
		case liftcheck.Owned:
			if !liftcheck.OwnedPath(r.Path) {
				say("%s: only the schema catalog is owned; lifted code is a copy or an extract", r.Path)
			}
		case liftcheck.Copy:
			src := b
			if strings.HasSuffix(r.Path, ".go") {
				src = liftcheck.Restore(r.Repo, r.Source, b)
			}
			if liftcheck.Sum(src) != r.SourceSHA256 {
				say("%s: differs from its source by more than the module path", r.Path)
			}
		case liftcheck.Extract:
			got, err := liftcheck.DeclSums(r.Repo, r.Source, b)
			if err != nil || len(got) == 0 || len(got) != len(r.Decls) {
				say("%s: has %d declarations, %d are listed (%v)", r.Path, len(got), len(r.Decls), err)
				continue
			}
			for i, d := range got {
				if d != r.Decls[i] {
					say("%s: declaration %s differs from its source", r.Path, d.Name)
				}
			}
		default:
			say("%s: unknown kind %q", r.Path, r.Kind)
		}
	}
	for p := range files {
		if !listed[p] && !ours[p] {
			say("%s has no provenance", p)
		}
	}
	return bad
}

func load(t *testing.T) (map[string][]byte, []liftcheck.Row) {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		files[filepath.ToSlash(p)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := liftcheck.Parse(string(files[liftcheck.File]))
	if err != nil {
		t.Fatal(err)
	}
	return files, rows
}

// Every file under lift/ is the code of the validator (or the Midnight attestor) at a named commit, unchanged but for the
// module path, or is named above as ours, or in liftcheck.ChangedHere with the reason why it was changed.
func TestEveryLiftedFileIsItsSource(t *testing.T) {
	files, rows := load(t)
	for _, b := range checkProvenance(files, rows) {
		t.Error(b)
	}
	if len(rows) < 4000 {
		t.Fatalf("only %d rows: the table is not being read", len(rows))
	}
}

// Each way a lifted file can drift is reported.
func TestProvenanceCheckReportsEachDrift(t *testing.T) {
	src := []byte("package p\n\nimport \"github.com/certen/independant-validator/pkg/q\"\n\nvar A = q.B\n")
	local := liftcheck.Rewrite("iv", "pkg/p/a.go", src)
	decls, err := liftcheck.DeclSums("iv", "pkg/p/b.go", local)
	if err != nil {
		t.Fatal(err)
	}
	c := strings.Repeat("a", 40)
	fresh := func() (map[string][]byte, []liftcheck.Row) {
		return map[string][]byte{"pkg/p/a.go": local, "pkg/p/b.go": local}, []liftcheck.Row{
			{Path: "pkg/p/a.go", Kind: liftcheck.Copy, Repo: "iv", Source: "pkg/p/a.go", Commit: c, SourceSHA256: liftcheck.Sum(src), SHA256: liftcheck.Sum(local)},
			{Path: "pkg/p/b.go", Kind: liftcheck.Extract, Repo: "iv", Source: "pkg/p/b.go", Commit: c, SourceSHA256: liftcheck.Sum(src), SHA256: liftcheck.Sum(local), Decls: decls},
		}
	}
	if bad := checkProvenance(fresh()); len(bad) != 0 {
		t.Fatalf("a true copy was reported: %v", bad)
	}
	const changed = "pkg/finality/basefinal/live.go"
	edited := []byte(strings.Replace(string(local), "q.B", "q.C", 1))
	for name, tc := range map[string]struct {
		change func(f map[string][]byte, r []liftcheck.Row)
		want   string
	}{
		"an edited copy": {func(f map[string][]byte, r []liftcheck.Row) { f["pkg/p/a.go"] = edited }, "not the listed ones"},
		"an edited copy with its hash fixed": {func(f map[string][]byte, r []liftcheck.Row) {
			f["pkg/p/a.go"] = edited
			r[0].SHA256 = liftcheck.Sum(edited)
		}, "more than the module path"},
		"an edited extract with its hash fixed": {func(f map[string][]byte, r []liftcheck.Row) {
			f["pkg/p/b.go"] = edited
			r[1].SHA256 = liftcheck.Sum(edited)
		}, "declaration A differs"},
		"a declaration added to an extract": {func(f map[string][]byte, r []liftcheck.Row) {
			b := append(append([]byte{}, local...), "\nvar Z = 1\n"...)
			f["pkg/p/b.go"], r[1].SHA256 = b, liftcheck.Sum(b)
		}, "has 2 declarations, 1 are listed"},
		"a file with no row":   {func(f map[string][]byte, r []liftcheck.Row) { f["pkg/p/c.go"] = local }, "pkg/p/c.go has no provenance"},
		"a row with no file":   {func(f map[string][]byte, r []liftcheck.Row) { delete(f, "pkg/p/a.go") }, "listed but absent"},
		"a row with no commit": {func(f map[string][]byte, r []liftcheck.Row) { r[0].Commit = "main" }, "is missing"},
		"a changed file that nobody gave a reason for": {func(f map[string][]byte, r []liftcheck.Row) {
			f["pkg/p/a.go"] = edited
			r[0].Kind, r[0].SHA256 = liftcheck.Different, liftcheck.Sum(edited)
		}, "and only then"},
		"a file with a reason that is listed as a copy": {func(f map[string][]byte, r []liftcheck.Row) {
			f[changed] = local
			r[0].Path = changed
		}, "and only then"},
		"a changed file that is its source": {func(f map[string][]byte, r []liftcheck.Row) {
			f[changed] = local
			r[0].Path, r[0].Kind = changed, liftcheck.Different
		}, "so it is a copy"},
		"a changed file whose bytes are others": {func(f map[string][]byte, r []liftcheck.Row) {
			f[changed] = append(edited[:len(edited):len(edited)], '\n')
			r[0].Path, r[0].Kind, r[0].SHA256 = changed, liftcheck.Different, liftcheck.Sum(edited)
		}, "not the listed ones"},
		"a changed file without its source": {func(f map[string][]byte, r []liftcheck.Row) {
			f[changed] = edited
			r[0].Path, r[0].Kind, r[0].SHA256, r[0].Commit = changed, liftcheck.Different, liftcheck.Sum(edited), ""
		}, "is missing"},
		"an unknown kind":     {func(f map[string][]byte, r []liftcheck.Row) { r[0].Kind = "edited" }, "unknown kind"},
		"a file listed twice": {func(f map[string][]byte, r []liftcheck.Row) { r[1].Path = r[0].Path }, "listed twice"},
	} {
		f, r := fresh()
		tc.change(f, r)
		if bad := strings.Join(checkProvenance(f, r), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: want %q, got %q", name, tc.want, bad)
		}
	}
}
