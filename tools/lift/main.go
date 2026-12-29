// Command lift copies code from the independent validator (IV) and the Midnight attestor (MA) into this repository's
// lift/ tree and writes lift/PROVENANCE.tsv. It is the way a file under lift/ is made. One that is
// changed here afterwards is named in liftcheck.ChangedHere, and is left alone from then on.
//
//	go run ./tools/lift -iv <IV checkout at its pinned commit> -ma <MA checkout at its pinned commit>          write
//	go run ./tools/lift -iv ... -ma ... -check                                                                 compare
//
// A copy is the source file with one change: the module path prefix in its import lines (spec.go, rewrites). An extract
// is a file made of whole top-level declarations of one source file, their text unchanged, where the rest of that file
// would bring in validator code. Both kinds carry the SHA-256 of the source file; an extract also carries one hash per
// declaration, so lift/provenance_test.go can check either without the source.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/certen/proofs-service/lift/liftcheck"
)

func main() {
	iv := flag.String("iv", "", "checkout of the validator repository at "+ivCommit)
	ma := flag.String("ma", "", "checkout of the Midnight attestor repository at "+maCommit)
	root := flag.String("root", "lift", "the lift tree")
	check := flag.Bool("check", false, "compare instead of write")
	flag.Parse()
	log.SetFlags(0)
	files, rows, err := plan(map[string]string{"iv": *iv, "ma": *ma})
	if err != nil {
		log.Fatal(err)
	}
	// The schema catalog is owned here (C14 WP3): it is never lifted, and its rows are carried over as they stand.
	current, err := os.ReadFile(filepath.Join(*root, liftcheck.File))
	if err != nil {
		log.Fatal(err)
	}
	if err := changedFrom(map[string]string{"iv": *iv, "ma": *ma}, string(current)); err != nil {
		log.Fatal(err)
	}
	rows, err = withOwned(rows, string(current))
	if err != nil {
		log.Fatal(err)
	}
	prov := liftcheck.Format(rows)
	if *check {
		bad := 0
		for p, want := range files {
			got, err := os.ReadFile(filepath.Join(*root, filepath.FromSlash(p)))
			if err != nil || !bytes.Equal(got, want) {
				bad++
				fmt.Println("differs:", p)
			}
		}
		got, _ := os.ReadFile(filepath.Join(*root, liftcheck.File))
		if string(got) != prov {
			bad++
			fmt.Println("differs:", liftcheck.File)
		}
		if bad > 0 {
			log.Fatalf("%d of %d files differ from their source", bad, len(files))
		}
		fmt.Printf("%d files equal their source\n", len(files))
		return
	}
	for p, b := range files {
		full := filepath.Join(*root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(*root, liftcheck.File), []byte(prov), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d files written\n", len(files))
}

func plan(src map[string]string) (map[string][]byte, []liftcheck.Row, error) {
	files := map[string][]byte{}
	var rows []liftcheck.Row
	put := func(r liftcheck.Row, b []byte) error {
		if liftcheck.ChangedHere[r.Path] != "" {
			return nil // changed here since: the file and its row stay as they are
		}
		if _, dup := files[r.Path]; dup {
			return fmt.Errorf("%s is produced twice", r.Path)
		}
		files[r.Path] = b
		r.SHA256 = liftcheck.Sum(b)
		rows = append(rows, r)
		return nil
	}
	whole := func(repo, p string) error {
		b, err := os.ReadFile(filepath.Join(src[repo], filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		out := b
		if strings.HasSuffix(p, ".go") {
			out = liftcheck.Rewrite(repo, p, b)
		}
		return put(liftcheck.Row{Path: p, Kind: liftcheck.Copy, Repo: repo, Source: p, Commit: commits[repo], SourceSHA256: liftcheck.Sum(b)}, out)
	}
	if err := walkDirs(src, dirs, whole); err != nil {
		return nil, nil, err
	}
	for _, f := range wholeFiles {
		if err := whole(f.repo, f.path); err != nil {
			return nil, nil, err
		}
	}
	for _, x := range extracts {
		b, err := os.ReadFile(filepath.Join(src[x.repo], filepath.FromSlash(x.source)))
		if err != nil {
			return nil, nil, err
		}
		out, decls, err := extract(x, b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", x.source, err)
		}
		r := liftcheck.Row{Path: x.dest, Kind: liftcheck.Extract, Repo: x.repo, Source: x.source, Commit: commits[x.repo], SourceSHA256: liftcheck.Sum(b), Decls: decls}
		if err := put(r, out); err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	return files, rows, nil
}

// walkDirs hands every file of the lifted directories to whole, except the files left out, those that were changed here, and the owned schema catalog:
// a lift never copies the validator's catalog over the one this repository owns.
func walkDirs(src map[string]string, ds []item, whole func(repo, p string) error) error {
	for _, d := range ds {
		base := filepath.Join(src[d.repo], filepath.FromSlash(d.path))
		err := filepath.WalkDir(base, func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			rel, err := filepath.Rel(src[d.repo], path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if _, left := leftOut[rel]; left {
				return nil
			}
			if liftcheck.OwnedPath(rel) {
				return nil // owned here; the source's file is the copy
			}
			if liftcheck.ChangedHere[rel] != "" {
				return nil // changed here since the source was retired
			}
			return whole(d.repo, rel)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// changedFrom checks what the rows of the files that were changed here say of their sources, since no lift makes those rows.
func changedFrom(src map[string]string, current string) error {
	have, err := liftcheck.Parse(current)
	if err != nil {
		return err
	}
	for _, r := range have {
		if r.Kind != liftcheck.Different {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src[r.Repo], filepath.FromSlash(r.Source)))
		if err != nil {
			return err
		}
		if liftcheck.Sum(b) != r.SourceSHA256 || r.Commit != commits[r.Repo] {
			return fmt.Errorf("%s was changed here, and its row does not name its source %s at %s", r.Path, r.Source, commits[r.Repo])
		}
	}
	return nil
}

// withOwned adds the owned rows and those of the files that were changed here of the current provenance table to the lifted rows, in path order.
func withOwned(rows []liftcheck.Row, current string) ([]liftcheck.Row, error) {
	have, err := liftcheck.Parse(current)
	if err != nil {
		return nil, err
	}
	out := append([]liftcheck.Row{}, rows...)
	for _, r := range have {
		if r.Kind == liftcheck.Owned || r.Kind == liftcheck.Different {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// extract builds a file from the named declarations of src, in source order, each with its doc comment.
func extract(x extractSpec, src []byte) ([]byte, []liftcheck.Decl, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, x.source, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	want := map[string]bool{}
	for _, d := range x.decls {
		want[d] = true
	}
	var body bytes.Buffer
	used := map[string]bool{}
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
			continue
		}
		hit := false
		for _, n := range liftcheck.Names(d) {
			if want[n] {
				hit = true
				delete(want, n)
			}
		}
		if !hit {
			continue
		}
		body.WriteString("\n")
		body.Write(liftcheck.Text(fset, src, d))
		body.WriteString("\n")
		ast.Inspect(d, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := s.X.(*ast.Ident); ok {
					used[id.Name] = true
				}
			}
			return true
		})
	}
	if len(want) > 0 {
		return nil, nil, fmt.Errorf("declarations not found: %v", want)
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "// Made by tools/lift from %s of %s: whole declarations, text unchanged. Do not edit.\n\npackage %s\n\nimport (\n", x.source, liftcheck.RepoName(x.repo), x.pkg())
	for _, im := range f.Imports {
		p := strings.Trim(im.Path.Value, `"`)
		name := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		if alias, ok := importNames[p]; ok && im.Name == nil {
			name = alias
		}
		if !used[name] {
			continue
		}
		out.WriteByte('\t')
		if im.Name != nil {
			out.WriteString(im.Name.Name + " ")
		}
		fmt.Fprintf(&out, "%q\n", p)
	}
	out.WriteString(")\n")
	out.Write(body.Bytes())
	b := liftcheck.Rewrite(x.repo, x.source, out.Bytes())
	decls, err := liftcheck.DeclSums(x.repo, x.source, b)
	return b, decls, err
}
