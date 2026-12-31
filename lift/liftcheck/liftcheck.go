// Package liftcheck holds the rules a lifted file obeys and the provenance table's format. It is shared by tools/lift,
// which makes the files, and lift/provenance_test.go, which checks them. It is not lifted code.
package liftcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

// File is the provenance table's name in the lift tree.
const File = "PROVENANCE.tsv"

// Kinds of lifted file.
const (
	Copy    = "copy"    // the whole source file; only the module path prefix differs
	Extract = "extract" // whole declarations of the source file, their text unchanged
	// Owned is a file of the shared schema catalog, which this repository owns (VR C14 WP3). It is not lifted: tools/lift
	// leaves it alone, and the validator's db/migrations is the copy, checked against it. Its bytes are pinned like any
	// other row. The origin columns name the validator file it began as, or are all empty for a file that began here.
	Owned = "owned"
	// Different is a file that began as a copy and has been changed here, because its source is retired with the validators and is not changed any more. Its row names the source as a copy's does, and
	// its bytes are pinned. Only the files of ChangedHere may be of this kind.
	Different = "changed"
)

// ChangedHere are those files, and why each differs from its source.
var ChangedHere = map[string]string{
	"pkg/finality/arbfinal/build/prover.go":             olderHead + "; the source of its Ethereum headers is told the hash that they must end with, and the blocks of the confirmation and its state are held to the hash that the log names (T-496); a state proof is held to its block before it is kept, and a kept one that does not hold is passed over (T-523)",
	"pkg/finality/arbfinal/build/prover_test.go":        "a test that builds the block of the confirmation anew names its new hash in the log too (T-496), and a world can have a word in the slot of the fast confirmer (T-523)",
	"pkg/finality/arbposted/builder.go":                 olderHead,
	"pkg/finality/basefinal/build.go":                   olderHead + "; a game that was captured within the finality delay is captured again when the delay is over (T-521), what is captured holds against its block before it is kept, and a capture of a block that was replaced is taken again (T-523)",
	"pkg/finality/basefinal/capture.go":                 "the builder looks at a capture before it is stored (T-523)",
	"pkg/finality/basefinal/gateb8_test.go":             "a kept capture without its proofs is taken again, and a capture that is to be kept has them (T-523)",
	"pkg/finality/basefinal/live.go":                    "a node that answers with another Ethereum block does not lead the proof round for ever (T-363)",
	"pkg/finality/baseposted/build.go":                  olderHead,
	"pkg/finality/legacyhdr/isolationtest/isolation.go": "the list of capture items has the kept head of a Sepolia leg (T-496)",
	"pkg/finality/ethsepolia/spine.go":                  "a source of several nodes is told the hash that the headers must end with, so it leaves a node on another chain of blocks (T-496)",
	"pkg/finality/ethsepolia/build.go":                  "a leg keeps the finalized head of its first attempt until its proof is made, so a slow node does not hold it up for ever (T-496)",
}

const olderHead = "a leg is proven under the oldest finalized Ethereum head that covers it, so it stays provable after 54 hours (T-357)"

// OwnedPath reports whether a path of the lift tree is part of the schema catalog: a migration file directly under
// db/migrations, or one of the fingerprints of db/: the approved one of each reviewed PostgreSQL major (15, 16) and the
// adoption baseline.
func OwnedPath(p string) bool {
	switch p {
	case "db/schema.fingerprint", "db/schema.pg16.fingerprint", "db/baseline.fingerprint":
		return true
	}
	name, ok := strings.CutPrefix(p, "db/migrations/")
	return ok && !strings.Contains(name, "/") && strings.HasSuffix(name, ".sql")
}

const liftModule = "github.com/certen/proofs-service/lift/"

var modules = map[string]string{
	"iv": "github.com/certen/independant-validator/",
	"ma": "github.com/certen/midnight-attestor/",
}

// RepoName is the repository a short name stands for.
func RepoName(repo string) string { return strings.TrimSuffix(modules[repo], "/") }

// chainBLS: the Telcoin (Adiri) finality rules check the target chain's own committee signatures. The source does it
// through the validator's signing package; here the same verification code is in a package of its own, with no key file
// handling. Only files of pkg/finality/adiri import it.
const (
	validatorBLS = "pkg/crypto/bls\""
	chainBLS     = "pkg/finality/adiri/chainbls\""
)

// Rewrite applies the module path change. It is the only difference between a copy and its source.
func Rewrite(repo, source string, b []byte) []byte {
	if strings.HasPrefix(source, "pkg/finality/adiri/") {
		b = bytes.ReplaceAll(b, []byte("\t\""+modules[repo]+validatorBLS), []byte("\tbls \""+liftModule+chainBLS))
	}
	return bytes.ReplaceAll(b, []byte(modules[repo]), []byte(liftModule))
}

// Restore undoes Rewrite.
func Restore(repo, source string, b []byte) []byte {
	if strings.HasPrefix(source, "pkg/finality/adiri/") {
		b = bytes.ReplaceAll(b, []byte("\tbls \""+liftModule+chainBLS), []byte("\t\""+modules[repo]+validatorBLS))
	}
	return bytes.ReplaceAll(b, []byte(liftModule), []byte(modules[repo]))
}

// Sum is the SHA-256 of b in hex.
func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Decl is one declaration of an extract: its name and the SHA-256 of its text in the source.
type Decl struct{ Name, SHA256 string }

// Row is one line of the provenance table.
type Row struct {
	Path, Kind, Repo, Source, Commit, SourceSHA256, SHA256 string
	Decls                                                  []Decl
}

const header = "path\tkind\tsource_repo\tsource_path\tsource_commit\tsource_sha256\tsha256\tdeclarations\n"

// Format writes the table.
func Format(rows []Row) string {
	var b strings.Builder
	b.WriteString(header)
	for _, r := range rows {
		var ds []string
		for _, d := range r.Decls {
			ds = append(ds, d.Name+"="+d.SHA256)
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Path, r.Kind, r.Repo, r.Source, r.Commit, r.SourceSHA256, r.SHA256, strings.Join(ds, ";"))
	}
	return b.String()
}

// Parse reads the table.
func Parse(s string) ([]Row, error) {
	if !strings.HasPrefix(s, header) {
		return nil, fmt.Errorf("%s: unexpected header", File)
	}
	var rows []Row
	for i, l := range strings.Split(strings.TrimSuffix(s[len(header):], "\n"), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 8 {
			return nil, fmt.Errorf("%s line %d: %d fields", File, i+2, len(f))
		}
		r := Row{Path: f[0], Kind: f[1], Repo: f[2], Source: f[3], Commit: f[4], SourceSHA256: f[5], SHA256: f[6]}
		if f[7] != "" {
			for _, d := range strings.Split(f[7], ";") {
				n, h, ok := strings.Cut(d, "=")
				if !ok {
					return nil, fmt.Errorf("%s line %d: declaration %q", File, i+2, d)
				}
				r.Decls = append(r.Decls, Decl{n, h})
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// Names are the names a top-level declaration declares; a method is Type.Name.
func Names(d ast.Decl) []string {
	switch x := d.(type) {
	case *ast.FuncDecl:
		if x.Recv == nil {
			return []string{x.Name.Name}
		}
		t := x.Recv.List[0].Type
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return []string{id.Name + "." + x.Name.Name}
		}
	case *ast.GenDecl:
		var out []string
		for _, s := range x.Specs {
			switch y := s.(type) {
			case *ast.TypeSpec:
				out = append(out, y.Name.Name)
			case *ast.ValueSpec:
				for _, n := range y.Names {
					out = append(out, n.Name)
				}
			}
		}
		return out
	}
	return nil
}

// Text is a declaration's source text with its doc comment.
func Text(fset *token.FileSet, src []byte, d ast.Decl) []byte {
	start := d.Pos()
	switch x := d.(type) {
	case *ast.FuncDecl:
		if x.Doc != nil {
			start = x.Doc.Pos()
		}
	case *ast.GenDecl:
		if x.Doc != nil {
			start = x.Doc.Pos()
		}
	}
	return src[fset.Position(start).Offset:fset.Position(d.End()).Offset]
}

// DeclSums hashes every declaration of a lifted file as its text is in the source.
func DeclSums(repo, source string, b []byte) ([]Decl, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, source, b, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var out []Decl
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.IMPORT {
			continue
		}
		out = append(out, Decl{strings.Join(Names(d), ","), Sum(Restore(repo, source, Text(fset, b, d)))})
	}
	return out, nil
}
