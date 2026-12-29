package lift_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The outcome worker must run with every validator gone, so no package of this repository may bring in the validator
// module, CometBFT, or a BLS library. Two packages are older than the worker and use the validator's proof verifier;
// nothing the worker is made of may import them, and no package is added here.
var usesValidatorVerifier = map[string]bool{
	"github.com/certen/proofs-service/cmd/proof-service": true,
	"github.com/certen/proofs-service/pkg/server":        true,
}

var (
	validatorModule = regexp.MustCompile(`^github\.com/(certen/independant-validator|certenIO/certen-validator)(/|$)`)
	cometBFT        = regexp.MustCompile(`^github\.com/(cometbft|tendermint)/`)
	blsLibrary      = regexp.MustCompile(`(?i)(^|[/-])(bls|blst|bls12-?381|bls12381|chainbls|bls-eth-go-binary)(/|$)`)
)

// blsImporters may import a BLS library. go-ethereum uses one for its precompiles and blob proofs. The two finality packages
// check a TARGET chain's own consensus: Ethereum's sync committee and the Telcoin committee of Adiri; arbfinal/synthworld makes
// the synthetic sync committee of the Arbitrum fixtures. No validator key is involved in any of them.
var blsImporters = regexp.MustCompile(`^(github\.com/(ethereum|consensys|crate-crypto|supranational)/` +
	`|github\.com/certen/proofs-service/lift/pkg/finality/(ethl1|adiri|arbfinal/synthworld)(_test)?(/|$))`)

// The reader of who approved a payment (pkg/outcome/authority) decodes transactions with Accumulate's own library, whose logging takes these helpers of
// CometBFT: its logger, its settings file and what these two are made of. None of them talks to a node or takes part in a consensus, and no package of
// ours may import one itself. Anything else of CometBFT (consensus, node, p2p, rpc, abci, types, ..) stays refused, whoever brings it.
var (
	cometHelpers    = regexp.MustCompile(`^github\.com/cometbft/(cometbft-db|cometbft/(config|version|libs/(bytes|log|os|service)))$`)
	helperImporters = regexp.MustCompile(`^(github\.com/cometbft/cometbft/(config|libs/(log|os|service))|gitlab\.com/accumulatenetwork/accumulate/(internal/logging|pkg/database/merkle))$`)
)

type goPackage struct {
	ImportPath string
	Imports    []string
	Error      *struct{ Err string }
}

func bare(p string) string { p, _, _ = strings.Cut(p, " ["); return strings.TrimSuffix(p, ".test") }

// forbidden names every import that breaks the rule, with the package that makes it.
func forbidden(pkgs []goPackage) []string {
	found := map[string]bool{}
	for _, p := range pkgs {
		from := bare(p.ImportPath)
		if p.Error != nil {
			found[from+" cannot be read: "+p.Error.Err] = true
		}
		for _, im := range p.Imports {
			to := bare(im)
			switch {
			case validatorModule.MatchString(to):
				found[from+" imports the validator module: "+to] = true
			case cometHelpers.MatchString(to) && helperImporters.MatchString(from):
			case cometBFT.MatchString(to):
				found[from+" imports CometBFT: "+to] = true
			case blsLibrary.MatchString(to) && !blsImporters.MatchString(from):
				found[from+" imports a BLS library: "+to] = true
			case usesValidatorVerifier[to] && !usesValidatorVerifier[from]:
				found[from+" imports a package that uses the validator's verifier: "+to] = true
			}
		}
	}
	var out []string
	for f := range found {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// goList is the import graph of the patterns, tests included, for this machine or for the server (linux, cgo on).
func goList(t *testing.T, server bool, patterns ...string) []goPackage {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-e", "-deps", "-test", "-json=ImportPath,Imports,Error"}, patterns...)...)
	cmd.Dir = ".."
	cmd.Env = os.Environ()
	if server {
		cmd.Env = append(cmd.Env, "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=1")
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	var pkgs []goPackage
	for d := json.NewDecoder(strings.NewReader(string(out))); ; {
		var p goPackage
		if err := d.Decode(&p); errors.Is(err, io.EOF) {
			return pkgs
		} else if err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
}

// workerPackages are all packages of this repository but the two older ones.
func workerPackages(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "./...")
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./...: %v", err)
	}
	var pkgs []string
	for _, p := range strings.Fields(string(out)) {
		if !usesValidatorVerifier[p] {
			pkgs = append(pkgs, p)
		}
	}
	return pkgs
}

func TestNothingTheWorkerIsMadeOfNeedsAValidator(t *testing.T) {
	roots := workerPackages(t)
	if len(roots) < 40 {
		t.Fatalf("only %d packages found: the scan is not seeing the tree", len(roots))
	}
	for _, server := range []bool{false, true} {
		pkgs := goList(t, server, roots...)
		if len(pkgs) < 500 {
			t.Fatalf("only %d packages in the import graph: the scan is not transitive", len(pkgs))
		}
		for _, f := range forbidden(pkgs) {
			t.Errorf("server=%v: %s", server, f)
		}
	}
}

// anotherRepository says that a folder directly under the root holds the Go module of another repository, as a checkout that somebody has there for a comparison.
// The other modules of this repository (the simulator's tests, the genesis tool) are read like everything else in it.
func anotherRepository(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." || strings.ContainsRune(rel, filepath.Separator) {
		return false
	}
	name := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
		line, _, _ := strings.Cut(string(b), "\n")
		return strings.TrimSpace(strings.TrimPrefix(line, "module "))
	}
	module := name(dir)
	return module != "" && !strings.HasPrefix(module+"/", name(root)+"/")
}

// go list leaves out files behind a build tag; their own imports are read from the source.
func TestNoFileBehindABuildTagNeedsAValidator(t *testing.T) {
	files, bad := readImports(t, "..")
	for _, b := range bad {
		t.Error(b)
	}
	if files < 500 {
		t.Fatalf("only %d files read", files)
	}
}

// readImports gives how many Go files of the repository at root it read, and each import that breaks the rule.
func readImports(t *testing.T, root string) (files int, bad []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "node_modules" || n == ".git" || anotherRepository(root, p) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		pkg := goPackage{ImportPath: "github.com/certen/proofs-service/" + filepath.ToSlash(rel)}
		if usesValidatorVerifier[pkg.ImportPath] {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, im := range f.Imports {
			s, _ := strconv.Unquote(im.Path.Value)
			pkg.Imports = append(pkg.Imports, s)
		}
		for _, b := range forbidden([]goPackage{pkg}) {
			bad = append(bad, p+": "+b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, bad
}

// The checkout of another repository in the workspace is not read. Everything of this one is, also a module of its own below the root.
func TestTheSourceScanReadsThisRepositoryWhole(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":                           "module github.com/certen/proofs-service\n",
		"pkg/a/a.go":                       "//go:build planted\n\npackage a\n\nimport _ \"github.com/cometbft/cometbft/crypto/ed25519\"\n",
		"pkg/b/simtest/go.mod":             "module github.com/certen/proofs-service/pkg/b/simtest\n",
		"pkg/b/simtest/b.go":               "package b\n\nimport _ \"github.com/certen/independant-validator/pkg/x\"\n",
		"own/go.mod":                       "module github.com/certen/proofs-service/own\n",
		"own/c.go":                         "package c\n\nimport _ \"github.com/cometbft/cometbft/config\"\n",
		"certen-validator/go.mod":          "module github.com/certen/independant-validator\n",
		"certen-validator/pkg/d/d.go":      "package d\n\nimport _ \"github.com/cometbft/cometbft/config\"\n",
		"certen-validator/lite/go.mod":     "module github.com/certen/independant-validator/lite\n",
		"certen-validator/lite/pkg/e/e.go": "package e\n\nimport _ \"github.com/cometbft/cometbft/config\"\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	files, bad := readImports(t, root)
	got := strings.Join(bad, "\n")
	if files != 3 || len(bad) != 3 || !strings.Contains(got, "a.go: ") || !strings.Contains(got, "b.go: ") || !strings.Contains(got, "c.go: ") {
		t.Errorf("%d files read, want 3, and a breach in each:\n%s", files, got)
	}
}

// The scan fails on an import of each kind, planted in testdata (which no build sees): direct, through a package that
// looks harmless, and in a test file only.
func TestTheScanFailsOnAPlantedImport(t *testing.T) {
	for dir, want := range map[string]string{
		"validator": "planted/validator imports the validator module: github.com/certen/independant-validator/pkg/crypto/bls",
		"cometbft":  "planted/cometbft imports CometBFT: github.com/cometbft/cometbft/crypto/ed25519",
		"bls":       "planted/bls imports a BLS library: github.com/consensys/gnark-crypto/ecc/bls12-381",
		"indirect":  "planted/validator imports the validator module: github.com/certen/independant-validator/pkg/crypto/bls",
		"intest":    "planted/intest imports CometBFT: github.com/cometbft/cometbft/crypto/ed25519",
	} {
		got := strings.Join(forbidden(goList(t, false, "./lift/testdata/planted/"+dir)), "\n")
		if !strings.Contains(got, want) {
			t.Errorf("%s: want %q, got:\n%s", dir, want, got)
		}
	}
	got := forbidden([]goPackage{{ImportPath: "github.com/certen/proofs-service/pkg/outcome", Imports: []string{"github.com/certen/proofs-service/pkg/server"}}})
	if len(got) != 1 {
		t.Errorf("an import of pkg/server was not reported: %v", got)
	}
}

func TestOnlyAccumulatesLibraryBringsTheHelpersOfCometBFT(t *testing.T) {
	const ours, acc, comet = "github.com/certen/proofs-service/pkg/outcome/authority", "gitlab.com/accumulatenetwork/accumulate/", "github.com/cometbft/cometbft/"
	for _, x := range []struct {
		from, to string
		bad      int
	}{
		{acc + "internal/logging", comet + "libs/log", 0},
		{comet + "config", "github.com/cometbft/cometbft-db", 0},
		{ours, comet + "libs/log", 1},
		{ours, comet + "config", 1},
		{acc + "internal/logging", comet + "consensus", 1},
		{acc + "internal/logging", comet + "libs/logx", 1},
		{acc + "internal/node", comet + "libs/log", 1},
		{comet + "config", comet + "types", 1},
		{comet + "config", comet + "p2p", 1},
	} {
		if got := forbidden([]goPackage{{ImportPath: x.from, Imports: []string{x.to}}}); len(got) != x.bad {
			t.Errorf("%s imports %s: %v", x.from, x.to, got)
		}
	}
}
