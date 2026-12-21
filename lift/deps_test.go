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

// go list leaves out files behind a build tag; their own imports are read from the source.
func TestNoFileBehindABuildTagNeedsAValidator(t *testing.T) {
	files := 0
	err := filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "testdata" || n == "node_modules" || n == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel, _ := filepath.Rel("..", filepath.Dir(p))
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
			t.Errorf("%s: %s", p, b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 500 {
		t.Fatalf("only %d files read", files)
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
