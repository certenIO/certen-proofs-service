package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// notPassed are the settings that compose does not give to the container, with the reason. They are all older than the kernel payments, and have never arrived there: a
// line in the .env of a host, which other programs read too, would begin to act with the next start.
var notPassed = map[string]string{
	"API_HOST": "the container listens on all its addresses; BIND_ADDR and API_PORT say where the host does", "METRICS_PORT": "read, and used by nothing", "HEALTH_CHECK_PORT": "read, and used by nothing",
	"JWT_SECRET": "read, and used by nothing", "TLS_ENABLED": "read, and used by nothing", "RATE_LIMIT_WINDOW": "read, and used by nothing", "DATABASE_REQUIRED": "the service in compose always has one",
	"DATABASE_MAX_CONNS": "older", "DATABASE_MIN_CONNS": "older", "DATABASE_MAX_IDLE_TIME": "older", "DATABASE_MAX_LIFETIME": "older", "RATE_LIMIT_REQUESTS": "older", "API_KEY_REQUIRED": "older",
	"TRUST_PROXY": "believes an address from everybody, so it is not for a line that somebody forgot", "PROOFS_SERVICE_TOKEN_SECRET": "the older name of PROOFS_SERVICE_TOKEN_SECRET_V1",
	"PROOFS_SERVICE_TOKEN_SECRET_V2": "a second secret that would be accepted", "GOOGLE_CLOUD_PROJECT": "the other name of FIREBASE_PROJECT_ID",
}

var setting = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)

// settings are the names that the service's own packages ask the environment for: what stands in a call of Getenv, LookupEnv or getEnv.., and every such name in a function
// that is given the environment as `env`. Its packages are those that it imports, and what these import. lift/ is left out: it is the validators' code, of which this service uses no part that reads settings.
func settings(t *testing.T, root string) map[string]string {
	t.Helper()
	found, dirs := map[string]string{}, []string{"cmd/proof-service"}
	take := func(at string, n ast.Node) (some bool) {
		ast.Inspect(n, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
				if s, _ := strconv.Unquote(l.Value); setting.MatchString(s) {
					found[s], some = at, true
				}
			}
			return true
		})
		return some
	}
	file := func(path string) {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "parts.go" { // it only says what is not set
			return
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			dir, ours := strings.CutPrefix(strings.Trim(i.Path.Value, `"`), "github.com/certen/proofs-service/")
			if ours && !strings.HasPrefix(dir, "lift/") && !slices.Contains(dirs, dir) {
				dirs = append(dirs, dir)
			}
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, p := range fn.Type.Params.List {
				for _, n := range p.Names {
					if n.Name == "env" {
						take(path, fn.Body)
					}
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok || len(c.Args) == 0 {
					return true
				}
				name := ""
				switch f := c.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				reads := name == "Getenv" || name == "LookupEnv" || strings.HasPrefix(name, "getEnv")
				if reads && !take(path, c.Args[0]) && !strings.HasPrefix(fn.Name.Name, "getEnv") {
					t.Errorf("%s: %s reads a setting whose name this test does not see", path, fn.Name.Name)
				}
				return true
			})
		}
	}
	for i := 0; i < len(dirs); i++ { // file adds to them
		paths, err := filepath.Glob(filepath.Join(root, dirs[i], "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatal(dirs[i], err)
		}
		for _, p := range paths {
			file(p)
		}
	}
	return found
}

// environment is what compose gives to the service: both files, as on the host, where the second goes over the first.
func environment(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{"docker-compose.yml", "docker-compose.override.yml"} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		var f struct {
			Services map[string]struct {
				Environment map[string]string
			}
		}
		if err == nil {
			err = yaml.Unmarshal(raw, &f)
		}
		if err != nil {
			t.Fatal(name, err)
		}
		maps.Copy(out, f.Services["proof-service"].Environment)
	}
	return out
}

// After a rebuild the service had no kernel payments, and said nothing: it read settings that compose did not pass on (CODE-CHECK-3, row 2).
func TestComposePassesEverySettingOn(t *testing.T) {
	const root = "../.."
	reads, gets := settings(t, root), environment(t, root)
	for _, must := range []string{"OUTCOME_DATABASE_URL", "OUTCOME_EVIDENCE_URL", "PROOF_REQUESTS", "PROOF_REQUEST_ON_DEMAND_DEADLINE", "IDENTITY_DATABASE_URL", "DATABASE_URL", "AUTH_REQUIRED"} {
		if reads[must] == "" {
			t.Errorf("this test does not see that the program reads %s", must)
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(reads)) {
		given, ok := gets[name]
		why, left := notPassed[name]
		switch {
		case ok && left:
			t.Errorf("%s is passed on, and stands among those that are not (%s)", name, why)
		case !ok && !left:
			t.Errorf("%s (read in %s) is not passed on by docker-compose.yml: a value in .env would do nothing", name, reads[name])
		}
		if ok && !strings.Contains(string(readme), "`"+name+"`") {
			t.Errorf("README.md does not name %s", name)
		}
		if part := parts[name]; part != "" && given != "${"+name+":-}" || strings.HasPrefix(given, "${"+name) && !strings.HasPrefix(given, "${"+name+":-") {
			t.Errorf("%s is %q; without a value the service has to start as before: ${%s:-}", name, given, name)
		}
	}
	for name := range parts {
		if reads[name] == "" {
			t.Errorf("the start names %s, and the program does not read it", name)
		}
	}
	for name := range notPassed {
		if reads[name] == "" {
			t.Errorf("%s is among those not passed on, and nothing reads it", name)
		}
	}
}

func TestTheStartSaysWhichPartsAreOff(t *testing.T) {
	if raw, err := os.ReadFile("main.go"); err != nil || !strings.Contains(string(raw), "logger.Print(partsOff(os.Getenv))") {
		t.Error("the start does not say it", err)
	}
	all := map[string]string{"OUTCOME_DATABASE_URL": "postgres://reader:s3cret@db/outcome", "OUTCOME_EVIDENCE_URL": "http://vr-outcome:8092", "PROOF_REQUESTS": "on",
		"IDENTITY_DATABASE_URL": "postgres://id:s3cret@db/identity", "IDENTITY_ACCUMULATE_NODES": "[]"}
	said := func(without ...string) string {
		return partsOff(func(name string) string {
			if slices.Contains(without, name) {
				return ""
			}
			return all[name]
		})
	}
	if s := said(); s != "All parts are on" {
		t.Error(s)
	}
	for name := range all {
		s := said(name)
		if !strings.HasPrefix(s, "Off: ") || strings.Count(s, "_") == 0 || !strings.Contains(s, name) || strings.Contains(s, "\n") || strings.Contains(s, "s3cret") {
			t.Errorf("without %s: %q", name, s)
		}
		for other := range all {
			if other != name && strings.Contains(s, other) {
				t.Errorf("without %s it speaks of %s: %q", name, other, s)
			}
		}
	}
	s := said(slices.Collect(maps.Keys(all))...)
	for name := range all {
		if !strings.Contains(s, name) {
			t.Errorf("with nothing set, %s is not named: %q", name, s)
		}
	}
}
