package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeService struct {
	Entrypoint []string          `yaml:"entrypoint"`
	Command    []string          `yaml:"command"`
	DependsOn  yaml.Node         `yaml:"depends_on"` // a list or a map of conditions
	Env        map[string]string `yaml:"environment"`
}

type composeDeps struct {
	Condition string `yaml:"condition"`
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

func readCompose(t *testing.T, name string) composeFile {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var f composeFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return f
}

// image is what the Dockerfile's final stage sets.
type image struct {
	Entrypoint, Cmd []string
	Copies          string
}

var instruction = regexp.MustCompile(`(?m)^(ENTRYPOINT|CMD)\s+(\[.*\])\s*$`)

func readImage(t *testing.T, name string) image {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	final := s[strings.LastIndex(s, "\nFROM "):] // the runtime stage
	var img image
	for _, m := range instruction.FindAllStringSubmatch(final, -1) {
		var argv []string
		if err := json.Unmarshal([]byte(m[2]), &argv); err != nil {
			t.Fatalf("%s %s: %v", m[1], m[2], err)
		}
		if m[1] == "ENTRYPOINT" {
			img.Entrypoint = argv
		} else {
			img.Cmd = argv
		}
	}
	for _, l := range strings.Split(final, "\n") {
		if strings.HasPrefix(l, "COPY ") {
			img.Copies += l + "\n"
		}
	}
	return img
}

// argv is what a container of the service runs, by Docker's rules: the service's entrypoint, or the image's; then the
// service's command, or the image's CMD unless the service replaced the entrypoint.
func argv(svc composeService, img image) []string {
	entry := img.Entrypoint
	cmd := img.Cmd
	if svc.Entrypoint != nil {
		entry, cmd = svc.Entrypoint, nil
	}
	if svc.Command != nil {
		cmd = svc.Command
	}
	return append(append([]string{}, entry...), cmd...)
}

// The schema-migrate service runs this command - not a second API - before proof-service starts (C14 WP3 review 1).
func TestTheComposeSchemaMigrateServiceRunsSchemamigrate(t *testing.T) {
	base := readCompose(t, "../../docker-compose.yml")
	override := readCompose(t, "../../docker-compose.override.yml")
	img := readImage(t, "../../Dockerfile")
	svc, ok := base.Services["schema-migrate"]
	if !ok {
		t.Fatal("docker-compose.yml has no schema-migrate service")
	}
	if o, ok := override.Services["schema-migrate"]; ok {
		if o.Entrypoint != nil {
			svc.Entrypoint = o.Entrypoint
		}
		if o.Command != nil {
			svc.Command = o.Command
		}
		if got := o.Env["DATABASE_URL"]; !strings.HasPrefix(got, "${PROOFS_SCHEMA_DATABASE_URL:?") || !strings.HasSuffix(got, "}") {
			t.Errorf("the override's schema-migrate DATABASE_URL is %q; it must be ${PROOFS_SCHEMA_DATABASE_URL:?...}, the migrator's own login, required (never the API's PROOFS_DATABASE_URL and never an empty default)", got)
		}
	} else {
		t.Error("docker-compose.override.yml does not configure schema-migrate; on the host it would log in with the default credentials")
	}
	got := argv(svc, img)
	if len(got) < 3 || got[0] != "./schemamigrate" || got[1] != "-applied-by" || got[2] != "proofs-service" {
		t.Errorf("schema-migrate runs %q, want [./schemamigrate -applied-by proofs-service]", got)
	}
	if !strings.Contains(img.Copies, "/app/schemamigrate") {
		t.Errorf("the runtime image does not copy schemamigrate:\n%s", img.Copies)
	}
	var deps map[string]composeDeps
	api := base.Services["proof-service"]
	if err := api.DependsOn.Decode(&deps); err != nil {
		t.Fatalf("proof-service depends_on is not a map of conditions: %v", err)
	}
	if d := deps["schema-migrate"]; d.Condition != "service_completed_successfully" {
		t.Errorf("proof-service waits on schema-migrate with %q, want service_completed_successfully", d.Condition)
	}
	if api := argv(base.Services["proof-service"], img); len(api) == 0 || api[0] != "./proof-service" {
		t.Errorf("proof-service runs %q", api)
	}
}

func TestTheArgvRuleCatchesTheImageEntrypoint(t *testing.T) {
	img := image{Entrypoint: []string{"./proof-service"}}
	if got := argv(composeService{Command: []string{"./schemamigrate", "-applied-by", "x"}}, img); got[0] != "./proof-service" {
		t.Fatalf("a command under the image's entrypoint resolved to %q; Docker runs ./proof-service with it as arguments", got)
	}
	if got := argv(composeService{Entrypoint: []string{"./schemamigrate"}}, image{Entrypoint: []string{"./proof-service"}, Cmd: []string{"--serve"}}); strings.Join(got, " ") != "./schemamigrate" {
		t.Fatalf("an entrypoint override keeps the image's CMD: %q", got)
	}
}
