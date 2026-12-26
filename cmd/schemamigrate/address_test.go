package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The program itself, with an address that cannot be read: it names the setting, and says nothing of the password in it.
func TestABrokenAddressIsNotRepeated(t *testing.T) {
	if os.Getenv("SCHEMAMIGRATE_ITSELF") != "" {
		os.Args = os.Args[:1]
		main()
		return
	}
	c := exec.Command(os.Args[0], "-test.run=^TestABrokenAddressIsNotRepeated$")
	c.Env = append(os.Environ(), "SCHEMAMIGRATE_ITSELF=1", "DATABASE_URL=postgres://user:hunter2%zz@db:5432/x")
	out, err := c.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "DATABASE_URL cannot be read") || strings.Contains(string(out), "hunter2") {
		t.Errorf("%v: %s", err, out)
	}
}
