package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// fewest is how many different files a run of all the tests must give the reference, those on Adiri not counted.
const fewest = 20

var dump string

// TestMain lets the reference verifier of zkev/1 judge every file that the tests have made, after they have passed. It is C08's own program, written from
// the specification and not from this code, and it stands in testdata as it is there.
func TestMain(m *testing.M) {
	flag.Parse()
	code := func() int {
		if dump = os.Getenv("OUTCOME_DUMP"); dump == "" {
			var err error
			if dump, err = os.MkdirTemp("", "zkev1"); err != nil {
				fmt.Println(err)
				return 1
			}
			defer os.RemoveAll(dump)
		}
		if code := m.Run(); code != 0 {
			return code
		}
		if err := reference(flag.Lookup("test.run").Value.String() == ""); err != nil {
			fmt.Println("the reference verifier of zkev/1:", err)
			return 1
		}
		return 0
	}()
	os.Exit(code)
}

func reference(whole bool) error {
	if files, err := filepath.Glob(filepath.Join(dump, "*.json")); err != nil || len(files) == 0 && !whole {
		return err
	}
	dir := filepath.Join("testdata", "zkev1")
	var copied struct{ Files map[string]string }
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	if err == nil {
		err = json.Unmarshal(raw, &copied)
	}
	if err != nil || len(copied.Files) == 0 {
		return fmt.Errorf("its manifest: %v", err)
	}
	for name, want := range copied.Files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got := fmt.Sprintf("0x%x", sha256.Sum256(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))); got != want {
			return fmt.Errorf("%s is not the file of C08", name)
		}
	}
	python := "python3"
	if runtime.GOOS == "windows" {
		python = "python"
	}
	out, err := exec.Command(python, filepath.Join(dir, "judge.py"), filepath.Join("..", "simchain", "testdata", "release-list.json"), dump).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v (it needs python 3 on the PATH)\n%s", err, out)
	}
	count := regexp.MustCompile(`^verified (\d+)\r?\n$`).FindSubmatch(out)
	if count == nil {
		return fmt.Errorf("not what the worker said:\n%s", out)
	}
	if n, _ := strconv.Atoi(string(count[1])); whole && n < fewest {
		return fmt.Errorf("it has judged %d files, not %d", n, fewest)
	}
	return nil
}

// keepFor gives a file to the reference, with what the worker says of the leg.
func keepFor(name string, file []byte, s store.State) error {
	want, err := json.Marshal([]string{s.Status, s.Reason, s.Authorization, strconv.FormatUint(s.Block, 10)})
	if err != nil {
		return err
	}
	path := filepath.Join(dump, name)
	if err := os.WriteFile(path+".want", want, 0o600); err != nil {
		return err
	}
	return os.WriteFile(path+".json", file, 0o600)
}
