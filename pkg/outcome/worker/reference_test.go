package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/supportedchains"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// So many different files must a run of all the tests give the reference, and so many beside them on Adiri.
const fewest, fewestOnAdiri = 40, 5

var dump string

// adiriGenesis is block 0 of the Adiri that anvil plays here (worker2017). The pin is set once for all tests, for they run beside each other.
const adiriGenesis = "0xfc2a1044c0ee28b88491dec846952830a049bb39b1112e8b17609228a57ceae7"

// together is how many tests run at once: each has a chain in a process of its own, and other packages are tested meanwhile.
func together() int { return min(4, runtime.GOMAXPROCS(0)/2+1) }

// TestMain lets the reference verifier of zkev/1 judge every file that the tests have made, after they have passed. It is C08's own program, written from
// the specification and not from this code, and it stands in testdata as it is there.
func TestMain(m *testing.M) {
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.parallel" })
	err := os.Setenv(supportedchains.GenesisEnvFor(chain.Adiri), adiriGenesis)
	if !given {
		err = errors.Join(err, flag.Set("test.parallel", strconv.Itoa(together())))
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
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
	var copied struct {
		Files map[string]string // of C08, with their hashes
		Ours  map[string]string // and what each of ours is for
	}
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
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		name, _ := filepath.Rel(dir, path)
		if name = filepath.ToSlash(name); err == nil && !d.IsDir() && name != "MANIFEST.json" && copied.Files[name] == "" && copied.Ours[name] == "" {
			err = fmt.Errorf("the manifest does not say whose file %s is", name)
		}
		return err
	}); err != nil {
		return err
	}
	python := "python3"
	if runtime.GOOS == "windows" {
		python = "python"
	}
	out, err := exec.Command(python, filepath.Join(dir, "judge.py"), filepath.Join("..", "simchain", "testdata", "release-list.json"), dump).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v (it needs python 3 on the PATH)\n%s", err, out)
	}
	count := regexp.MustCompile(`^verified (\d+) and (\d+) on Adiri\r?\n$`).FindSubmatch(out)
	if count == nil {
		return fmt.Errorf("not what the worker said:\n%s", out)
	}
	n, _ := strconv.Atoi(string(count[1]))
	a, _ := strconv.Atoi(string(count[2]))
	if whole && (n < fewest || a < fewestOnAdiri) {
		return fmt.Errorf("it has judged %d files and %d on Adiri, not %d and %d", n, a, fewest, fewestOnAdiri)
	}
	fmt.Printf("the reference verifier of zkev/1 has verified %d different files, and %d on Adiri\n", n, a)
	return nil
}

// keptAs is the name under which built keeps the file of a test.
func keptAs(t *testing.T, s store.State) string {
	return strings.NewReplacer("/", "-", " ", "-").Replace(t.Name()) + "-" + s.Evidence[2:10]
}

// keepList gives the reference the release list of a file that a test has made with a list of its own.
func keepList(t *testing.T, s store.State, list []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dump, keptAs(t, s)+".list"), list, 0o600); err != nil {
		t.Fatal(err)
	}
}

// keepFor gives a file to the reference, with what the worker says of the leg.
func keepFor(name string, file []byte, s store.State) error {
	want, err := json.Marshal(map[string]string{"status": s.Status, "reason": s.Reason, "authorization": s.Authorization, "leaf": s.Leaf, "transaction": s.Tx,
		"number": strconv.FormatUint(s.Block, 10), "hash": s.BlockHash, "timestamp": strconv.FormatUint(s.Time, 10), "evidence": s.Evidence, "effects": s.Effect})
	if err != nil {
		return err
	}
	path := filepath.Join(dump, name)
	if err := os.WriteFile(path+".want", want, 0o600); err != nil {
		return err
	}
	return os.WriteFile(path+".json", file, 0o600)
}
