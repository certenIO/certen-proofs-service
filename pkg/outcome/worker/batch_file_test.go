package worker

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// aBatchFile is a file of a payment that was proven in a batch and ran, as the worker made it in TestBatchFileChanged.
const aBatchFile = "testdata/batch-file.json.gz"

// The reference verifier takes no evidence of a batch that was changed anywhere, and answers to every change.
func TestBatchFileChanged(t *testing.T) {
	t.Parallel()
	for name, ran := range map[string]bool{"it ran": true, "it did not run": false} {
		t.Run(name, func(t *testing.T) {
			f := startFive(t, simchain.ProveCfdc, release.Payments)
			section, leaf := f.s.BatchFive(base, f.proof, cfdcTime, level2, 1)
			f.s.Calls(1796881705, section)
			f.s.Calls(1796881706, leaf)
			if ran {
				f.run(1796882154, simchain.RunCfdc)
			} else {
				f.s.Mine(cfdcEnd+1, 0)
			}
			f.s.Finish()
			x := f.worker(nil)
			s := judge(t, x, f.leg(cfdc, cfdcTime))
			if s.Phase != store.Built || (s.Status == rules.Executed) != ran {
				t.Fatalf("%+v", s)
			}
			dir, file := t.TempDir(), fileOf(t, x, s)
			for name, raw := range map[string][]byte{"list": f.said, "file": file} {
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			python := "python3"
			if runtime.GOOS == "windows" {
				python = "python"
			}
			out, err := exec.Command(python, filepath.Join("testdata", "zkev1", "changed.py"), filepath.Join(dir, "list"), filepath.Join(dir, "file"), "40", "1").CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out)
		})
	}
}

func batchFile(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile(aBatchFile)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	file, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// The worker reads a file again when what stands beside its core is made anew, and when a lost row is found out of it. No bytes stop it, a core stays as it is in the file
// or not at all, and the separate verifier's answer about one core is taken for no other.
func FuzzBatchFile(f *testing.F) {
	raw := batchFile(f)
	var file evidence.File
	var core evidence.Core
	if err := json.Unmarshal(raw, &file); err != nil {
		f.Fatal(err)
	}
	if err := json.Unmarshal(file.Core, &core); err != nil || core.Authorization.Batch == nil {
		f.Fatal(err, core.Authorization)
	}
	list, err := release.Parse(simchain.Releases)
	if err != nil {
		f.Fatal(err)
	}
	name := evidence.Hash(file.Core)
	chainID, _ := strconv.ParseUint(core.Leg.ChainID, 10, 64)
	leg := store.Leg{Key: store.Key{ChainID: chainID, Kernel: core.Leg.Kernel, Kind: core.Leg.Kind, TxHash: core.Leg.TxHash}, Index: core.Leg.LegIndex}
	key, err := json.Marshal(map[string]any{"chainId": core.Leg.ChainID, "kernel": core.Leg.Kernel, "kind": core.Leg.Kind, "legIndex": core.Leg.LegIndex, "txHash": core.Leg.TxHash})
	if err != nil {
		f.Fatal(err)
	}
	about := answers(`{"verdict":"verified","reason":null,"evidenceHash":"` + name + `","actionKey":` + string(key) + `,"outcome":{"status":"executed","reason":null,"leaf":"0x08",
		"authorization":"proven_on_chain","transaction":"0x09","block":{"hash":"0x07","number":"7","timestamp":"8"}},"effects":{"declaration":null,"verdict":"no_effect_declared","which":[],"why":null},
		"blocks":[{"role":"the deciding block","number":"7","hash":"0x07","basis":"finality","level":3}]}`)

	f.Add(uint32(0), uint32(0), []byte{}) // the file itself
	f.Add(uint32(len(raw)/2), uint32(len(raw)), []byte{})
	for _, change := range [][2]string{
		{`"batch":{`, `"batch":null,"x":{`}, {`"batch":{"header":"0x`, `"batch":{"header":"`}, {`"steps":{`, `"steps":null,"x":{`}, {`"adapter":"`, `"adapter":null,"x":"`},
		{`"segments":[`, `"segments":["0","0xzz"`}, {`"core":{`, `"core":[],"x":{`}, {`"logIndex":`, `"logIndex":-`}, {`"rest":[`, `"rest":[{},`}, {`{`, `{"Core":{},`},
	} {
		at := bytes.Index(raw, []byte(change[0]))
		if at < 0 {
			f.Fatal(change[0], " is not in the file")
		}
		f.Add(uint32(at), uint32(len(change[0])), []byte(change[1]))
	}
	f.Fuzz(func(t *testing.T, at, less uint32, more []byte) { // so many bytes at this place give way to these
		from := min(int(at), len(raw))
		changed := slices.Concat(raw[:from], more, raw[min(from+int(less), len(raw)):])
		var is struct{ Core json.RawMessage }
		_ = json.Unmarshal(changed, &is)
		if s, err := keeps(changed); err == nil {
			_, _ = s.release(list)
			for _, way := range []*path{nil, {steps: *core.Authorization.Steps}} {
				if got, err := s.instead(&core, way); err == nil && !bytes.Equal(got, is.Core) {
					t.Fatal("another core than that of the file")
				}
			}
		}
		w := &Worker{Store: store.NewMemory(), Log: func(string, ...any) {}}
		if s, err := w.Reread(ctx, about, leg, changed); err == nil && (s.Evidence != name || !bytes.Equal(is.Core, file.Core)) {
			t.Fatalf("a changed core was taken: %+v", s)
		} else if err != nil && bytes.Equal(changed, raw) {
			t.Fatal("the file itself: ", err)
		}
	})
}
