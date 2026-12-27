package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The file with storage slots that this package makes of the real payment cfdc0555, run again on a chain of the tests. The published verifier judges the same bytes in its own
// test (certen-sdk, packages/verify/test/zkev-slots-file.test.ts), and here when CERTEN_VERIFIER names its program.
const slotsFileHash = "0x1e00bc0b082ff590a2423e7acf2cbd59203b3796961e97b1c638484b0b8ee0d6"

func TestTheFileWithStorageSlotsAtTheRealVerifier(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	s := judge(t, x, l)
	s.Phase = store.Verified
	if err := x.Store.PutStates(ctx, map[store.Key]store.State{l.Key: s}); err != nil {
		t.Fatal(err)
	}
	kernel, nobody := common.HexToAddress(l.Kernel), common.Address{19: 0x77}
	used, never := usedSlot(1, l.TxHash), common.Hash{31: 0x99} // the kernel's own mark that the leg ran, and a slot that nobody wrote
	_, got, err := x.Slots(ctx, s.Evidence, l.Key, map[common.Address][]common.Hash{kernel: {used, never}, nobody: {used}})
	if err != nil || got[kernel][used] != (common.Hash{31: 1}) || got[kernel][never] != (common.Hash{}) || got[nobody][used] != (common.Hash{}) {
		t.Fatal(got, err)
	}
	added, err := x.Store.SlotProof(ctx, s.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	file, err := evidence.WithSlots(fileOf(t, x, s), added)
	if err != nil {
		t.Fatal(err)
	}
	if to := os.Getenv("OUTCOME_SLOTS_FILE"); to != "" {
		if err := os.WriteFile(to, file, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if evidence.Hash(file) != slotsFileHash {
		t.Errorf("the file is another one than the published verifier has judged: %s", evidence.Hash(file))
	}

	program := os.Getenv("CERTEN_VERIFIER")
	if program == "" {
		t.Log("CERTEN_VERIFIER is not set: the published verifier judges these bytes in certen-sdk's own test only")
		return
	}
	var core struct {
		Core struct {
			Authorization struct{ Event struct{ Header string } }
			Outcome       struct{ Block string }
		}
	}
	if err := json.Unmarshal(file, &core); err != nil {
		t.Fatal(err)
	}
	one := "0x" + strings.Repeat("0", 63) + "1"
	zero := "0x" + strings.Repeat("0", 64)
	ask := func(file []byte, value string) (int, string) {
		t.Helper()
		name := t.TempDir() + "/file.json"
		if err := os.WriteFile(name, file, 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{program, name, "--json"}
		if list := os.Getenv("CERTEN_VERIFIER_RELEASES"); list != "" {
			args = append(args, "--release-list", list)
		}
		for _, h := range []string{core.Core.Outcome.Block, core.Core.Authorization.Event.Header} {
			args = append(args, "--trusted-block", fmt.Sprintf("%d:%s", base, crypto.Keccak256Hash(common.FromHex(h)).Hex()))
		}
		for slot, v := range map[string]string{kernel.Hex() + ":" + used.Hex(): value, kernel.Hex() + ":" + never.Hex(): zero, nobody.Hex() + ":" + used.Hex(): zero} {
			args = append(args, "--expect-slot", slot+":"+v)
		}
		node := os.Getenv("CERTEN_VERIFIER_NODE")
		if node == "" {
			node = "node"
		}
		out, err := exec.Command(node, args...).Output()
		var code *exec.ExitError
		if err != nil && !errors.As(err, &code) {
			t.Fatal(err)
		}
		var a struct {
			Verdict       string
			Reason        string
			ExpectedState []struct{ Slot, Value, Result, Found string }
		}
		if err := json.Unmarshal(out, &a); err != nil {
			if code != nil {
				out = append(out, code.Stderr...)
			}
			t.Fatalf("%v: %s", err, out)
		}
		text := a.Verdict + " " + a.Reason
		for _, x := range a.ExpectedState {
			if x.Value == value && x.Slot == used.Hex() && value != zero {
				text += " " + x.Result + " " + x.Found
			}
		}
		if code != nil {
			return code.ExitCode(), text
		}
		return 0, text
	}
	if code, said := ask(file, one); code != 0 || !strings.HasPrefix(said, "verified  met") {
		t.Fatal(code, said)
	}
	other := "0x" + strings.Repeat("0", 63) + "2"
	if code, said := ask(file, other); code != 5 || said != "verified  not_met "+one {
		t.Fatal(code, said)
	}
	// Every node, changed in its last byte and put in its place by its new hash, or taken out: no value is shown by it.
	var a evidence.Slots
	if err := json.Unmarshal(added, &a); err != nil {
		t.Fatal(err)
	}
	for i, n := range a.Nodes {
		raw := common.FromHex(n)
		raw[len(raw)-1] ^= 1
		var rest [][]byte
		for j, m := range a.Nodes {
			if j != i {
				rest = append(rest, common.FromHex(m))
			}
		}
		for name, nodes := range map[string][][]byte{"changed": chain.NodeSet(append([][]byte{raw}, rest...)), "taken out": rest} {
			b := a
			b.Nodes = evidence.Hexes(nodes)
			bad, err := evidence.Bytes(&b)
			if err != nil {
				t.Fatal(err)
			}
			whole, err := evidence.WithSlots(file, bad)
			if err != nil {
				t.Fatal(err)
			}
			if code, said := ask(whole, one); code != 5 {
				t.Errorf("node %d of %d is %s: %d %s", i, len(a.Nodes), name, code, said)
			}
		}
	}
}
