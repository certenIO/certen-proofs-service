package finality

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/outcome/verify"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

const (
	realCore = "0xa3d2b4bd791029d671927e5c5eb79f907b8b9dc0a29657162d16e1883e83101f"
	realFile = "0xd5079301f710a6c500220e02e35e1427c70939206aaa9fb345cb533ef363aab3"
)

// real is a file that this package made on 2026-12-24: the leg of payment 7c69d584 on Adiri, read from the chain by `outcome-worker leg`, with the two proofs
// of level 3 that TestLive made. The published verifier judges the same bytes in its own test (certen-sdk, packages/verify/test/zkev-door.test.ts).
func real(t *testing.T) []byte {
	t.Helper()
	f, err := os.Open("testdata/adiri-level3-7c69d584.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Hash(raw) != realFile {
		t.Fatalf("the file is another one: %s", evidence.Hash(raw))
	}
	return raw
}

// The bytes that the published verifier accepts are those that this package makes today, out of the same core and proofs in any order.
func TestRealFile(t *testing.T) {
	raw := real(t)
	f, others, final, err := open(raw, realCore)
	if err != nil {
		t.Fatal(err)
	}
	if len(others) != 0 || len(final) != 2 {
		t.Fatalf("%d other additions, %d of finality", len(others), len(final))
	}
	l := library(t, Config{L1Archive: []string{"http://127.0.0.1:1"}})
	number := map[string]uint64{"0xc368569511cbbdad7ea2b4ad2461c58ed4e3c5d4dfe90b5557bee367da5967c5": 554399, "0xca5c4ba3bf997f051bbe8f3623aead8ccfdecf647511867e7c6c65678a985adc": 554398}
	var proofs []proof
	for i := range final {
		a := final[len(final)-1-i]
		p := proof{a.Block, a.Level, common.FromHex(string(a.Evidence))}
		b := lift.BlockRef{Chain: lift.ChainAdiri, Number: number[a.Block], Hash: common.HexToHash(a.Block)}
		if err := l.Judge(b, lift.Level(a.Level), p.raw); err != nil {
			t.Errorf("the proof of block %s: %v", a.Block, err)
		}
		proofs = append(proofs, p)
	}
	f.Additions = []json.RawMessage{}
	bare, err := evidence.Bytes(f)
	if err != nil {
		t.Fatal(err)
	}
	made, err := with(bare, realCore, proofs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(made, raw) {
		t.Fatalf("the same parts now make %s", evidence.Hash(made))
	}
}

// The way of the worker itself to the published verifier, with nothing in place of it: CERTEN_VERIFIER names its program, CERTEN_VERIFIER_NODE the node that
// runs it, CERTEN_VERIFIER_RELEASES the release list.
func TestRealFileAtTheRealVerifier(t *testing.T) {
	name := os.Getenv("CERTEN_VERIFIER")
	if name == "" {
		t.Log("CERTEN_VERIFIER is not set: the published verifier judges these bytes in certen-sdk's own test only")
		return
	}
	program, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	p := verify.Program{Node: os.Getenv("CERTEN_VERIFIER_NODE"), File: name, Hash: evidence.Hash(program), Releases: os.Getenv("CERTEN_VERIFIER_RELEASES"), Timeout: 5 * time.Minute}
	raw := real(t)
	leg := store.Leg{Index: 3, Key: store.Key{ChainID: lift.ChainAdiri, Kernel: "0x0e3de1b377bbef292fa924caccc1123cfd6dbc84", Kind: 1, TxHash: "0x7c69d584b7598011b67c08617cce132b3d1a228e9b280332a604bb00f4df4aaf"}}
	is := store.State{Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Evidence: realCore, Block: 554399, Time: 1797731322,
		BlockHash: "0xc368569511cbbdad7ea2b4ad2461c58ed4e3c5d4dfe90b5557bee367da5967c5", Leaf: "0x601d7e0b59e2adb6493956f513d3e8e5978f6defbee5d270f3e1344d445f9d6b", Tx: "0x7a668b34ea014285b01fe9aa1dcbbff004179f959eb9f143d991ddff95f82ee3"}
	w := &worker.Worker{}
	rests, err := w.Rests(ctx, p, raw, leg, is)
	if err != nil {
		t.Fatal(err)
	}
	if err := short(rests, 3); err != nil || len(rests) != 2 {
		t.Fatalf("%v, %v", rests, err)
	}
	// without its proofs the same leg is verified too, but on the worker's own word for the blocks
	f, _, _, err := open(raw, realCore)
	if err != nil {
		t.Fatal(err)
	}
	f.Additions = f.Additions[:1]
	half, err := evidence.Bytes(f)
	if err != nil {
		t.Fatal(err)
	}
	if rests, err = w.Rests(ctx, p, half, leg, is); err != nil || short(rests, 3) == nil {
		t.Fatalf("one block of two without a proof: %v, %v", rests, err)
	}
}
