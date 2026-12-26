package finality

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

var away = map[uint64][]string{lift.ChainSepolia: {"http://127.0.0.1:1"}, lift.ChainBaseSepolia: {"http://127.0.0.1:1"},
	lift.ChainArbitrumSepolia: {"http://127.0.0.1:1"}, lift.ChainAdiri: {"http://127.0.0.1:1"}}

func library(t *testing.T, c Config) *Library {
	t.Helper()
	l, err := NewLibrary(c, away, lift.NewMemCaptureStore(), nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLibraryKnowsWhatEachChainHas(t *testing.T) {
	c := Config{L1Archive: []string{"http://127.0.0.1:1"}}
	posted, final := lift.LevelL1Posted, lift.LevelFinalized
	for id, want := range map[uint64][]lift.Level{lift.ChainSepolia: {final}, lift.ChainAdiri: {final}, lift.ChainBaseSepolia: {posted, final}, lift.ChainArbitrumSepolia: {posted, final}, 1: nil} {
		if got := library(t, c).Levels(id); !slices.Equal(got, want) {
			t.Errorf("chain %d: %v", id, got)
		}
		if _, ok := Bounds[id]; ok != (want != nil) {
			t.Errorf("chain %d and its bound", id)
		}
	}
	c.NoLevel2 = true
	if got := library(t, c).Levels(lift.ChainBaseSepolia); !slices.Equal(got, []lift.Level{final}) {
		t.Errorf("without level 2: %v", got)
	}
	if _, err := NewLibrary(Config{}, away, lift.NewMemCaptureStore(), nil, t.Logf); err == nil || !strings.Contains(err.Error(), "l1Archive") {
		t.Errorf("without an archive node: %v", err)
	}
}

// A real epoch of Adiri, as the library recorded it.
func TestLibraryJudges(t *testing.T) {
	raw, err := os.ReadFile("../../../lift/pkg/finality/adiri/testdata/finality_adiri1/evidence/live-513643-epoch651.bin")
	if err != nil {
		t.Fatal(err)
	}
	c, err := lift.DecodeContainer(raw, lift.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	l := library(t, Config{L1Archive: []string{"http://127.0.0.1:1"}})
	b := lift.BlockRef{Chain: lift.ChainAdiri, Number: c.Header.BlockNumber, Hash: c.Header.BlockHash}
	if err := l.Judge(b, lift.LevelFinalized, raw); err != nil {
		t.Fatal(err)
	}
	other := b
	other.Hash[0] ^= 1
	raw2 := slices.Clone(raw)
	raw2[len(raw2)-1] ^= 1
	if l.Judge(other, lift.LevelFinalized, raw) == nil || l.Judge(b, lift.LevelFinalized, raw2) == nil || l.Judge(b, lift.LevelL1Posted, raw) == nil {
		t.Fatal("a proof of another block, a broken one, or one of a level that the chain does not have")
	}
}

// TestLive makes the proofs of level 3 for blocks of each chain in the file that CERTEN_FINALITY_LIVE names: a list of
// {"chainId", "pin", "providers", "numbers", "finality", "file", "out", "waitMinutes"}. It reads only. With "file", a file that `outcome-worker leg` wrote, the
// proofs are put beside its core and the whole is written to "out", as the worker does it; without "file" each
// proof goes to a file of its own, its block's header beside it. Level 2 needs an hour of watching first, and is for the running worker.
func TestLive(t *testing.T) {
	name := os.Getenv("CERTEN_FINALITY_LIVE")
	if name == "" {
		t.Log("CERTEN_FINALITY_LIVE is not set: nothing is asked of a real node")
		return
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		ID        uint64           `json:"chainId"`
		Pin       *chain.Pin       `json:"pin"`
		Providers []chain.Provider `json:"providers"`
		Numbers   []uint64         `json:"numbers"`
		Finality  Config           `json:"finality"`
		File      string           `json:"file"`
		Out       string           `json:"out"`
		Wait      uint32           `json:"waitMinutes"`
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	for _, x := range all {
		to, err := chain.Dial(ctx, x.ID, x.Pin, x.Providers)
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		for _, p := range x.Providers {
			urls = append(urls, p.URL)
		}
		l, err := NewLibrary(x.Finality, map[uint64][]string{x.ID: urls}, lift.NewMemCaptureStore(),
			func(ctx context.Context, _ uint64, h *types.Header) (*ethproof.Block, error) { return to.Block(ctx, h) }, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		var proofs []proof
		for _, number := range x.Numbers {
			h, err := to.Header(ctx, number)
			if err != nil {
				t.Fatal(err)
			}
			header, err := evidence.Header(h)
			if err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			b := lift.BlockRef{Chain: x.ID, Number: number, Hash: h.Hash(), HeaderRLP: common.FromHex(header)}
			raw, waits, err := l.Make(ctx, h, b, lift.LevelFinalized)
			for waits != nil && time.Since(began) < time.Duration(x.Wait)*time.Minute {
				t.Logf("chain %d, block %d: %v", x.ID, number, waits)
				time.Sleep(time.Minute)
				raw, waits, err = l.Make(ctx, h, b, lift.LevelFinalized)
			}
			if waits != nil {
				err = errors.Join(err, waits)
			}
			if err != nil {
				t.Fatalf("chain %d, block %d: %v", x.ID, number, err)
			}
			t.Logf("chain %d, block %d: %d bytes in %s", x.ID, number, len(raw), time.Since(began))
			if err := l.Judge(b, lift.LevelFinalized, raw); err != nil {
				t.Fatalf("chain %d, block %d: %v", x.ID, number, err)
			}
			if x.File == "" && x.Out != "" {
				at := fmt.Sprintf("%s-%d", x.Out, number)
				if err := errors.Join(os.WriteFile(at+".bin", raw, 0o644), os.WriteFile(at+".header", b.HeaderRLP, 0o644)); err != nil {
					t.Fatal(err)
				}
			}
			proofs = append(proofs, proof{h.Hash().Hex(), uint8(lift.LevelFinalized), raw})
		}
		if x.File == "" {
			continue
		}
		file, err := os.ReadFile(x.File)
		if err != nil {
			t.Fatal(err)
		}
		var f evidence.File
		if err := json.Unmarshal(file, &f); err != nil {
			t.Fatal(err)
		}
		whole, err := with(file, evidence.Hash(f.Core), proofs)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(x.Out, whole, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
