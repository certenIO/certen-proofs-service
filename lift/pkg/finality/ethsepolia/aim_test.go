package ethsepolia

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/finality"
)

// movingHead is Ethereum as the live worker saw it (T-496): the first answer is the recorded finality update, and each later one names a head that is step blocks
// further. The provider gives one chunk in an attempt, because its slowness spends the budget.
type movingHead struct {
	*replay
	src    *modelHeaders
	parent [32]byte
	number uint64
	step   int
	asked  int
}

func (m *movingHead) FinalityUpdate(ctx context.Context) ([]byte, error) {
	if m.asked++; m.asked == 1 {
		return m.replay.FinalityUpdate(ctx)
	}
	for range m.step {
		m.number++
		h := spineSynthHeader(m.number, m.parent, 0x31)
		m.parent = crypto.Keccak256Hash(h)
		m.src.byNum[m.number], m.src.byHash[m.parent] = h, h
	}
	slot := uint64(1391*8192 + m.asked*64)
	return synthFinal(slot+2, slot, slot+3, m.parent), nil
}

// oneChunkAnAttempt gives the recorded leg, 4638 headers below its head, a provider that takes 80 s for each chunk of 40.
func oneChunkAnAttempt(t *testing.T) (recordedLeg, *movingHead, *fakeClock) {
	l := loadRecorded(t, "gloas_latest")
	clk := newClock()
	src := recordedModel(l, clk, 2*time.Second, 0)
	head, err := finality.ReadHeader(l.body.Spine[0])
	if err != nil {
		t.Fatal(err)
	}
	return l, &movingHead{replay: l.source, src: src, parent: head.Hash, number: head.Number, step: 60}, clk
}

func (m *movingHead) prover(t *testing.T, l recordedLeg, clk *fakeClock, store finality.CaptureStore) *Prover {
	return &Prover{Source: m, Exec: m.src, Pins: embeddedPinsT(t), Verifier: New(), ExtraLinks: l.source.links, Now: clk.Now, Store: store}
}

// The live leg: each attempt gets one chunk, and Ethereum makes more blocks than that until the next. The leg must come to its proof in as many attempts as it has
// chunks, also when the worker starts anew on the way, and the proof is byte for byte the recorded one.
func TestT496ALegThatIsSlowerThanEthereumComesToItsProof(t *testing.T) {
	for name, restarts := range map[string]bool{"one process": false, "started anew at each fifth attempt": true} {
		t.Run(name, func(t *testing.T) {
			l, eth, clk := oneChunkAnAttempt(t)
			store := finality.NewMemCaptureStore()
			p := eth.prover(t, l, clk, store)
			chunks := len(l.body.Spine)/SpineWindow + 2
			most := chunks
			if restarts {
				most += chunks/4 + 1 // the chunk under the head is not kept in the store: one more fetch after each start
			}
			var first, need uint64
			for i := 1; i <= most; i++ {
				if restarts && i%5 == 0 {
					p = eth.prover(t, l, clk, store)
				}
				add, pend, err := p.BuildLeg(context.Background(), l.ref)
				if err != nil {
					t.Fatalf("attempt %d: %v", i, err)
				}
				if add != nil {
					if !bytes.Equal(add.Evidence, l.ev) {
						t.Fatal("the proof is not the recorded one")
					}
					return
				}
				_, need, _ = pendingOf(t, pend)
				if i == 1 {
					first = need
				}
				clk.Advance(10 * time.Minute)
			}
			t.Fatalf("no proof after %d attempts of one chunk each: the first needed %d headers, the last one %d", most, first, need)
		})
	}
}
