package ethsepolia

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/ethl1"
)

func headKey(leg finality.BlockRef) finality.CaptureKey {
	return finality.CaptureKey{Chain: finality.ChainSepolia, L1Block: leg.Number, L1Hash: leg.Hash, Item: SpineHeadItem}
}

// What the store says is a head is not believed: one that the light client does not prove, or that cannot serve the leg, is left for the newest, and the proof is made.
func TestAKeptHeadThatDoesNotHoldIsNotUsed(t *testing.T) {
	l := loadRecorded(t, "gloas_latest")
	forged := append([]byte(nil), l.source.final...)
	forged[len(forged)-9] ^= 1 // a byte of the signature
	below, _ := finality.ReadHeader(l.body.Spine[len(l.body.Spine)-1])
	leg := legAt(t, l, 90)
	for name, row := range map[string][]byte{
		"no update":          []byte("no update"),
		"empty":              {},
		"a forged signature": forged,
		"a head that nobody signed, below the leg": synthFinal(1391*8192+2, 1391*8192, 1391*8192+3, below.Hash),
		"a head that no node knows":                synthFinal(1391*8192+2, 1391*8192, 1391*8192+3, [32]byte{7}),
	} {
		t.Run(name, func(t *testing.T) {
			store := finality.NewMemCaptureStore()
			if err := store.Put(context.Background(), headKey(leg), row); err != nil {
				t.Fatal(err)
			}
			src := recordedModel(l, nil, 0, 0)
			p := &Prover{Source: l.source, Exec: src, Pins: embeddedPinsT(t), Verifier: New(), ExtraLinks: l.source.links, Store: store}
			if add, pend, err := p.BuildLeg(context.Background(), leg); add == nil {
				t.Fatalf("the kept row holds up the leg: %v %v", pend, err)
			}
		})
	}
}

type deafSource struct {
	*movingHead
	deaf bool
}

func (d *deafSource) Updates(ctx context.Context, start uint64, count int) ([][]byte, error) {
	if d.deaf {
		return nil, &SourceError{Failures: []EndpointFailure{{Endpoint: "deaf", Op: "updates", Reason: "HTTP 503"}}}
	}
	return d.movingHead.Updates(ctx, start, count)
}

// A light client node that is away says nothing against the head: the attempt waits, and the next one goes on under the same.
func TestAHeadStaysWhileItsSourceIsAway(t *testing.T) {
	l, eth, clk := oneChunkAnAttempt(t)
	src := &deafSource{movingHead: eth}
	p := eth.prover(t, l, clk, nil)
	p.Source = src
	leg := legAt(t, l, 100)
	build := func() (*finality.Addendum, *finality.PendingState) {
		t.Helper()
		add, pend, err := p.BuildLeg(context.Background(), leg)
		if err != nil {
			t.Fatal(err)
		}
		return add, pend
	}
	_, pend := build()
	if _, need, _ := pendingOf(t, pend); need != 101 {
		t.Fatalf("need %d", need)
	}
	src.deaf = true
	if _, pend = build(); pend == nil || pend.Reason != PendingLCUnavailable {
		t.Fatalf("%v", pend)
	}
	src.deaf = false
	for range 3 {
		add, pend := build()
		if add != nil {
			if eth.asked != 1 {
				t.Fatalf("the newest head was asked for %d times", eth.asked)
			}
			return
		}
		if _, need, _ := pendingOf(t, pend); need != 101 {
			t.Fatalf("need %d", need)
		}
	}
	t.Fatal("no proof")
}

// A head under which the verifier says no is not taken again, neither from the memory nor from the store.
func TestAHeadThatLeadsToNoProofIsLeft(t *testing.T) {
	l, eth, clk := oneChunkAnAttempt(t)
	p := eth.prover(t, l, clk, finality.NewMemCaptureStore())
	leg := legAt(t, l, 100)
	leg.HeaderRLP = l.body.Spine[99] // the spine does not end with this header, so the verifier refuses it
	var err error
	for i := 0; err == nil && i < 6; i++ {
		_, _, err = p.BuildLeg(context.Background(), leg)
	}
	if err == nil || eth.asked != 1 {
		t.Fatalf("%v, %d questions for the newest head", err, eth.asked)
	}
	if _, found, _ := p.Store.Get(context.Background(), headKey(leg)); !found {
		t.Fatal("the head was not kept")
	}
	if _, _, _ = p.BuildLeg(context.Background(), leg); eth.asked != 2 { // what comes of the newest, which nobody signed here, is not looked at
		t.Fatalf("%d questions for the newest head", eth.asked)
	}
}

type brokenStore struct{ finality.CaptureStore }

func (brokenStore) Put(context.Context, finality.CaptureKey, []byte) error {
	return errors.New("no room")
}

// A head that cannot be kept in the store still serves this process, and the memory of the heads is bounded.
func TestTheMemoryOfHeads(t *testing.T) {
	l, eth, clk := oneChunkAnAttempt(t)
	p := eth.prover(t, l, clk, nil)
	c, err := p.candidateOf(context.Background(), l.source.final)
	if err != nil {
		t.Fatal(err)
	}
	p.aims.keep(l.ref.Hash, c)
	p.Store = brokenStore{finality.NewMemCaptureStore()}
	e, _ := p.Pins.Sepolia()
	got, ok, pend := p.aimed(context.Background(), e, l.ref)
	if !ok || pend != nil || !bytes.Equal(got.final, c.final) {
		t.Fatalf("%v %v", ok, pend)
	}
	p.aims.keep(l.ref.Hash, candidate{final: []byte("a newer one")})
	if x, _ := p.aims.get(l.ref.Hash); !x.proven {
		t.Fatal("a newer head took the place of the first")
	}
	for i := range 2*maxStallKeys + 7 {
		p.aims.keep([32]byte{1, byte(i), byte(i >> 8)}, c)
	}
	if n := len(p.aims.m); n > maxStallKeys {
		t.Fatalf("%d heads are kept", n)
	}
	p.aims.keep(l.ref.Hash, c)
	p.aims.done(l.ref.Hash)
	if _, ok := p.aims.get(l.ref.Hash); ok {
		t.Fatal("a finished leg stays in the memory")
	}
	if err := p.proveHead(context.Background(), e, candidate{final: c.final, layout: c.layout, sigSlot: c.sigSlot, execHash: [32]byte{1}}); err == nil {
		t.Fatal("another block than the light client's was taken")
	}
	var f *ethl1.Fault
	if errors.As(err, &f) {
		t.Fatal(f)
	}
}
