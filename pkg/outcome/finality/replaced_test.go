package finality

import (
	"context"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core/types"
)

// A written leg whose block the chain has replaced: whoever sees it calls a person at once.
func TestAReplacedBlockIsAnAlarmAtOnce(t *testing.T) {
	w := begin(t)
	k := w.keeper("one")
	w.pass(k) // the blocks are known
	if list, _ := w.store.Alarms(ctx); len(list) != 0 {
		t.Fatal(list)
	}
	k = w.keeper("one")
	k.Header = func(_ context.Context, _, n uint64) (*types.Header, error) {
		h := header(n)
		h.Extra = []byte("replaced")
		return h, nil
	}
	w.pass(k)
	list, err := w.store.Alarms(ctx)
	if err != nil || len(list) != 2 || list[0].Kind != "block_replaced:84532" || !strings.HasPrefix(list[0].Subject, "block 5 ("+header(5).Hash().Hex()+") on chain 84532") { // the leg rests on two blocks
		t.Fatalf("%+v %v", list, err)
	}
	if is, _ := w.store.State(ctx, w.leg.Key); is != w.is {
		t.Fatal("the leg's state has changed")
	}
}
