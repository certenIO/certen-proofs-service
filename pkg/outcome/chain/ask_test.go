package chain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
)

// An answer that this program cannot read without a fault, and one that does not fit, are no answers: the next node is asked.
func TestAnswerOfNoUse(t *testing.T) {
	c := &Chain{need: 1, nodes: []node{{operator: "a"}, {operator: "b"}, {operator: "c"}}}
	calls := make(chan int, 3)
	read := func(context.Context, *rpc.Client) (int, error) {
		calls <- 1
		if len(calls) == 1 {
			var none []int
			return none[len(calls)], nil
		}
		return len(calls), nil
	}
	got, err := anyOf(context.Background(), c, "x", read, func(n int) error {
		if n == 2 {
			return errors.New("not this one")
		}
		return nil
	})
	if err != nil || got != 3 {
		t.Fatal(got, err)
	}
}

// When the answers that are still to come are too few, nobody waits for them.
func TestTooFewAreLeft(t *testing.T) {
	c := &Chain{need: 2, nodes: []node{{operator: "a"}, {operator: "b"}}}
	calls := make(chan int, 2)
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	_, err := agree(ctx, c, "x", func(ctx context.Context, _ *rpc.Client) (int, error) {
		calls <- 1
		if len(calls) == 1 {
			return 0, errors.New("away")
		}
		<-ctx.Done()
		return 0, ctx.Err()
	})
	if err == nil || ctx.Err() != nil {
		t.Fatal(err, ctx.Err())
	}
}
