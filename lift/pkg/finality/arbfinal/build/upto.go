package build

import (
	"context"
	"errors"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/finality"
)

// HashedL1 is an L1 over several nodes that is told a hash of the headers it is asked for. A node can answer with headers that are whole in themselves and of another
// chain of blocks: only against a known hash can the source see it, and ask another node at once (T-496).
type HashedL1 interface {
	// HeadersUpTo gives headers of which the last has this hash, which the light client has proven.
	HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error)
	// HeadersFrom gives headers of which the first has this hash. It is the one that a log names, so no proof stands behind it.
	HeadersFrom(ctx context.Context, from, to uint64, first [32]byte) ([][]byte, error)
}

// headersUpTo asks l for the headers down from a finalized one. The prover and its verifier check what comes, whatever the source is.
func headersUpTo(ctx context.Context, l L1, from, to uint64, last [32]byte) ([][]byte, error) {
	if h, ok := l.(HashedL1); ok {
		return h.HeadersUpTo(ctx, from, to, last)
	}
	return l.Headers(ctx, from, to)
}

// headerAbove gives header x, which descends from block base with this hash: so the header of the state block is held to the confirmation's block as well.
func headerAbove(ctx context.Context, l L1, base, x uint64, hash [32]byte) ([]byte, error) {
	ask := l.Headers
	if h, ok := l.(HashedL1); ok {
		ask = func(ctx context.Context, from, to uint64) ([][]byte, error) {
			return h.HeadersFrom(ctx, from, to, hash)
		}
	}
	hs, err := ask(ctx, base, x)
	if err == nil {
		err = CheckFrom(hs, base, x, hash)
	}
	if err != nil {
		return nil, err
	}
	return hs[len(hs)-1], nil
}

// CheckFrom says why hs are not the headers from..to, each the parent of the next, of which the first has the hash first.
func CheckFrom(hs [][]byte, from, to uint64, first [32]byte) error {
	if to < from || uint64(len(hs)) != to-from+1 {
		return errors.New("not the headers of the range")
	}
	if crypto.Keccak256Hash(hs[0]) != first {
		return errors.New("the first header has another hash")
	}
	for i, raw := range hs {
		f, err := finality.ReadHeader(raw)
		if err != nil {
			return err
		}
		if f.Number != from+uint64(i) || i > 0 && f.ParentHash != first {
			return errors.New("the headers do not follow each other")
		}
		first = f.Hash
	}
	return nil
}
