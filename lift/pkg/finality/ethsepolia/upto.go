package ethsepolia

import (
	"context"
	"errors"
)

// HashedSource is a HeaderSource over several nodes that is told the hash of the last header. A node can answer with headers that are whole in themselves and of
// another chain of blocks: only against that hash can the source see it, and ask another node at once (T-496).
type HashedSource interface {
	HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error)
}

// headersUpTo asks src for the headers of a span that ends with the hash last. The caller checks what comes, whatever the source is.
func headersUpTo(ctx context.Context, src HeaderSource, from, to uint64, last [32]byte) ([][]byte, error) {
	if s, ok := src.(HashedSource); ok {
		return s.HeadersUpTo(ctx, from, to, last)
	}
	return src.HeadersByNumber(ctx, from, to)
}

// CheckChain says why hs are not the headers from..to, each the parent of the next, of which the last has the hash last. It is the check of a chunk of the spine.
func CheckChain(hs [][]byte, from, to uint64, last [32]byte) error {
	if to < from {
		return errors.New("no range of headers")
	}
	if _, f := checkSpan(hs, Span{Start: from, End: to}, last); f != nil {
		return f
	}
	return nil
}
