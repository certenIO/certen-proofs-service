package build

import "context"

// HashedL1 is an L1 over several nodes that is told the hash of the last header, which the light client has proven. A node can answer with headers that are whole in
// themselves and of another chain of blocks: only against that hash can the source see it, and ask another node at once (T-496).
type HashedL1 interface {
	HeadersUpTo(ctx context.Context, from, to uint64, last [32]byte) ([][]byte, error)
}

// headersUpTo asks l for the headers down from a finalized one. The prover and its verifier check what comes, whatever the source is.
func headersUpTo(ctx context.Context, l L1, from, to uint64, last [32]byte) ([][]byte, error) {
	if h, ok := l.(HashedL1); ok {
		return h.HeadersUpTo(ctx, from, to, last)
	}
	return l.Headers(ctx, from, to)
}
