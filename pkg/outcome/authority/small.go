package authority

import (
	"math/big"
	"strings"
)

func lower(s string) string { return strings.ToLower(s) }

func bigOf(v any) *big.Int { n, _ := v.(*big.Int); return n }

// list is the Merkle hash of a list: the anchor of a chain with these entries.
func list(leaves [][32]byte) [32]byte {
	var c chain
	for _, h := range leaves {
		c.add(h, 0)
	}
	return c.anchor()
}
