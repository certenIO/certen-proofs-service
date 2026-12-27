package worker

import (
	"context"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/release"
)

// rowContradicted: a row of the release list for version 5 says something else than its contracts say of themselves. Reading the list alone cannot show that: two
// partitions that are exchanged in every field are two good rows. It is for an operator at once.
const rowContradicted = "release_row_contradicted"

// roles are what the two adapters for version 5 answer to ROLE().
var roles = map[string]string{release.Payments: "ZKLC v5 adapter", release.ControlOnly: "ZKLC v5 control adapter"}

// stated compares a row for version 5 with its contracts. against is empty when they agree. What they say cannot change, so a row that fits is asked about once.
// A chain that does not answer is an error, and says nothing about the row.
func (c *Chain) stated(ctx context.Context, d release.Row) (against string, err error) {
	key := strings.Join([]string{d.Adapter, d.Role, d.Anchor, d.LightClient, d.ChainIDHash, d.MinHeaderHeight}, " ")
	if c.fitting[key] {
		return "", nil
	}
	floor, _ := new(big.Int).SetString(d.MinHeaderHeight, 10) // the release list was read, so it is a number
	of := func(a string) common.Hash { return common.BytesToHash(common.HexToAddress(a).Bytes()) }
	for _, q := range []struct {
		at, question string
		want         common.Hash
	}{
		{d.Adapter, "ANCHOR()", of(d.Anchor)},
		{d.Adapter, "ROLE()", common.BytesToHash(common.RightPadBytes([]byte(roles[d.Role]), 32))},
		{d.Adapter, "MIN_HEADER_HEIGHT()", common.BigToHash(floor)},
		{d.Anchor, "LIGHT_CLIENT()", of(d.LightClient)},
		{d.Anchor, "CHAIN_ID_HASH()", common.HexToHash(d.ChainIDHash)},
	} {
		is, ok, err := c.Word(ctx, common.HexToAddress(q.at), q.question)
		if err != nil {
			return "", err
		}
		if !ok || is != q.want {
			says := "nothing that fits"
			if ok {
				says = is.Hex()
			}
			return "the verifier " + d.Adapter + ", for " + d.Role + " of " + d.Partition + ": the list wants " + q.want.Hex() + " of " + q.question + " at " + q.at + ", which answers " + says, nil
		}
	}
	if c.fitting == nil {
		c.fitting = map[string]bool{}
	}
	c.fitting[key] = true
	return "", nil
}
