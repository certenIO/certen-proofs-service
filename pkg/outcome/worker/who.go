package worker

import (
	"context"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/authority"
)

// captureTime is how long the accounts of the approvers may be read. The answer of a leg is not held for them.
const captureTime = time.Minute

// whoApproved takes the addition that shows who approved. It says nothing against the leg that it cannot be taken: the outcome does not rest
// on it (zkev/1, 9.6). It is said in the log, and the file goes without.
func (p *pass) whoApproved(ctx context.Context, core, account string, way *path) []byte {
	if p.w.Capture == nil {
		return nil
	}
	short, stop := context.WithTimeout(ctx, captureTime)
	defer stop()
	var raw []byte
	err := p.w.safely(func() (err error) {
		raw, err = p.w.Capture(short, authority.Want{Core: core, Account: account, Tx: common.HexToHash(p.leg.TxHash), Raw: p.leg.Record.Transaction,
			Block: p.leg.Record.Block, ChainID: way.chainID}, way.heads)
		return err
	})
	if err != nil {
		p.w.tell("%s: who approved it is not shown in its evidence: %v", subject(p.leg.Key), err)
		return nil
	}
	return raw
}
