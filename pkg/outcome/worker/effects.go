package worker

import (
	"context"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/effects"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// effects says what became of the effects that the batch declared to the asserter of the release in force (C11). ran is the proven receipt of the run.
func (p *pass) effects(ctx context.Context, a release.Asserter, ran evidence.Receipt) error {
	payload, err := accumulate.Payload(p.leg.Record.Transaction, p.leg.Index)
	if err != nil {
		return err
	}
	at, signed := common.HexToAddress(a.Address), common.Hash(p.intent.Legs[p.leg.Index].PayloadHash)
	targeted := effects.Targets(payload, signed, at)
	if !p.w.DraftEffects || !targeted {
		none, hold := rules.EntryEffects(true, targeted)
		if hold != "" {
			return held(hold, "the batch calls the effect asserter %s, and certen-effects/1 is not frozen", a.Address)
		}
		p.out.Effect = none.Verdict
		return nil
	}
	if err := p.asserterCode(ctx, a); err != nil {
		return err
	}
	v, err := effects.Of(payload, signed, at, ran.TxRaw, ran.Logs, p.kernel, common.HexToHash(p.leg.TxHash))
	if err != nil {
		p.w.Log("%s: its effects are %s: %v", subject(p.leg.Key), v.Why, err)
	}
	p.out.Effect, p.out.Declaration, p.out.Unmet, p.out.Why = v.Verdict, v.Declaration, store.Numbers(v.Which), v.Why
	return nil
}

// asserterCode requires the code of the release at the asserter's address, by a proof from the state root of a block that the chain has now. It is asked
// once in the life of the process. What a wrong contract was told is no declaration to the one of the release.
func (p *pass) asserterCode(ctx context.Context, a release.Asserter) error {
	if p.chain.asserters[a] {
		return nil
	}
	at := common.HexToAddress(a.Address)
	want := map[common.Address][]common.Hash{at: {}}
	st, err := p.chain.StateAt(ctx, p.final, want)
	if err != nil && ctx.Err() == nil { // the nodes may have forgotten the state of the final block
		newest, wrong := p.chain.Newest(ctx, p.final)
		if err = wrong; err == nil {
			st, err = p.chain.StateAt(ctx, newest, want)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return held("state_pending", "no node proves the code of the effect asserter %s: %v", a.Address, err)
	}
	shown, _, err := st.Read(want)
	if err != nil {
		return err
	}
	if got := shown[at].CodeHash.Hex(); got != a.CodeHash {
		return held("evidence_refused:asserter_code", "the code of the effect asserter %s is %s, not the release's", a.Address, got)
	}
	if p.chain.asserters == nil {
		p.chain.asserters = map[release.Asserter]bool{}
	}
	p.chain.asserters[a] = true
	return nil
}
