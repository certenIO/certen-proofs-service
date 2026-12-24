package server

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// KernelPayments are the kernel payments of the outcome worker (proofrequests.Kernel). The lists that this service had before give them beside the
// legacy intents (C07 WP8). A list for which they cannot be read is refused, and never given without them: nobody could see that it is not whole.
type KernelPayments interface {
	Legs(ctx context.Context, tx string) ([]lifecycle.Leg, error)
	Payment(ctx context.Context, tx string) (*lifecycle.Payment, error)
	All(ctx context.Context) ([]lifecycle.Payment, error)
}

const (
	kernelUnavailable     = "KERNEL_PAYMENTS_UNAVAILABLE"
	kernelUnavailableText = "The kernel payments cannot be read now, and the answer would not be whole without them"
)

// unavailable answers for a source that cannot be read.
func unavailable(writeError func(http.ResponseWriter, int, string, string), w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, kernelUnavailable, kernelUnavailableText)
}

// chainNames are the names of batch_transactions.to_chain, which GetLegsByIntentID reads in the same way.
var chainNames = map[string]string{"11155111": "ethereum-sepolia", "421614": "arbitrum-sepolia", "84532": "base-sepolia"}

func chainName(id string) string { return cmp.Or(chainNames[id], id) }

// kernelLifecycle is a payment as a row of intent_lifecycle. It has no row number, no user and no members.
func kernelLifecycle(p lifecycle.Payment) *database.IntentLifecycleEnriched {
	status, message := p.Status()
	mode, legs, done, failed := lifecycle.ExecutionMode, len(p.Legs), p.Count(lifecycle.Settled), p.Count(lifecycle.Expired)
	account, found := p.Principal, p.Found
	out := &database.IntentLifecycleEnriched{AccountURL: &account, IntentLifecycle: database.IntentLifecycle{
		IntentID: p.IntentID(), AccumTxHash: p.TxHash, Status: database.IntentLifecycleStatus(status), CreatedAt: p.At, UpdatedAt: p.Updated, InProcessAt: &found,
		CompletedAt: p.Ended(), TargetChains: p.Chains(), LegCount: &legs, ExecutionMode: &mode, LegsCompleted: &done, LegsFailed: &failed, KernelLegs: p.Legs}}
	if message != "" {
		out.ErrorMessage = &message
	}
	if len(p.Legs) == 1 && p.Legs[0].WriteBackTx != "" {
		out.WriteBackTx = &p.Legs[0].WriteBackTx
	}
	return out
}

// kernelSummary is a payment as a row of the audit list. Its proofs are said to be valid only when every leg is proven.
func kernelSummary(p lifecycle.Payment) database.IntentSummary {
	word, _ := p.Status()
	adi, from, proven := p.ADI(), "accumulate", p.Proven()
	out := database.IntentSummary{IntentID: p.IntentID(), AccumTxHash: p.TxHash, FromChain: &from, AdiURL: &adi, LegCount: len(p.Legs), Status: "pending", GovernanceValid: proven,
		ChainedProofValid: proven, CurrentStage: 5, LifecycleStatus: &word, CompletedAt: p.Ended(), CreatedAt: p.At, KernelLegs: p.Legs}
	for _, c := range p.Chains() {
		out.AllChains = append(out.AllChains, chainName(c))
	}
	if len(out.AllChains) == 1 {
		out.ToChain = &out.AllChains[0]
	}
	switch word {
	case lifecycle.Complete, lifecycle.Partial:
		out.Status, out.CurrentStage = "completed", 9
	case lifecycle.HasExpired:
		out.Status, out.CurrentStage = "failed", 9
	case lifecycle.ProofPending:
		out.CurrentStage = 7
	}
	out.SortStatus = out.Status
	return out
}

// kernelMatches says whether a payment belongs in an audit list, but not whose it is. A token or a governance level is not known of it, so it is in no list that asks for one.
func kernelMatches(p lifecycle.Payment, f *database.IntentFilter) bool {
	word, _ := p.Status()
	is := func(want *string, have ...string) bool { return want == nil || slices.Contains(have, *want) }
	chains := p.Chains()
	for _, c := range p.Chains() {
		chains = append(chains, chainName(c))
	}
	return f.TokenSymbol == nil && f.GovernanceLevel == nil && (f.AdiURL == nil || p.Of(*f.AdiURL)) &&
		is(f.IntentID, p.IntentID()) && is(f.FromChain, "accumulate") && is(f.ToChain, chains...) && is(f.TargetChain, append(chains, "accumulate")...) &&
		is(f.Status, word, kernelSummary(p).Status) &&
		(f.CreatedAfter == nil || !p.At.Before(*f.CreatedAfter)) && (f.CreatedBefore == nil || !p.At.After(*f.CreatedBefore))
}

// readAtOnce is the most that the repositories give in one page.
const readAtOnce = 1000

// merged gives the page [offset, offset+limit) of two lists in one order. kernel is whole and in that order; shared gives a page of the other one, in
// that order too. first says that a kernel payment stands before a row.
func merged(kernel []database.IntentSummary, offset, limit int, shared func(offset, limit int) ([]database.IntentSummary, error),
	first func(kernel, row database.IntentSummary) bool) ([]database.IntentSummary, error) {
	if len(kernel) == 0 || offset < 0 || limit <= 0 {
		return shared(offset, limit)
	}
	// At most all kernel payments stand before the page, so the rows of the other list that it can hold begin here.
	from := max(0, offset-len(kernel))
	next, ended := from, false
	var rows []database.IntentSummary
	fill := func() error {
		if len(rows) > 0 || ended {
			return nil
		}
		size := min(readAtOnce, offset+limit-from)
		got, err := shared(next, size)
		rows, next, ended = got, next+len(got), len(got) < size
		return err
	}
	if err := fill(); err != nil {
		return nil, err
	}
	if len(rows) == 0 && from > 0 {
		return nil, nil // behind the end of both
	}
	k := 0
	for len(rows) > 0 && k < len(kernel) && first(kernel[k], rows[0]) {
		k++
	}
	at := from + k
	if at > offset { // from is 0 here: the page begins among the kernel payments before the first row
		k, at = k-(at-offset), offset
	}
	var out []database.IntentSummary
	for ; len(out) < limit; at++ {
		if err := fill(); err != nil {
			return nil, err
		}
		var x database.IntentSummary
		switch {
		case k < len(kernel) && (len(rows) == 0 || first(kernel[k], rows[0])):
			x, k = kernel[k], k+1
		case len(rows) > 0:
			x, rows = rows[0], rows[1:]
		default:
			return out, nil
		}
		if at >= offset {
			out = append(out, x)
		}
	}
	return out, nil
}

// kernelOrder puts the payments into the order of the list, and gives what `first` of merged is in it.
func kernelOrder(list []database.IntentSummary, by, order string) func(a, b database.IntentSummary) bool {
	up := order == "asc"
	compare := func(a, b database.IntentSummary) int { return a.CreatedAt.Compare(b.CreatedAt) }
	if by == "status" {
		compare = func(a, b database.IntentSummary) int { return strings.Compare(a.SortStatus, b.SortStatus) }
	}
	slices.SortStableFunc(list, func(a, b database.IntentSummary) int {
		if up {
			return compare(a, b)
		}
		return compare(b, a)
	})
	return func(a, b database.IntentSummary) bool { return up == (compare(a, b) < 0) && compare(a, b) != 0 }
}

// auditTrail is the audit list with the kernel payments in it.
func (h *TransactionCenterHandlers) auditTrail(ctx context.Context, f *database.IntentFilter) (*database.IntentAuditResult, error) {
	if h.kernelPayments == nil {
		return h.repos.ProofArtifacts.SearchAuditTrail(ctx, f)
	}
	all, err := h.kernelPayments.All(ctx)
	if err != nil {
		return nil, errKernel{err}
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, readAtOnce)
	theirs := func(lifecycle.Payment) bool { return true }
	if f.UserID != nil {
		if theirs, err = h.kernelPayments.owned(ctx, *f.UserID); err != nil {
			return nil, errKernel{err}
		}
	}
	var kernel []database.IntentSummary
	for _, p := range all {
		if theirs(p) && kernelMatches(p, f) {
			kernel = append(kernel, kernelSummary(p))
		}
	}
	first := kernelOrder(kernel, f.SortBy, f.SortOrder)
	total := 0
	list, err := merged(kernel, f.Offset, f.Limit, func(offset, limit int) ([]database.IntentSummary, error) {
		part := *f
		part.Offset, part.Limit = offset, limit
		r, err := h.repos.ProofArtifacts.SearchAuditTrail(ctx, &part)
		if err != nil {
			return nil, err
		}
		total = r.TotalCount
		return r.Intents, nil
	}, first)
	if err != nil {
		return nil, err
	}
	total += len(kernel)
	return &database.IntentAuditResult{Intents: list, TotalCount: total, Limit: f.Limit, Offset: f.Offset, HasMore: f.Offset+len(list) < total}, nil
}

// userIntents is the list of a user, who is for a kernel payment its identity, its account, or the user id that proved the identity.
func (h *TransactionCenterHandlers) userIntents(ctx context.Context, user string, limit, offset int) ([]database.IntentSummary, error) {
	shared := func(offset, limit int) ([]database.IntentSummary, error) {
		return h.repos.ProofArtifacts.GetIntentsByUserID(ctx, user, limit, offset)
	}
	if h.kernelPayments == nil {
		return shared(offset, limit)
	}
	all, err := h.kernelPayments.All(ctx)
	if err != nil {
		return nil, errKernel{err}
	}
	theirs, err := h.kernelPayments.owned(ctx, user)
	if err != nil {
		return nil, errKernel{err}
	}
	var kernel []database.IntentSummary
	for _, p := range all {
		if theirs(p) {
			kernel = append(kernel, kernelSummary(p))
		}
	}
	if limit <= 0 {
		limit = 50
	}
	return merged(kernel, offset, limit, shared, kernelOrder(kernel, "", ""))
}

// errKernel is a failure to read the kernel payments, and not the shared database.
type errKernel struct{ error }

// lifecycles are the newest rows of a list of intent_lifecycle with the kernel payments that match. A payment for which a validator wrote a row as well
// stands there once, as the outcome worker says it: the row may say `complete` of a payment whose outcome nobody wrote down (VX-006).
func (h *IntentLifecycleHandlers) lifecycles(ctx context.Context, limit int, match func(*database.IntentLifecycleEnriched, lifecycle.Payment) bool,
	shared func(limit int, except ...string) ([]*database.IntentLifecycleEnriched, error)) ([]*database.IntentLifecycleEnriched, error) {
	if h.kernelPayments == nil && all(ctx) {
		return shared(limit)
	}
	var payments []lifecycle.Payment
	var err error
	if h.kernelPayments != nil {
		if payments, err = h.kernelPayments.All(ctx); err != nil {
			return nil, errKernel{err}
		}
	}
	ids, err := h.repos.IntentLifecycle.KernelIDs(ctx)
	if err != nil {
		return nil, err
	}
	here := map[string]bool{}
	var kernel []*database.IntentLifecycleEnriched
	for _, p := range payments {
		here[p.IntentID()] = true
		if row := kernelLifecycle(p); match(row, p) {
			kernel = append(kernel, row)
		}
	}
	list, err := shared(limit, slices.DeleteFunc(ids, func(id string) bool { return !here[id] && !noSharedRow(ctx, id) })...)
	list = sharedRows(ctx, list) // one may have come between the two questions
	if err != nil || len(kernel) == 0 {
		return list, err
	}
	list = append(list, kernel...)
	slices.SortStableFunc(list, func(a, b *database.IntentLifecycleEnriched) int { return b.CreatedAt.Compare(a.CreatedAt) })
	if limit <= 0 {
		limit = 50
	}
	return list[:min(len(list), limit, readAtOnce)], nil
}

// kernelExport are the rows of an export for kernel payments: one for each leg. A leg is `verified` when it is proven, and `pending` before.
type kernelExport struct {
	payment lifecycle.Payment
	leg     lifecycle.Leg
}

func (k kernelExport) status() string {
	if k.leg.Proven() {
		return string(database.ProofStatusVerified)
	}
	return string(database.ProofStatusPending)
}

func (k kernelExport) record() map[string]interface{} {
	return map[string]interface{}{"proof_id": nil, "proof_type": proofTypeKernel, "accum_tx_hash": k.payment.TxHash, "account_url": k.payment.Principal, "gov_level": "", "status": k.status(),
		"created_at": k.payment.At, "anchored_at": nil, "verified_at": nil, "anchor_chain": "", "anchor_tx_hash": "", "anchor_block_number": 0, "kernel_leg": k.leg}
}

// kernelColumns are added to a CSV export at its end by a service that knows the kernel payments.
var kernelColumns = []string{"kernel_leg_index", "kernel_chain_id", "kernel_state", "kernel_phase", "kernel_evm_tx", "kernel_write_back_tx", "kernel_evidence_sha256"}

func (k kernelExport) csv(attestations bool) []string {
	out := []string{"", proofTypeKernel, k.payment.TxHash, k.payment.Principal, "", k.status(), k.payment.At.Format(time.RFC3339), "", "", "", "", ""}
	if attestations {
		out = append(out, "", "")
	}
	return append(out, strconv.Itoa(k.leg.LegIndex), k.leg.ChainID, k.leg.State(), k.leg.Phase, k.leg.EVMTx, k.leg.WriteBackTx, k.leg.CoreSHA256)
}

const proofTypeKernel = "kernel"

// kernelExports are the legs that an export asks for, the newest payment first.
func (h *BulkHandlers) kernelExports(ctx context.Context, req *BulkExportRequest) ([]kernelExport, error) {
	if h.kernelPayments == nil || len(req.GovernanceLevels) > 0 || len(req.ProofTypes) > 0 && !slices.Contains(req.ProofTypes, proofTypeKernel) {
		return nil, nil
	}
	all, err := h.kernelPayments.All(ctx)
	if err != nil {
		return nil, errKernel{err}
	}
	var out []kernelExport
	for _, p := range all {
		if len(req.AccountURLs) > 0 && !slices.ContainsFunc(req.AccountURLs, p.Of) || req.DateRange != nil && (p.At.Before(req.DateRange.Start) || p.At.After(req.DateRange.End)) {
			continue
		}
		for _, l := range p.Legs {
			if k := (kernelExport{p, l}); len(req.Status) == 0 || slices.Contains(req.Status, k.status()) {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

// newest cuts two lists, each with its newest first, to the newest of both.
func newest(proofs []database.ProofArtifact, kernel []kernelExport, limit int) ([]database.ProofArtifact, []kernelExport) {
	for len(proofs)+len(kernel) > limit {
		if len(kernel) == 0 || len(proofs) > 0 && proofs[len(proofs)-1].CreatedAt.Before(kernel[len(kernel)-1].payment.At) {
			proofs = proofs[:len(proofs)-1]
		} else {
			kernel = kernel[:len(kernel)-1]
		}
	}
	return proofs, kernel
}

// WithKernelPayments lets the lifecycle routes give kernel payments.
func (h *IntentLifecycleHandlers) WithKernelPayments(p KernelPayments) *IntentLifecycleHandlers {
	h.kernelPayments = viewer(p)
	return h
}

// WithKernelPayments lets an export hold kernel payments.
func (h *BulkHandlers) WithKernelPayments(p KernelPayments) *BulkHandlers {
	h.kernelPayments = viewer(p)
	return h
}
