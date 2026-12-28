package worker

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/proofs-service/lift/pkg/ethproof"
	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// The events the rules know, of a kernel and of an anchor.
var (
	kernelCreated   = topic("KernelCreated(string,string,bytes32,bytes32)")
	executed        = topic("Executed(bytes32,bytes32,address)")
	controlApplied  = topic("ControlApplied(bytes32,bytes32,address,bytes32)")
	verifierAdded   = topic("VerifierAdded(address,bytes32)")
	verifierRemoved = topic("VerifierRemoved(address)")
	intentProven    = topic("IntentProven(bytes32,bytes32,bytes32,uint64,uint64,uint32,uint32)")
	intentHeaders   = topic("IntentLedgerHeaders(bytes32,uint64,bytes32,uint64,bytes32)")
	sectionAccepted = topic("BatchSectionAccepted(bytes32,bytes)")
	intentInBatch   = topic("IntentInBatch(bytes32,bytes32,bytes32,uint64)")
	intentHeader    = topic("IntentLedgerHeader(bytes32,uint64,bytes32,bool)") // version 5
)

func topic(s string) common.Hash { return crypto.Keccak256Hash([]byte(s)) }

func typ(name string) abi.Argument {
	t, err := abi.NewType(name, "", nil)
	if err != nil {
		panic(err)
	}
	return abi.Argument{Type: t}
}

var (
	createdArgs = abi.Arguments{typ("string"), typ("string"), typ("bytes32"), typ("bytes32")}
	launchArgs  = abi.Arguments{typ("string"), typ("string"), typ("address[]"), typ("bytes32[]")}
)

func hx(b []byte) string { return evidence.Hex(b) }

// logged is a log and what it means to the rules.
type logged struct {
	log   types.Log
	event rules.Event
}

func (a logged) before(b types.Log) bool {
	return a.log.BlockNumber < b.BlockNumber || a.log.BlockNumber == b.BlockNumber && a.log.Index < b.Index
}

// errLogs: logs that the contract cannot have written.
var errLogs = errors.New("these are not the logs of the contract")

// kernelEvents reads a kernel's logs, in the order of the chain. The changes of a CONTROL are the changes of the verifiers before it in its
// transaction, since the CONTROL or the creation before.
func kernelEvents(logs []types.Log) ([]logged, error) {
	var out []logged
	var changes []rules.Change
	var tx common.Hash
	for _, l := range logs {
		if l.TxHash != tx {
			tx, changes = l.TxHash, nil
		}
		if len(l.Topics) == 0 {
			return nil, errLogs
		}
		address := func(i int) string { return hx(l.Topics[i][12:]) }
		word := func(i int) string { return hx(l.Data[32*i : 32*i+32]) }
		var e rules.Event
		switch t, n := l.Topics[0], len(l.Topics); {
		case t == verifierAdded && n == 2 && len(l.Data) == 32:
			changes = append(changes, rules.Change{Add: &rules.Verifier{Address: address(1), CodeHash: word(0)}})
			continue
		case t == verifierRemoved && n == 2 && len(l.Data) == 0:
			changes = append(changes, rules.Change{Remove: address(1)})
			continue
		case t == kernelCreated:
			set := []rules.Verifier{}
			for _, c := range changes {
				if c.Add == nil {
					return nil, errLogs
				}
				set = append(set, *c.Add)
			}
			e.Create, changes = &rules.Create{Set: set}, nil
		case t == controlApplied && n == 3 && len(l.Data) == 64:
			e.Control = &rules.Control{TxHash: l.Topics[1].Hex(), Leaf: word(0), Verifier: address(2), NewEpoch: word(1), Changes: changes}
			changes = nil
		case t == executed && n == 3 && len(l.Data) == 32:
			e.Run = &rules.Run{TxHash: l.Topics[1].Hex(), Leaf: word(0), Verifier: address(2)}
		case t == verifierAdded || t == verifierRemoved || t == controlApplied || t == executed:
			return nil, errLogs
		default:
			continue // a helper, an approved hash
		}
		out = append(out, logged{l, e})
	}
	return out, nil
}

// proofs are the IntentProven events for a transaction in the logs of anchors.
func proofs(logs []types.Log, txHash string) []logged {
	var out []logged
	for _, l := range logs {
		if len(l.Topics) == 3 && l.Topics[0] == intentProven && l.Topics[1].Hex() == txHash {
			out = append(out, logged{l, rules.Event{Proof: &rules.Proof{Anchor: hx(l.Address[:]), TxHash: txHash}}})
		}
	}
	return out
}

// mostWords is at how many places a salt is looked for, where it may stand anywhere. Each place costs some hashes. Of the salt of a kernel only the
// input of the transaction itself is searched so: a longer one costs 10 million gas, and the trace shows the salt all the same.
const mostWords = 1 << 20

// search looks for a salt at every place of the input, since any contract may have packed it. It ends with the time, and after `left` places.
func search(ctx context.Context, left *int, in []byte, fits func(word []byte) bool) (bool, error) {
	for i := 0; i+32 <= len(in); i++ {
		if *left%1024 == 0 && ctx.Err() != nil {
			return false, ctx.Err()
		}
		if *left == 0 {
			return false, fmt.Errorf("%w: it stands at none of the first %d places, and there are more", chain.ErrNotThere, mostWords)
		}
		*left--
		if fits(in[i : i+32]) {
			return true, nil
		}
	}
	return false, nil
}

// take looks at a call, and says whether it has what is looked for. It must prove that itself.
type take = func(chain.Frame) (bool, error)

// called looks for something in a transaction itself, and if it is not there in its calls to some addresses: what a contract in between passed on shows
// only in a trace. The transaction itself is searched once, as it stays the same; `of` names the search.
func (p *pass) called(ctx context.Context, of string, hash common.Hash, own take, to []common.Address, inside func() take) error {
	failed, searched := p.chain.own[of]
	if !searched {
		var raw []byte
		var tx types.Transaction
		if raw, failed = p.chain.Transaction(ctx, hash); failed == nil && tx.UnmarshalBinary(raw) == nil {
			f := chain.Frame{Input: tx.Data()}
			if tx.To() != nil {
				f.To = *tx.To()
			}
			found, err := own(f)
			if found || ctx.Err() != nil {
				return ctx.Err()
			}
			if p.chain.own == nil {
				p.chain.own = map[string]error{}
			}
			p.chain.own[of], failed = err, err
		}
	}
	err := p.chain.Trace(ctx, hash, to, inside)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.Join(failed, err)
}

// vain is a search for a salt that found none, and what the leg is held for.
type vain struct {
	first, last time.Time
	hold        *hold
}

// again gives the hold of a search that was in vain not long ago. The same transaction is not searched in every pass: the nodes show no more of it,
// and the other legs of the chain wait meanwhile.
func (p *pass) again(of string) *hold {
	if v, ok := p.chain.vain[of]; ok && tooSoon(v.first, v.last, p.w.now()) {
		return v.hold
	}
	return nil
}

// inVain remembers such a search. One in which no node gave its trace does not count: the next pass may have more luck, and it costs a question.
func (p *pass) inVain(of string, why error, h *hold) error {
	if why != nil && !errors.Is(why, chain.ErrNotThere) {
		return h
	}
	if p.chain.vain == nil {
		p.chain.vain = map[string]vain{}
	}
	v, ok := p.chain.vain[of]
	if v.last, v.hold = p.w.now(), h; !ok {
		v.first = v.last
	}
	p.chain.vain[of] = v
	return h
}

// keep remembers a salt, by the epoch or the kernel that it makes.
func (c *Chain) keep(of, salt string) {
	if c.salts == nil {
		c.salts = map[string]string{}
	}
	c.salts[of] = salt
}

// born reads the log of the kernel's creation, and gives the arguments of its constructor as well.
func (p *pass) born(created logged) (*evidence.Kernel, []byte, error) {
	v, err := createdArgs.Unpack(created.log.Data)
	if err != nil { // its own receipt says it
		return nil, nil, held("kernel_code_unknown", "the log of its creation is not the one of a kernel")
	}
	k := evidence.Kernel{PrincipalURL: v[0].(string), ControlURL: v[1].(string), LaunchVerifiers: []string{}, LaunchCodeHashes: []string{}}
	var addresses []common.Address
	var codes [][32]byte
	for _, x := range created.event.Create.Set {
		k.LaunchVerifiers, k.LaunchCodeHashes = append(k.LaunchVerifiers, x.Address), append(k.LaunchCodeHashes, x.CodeHash)
		addresses, codes = append(addresses, common.HexToAddress(x.Address)), append(codes, common.HexToHash(x.CodeHash))
	}
	args, err := launchArgs.Pack(k.PrincipalURL, k.ControlURL, addresses, codes)
	return &k, args, err
}

// launch checks that the kernel is the one of a release, and finds its salt, which is in no log. The address is made of the salt, the release's
// creation code and the arguments of the log, so a word that gives the address is the salt, whoever shows it, and only that code can have written
// the log. Most kernels have the salt zero. Any other one is a word of the input that made the kernel, unless a contract in between has changed it.
func (p *pass) launch(ctx context.Context, created logged, k *evidence.Kernel, args []byte) error {
	type build struct {
		deployer   common.Address
		init       []byte
		creationOf string
	}
	var builds []build
	for _, r := range p.w.Releases {
		for _, b := range r.Kernels {
			builds = append(builds, build{common.HexToAddress(b.Deployer), crypto.Keccak256(common.FromHex(b.CreationCode), args), b.CreationHash})
		}
	}
	fits := func(salt []byte) bool {
		for _, b := range builds {
			if crypto.CreateAddress2(b.deployer, [32]byte(salt), b.init) == p.kernel {
				k.Salt, k.CreationHash = hx(salt), b.creationOf
				return true
			}
		}
		return false
	}
	known := common.HexToHash(p.chain.salts[p.leg.Kernel]) // zero when there is none
	given, isGiven := p.chain.Salts[p.kernel]
	if fits(known[:]) || fits(given[:]) {
		return nil
	}
	if h := p.again(p.leg.Kernel); h != nil {
		return h
	}
	other := false
	// made is whether the call made the kernel, whatever its code is. A deployer takes the salt first and the creation code after it.
	made := func(f chain.Frame) (bool, error) {
		if len(f.Input) < 32 {
			return false, nil
		}
		if fits(f.Input[:32]) {
			return true, nil
		}
		other = crypto.CreateAddress2(f.To, [32]byte(f.Input), crypto.Keccak256(f.Input[32:])) == p.kernel
		return other, nil
	}
	var deployers []common.Address
	for _, b := range builds {
		deployers = append(deployers, b.deployer)
	}
	err := p.called(ctx, p.leg.Kernel, created.log.TxHash, func(f chain.Frame) (bool, error) {
		if found, err := made(f); found || err != nil {
			return found, err
		}
		left := mostWords // a factory may take the salt alone, and then no trace is needed
		return search(ctx, &left, f.Input, fits)
	}, deployers, func() take { return made })
	const todo = "ask whoever made the kernel, and put it into the config, under `salts` of the chain"
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case other:
		return p.inVain(p.leg.Kernel, nil, held("kernel_code_unknown", "no kernel build of the releases gives the address %s", p.leg.Kernel))
	case err != nil && isGiven:
		return p.inVain(p.leg.Kernel, err, held("kernel_salt_unknown", "the salt in the config does not give its address, and no node shows another; %s: %v", todo, err))
	case err != nil:
		return p.inVain(p.leg.Kernel, err, held("kernel_salt_unknown", "the transaction that made the kernel does not show its salt; %s: %v", todo, err))
	}
	p.chain.keep(p.leg.Kernel, k.Salt)
	return nil
}

// salt finds the salt of a CONTROL. It is in no log. It stands in the CONTROL's own transaction on Accumulate (DESIGN 1.4); for one that another
// verifier certified it is a word of the transaction's input, or an argument of the call to the kernel in its trace. The word that makes
// the logged epoch of the one before is the salt, wherever it was found.
func (p *pass) salt(ctx context.Context, l types.Log, before string, c *rules.Control) (string, error) {
	if s := p.chain.salts[c.NewEpoch]; s != "" && rules.NextEpoch(before, s, c.TxHash) == c.NewEpoch {
		return s, nil
	}
	both := before + c.NewEpoch // where the nodes left out a CONTROL, `before` is another one the next time
	if h := p.again(both); h != nil {
		return "", h
	}
	fits := func(word []byte) bool {
		w := hx(word)
		if rules.NextEpoch(before, w, c.TxHash) != c.NewEpoch {
			return false
		}
		p.chain.keep(c.NewEpoch, w)
		return true
	}
	var failed, away error
	if p.w.Payload != nil {
		raw, err := p.w.Payload(ctx, common.HexToHash(c.TxHash))
		left := mostWords
		ok, more := search(ctx, &left, raw, fits)
		if ok {
			return p.chain.salts[c.NewEpoch], nil
		}
		failed, away = errors.Join(err, more), err
	}
	err := p.called(ctx, both, l.TxHash, func(f chain.Frame) (bool, error) {
		left := mostWords
		return search(ctx, &left, f.Input, fits)
	}, []common.Address{p.kernel}, func() take {
		return func(f chain.Frame) (bool, error) { // control(Fields, Op[], bytes32 salt, ...): six words of fields, the place of the ops, the salt
			const at = 4 + 7*32
			return len(f.Input) >= at+32 && fits(f.Input[at:at+32]), nil
		}
	})
	if err == nil || ctx.Err() != nil {
		return p.chain.salts[c.NewEpoch], err
	}
	why := err
	if away != nil { // Accumulate has not been looked at
		why = away
	}
	return "", p.inVain(both, why, held("control_salt_unknown", "neither Accumulate nor the chain shows the salt of the CONTROL %s: %v", c.TxHash, errors.Join(failed, err)))
}

// receiptLogs brings a receipt into the form FirstProof reads.
func receiptLogs(logs []*types.Log) []rules.ReceiptLog {
	out := make([]rules.ReceiptLog, len(logs))
	for i, l := range logs {
		out[i].Address = hx(l.Address[:])
		if len(l.Topics) > 1 {
			out[i].TxHash = l.Topics[1].Hex()
		}
		if len(l.Topics) > 0 {
			switch l.Topics[0] {
			case intentProven:
				out[i].Event = "IntentProven"
			case intentHeaders:
				out[i].Event = "IntentLedgerHeaders"
			case intentHeader: // a third word that is neither yes nor no is not one of our anchor's
				if len(l.Data) == 96 {
					switch common.BytesToHash(l.Data[64:]) {
					case common.BigToHash(common.Big1):
						out[i].Event = rules.FirstLedgerHeader
					case common.Hash{}:
						out[i].Event = rules.LaterLedgerHeader
					}
				}
			}
		}
	}
	return out
}

// included proves a log, and requires the receipt to hold it. The nodes' logs are only a hint; this is where they are checked.
func (p *pass) included(ctx context.Context, l types.Log) (*evidence.Inclusion, evidence.Receipt, error) {
	b, err := p.block(ctx, l.BlockNumber)
	if err != nil {
		return nil, evidence.Receipt{}, err
	}
	if b.Header.Hash() != l.BlockHash {
		return nil, evidence.Receipt{}, p.doubt(ctx, l.Address, "providers_disagree", "a log names another block %d than the chain has", l.BlockNumber)
	}
	r, err := evidence.Find(b, l)
	if err != nil {
		if errors.Is(err, evidence.ErrNoLog) {
			err = p.doubt(ctx, l.Address, "log_gap", "the receipts of block %d do not hold log %d", l.BlockNumber, l.Index)
		}
		return nil, r, err
	}
	in, err := evidence.Include(b, r)
	return in, r, err
}

func (p *pass) block(ctx context.Context, n uint64) (*ethproof.Block, error) {
	h, err := p.header(ctx, n)
	if err != nil {
		return nil, err
	}
	if b, ok := p.blocks[n]; ok {
		return b, nil
	}
	b, err := p.chain.Block(ctx, h)
	if err == nil {
		p.blocks[n] = b
	}
	return b, err
}

// fromReceipt is what the receipt itself says of a kernel's event, the changes of the verifiers before it included. It must be what the nodes'
// logs said.
func (p *pass) fromReceipt(ctx context.Context, c logged) (*evidence.Inclusion, rules.Event, error) {
	in, r, err := p.included(ctx, c.log)
	if err != nil {
		return nil, rules.Event{}, err
	}
	var mine []types.Log
	for i, l := range r.Logs[:r.At+1] {
		if l.Address == p.kernel {
			x := *l
			x.TxHash, x.BlockNumber, x.BlockHash, x.Index = c.log.TxHash, c.log.BlockNumber, c.log.BlockHash, uint(i)
			mine = append(mine, x)
		}
	}
	es, err := kernelEvents(mine)
	if err != nil || len(es) == 0 {
		return nil, rules.Event{}, held("kernel_code_unknown", "its receipts hold logs that a kernel does not write")
	}
	e := es[len(es)-1].event
	if e.Control != nil && c.event.Control != nil {
		e.Control.Salt = c.event.Control.Salt // it is in no log
	}
	if !reflect.DeepEqual(e, c.event) {
		return nil, e, p.doubt(ctx, p.kernel, "log_gap", "the receipts of block %d have other changes of the verifiers", c.log.BlockNumber)
	}
	return in, e, nil
}

// signed is the last block that is certain: the final one, and on a chain with one operator the last one up to it that the committee has signed for.
// nil: there is none yet.
func (w *Worker) signed(ctx context.Context, c *Chain, final *types.Header) (*types.Header, error) {
	if c.Committee == nil {
		return final, nil
	}
	number, hash, ok, err := c.Committee.Last(ctx)
	if err != nil || !ok {
		return nil, err
	}
	if number > final.Number.Uint64() { // the node stands behind the committee
		if ok, err := c.Committee.Certified(ctx, final); err != nil || !ok {
			return nil, err
		}
		return final, nil
	}
	h, err := c.Header(ctx, number)
	if err == nil && h.Hash() != hash {
		err = fmt.Errorf("%w: the committee has signed for another block %d than the node has", chain.ErrReset, number)
	}
	return h, err
}

// moved is for a cursor whose block is not the one that the chain has now. Where two operators agreed on both, the chain is another one. With one
// operator the cursor's block may have been made up, on the way to one that the committee has signed for: if it has signed for the one that is there
// now, the logs are read again.
func (w *Worker) moved(ctx context.Context, c *Chain, now *types.Header, group []common.Address) error {
	if c.Committee != nil {
		if ok, err := c.Committee.Certified(ctx, now); err != nil {
			return err
		} else if ok {
			return errors.Join(fmt.Errorf("%w: the logs up to block %s were read on another one", lights.ErrGap, now.Number), w.doubt(ctx, c, store.Key{}, group...))
		}
	}
	return fmt.Errorf("%w: final block %s was another one before", chain.ErrReset, now.Number)
}

// read gives the logs of the addresses up to the final block: from the store, and from the chain what is new. What goes into the store ends at a
// block that is certain, so that one wrong answer of the only operator does not stay there. Light clients on such a chain are read by the header walk,
// and `final` is that block already.
func (w *Worker) read(ctx context.Context, c *Chain, final *types.Header, walk bool, addresses ...common.Address) ([]types.Log, error) {
	sure, err := final, error(nil)
	if !walk {
		if sure, err = w.signed(ctx, c, final); err != nil {
			return nil, err
		}
	}
	groups := map[lights.Cursor][]common.Address{}
	for _, a := range addresses {
		at, _, err := w.Store.Logs(ctx, c.ID, a)
		if err != nil {
			return nil, err
		}
		groups[at] = append(groups[at], a)
	}
	for sure != nil && len(groups) > 0 {
		// the addresses that are furthest behind go first, until they meet the next
		var at lights.Cursor
		first := true
		for x := range groups {
			if first || x.Number < at.Number {
				at, first = x, false
			}
		}
		group := groups[at]
		delete(groups, at)
		end := sure
		for x := range groups {
			if x.Number < end.Number.Uint64() {
				h, err := c.Header(ctx, x.Number)
				if err != nil {
					return nil, err
				}
				if h.Hash() != x.Hash {
					return nil, w.moved(ctx, c, h, groups[x])
				}
				end = h
			}
		}
		if at.Number >= end.Number.Uint64() {
			if at.Number == end.Number.Uint64() && at.Hash != end.Hash() {
				return nil, w.moved(ctx, c, end, group)
			}
			continue
		}
		put := func(to lights.Cursor, logs []types.Log) error {
			from := at
			at = to
			return w.Store.AddLogs(ctx, c.ID, group, from, to, logs)
		}
		var err error
		if walk {
			err = lights.Walk(ctx, c.Chain, c.start(at), end, group, put)
			if errors.Is(err, lights.ErrGap) && !errors.Is(err, chain.ErrTooFew) && !errors.Is(err, chain.ErrDisagree) {
				err = errors.Join(err, w.doubt(ctx, c, store.Key{}, group...)) // where the walk began may be what is wrong
			}
		} else {
			err = w.fetch(ctx, c, c.start(at).Number+1, end, group, put)
		}
		if err != nil {
			return nil, err
		}
		next := lights.Cursor{Number: end.Number.Uint64(), Hash: end.Hash()}
		if rest, ok := groups[next]; ok {
			groups[next] = append(rest, group...)
		}
	}
	var out []types.Log
	for _, a := range addresses {
		_, logs, err := w.Store.Logs(ctx, c.ID, a)
		if err != nil {
			return nil, err
		}
		out = append(out, logs...)
	}
	if sure != final { // nobody has signed for these blocks, so the logs are not kept
		from := c.start(lights.Cursor{}).Number + 1
		if sure != nil {
			from = sure.Number.Uint64() + 1
		}
		out = slices.DeleteFunc(out, func(l types.Log) bool { return l.BlockNumber >= from })
		if err := w.fetch(ctx, c, from, final, addresses, func(_ lights.Cursor, logs []types.Log) error {
			out = append(out, logs...)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b types.Log) int {
		if a.BlockNumber != b.BlockNumber {
			return int(int64(a.BlockNumber) - int64(b.BlockNumber))
		}
		return int(a.Index) - int(b.Index)
	})
	return slices.DeleteFunc(out, func(l types.Log) bool { return l.BlockNumber > final.Number.Uint64() }), nil
}

// start is the cursor before the first block that can hold anything.
func (c *Chain) start(at lights.Cursor) lights.Cursor {
	if at == (lights.Cursor{}) {
		at.Number = c.From - 1
	}
	return at
}

// Free nodes give the logs of few blocks at once. The step is halved when a request fails, and tried twice as long after some that went well: the
// failure may have been an outage.
const (
	mostBlocks  = 50_000
	fewestBlock = 500
)

// piece asks for the logs of as many blocks as the nodes give at once. part says which blocks these are, when that is at most `most`.
func (c *Chain) piece(ctx context.Context, part func(most uint64) (from, to uint64), group []common.Address, kinds ...common.Hash) (from, to uint64, logs []types.Log, err error) {
	for {
		if c.step == 0 {
			c.step = mostBlocks
		}
		span := min(c.step, c.Span())
		from, to = part(span)
		if logs, err = c.Logs(ctx, from, to, group, kinds...); err == nil {
			if c.good++; c.good == 8 {
				c.step, c.good = min(2*c.step, mostBlocks), 0
			}
			return from, to, logs, nil
		}
		switch {
		case ctx.Err() != nil:
			return 0, 0, nil, err
		case c.Span() < span: // a node has just refused so many
		case span > fewestBlock && errors.Is(err, chain.ErrTooFew):
			c.step, c.good = span/2, 0
		default:
			return 0, 0, nil, err
		}
	}
}

func (w *Worker) fetch(ctx context.Context, c *Chain, from uint64, end *types.Header, group []common.Address, put func(lights.Cursor, []types.Log) error) error {
	for from <= end.Number.Uint64() {
		_, last, logs, err := c.piece(ctx, func(most uint64) (uint64, uint64) { return from, min(from+most-1, end.Number.Uint64()) }, group)
		if err != nil {
			return err
		}
		h, err := c.Header(ctx, last)
		if err != nil {
			return err
		}
		if err := put(lights.Cursor{Number: last, Hash: h.Hash()}, logs); err != nil {
			return err
		}
		from = last + 1
	}
	return nil
}

// birth is the search for the block that made a kernel. It is lost with the process, and that costs time only.
type birth struct {
	bare      uint64 // the last block at which there was no code
	seen      uint64 // the first at which there was some, as far as anybody looked; 0: at the final block already
	low, high uint64 // the blocks that hold no creation, when high is not 0
}

const notDeployed = "kernel_not_deployed"

// made finds the block that made the kernel, if no log of it is known yet, and lets its logs be read from there on. The code of the address says first
// whether there is a kernel: that is one question, and the logs of a young chain are a million blocks. The search goes back from the final block, as a
// kernel is mostly young when its first leg comes. It asks for the address, so nobody else's logs are in its way, and for KernelCreated alone, so that
// the address of some busy contract costs no more than any other one.
func (p *pass) made(ctx context.Context) error {
	c, top := p.chain, p.final.Number.Uint64()
	at, logs, err := p.w.Store.Logs(ctx, c.ID, p.kernel)
	if err != nil || len(logs) > 0 {
		return err
	}
	b := c.births[p.kernel]
	if b == nil {
		b = &birth{}
		if c.births == nil {
			c.births = map[common.Address]*birth{}
		}
		c.births[p.kernel] = b
	}
	final, err := c.Code(ctx, p.kernel, top)
	forgotten := err != nil // as free nodes do with the state of a final block
	if final {
		b.seen = 0
	} else {
		if !forgotten {
			b.bare = top
		}
		newest, err := c.Newest(ctx, p.final)
		if err != nil {
			return err
		}
		n := newest.Number.Uint64()
		now, err := c.Code(ctx, p.kernel, n)
		if err != nil {
			return err
		}
		if !now {
			b.seen = 0
			return held(notDeployed, "there is no code at its address in block %d", n)
		}
		if b.seen == 0 {
			b.seen = n
		}
	}
	was, err := p.w.Store.State(ctx, p.leg.Key)
	if err != nil && !errors.Is(err, store.ErrAbsent) {
		return err
	}
	if was.Hold == notDeployed { // it is not true any more, whatever comes next
		if err := p.w.note(ctx, p.leg, store.State{}); err != nil {
			return err
		}
	}
	if !final && !forgotten {
		return held("open", "the kernel is made, in a block that is not final")
	}

	sure, err := p.w.signed(ctx, c, p.final)
	if err != nil || sure == nil { // without a certain block nothing is kept, and the logs are read in one go
		return err
	}
	part, stop := ctx, func() {}
	if end, ok := ctx.Deadline(); ok { // the other legs need time too
		part, stop = context.WithTimeout(ctx, time.Until(end)/2)
	}
	defer stop()
	if b.high == 0 {
		b.low, b.high = top+1, top
	}
	before := *b
	block, err := c.born(part, b, p.kernel, top)
	if err != nil {
		if *b != before && part.Err() != nil && ctx.Err() == nil {
			p.doubted = true // no answer yet, so no end of a doubt; a search that got nowhere is a node that gives no answer
			return held("open", "the creation of the kernel is looked for: not in the blocks from %d to %d", b.low, b.high)
		}
		return err
	}
	if block == 0 {
		return p.noLog(ctx)
	}
	h := sure
	if block-1 < sure.Number.Uint64() {
		if h, err = c.Header(ctx, block-1); err != nil {
			return err
		}
	}
	if at != (lights.Cursor{}) {
		if err := p.w.Store.DropLogs(ctx, c.ID, p.kernel); err != nil {
			return err
		}
	}
	delete(c.births, p.kernel)
	return p.w.Store.AddLogs(ctx, c.ID, []common.Address{p.kernel}, lights.Cursor{}, lights.Cursor{Number: h.Number.Uint64(), Hash: h.Hash()}, nil)
}

// noLog is for a kernel with code of which the nodes give no log.
func (p *pass) noLog(ctx context.Context) error {
	if b := p.chain.births[p.kernel]; b != nil && b.seen > p.final.Number.Uint64() {
		p.doubted = true
		return held("open", "the kernel is there since block %d or before, and no final block has made it", b.seen)
	}
	return p.doubt(ctx, p.kernel, "log_gap", "the kernel has code, and the nodes gave no log of its creation")
}

// born gives the block of the kernel's creation, 0 if none up to top has it. What is looked through stays in b, also when the time is over.
func (c *Chain) born(ctx context.Context, b *birth, kernel common.Address, top uint64) (uint64, error) {
	floor := max(c.From, b.bare+1)
	for b.high < top || b.low > floor {
		up := b.high < top
		from, to, logs, err := c.piece(ctx, func(most uint64) (uint64, uint64) {
			if up {
				return b.high + 1, min(b.high+most, top)
			}
			return max(floor, b.low-min(most, b.low)), b.low - 1
		}, []common.Address{kernel}, kernelCreated)
		if err != nil {
			return 0, err
		}
		if len(logs) > 0 {
			return logs[0].BlockNumber, nil
		}
		if up {
			b.high = to
		} else {
			b.low = from
		}
	}
	return 0, nil
}

// slot, usedSlot and recordSlots are the storage places of DESIGN 1.4.
func slot(n uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(n)) }

func usedSlot(kind uint8, txHash string) common.Hash {
	key := crypto.Keccak256(slot(uint64(kind)).Bytes(), common.HexToHash(txHash).Bytes())
	return crypto.Keccak256Hash(key, slot(12).Bytes())
}

func recordSlots(key common.Hash, table uint64, n int) []common.Hash {
	base := new(big.Int).SetBytes(crypto.Keccak256(key[:], slot(table).Bytes()))
	out := make([]common.Hash, n)
	for i := range out {
		out[i] = common.BigToHash(new(big.Int).Add(base, new(big.Int).SetInt64(int64(i))))
	}
	return out
}
