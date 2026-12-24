package effects

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/holiman/uint256"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

var (
	things   = common.HexToAddress("0x7411000000000000000000000000000000000001")
	twin     = common.HexToAddress("0x7411000000000000000000000000000000000002")
	asserter = common.HexToAddress("0x7411000000000000000000000000000000000003")
	wrapper  = common.HexToAddress("0x7411000000000000000000000000000000000004")
	verifier = common.HexToAddress("0x7411000000000000000000000000000000000005")
	noted    = crypto.Keccak256Hash([]byte("Noted(uint256)"))
	ctx      = context.Background()
)

func contracts(t *testing.T) (c struct {
	Sources                         map[string]string
	EffectAsserter, Things, Wrapper hexutil.Bytes
}) {
	raw, err := os.ReadFile("contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTheCodeIsThatOfTheSources(t *testing.T) {
	for name, want := range contracts(t).Sources {
		raw, err := os.ReadFile("contract/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(bytes.ReplaceAll(raw, []byte("\r"), nil)); hex.EncodeToString(got[:]) != want {
			t.Errorf("%s has changed since contracts.json was made: run contract/build.sh", name)
		}
	}
}

func p(s string) *string { return &s }

func event(at common.Address, data []byte) Effect {
	e := Effect{Contract: strings.ToLower(at.Hex()), Kind: Event, Topic0: p(noted.Hex())}
	if data != nil {
		e.DataHash = p(crypto.Keccak256Hash(data).Hex())
	}
	return e
}

func slot(at common.Address, n, v int64) Effect {
	return Effect{Contract: strings.ToLower(at.Hex()), Kind: Slot, Slot: p(num(n).Hex()), Value: p(num(v).Hex())}
}

func num(n int64) common.Hash { return common.BigToHash(big.NewInt(n)) }

func encode(t *testing.T, e ...Effect) []byte {
	t.Helper()
	raw, err := Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func pack(t *testing.T, name string, args ...any) []byte {
	t.Helper()
	raw, err := ABI.Pack(name, args...)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// say is a call of one of the test contracts' functions, whose arguments are all words.
func say(sig string, words ...[]byte) []byte {
	out := crypto.Keccak256([]byte(sig))[:4]
	for _, w := range words {
		out = append(out, common.LeftPadBytes(w, 32)...)
	}
	return out
}

func to(a common.Address, data []byte) Call {
	return Call{Target: a, Value: new(big.Int), Data: data, MinGas: new(big.Int)}
}

func payload(t *testing.T, calls ...Call) []byte {
	t.Helper()
	raw, err := abi.Arguments{ABI.Methods["execute"].Inputs[1]}.Pack(calls)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTheDocumentHasOneForm(t *testing.T) {
	good := string(encode(t, event(things, []byte{1}), slot(things, 1, 9)))
	d, err := Parse([]byte(good))
	if err != nil || len(d.Effects) != 2 || d.Hash != sha256.Sum256([]byte(good)) {
		t.Fatalf("%v %+v", err, d)
	}
	const one = `{"effects":[{"contract":"0x7411000000000000000000000000000000000001","dataHash":null,"kind":"event","slot":null,"topic0":"0x`
	if raw := string(encode(t, event(things, nil))); raw != one+noted.Hex()[2:]+`","value":null}],"format":"certen-effects/1"}` {
		t.Errorf("the bytes of the format have changed: %s", raw)
	}
	for name, change := range map[string][2]string{
		"a space":               {`"effects":[`, `"effects": [`},
		"another format":        {`effects/1`, `effects/2`},
		"an unknown key":        {`"format"`, `"extra":1,"format"`},
		"a key twice":           {`"kind":"event"`, `"kind":"event","kind":"event"`},
		"a missing key":         {`"slot":null,`, ``},
		"another case":          {`"kind"`, `"Kind"`},
		"upper hex":             {`0x7411`, `0X7411`},
		"another kind":          {`"kind":"event"`, `"kind":"balance"`},
		"an event with a value": {`"value":null`, `"value":"` + num(1).Hex() + `"`},
		"a slot with a topic":   {`"slot","slot":"` + num(1).Hex() + `","topic0":null`, `"slot","slot":"` + num(1).Hex() + `","topic0":"` + num(1).Hex() + `"`},
		"a hash of zeros":       {crypto.Keccak256Hash([]byte{1}).Hex(), num(0).Hex()},
		"a short contract":      {`"contract":"0x74`, `"contract":"0x`},
		"a tail":                {`effects/1"}`, `effects/1"} `},
	} {
		raw := strings.Replace(good, change[0], change[1], 1)
		if raw == good {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrDeclaration) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, list := range map[string][]Effect{"none": nil, "too many": make([]Effect, Max+1), "one slot twice": {slot(things, 1, 9), slot(things, 1, 8)}} {
		if name == "too many" {
			for i := range list {
				list[i] = event(things, nil)
			}
		}
		if _, err := Encode(list); !errors.Is(err, ErrDeclaration) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheDeclarationOfABatch(t *testing.T) {
	raw := encode(t, event(things, nil))
	say := to(asserter, pack(t, "declare", raw))
	other := to(things, pack(t, "declare", raw))
	check := to(asserter, pack(t, "nativeBalance", things, new(big.Int), new(big.Int)))
	short := to(asserter, append(bytes.Clone(say.Data), 0))
	for name, x := range map[string]struct {
		calls    []Call
		asserter common.Address
		found    bool
		bad      bool
	}{
		"declared":                        {[]Call{other, check, say}, asserter, true, false},
		"sent to another contract":        {[]Call{other}, asserter, false, false},
		"only checks":                     {[]Call{check}, asserter, false, false},
		"the release names no asserter":   {[]Call{say}, common.Address{}, false, false},
		"nor is the zero address one":     {[]Call{to(common.Address{}, say.Data)}, common.Address{}, false, false},
		"twice":                           {[]Call{say, say}, asserter, false, true},
		"with a tail":                     {[]Call{short}, asserter, false, true},
		"something that is no document":   {[]Call{to(asserter, pack(t, "declare", []byte("{}")))}, asserter, false, true},
		"a declare without its arguments": {[]Call{to(asserter, say.Data[:4])}, asserter, false, true},
	} {
		d, err := Find(payload(t, x.calls...), x.asserter)
		if (d != nil) != x.found || errors.Is(err, ErrDeclaration) != x.bad || (err != nil) != x.bad {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
	whole := payload(t, say)
	for name, broken := range map[string][]byte{"cut": whole[:len(whole)-32], "with a tail": append(bytes.Clone(whole), make([]byte, 32)...), "empty": {}} {
		if _, err := Find(broken, asserter); !errors.Is(err, ErrDeclaration) {
			t.Errorf("a payload %s: %v", name, err)
		}
	}
}

// The hash that the signers signed is that of the payload that ran. Another payload on Accumulate declares nothing about the run, nor does it show that
// nothing was declared.
func TestAPayloadThatDidNotRunIsNoDeclaration(t *testing.T) {
	with, without := payload(t, to(asserter, pack(t, "declare", encode(t, event(things, nil))))), payload(t, to(things, nil))
	for name, x := range map[string]struct {
		payload    []byte
		signed     common.Hash
		at         common.Address
		targeted   bool
		verdict    string
		unreadable bool
	}{
		"nothing declared":              {without, crypto.Keccak256Hash(without), asserter, false, rules.NoEffectDeclared, false},
		"declared, and another one ran": {with, crypto.Keccak256Hash(without), asserter, true, rules.Unprovable, true},
		"none here, and another ran":    {without, crypto.Keccak256Hash(with), asserter, true, rules.Unprovable, true},
		"no asserter":                   {with, crypto.Keccak256Hash(with), common.Address{}, false, rules.NoEffectDeclared, false},
	} {
		v, err := Of(x.payload, x.signed, x.at, nil, nil, common.Address{}, common.Hash{})
		if v.Verdict != x.verdict || (v.Why == InvalidDeclaration) != x.unreadable || errors.Is(err, ErrDeclaration) != x.unreadable || (err != nil) != x.unreadable || v.Declaration != "" {
			t.Errorf("%s: %+v %v", name, v, err)
		}
		if got := Targets(x.payload, x.signed, x.at); got != x.targeted {
			t.Errorf("%s: targeted %v", name, got)
		}
	}
}

func TestJudgeWithoutAChain(t *testing.T) {
	kernel, tx := common.Address{0xc1}, common.Hash{0xab}
	input := pack(t, "execute", Fields{TxHash: tx}, []Call{}, verifier, []byte{})
	sent := func(inner types.TxData) []byte {
		raw, err := types.NewTx(inner).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	direct := sent(&types.DynamicFeeTx{To: &kernel, Data: input})
	log := func(at common.Address, topic common.Hash, data []byte) *types.Log {
		return &types.Log{Address: at, Topics: []common.Hash{topic}, Data: data}
	}
	ok, with := log(things, noted, []byte{2}), log(things, noted, []byte{1})
	removed := log(things, noted, []byte{1})
	removed.Removed = true
	any, one := event(things, nil), event(things, []byte{1})
	for name, x := range map[string]struct {
		effects []Effect
		raw     []byte
		logs    []*types.Log
		verdict string
		which   []int
	}{
		"there":                              {[]Effect{any}, direct, []*types.Log{ok}, rules.Met, nil},
		"missing":                            {[]Effect{any}, direct, nil, rules.Unmet, []int{0}},
		"the second is missing":              {[]Effect{any, event(twin, nil)}, direct, []*types.Log{ok}, rules.Unmet, []int{1}},
		"of another contract":                {[]Effect{any}, direct, []*types.Log{log(twin, noted, nil)}, rules.Unmet, []int{0}},
		"with another topic":                 {[]Effect{any}, direct, []*types.Log{log(things, common.Hash{9}, nil)}, rules.Unmet, []int{0}},
		"with other data":                    {[]Effect{one}, direct, []*types.Log{ok}, rules.Unmet, []int{0}},
		"with its data":                      {[]Effect{one}, direct, []*types.Log{with}, rules.Met, nil},
		"removed by a reorganisation":        {[]Effect{one}, direct, []*types.Log{removed}, rules.Unmet, []int{0}},
		"a log without topics":               {[]Effect{any}, direct, []*types.Log{{Address: things}}, rules.Unmet, []int{0}},
		"two that need two logs":             {[]Effect{any, any}, direct, []*types.Log{ok}, rules.Unmet, []int{1}},
		"the one with data chooses first":    {[]Effect{any, one}, direct, []*types.Log{with, ok}, rules.Met, nil},
		"only a slot":                        {[]Effect{slot(things, 1, 1)}, direct, nil, rules.OnlySlotsDeclared, nil},
		"a slot is not judged as an event":   {[]Effect{slot(things, 1, 1), any}, direct, []*types.Log{ok}, rules.Met, nil},
		"wrapped":                            {[]Effect{any}, sent(&types.DynamicFeeTx{To: &wrapper, Data: input}), []*types.Log{ok}, rules.Unprovable, nil},
		"wrapped, and missing":               {[]Effect{any}, sent(&types.DynamicFeeTx{To: &wrapper, Data: input}), nil, rules.Unprovable, nil},
		"the execution of another payment":   {[]Effect{any}, sent(&types.LegacyTx{To: &kernel, Data: pack(t, "execute", Fields{TxHash: common.Hash{1}}, []Call{}, verifier, []byte{})}), []*types.Log{ok}, rules.Unprovable, nil},
		"a tail behind the arguments":        {[]Effect{any}, sent(&types.LegacyTx{To: &kernel, Data: append(bytes.Clone(input), 0)}), []*types.Log{ok}, rules.Unprovable, nil},
		"the last word cut off":              {[]Effect{any}, sent(&types.LegacyTx{To: &kernel, Data: input[:len(input)-32]}), []*types.Log{ok}, rules.Unprovable, nil},
		"a transaction that makes something": {[]Effect{any}, sent(&types.LegacyTx{Data: input}), []*types.Log{ok}, rules.Unprovable, nil},
		"no transaction":                     {[]Effect{any}, nil, []*types.Log{ok}, rules.Unprovable, nil},
		"an envelope that is not known":      {[]Effect{any}, append([]byte{0x7e}, direct[1:]...), []*types.Log{ok}, rules.Unprovable, nil},
		"with blobs":                         {[]Effect{any}, sent(&types.BlobTx{To: kernel, Data: input, BlobHashes: []common.Hash{{1}}, ChainID: new(uint256.Int), GasTipCap: new(uint256.Int), GasFeeCap: new(uint256.Int), Value: new(uint256.Int), BlobFeeCap: new(uint256.Int)}), []*types.Log{ok}, rules.Unprovable, nil},
		"legacy and direct":                  {[]Effect{any}, sent(&types.LegacyTx{To: &kernel, Data: input}), []*types.Log{ok}, rules.Met, nil},
	} {
		d, err := Parse(encode(t, x.effects...))
		if err != nil {
			t.Fatal(err)
		}
		got := Judge(d, x.raw, x.logs, kernel, tx)
		if x.which == nil {
			x.which = []int{}
		}
		if got.Verdict != x.verdict || !reflect.DeepEqual(got.Which, x.which) || (got.Why == WrappedExecution) != (x.verdict == rules.Unprovable) || got.Declaration != common.Hash(d.Hash).Hex() {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := Judge(nil, direct, []*types.Log{ok}, kernel, tx); got.Verdict != rules.NoEffectDeclared || got.Declaration != "" {
		t.Errorf("without a declaration: %+v", got)
	}
}

// world is the real CertenKernel of Base Sepolia's history on a local chain, with one verifier that says yes to everything.
type world struct {
	t     *testing.T
	s     *simchain.Sim
	epoch common.Hash
	n     byte
}

func start(t *testing.T) *world {
	s := simchain.Start(t, 84532)
	s.Until(simchain.DeployKernel, true)
	c := contracts(t)
	s.Code(things, c.Things)
	s.Code(twin, c.Things)
	s.Code(asserter, c.EffectAsserter)
	s.Code(wrapper, c.Wrapper)
	s.Code(verifier, simchain.Accepts)
	s.Do(nil, "anvil_setStorageAt", s.Kernel, num(2), common.BytesToHash(verifier[:])) // verifier 0 of the kernel, and its code's hash
	s.Do(nil, "anvil_setStorageAt", s.Kernel, num(6), crypto.Keccak256Hash(simchain.Accepts))
	w := &world{t: t, s: s}
	s.Do(&w.epoch, "eth_getStorageAt", s.Kernel, num(1), "latest")
	return w
}

// execute is the call of a new payment with these calls.
func (w *world) execute(calls ...Call) (common.Hash, []byte) {
	w.n++
	tx, now := common.Hash{0xee, w.n}, w.s.Time()
	return tx, pack(w.t, "execute", Fields{1, tx, w.epoch, now, now + 3600, common.Hash{}}, calls, verifier, []byte{})
}

// ran sends one transaction and gives its bytes and its logs.
func (w *world) ran(at common.Address, data []byte) ([]byte, []*types.Log) {
	w.t.Helper()
	w.s.Calls(w.s.Time()+1, simchain.Call{To: at, Data: data})
	var receipts []struct {
		Hash common.Hash `json:"transactionHash"`
		Logs []*types.Log
	}
	w.s.Do(&receipts, "eth_getBlockReceipts", "latest")
	var tx types.Transaction
	w.s.Do(&tx, "eth_getTransactionByHash", receipts[0].Hash)
	raw, err := tx.MarshalBinary()
	if err != nil {
		w.t.Fatal(err)
	}
	return raw, receipts[0].Logs
}

// reverts says that the kernel refuses a payment now, with the asserter's error.
func (w *world) reverts(calls ...Call) bool {
	_, in := w.execute(calls...)
	err := w.s.RPC.Call(new(hexutil.Bytes), "eth_call", map[string]any{"to": w.s.Kernel, "data": hexutil.Bytes(in)}, "latest")
	return err != nil
}

func (w *world) hidden(a common.Address) (v common.Hash) {
	w.s.Do(&v, "eth_getStorageAt", a, num(1), "latest")
	return v
}

// The asserter, called by the real kernel: a wrong value undoes the whole batch.
func TestAWrongEffectUndoesTheBatch(t *testing.T) {
	w := start(t)
	n := func(v int64) *big.Int { return big.NewInt(v) }
	who := common.Address{0x77}
	mint := to(things, say("mint(address,uint256)", who[:], []byte{50}))
	put := to(things, say("put(uint256)", []byte{9}))
	token := func(min, max int64) Call {
		return to(asserter, pack(t, "tokenBalance", things, who, n(min), n(max)))
	}
	shown := say("shown()")
	seven, eight := num(7), num(8)
	for name, x := range map[string]struct {
		check Call
		holds bool
	}{
		"the balance":                           {token(50, 50), true},
		"the balance within its limits":         {token(1, 51), true},
		"too much":                              {token(0, 49), false},
		"too little":                            {token(51, 100), false},
		"a token without code":                  {to(asserter, pack(t, "tokenBalance", common.Address{1, 2}, who, n(0), n(0))), false},
		"a token that answers no balance":       {to(asserter, pack(t, "tokenBalance", wrapper, who, n(0), n(0))), false},
		"the native balance":                    {to(asserter, pack(t, "nativeBalance", who, n(0), n(0))), true},
		"a native balance that is not there":    {to(asserter, pack(t, "nativeBalance", who, n(1), n(5))), false},
		"the answer of a getter":                {to(asserter, pack(t, "answers", things, shown, crypto.Keccak256Hash(seven[:]))), true},
		"another answer of a getter":            {to(asserter, pack(t, "answers", things, shown, crypto.Keccak256Hash(eight[:]))), false},
		"the empty answer of an empty address":  {to(asserter, pack(t, "answers", common.Address{1, 2}, shown, crypto.Keccak256Hash())), false},
		"a question that changes something":     {to(asserter, pack(t, "answers", things, put.Data, crypto.Keccak256Hash())), false},
		"a declaration checks nothing on chain": {to(asserter, pack(t, "declare", []byte("x"))), true},
	} {
		if got := !w.reverts(put, mint, x.check); got != x.holds {
			t.Errorf("%s: runs %v, want %v", name, got, x.holds)
		}
	}
	// Sent as a real transaction: nothing of the batch stays, and the payment can still run when its effect comes out right.
	var from []common.Address
	w.s.Do(&from, "eth_accounts")
	_, in := w.execute(put, mint, token(49, 49))
	w.s.Do(nil, "eth_sendTransaction", map[string]any{"from": from[0], "to": w.s.Kernel, "data": hexutil.Bytes(in), "gas": "0x1c9c380"})
	w.s.Do(nil, "evm_mine")
	var receipts []struct{ Status hexutil.Uint64 }
	w.s.Do(&receipts, "eth_getBlockReceipts", "latest")
	if len(receipts) != 1 || receipts[0].Status != 0 || w.hidden(things) != num(0) {
		t.Fatalf("a wrong balance: %+v, and slot 1 is %s", receipts, w.hidden(things))
	}
	w.ran(w.s.Kernel, must(w.execute(put, mint, token(50, 50))))
	if w.hidden(things) != num(9) {
		t.Error("the same batch with the right balance did nothing")
	}
}

func must(_ common.Hash, in []byte) []byte { return in }

// The events, in receipts of the real kernel: planted ones are not met.
func TestAPlantedEventIsNotMet(t *testing.T) {
	w := start(t)
	note := func(at common.Address, v byte) Call { return to(at, say("note(uint256)", []byte{v})) }
	declare := to(asserter, pack(t, "declare", encode(t, event(things, num(5).Bytes()))))
	wrap := func(targets []common.Address, data ...[]byte) []byte {
		args := abi.Arguments{{Type: typ(t, "address[]")}, {Type: typ(t, "bytes[]")}}
		raw, err := args.Pack(targets, data)
		if err != nil {
			t.Fatal(err)
		}
		return append(crypto.Keccak256([]byte("run(address[],bytes[])"))[:4], raw...)
	}
	judge := func(name, want string, tx common.Hash, raw []byte, logs []*types.Log, calls ...Call) {
		t.Helper()
		d, err := Find(payload(t, calls...), asserter)
		if err != nil {
			t.Fatal(err)
		}
		if got := Judge(d, raw, logs, w.s.Kernel, tx); got.Verdict != want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	right, quiet, elsewhere := []Call{note(things, 5), declare}, []Call{declare}, []Call{note(twin, 5), declare}

	tx, in := w.execute(right...)
	raw, logs := w.ran(w.s.Kernel, in)
	judge("the event", rules.Met, tx, raw, logs, right...)

	tx, in = w.execute(quiet...)
	raw, logs = w.ran(w.s.Kernel, in)
	judge("no event", rules.Unmet, tx, raw, logs, quiet...)

	tx, in = w.execute(elsewhere...)
	raw, logs = w.ran(w.s.Kernel, in)
	judge("the event of another contract", rules.Unmet, tx, raw, logs, elsewhere...)

	tx, in = w.execute(note(things, 5))
	raw, logs = w.ran(w.s.Kernel, in)
	judge("a call that declares nothing", rules.NoEffectDeclared, tx, raw, logs, note(things, 5))

	// A stranger runs the quiet payment and lets the contract emit the event beside it, in one transaction.
	tx, in = w.execute(quiet...)
	raw, logs = w.ran(wrapper, wrap([]common.Address{w.s.Kernel, things}, in, note(things, 5).Data))
	judge("planted beside a wrapped execution", rules.Unprovable, tx, raw, logs, quiet...)

	// Two payments in one transaction: the event is the other one's.
	tx, in = w.execute(quiet...)
	_, second := w.execute(right...)
	raw, logs = w.ran(wrapper, wrap([]common.Address{w.s.Kernel, w.s.Kernel}, in, second))
	judge("the event of another execution in the transaction", rules.Unprovable, tx, raw, logs, quiet...)
}

func typ(t *testing.T, name string) abi.Type {
	x, err := abi.NewType(name, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// A slot without a getter is proven from the state root; no node's word counts, and no getter is asked.
func TestASlotIsProvenFromTheState(t *testing.T) {
	w := start(t)
	w.ran(w.s.Kernel, must(w.execute(to(things, say("put(uint256)", []byte{9})))))
	at := w.s.Head()
	w.ran(things, say("put(uint256)", []byte{3})) // later: the block after shows another value
	w.s.Finish()
	bad, good := w.s.Provider(1), w.s.Provider(2)
	c, err := chain.Dial(ctx, 84532, &chain.Pin{Hash: w.s.BlockHash(0)}, []chain.Provider{{Operator: "bad", URL: bad.URL}, {Operator: "good", URL: good.URL}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	read := func(n uint64, effects ...Effect) (chain.State, []SlotProof, error) {
		t.Helper()
		h, err := c.Header(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Parse(encode(t, effects...))
		if err != nil {
			t.Fatal(err)
		}
		return Slots(ctx, c, h, d)
	}
	all := []Effect{event(things, nil), slot(things, 1, 9), slot(things, 1, 9), slot(things, 77, 0), slot(twin, 1, 9)}
	all = append(all[:2], all[3:]...)
	want := []SlotProof{{1, num(9), true}, {2, num(0), true}, {3, num(0), false}}
	s, got, err := read(at, all...)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, got, err := read(at+1, slot(things, 1, 9)); err != nil || got[0].Met || got[0].Value != num(3) {
		t.Errorf("a block later: %+v %v", got, err)
	}
	// The getter says 7 in every block, and would be believed by who asks it.
	if _, got, err := read(at, slot(things, 1, 7)); err != nil || got[0].Met {
		t.Errorf("the value of the getter: %+v %v", got, err)
	}
	// A node that gives the proof of another block, or a changed one, decides nothing; alone it gives no answer at all.
	lie := func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m == "eth_getProof" {
			var later json.RawMessage
			w.s.Do(&later, "eth_getProof", things, []common.Hash{num(1)}, "latest")
			return later, nil
		}
		return r, nil
	}
	bad.Set(lie)
	if _, got, err := read(at, slot(things, 1, 9)); err != nil || !got[0].Met {
		t.Errorf("one node lies: %+v %v", got, err)
	}
	good.Set(lie)
	if _, got, err := read(at, slot(things, 1, 3)); err == nil {
		t.Errorf("both nodes lie: %+v", got)
	}
	// What is kept can be read again by anybody, and not when a node of the trie is missing or changed.
	d, _ := Parse(encode(t, all...))
	if again, err := ReadSlots(s, d); err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("read again: %+v %v", again, err)
	}
	_, used, err := s.Read(d.want()) // each once, and only what lies on a path: a node gives more, and a copy that is left would do
	if s.Nodes = used; err != nil || len(used) == 0 {
		t.Fatal(len(used), err)
	}
	for i, n := range s.Nodes {
		n[len(n)-1] ^= 1
		if again, err := ReadSlots(s, d); err == nil {
			t.Errorf("node %d of %d is changed and the proof gives %+v", i, len(s.Nodes), again)
		}
		n[len(n)-1] ^= 1
	}
}
