// Package zkev verifies zkev/1 evidence files: whether one leg of a kernel intent ran on its chain, or can no longer run.
// It was written from the specification alone, as the second implementation beside the one in TypeScript (FINDINGS.md).
// It reads no network, and it takes every byte of a file as hostile.
package zkev

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// Options is what the caller adds to a file.
type Options struct {
	// ReleaseList replaces the list that is built in.
	ReleaseList *ReleaseList
	// TrustedBlocks are blocks that the caller got elsewhere.
	TrustedBlocks []TrustedBlock
	// Require asks for more: "proven", "finality:2", "finality:3" or "authority".
	Require []string
	// ExpectedState holds the storage slots that the caller wants to have checked.
	ExpectedState []ExpectedSlot
	// Segments are segment files that are not inside the file.
	Segments []Segment
	// Finality judges finality proofs. Without it no such proof can be judged.
	Finality FinalityModule

	// Only the tests of this package can set these two. prove stands in for the check of a pair of proofs, as nobody can make
	// a true proof of version 5 there. zeroSlot names a slot that the simulated chain of the outcome worker keeps with the
	// value 0, which no real chain does.
	prove    func(*proofPair) error
	zeroSlot func(address, word) bool
}

// TrustedBlock is a block that the caller vouches for.
type TrustedBlock struct{ ChainID, Hash string }

// ExpectedSlot is a storage slot and the value that the caller expects in it: 20, 32 and 32 bytes as hex.
type ExpectedSlot struct{ Account, Slot, Value string }

// Segment is a segment file with the name under which it was given. Without a name it goes by its own hash.
type Segment struct {
	Name *[32]byte
	Data []byte
}

// FinalityClaim is what a finality proof has to show.
type FinalityClaim struct {
	Evidence []byte
	ChainID  string
	Number   uint64
	Hash     [32]byte
	Level    int
	Header   []byte // RLP. Empty when the file does not show it
}

// Judgement is the answer of a FinalityModule.
type Judgement int

const (
	// CannotJudge is not "it is false".
	CannotJudge Judgement = iota
	Holds
	DoesNotHold
)

// FinalityModule judges finality evidence. restsOn says who could still make a proof that holds false.
type FinalityModule interface {
	Judge(FinalityClaim) (j Judgement, restsOn string)
}

const (
	basisFinality = "finality"
	basisCaller   = "caller"
	basisNone     = "none"

	slotMet      = "met"
	slotNotMet   = "not_met"
	slotNotShown = "not_shown"
)

type wantedSlot struct {
	account address
	slot    word
	value   word
}

// verifier is the state of one check.
type verifier struct {
	o        *Options
	list     *ReleaseList
	embedded bool
	trusted  map[word]map[string]bool
	wanted   []wantedSlot
	a        *Answer

	f            file
	c            *core
	chain        word
	rel          *release
	rows         []*deployment
	in           *intent
	leg          indexLeg
	leaf         word
	account      word // the account id of the leaf
	build        *kernelBuild
	d            *block
	parent       *block
	ran          *included
	created      *included
	afterRun     *included
	proof        *included
	batch        *included // the section of the batch
	stmt         *statement
	row          *deployment
	states       []*stateView
	controls     map[word]*controlFile
	controlOrder []*controlFile
	records      *recordFiles
	history      *history
	slots        *stateProof
	slotAdd      *addition
	named        []namedHeader
	walk         *stepWalk

	basisOf    map[word]Basis
	unjudged   map[word]bool
	unverified []string
}

// Verify checks a file. An error means that there is no answer (exit code 3): something of the caller is wrong, not the file.
func Verify(data []byte, o Options) (*Answer, error) {
	v, err := newVerifier(&o)
	if err != nil {
		return nil, err
	}
	err = v.run(data)
	var f *failure
	switch {
	case err == nil:
	case errors.As(err, &f):
		v.ended(f)
	default:
		return nil, err
	}
	v.finish(f)
	return v.a, nil
}

// EmbeddedReleaseList is the list that is built in.
func EmbeddedReleaseList() (*ReleaseList, error) { return ParseReleaseList(embeddedList) }

func hexArgument(s string, size int) ([]byte, bool) {
	if len(s) != 2+2*size || s[:2] != "0x" {
		return nil, false
	}
	b := unhex(s[2:])
	return b, len(b) == size
}

// IsHash says whether a text is 32 bytes as hex.
func IsHash(s string) bool {
	_, ok := hexArgument(s, 32)
	return ok
}

func newVerifier(o *Options) (*verifier, error) {
	v := &verifier{o: o, list: o.ReleaseList, trusted: map[word]map[string]bool{}, basisOf: map[word]Basis{},
		unjudged: map[word]bool{}, controls: map[word]*controlFile{}}
	if v.list == nil {
		l, err := EmbeddedReleaseList()
		if err != nil {
			return nil, err
		}
		v.list, v.embedded = l, true
	}
	for _, t := range o.TrustedBlocks {
		h, ok := hexArgument(t.Hash, 32)
		if !ok || !decimalText(t.ChainID) {
			return nil, fmt.Errorf("a trusted block is a chain id and a hash of 32 bytes, not %q %q", t.ChainID, t.Hash)
		}
		if v.trusted[word(h)] == nil {
			v.trusted[word(h)] = map[string]bool{}
		}
		v.trusted[word(h)][t.ChainID] = true
	}
	for _, r := range o.Require {
		switch r {
		case "proven", "finality:2", "finality:3", "authority":
		default:
			return nil, fmt.Errorf("nothing is known of the requirement %q", r)
		}
	}
	for _, s := range o.ExpectedState {
		a, okAccount := hexArgument(s.Account, 20)
		k, okSlot := hexArgument(s.Slot, 32)
		x, okValue := hexArgument(s.Value, 32)
		if !okAccount || !okSlot || !okValue {
			return nil, fmt.Errorf("an expected slot is 20, 32 and 32 bytes as hex, not %q %q %q", s.Account, s.Slot, s.Value)
		}
		v.wanted = append(v.wanted, wantedSlot{address(a), word(k), word(x)})
	}
	v.a = &Answer{
		ReleaseList:   ListName{ReadAt: dec(v.list.readAt), SHA256: v.list.SHA256()},
		VerifyingKeys: KeyNames{Risc0: hexOf(riscKeyDigest[:]), Sp1: hexOf(sp1VerifierHash[:])},
		Block:         Basis{basisNone, 1}, Blocks: []BlockAnswer{}, Finality: []FinalityFact{}, Approvers: slotNotShown,
		ExpectedState: []SlotAnswer{}, Checks: []Check{}, Trust: []string{}, NotShown: []string{}, Summary: []string{},
	}
	return v, nil
}

func decimalText(s string) bool {
	n, ok := new(big.Int).SetString(s, 10)
	return ok && n.Sign() >= 0 && n.BitLen() <= 256 && n.String() == s
}

func (v *verifier) ok(id, detail string) {
	v.a.Checks = append(v.a.Checks, Check{ID: id, Verdict: Verified, Detail: detail})
}

// miss notes something that is not shown. The check goes on.
func (v *verifier) miss(id, name, detail string) {
	v.a.Checks = append(v.a.Checks, Check{ID: id, Verdict: Unverifiable, Reason: &name, Detail: detail})
	v.unverified = append(v.unverified, name)
}

func (v *verifier) ended(f *failure) {
	verdict, name := Refused, f.name
	if f.unverifiable {
		verdict = Unverifiable
	}
	v.a.Checks = append(v.a.Checks, Check{ID: f.name, Verdict: verdict, Reason: &name, Detail: f.detail})
}

func (v *verifier) run(data []byte) error {
	err := readFile(data, &v.f)
	if v.f.core != nil {
		v.c = v.f.core
		hash, size := hexOf(v.c.hash[:]), dec(uint64(v.c.size))
		v.a.EvidenceHash, v.a.EvidenceSize = &hash, &size
	}
	if err != nil {
		return err
	}
	v.ok("format", "the file is canonical and has the shape of zkev/1")
	n, _ := new(big.Int).SetString(v.c.chainID, 10)
	v.chain = wordOfBig(n)
	for _, step := range []func() error{
		v.checkRelease, v.checkIntent, v.checkKernel, v.checkBlock, v.checkOutcome, v.checkAuthorization,
		v.checkProofEvent, v.checkStatement, v.checkHeaders, v.checkRecordsAtStates, v.checkEffects, v.checkFinality,
		v.checkSlots, v.checkBlocks,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func (v *verifier) executed() bool { return v.c.outcome == outcomeExecuted }

func (v *verifier) proven() bool { return v.c.status == statusProven }

// checkRelease is step 3.
func (v *verifier) checkRelease() error {
	v.rel = v.list.find(v.c.releaseID)
	if v.rel == nil {
		return fail("release_unknown", "the list has no release of this name")
	}
	if v.rel.sha != v.c.releaseSha {
		return fail("release_unknown", "the release of this name has another hash in the list")
	}
	v.rows = v.rel.rows(v.c.chainID)
	if len(v.rows) == 0 {
		return fail("chain_not_in_release", "the release has no deployment on chain "+v.c.chainID)
	}
	source := "embedded"
	if !v.embedded {
		source = "caller"
	}
	v.a.Release = &ReleaseName{ID: v.rel.id, SHA256: hexOf(v.rel.sha[:]), Source: source}
	return nil
}

// checkIntent is step 4 (ZKEV1.md 7.1).
func (v *verifier) checkIntent() error {
	in, err := parseIntent(unhex(v.c.transaction))
	if err != nil {
		return err
	}
	if in.hash != v.c.txHash {
		return fail("intent_mismatch", "the transaction of the file has the hash "+hexOf(in.hash[:]))
	}
	legs, wrong := parseIndex(in.items[0])
	if wrong != "" {
		return fail("index_invalid", "item 0 is no index: "+wrong)
	}
	if len(in.items) != len(legs)+1 {
		return fail("index_invalid", "the number of items is not one more than the number of legs")
	}
	if v.c.legIndex >= uint64(len(legs)) {
		return fail("leg_mismatch", "the intent has no leg at this place")
	}
	leg := legs[v.c.legIndex]
	if leg.chain != v.chain || leg.kernel != v.c.kernel || leg.kind != v.c.kind {
		return fail("leg_mismatch", "the leg at this place has another chain, kernel or kind")
	}
	if v.executed() && v.proven() {
		for _, it := range in.items {
			if len(it) == 64 {
				return fail("item_64_bytes", "an item of the intent has 64 bytes")
			}
		}
		for i, l := range legs {
			if keccak(in.items[i+1]) != l.payloadHash {
				return fail("leaf_mismatch", "a payload is not the one that the index names")
			}
		}
	}
	v.in, v.leg = in, leg
	v.ok("intent", "the transaction has the hash of the action key, and the leg is in it")
	return nil
}

func (v *verifier) sourceURL() string {
	if v.c.kind == 2 {
		return v.c.controlURL
	}
	return v.c.principalURL
}

// checkKernel is step 5 (ZKEV1.md 7.2, 6.1).
func (v *verifier) checkKernel() error {
	if !kernelURL(v.c.principalURL) || !kernelURL(v.c.controlURL) {
		return fail("kernel_url", "an account URL is outside the grammar of the kernel")
	}
	for _, k := range v.rel.kernels {
		if k.creationHash == v.c.creationHash {
			v.build = k
		}
	}
	if v.build == nil {
		return fail("kernel_build", "the release has no kernel build with this creation code")
	}
	arguments := kernelArguments(v.c.principalURL, v.c.controlURL, v.c.launch, v.c.launchCode)
	at := create2(v.build.deployer, v.c.salt, append(append([]byte{}, v.build.creationCode...), arguments...))
	if at != v.c.kernel {
		return fail("kernel_address", "these parts make the kernel "+hexOf(at[:]))
	}
	if v.in.principal != v.sourceURL() {
		return fail("kernel_source", "the transaction is on another account than this kind of leg needs")
	}
	v.account = urlHash(v.sourceURL())
	v.leaf = v.leg.leaf(v.account, v.c.txHash)
	v.ok("kernel", "the kernel has the address that its build, its accounts and its salt give")
	return nil
}

func outcomeForm(why string) error { return fail("outcome_form", why) }

// checkBlock is step 6.
func (v *verifier) checkBlock() error {
	var err error
	if v.d, err = parseHeader(v.c.block); err != nil {
		return err
	}
	if v.executed() {
		if v.c.event == nil {
			return outcomeForm("a leg that ran, without its event")
		}
		if v.c.parent != nil || v.c.created != nil {
			return outcomeForm("a leg that ran has no parent and no creation")
		}
	} else {
		if v.c.parent == nil || v.c.created == nil {
			return outcomeForm("a leg that did not run needs the parent of the block and the creation of the kernel")
		}
		if v.c.event != nil {
			return outcomeForm("a leg that did not run has no event")
		}
		if v.parent, err = parseHeader(*v.c.parent); err != nil {
			return err
		}
		if v.parent.hash != v.d.parent {
			return fail("parent_link", "the header given as parent is another")
		}
	}
	if v.list.inForce(v.d.time) != v.rel {
		return fail("release_not_in_force", "another release was in force at the time of the deciding block")
	}
	v.ok("release", "the release "+v.rel.id+" was in force at the deciding block")
	v.ok("block", "the deciding block is "+dec(v.d.number)+" "+hexOf(v.d.hash[:]))
	return nil
}

func (v *verifier) checkOutcome() error {
	if v.executed() {
		return v.checkRan()
	}
	return v.checkDidNotRun()
}

// runLog says whether a log is the run of a leg of this kind under a hash on this kernel.
func (v *verifier) runLog(l *logEntry, kind uint64, tx word) bool {
	topic := topicExecuted
	if kind == 2 {
		topic = topicControlApplied
	}
	return l.is(v.c.kernel, topic, 2, 0) && l.topics[1] == tx
}

// checkRan is ZKEV1.md 7.3.
func (v *verifier) checkRan() error {
	if v.c.reason != "" || len(v.c.epochs) != 0 || v.c.afterRun != nil {
		return outcomeForm("a leg that ran has no reason, no epochs and no earlier run")
	}
	if err := v.openControls(); err != nil {
		return err
	}
	if len(v.controlOrder) > 0 {
		return controlReceipt("the receipt of a CONTROL, and nobody asks for one")
	}
	if v.c.event.header != v.c.block {
		return fail("event_block", "the event is in another block than the deciding one")
	}
	e, err := v.c.event.openIn(v.d)
	if err != nil {
		return err
	}
	if !v.runLog(e.log, v.c.kind, v.c.txHash) {
		return fail("executed_log", "the log is not the run of this leg on this kernel")
	}
	if !e.log.leafIs(v.leaf) {
		return fail("executed_log", "the log has another leaf")
	}
	if err := e.sameChain(v.chain); err != nil {
		return err
	}
	if v.d.time < v.leg.notBefore || v.d.time > v.leg.notAfter {
		return fail("window_rule", "the block is outside the window of the leg")
	}
	v.ran = e
	v.ok("outcome", "the kernel wrote the run of this leg into the deciding block")
	v.a.kernelCall = "wrapped"
	if e.tx.known && string(e.tx.to) == string(v.c.kernel[:]) && directKernelCall(e.tx.input, v.c.kind) {
		v.a.kernelCall = "direct"
	}
	v.ok("kernel_call", v.a.kernelCall)
	return nil
}

// checkEffects is ZKEV1.md 7.5. The form of an asserter is not published, so nobody can say which calls target it: every
// leg that ran under a release that names one is without an answer.
func (v *verifier) checkEffects() error {
	if v.rel.asserter && v.executed() {
		v.miss("effects", "effects_format", "the release names an effect asserter, whose format this version cannot read")
		return nil
	}
	v.ok("effects", "no declared effect")
	return nil
}

type neededBlock struct {
	role   string
	number uint64
	hash   word
	header string // hex, when the file shows it
}

// needed lists the blocks that the answer rests on, each once, in the order of ZKEV1.md 8.
func (v *verifier) needed() []neededBlock {
	var out []neededBlock
	seen := map[word]bool{}
	add := func(role string, number uint64, hash word, header string) {
		if !seen[hash] {
			seen[hash] = true
			out = append(out, neededBlock{role, number, hash, header})
		}
	}
	event := func(role string, e *included, in *inclusion) {
		if e != nil {
			add(role, e.block.number, e.block.hash, in.header)
		}
	}
	add("the deciding block", v.d.number, v.d.hash, v.c.block)
	for _, s := range v.states {
		add("the block of the state", s.w.number, s.w.hash, s.add.header)
		if s.add.ends != nil {
			for i, b := range s.before {
				add("an end of the chain's epoch", b.number, b.hash, s.add.ends.before[i])
			}
			for i, b := range s.after {
				add("an end of the chain's epoch", b.number, b.hash, s.add.ends.after[i])
			}
		}
	}
	event("the kernel's creation", v.created, v.c.created)
	control := func(epochs []epochStep) {
		for i := range epochs {
			e := &epochs[i]
			header := ""
			if f := v.controls[e.tx]; f != nil {
				header = f.add.event.header
			}
			add("a CONTROL", e.blockNumber, e.blockHash, header)
		}
	}
	control(v.c.epochs)
	for _, s := range v.states {
		control(s.add.epochs)
	}
	for _, s := range v.states {
		event("a later run of the same hash", s.legRun, s.add.legRun)
	}
	event("the run of afterTx", v.afterRun, v.c.afterRun)
	for _, s := range v.states {
		event("the run of afterTx", s.afterRun, s.add.afterRun)
	}
	for _, s := range v.states {
		for i, p := range s.proofs {
			event("the first proof", p, s.add.proofs[i].event)
		}
	}
	if v.records != nil {
		for _, r := range v.records.files {
			add("the block of a records file", r.block.number, r.block.hash, r.add.header)
		}
	}
	role := "the first proof"
	if v.row != nil && v.row.version == 5 {
		role = "the proof"
	}
	event(role, v.proof, v.c.proof)
	event("batch", v.batch, v.c.batch)
	return out
}

// checkFinality is step 14, first part (ZKEV1.md 9.1). The addition authority is not judged by this program.
func (v *verifier) checkFinality() error {
	needed := map[word]neededBlock{}
	for _, b := range v.needed() {
		needed[b.hash] = b
	}
	for _, a := range v.f.additions {
		if a.kind != "finality" {
			continue
		}
		name := "finality proof for " + hexOf(a.block[:])
		if a.level != 2 && a.level != 3 {
			return fail("finality_invalid", "the "+name+" has the level "+dec(a.level))
		}
		b, rests := needed[a.block]
		if !rests {
			return fail("finality_invalid", "the "+name+" is for a block that the answer does not rest on")
		}
		judgement, restsOn := CannotJudge, ""
		if v.o.Finality != nil {
			judgement, restsOn = v.o.Finality.Judge(FinalityClaim{Evidence: unhex(a.evidence), ChainID: v.c.chainID,
				Number: b.number, Hash: b.hash, Level: int(a.level), Header: unhex(b.header)})
		}
		if judgement == DoesNotHold {
			return fail("finality_invalid", "the "+name+" does not hold")
		}
		if judgement != Holds {
			v.unjudged[a.block] = true
			continue
		}
		if int(a.level) > v.basisOf[a.block].Level {
			v.basisOf[a.block] = Basis{basisFinality, int(a.level)}
		}
		v.a.Finality = append(v.a.Finality, FinalityFact{Block: hexOf(a.block[:]), Level: int(a.level), RestsOn: restsOn})
		v.ok("finality", "the "+name+" holds at level "+dec(a.level))
	}
	one := false
	for _, a := range v.f.additions {
		if a.kind == "authority" && one {
			return fail("authority_form", "two additions authority")
		}
		if one = a.kind == "authority"; one {
			v.a.Checks = append(v.a.Checks, Check{ID: "authority", Verdict: Unverifiable, Reason: ptr("authority_not_given"),
				Detail: "the file has an addition authority; this program does not judge it"})
		}
	}
	return nil
}

func ptr(s string) *string { return &s }

// checkBlocks is step 15.
func (v *verifier) checkBlocks() error {
	blocks := v.needed()
	for _, b := range blocks {
		if chains := v.trusted[b.hash]; len(chains) > 0 && !chains[v.c.chainID] {
			return fail("block_authentication", "the caller names "+b.role+" "+hexOf(b.hash[:])+" for another chain")
		}
	}
	weakest := Basis{basisFinality, 3}
	rank := map[string]int{basisNone: 0, basisCaller: 1, basisFinality: 2}
	none := false
	for _, b := range blocks {
		basis, final := v.basisOf[b.hash]
		if !final {
			basis = Basis{basisNone, 1}
			if len(v.trusted[b.hash]) > 0 {
				basis.Basis = basisCaller
			}
		}
		if rank[basis.Basis] < rank[weakest.Basis] {
			weakest.Basis = basis.Basis
		}
		weakest.Level = min(weakest.Level, basis.Level)
		v.a.Blocks = append(v.a.Blocks, BlockAnswer{Role: b.role, Number: dec(b.number), Hash: hexOf(b.hash[:]),
			Basis: basis.Basis, Level: basis.Level})
		if basis.Basis != basisNone {
			continue
		}
		id, name := "block_authentication", "block_authentication"
		if v.unjudged[b.hash] {
			id, name = "finality", "finality_not_judged"
		}
		none = true
		v.miss(id, name, "nothing that this verifier can judge shows that "+b.role+" "+hexOf(b.hash[:])+" is on the chain")
	}
	v.a.Block = weakest
	if !none {
		v.ok("block_authentication", "every block that the answer rests on is authenticated")
	}
	for _, r := range v.o.Require {
		switch r {
		case "proven":
			if none || !v.proven() || v.outcomeOpen() {
				v.miss("require", "not_proven", "the caller asked for a proven intent")
				continue
			}
		case "finality:2", "finality:3":
			if want := int(r[len(r)-1] - '0'); weakest.Basis != basisFinality || weakest.Level < want {
				v.miss("require", "finality_level", "the caller asked for "+r)
				continue
			}
		case "authority":
			v.miss("require", "authority", "the caller asked who approved, and this program does not show it")
			continue
		}
		v.ok("require", r)
	}
	return nil
}

// outcomeOpen says whether something of checks 1 to 13 is not shown.
func (v *verifier) outcomeOpen() bool {
	for _, n := range v.unverified {
		if !afterOutcome(n) {
			return true
		}
	}
	return false
}

func afterOutcome(name string) bool {
	switch name {
	case "block_authentication", "finality_not_judged", "not_proven", "finality_level", "authority":
		return true
	}
	return false
}

// finish fills the answer in.
func (v *verifier) finish(end *failure) {
	a := v.a
	v.verdict(end)
	seen := map[string]bool{}
	missing := v.unverified
	if end != nil {
		missing = nil
		if end.unverifiable {
			missing = []string{end.name}
		}
	}
	for _, n := range missing {
		if !seen[n] {
			seen[n] = true
			a.missing = append(a.missing, n)
		}
	}
	sort.Strings(a.missing)
	if end == nil && !v.outcomeOpen() {
		v.fillOutcome()
	} else {
		a.Block = Basis{basisNone, 1}
	}
	if end != nil {
		a.Blocks, a.Finality = []BlockAnswer{}, []FinalityFact{}
	}
	v.fillSlots()
	switch a.ExitCode() {
	case ExitVerified:
		a.Detail = "Every check passed."
		for _, c := range a.Checks {
			if c.Verdict == Unverifiable { // the slots or the approvers: the outcome does not rest on them
				a.Detail = "The outcome is shown. Still open: " + c.Detail + "."
				break
			}
		}
	case ExitNotProven:
		a.Detail = "The outcome is shown. That anyone signed the transaction, or that Accumulate holds it, is not."
	case ExitSlotNotAsHeld:
		a.Detail = "The outcome is shown. A storage slot that you asked for has another value, or the file does not show it."
	}
	v.fillTrust(end)
	v.fillSummary()
}

func (v *verifier) verdict(end *failure) {
	a := v.a
	switch {
	case end != nil:
		a.Verdict, a.Reason, a.Detail = Refused, ptr(end.name), "The file is wrong: "+end.detail+"."
		if end.unverifiable {
			a.Verdict, a.Detail = Unverifiable, "This verifier does not take the file: "+end.detail+"."
		}
	case len(v.unverified) > 0:
		name := v.unverified[0]
		for _, n := range v.unverified {
			if n == "block_authentication" || n == "finality_not_judged" {
				name = n
				break
			}
		}
		a.Verdict, a.Reason = Unverifiable, ptr(name)
		for _, c := range a.Checks {
			if c.Reason != nil && *c.Reason == name {
				a.Detail = "Nothing is wrong, and something is not shown: " + c.Detail + "."
				break
			}
		}
	default:
		a.Verdict = Verified
	}
}

func (v *verifier) fillOutcome() {
	a, c := v.a, v.c
	a.ActionKey = &ActionKey{ChainID: c.chainID, Kernel: hexOf(c.kernel[:]), Kind: c.kind, LegIndex: c.legIndex,
		TxHash: hexOf(c.txHash[:])}
	a.FurtherApprovers = readFurther(v.in.approvers)
	o := &Outcome{Status: c.outcome, Block: BlockName{hexOf(v.d.hash[:]), dec(v.d.number), dec(v.d.time)},
		Leaf: hexOf(v.leaf[:]), Authorization: c.status}
	a.Effects = &Effects{Verdict: "not_executed", Which: []string{}}
	if v.executed() {
		o.Transaction = ptr(hexOf(v.ran.tx.hash[:]))
		a.Effects.Verdict = "no_effect_declared"
	} else {
		o.Reason = ptr(c.reason)
	}
	a.Outcome = o
	for _, b := range a.Blocks {
		if b.Basis == basisNone {
			return
		}
	}
	proven := v.proven()
	a.IntentProven = &proven
}

// checkSlots is ZKEV1.md 9.8.
func (v *verifier) checkSlots() error {
	for _, a := range v.f.additions {
		if a.kind == "slots" {
			v.slotAdd = a
		}
	}
	if v.slotAdd == nil {
		return nil
	}
	if err := v.slotAdd.nodes.open(); err != nil {
		return err
	}
	v.slots = newStateProof(v.d.stateRoot, v.slotAdd.nodes)
	for _, s := range v.slotAdd.accounts {
		for _, k := range s.slots {
			if _, err := v.slots.slot(s.account, k); err != nil {
				return err
			}
		}
	}
	if v.slotAdd.nodes.missed {
		v.a.Checks = append(v.a.Checks, Check{ID: "slots", Verdict: Unverifiable, Reason: ptr("slot_nodes_missing"),
			Detail: "a part of the proof of a storage slot is missing"})
		return nil
	}
	if v.slotAdd.nodes.unused() {
		return fail("node_unused", "a node of the storage slots is not needed")
	}
	v.ok("slots", "the storage slots are read in the state after the deciding block")
	return nil
}

func (v *verifier) fillSlots() {
	named := map[address]map[word]bool{}
	if v.slotAdd != nil && v.slots != nil {
		for _, s := range v.slotAdd.accounts {
			named[s.account] = map[word]bool{}
			for _, k := range s.slots {
				named[s.account][k] = true
			}
		}
	}
	for i, w := range v.wanted {
		e := v.o.ExpectedState[i]
		out := SlotAnswer{Account: strings.ToLower(e.Account), Slot: strings.ToLower(e.Slot), Value: strings.ToLower(e.Value),
			Result: slotNotShown}
		switch {
		case v.a.Verdict != Verified:
			out.Why = ptr("not_verified")
		case !named[w.account][w.slot]:
			out.Why = ptr("not_given")
		default:
			got, err := v.slots.slot(w.account, w.slot)
			switch {
			case err != nil || !got.known:
				out.Why = ptr("nodes_missing")
			case got.value == w.value:
				out.Result = slotMet
			default:
				out.Result, out.Found = slotNotMet, ptr(hexOf(got.value[:]))
			}
		}
		v.a.ExpectedState = append(v.a.ExpectedState, out)
	}
}
