package zkev

import (
	"math/big"
	"strconv"
	"strings"
)

// Limits of this verifier (ZKEV1.md 2.1). Above them the answer is unverifiable{too_large}.
const (
	maxFile           = 64 << 20
	maxNodes          = 8192
	maxSlots          = 1024
	maxAuthAccounts   = 256
	maxAuthHops       = 255
	maxAuthNodes      = 65536
	maxText           = 4096
	maxIndex          = 1 << 31
	formatCore        = "zkev/1"
	formatFile        = "zkev-file/1"
	formatAddition    = "zkev-add/1"
	formatSegment     = "zkev-seg/1"
	formatReleaseList = "certen-release-list/1"
)

type inclusion struct {
	header          string // hex, as in the file
	index, logIndex uint64
	nodes           *nodeSet
}

type step struct {
	wrapped            bool
	from, to           uint64
	programA, programB word
	proofA, proofB     *string // hex; nil when the file says null
	publicValues       string  // hex
	next               header  // of a wrapped step
}

// header is a header of Accumulate, as the light client keeps it.
type header struct {
	height         uint64
	hash, nextVals word
	seconds, nanos uint64
}

type path struct {
	rest     []*step
	segments []word
	to       uint64
}

func (p *path) size() int { return len(p.rest) + segmentSteps*len(p.segments) }

type change struct {
	add      bool
	verifier address
	codeHash word
}

type epochStep struct {
	blockHash   word
	blockNumber uint64
	changes     []change
	salt, tx    word

	before, after verifierSet // written by the replay
	removed       bool
}

type receiptEntry struct {
	hash  word
	right bool
}

type accReceipt struct {
	anchor  word
	entries []receiptEntry
}

type core struct {
	releaseID    string
	releaseSha   word
	chainID      string
	kernel       address
	kind         uint64
	legIndex     uint64
	time         uint64
	txHash       word
	transaction  string // hex
	creationHash word
	salt         word
	principalURL string
	controlURL   string
	launch       []address
	launchCode   []word
	status       string
	adapter      *address
	anchor       *address
	lightClient  *address
	proof        *inclusion
	batch        *inclusion // nil: the key is not there
	hasSteps     bool
	backfills    []path
	updates      path
	accReceipt   *accReceipt
	outcome      string
	reason       string // "" for null
	block        string // hex
	parent       *string
	event        *inclusion
	created      *inclusion
	epochs       []epochStep
	afterRun     *inclusion
	hash         word
	size         int
}

type laterProof struct {
	adapter address
	event   *inclusion
}

type epochEnds struct{ before, after []string }

type slotAccount struct {
	account address
	slots   []word
}

type addition struct {
	large error // it is above a limit of this verifier
	kind  string
	core  *word
	order string // place inside its kind, for comparison as text

	// finality
	block    word
	evidence string
	level    uint64
	// state and records: the header; control: the event
	header   string
	nodes    *nodeSet
	ends     *epochEnds
	afterRun *inclusion
	epochs   []epochStep
	legRun   *inclusion
	proofs   []laterProof
	event    *inclusion
	// hop
	from, to uint64
	steps    []*step
	// slots
	accounts []slotAccount
}

// reader takes the one canonical text of a shape apart, from left to right. The keys of an object stand in one order only,
// so a shape is a row of literals and values. After the first mismatch bad stays true.
type reader struct {
	scanner
	bad  bool
	sets []*nodeSet // every node set of the shape, for the checks of 2.1 and 2.2
}

func newReader(s string) *reader { return &reader{scanner: scanner{s: s}} }

func (r *reader) lit(l string) {
	if !r.bad && !r.literal(l) {
		r.bad = true
	}
}

func (r *reader) done() bool { return !r.bad && r.i == len(r.s) }

func (r *reader) peek(l string) bool {
	return !r.bad && strings.HasPrefix(r.s[r.i:], l)
}

func (r *reader) quoted() string {
	if r.bad {
		return ""
	}
	s, ok := r.str()
	if !ok {
		r.bad = true
	}
	return s
}

// bytes reads lowercase hex and gives the digits after 0x. n is the length in bytes, or below 0 for any.
func (r *reader) bytes(n int) string {
	s := r.quoted()
	if r.bad || len(s) < 2 || s[0] != '0' || s[1] != 'x' || len(s)%2 != 0 || (n >= 0 && len(s) != 2+2*n) {
		r.bad = true
		return ""
	}
	s = s[2:]
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			r.bad = true
			return ""
		}
	}
	return s
}

func (r *reader) word() word { return unhexWord(r.bytes(32)) }

func (r *reader) address() address { return unhexAddress(r.bytes(20)) }

// decimal reads a decimal string and gives its digits. digits is the most that the shape takes.
func (r *reader) decimal(digits int) string {
	s := r.quoted()
	if r.bad || s == "" || len(s) > digits || (s[0] == '0' && len(s) > 1) {
		r.bad = true
		return "0"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			r.bad = true
			return "0"
		}
	}
	return s
}

func (r *reader) uint64() uint64 {
	n, err := strconv.ParseUint(r.decimal(20), 10, 64)
	if err != nil {
		r.bad = true
	}
	return n
}

func (r *reader) chainID() string {
	s := r.decimal(78)
	if n, ok := new(big.Int).SetString(s, 10); !ok || n.BitLen() > 256 {
		r.bad = true
	}
	return s
}

// integer reads a JSON number.
func (r *reader) integer(least, most uint64) uint64 {
	if r.bad {
		return 0
	}
	start := r.i
	if !r.number() {
		r.bad = true
		return 0
	}
	n, err := strconv.ParseUint(r.s[start:r.i], 10, 64)
	if err != nil || n < least || n > most {
		r.bad = true
	}
	return n
}

func (r *reader) text() string {
	s := unescape(r.quoted())
	if len(s) > maxText {
		r.bad = true
	}
	return s
}

func (r *reader) boolean() bool {
	if r.peek("true") {
		r.lit("true")
		return true
	}
	r.lit("false")
	return false
}

func (r *reader) null() bool {
	if r.peek("null") {
		r.lit("null")
		return true
	}
	return false
}

func (r *reader) list(item func()) int {
	r.lit("[")
	if r.peek("]") {
		r.lit("]")
		return 0
	}
	for n := 1; !r.bad; n++ {
		item()
		if r.peek("]") {
			r.lit("]")
			return n
		}
		r.lit(",")
	}
	return 0
}

// nodes reads a node set. Only as many nodes as this verifier takes are kept; all are counted.
func (r *reader) nodes() *nodeSet {
	set := &nodeSet{}
	set.count = r.list(func() {
		n := r.bytes(-1)
		if len(set.hexes) < maxNodes {
			set.hexes = append(set.hexes, n)
		}
	})
	r.sets = append(r.sets, set)
	return set
}

func (r *reader) inclusion() *inclusion {
	in := &inclusion{}
	r.lit(`{"header":`)
	in.header = r.bytes(-1)
	r.lit(`,"index":`)
	in.index = r.integer(0, maxIndex)
	r.lit(`,"logIndex":`)
	in.logIndex = r.integer(0, maxIndex)
	r.lit(`,"nodes":`)
	in.nodes = r.nodes()
	r.lit(`}`)
	return in
}

func (r *reader) inclusionOrNull() *inclusion {
	if r.null() {
		return nil
	}
	return r.inclusion()
}

func (r *reader) bytesOrNull() *string {
	if r.null() {
		return nil
	}
	s := r.bytes(-1)
	return &s
}

func (r *reader) addressOrNull() *address {
	if r.null() {
		return nil
	}
	a := r.address()
	return &a
}

func (r *reader) step() *step {
	s := &step{}
	r.lit(`{"from":`)
	s.from = r.uint64()
	if r.peek(`,"headerHash":`) {
		s.wrapped = true
		r.lit(`,"headerHash":`)
		s.next.hash = r.word()
		r.lit(`,"kind":"wrapped","nanos":`)
		s.next.nanos = r.integer(0, 999999999)
		r.lit(`,"nextValidatorsHash":`)
		s.next.nextVals = r.word()
		r.lit(`,"seconds":`)
		s.next.seconds = r.uint64()
		r.lit(`,"to":`)
		s.to = r.uint64()
		s.next.height = s.to
	} else {
		r.lit(`,"kind":"direct","programA":`)
		s.programA = r.word()
		r.lit(`,"programB":`)
		s.programB = r.word()
		r.lit(`,"proofA":`)
		s.proofA = r.bytesOrNull()
		r.lit(`,"proofB":`)
		s.proofB = r.bytesOrNull()
		r.lit(`,"publicValues":`)
		s.publicValues = r.bytes(-1)
		r.lit(`,"to":`)
		s.to = r.uint64()
	}
	r.lit(`}`)
	return s
}

func (r *reader) steps() []*step {
	var out []*step
	r.list(func() { out = append(out, r.step()) })
	return out
}

func (r *reader) path() path {
	var p path
	r.lit(`{"rest":`)
	p.rest = r.steps()
	r.lit(`,"segments":`)
	r.list(func() { p.segments = append(p.segments, r.word()) })
	r.lit(`,"to":`)
	p.to = r.uint64()
	r.lit(`}`)
	return p
}

func (r *reader) epochs() []epochStep {
	var out []epochStep
	r.list(func() {
		var e epochStep
		r.lit(`{"blockHash":`)
		e.blockHash = r.word()
		r.lit(`,"blockNumber":`)
		e.blockNumber = r.uint64()
		r.lit(`,"changes":`)
		r.list(func() {
			var c change
			if r.peek(`{"add":`) {
				c.add = true
				r.lit(`{"add":`)
				c.verifier = r.address()
				r.lit(`,"codeHash":`)
				c.codeHash = r.word()
			} else {
				r.lit(`{"remove":`)
				c.verifier = r.address()
			}
			r.lit(`}`)
			e.changes = append(e.changes, c)
		})
		r.lit(`,"salt":`)
		e.salt = r.word()
		r.lit(`,"txHash":`)
		e.tx = r.word()
		r.lit(`}`)
		out = append(out, e)
	})
	return out
}

func (r *reader) oneOf(words ...string) string {
	s := r.quoted()
	for _, w := range words {
		if s == w {
			return s
		}
	}
	r.bad = true
	return ""
}

func (r *reader) core() *core {
	c := &core{}
	r.lit(`{"authorization":{"accumulateReceipt":`)
	if !r.null() {
		c.accReceipt = &accReceipt{}
		r.lit(`{"anchor":`)
		c.accReceipt.anchor = r.word()
		r.lit(`,"entries":`)
		r.list(func() {
			var e receiptEntry
			r.lit(`{"hash":`)
			e.hash = r.word()
			r.lit(`,"right":`)
			e.right = r.boolean()
			r.lit(`}`)
			c.accReceipt.entries = append(c.accReceipt.entries, e)
		})
		r.lit(`}`)
	}
	r.lit(`,"adapter":`)
	c.adapter = r.addressOrNull()
	r.lit(`,"anchor":`)
	c.anchor = r.addressOrNull()
	if r.peek(`,"batch":`) {
		r.lit(`,"batch":`)
		c.batch = r.inclusion()
	}
	r.lit(`,"event":`)
	c.proof = r.inclusionOrNull()
	r.lit(`,"lightClient":`)
	c.lightClient = r.addressOrNull()
	r.lit(`,"status":`)
	c.status = r.oneOf(statusProven, statusNotProven, statusNotInRelease)
	r.lit(`,"steps":`)
	if !r.null() {
		c.hasSteps = true
		r.lit(`{"backfills":`)
		r.list(func() { c.backfills = append(c.backfills, r.path()) })
		r.lit(`,"updates":`)
		c.updates = r.path()
		r.lit(`}`)
	}
	r.lit(`},"format":"` + formatCore + `","intent":{"transaction":`)
	c.transaction = r.bytes(-1)
	r.lit(`},"kernel":{"controlUrl":`)
	c.controlURL = r.text()
	r.lit(`,"creationHash":`)
	c.creationHash = r.word()
	r.lit(`,"launchCodeHashes":`)
	r.list(func() { c.launchCode = append(c.launchCode, r.word()) })
	r.lit(`,"launchVerifiers":`)
	r.list(func() { c.launch = append(c.launch, r.address()) })
	r.lit(`,"principalUrl":`)
	c.principalURL = r.text()
	r.lit(`,"salt":`)
	c.salt = r.word()
	r.lit(`},"leg":{"chainId":`)
	c.chainID = r.chainID()
	r.lit(`,"kernel":`)
	c.kernel = r.address()
	r.lit(`,"kind":`)
	c.kind = r.integer(1, 2)
	r.lit(`,"legIndex":`)
	c.legIndex = r.integer(0, 15)
	r.lit(`,"time":`)
	c.time = r.uint64()
	r.lit(`,"txHash":`)
	c.txHash = r.word()
	r.lit(`},"outcome":{"afterRun":`)
	c.afterRun = r.inclusionOrNull()
	r.lit(`,"block":`)
	c.block = r.bytes(-1)
	r.lit(`,"created":`)
	c.created = r.inclusionOrNull()
	r.lit(`,"epochs":`)
	c.epochs = r.epochs()
	r.lit(`,"event":`)
	c.event = r.inclusionOrNull()
	r.lit(`,"parent":`)
	c.parent = r.bytesOrNull()
	r.lit(`,"reason":`)
	if !r.null() {
		c.reason = r.oneOf(reasonEpoch, reasonAfterTx, reasonWindow)
	}
	r.lit(`,"status":`)
	c.outcome = r.oneOf(outcomeExecuted, outcomeNotExecuted)
	r.lit(`},"release":{"id":`)
	c.releaseID = r.text()
	r.lit(`,"sha256":`)
	c.releaseSha = r.word()
	r.lit(`}}`)
	return c
}

const (
	statusProven       = "proven_on_chain"
	statusNotProven    = "not_proven_on_chain"
	statusNotInRelease = "verifier_not_in_release"
	outcomeExecuted    = "executed"
	outcomeNotExecuted = "not_executed"
	reasonEpoch        = "epoch_moved"
	reasonAfterTx      = "after_tx_unused"
	reasonWindow       = "window_passed"
)

// width20 writes a number so that texts compare as the numbers do.
func width20(n uint64) string {
	s := dec(n)
	return strings.Repeat("0", 20-len(s)) + s
}

func (r *reader) coreHash(a *addition) {
	w := r.word()
	a.core = &w
}

// addition reads one of the known kinds.
func (r *reader) addition(kind string) (*addition, error) {
	a := &addition{kind: kind}
	const format = `,"format":"` + formatAddition + `"`
	switch kind {
	case "authority":
		a.large = r.authority(a)
	case "control":
		r.lit(`{"event":`)
		a.event = r.inclusion()
		r.lit(format + `,"kind":"control"}`)
		a.order = a.event.header + "/" + width20(a.event.index) + width20(a.event.logIndex)
	case "finality":
		r.lit(`{"block":`)
		a.block = r.word()
		r.lit(`,"core":`)
		r.coreHash(a)
		r.lit(`,"evidence":`)
		a.evidence = r.bytes(-1)
		r.lit(format + `,"kind":"finality","level":`)
		a.level = r.integer(0, 9)
		r.lit(`}`)
		a.order = string(a.block[:]) + width20(a.level)
	case "hop":
		r.lit(`{"format":"` + formatAddition + `","from":`)
		a.from = r.uint64()
		r.lit(`,"kind":"hop","steps":`)
		a.steps = r.steps()
		r.lit(`,"to":`)
		a.to = r.uint64()
		r.lit(`}`)
		a.order = width20(a.from) + width20(a.to)
	case "records":
		r.lit(`{"block":`)
		a.header = r.bytes(-1)
		r.lit(`,"core":`)
		r.coreHash(a)
		r.lit(format + `,"kind":"records","nodes":`)
		a.nodes = r.nodes()
		r.lit(`}`)
		a.order = a.header
	case "slots":
		slots := 0
		r.lit(`{"accounts":`)
		r.list(func() {
			var s slotAccount
			r.lit(`{"address":`)
			s.account = r.address()
			r.lit(`,"slots":`)
			slots += r.list(func() {
				w := r.word()
				if len(s.slots) <= maxSlots {
					s.slots = append(s.slots, w)
				}
			})
			r.lit(`}`)
			if len(a.accounts) <= maxSlots {
				a.accounts = append(a.accounts, s)
			}
		})
		r.lit(`,"core":`)
		r.coreHash(a)
		r.lit(format + `,"kind":"slots","nodes":`)
		a.nodes = r.nodes()
		r.lit(`}`)
		if slots > maxSlots {
			a.large = tooLarge("more than 1,024 storage slots are named")
		}
	case "state":
		r.lit(`{"block":`)
		a.header = r.bytes(-1)
		r.lit(`,"core":`)
		r.coreHash(a)
		r.lit(`,"epochEnds":`)
		if !r.null() {
			a.ends = &epochEnds{}
			headers := func(to *[]string) func() {
				return func() { *to = append(*to, r.bytes(-1)) }
			}
			r.lit(`{"after":`)
			r.list(headers(&a.ends.after))
			r.lit(`,"before":`)
			r.list(headers(&a.ends.before))
			r.lit(`}`)
		}
		r.lit(format + `,"kind":"state","later":{"afterRun":`)
		a.afterRun = r.inclusionOrNull()
		r.lit(`,"epochs":`)
		a.epochs = r.epochs()
		r.lit(`,"legRun":`)
		a.legRun = r.inclusionOrNull()
		r.lit(`,"proofs":`)
		r.list(func() {
			var p laterProof
			r.lit(`{"adapter":`)
			p.adapter = r.address()
			r.lit(`,"event":`)
			p.event = r.inclusion()
			r.lit(`}`)
			a.proofs = append(a.proofs, p)
		})
		r.lit(`},"nodes":`)
		a.nodes = r.nodes()
		r.lit(`}`)
		a.order = a.header
	}
	if !r.done() {
		return nil, fail("format", "an addition of the kind "+kind+" has another shape")
	}
	return a, nil
}

// authority reads the shape of an addition that this program does not judge (BRIEF.md), and its limits.
func (r *reader) authority(a *addition) error {
	accounts, nodes, hops := 0, 0, 0
	r.lit(`{"accounts":`)
	accounts = r.list(func() {
		r.lit(`{"chains":`)
		r.list(func() {
			r.lit(`{"name":`)
			r.text()
			r.lit(`,"nodes":`)
			nodes += r.list(func() {
				switch {
				case r.peek(`{"hash":`):
					r.lit(`{"hash":`)
					r.word()
					r.lit(`,"height":`)
					r.integer(0, maxIndex)
				case r.peek(`{"data":`):
					r.lit(`{"data":`)
					r.bytes(-1)
				default:
					r.lit(`{"body":`)
					r.bytes(-1)
					r.lit(`,"header":`)
					r.bytes(-1)
					r.lit(`,"signature":`)
					r.bytesOrNull()
				}
				r.lit(`}`)
			})
			r.lit(`}`)
		})
		r.lit(`,"e1":`)
		r.word()
		r.lit(`,"e3":`)
		r.word()
		r.lit(`,"path":`)
		hops = max(hops, r.list(func() {
			r.lit(`{"hash":`)
			r.word()
			r.lit(`,"right":`)
			r.boolean()
			r.lit(`}`)
		}))
		r.lit(`,"root":`)
		r.integer(0, maxIndex)
		r.lit(`,"state":`)
		r.bytes(-1)
		r.lit(`}`)
	})
	r.lit(`,"core":`)
	r.coreHash(a)
	r.lit(`,"format":"` + formatAddition + `","header":{"appHash":`)
	r.word()
	r.lit(`,"aunts":`)
	r.list(func() { r.word() })
	r.lit(`,"height":`)
	r.uint64()
	r.lit(`,"steps":`)
	r.steps()
	r.lit(`},"kind":"authority","roots":`)
	r.list(func() {
		r.lit(`{"account":`)
		r.integer(0, maxIndex)
		r.lit(`,"chain":`)
		r.text()
		r.lit(`,"hash":`)
		r.word()
		r.lit(`}`)
	})
	r.lit(`}`)
	if accounts > maxAuthAccounts || hops > maxAuthHops || nodes > maxAuthNodes {
		return tooLarge("the addition authority is above the limits of this verifier")
	}
	return nil
}

func knownKind(kind string) bool {
	switch kind {
	case "authority", "control", "finality", "hop", "records", "slots", "state":
		return true
	}
	return false
}

type segmentFile struct {
	name word
	hex  string // the digits, a window into the text of the file
}

type file struct {
	core      *core
	additions []*addition
	segments  []segmentFile
}

// checkSets looks at the size of every set. The order inside a set is judged when it is opened (ZKEV1.md 8).
func checkSets(sets []*nodeSet) error {
	for _, s := range sets {
		if s.count > maxNodes {
			return tooLarge("a set has " + strconv.Itoa(s.count) + " nodes")
		}
	}
	return nil
}

// readFile does step 1 of ZKEV1.md 8. f.core is there as soon as a core of the right shape was found.
func readFile(data []byte, f *file) error {
	if len(data) > maxFile {
		return tooLarge("the file is larger than 64 MiB")
	}
	s := string(data)
	if !canonical(s) {
		return fail("format", "the file is not JSON in its canonical bytes")
	}
	if s[0] != '{' {
		return fail("format", "the file is not an object")
	}
	top, ok := fields(s)
	if !ok {
		return fail("format", "the file is not an object")
	}
	coreText, inFile := s, top["format"] == `"`+formatFile+`"`
	if inFile {
		if len(top) != 4 || top["additions"] == "" || top["core"] == "" || top["segments"] == "" {
			return fail("format", "a "+formatFile+" has the keys additions, core, format and segments")
		}
		if top["additions"][0] != '[' {
			return fail("format", "additions is not a list")
		}
		if err := readSegments(top["segments"], f); err != nil {
			return err
		}
		coreText = top["core"]
	}
	r := newReader(coreText)
	c := r.core()
	if !r.done() {
		return fail("format", "the core has another shape")
	}
	c.size = len(coreText)
	c.hash = sha([]byte(coreText))
	if err := checkSets(r.sets); err != nil {
		return err
	}
	f.core = c
	if !inFile {
		return nil
	}
	return readAdditions(top["additions"], f)
}

func readSegments(segments string, f *file) error {
	// Two rounds: the first one judges and counts, so that the second one takes the memory once.
	each := func(see func(segmentFile)) (rise, form bool) {
		seg, last, first := newReader(segments), word{}, true
		rise = true
		seg.list(func() {
			s := segmentFile{hex: seg.bytes(-1)}
			if seg.bad {
				return
			}
			if s.name = sha(unhex(s.hex)); !first && !less(last, s.name) {
				rise, seg.bad = false, true // what comes behind is not read
				return
			}
			last, first = s.name, false
			see(s)
		})
		return rise, seg.done()
	}
	count := 0
	rise, form := each(func(segmentFile) { count++ })
	if !rise {
		return fail("format", "the segments do not rise by their hash, or one is there twice")
	}
	if !form {
		return fail("format", "segments is not a list of hex")
	}
	f.segments = make([]segmentFile, 0, count)
	each(func(s segmentFile) { f.segments = append(f.segments, s) })
	return nil
}

// belongsTo says whether an addition can stand beside this core.
func (a *addition) belongsTo(c *core) error {
	ran := c.outcome == outcomeExecuted
	switch {
	case a.core != nil && *a.core != c.hash:
		return fail("addition_core", "an addition of the kind "+a.kind+" names another core")
	case a.kind == "state" && ran:
		return fail("addition_core", "a state for a leg that ran")
	case a.kind == "authority" && c.status != statusProven:
		return fail("addition_core", "the approvers of a leg that is not proven")
	case a.kind == "slots" && !ran:
		return fail("addition_core", "storage slots of a leg that did not run")
	}
	return nil
}

// readAdditions is step 2 of ZKEV1.md 8: all rules for one addition, then the next.
func readAdditions(additions string, f *file) error {
	list := newReader(additions)
	var problem error
	var lastKind, lastOrder string
	first := true
	list.list(func() {
		start := list.i
		if !list.value(0) || problem != nil {
			list.bad = true
			return
		}
		text := additions[start:list.i]
		keys, ok := map[string]string(nil), false
		if text[0] == '{' {
			keys, ok = fields(text)
		}
		kind := keys["kind"]
		if !ok || len(kind) < 2 || kind[0] != '"' {
			problem = fail("format", "an addition is not an object with a kind")
			return
		}
		kind = unescape(kind[1 : len(kind)-1])
		if !knownKind(kind) {
			problem = fail("addition_unknown", "this version knows no addition of the kind "+strconv.Quote(kind))
			return
		}
		r := newReader(text)
		a, err := r.addition(kind)
		for _, check := range []func() error{func() error { return checkSets(r.sets) }, func() error { return a.large }, a.slotOrder,
			func() error { return a.belongsTo(f.core) }} {
			if err == nil {
				err = check()
			}
		}
		if err != nil {
			problem = err
			return
		}
		order := a.order
		f.additions = append(f.additions, a)
		if !first {
			if kind < lastKind {
				problem = fail("format", "the additions do not rise by their kind")
				return
			}
			if kind == lastKind && kind != "authority" && order <= lastOrder {
				problem = fail("format", "the additions of the kind "+kind+" do not rise, or one is there twice")
				return
			}
		}
		first, lastKind, lastOrder = false, kind, order
	})
	if problem != nil {
		return problem
	}
	if !list.done() {
		return fail("format", "the additions have another shape")
	}
	return nil
}

// slotOrder is the rule for the lists of an addition slots (ZKEV1.md 9.8).
func (a *addition) slotOrder() error {
	if a.kind != "slots" {
		return nil
	}
	if len(a.accounts) == 0 {
		return fail("format", "the addition slots names no account")
	}
	for i, s := range a.accounts {
		if i > 0 && string(a.accounts[i-1].account[:]) >= string(s.account[:]) {
			return fail("format", "the accounts of the addition slots do not rise")
		}
		if len(s.slots) == 0 {
			return fail("format", "an account of the addition slots has no slot")
		}
		for j := 1; j < len(s.slots); j++ {
			if !less(s.slots[j-1], s.slots[j]) {
				return fail("format", "the slots of an account do not rise")
			}
		}
	}
	return nil
}

// readSegment reads a zkev-seg/1. ok is false when it is not canonical or is of another chain or light client.
func readSegment(data, chainID string, lightClient address) (steps []*step, ok bool) {
	if !canonical(data) {
		return nil, false
	}
	r := newReader(data)
	r.lit(`{"chainId":`)
	chain := r.chainID()
	r.lit(`,"format":"` + formatSegment + `","lightClient":`)
	client := r.address()
	r.lit(`,"steps":`)
	steps = r.steps()
	r.lit(`}`)
	return steps, r.done() && chain == chainID && client == lightClient
}
