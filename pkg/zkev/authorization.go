package zkev

import (
	"bytes"
	"sort"
	"strconv"
)

// Authorisation (ZKEV1.md 6): the deployment, the event of the proof, the statement, the headers, the records.

func authorizationForm(why string) error { return fail("authorization_form", why) }

func authorizationStatus(why string) error { return fail("authorization_status", why) }

// checkAuthorization is step 8.
func (v *verifier) checkAuthorization() error {
	c := v.c
	if v.proven() {
		if c.adapter == nil || c.anchor == nil || c.lightClient == nil || c.proof == nil || !c.hasSteps {
			return authorizationForm("a proven leg needs adapter, anchor, light client, event and steps")
		}
		if c.accReceipt != nil {
			return authorizationForm("a proven leg has no receipt of Accumulate")
		}
		if err := v.findRow(); err != nil {
			return err
		}
	} else {
		if c.adapter != nil || c.anchor != nil || c.lightClient != nil || c.proof != nil || c.hasSteps || c.batch != nil {
			return authorizationForm("a leg that is not proven has no adapter, anchor, light client, event, batch and steps")
		}
		if c.accReceipt == nil {
			return authorizationForm("a leg that is not proven needs a receipt of Accumulate")
		}
	}
	if v.executed() {
		if err := v.statusOfRun(); err != nil {
			return err
		}
	} else if err := v.statusOfSet(); err != nil {
		return err
	}
	v.ok("authorization", c.status)
	return nil
}

// findRow finds the one deployment that holds all three addresses.
func (v *verifier) findRow() error {
	rows := v.rows
	for _, part := range []struct {
		name string
		want address
		of   func(*deployment) address
	}{
		{"adapter", *v.c.adapter, func(d *deployment) address { return d.adapter }},
		{"anchor", *v.c.anchor, func(d *deployment) address { return d.anchor }},
		{"light_client", *v.c.lightClient, func(d *deployment) address { return d.lightClient }},
	} {
		var fit []*deployment
		for _, d := range rows {
			if part.of(d) == part.want {
				fit = append(fit, d)
			}
		}
		if rows = fit; len(rows) == 0 {
			return fail(part.name+"_not_in_release", "the release does not hold "+hexOf(part.want[:])+" in this place")
		}
	}
	v.row = rows[0]
	return nil
}

func (v *verifier) statusOfRun() error {
	through := lowAddress(v.ran.log.topics[2])
	listed := false
	for _, d := range v.rows {
		listed = listed || d.adapter == through
	}
	switch {
	case !v.proven():
		if listed || v.c.status != statusNotInRelease {
			return authorizationStatus("the leg ran through " + hexOf(through[:]) + ", which says another status")
		}
	case !listed:
		return authorizationStatus("the leg ran through " + hexOf(through[:]) + ", which the release does not hold")
	case through != *v.c.adapter:
		return fail("canonical_choice", "the leg ran through another adapter of the release")
	}
	return nil
}

// ours gives the rows of the release whose adapter is in a set with the right code, and whether they are the whole set.
func (v *verifier) ours(set verifierSet) (rows []*deployment, all bool) {
	matched := verifierSet{}
	for _, d := range v.rows {
		for i, p := range set {
			if !p.free() && p.verifier == d.adapter && p.codeHash == d.adapterCode {
				rows = append(rows, d)
				matched[i] = p
			}
		}
	}
	return rows, matched == set
}

func (v *verifier) statusOfSet() error {
	set := v.history.set
	if v.history.had {
		set = v.history.legSet
	}
	ours, all := v.ours(set)
	for _, s := range v.states {
		if err := v.checkRecords(s, ours); err != nil {
			return err
		}
		_, own := v.ours(s.shown)
		s.foreign = !own
	}
	switch v.c.status {
	case statusProven:
		for _, d := range ours {
			if d == v.row {
				return nil
			}
		}
		return authorizationStatus("the kernel did not hold the adapter in the epoch of the leg")
	case statusNotProven:
		if !all {
			return authorizationStatus("the kernel held a verifier that is not in the release")
		}
	default:
		if all {
			return authorizationStatus("every verifier of the kernel is in the release")
		}
	}
	return nil
}

func earlierRow() error {
	return fail("canonical_choice", "an earlier row of the release has the same anchor")
}

func recordSlot(tx word, part uint64) word {
	zero := word{}
	return addTo(keccak(tx[:], zero[:]), part)
}

// checkRecords is check 5 of 9.2: no anchor before the one that the core names held a record at D.
func (v *verifier) checkRecords(s *stateView, ours []*deployment) error {
	next := 0
	done := map[address]bool{}
	for _, d := range ours {
		if d == v.row {
			break
		}
		packed, err := v.read(s, "anchor_state", d.anchor, recordSlot(v.c.txHash, 3), "the record of an anchor")
		if err != nil {
			return err
		}
		named := next < len(s.add.proofs) && s.add.proofs[next].adapter == d.adapter
		if !packed.known { // nothing is judged of this row; an element for it is passed over
			if named {
				next++
				s.proofs = append(s.proofs, nil)
			}
			continue
		}
		if packed.value[7] != 1 {
			continue
		}
		sameAnchor := v.row != nil && d.anchor == v.row.anchor
		if d.version == 5 {
			if sameAnchor {
				return earlierRow()
			}
			if done[d.anchor] {
				continue
			}
			done[d.anchor] = true
		}
		if !named {
			return fail("proof_event_missing", "anchor "+hexOf(d.anchor[:])+" holds a record, and its first event is not shown")
		}
		e, err := s.add.proofs[next].event.openIn(s.heads.proofs[next])
		if err != nil {
			return err
		}
		ev := e.proofEvent(d, v.c.txHash)
		if ev == nil {
			return stateEvents("the event shown for " + hexOf(d.anchor[:]) + " is not a proof of this transaction there")
		}
		if err := e.sameChain(v.chain); err != nil {
			return err
		}
		if !ev.first {
			return stateEvents("the event shown for " + hexOf(d.anchor[:]) + " is not the first proof of this transaction there")
		}
		if sameAnchor {
			return earlierRow()
		}
		s.proofs = append(s.proofs, e)
		next++
	}
	if next < len(s.add.proofs) && !s.missed {
		return stateEvents("a later proof is shown that no record asks for")
	}
	return nil
}

// proofEvent is what an anchor logs for a proof, by the numbers of the words of the statement.
type proofEvent struct {
	words [19]word
	first bool
	batch *inBatch // the payment was proven in a batch
}

// proofEvent reads the two logs of a proof at the place of the event. It gives nil when they are something else.
func (e *included) proofEvent(d *deployment, tx word) *proofEvent {
	l := e.log
	if !l.is(d.anchor, topicIntentProven, 2, 5) || len(l.data) != 5*32 || l.topics[1] != tx {
		return nil
	}
	out := &proofEvent{first: true}
	out.words[8], out.words[7] = tx, l.topics[2]
	for i, at := range []int{9, 3, 10, 12, 11} {
		out.words[at] = l.word(i)
	}
	next := e.logAt(e.logIndex + 1)
	if d.version == 5 {
		if !next.is(d.anchor, topicIntentLedgerHeader, 1, 3) || len(next.data) != 3*32 || next.topics[1] != tx {
			return nil
		}
		out.words[16], out.words[15] = next.word(0), next.word(1)
		first := next.word(2)
		if first != wordOf(1) && !isZero(first) {
			return nil
		}
		out.first = !isZero(first)
		out.batch = e.inBatch(d.anchor, tx)
		return out
	}
	if !next.is(d.anchor, topicIntentLedgerHeaders, 1, 4) || len(next.data) != 4*32 || next.topics[1] != tx {
		return nil
	}
	for i, at := range []int{16, 15, 18, 17} {
		out.words[at] = next.word(i)
	}
	return out
}

// statement is what the proof of the intent says.
type statement struct {
	words  [19]word
	event  *proofEvent
	call   *proofCall // nil: wrapped, or of a batch
	batch  *batchPart // nil: not of a batch
	behind bool       // version 5: an earlier proof is behind the flags or rules of the record
}

// wrapped says whether something of the proof is out of reach, so that only the code of the anchor vouches for it.
func (s *statement) wrapped() bool {
	if s.batch != nil {
		return s.batch.leaf == nil || !s.batch.proven
	}
	return s.call == nil
}

func provenLog(why string) error { return fail("intent_proven_log", why) }

const (
	flagResults = 1 // bit 0
	flagUnread  = 32
	flagsRan    = 12 // bits 2 and 3
)

// checkProofEvent is step 9.
func (v *verifier) checkProofEvent() error {
	if !v.proven() {
		if !v.c.accReceipt.leads(v.c.txHash) {
			return fail("accumulate_receipt", "the receipt of Accumulate does not lead to its anchor")
		}
		return nil
	}
	if err := v.openRecords(); err != nil {
		return err
	}
	e, err := v.c.proof.open()
	if err != nil {
		return err
	}
	ev := e.proofEvent(v.row, v.c.txHash)
	if ev == nil {
		return provenLog("the logs are not those of the first proof of this transaction on this anchor")
	}
	if err := e.sameChain(v.chain); err != nil {
		return err
	}
	v.proof = e
	if v.executed() {
		if !e.before(v.ran) {
			return provenLog("the proof does not come before the run")
		}
	} else if !v.byD(e.block) {
		return provenLog("the proof came after the deciding block")
	}
	if !ev.first && !v.executed() {
		return provenLog("the event is not the first of this transaction on this anchor")
	}
	if (ev.batch != nil) != (v.c.batch != nil) {
		return authorizationForm("the key batch is there exactly when the payment was proven in a batch")
	}
	v.stmt = &statement{event: ev, words: ev.words}
	if ev.batch != nil {
		return v.checkBatch()
	}
	if call := v.directProof(e.tx); call != nil {
		return v.directWords(call)
	}
	return nil
}

func (e *included) before(run *included) bool {
	if e.block.hash != run.block.hash {
		return e.block.number < run.block.number
	}
	return e.index < run.index || (e.index == run.index && e.logIndex < run.logIndex)
}

func (d *deployment) statementWords() int {
	if d.version == 5 {
		return 17
	}
	return 19
}

func (v *verifier) directProof(tx *transaction) *proofCall {
	if !tx.known || !bytes.Equal(tx.to, v.row.anchor[:]) {
		return nil
	}
	call := parseProofCall(tx.input, v.row.version)
	if call == nil || len(call.publicValues) != 32*v.row.statementWords() || len(call.proofA) != lengthProofA ||
		len(call.proofB) != lengthProofB {
		return nil
	}
	return call
}

// directWords takes the words from the call, and compares them with the event.
func (v *verifier) directWords(call *proofCall) error {
	s := v.stmt
	s.call = call
	s.words = [19]word{}
	for i := 0; i < v.row.statementWords(); i++ {
		s.words[i] = word(call.publicValues[32*i : 32*i+32])
	}
	same := []int{7, 9, 3, 10, 16, 15}
	if v.row.version == 4 {
		same = append(same, 12, 11, 18, 17)
	}
	for _, i := range same {
		if s.words[i] != s.event.words[i] {
			return provenLog("the event and the public values differ in word " + dec(uint64(i)))
		}
	}
	if v.row.version == 5 {
		if !recordAfter(s.words[11], s.words[12], s.event) {
			return provenLog("the flags or rules of the event cannot come from this proof")
		}
		s.behind = s.words[11] != s.event.words[11] || s.words[12] != s.event.words[12]
	}
	return nil
}

// recordAfter says whether some record before it, or none, and a proof with these rules and flags give the record of the
// event (ZKEV1.md 6.1a).
func recordAfter(rules, flags word, ev *proofEvent) bool {
	sameRules := rules == ev.words[11]
	if ev.first {
		return sameRules && flags == ev.words[12]
	}
	p, r := flags[31], ev.words[12][31]
	flags[31] = p&^(flagResults|flagUnread) | r&(flagResults|flagUnread)
	if flags != ev.words[12] {
		return false // a proof changes these two flags at most
	}
	if p&flagResults != 0 && r&flagResults == 0 {
		return false // a proof with the results leaves them in the record
	}
	if r&flagUnread != 0 && p&flagUnread == 0 {
		return false // a proof without unread fields takes the bit away
	}
	if !sameRules && (p&flagUnread == 0 || r&flagUnread != 0) {
		return false // the rules of the record stay only when it has no unread fields and the proof has
	}
	// A proof that changes nothing gives no event: it brought the results, or it took the bit of unread fields away.
	return p&flagResults != 0 || p&flagUnread == 0
}

// recordLater says whether a record with these rules and flags can become the other one by more proofs, or by none.
func recordLater(rules word, flags uint64, laterRules word, laterFlags uint64) bool {
	changed := flags ^ laterFlags
	if changed&^(flagResults|flagUnread) != 0 {
		return false
	}
	if changed&flags&flagResults != 0 || changed&laterFlags&flagUnread != 0 {
		return false // the results stay, and unread fields do not come back
	}
	return rules == laterRules || changed&flagUnread != 0
}

var statementIDs = [6]word{1: sha([]byte("ZKLC/P_intent/v1")), 2: sha([]byte("ZKLC/P_intent/v2")),
	3: sha([]byte("ZKLC/P_intent/v3")), 4: sha([]byte("ZKLC/P_intent/v4")), 5: sha([]byte("ZKLC/P_intent/v5"))}

// checkStatement is step 10.
func (v *verifier) checkStatement() error {
	if !v.proven() {
		return nil
	}
	s := v.stmt
	if s.call != nil {
		if err := v.fixedWords(); err != nil {
			return err
		}
	}
	if err := v.freeWords(); err != nil {
		return err
	}
	if v.row.version == 5 && v.executed() {
		if err := v.taken(); err != nil {
			return err
		}
	}
	if s.batch != nil {
		v.ok("statement", "the payment of the batch is about this leg, this chain and this anchor")
		return nil
	}
	about := "the statement is about this leg, this chain and this anchor"
	if s.call == nil {
		v.ok("statement", about+". The proof call is wrapped: the anchor checked the proof, and this program did not")
		return nil
	}
	v.ok("statement", about)
	pair := proofPair{publicValues: s.call.publicValues, programA: v.row.intentA, programB: v.row.intentB,
		proofA: s.call.proofA, proofB: s.call.proofB}
	if err := v.prove(&pair); err != nil {
		return err
	}
	v.ok("groth16", "both proofs of the intent hold")
	return nil
}

func (v *verifier) prove(p *proofPair) error {
	if v.o != nil && v.o.prove != nil {
		return v.o.prove(p)
	}
	return p.verify()
}

// fixedWords are 0, 1, 2: in a wrapped call the code and the row of the anchor fix them.
func (v *verifier) fixedWords() error {
	w, version := &v.stmt.words, v.row.version
	if w[0] != statementIDs[version] {
		for old := uint64(1); old < version; old++ {
			if w[0] == statementIDs[old] {
				return fail("statement_version", "the statement is of version "+dec(old))
			}
		}
		return fail("statement_id", "word 0 is not the id of a statement about an intent")
	}
	if w[1] != wordOf(version) {
		return fail("guest_version", "word 1 is another version")
	}
	if w[2] != v.row.chainIDHash {
		return fail("chain_id_hash", "the statement is for another partition")
	}
	return nil
}

func wide(w word) bool { _, ok := low64(w); return !ok }

// freeWords are the others, in their order. Words 5, 6, 13 and 14 are judged only where the public values are shown.
func (v *verifier) freeWords() error {
	w, five, direct := &v.stmt.words, v.row.version == 5, v.stmt.call != nil
	height, ok := low64(w[3])
	least := uint64(1)
	if v.executed() {
		least = max(1, v.row.minHeight)
	}
	if !ok || height < least {
		return fail("header_height", "word 3 is too wide or below the lowest height")
	}
	if direct {
		if err := v.targetWords(); err != nil {
			return err
		}
	}
	source := v.sourceURL()
	if w[7] != sha([]byte(source)) {
		return fail("statement_account", "word 7 is another account")
	}
	if w[8] != v.c.txHash {
		return fail("statement_tx", "word 8 is another transaction")
	}
	if w[9] != v.in.entryHash {
		return fail("leaf_mismatch", "word 9 is not the hash of the items")
	}
	if wide(w[10]) {
		return fail("statement_range", "word 10 is too wide")
	}
	if !v.rulesAllowed(w[11]) {
		return fail("executor_version", "word 11 names rules of Accumulate that are not allowed")
	}
	known, required := uint64(29), v.row.requiredFlags
	if five {
		known = 45
	}
	if v.stmt.batch != nil {
		known |= flagMoreNames
	}
	if v.executed() {
		required |= flagsRan
	}
	flags, ok := low64(w[12])
	if !ok || flags&^known != 0 {
		return fail("flags_unknown", "word 12 has a flag that is not defined")
	}
	if flags&required != required {
		return fail("flags_required", "word 12 lacks a flag")
	}
	if direct && !isZero(w[13]) {
		return fail("statement_range", "word 13 is not zero")
	}
	if (direct || (v.stmt.batch != nil && v.stmt.batch.leaf != nil)) && w[14] != v.account {
		return fail("statement_account", "word 14 is another account")
	}
	if wide(w[16]) || (!five && wide(w[18])) {
		return fail("header_height", "the height of a ledger header is too wide")
	}
	return nil
}

// targetWords are 5 and 6.
func (v *verifier) targetWords() error {
	w := &v.stmt.words
	if v.row.version == 5 {
		if !v.chainsHold(v.stmt.call.chains, w[5]) {
			return fail("statement_chain", "the chains of the call are not 1 to 32 rising ones with this one, or word 5 is not their hash")
		}
	} else if w[5] != v.chain {
		return fail("statement_chain", "the statement is for another target chain")
	}
	if w[6] != wordOfAddress(v.row.anchor) {
		return fail("statement_anchor", "the statement is for another anchor")
	}
	return nil
}

// chainsHold judges a list of chains against the word that has its hash.
func (v *verifier) chainsHold(chains []word, hash word) bool {
	if len(chains) < 1 || len(chains) > 32 {
		return false
	}
	encoded := append(wordBytes(32), wordBytes(uint64(len(chains)))...)
	there := false
	for i, c := range chains {
		if i > 0 && !less(chains[i-1], c) {
			return false
		}
		there = there || c == v.chain
		encoded = append(encoded, c[:]...)
	}
	return there && sha(encoded) == hash
}

func pairOf(w word) (rulePair, bool) {
	n, ok := low64(w)
	return rulePair{version: n & 0xffff, level: n >> 16}, ok && n < 1<<32
}

func (v *verifier) rulesAllowed(w word) bool {
	if v.row.version == 5 {
		pair, ok := pairOf(w)
		return ok && (isZero(w) || !pair.below(v.row.rules[0]))
	}
	n, ok := low64(w)
	for _, e := range v.row.executors {
		if ok && n == e {
			return true
		}
	}
	return false
}

// record gives the rules and flags of the anchor's record after the event.
func (v *verifier) record() (listed, unread, results bool) {
	pair, ok := pairOf(v.stmt.event.words[11])
	flags, _ := low64(v.stmt.event.words[12])
	return ok && v.row.lists(pair), flags&flagUnread != 0, flags&flagResults != 0
}

// normal is ZKEV1.md 6.5a. Version 4 has no other records.
func (v *verifier) normal() bool {
	if v.row == nil || v.row.version != 5 || v.stmt == nil {
		return true
	}
	listed, unread, results := v.record()
	return listed && !unread && results
}

// taken: the adapter through which the leg ran takes this record.
func (v *verifier) taken() error {
	listed, unread, results := v.record()
	if v.row.role == roleControl {
		if v.normal() || v.c.kind != 2 {
			return fail("adapter_role", "this adapter takes only CONTROLs whose record is not normal")
		}
		return nil
	}
	if !listed {
		return fail("executor_version", "the adapter takes no record under these rules of Accumulate")
	}
	if unread {
		return fail("unknown_fields", "the ledger held fields that no proof read")
	}
	if !results {
		return fail("flags_required", "the record has no results of the block")
	}
	return nil
}

// recordFiles are the additions of the kind records.
type recordFiles struct {
	files  []*recordFile
	client address
	code   word
}

type recordFile struct {
	add   *addition
	block *block
	proof *stateProof
	shown bool
}

func clientSlot(height, part uint64) word {
	h, three := wordOf(height), wordOf(3)
	return addTo(keccak(h[:], three[:]), part)
}

// readHeader reads the light client's record of a height. known is false when a node is missing.
func readHeader(p *stateProof, client address, height uint64) (h header, known bool, err error) {
	h.height = height
	known = true
	var slots [3]word
	for i := range slots {
		r, err := p.slot(client, clientSlot(height, uint64(i)))
		if err != nil {
			return h, false, err
		}
		known = known && r.known
		if slots[i] = r.value; i == 0 && r.known && isZero(r.value) {
			return header{height: height}, true, nil // there is none
		}
	}
	h.hash, h.nextVals = slots[0], slots[1]
	h.seconds, h.nanos = packedTime(slots[2])
	return h, known, nil
}

func packedTime(w word) (seconds, nanos uint64) {
	for _, b := range w[20:24] {
		nanos = nanos<<8 | uint64(b)
	}
	return lastEight(w), nanos
}

func lastEight(w word) (n uint64) {
	for _, b := range w[24:] {
		n = n<<8 | uint64(b)
	}
	return n
}

// at gives what each file that shows this height says of it.
func (r *recordFiles) at(height uint64) ([]seenHeader, error) {
	var out []seenHeader
	for _, f := range r.files {
		var seen seenHeader
		whole, err := f.proof.try(func() (bool, error) {
			acc, err := f.proof.account(r.client)
			if err != nil || acc == nil {
				return false, err
			}
			var known bool
			seen.header, known, err = readHeader(f.proof, r.client, height)
			seen.otherCode = acc.code != r.code
			return known, err
		})
		if err != nil {
			return nil, err
		}
		if whole {
			f.shown = true
			out = append(out, seen)
		}
	}
	return out, nil
}

// needed: each file shows a header of a wrapped step, and each of its nodes was used.
func (r *recordFiles) needed() error {
	for _, f := range r.files {
		if !f.shown {
			return notNeeded("a records file shows no header of a wrapped step")
		}
		if f.add.nodes.unused() {
			return fail("node_unused", "a node of a records file is not needed")
		}
	}
	return nil
}

// openRecords counts what the steps ask for, and reads the headers and the nodes of the records files (ZKEV1.md 8).
func (v *verifier) openRecords() error {
	steps, records := v.c.updates.size(), 0
	for i := range v.c.backfills {
		steps += v.c.backfills[i].size()
	}
	for _, a := range v.f.additions {
		switch a.kind {
		case "hop":
			steps += len(a.steps)
		case "records":
			records++
		}
	}
	if steps > maxSteps {
		return tooLarge("the paths and the hops have " + strconv.Itoa(steps) + " steps")
	}
	if records > maxRecords {
		return tooLarge("the file has " + strconv.Itoa(records) + " records files")
	}
	v.records = &recordFiles{client: v.row.lightClient, code: v.row.lightClientCode}
	for _, a := range v.f.additions {
		if a.kind != "records" {
			continue
		}
		b, err := parseHeader(a.header)
		if err != nil {
			return err
		}
		if err := a.nodes.open(); err != nil {
			return err
		}
		v.records.files = append(v.records.files, &recordFile{add: a, block: b, proof: newStateProof(b.stateRoot, a.nodes)})
	}
	return nil
}

// checkHeaders is step 11 (ZKEV1.md 6.4).
func (v *verifier) checkHeaders() error {
	if !v.proven() {
		for _, a := range v.f.additions {
			if a.kind == "hop" || a.kind == "records" {
				return notNeeded("an addition of the kind " + a.kind + ", and the leg has no steps")
			}
		}
		if len(v.f.segments) > 0 {
			return notNeeded("a segment, and the leg has no steps")
		}
		return nil
	}
	w := newStepWalk(v.row.stepRow())
	w.miss = func(name, detail string) { v.miss("headers", name, detail) }
	w.records = v.records
	for _, a := range v.f.additions {
		if a.kind == "hop" {
			w.addHop(a.from, a.to, a.steps)
		}
	}
	files := map[word]string{}
	for _, s := range v.o.Segments {
		name := sha(s.Data)
		if s.Name != nil {
			name = *s.Name
		}
		files[name] = string(s.Data)
	}
	w.segment = func(name word) (string, bool) {
		inside := v.f.segments // they rise by their hash
		if i := sort.Search(len(inside), func(i int) bool { return !less(inside[i].name, name) }); i < len(inside) && inside[i].name == name {
			return string(unhex(inside[i].hex)), true
		}
		d, ok := files[name]
		return d, ok
	}

	words := &v.stmt.words
	named := func(height, hash int, known bool) {
		n := namedHeader{height: lastEight(words[height])}
		if known {
			n.hash = &words[hash]
		}
		v.named = append(v.named, n)
	}
	if b := v.stmt.batch; b != nil { // the headers of the payment and of the ledger are not on the light client
		start := b.start()
		v.named = []namedHeader{{height: start.height, hash: &start.hash, whole: &start}}
	} else {
		named(3, 4, v.stmt.call != nil)
		named(16, 15, true)
	}
	if v.row.version == 4 {
		named(18, 17, true)
	}
	v.walk = w
	if err := w.run(&v.c.updates, v.c.backfills, v.named); err != nil {
		return err
	}
	if !w.gap {
		if err := w.extras(v.f.segments); err != nil {
			return err
		}
	}
	if !w.gap {
		seconds := wordOf(w.heads[v.named[0].height].seconds)
		if v.stmt.batch != nil {
			seconds = v.stmt.event.batch.headerTime
		}
		if seconds != wordOf(v.c.time) {
			return fail("leg_time", "the header of the payment has the time "+hexOf(seconds[:]))
		}
		if v.executed() && v.leg.notAfter > v.c.time && v.leg.notAfter-v.c.time > 604800 {
			return fail("time_rule", "the window of the leg ends more than 7 days after the header")
		}
	}
	v.ok("headers", "the steps were followed from the checkpoint of the release")
	return nil
}

func anchorRecord(why string) error { return fail("anchor_record", why) }

// checkRecordsAtStates is step 12: checks 6 to 8 of 9.2.
func (v *verifier) checkRecordsAtStates() error {
	for _, s := range v.states {
		if v.proven() {
			if err := v.checkAnchorRecord(s); err != nil {
				return err
			}
			if err := v.checkAnchored(s); err != nil {
				return err
			}
		}
	}
	for _, s := range v.states {
		if !s.missed && s.add.nodes.unused() {
			return fail("node_unused", "a node of the state is not needed")
		}
	}
	return nil
}

func (v *verifier) checkAnchorRecord(s *stateView) error {
	var r [5]slotRead // the fifth is there in version 5
	slot := func(i int) (err error) {
		r[i], err = v.read(s, "anchor_state", v.row.anchor, recordSlot(v.c.txHash, uint64(i)), "the record of the anchor")
		return err
	}
	if err := slot(3); err != nil {
		return err
	}
	acc, err := v.codeOwner(s, "anchor_state", v.row.anchor, "the anchor")
	if err != nil {
		return err
	}
	if acc != nil && acc.code != v.row.anchorCode {
		return fail("anchor_code", "the anchor has other code, or none, in the state of block "+dec(s.w.number))
	}
	packed := r[3].value
	if r[3].known && packed[7] != 1 {
		return anchorRecord("the anchor holds no record of the transaction")
	}
	others := []int{0, 1, 2}
	if v.row.version == 5 {
		others = append(others, 4)
	}
	for _, i := range others {
		if err := slot(i); err != nil {
			return err
		}
	}
	for i, want := range []word{v.stmt.words[7], v.stmt.words[9], v.account} {
		if r[i].known && r[i].value != want {
			return anchorRecord("the record of the anchor differs from the statement")
		}
	}
	if v.row.version == 5 && r[4].known && r[4].value != wordOf(v.c.time) {
		return anchorRecord("the record of the anchor has another time than the leg")
	}
	if !r[3].known {
		return nil
	}
	number := func(from, to int) (n uint64) {
		for _, b := range packed[from:to] {
			n = n<<8 | uint64(b)
		}
		return n
	}
	if wordOf(number(16, 24)) != v.stmt.words[10] || wordOf(number(24, 32)) != v.stmt.words[3] {
		return anchorRecord("the record of the anchor has another height or index than the statement")
	}
	rules, flags := number(8, 12), number(12, 16)
	if v.row.version == 5 {
		ev := &v.stmt.event.words
		if had, _ := low64(ev[12]); !recordLater(ev[11], had, wordOf(rules), flags) {
			return anchorRecord("the flags or rules of the record cannot come from those of the event")
		}
		return nil
	}
	const added = 17 // bits 0 and 4: a later proof may have added them
	had, _ := low64(v.stmt.words[12])
	if wordOf(rules) != v.stmt.words[11] || had&^flags != 0 || (had^flags)&^added != 0 {
		return anchorRecord("the executor version or the flags of the record are others")
	}
	return nil
}

// checkAnchored is check 7 of 9.2: the light client holds the headers that the steps lead to.
func (v *verifier) checkAnchored(s *stateView) error {
	acc, err := v.codeOwner(s, "header_state", v.row.lightClient, "the light client")
	if err != nil {
		return err
	}
	held := map[uint64][3]slotRead{}
	for _, n := range v.named {
		if _, done := held[n.height]; done {
			continue
		}
		var r [3]slotRead
		for i := range r {
			if r[i], err = v.read(s, "header_state", v.row.lightClient, clientSlot(n.height, uint64(i)), "a header of the light client"); err != nil {
				return err
			}
			if r[0].known && isZero(r[0].value) {
				break
			}
		}
		held[n.height] = r
	}
	if acc != nil && acc.code != v.row.lightClientCode {
		return fail("light_client_code", "the light client has other code, or none, in the state of block "+dec(s.w.number))
	}
	for _, n := range v.named {
		r := held[n.height]
		if r[0].known && isZero(r[0].value) {
			return fail("header_anchored", "the light client has no header at "+dec(n.height))
		}
		want, there := v.walk.heads[n.height]
		if !there { // a segment file is missing
			continue
		}
		seconds, nanos := packedTime(r[2].value)
		if (r[0].known && r[0].value != want.hash) || (r[1].known && r[1].value != want.nextVals) ||
			(r[2].known && (seconds != want.seconds || nanos != want.nanos)) {
			return fail("header_fork", "the light client holds another header at "+dec(n.height)+" than the steps lead to")
		}
	}
	v.ok("anchored", "the light client holds the headers that the steps lead to")
	return nil
}
