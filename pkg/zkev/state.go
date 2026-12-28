package zkev

// A leg that did not run (ZKEV1.md 7.4, 9.2).

// stateView is one addition of the kind state.
type stateView struct {
	add      *addition
	w        *block
	proof    *stateProof
	used     slotRead // the kernel's mark for the hash of the leg
	missed   bool     // a slot of this state could not be read
	history  history
	before   []*block
	after    []*block
	heads    laterBlocks
	legRun   *included
	afterRun *included
	proofs   []*included
	shown    verifierSet // the places of the kernel whose two slots are shown
	foreign  bool        // one of them has a verifier that the release does not hold
}

// laterBlocks are the headers of the events that a state shows.
type laterBlocks struct {
	legRun, afterRun *block
	proofs           []*block
}

// read reads one slot, and notes when it is not shown.
func (v *verifier) read(s *stateView, id string, a address, key word, what string) (slotRead, error) {
	r, err := s.proof.slot(a, key)
	if err != nil && v.o != nil && v.o.zeroSlot != nil && v.o.zeroSlot(a, key) {
		r, err = slotRead{known: true}, nil
	}
	if err == nil && !r.known {
		s.missed = true
		v.miss(id, "state", what+" is not shown by the state of block "+dec(s.w.number))
	}
	return r, err
}

// codeOwner reads an account for its code. nil: it is not shown.
func (v *verifier) codeOwner(s *stateView, id string, a address, what string) (*account, error) {
	acc, err := s.proof.account(a)
	if err == nil && acc == nil {
		s.missed = true
		v.miss(id, "state", "the code of "+what+" is not shown by the state of block "+dec(s.w.number))
	}
	return acc, err
}

func (v *verifier) byD(b *block) bool { return b.number < v.d.number || b.hash == v.d.hash }

// upTo says whether a block is after D and up to W.
func (v *verifier) upTo(s *stateView, number uint64, hash word) bool {
	return number > v.d.number && (number < s.w.number || hash == s.w.hash)
}

func (v *verifier) adiriEpochs() bool { return v.c.chainID == adiri && v.d.epoch > 0 }

func (v *verifier) checkDidNotRun() error {
	c := v.c
	if c.reason == "" {
		return outcomeForm("a leg that did not run needs a reason")
	}
	if c.afterRun != nil && isZero(v.leg.afterTx) {
		return outcomeForm("the run of an earlier leg is shown, and the leg names none")
	}
	for _, a := range v.f.additions {
		if a.kind != "state" {
			continue
		}
		w, err := parseHeader(a.header)
		if err != nil {
			return err
		}
		s := &stateView{add: a, w: w, proof: newStateProof(w.stateRoot, a.nodes)}
		if w.hash != v.d.hash && w.number <= v.d.number {
			return fail("state_before_block", "the state is of a block before the deciding one, or of another with its number")
		}
		if a.ends != nil {
			if s.before, err = parseHeaders(a.ends.before); err != nil {
				return err
			}
			if s.after, err = parseHeaders(a.ends.after); err != nil {
				return err
			}
		}
		if err := a.nodes.open(); err != nil {
			return err
		}
		v.states = append(v.states, s)
	}
	if len(v.states) == 0 {
		v.miss("state", "state", "nobody gave a state that shows that the leg had not run")
	}
	if v.d.time < v.parent.time && !v.adiriEpochs() {
		return fail("block_time_invalid", "the deciding block is older than its parent")
	}
	if err := v.checkCreation(); err != nil {
		return err
	}
	var err error
	if v.history, err = newHistory(c, v.leg.epoch, v.created.block.number); err != nil {
		return err
	}
	for i := range c.epochs {
		e := &c.epochs[i]
		if e.blockNumber >= v.d.number && e.blockHash != v.d.hash { // that number and hash belong together is for its receipt to show
			return epochHistory("a CONTROL of the core is neither below the deciding block nor in it")
		}
		if err := v.history.step(e); err != nil {
			return err
		}
	}
	for _, s := range v.states {
		if err := v.checkState(s); err != nil {
			return err
		}
	}
	if err := v.checkControlFiles(); err != nil {
		return err
	}
	for _, s := range v.states {
		if err := v.checkUsed(s); err != nil {
			return err
		}
	}
	if err := v.checkAfterTx(); err != nil {
		return err
	}
	if v.d.time < c.time {
		return fail("before_leg", "the deciding block is older than the leg")
	}
	if err := v.checkReason(); err != nil {
		return err
	}
	for _, s := range v.states {
		if err := v.checkEnds(s); err != nil {
			return err
		}
	}
	v.ok("outcome", "at the deciding block the leg could no longer run: "+c.reason)
	return nil
}

func (v *verifier) checkCreation() error {
	e, err := v.c.created.open()
	if err != nil {
		return err
	}
	if !e.log.is(v.c.kernel, topicKernelCreated, 0, 0) {
		return fail("created_log", "the log is not the creation of this kernel")
	}
	if err := e.sameChain(v.chain); err != nil {
		return err
	}
	if !v.byD(e.block) {
		return fail("kernel_not_created", "the kernel is younger than the deciding block")
	}
	v.created = e
	return nil
}

func (k *kernelBuild) codeHash(principal, control string) word {
	code := append([]byte{}, k.runtimeCode...)
	p, c := urlHash(principal), urlHash(control)
	for _, at := range k.principalAt {
		copy(code[at:], p[:])
	}
	for _, at := range k.controlAt {
		copy(code[at:], c[:])
	}
	return keccak(code)
}

// checkState is checks 1 and 2 of 9.2.
func (v *verifier) checkState(s *stateView) error {
	// Every slot is read before one is judged, so that a node in a wrong form is named first (8).
	acc, err := v.codeOwner(s, "kernel_state", v.c.kernel, "the kernel")
	if err != nil {
		return err
	}
	epoch, err := v.read(s, "kernel_state", v.c.kernel, wordOf(1), "the epoch of the kernel")
	if err != nil {
		return err
	}
	if s.used, err = v.read(s, "kernel_state", v.c.kernel, usedSlot(v.c.kind, v.c.txHash), "whether the kernel used the hash of the leg"); err != nil {
		return err
	}
	var places [8]slotRead
	for i := range places {
		if places[i], err = v.read(s, "kernel_state", v.c.kernel, wordOf(uint64(2+i)), "a place for a verifier of the kernel"); err != nil {
			return err
		}
	}
	if acc != nil && acc.code != v.build.codeHash(v.c.principalURL, v.c.controlURL) {
		return fail("kernel_code", "the kernel has other code, or none, in the state of block "+dec(s.w.number))
	}
	s.history = *v.history
	for i := range s.add.epochs {
		e := &s.add.epochs[i]
		if !v.upTo(s, e.blockNumber, e.blockHash) {
			return epochHistory("a later CONTROL is not after the deciding block and up to the state")
		}
		if err := s.history.step(e); err != nil {
			return err
		}
	}
	position := func(in *inclusion) (*block, error) {
		b, err := parseHeader(in.header)
		if err == nil && !v.upTo(s, b.number, b.hash) {
			err = epochHistory("a later event is not after the deciding block and up to the state")
		}
		return b, err
	}
	if s.add.afterRun != nil {
		if s.heads.afterRun, err = position(s.add.afterRun); err != nil {
			return err
		}
	}
	if s.add.legRun != nil {
		if s.heads.legRun, err = position(s.add.legRun); err != nil {
			return err
		}
	}
	for _, p := range s.add.proofs {
		b, err := position(p.event)
		if err != nil {
			return err
		}
		s.heads.proofs = append(s.heads.proofs, b)
	}
	if epoch.known && epoch.value != s.history.epoch {
		return epochHistory("the CONTROLs do not lead to the epoch of the kernel")
	}
	for i, p := range s.history.set {
		at, code := places[i], places[4+i]
		if at.known && lowAddress(at.value) != p.verifier {
			return epochHistory("the CONTROLs do not lead to the verifiers of the kernel")
		}
		if code.known && code.value != p.codeHash {
			return epochHistory("the CONTROLs do not lead to the code hashes of the verifiers of the kernel")
		}
		if at.known && code.known {
			s.shown[i] = p
		}
	}
	v.ok("state", "the state of block "+dec(s.w.number)+" was read")
	return nil
}

// checkControlFiles is 9.3 for the core and for every state.
func (v *verifier) checkControlFiles() error {
	if err := v.openControls(); err != nil {
		return err
	}
	if err := v.checkControls(v.c.epochs, word{}); err != nil {
		return err
	}
	for _, s := range v.states {
		if err := v.checkControls(s.add.epochs, v.history.epoch); err != nil {
			return err
		}
	}
	for _, f := range v.controlOrder {
		if f.asked {
			continue
		}
		if len(v.states) > 0 { // without a state it may belong to a later CONTROL
			return controlReceipt("nobody asks for the receipt of a CONTROL that is in the file")
		}
	}
	return nil
}

func usedSlot(kind uint64, tx word) word {
	k := wordOf(kind)
	inner := keccak(k[:], tx[:])
	twelve := wordOf(12)
	return keccak(inner[:], twelve[:])
}

func replaySlot(why string) error { return fail("replay_slot_set", why) }

func stateEvents(why string) error { return fail("state_events", why) }

// checkUsed is check 3 of 9.2: the leg had not run.
func (v *verifier) checkUsed(s *stateView) error {
	if v.c.kind == 2 && s.add.legRun != nil {
		return stateEvents("a later run is shown for a leg that is a CONTROL")
	}
	shown, again := s.add.legRun != nil, false
	if v.c.kind == 2 {
		for _, e := range s.add.epochs {
			if e.tx != v.c.txHash {
				continue
			}
			shown = true
			if f := v.controls[e.tx]; f != nil {
				again = f.event.log.leafIs(v.leaf)
			}
		}
	}
	want := word{}
	if shown {
		want = wordOf(1)
	}
	if s.used.known && s.used.value != want {
		return replaySlot("the kernel's mark for the hash of the leg and the later use that is shown contradict each other")
	}
	if s.add.legRun != nil {
		var err error
		if s.legRun, err = v.runOf(s.add.legRun, s.heads.legRun, v.c.txHash, "state_events"); err != nil {
			return err
		}
		again = s.legRun.log.leafIs(v.leaf)
	}
	if again {
		return replaySlot("the later use of the hash is the leg itself")
	}
	return nil
}

func afterTxUnproven(why string) error { return fail("after_tx_unproven", why) }

// runOf opens the kernel's Executed for a hash. What is wrong with its log has this name.
func (v *verifier) runOf(in *inclusion, b *block, tx word, name string) (*included, error) {
	e, err := in.openIn(b)
	if err != nil {
		return nil, err
	}
	if !e.log.is(v.c.kernel, topicExecuted, 2, 0) {
		return nil, fail(name, "the event is not the run of a leg on this kernel")
	}
	if err := e.sameChain(v.chain); err != nil {
		return nil, err
	}
	if e.log.topics[1] != tx {
		return nil, fail(name, "the event is the run of another transaction")
	}
	return e, nil
}

// checkAfterTx opens the runs of the earlier leg, and is check 4 of 9.2.
func (v *verifier) checkAfterTx() error {
	open := func(in *inclusion, b *block) (*included, error) {
		return v.runOf(in, b, v.leg.afterTx, "after_tx_unproven")
	}
	if v.c.afterRun != nil {
		b, err := parseHeader(v.c.afterRun.header)
		if err != nil {
			return err
		}
		if v.afterRun, err = open(v.c.afterRun, b); err != nil {
			return err
		}
		if !v.byD(b) {
			return afterTxUnproven("the run of the earlier leg came after the deciding block")
		}
	}
	for _, s := range v.states {
		if isZero(v.leg.afterTx) || v.c.reason == reasonEpoch {
			if s.add.afterRun != nil {
				return stateEvents("a later run of an earlier leg is shown, and it says nothing")
			}
			continue
		}
		used, err := v.read(s, "after_tx", v.c.kernel, usedSlot(1, v.leg.afterTx), "whether the earlier leg ran")
		if err != nil {
			return err
		}
		if used.known && v.afterRun != nil && s.add.afterRun != nil {
			return afterTxUnproven("the run of the earlier leg is shown twice")
		}
		want := word{}
		if v.afterRun != nil || s.add.afterRun != nil {
			want = wordOf(1)
		}
		if used.known && used.value != want {
			return afterTxUnproven("the kernel's mark for the earlier leg and the run that is shown contradict each other")
		}
		if s.add.afterRun != nil {
			if s.afterRun, err = open(s.add.afterRun, s.heads.afterRun); err != nil {
				return err
			}
		}
	}
	return nil
}

func (v *verifier) reasonAt() string {
	past := v.leg.notAfter < v.d.time
	switch {
	case v.history.left != nil:
		return reasonEpoch
	case past && !isZero(v.leg.afterTx) && v.afterRun == nil:
		return reasonAfterTx
	case past:
		return reasonWindow
	}
	return ""
}

// checkReason: the reason at D, and that its parent does not decide.
func (v *verifier) checkReason() error {
	at := v.reasonAt()
	if at != v.c.reason {
		if at == "" {
			at = "none"
		}
		return fail("outcome_reason", "the reason at the deciding block is "+at)
	}
	if v.afterRun != nil && v.c.reason != reasonWindow {
		return outcomeForm("the run of the earlier leg is shown for another reason")
	}
	if v.created.block.hash == v.d.hash || v.parent.time < v.c.time {
		return nil
	}
	left := v.history.left
	if left != nil && left.blockHash != v.d.hash {
		return fail("canonical_choice", "the kernel had left the epoch of the leg in an earlier block")
	}
	if v.leg.notAfter < v.parent.time && !(v.c.chainID == adiri && v.c.reason == reasonEpoch) {
		return fail("canonical_choice", "the window of the leg was over in the block before")
	}
	return nil
}

func parseHeaders(in []string) ([]*block, error) {
	var out []*block
	for _, h := range in {
		b, err := parseHeader(h)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// checkEnds is the part of 7.4 for Adiri.
func (v *verifier) checkEnds(s *stateView) error {
	if v.c.chainID != adiri {
		if s.add.ends != nil {
			return edges("the ends of an epoch are shown on a chain that has none")
		}
		return nil
	}
	q := endsQuestion{block: v.d, parent: v.parent, reason: v.c.reason, notAfter: v.leg.notAfter, floor: v.c.time,
		createdInBlock: v.created.block.hash == v.d.hash, before: s.before, after: s.after, given: s.add.ends != nil}
	if left := v.history.left; left != nil {
		q.left = &left.blockNumber
	}
	missing, err := q.judge()
	if err != nil {
		return err
	}
	if missing {
		v.miss("epoch_ends", "epoch_edges_missing", "the ends of the epoch of the deciding block are not shown")
	}
	return nil
}
