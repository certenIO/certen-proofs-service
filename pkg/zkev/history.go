package zkev

// What happened to the kernel (ZKEV1.md 7.4, 9.3): its creation, its CONTROLs and its places for verifiers.

type place struct {
	verifier address
	codeHash word
}

func (p place) free() bool { return p == place{} }

type verifierSet [4]place

func epochHistory(why string) error { return fail("epoch_history", why) }

func (s *verifierSet) apply(c change) error {
	free := -1
	for i, p := range s {
		if !p.free() && p.verifier == c.verifier {
			if c.add {
				return epochHistory("verifier " + hexOf(c.verifier[:]) + " is added and is there already")
			}
			s[i] = place{}
			return nil
		}
		if p.free() && free < 0 {
			free = i
		}
	}
	if !c.add {
		return epochHistory("verifier " + hexOf(c.verifier[:]) + " is removed and is not there")
	}
	if c.verifier == (address{}) {
		return epochHistory("the address zero is added as a verifier")
	}
	if free < 0 {
		return epochHistory("a fifth verifier is added")
	}
	s[free] = place{c.verifier, c.codeHash}
	return nil
}

// history is a replay of CONTROLs. It is a value: the replay of a state goes on from a copy of the one at D.
type history struct {
	epoch      word
	set        verifierSet
	lastNumber uint64
	legEpoch   word
	had        bool        // the kernel has had the epoch of the leg
	legSet     verifierSet // the set in that epoch, as it was at its end or is now
	left       *epochStep  // the CONTROL that ended it
}

func newHistory(c *core, legEpoch word, creation uint64) (*history, error) {
	h := &history{legEpoch: legEpoch, lastNumber: creation}
	if len(c.launch) != len(c.launchCode) {
		return nil, epochHistory("the launch set has not one code hash for each verifier")
	}
	for i, a := range c.launch {
		if err := h.set.apply(change{add: true, verifier: a, codeHash: c.launchCode[i]}); err != nil {
			return nil, err
		}
	}
	h.look()
	return h, nil
}

func (h *history) look() {
	if h.epoch == h.legEpoch {
		h.had, h.legSet = true, h.set
	}
}

func (h *history) step(e *epochStep) error {
	if e.blockNumber < h.lastNumber {
		return epochHistory("the CONTROLs go back in the numbers of their blocks")
	}
	h.lastNumber = e.blockNumber
	for _, c := range e.changes {
		if err := h.set.apply(c); err != nil {
			return err
		}
	}
	before := h.epoch
	h.epoch = keccak(before[:], e.salt[:], e.tx[:])
	if before == h.legEpoch {
		h.left = e
	}
	h.look()
	return nil
}

// controlFile is an addition of the kind control, opened.
type controlFile struct {
	add   *addition
	event *included
	asked bool
	made  []change // the changes of the verifiers that belong to it
}

func controlReceipt(why string) error { return fail("control_receipt", why) }

// openControls opens every control file, in the order of the file.
func (v *verifier) openControls() error {
	for _, a := range v.f.additions {
		if a.kind != "control" {
			continue
		}
		e, err := a.event.open()
		if err != nil {
			return err
		}
		if !e.log.is(v.c.kernel, topicControlApplied, 2, 0) {
			return controlReceipt("a file shows a log that is no CONTROL of this kernel")
		}
		if err := e.sameChain(v.chain); err != nil {
			return err
		}
		tx := e.log.topics[1]
		if v.controls[tx] != nil {
			return controlReceipt("two files show the CONTROL " + hexOf(tx[:]))
		}
		made, ok := e.changes(v.c.kernel)
		if !ok {
			return controlReceipt("a change of the verifiers has another form")
		}
		f := &controlFile{add: a, event: e, made: made}
		v.controls[tx] = f
		v.controlOrder = append(v.controlOrder, f)
	}
	return nil
}

// checkControls compares the receipts with the epochs of the core or of one state. epoch is the one before the first.
func (v *verifier) checkControls(epochs []epochStep, epoch word) error {
	for i := range epochs {
		e := &epochs[i]
		epoch = keccak(epoch[:], e.salt[:], e.tx[:])
		f := v.controls[e.tx]
		if f == nil {
			v.miss("control_receipt", "control_receipt_missing", "nobody gave the receipt of the CONTROL "+hexOf(e.tx[:]))
			continue
		}
		f.asked = true
		if f.event.block.hash != e.blockHash || f.event.block.number != e.blockNumber {
			return controlReceipt("the CONTROL " + hexOf(e.tx[:]) + " is in another block")
		}
		if l := f.event.log; len(l.data) != 64 || l.word(1) != epoch {
			return controlReceipt("the CONTROL " + hexOf(e.tx[:]) + " led to another epoch")
		}
		if len(f.made) != len(e.changes) {
			return controlReceipt("the CONTROL " + hexOf(e.tx[:]) + " made other changes")
		}
		for j, c := range f.made {
			if c != e.changes[j] {
				return controlReceipt("the CONTROL " + hexOf(e.tx[:]) + " made other changes")
			}
		}
	}
	return nil
}

// changes gives the changes of the verifier set that belong to the CONTROL at the place of this event.
func (e *included) changes(kernel address) ([]change, bool) {
	var out []change
	ok := true
	e.eachLog(func(i uint64, l *logEntry) {
		if i >= e.logIndex || l.address != kernel || len(l.topics) == 0 {
			return
		}
		switch l.topics[0] {
		case topicControlApplied, topicKernelCreated:
			out, ok = nil, true
		case topicVerifierAdded:
			c := change{add: true}
			known := len(l.topics) == 2 && len(l.data) == 32
			if known {
				c.verifier, c.codeHash = lowAddress(l.topics[1]), l.word(0)
			}
			ok = ok && known
			out = append(out, c)
		case topicVerifierRemoved:
			c := change{}
			known := len(l.topics) == 2 && len(l.data) == 0
			if known {
				c.verifier = lowAddress(l.topics[1])
			}
			ok = ok && known
			out = append(out, c)
		}
	})
	return out, ok
}
