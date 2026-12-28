package zkev

import (
	_ "embed"
	"errors"
	"strings"
)

//go:embed release-list.json
var embeddedList []byte

type rulePair struct{ version, level uint64 }

func (a rulePair) below(b rulePair) bool {
	return a.version < b.version || (a.version == b.version && a.level < b.level)
}

type deployment struct {
	adapter, anchor, lightClient             address
	adapterCode, anchorCode, lightClientCode word
	verifierA, verifierB                     address
	verifierACode, verifierBCode             word
	chainID                                  string
	chainIDHash                              word
	checkpoint                               header
	intentA, intentB, stepA, stepB           word
	aggA, aggB                               *word
	batchA, batchB                           word // version 5: the programs of P_batch
	minHeight                                uint64
	partition                                string
	executors                                []uint64
	requiredFlags                            uint64
	version                                  uint64 // of the statement: 4 or 5
	role                                     string
	rules                                    []rulePair
}

func (d *deployment) lists(p rulePair) bool {
	for _, r := range d.rules {
		if r == p {
			return true
		}
	}
	return false
}

type kernelBuild struct {
	creationCode, runtimeCode []byte
	creationHash              word
	deployer                  address
	principalAt, controlAt    []uint64
}

type release struct {
	id          string
	sha         word
	validFrom   uint64
	deployments []*deployment
	kernels     []*kernelBuild
	asserter    bool // an effect asserter is named
}

// ReleaseList is a list of releases that Verify trusts.
type ReleaseList struct {
	readAt   uint64
	sha      word
	releases []*release
}

// SHA256 is the hash of the canonical bytes of the list.
func (l *ReleaseList) SHA256() string { return hexOf(l.sha[:]) }

func (l *ReleaseList) find(id string) *release {
	for _, r := range l.releases {
		if r.id == id {
			return r
		}
	}
	return nil
}

// inForce is the release for a block of this time (ZKEV1.md 5): the latest that began by then, else the first of the list.
func (l *ReleaseList) inForce(t uint64) *release {
	var best *release
	for _, r := range l.releases {
		if r.validFrom <= t && (best == nil || r.validFrom > best.validFrom) {
			best = r
		}
	}
	if best == nil {
		return l.releases[0]
	}
	return best
}

func (r *release) rows(chain string) []*deployment {
	var out []*deployment
	for _, d := range r.deployments {
		if d.chainID == chain {
			out = append(out, d)
		}
	}
	return out
}

func (r *reader) wordOrNull() *word {
	if r.null() {
		return nil
	}
	w := r.word()
	return &w
}

func (r *reader) checkpoint() header {
	var h header
	r.lit(`{"headerHash":`)
	h.hash = r.word()
	r.lit(`,"height":`)
	h.height = r.uint64()
	r.lit(`,"nextValsHash":`)
	h.nextVals = r.word()
	r.lit(`,"timeNanos":`)
	h.nanos = r.uint64()
	r.lit(`,"timeSeconds":`)
	h.seconds = r.uint64()
	r.lit(`}`)
	return h
}

func (r *reader) deployment() *deployment {
	d := &deployment{version: 5}
	r.lit(`{"adapter":`)
	d.adapter = r.address()
	r.lit(`,"adapterCodeHash":`)
	d.adapterCode = r.word()
	r.lit(`,"aggProgramA":`)
	d.aggA = r.wordOrNull()
	r.lit(`,"aggProgramB":`)
	d.aggB = r.wordOrNull()
	if r.peek(`,"allowedExecutorVersions":`) {
		d.version = 4
		r.lit(`,"allowedExecutorVersions":`)
		if r.list(func() { d.executors = append(d.executors, r.integer(1, 255)) }) == 0 {
			r.bad = true
		}
	}
	r.lit(`,"anchor":`)
	d.anchor = r.address()
	r.lit(`,"anchorCodeHash":`)
	d.anchorCode = r.word()
	if d.version == 5 {
		r.lit(`,"batchProgramA":`)
		d.batchA = r.word()
		r.lit(`,"batchProgramB":`)
		d.batchB = r.word()
	}
	r.lit(`,"chainId":`)
	d.chainID = r.chainID()
	r.lit(`,"chainIdHash":`)
	d.chainIDHash = r.word()
	r.lit(`,"checkpoint":`)
	d.checkpoint = r.checkpoint()
	r.lit(`,"intentProgramA":`)
	d.intentA = r.word()
	r.lit(`,"intentProgramB":`)
	d.intentB = r.word()
	r.lit(`,"lightClient":`)
	d.lightClient = r.address()
	r.lit(`,"lightClientCodeHash":`)
	d.lightClientCode = r.word()
	r.lit(`,"minHeaderHeight":`)
	d.minHeight = r.uint64()
	r.lit(`,"partition":`)
	d.partition = r.text()
	if d.version == 4 {
		r.lit(`,"requiredFlags":`)
		d.requiredFlags = r.integer(0, 29)
	} else {
		r.lit(`,"role":`)
		d.role = r.oneOf(rolePayments, roleControl)
		r.lit(`,"rules":`)
		n := r.list(func() {
			var p rulePair
			r.lit(`{"level":`)
			p.level = r.integer(0, 65534)
			r.lit(`,"version":`)
			p.version = r.integer(9, 65534)
			r.lit(`}`)
			d.rules = append(d.rules, p)
		})
		if n < 1 || n > 4 {
			r.bad = true
		}
		r.lit(`,"statementVersion":5`)
	}
	r.lit(`,"stepProgramA":`)
	d.stepA = r.word()
	r.lit(`,"stepProgramB":`)
	d.stepB = r.word()
	r.lit(`,"verifierA":`)
	d.verifierA = r.address()
	r.lit(`,"verifierACodeHash":`)
	d.verifierACode = r.word()
	r.lit(`,"verifierB":`)
	d.verifierB = r.address()
	r.lit(`,"verifierBCodeHash":`)
	d.verifierBCode = r.word()
	r.lit(`}`)
	return d
}

const (
	rolePayments = "payments"
	roleControl  = "control"
)

func (r *reader) offsets() []uint64 {
	var out []uint64
	if r.list(func() { out = append(out, r.integer(0, 24576)) }) == 0 {
		r.bad = true
	}
	return out
}

func (r *reader) release() *release {
	rel := &release{}
	start := r.i
	r.lit(`{"deployments":`)
	if r.list(func() { rel.deployments = append(rel.deployments, r.deployment()) }) == 0 {
		r.bad = true
	}
	r.lit(`,"effectAsserter":`)
	if !r.null() {
		rel.asserter = true
		if !r.bad && !r.value(1) {
			r.bad = true
		}
	}
	r.lit(`,"id":`)
	rel.id = r.text()
	r.lit(`,"kernels":`)
	n := r.list(func() {
		k := &kernelBuild{}
		r.lit(`{"controlHashOffsets":`)
		k.controlAt = r.offsets()
		r.lit(`,"creationCode":`)
		k.creationCode = unhex(r.bytes(-1))
		r.lit(`,"creationHash":`)
		k.creationHash = r.word()
		r.lit(`,"deployer":`)
		k.deployer = r.address()
		r.lit(`,"principalHashOffsets":`)
		k.principalAt = r.offsets()
		r.lit(`,"runtimeCode":`)
		k.runtimeCode = unhex(r.bytes(-1))
		r.lit(`}`)
		rel.kernels = append(rel.kernels, k)
	})
	if n == 0 {
		r.bad = true
	}
	r.lit(`,"validFrom":`)
	rel.validFrom = r.uint64()
	r.lit(`}`)
	if !r.bad {
		rel.sha = sha([]byte(r.s[start:r.i]))
	}
	return rel
}

func noList(why string) error { return errors.New("the release list gives no answer: " + why) }

// ParseReleaseList reads a certen-release-list/1 in its canonical bytes, with or without a line end after it.
func ParseReleaseList(data []byte) (*ReleaseList, error) {
	if len(data) > maxFile {
		return nil, noList("it is larger than 64 MiB")
	}
	s := strings.TrimSuffix(string(data), "\n")
	if !canonical(s) {
		return nil, noList("it is not JSON in its canonical bytes")
	}
	l := &ReleaseList{sha: sha([]byte(s))}
	r := newReader(s)
	r.lit(`{"format":"` + formatReleaseList + `","readAt":`)
	l.readAt = r.uint64()
	r.lit(`,"releases":`)
	r.list(func() { l.releases = append(l.releases, r.release()) })
	r.lit(`}`)
	if !r.done() || len(l.releases) == 0 {
		return nil, noList("it does not fit the schema")
	}
	ids, times := map[string]bool{}, map[uint64]bool{}
	for _, rel := range l.releases {
		if ids[rel.id] {
			return nil, noList("the id " + rel.id + " is there twice")
		}
		if times[rel.validFrom] {
			return nil, noList("two releases have the validFrom " + dec(rel.validFrom))
		}
		ids[rel.id], times[rel.validFrom] = true, true
		if why := rel.wrong(); why != "" {
			return nil, noList("release " + rel.id + ": " + why)
		}
	}
	return l, nil
}

// wrong holds the rules of ZKEV1.md 5 and 5.1 that a schema cannot say.
func (r *release) wrong() string {
	builds := map[word]bool{}
	for _, k := range r.kernels {
		if builds[k.creationHash] {
			return "a creationHash is there twice"
		}
		builds[k.creationHash] = true
		for _, at := range append(append([]uint64{}, k.principalAt...), k.controlAt...) {
			if at+32 > uint64(len(k.runtimeCode)) {
				return "a place of an account id is outside the runtime code"
			}
		}
	}
	oldPrograms := map[word]bool{}
	for _, d := range r.deployments {
		if d.version == 4 {
			oldPrograms[d.intentA], oldPrograms[d.intentB] = true, true
		}
	}
	type place struct {
		chain string
		at    address
	}
	adapters, anchors := map[place]*deployment{}, map[place]*deployment{}
	for _, d := range r.deployments {
		adapter := place{d.chainID, d.adapter}
		if other := adapters[adapter]; other != nil && (d.version == 5 || other.version == 5) {
			return "a chain has one adapter twice, and one of the two is for version 5"
		} else if other == nil {
			adapters[adapter] = d
		}
		if d.version == 5 {
			if why := d.wrong(oldPrograms); why != "" {
				return why
			}
		}
		anchor := place{d.chainID, d.anchor}
		if other := anchors[anchor]; other == nil {
			anchors[anchor] = d
		} else if (d.version == 5 || other.version == 5) && !d.twin(other) {
			return "two rows name one anchor and differ in more than their adapter"
		}
	}
	return ""
}

func (d *deployment) wrong(oldPrograms map[word]bool) string {
	seen := map[word]bool{}
	for _, id := range []word{d.intentA, d.intentB, d.batchA, d.batchB} {
		if seen[id] {
			return "a row for version 5 has one program id twice"
		}
		if seen[id] = true; oldPrograms[id] {
			return "a row for version 5 has a program id of version 4"
		}
	}
	switch {
	case d.rules[0].below(rulePair{9, 2}):
		return "the lowest pair of rules is below version 9 with level 2"
	case d.minHeight == 0:
		return "a row for version 5 has the lowest height 0"
	case d.anchor == d.lightClient:
		return "a row for version 5 has its light client as anchor"
	}
	for i := 1; i < len(d.rules); i++ {
		if !d.rules[i-1].below(d.rules[i]) {
			return "the pairs of rules do not rise"
		}
	}
	return ""
}

// twin says whether two rows differ in nothing but adapter, adapterCodeHash, role and minHeaderHeight.
func (d *deployment) twin(o *deployment) bool {
	same := func(a, b *word) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	if d.version != o.version || len(d.rules) != len(o.rules) || !same(d.aggA, o.aggA) || !same(d.aggB, o.aggB) {
		return false
	}
	for i := range d.rules {
		if d.rules[i] != o.rules[i] {
			return false
		}
	}
	return d.anchorCode == o.anchorCode && d.lightClient == o.lightClient && d.lightClientCode == o.lightClientCode &&
		d.verifierA == o.verifierA && d.verifierB == o.verifierB && d.verifierACode == o.verifierACode &&
		d.verifierBCode == o.verifierBCode && d.chainIDHash == o.chainIDHash && d.checkpoint == o.checkpoint &&
		d.intentA == o.intentA && d.intentB == o.intentB && d.batchA == o.batchA && d.batchB == o.batchB && d.stepA == o.stepA && d.stepB == o.stepB &&
		d.partition == o.partition
}
