package zkev

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// TestHistory: the replay of CONTROLs (ZKEV1.md 7.4).
func TestHistory(t *testing.T) {
	a := func(n byte) address { return address{0: 1, 19: n} }
	add := func(n byte) change { return change{add: true, verifier: a(n), codeHash: word{n}} }
	remove := func(n byte) change { return change{verifier: a(n)} }
	replay := func(launch []change, legEpoch word, creation uint64, steps ...epochStep) (*history, error) {
		c := &core{kernel: a(77)}
		for _, l := range launch {
			c.launch, c.launchCode = append(c.launch, l.verifier), append(c.launchCode, l.codeHash)
		}
		h, err := newHistory(c, legEpoch, creation)
		for i := 0; err == nil && i < len(steps); i++ {
			err = h.step(&steps[i])
		}
		return h, err
	}
	at := func(block uint64, c ...change) epochStep {
		return epochStep{blockNumber: block, salt: word{1}, tx: word{2}, changes: c}
	}

	h, err := replay([]change{add(1), add(2)}, word{}, 5, at(5, remove(1)), at(5, add(3)), at(9, add(4), add(5)))
	if err != nil {
		t.Fatal(err)
	}
	// A place that is free again is taken first. The set of the leg's epoch is the one of before the first CONTROL.
	for i, n := range []byte{3, 2, 4, 5} {
		if h.set[i] != (place{a(n), word{n}}) {
			t.Errorf("place %d holds %v", i, h.set[i])
		}
	}
	if !h.had || h.legSet != (verifierSet{{a(1), word{1}}, {a(2), word{2}}}) || h.left == nil || h.left.blockNumber != 5 {
		t.Errorf("the epoch of the leg: %v %v %v", h.had, h.legSet, h.left)
	}
	first := keccak(make([]byte, 32), []byte{1}, make([]byte, 31), []byte{2}, make([]byte, 31))
	if h, _ := replay([]change{add(1)}, first, 0, at(1, add(2)), at(2)); !h.had || h.legSet[1].verifier != a(2) || h.left == nil || h.left.blockNumber != 2 {
		t.Errorf("the epoch after the first CONTROL: %v", h)
	}
	if h, _ := replay([]change{add(1)}, word{9}, 0, at(1)); h.had || h.left != nil {
		t.Error("the kernel had an epoch that nobody gave it")
	}
	for name, c := range map[string]struct {
		launch []change
		steps  []epochStep
	}{
		"add-twice":         {[]change{add(1)}, []epochStep{at(1, add(1))}},
		"remove-a-stranger": {[]change{add(1)}, []epochStep{at(1, remove(2))}},
		"remove-twice":      {[]change{add(1)}, []epochStep{at(1, remove(1), remove(1))}},
		"add-zero":          {[]change{add(1)}, []epochStep{at(1, change{add: true, codeHash: word{1}})}},
		"add-a-fifth":       {[]change{add(1), add(2), add(3), add(4)}, []epochStep{at(1, add(5))}},
		"launch-five":       {[]change{add(1), add(2), add(3), add(4), add(5)}, nil},
		"launch-twice":      {[]change{add(1), add(1)}, nil},
		"numbers-fall":      {[]change{add(1)}, []epochStep{at(5), at(4)}},
		"before-the-kernel": {[]change{add(1)}, []epochStep{at(0)}},
		"launch-nobody":     {nil, nil},
		"launch-the-kernel": {[]change{add(1), add(77)}, nil},
		"add-the-kernel":    {[]change{add(1)}, []epochStep{at(5, add(77))}},
		"launch-code-zero":  {[]change{{add: true, verifier: a(1)}}, nil},
		"add-code-zero":     {[]change{add(1)}, []epochStep{at(5, change{add: true, verifier: a(2)})}},
		"add-code-empty":    {[]change{add(1)}, []epochStep{at(5, change{add: true, verifier: a(2), codeHash: noCode})}},
		"remove-the-last":   {[]change{add(1)}, []epochStep{at(5, remove(1))}},
		"five-changes":      {[]change{add(1)}, []epochStep{at(5, add(2), remove(2), add(2), remove(2), add(3))}},
		"remove-zero":       {[]change{add(1)}, []epochStep{at(5, change{})}},
	} {
		if _, err := replay(c.launch, word{}, 1, c.steps...); nameOf(err) != "epoch_history" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string][]change{
		"four-changes":                 {add(2), remove(2), add(2), remove(1)},
		"the-last-one-is-put-in-again": {remove(1), add(1)},
	} {
		if h, err := replay([]change{add(1)}, word{}, 1, at(5, c...)); err != nil || h.set == (verifierSet{}) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newHistory(&core{launch: []address{a(1)}}, word{}, 0); nameOf(err) != "epoch_history" {
		t.Error("a launch set without its code hashes")
	}
}

// controlFiles changes the CONTROL files of a leg that did not run. The state stays the last addition.
func controlFiles(change func(t *testing.T, files []object) []object) func(*testing.T, *synthFile) {
	return func(t *testing.T, s *synthFile) {
		var files []object
		var rest []any
		for _, a := range s.file["additions"].([]any) {
			if a := a.(object); a["kind"] == "control" {
				files = append(files, a)
			} else {
				rest = append(rest, a)
			}
		}
		var out []any
		for _, f := range change(t, files) {
			out = append(out, f)
		}
		// By (header, index, log index).
		for i := range out {
			for j := i; j > 0 && at(out[j], "event", "header").(string) < at(out[j-1], "event", "header").(string); j-- {
				out[j], out[j-1] = out[j-1], out[j]
			}
		}
		s.file["additions"] = append(out, rest...)
	}
}

// TestControls: the receipts of CONTROLs (ZKEV1.md 9.3).
func TestControls(t *testing.T) {
	const base = didNotRun
	// logs changes the logs of the second CONTROL, which added a verifier. Its block is the one that the core names, so the
	// core is told of the new one.
	logs := func(change func(l []synthLog, own int) []synthLog) func(*testing.T, *synthFile) {
		return func(t *testing.T, s *synthFile) {
			controlFiles(func(t *testing.T, files []object) []object {
				epochs := at(s.core(), "outcome", "epochs").([]any)
				for _, f := range files {
					event := f["event"].(object)
					old, _ := parseHeader(headerText(event["header"]))
					var step object
					for _, e := range epochs {
						if at(e, "blockHash") == hexOf(old.hash[:]) {
							step = e.(object)
						}
					}
					if step["blockNumber"] != "27" {
						continue
					}
					own := 0
					for _, d := range string(event["logIndex"].(json.Number)) {
						own = 10*own + int(d-'0')
					}
					remake(t, event, func(l []synthLog) []synthLog { return change(l, own) }, nil)
					b, _ := parseHeader(headerText(event["header"]))
					step["blockHash"] = hexOf(b.hash[:])
				}
				return files
			})(t, s)
		}
	}
	added := func(change func(l *synthLog)) func(*testing.T, *synthFile) {
		return logs(func(l []synthLog, own int) []synthLog {
			for i := range l[:own] {
				if l[i].topics[0] == topicVerifierAdded {
					change(&l[i])
				}
			}
			return l
		})
	}
	event := func(f object, place int) object {
		out := object{}
		for k, v := range f["event"].(object) {
			out[k] = v
		}
		out["logIndex"] = place
		return object{"event": out, "format": f["format"], "kind": f["kind"]}
	}
	// twice shows the first CONTROL a second time, in another block whose bytes come after or before.
	twice := func(after bool) func(*testing.T, *synthFile) {
		return controlFiles(func(t *testing.T, files []object) []object {
			first := files[0]["event"].(object)
			for n := 1; n < 60; n++ {
				more := event(files[0], 0)
				again := more["event"].(object)
				again["logIndex"] = first["logIndex"]
				remake(t, again, func(l []synthLog) []synthLog { return append(l, make([]synthLog, n)...) }, nil)
				if (again["header"].(string) > first["header"].(string)) == after {
					return append(files, more)
				}
			}
			t.Fatal("no such block")
			return nil
		})
	}
	runCases(t, []fileCase{
		{"as-it-is", base, func(*testing.T, *synthFile) {}, Verified, ""},
		{"remade", base, logs(func(l []synthLog, _ int) []synthLog { return l }), Verified, ""},
		{"other-account-changes", base, added(func(l *synthLog) { l.from[0] ^= 1 }), Refused, "control_receipt"},
		{"another-account-has-the-same-event", base, logs(func(l []synthLog, own int) []synthLog {
			more := l[0]
			more.from[0] ^= 1
			return append([]synthLog{more}, l...)[:own+2]
		}), Refused, "control_receipt"},
		{"other-verifier", base, added(func(l *synthLog) { l.topics[1][31] ^= 1 }), Refused, "control_receipt"},
		{"verifier-no-address", base, added(func(l *synthLog) { l.topics[1][0] ^= 1 }), Verified, ""},
		{"other-code", base, added(func(l *synthLog) { l.data[0] ^= 1 }), Refused, "control_receipt"},
		{"code-longer", base, added(func(l *synthLog) { l.data = append(l.data, 0) }), Refused, "control_receipt"},
		{"code-shorter", base, added(func(l *synthLog) { l.data = l.data[:31] }), Refused, "control_receipt"},
		{"added-without-topic", base, added(func(l *synthLog) { l.topics = l.topics[:1] }), Refused, "control_receipt"},
		{"added-with-topic-more", base, added(func(l *synthLog) { l.topics = append(l.topics, word{}) }), Refused, "control_receipt"},
		{"removed-in-the-place-of-added", base, added(func(l *synthLog) { l.topics[0], l.data = topicVerifierRemoved, nil }), Refused, "control_receipt"},
		{"removed-in-a-wrong-form", base, added(func(l *synthLog) { l.topics[0] = topicVerifierRemoved }), Refused, "control_receipt"},
		{"no-changes-shown", base, added(func(l *synthLog) { l.topics[0] = word{1} }), Refused, "control_receipt"},
		{"log-without-topics", base, added(func(l *synthLog) { l.topics = nil }), Refused, "control_receipt"},
		{"other-epoch", base, logs(func(l []synthLog, own int) []synthLog { l[own].data[32] ^= 1; return l }), Refused, "control_receipt"},
		{"epoch-missing", base, logs(func(l []synthLog, own int) []synthLog { l[own].data = l[own].data[:32]; return l }), Refused, "control_receipt"},
		{"other-control-event", base, logs(func(l []synthLog, own int) []synthLog { l[own].from[0] ^= 1; return l }), Refused, "control_receipt"},
		{"other-transaction", base, logs(func(l []synthLog, own int) []synthLog { l[own].topics[1][0] ^= 1; return l }), Refused, "control_receipt"},
		{"another-block", base, controlFiles(func(t *testing.T, files []object) []object {
			remake(t, files[0]["event"].(object), func(l []synthLog) []synthLog { return append(l, synthLog{}) }, nil)
			return files
		}), Refused, "control_receipt"},
		{"two-files-for-one", base, twice(true), Refused, "control_receipt"},
		{"two-files-for-one-in-the-other-order", base, twice(false), Refused, "control_receipt"},
		{"one-is-missing", base, controlFiles(func(_ *testing.T, files []object) []object { return files[1:] }), Unverifiable, "control_receipt_missing"},
		{"for-a-leg-that-ran", ranWrapped, func(t *testing.T, s *synthFile) {
			s.file["additions"] = baseFile(t, base).file["additions"].([]any)[:1]
		}, Refused, "control_receipt"},
		{"the-core-forgets-one", base, func(_ *testing.T, s *synthFile) {
			o := s.core()["outcome"].(object)
			o["epochs"] = o["epochs"].([]any)[:2]
		}, Refused, "epoch_history"},
	})
}

// TestControlChanges: the changes that belong to a CONTROL are those since the CONTROL or the creation before it.
func TestControlChanges(t *testing.T) {
	kernel := address{1}
	log := func(topics []word, data []byte) rlpList {
		var l rlpList
		for _, w := range topics {
			l = append(l, w[:])
		}
		return rlpList{kernel[:], l, data}
	}
	v, code := wordOf(7), word{8}
	add, remove := log([]word{topicVerifierAdded, v}, code[:]), log([]word{topicVerifierRemoved, v}, nil)
	control, created := log([]word{topicControlApplied, {}, {}}, make([]byte, 64)), log([]word{topicKernelCreated}, nil)
	broken := log([]word{topicVerifierRemoved, v}, code[:])
	for name, c := range map[string]struct {
		logs []rlpList
		want string
	}{
		"none":            {[]rlpList{control}, ""},
		"both":            {[]rlpList{add, remove, control}, "+-"},
		"after-a-control": {[]rlpList{add, control, remove, control}, "-"},
		"after-creation":  {[]rlpList{add, created, remove, control}, "-"},
		"later-ones":      {[]rlpList{add, control, remove}, "+"},
		"broken":          {[]rlpList{broken, control}, "?"},
		"broken-before":   {[]rlpList{broken, control, add, control}, "+"},
	} {
		e := &included{}
		for i, l := range c.logs {
			e.logs = append(e.logs, enc(l)...)
			if l[1].(rlpList)[0].([]byte)[0] == topicControlApplied[0] && c.want != "+" || name == "broken-before" && i == 3 || name == "later-ones" && i == 1 {
				e.logIndex = uint64(i)
			}
		}
		changes, ok := e.changes(kernel)
		got := ""
		for _, x := range changes {
			got += map[bool]string{true: "+", false: "-"}[x.add]
		}
		if !ok {
			got = "?"
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// TestGroth16Inputs: a public input is below the order of the group. The same input plus the order is another byte string for the
// same proof.
func TestGroth16Inputs(t *testing.T) {
	for _, v := range readRoom(t, "pair-vectors.json").([]any) {
		if at(v, "expect", "verdict") != Verified {
			continue
		}
		var x vector
		if err := json.Unmarshal(canonicalBytes(t, v), &x); err != nil {
			t.Fatal(err)
		}
		if err := x.runPair(); err != nil {
			t.Fatal(err)
		}
		proof := hexText(x.ProofA)
		order, _ := new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
		nonce := new(big.Int).SetBytes(proof[68:100])
		order.Add(order, nonce).FillBytes(proof[68:100])
		x.ProofA = ptr(hexOf(proof))
		if err := x.runPair(); nameOf(err) != "groth16_a" {
			t.Errorf("a nonce above the order: %v", err)
		}
		return
	}
	t.Error("no pair that holds")
}

// TestReleaseTwins: two rows with one anchor differ in four keys at most (ZKEV1.md 5.1). And what a build has to have.
func TestReleaseTwins(t *testing.T) {
	make2 := func(change func(rel, twin object)) error {
		l := readRoom(t, "release-lists/test-only-two-releases.json").(object)
		rel := at(l, "releases", 0).(object)
		row := at(rel, "deployments", 0).(object)
		var rows []object
		for _, role := range []string{"payments", "control"} {
			o := object{}
			for k, v := range row {
				o[k] = v
			}
			delete(o, "allowedExecutorVersions")
			delete(o, "requiredFlags")
			o["statementVersion"], o["role"], o["rules"] = 5, role, []any{object{"level": 2, "version": 9}, object{"level": 0, "version": 10}}
			o["adapter"], o["anchor"] = "0x"+strings.Repeat(map[string]string{"payments": "0a", "control": "0b"}[role], 20), "0x"+strings.Repeat("0c", 20)
			o["intentProgramA"], o["intentProgramB"] = "0x"+strings.Repeat("01", 32), "0x"+strings.Repeat("02", 32)
			o["batchProgramA"], o["batchProgramB"] = "0x"+strings.Repeat("ba", 32), "0x"+strings.Repeat("bb", 32)
			rows = append(rows, o)
		}
		change(rel, rows[1])
		rel["deployments"] = append(rel["deployments"].([]any), rows[0], rows[1])
		_, err := ParseReleaseList(canonicalBytes(t, l))
		return err
	}
	if err := make2(func(_, _ object) {}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"adapter", "adapterCodeHash", "minHeaderHeight", "role", "chainId"} {
		if err := make2(func(_, o object) {
			o[k] = map[string]any{"adapter": "0x" + strings.Repeat("0d", 20), "adapterCodeHash": slotKey(1), "minHeaderHeight": "77", "role": "payments", "chainId": "5"}[k]
		}); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	for _, k := range []string{"aggProgramA", "aggProgramB", "anchorCodeHash", "chainIdHash", "intentProgramA", "intentProgramB", "batchProgramA", "batchProgramB", "lightClientCodeHash",
		"stepProgramA", "stepProgramB", "verifierACodeHash", "verifierBCodeHash"} {
		if make2(func(_, o object) { o[k] = slotKey(99) }) == nil {
			t.Errorf("two rows differ in %s", k)
		}
	}
	for _, k := range []string{"aggProgramA", "aggProgramB"} {
		if make2(func(_, o object) { o[k] = nil }) == nil {
			t.Errorf("one of two rows has no %s", k)
		}
	}
	for _, k := range []string{"lightClient", "verifierA", "verifierB"} {
		if make2(func(_, o object) { o[k] = "0x" + strings.Repeat("0d", 20) }) == nil {
			t.Errorf("two rows differ in %s", k)
		}
	}
	for name, change := range map[string]func(rel, o object){
		"partition":  func(_, o object) { o["partition"] = "another" },
		"rules-less": func(_, o object) { o["rules"] = o["rules"].([]any)[:1] },
		"rules": func(_, o object) {
			o["rules"] = []any{object{"level": 2, "version": 9}, object{"level": 1, "version": 10}}
		},
		"checkpoint": func(_, o object) {
			point := object{}
			for k, v := range o["checkpoint"].(object) {
				point[k] = v
			}
			point["timeNanos"] = "1"
			o["checkpoint"] = point
		},
		"version-4-and-5": func(rel, o object) { at(rel, "deployments", 0).(object)["anchor"] = o["anchor"] },
		"program-A-of-version-4": func(rel, _ object) {
			at(rel, "deployments", 0).(object)["intentProgramA"] = "0x" + strings.Repeat("02", 32)
		},
		"adapter-of-version-4": func(rel, o object) { o["adapter"] = at(rel, "deployments", 0, "adapter") },
		"no-kernels":           func(rel, _ object) { rel["kernels"] = []any{} },
		"offset-too-far":       func(rel, _ object) { at(rel, "kernels", 0).(object)["principalHashOffsets"] = []any{24576} },
		"offset-at-the-end": func(rel, _ object) {
			k := at(rel, "kernels", 0).(object)
			k["controlHashOffsets"] = []any{(len(k["runtimeCode"].(string))-2)/2 - 31}
		},
		"no-offsets": func(rel, _ object) { at(rel, "kernels", 0).(object)["controlHashOffsets"] = []any{} },
	} {
		if make2(change) == nil {
			t.Errorf("%s is taken", name)
		}
	}
	// Programs of a row for version 4 may stand in either place.
	if make2(func(rel, _ object) {
		at(rel, "deployments", 0).(object)["intentProgramB"] = "0x" + strings.Repeat("01", 32)
	}) == nil {
		t.Error("program B of version 4 is program A of version 5")
	}
}

// TestLimits: numbers at the ends of their ranges, and what a caller can leave out.
func TestLimits(t *testing.T) {
	for _, c := range []struct {
		chain string
		epoch uint64
		want  bool
	}{{adiri, 1, true}, {adiri, 0, false}, {"84532", 1, false}} {
		if v := (&verifier{c: &core{chainID: c.chain}, d: &block{epoch: c.epoch}}); v.adiriEpochs() != c.want {
			t.Errorf("chain %s, epoch %d", c.chain, c.epoch)
		}
	}
	last := &block{number: 1<<64 - 1, hash: word{1}, epoch: 3}
	if pairOfEnds([]*block{last, {parent: word{1}, epoch: 4}}, 3) == nil {
		t.Error("block 0 follows the last number")
	}
	if pairOfEnds([]*block{{hash: word{1}, epoch: 3}, {number: 1, parent: word{1}, epoch: 4}}, 3) != nil {
		t.Error("block 1 does not follow block 0")
	}
	size := []byte{0x80, 0x80, 0x80, 0x08}
	if r := (&varReader{b: append(size, make([]byte, 1<<24)...)}); r.lv() != nil || !r.bad {
		t.Error("a field of 2^24 bytes")
	}
	id := [32]byte{}
	for i := 0; i < 4; i++ {
		p := ProofPair{ProgramA: &id, ProgramB: &id, ProofA: []byte{}, ProofB: []byte{}}
		switch i {
		case 0:
			p.ProgramA = nil
		case 1:
			p.ProgramB = nil
		case 2:
			p.ProofA = nil
		case 3:
			p.ProofB = nil
		}
		if err := VerifyPair(p, [][2][32]byte{{id, id}}); nameOf(err) != "stack_missing" {
			t.Errorf("part %d is missing: %v", i, err)
		}
	}
	row, _ := realSteps(t)
	_, text := segmentOf(t, row, []any{})
	if _, ok := readSegment(text, row.chainID, row.lightClient); !ok {
		t.Error("an empty segment is not read")
	}
	for _, bad := range []string{text[:len(text)-1] + `,"zz":1}`, text + " ", text[1:]} {
		if _, ok := readSegment(bad, row.chainID, row.lightClient); ok {
			t.Errorf("read: %s", bad)
		}
	}
}
