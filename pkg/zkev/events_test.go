package zkev

import (
	"encoding/json"
	"strings"
	"testing"
)

// baseFile is a base of the room as a zkev-file/1, with the release list of the room.
func baseFile(t testing.TB, name string) *synthFile {
	t.Helper()
	root := readRoom(t, "bases/"+name+".json").(object)
	if root["core"] == nil {
		root = object{"additions": []any{}, "core": root, "format": formatFile, "segments": []any{}}
	}
	list, err := ParseReleaseList(canonicalBytes(t, readRoom(t, "release-lists/test-only-two-releases.json")))
	if err != nil {
		t.Fatal(err)
	}
	return &synthFile{file: root, list: list}
}

func (s *synthFile) core() object { return s.file["core"].(object) }

// remake puts an event with other logs, or another input of its transaction, into a block made for it.
func remake(t testing.TB, event object, logs func([]synthLog) []synthLog, input func([]byte) []byte) {
	t.Helper()
	r := newReader(string(canonicalBytes(t, event)))
	in := r.inclusion()
	if !r.done() || !in.nodes.load() {
		t.Fatal("the event has another shape")
	}
	e, err := in.open()
	if err != nil {
		t.Fatal(err)
	}
	var list []synthLog
	e.eachLog(func(_ uint64, l *logEntry) {
		list = append(list, synthLog{l.address, l.topics, append([]byte{}, l.data...)})
	})
	if logs != nil {
		list = logs(list)
	}
	raw, _ := in.nodes.walk(e.block.txRoot, rlpIndex(in.index))
	if input != nil {
		it, err := rlpWhole(raw[1:])
		if err != nil || raw[0] != 2 {
			t.Fatal("the transaction is not of type 2")
		}
		f, _ := rlpFields(it, 12, 12)
		var out rlpList
		for i, x := range f {
			if i == 7 {
				out = append(out, input(append([]byte{}, x.body...)))
			} else {
				out = append(out, rlpRaw(x.raw))
			}
		}
		raw = append([]byte{2}, enc(out)...)
	}
	for k, v := range synthInclusion(in.header, raw, list, int(in.logIndex)) {
		event[k] = v
	}
}

func setWord(data []byte, i int, v word) { copy(data[32*i:], v[:]) }

// addRow puts a changed copy of the row that the core names into the release, before it or at the end.
func addRow(t testing.TB, s *synthFile, before bool, change func(row object)) {
	t.Helper()
	list := readRoom(t, "release-lists/test-only-two-releases.json").(object)
	rel := at(list, "releases", 0).(object)
	if rel["id"] != at(s.core(), "release", "id") {
		t.Fatal("the base is under another release")
	}
	var rows []any
	for _, d := range rel["deployments"].([]any) {
		if at(d, "chainId") != at(s.core(), "leg", "chainId") || at(d, "adapter") != at(s.core(), "authorization", "adapter") {
			rows = append(rows, d)
			continue
		}
		more := object{}
		for k, v := range d.(object) {
			more[k] = v
		}
		change(more)
		if before {
			rows = append(rows, more, d)
		} else {
			rows = append(rows, d, more)
		}
	}
	rel["deployments"] = rows
	l, err := ParseReleaseList(canonicalBytes(t, list))
	if err != nil {
		t.Fatal(err)
	}
	s.list = l
	s.core()["release"].(object)["sha256"] = hexOf(l.releases[0].sha[:])
}

type fileCase struct {
	name, base string
	change     func(t *testing.T, s *synthFile)
	verdict    string
	reason     string
}

func runCases(t *testing.T, cases []fileCase) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := baseFile(t, c.base)
			c.change(t, s)
			a := s.verify(t, Options{})
			if a.Verdict != c.verdict || a.ReasonName() != c.reason {
				t.Errorf("got %s %s, want %s %s (%s)", a.Verdict, a.ReasonName(), c.verdict, c.reason, a.Detail)
			}
		})
	}
}

// runLogs changes the log of the run, and proofLogs the logs of the proof.
func runLogs(change func(l []synthLog, own int) []synthLog) func(*testing.T, *synthFile) {
	return func(t *testing.T, s *synthFile) {
		outcome := s.core()["outcome"].(object)
		event := outcome["event"].(object)
		own := 0
		for _, d := range string(event["logIndex"].(json.Number)) {
			own = 10*own + int(d-'0')
		}
		remake(t, event, func(l []synthLog) []synthLog { return change(l, own) }, nil)
		outcome["block"] = event["header"]
	}
}

func proofLogs(change func(l []synthLog) []synthLog) func(*testing.T, *synthFile) {
	return func(t *testing.T, s *synthFile) {
		remake(t, at(s.core(), "authorization", "event").(object), change, nil)
	}
}

func proofInput(change func([]byte) []byte) func(*testing.T, *synthFile) {
	return func(t *testing.T, s *synthFile) {
		remake(t, at(s.core(), "authorization", "event").(object), nil, change)
	}
}

const ranDirect = "executed-cfdc0555"

// TestEvents: the logs of the run and of the proof (ZKEV1.md 6.1, 6.2, 6.5, 7.3, A.5).
func TestEvents(t *testing.T) {
	run := func(change func(l *synthLog)) func(*testing.T, *synthFile) {
		return runLogs(func(l []synthLog, own int) []synthLog { change(&l[own]); return l })
	}
	wide := word{0: 1, 31: 1}
	above := word{23: 1}
	proof := func(i int, change func(l *synthLog)) func(*testing.T, *synthFile) {
		return proofLogs(func(l []synthLog) []synthLog { change(&l[i]); return l })
	}
	value := func(log, i int, v word) func(*testing.T, *synthFile) {
		return proof(log, func(l *synthLog) { setWord(l.data, i, v) })
	}
	same := func(*testing.T, *synthFile) {}
	const w = ranWrapped
	runCases(t, []fileCase{
		{"as-it-is", w, same, Verified, ""},
		{"run-remade", w, run(func(*synthLog) {}), Verified, ""},
		{"run-longer-data", w, run(func(l *synthLog) { l.data = append(l.data, 1) }), Verified, ""},
		{"run-other-log-of-the-kernel", w, runLogs(func(l []synthLog, own int) []synthLog {
			return append(l, synthLog{l[own].from, nil, nil})
		}), Verified, ""},
		{"run-other-kernel", w, run(func(l *synthLog) { l.from[0] ^= 1 }), Refused, "executed_log"},
		{"run-other-event", w, run(func(l *synthLog) { l.topics[0] = topicControlApplied }), Refused, "executed_log"},
		{"run-other-transaction", w, run(func(l *synthLog) { l.topics[1][0] ^= 1 }), Refused, "executed_log"},
		{"run-topic-more", w, run(func(l *synthLog) { l.topics = append(l.topics, word{}) }), Refused, "executed_log"},
		{"run-topic-less", w, run(func(l *synthLog) { l.topics = l.topics[:2] }), Refused, "executed_log"},
		{"run-no-topic", w, run(func(l *synthLog) { l.topics = nil }), Refused, "executed_log"},
		{"run-short-data", w, run(func(l *synthLog) { l.data = l.data[:31] }), Refused, "executed_log"},
		{"run-other-leaf", w, run(func(l *synthLog) { l.data[0] ^= 1 }), Refused, "executed_log"},
		{"run-verifier-no-address", w, run(func(l *synthLog) { l.topics[2][0] = 1 }), Refused, "executed_log"},
		{"run-other-adapter-of-the-release", w, func(t *testing.T, s *synthFile) {
			other := address{7}
			addRow(t, s, false, func(row object) {
				row["adapter"], row["anchor"] = hexOf(other[:]), "0x"+strings.Repeat("22", 20)
			})
			run(func(l *synthLog) { l.topics[2] = wordOfAddress(other) })(t, s)
		}, Refused, "canonical_choice"},
		{"run-verifier-of-nobody", w, run(func(l *synthLog) { l.topics[2] = wordOf(7) }), Refused, "authorization_status"},

		{"proof-remade", w, proofLogs(nil), Verified, ""},
		{"proof-other-anchor", w, proof(0, func(l *synthLog) { l.from[0] ^= 1 }), Refused, "intent_proven_log"},
		{"proof-other-event", w, proof(0, func(l *synthLog) { l.topics[0][0] ^= 1 }), Refused, "intent_proven_log"},
		{"proof-other-transaction", w, proof(0, func(l *synthLog) { l.topics[1][0] ^= 1 }), Refused, "intent_proven_log"},
		{"proof-topic-more", w, proof(0, func(l *synthLog) { l.topics = append(l.topics, word{}) }), Refused, "intent_proven_log"},
		{"proof-word-more", w, proof(0, func(l *synthLog) { l.data = append(l.data, make([]byte, 32)...) }), Refused, "intent_proven_log"},
		{"proof-byte-more", w, proof(0, func(l *synthLog) { l.data = append(l.data, 0) }), Refused, "intent_proven_log"},
		{"proof-word-less", w, proof(0, func(l *synthLog) { l.data = l.data[:128] }), Refused, "intent_proven_log"},
		{"proof-alone", w, proofLogs(func(l []synthLog) []synthLog { return l[:1] }), Refused, "intent_proven_log"},
		{"proof-second-log-later", w, proofLogs(func(l []synthLog) []synthLog { return []synthLog{l[0], l[0], l[1]} }), Refused, "intent_proven_log"},
		{"headers-other-anchor", w, proof(1, func(l *synthLog) { l.from[0] ^= 1 }), Refused, "intent_proven_log"},
		{"headers-other-transaction", w, proof(1, func(l *synthLog) { l.topics[1][0] ^= 1 }), Refused, "intent_proven_log"},
		{"headers-word-more", w, proof(1, func(l *synthLog) { l.data = append(l.data, make([]byte, 32)...) }), Refused, "intent_proven_log"},
		{"headers-of-version-5", w, proof(1, func(l *synthLog) { l.topics[0], l.data = topicIntentLedgerHeader, l.data[:96] }), Refused, "intent_proven_log"},

		{"height-0", w, value(0, 1, word{}), Refused, "header_height"},
		{"height-wide", w, value(0, 1, above), Refused, "header_height"},
		{"account", w, proof(0, func(l *synthLog) { l.topics[2][0] ^= 1 }), Refused, "statement_account"},
		{"entry", w, value(0, 0, wide), Refused, "leaf_mismatch"},
		{"word-10", w, value(0, 2, above), Refused, "statement_range"},
		{"executor-0", w, value(0, 4, word{}), Refused, "executor_version"},
		{"executor-8", w, value(0, 4, wordOf(8)), Refused, "executor_version"},
		{"executor-wide", w, value(0, 4, word{0: 1, 31: 9}), Refused, "executor_version"},
		{"flags-wide", w, value(0, 3, word{0: 1, 31: 29}), Refused, "flags_unknown"},
		{"flags-2", w, value(0, 3, wordOf(31)), Refused, "flags_unknown"},
		{"flags-32", w, value(0, 3, wordOf(61)), Refused, "flags_unknown"},
		{"flags-without-1", w, value(0, 3, wordOf(28)), Refused, "flags_required"},
		{"flags-without-4", w, value(0, 3, wordOf(25)), Refused, "flags_required"},
		{"flags-without-8", w, value(0, 3, wordOf(21)), Refused, "flags_required"},
		{"flags-without-16", w, value(0, 3, wordOf(13)), Refused, "flags_required"},
		{"ledger-height-wide", w, value(1, 0, above), Refused, "header_height"},
		{"ledger-hash", w, value(1, 1, wide), Refused, "header_hash"},
		{"second-ledger-height-wide", w, value(1, 2, above), Refused, "header_height"},
		{"second-ledger-hash", w, value(1, 3, wide), Refused, "header_hash"},

		{"direct-remade", ranDirect, proofInput(func(b []byte) []byte { return b }), Verified, ""},
		{"direct-entry", ranDirect, value(0, 0, wide), Refused, "intent_proven_log"},
		{"direct-height", ranDirect, value(0, 1, wide), Refused, "intent_proven_log"},
		{"direct-word-10", ranDirect, value(0, 2, wide), Refused, "intent_proven_log"},
		{"direct-flags", ranDirect, value(0, 3, wide), Refused, "intent_proven_log"},
		{"direct-executor", ranDirect, value(0, 4, wide), Refused, "intent_proven_log"},
		{"direct-account", ranDirect, proof(0, func(l *synthLog) { l.topics[2][0] ^= 1 }), Refused, "intent_proven_log"},
		{"direct-ledger-height", ranDirect, value(1, 0, wide), Refused, "intent_proven_log"},
		{"direct-ledger-hash", ranDirect, value(1, 1, wide), Refused, "intent_proven_log"},
		{"direct-second-height", ranDirect, value(1, 2, wide), Refused, "intent_proven_log"},
		{"direct-second-hash", ranDirect, value(1, 3, wide), Refused, "intent_proven_log"},
	})
	// The statement of a direct call. The public values begin after the selector, three offsets and a length.
	const start = 4 + 4*32
	statement := func(i int, v word) func(*testing.T, *synthFile) {
		return proofInput(func(b []byte) []byte { setWord(b[start:], i, v); return b })
	}
	changed := func(i int) func(*testing.T, *synthFile) {
		return proofInput(func(b []byte) []byte { b[start+32*i+31] ^= 1; return b })
	}
	runCases(t, []fileCase{
		{"id-of-version-1", ranDirect, statement(0, statementIDs[1]), Refused, "statement_version"},
		{"id-of-version-3", ranDirect, statement(0, statementIDs[3]), Refused, "statement_version"},
		{"id-of-version-5", ranDirect, statement(0, statementIDs[5]), Refused, "statement_id"},
		{"id", ranDirect, changed(0), Refused, "statement_id"},
		{"version", ranDirect, changed(1), Refused, "guest_version"},
		{"partition", ranDirect, changed(2), Refused, "chain_id_hash"},
		{"header", ranDirect, changed(4), Refused, "groth16_a"},
		{"chain", ranDirect, changed(5), Refused, "statement_chain"},
		{"anchor", ranDirect, changed(6), Refused, "statement_anchor"},
		{"transaction", ranDirect, changed(8), Refused, "statement_tx"},
		{"word-13", ranDirect, changed(13), Refused, "statement_range"},
		{"word-14", ranDirect, changed(14), Refused, "statement_account"},
	})
	// What is not the canonical call, with the right lengths, is wrapped: the contracts looked at the proof.
	for name, change := range map[string]func([]byte) []byte{
		"byte-after":    func(b []byte) []byte { return append(b, 0) },
		"other-call":    func(b []byte) []byte { b[0] ^= 1; return b },
		"offset":        func(b []byte) []byte { b[4+31] ^= 0x20; return b },
		"cut":           func(b []byte) []byte { return b[:len(b)-1] },
		"no-input":      func(b []byte) []byte { return nil },
		"proof-B-short": func(b []byte) []byte { return b[:len(b)-32] },
	} {
		s := baseFile(t, ranDirect)
		proofInput(change)(t, s)
		if a := s.verify(t, Options{}); a.Verdict != Verified || !has(a.Trust, "proof_checked_by_contract") {
			t.Errorf("%s: %s %s, trust %v", name, a.Verdict, a.ReasonName(), a.Trust)
		}
	}
	a := baseFile(t, ranDirect).verify(t, Options{})
	if a.Verdict != Verified || has(a.Trust, "proof_checked_by_contract") || a.KernelCall() == "" {
		t.Errorf("the direct call: %s, trust %v", a.Verdict, a.Trust)
	}
}

// TestLengths: a canonical call whose public values or proofs have another length is wrapped (ZKEV1.md 6.2).
func TestLengths(t *testing.T) {
	a := address{1}
	call := func(version uint64, sizes ...int) *transaction {
		input, body := append([]byte{}, selectorProve4...), []byte(nil)
		for _, n := range sizes {
			input = append(input, wordBytes(uint64(96+len(body)))...)
			body = append(body, abiPad(make([]byte, n))...)
		}
		return &transaction{known: true, to: a[:], input: append(input, body...)}
	}
	v := &verifier{row: &deployment{version: 4, anchor: a}}
	if v.directProof(call(4, 608, 356, 260)) == nil {
		t.Error("the right lengths are not direct")
	}
	for _, s := range [][]int{{576, 356, 260}, {609, 356, 260}, {608, 355, 260}, {608, 357, 260}, {608, 356, 259}, {608, 356, 261}, {544, 356, 260}} {
		if v.directProof(call(4, s...)) != nil {
			t.Errorf("%v is direct", s)
		}
	}
	x := call(4, 608, 356, 260)
	x.to = append(append([]byte{}, a[:19]...), 1)
	if v.directProof(x) != nil {
		t.Error("a call of another account is direct")
	}
	x = call(4, 608, 356, 260)
	x.known = false
	if v.directProof(x) != nil {
		t.Error("a call of an unknown type is direct")
	}
}

// TestAuthorizationForm: what is there and what is null for each status (ZKEV1.md 6.5).
func TestAuthorizationForm(t *testing.T) {
	const unproven = "not-executed-window-not-proven-cfdc0555"
	donor := baseFile(t, ranWrapped).core()["authorization"].(object)
	receipt := baseFile(t, unproven).core()["authorization"].(object)["accumulateReceipt"]
	put := func(key string, v any) func(*testing.T, *synthFile) {
		return func(_ *testing.T, s *synthFile) { s.core()["authorization"].(object)[key] = v }
	}
	var cases []fileCase
	for _, k := range []string{"adapter", "anchor", "event", "lightClient", "steps"} {
		cases = append(cases, fileCase{"proven-without-" + k, ranWrapped, put(k, nil), Refused, "authorization_form"},
			fileCase{"not-proven-with-" + k, unproven, put(k, donor[k]), Refused, "authorization_form"})
	}
	other := func(key string) func(*testing.T, *synthFile) { return put(key, "0x"+strings.Repeat("11", 20)) }
	runCases(t, append(cases,
		fileCase{"proven-with-receipt", ranWrapped, put("accumulateReceipt", receipt), Refused, "authorization_form"},
		fileCase{"not-proven-without-receipt", unproven, put("accumulateReceipt", nil), Refused, "authorization_form"},
		fileCase{"adapter", ranWrapped, other("adapter"), Refused, "adapter_not_in_release"},
		fileCase{"anchor", ranWrapped, other("anchor"), Refused, "anchor_not_in_release"},
		fileCase{"light-client", ranWrapped, other("lightClient"), Refused, "light_client_not_in_release"},
	))
}

// TestStatus: the status of a leg that did not run, against the verifiers that the kernel had (ZKEV1.md 6.5).
func TestStatus(t *testing.T) {
	list := readRoom(t, "core-vectors.json").([]any)
	seen := map[any]bool{}
	for _, v := range list {
		name, ok := at(v, "base").(string)
		if !ok || !strings.HasPrefix(name, "not-executed") || strings.Contains(name, "/") || at(v, "name") != name || at(v, "expect", "verdict") != Verified {
			continue
		}
		s := baseFile(t, name)
		authorization := s.core()["authorization"].(object)
		status := authorization["status"]
		if status == statusProven || seen[status] {
			continue
		}
		seen[status] = true
		if a := s.verify(t, Options{}); a.Verdict != Verified {
			t.Fatalf("%s: %s", name, a.ReasonName())
		}
		authorization["status"] = map[any]string{statusNotProven: statusNotInRelease, statusNotInRelease: statusNotProven}[status]
		if a := s.verify(t, Options{}); a.ReasonName() != "authorization_status" {
			t.Errorf("%s with the other status: %s %s", name, a.Verdict, a.ReasonName())
		}
	}
	if len(seen) != 2 {
		t.Errorf("the bases have the statuses %v", seen)
	}
}

// TestRunShownTwice: the run of the earlier leg, once in the core and once after the block (ZKEV1.md 9.2, 4).
func TestRunShownTwice(t *testing.T) {
	const base = "not-executed-window-after-tx-ran-later-state-synthetic"
	s := baseFile(t, base)
	all := s.file["additions"].([]any)
	state := all[len(all)-1].(object)
	again := object{}
	for k, v := range at(s.core(), "outcome", "afterRun").(object) {
		again[k] = v
	}
	run, err := parseHeader(headerText(again["header"]))
	if err != nil {
		t.Fatal(err)
	}
	// The same transaction again, in the block of the state.
	again["header"] = withRoots(headerText(state["block"]), word{}, run.txRoot, run.receiptRoot)
	state["block"] = again["header"]
	state["later"].(object)["afterRun"] = again
	if a := s.verify(t, Options{}); a.ReasonName() != "after_tx_unproven" {
		t.Errorf("got %s %s", a.Verdict, a.ReasonName())
	}
}

// TestRecordsNodes: every node of a records file is needed (ZKEV1.md 9.4).
func TestRecordsNodes(t *testing.T) {
	s := baseFile(t, "executed-wrapped-step-cfdc0555")
	done := false
	for _, a := range s.file["additions"].([]any) {
		a := a.(object)
		if a["kind"] != "records" {
			continue
		}
		nodes := [][]byte{enc(rlpList{[]byte{0x20, 1}, make([]byte, 40)})}
		for _, n := range a["nodes"].([]any) {
			nodes = append(nodes, unhex(headerText(n)))
		}
		a["nodes"], done = anyList(sortedNodes(nodes)), true
	}
	if a := s.verify(t, Options{}); !done || a.ReasonName() != "node_unused" {
		t.Errorf("got %s %s", a.Verdict, a.ReasonName())
	}
}

// TestRunOfAnother: the runs of a leg and of the leg before it carry the hash of their transaction.
func TestRunOfAnother(t *testing.T) {
	other := func(own int) func(l []synthLog) []synthLog {
		return func(l []synthLog) []synthLog { l[own].topics[1][0] ^= 1; return l }
	}
	place := func(event object) int {
		n, err := event["logIndex"].(json.Number).Int64()
		if err != nil {
			t.Fatal(err)
		}
		return int(n)
	}
	runCases(t, []fileCase{
		{"run", ranWrapped, func(t *testing.T, s *synthFile) {
			event := at(s.core(), "outcome", "event").(object)
			remake(t, event, other(place(event)), nil)
			s.core()["outcome"].(object)["block"] = event["header"]
		}, Refused, "executed_log"},
		{"earlier-leg", "not-executed-window-after-tx-ran-later-state-synthetic", func(t *testing.T, s *synthFile) {
			event := at(s.core(), "outcome", "afterRun").(object)
			remake(t, event, other(place(event)), nil)
		}, Refused, "after_tx_unproven"},
	})
}

// TestProvenAndOpen: a proven intent whose outcome is not shown does not meet the requirement "proven".
func TestProvenAndOpen(t *testing.T) {
	for _, open := range []bool{false, true} {
		s := baseFile(t, "not-executed-window-cfdc0555")
		if open {
			s.file["additions"] = []any{}
		}
		a := s.verify(t, Options{Require: []string{"proven"}})
		met := true
		for _, c := range a.Checks {
			if c.ID == "require" && c.Reason != nil {
				met = *c.Reason != "not_proven"
			}
		}
		if met == open || (a.Verdict == Verified) == open {
			t.Errorf("open %v: %s %s, met %v", open, a.Verdict, a.ReasonName(), met)
		}
	}
}
