package zkev

import (
	"strings"
	"testing"
)

const hash0 = "0x0000000000000000000000000000000000000000000000000000000000000000"

func authorityAddition(accounts, hops, nodes int) object {
	list := func(n int, v any) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, v)
		}
		return out
	}
	account := func(hops, nodes int) object {
		return object{"chains": []any{object{"name": "main", "nodes": list(nodes, object{"data": "0x00"})}}, "e1": hash0, "e3": hash0,
			"path": list(hops, object{"hash": hash0, "right": true}), "root": 0, "state": "0x"}
	}
	all := list(accounts, account(0, 0))
	if accounts > 0 {
		all[0] = account(hops, nodes)
	}
	return object{"accounts": all, "core": hash0, "format": formatAddition, "header": object{"appHash": hash0, "aunts": []any{}, "height": "1", "steps": []any{}},
		"kind": "authority", "roots": []any{object{"account": 0, "chain": "main", "hash": hash0}}}
}

// TestContainer: the shape of a zkev-file/1 and the order of the first two steps (ZKEV1.md 3, 8).
func TestContainer(t *testing.T) {
	const unproven = "not-executed-window-not-proven-cfdc0555"
	set := func(additions ...any) func(*testing.T, *synthFile) {
		return func(_ *testing.T, s *synthFile) { s.file["additions"] = append([]any{}, additions...) }
	}
	front := func(additions ...any) func(*testing.T, *synthFile) {
		return func(_ *testing.T, s *synthFile) {
			s.file["additions"] = append(append([]any{}, additions...), s.file["additions"].([]any)...)
		}
	}
	finality := func(level int) object {
		return object{"block": hash0, "core": hash0, "evidence": "0x", "format": formatAddition, "kind": "finality", "level": level}
	}
	unknown := func(kind string) object { return object{"kind": kind} }
	file := func(change func(f object)) func(*testing.T, *synthFile) {
		return func(_ *testing.T, s *synthFile) { change(s.file) }
	}
	runCases(t, []fileCase{
		{"authority", ranWrapped, set(authorityAddition(1, 0, 1)), Verified, ""},
		{"authority-at-the-limits", ranWrapped, set(authorityAddition(maxAuthAccounts, maxAuthHops, 1)), Verified, ""},
		{"authority-many-accounts", ranWrapped, set(authorityAddition(maxAuthAccounts+1, 0, 0)), Unverifiable, "too_large"},
		{"authority-many-hops", ranWrapped, set(authorityAddition(1, maxAuthHops+1, 0)), Unverifiable, "too_large"},
		{"authority-many-nodes", ranWrapped, set(authorityAddition(1, 0, maxAuthNodes+1)), Unverifiable, "too_large"},
		{"authority-twice", ranWrapped, set(authorityAddition(1, 0, 1), authorityAddition(1, 0, 1)), Refused, "authority_form"},
		{"authority-of-a-leg-not-proven", unproven, front(authorityAddition(1, 0, 1)), Refused, "addition_core"},
		{"unknown", ranWrapped, set(unknown("zzz")), Refused, "addition_unknown"},
		{"unknown-reserved", ranWrapped, set(unknown("accumulate")), Refused, "addition_unknown"},
		{"unknown-empty", ranWrapped, set(unknown("")), Refused, "addition_unknown"},
		{"unknown-twice", ranWrapped, set(unknown("a"), unknown("a")), Refused, "addition_unknown"},
		{"unknown-falls", ranWrapped, set(unknown("b"), unknown("a")), Refused, "addition_unknown"},
		{"unknown-before-a-wrong-core", ranWrapped, func(t *testing.T, s *synthFile) {
			s.file["additions"] = []any{unknown("a"), finality(10)}
		}, Refused, "addition_unknown"},
		{"no-kind", ranWrapped, set(object{"a": 1}), Refused, "format"},
		{"kind-number", ranWrapped, set(object{"kind": 1}), Refused, "format"},
		{"kind-two-digits", ranWrapped, set(object{"kind": 11}), Refused, "format"},
		{"addition-text", ranWrapped, set("state"), Refused, "format"},
		{"finality-twice", ranWrapped, set(finality(2), finality(2)), Refused, "format"},
		{"finality-falls", ranWrapped, set(finality(3), finality(2)), Refused, "format"},
		{"finality-level-1", ranWrapped, set(finality(1)), Refused, "finality_invalid"},
		{"additions-object", ranWrapped, file(func(f object) { f["additions"] = object{} }), Refused, "format"},
		{"additions-null", ranWrapped, file(func(f object) { f["additions"] = nil }), Refused, "format"},
		{"segments-number", ranWrapped, file(func(f object) { f["segments"] = 1 }), Refused, "format"},
		{"segments-text", ranWrapped, file(func(f object) { f["segments"] = []any{"abc"} }), Refused, "format"},
		{"key-more", ranWrapped, file(func(f object) { f["zz"] = 1 }), Refused, "format"},
		{"other-release-hash", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["release"].(object)["sha256"] = hash0 }, Refused, "release_unknown"},
		{"other-release-name", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["release"].(object)["id"] = "x" }, Refused, "release_unknown"},
		{"other-chain", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["leg"].(object)["chainId"] = "5" }, Refused, "chain_not_in_release"},
		{"other-leg", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["leg"].(object)["legIndex"] = 1 }, Refused, "leg_mismatch"},
		{"other-kind", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["leg"].(object)["kind"] = 2 }, Refused, "leg_mismatch"},
		{"other-kernel", ranWrapped, func(_ *testing.T, s *synthFile) {
			s.core()["leg"].(object)["kernel"] = "0x" + strings.Repeat("11", 20)
		}, Refused, "leg_mismatch"},
		{"other-transaction", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["leg"].(object)["txHash"] = hash0 }, Refused, "intent_mismatch"},
		{"ran-with-a-parent", ranWrapped, func(_ *testing.T, s *synthFile) {
			s.core()["outcome"].(object)["parent"] = at(s.core(), "outcome", "block")
		}, Refused, "outcome_form"},
		{"ran-with-a-reason", ranWrapped, func(_ *testing.T, s *synthFile) { s.core()["outcome"].(object)["reason"] = "window_passed" }, Refused, "outcome_form"},
		{"ran-with-an-earlier-run", ranWrapped, func(_ *testing.T, s *synthFile) {
			s.core()["outcome"].(object)["afterRun"] = at(s.core(), "outcome", "event")
		}, Refused, "outcome_form"},
		{"did-not-run-without-a-reason", didNotRun, func(_ *testing.T, s *synthFile) { s.core()["outcome"].(object)["reason"] = nil }, Refused, "outcome_form"},
		{"did-not-run-with-an-earlier-run", didNotRun, func(t *testing.T, s *synthFile) {
			s.core()["outcome"].(object)["afterRun"] = at(baseFile(t, ranWrapped).core(), "outcome", "event")
		}, Refused, "outcome_form"},
		{"did-not-run-with-an-event", didNotRun, func(t *testing.T, s *synthFile) {
			s.core()["outcome"].(object)["event"] = at(baseFile(t, ranWrapped).core(), "outcome", "event")
		}, Refused, "outcome_form"},
	})
	// Not canonical, though each known part is: only the scan over the whole text sees it.
	s := baseFile(t, ranWrapped)
	s.file["additions"] = []any{unknown("zzz")}
	for name, old := range map[string]string{"space": `{ "kind":"zzz"}`, "twice": `{"kind":"zzz","kind":"zzz"}`, "number": `{"a":01,"kind":"zzz"}`} {
		text := strings.Replace(string(s.bytes(t)), `{"kind":"zzz"}`, old, 1)
		if a, err := Verify([]byte(text), Options{ReleaseList: s.list}); err != nil || a.ReasonName() != "format" {
			t.Errorf("%s: %v %v", name, a, err)
		}
	}
	for _, text := range []string{"", "1", `"a"`, "[]", "null", "{}", `{"format":"zkev-file/1"}`, `{"a":1,"b":2,"c":3,"format":"zkev-file/1"}`} {
		if a, err := Verify([]byte(text), Options{}); err != nil || a.ReasonName() != "format" || a.EvidenceHash != nil {
			t.Errorf("%s: %v %v", text, a, err)
		}
	}
}

// TestTimes: the window and the 7 days (ZKEV1.md 6.4, 7.3).
func TestTimes(t *testing.T) {
	when := func(time uint64) func(*testing.T, *synthFile) {
		return func(t *testing.T, s *synthFile) {
			outcome := s.core()["outcome"].(object)
			h := withFields(headerText(outcome["block"]), map[int]any{11: trimmed(wordOf(time))})
			outcome["block"], outcome["event"].(object)["header"] = h, h
		}
	}
	base := baseFile(t, ranWrapped)
	in, err := parseIntent(unhex(headerText(at(base.core(), "intent", "transaction"))))
	if err != nil {
		t.Fatal(err)
	}
	legs, _ := parseIndex(in.items[0])
	from, to := legs[0].notBefore, legs[0].notAfter
	runCases(t, []fileCase{
		{"first-second", ranWrapped, when(from), Verified, ""},
		{"last-second", ranWrapped, when(to), Verified, ""},
		{"too-early", ranWrapped, when(from - 1), Refused, "window_rule"},
		{"too-late", ranWrapped, when(to + 1), Refused, "window_rule"},
	})
	for _, c := range []struct {
		time   uint64
		reason string
	}{{to - 604800, ""}, {to - 604801, "time_rule"}, {to + 5, ""}} {
		x := newV5(ranWrapped)
		x.time = c.time
		if a := x.build(t).verify(t, Options{}); a.ReasonName() != c.reason {
			t.Errorf("a header %d s before the end: %s", to-c.time, a.ReasonName())
		}
	}
}
