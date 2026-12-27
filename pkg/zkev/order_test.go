package zkev

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// twinRow puts a row for the second verifier of the kernel before the row of its first one.
func twinRow(t testing.TB, s *synthFile, change func(row object)) {
	t.Helper()
	list := readRoom(t, "release-lists/test-only-two-releases.json").(object)
	rel := at(list, "releases", 0).(object)
	var rows []any
	for _, d := range rel["deployments"].([]any) {
		if at(d, "chainId") == at(s.core(), "leg", "chainId") {
			twin := object{}
			for k, v := range d.(object) {
				twin[k] = v
			}
			twin["adapter"], twin["adapterCodeHash"] = twinAdapter, twinCode
			change(twin)
			rows = append(rows, twin)
		}
		rows = append(rows, d)
	}
	rel["deployments"] = rows
	l, err := ParseReleaseList(canonicalBytes(t, list))
	if err != nil {
		t.Fatal(err)
	}
	s.list = l
	s.core()["release"].(object)["sha256"] = hexOf(l.releases[0].sha[:])
}

// hiddenAccount finds an address of which a state shows neither what it holds nor that nothing is there.
func hiddenAccount(t testing.TB, state object) string {
	t.Helper()
	b, err := parseHeader(headerText(state["block"]))
	if err != nil {
		t.Fatal(err)
	}
	set := &nodeSet{}
	for _, n := range state["nodes"].([]any) {
		set.hexes = append(set.hexes, headerText(n))
	}
	if err := set.open(); err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i < 256; i++ {
		w := wordOf(i)
		a := lowAddress(w)
		if acc, err := newStateProof(b.stateRoot, set).account(a); err == nil && acc == nil {
			return hexOf(a[:])
		}
	}
	t.Fatal("the state shows every address")
	return ""
}

func stateOf(s *synthFile) object { return lastOf(s.file["additions"]).(object) }

// roomWithout is the archive without its vectors: the bases and the release lists.
func roomWithout(t *testing.T) fstest.MapFS {
	t.Helper()
	room, err := roomFolder()
	if err != nil {
		t.Fatal(err)
	}
	folder := fstest.MapFS{}
	for name, f := range room.(fstest.MapFS) {
		if !strings.HasSuffix(name, "-vectors.json") {
			folder[name] = f
		}
	}
	return folder
}

// TestOrder runs files with two faults on the bases of the room. Verdict, reason and the missing parts are those of the verifier
// in TypeScript, with the corrections that FINDINGS.md names.
func TestOrder(t *testing.T) {
	data, err := os.ReadFile("testdata/order-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	folder := roomWithout(t)
	folder["order-vectors.json"] = &fstest.MapFile{Data: data}
	results, err := RunVectors(folder, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 39 {
		t.Errorf("%d files ran", len(results))
	}
	for _, r := range results {
		t.Run(r.Name, func(t *testing.T) {
			for _, d := range differences(r) {
				t.Error(d)
			}
		})
	}
}

// TestMade runs the files that the author of the verifier in TypeScript made for the rules that both got wrong at first: launch sets and
// CONTROLs that the kernel would refuse, a hidden row, a twin row, too many steps.
func TestMade(t *testing.T) {
	made, err := unpack("testdata/made-vectors.zip")
	if err != nil {
		t.Fatal(err)
	}
	folder := roomWithout(t)
	for name, f := range made.(fstest.MapFS) {
		folder[name] = f
	}
	results, err := RunVectors(folder, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 46 {
		t.Errorf("%d files ran", len(results))
	}
	for _, r := range results {
		t.Run(r.Name, func(t *testing.T) {
			for _, d := range differences(r) {
				t.Error(d)
			}
		})
	}
}

// TestHiddenRow: what stands behind a missing node is not judged, and what stands beside it is (ZKEV1.md 8, 9.2). The record
// of the first of two rows is not shown, so its element is passed over, and the element of the second is taken for the second.
func TestHiddenRow(t *testing.T) {
	for name, c := range map[string]struct {
		change  func(proofs []any) []any
		verdict string
		reason  string
	}{
		"with-its-element":     {func(p []any) []any { return p }, Unverifiable, "state"},
		"without-its-element":  {func(p []any) []any { return p[1:] }, Unverifiable, "state"},
		"the-other-is-missing": {func(p []any) []any { return p[:1] }, Refused, "proof_event_missing"},
	} {
		t.Run(name, func(t *testing.T) {
			s := baseFile(t, "not-executed-proven-after-the-block-cfdc0555")
			twinRow(t, s, func(row object) { row["anchor"] = hiddenAccount(t, stateOf(s)) })
			later := stateOf(s)["later"].(object)
			one := later["proofs"].([]any)[0].(object)
			later["proofs"] = c.change([]any{object{"adapter": twinAdapter, "event": one["event"]}, one})
			if a := s.verify(t, Options{}); a.Verdict != c.verdict || a.ReasonName() != c.reason {
				t.Errorf("got %s %s (%s)", a.Verdict, a.ReasonName(), a.Detail)
			}
		})
	}
}

// TestTwinRow4: a row of version 4 before the named one with the same anchor. Its record needs an element, and then the core
// names the wrong row (ZKEV1.md 9.2, 5).
func TestTwinRow4(t *testing.T) {
	for _, shown := range []bool{false, true} {
		s := baseFile(t, "not-executed-window-later-state-cfdc0555")
		twinRow(t, s, func(object) {})
		want := "proof_event_missing"
		if shown {
			want = "canonical_choice"
			again := object{}
			for k, v := range at(s.core(), "authorization", "event").(object) {
				again[k] = v
			}
			b, err := parseHeader(headerText(again["header"]))
			if err != nil {
				t.Fatal(err)
			}
			state := stateOf(s)
			again["header"] = withRoots(headerText(state["block"]), word{}, b.txRoot, b.receiptRoot)
			state["block"] = again["header"]
			state["later"].(object)["proofs"] = []any{object{"adapter": twinAdapter, "event": again}}
		}
		if a := s.verify(t, Options{}); a.Verdict != Refused || a.ReasonName() != want {
			t.Errorf("shown %v: got %s %s (%s)", shown, a.Verdict, a.ReasonName(), a.Detail)
		}
	}
}

// TestRemoveNobody: the zero address is no verifier, so no CONTROL can remove it (ZKEV1.md 7.4).
func TestRemoveNobody(t *testing.T) {
	s := baseFile(t, didNotRun)
	epochs := at(s.core(), "outcome", "epochs").([]any)
	last := epochs[len(epochs)-1].(object)
	last["changes"] = append(last["changes"].([]any), object{"remove": "0x" + strings.Repeat("00", 20)})
	var keep []any
	for _, a := range s.file["additions"].([]any) {
		if a.(object)["kind"] != "control" {
			keep = append(keep, a)
		}
	}
	s.file["additions"] = keep
	if a := s.verify(t, Options{}); a.Verdict != Refused || a.ReasonName() != "epoch_history" {
		t.Errorf("got %s %s (%s)", a.Verdict, a.ReasonName(), a.Detail)
	}
}
