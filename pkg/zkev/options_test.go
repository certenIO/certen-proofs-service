package zkev

import (
	"encoding/json"
	"math/big"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestImports: nothing but the standard library, golang.org/x/crypto (keccak, and what it needs of golang.org/x/sys) and
// gnark-crypto with what it needs; nothing else of this repository.
func TestImports(t *testing.T) {
	const module = "github.com/certen/proofs-service/"
	list := func(args ...string) []string {
		out, err := exec.Command("go", append([]string{"list"}, args...)...).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(out))
	}
	allowed := []string{"golang.org/x/crypto/", "golang.org/x/sys/", "github.com/consensys/gnark-crypto/", "github.com/bits-and-blooms/bitset"}
	for target, own := range map[string][]string{".": {module + "pkg/zkev"}, "../../cmd/proofverify": {module + "pkg/zkev", module + "cmd/proofverify"}} {
		deps := list("-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", target)
		if len(deps) < 3 {
			t.Fatalf("%s: go list gave %v", target, deps)
		}
		for _, d := range deps {
			ok := has(own, d)
			for _, a := range allowed {
				ok = ok || strings.HasPrefix(d, a)
			}
			if !ok {
				t.Errorf("%s needs %s", target, d)
			}
		}
	}
	for _, d := range list("-f", `{{join .Imports "\n"}}`, ".") {
		if strings.Contains(d, ".") && d != "golang.org/x/crypto/sha3" && !strings.HasPrefix(d, "github.com/consensys/gnark-crypto/") {
			t.Errorf("the package imports %s", d)
		}
		if d == "net" || strings.HasPrefix(d, "net/") || d == "os" || d == "unsafe" {
			t.Errorf("the package imports %s", d)
		}
	}
}

// TestKeys: the names of the two verifying keys, computed from the points that are built in (public-inputs.md 2 and 3).
func TestKeys(t *testing.T) {
	if got := hexOf(riscKeyDigest[:]); got != "0x18301ef2b357cbc41fbfb3ca5ba6bf0dc0711255eab37666f6b3672d44bf553a" {
		t.Errorf("the key of RISC Zero has the digest %s", got)
	}
	if got := hexOf(riscSelector[:]); got != "0xe71e6620" {
		t.Errorf("the selector of RISC Zero is %s", got)
	}
	if got := hexOf(sp1VerifierHash[:4]); got != "0x4388a21c" {
		t.Errorf("the selector of SP1 is %s", got)
	}
}

func slotKey(n uint64) string { w := wordOf(n); return hexOf(w[:]) }

// slotsFile is a leg that ran, in a block whose state holds one account with two slots.
func slotsFile(t testing.TB) (*synthFile, address, address) {
	s := newV5(ranWrapped).build(t)
	core := s.file["core"].(object)
	there, away := address{19: 1}, address{19: 2}
	// More accounts, so that the way to the account has a node of its own that can be missing.
	accounts := map[address]synthAccount{there: {code: word{1}, slots: map[word]word{wordOf(1): wordOf(77), wordOf(2): {1}, wordOf(3): wordOf(5)}}}
	for i := byte(0); i < 40; i++ {
		accounts[address{0: i, 1: 9}] = synthAccount{code: word{2}}
	}
	root, all := synthState(accounts)
	header := withRoots(headerText(at(core, "outcome", "block")), root, word{}, word{})
	outcome := core["outcome"].(object)
	outcome["block"] = header
	outcome["event"].(object)["header"] = header
	wanted := []any{object{"address": hexOf(there[:]), "slots": []any{slotKey(1), slotKey(2), slotKey(9)}},
		object{"address": hexOf(away[:]), "slots": []any{slotKey(1)}}}
	used := &nodeSet{hexes: bareHex(all)}
	if !used.load() {
		t.Fatal("the nodes do not rise")
	}
	p := newStateProof(root, used)
	for _, a := range []address{there, away} {
		for _, k := range []uint64{1, 2, 9} {
			if r, err := p.slot(a, wordOf(k)); err != nil || !r.known {
				t.Fatal("the state made here cannot be read")
			}
		}
	}
	var nodes [][]byte
	for _, n := range used.byHash {
		if n.used {
			nodes = append(nodes, n.bytes)
		}
	}
	s.file["additions"] = []any{object{"accounts": wanted, "core": "", "format": "zkev-add/1", "kind": "slots", "nodes": anyList(sortedNodes(nodes))}}
	return s, there, away
}

func bareHex(in []string) (out []string) {
	for _, s := range in {
		out = append(out, s[2:])
	}
	return out
}

func anyList(in []string) (out []any) {
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// TestSlots is ZKEV1.md 9.8.
func TestSlots(t *testing.T) {
	expect := func(a address, k, v uint64) ExpectedSlot {
		return ExpectedSlot{Account: "0x" + strings.ToUpper(hexOf(a[:])[2:]), Slot: slotKey(k), Value: slotKey(v)}
	}
	results := func(a *Answer) string {
		var out []string
		for _, s := range a.ExpectedState {
			line := s.Result
			if s.Found != nil {
				line += " " + *s.Found
			}
			if s.Why != nil {
				line += " " + *s.Why
			}
			out = append(out, line)
		}
		return strings.Join(out, ", ")
	}
	s, there, away := slotsFile(t)
	all := []ExpectedSlot{expect(there, 1, 77), expect(there, 1, 78), expect(there, 9, 0), expect(away, 1, 0), expect(away, 1, 3),
		expect(there, 3, 5), expect(there, 1, 77)}
	a := s.verify(t, Options{ExpectedState: all})
	zero := slotKey(0)
	want := "met, not_met " + slotKey(77) + ", met, met, not_met " + zero + ", not_shown not_given, met"
	if got := results(a); a.Verdict != Verified || got != want || a.ExitCode() != ExitSlotNotAsHeld || !has(a.NotShown, "slot_writer") {
		t.Errorf("got %s %s, exit %d, %s, want %s", a.Verdict, a.Detail, a.ExitCode(), got, want)
	}
	if a.ExpectedState[0].Account != hexOf(there[:]) {
		t.Errorf("the account is %s", a.ExpectedState[0].Account)
	}
	if a = s.verify(t, Options{ExpectedState: all[:1]}); a.ExitCode() != ExitVerified {
		t.Errorf("exit %d", a.ExitCode())
	}
	if a = s.verify(t, Options{ExpectedState: all[5:6]}); a.ExitCode() != ExitSlotNotAsHeld || has(a.NotShown, "slot_writer") {
		t.Errorf("exit %d, %v", a.ExitCode(), a.NotShown)
	}
	// Without the blocks there is nothing to say of a slot.
	b, err := Verify(s.bytes(t), Options{ReleaseList: s.list, ExpectedState: all[:1]})
	if err != nil || b.Verdict != Unverifiable || results(b) != "not_shown not_verified" {
		t.Errorf("got %v %v", b, err)
	}

	slots := func(s *synthFile) object { return s.file["additions"].([]any)[0].(object) }
	refused := func(name string, change func(o object, s *synthFile), verdict, reason string) *Answer {
		t.Helper()
		s, _, _ := slotsFile(t)
		change(slots(s), s)
		a := s.verify(t, Options{ExpectedState: all[:1]})
		if a.Verdict != verdict || a.ReasonName() != reason {
			t.Errorf("%s: got %s %s, want %s %s", name, a.Verdict, a.ReasonName(), verdict, reason)
		}
		return a
	}
	n := len(slots(s)["nodes"].([]any))
	for i := 0; i < n; i++ {
		a := refused("missing-node", func(o object, _ *synthFile) {
			l := o["nodes"].([]any)
			o["nodes"] = append(l[:i:i], l[i+1:]...)
		}, Verified, "")
		if c := a.Checks[len(a.Checks)-2]; c.ID != "slots" || c.Verdict != Unverifiable || *c.Reason != "slot_nodes_missing" {
			t.Errorf("without node %d the check is %v", i, c)
		}
		s, _, _ := slotsFile(t)
		l := slots(s)["nodes"].([]any)
		slots(s)["nodes"] = append(l[:i:i], l[i+1:]...)
		if a = s.verify(t, Options{}); a.Verdict != Verified || a.ExitCode() != ExitVerified || a.Detail != "The outcome is shown. Still open: a part of the proof of a storage slot is missing." {
			t.Errorf("without node %d and with no slot asked for: %s, exit %d, %s", i, a.Verdict, a.ExitCode(), a.Detail)
		}
	}
	refused("nothing-named", func(o object, _ *synthFile) { o["accounts"] = []any{} }, Refused, "format")
	refused("no-slot", func(o object, _ *synthFile) { at(o, "accounts", 0).(object)["slots"] = []any{} }, Refused, "format")
	refused("slot-twice", func(o object, _ *synthFile) {
		at(o, "accounts", 0).(object)["slots"] = []any{slotKey(1), slotKey(1)}
	}, Refused, "format")
	refused("account-twice", func(o object, _ *synthFile) {
		l := o["accounts"].([]any)
		o["accounts"] = []any{l[0], l[0]}
	}, Refused, "format")
	refused("not-needed", func(o object, _ *synthFile) { o["accounts"] = o["accounts"].([]any)[1:] }, Refused, "node_unused")
	refused("two-additions", func(o object, s *synthFile) { s.file["additions"] = []any{o, o} }, Refused, "format")
	refused("1025-slots", func(o object, _ *synthFile) {
		var l []any
		for i := uint64(0); i < 1025; i++ {
			l = append(l, slotKey(i))
		}
		at(o, "accounts", 0).(object)["slots"] = l
	}, Unverifiable, "too_large")

	// A leg that did not run has no such addition.
	d := newV5(didNotRun).build(t)
	add := slots(s)
	list := d.file["additions"].([]any)
	d.file["additions"] = append(list[:len(list)-1:len(list)-1], add, list[len(list)-1])
	if a := d.verify(t, Options{}); a.ReasonName() != "addition_core" {
		t.Errorf("slots of a leg that did not run: %s", a.ReasonName())
	}
}

type moduleFunc func(FinalityClaim) (Judgement, string)

func (f moduleFunc) Judge(c FinalityClaim) (Judgement, string) { return f(c) }

// TestFinality is ZKEV1.md 9.1: levels, a module that cannot judge, one that says no, and the caller's word beside it.
func TestFinality(t *testing.T) {
	s := newV5(ranWrapped).build(t)
	base, err := Verify(s.bytes(t), Options{ReleaseList: s.list})
	if err != nil || len(base.Blocks) != 2 {
		t.Fatalf("%v %v", base, err)
	}
	proofs := func(levels ...int) {
		var l []any
		for i, b := range []int{0, 1} {
			if levels[i] > 0 {
				l = append(l, object{"block": base.Blocks[b].Hash, "core": "", "evidence": "0x0" + dec(uint64(b)), "format": "zkev-add/1",
					"kind": "finality", "level": levels[i]})
			}
		}
		if len(l) == 2 && at(l, 0, "block").(string) > at(l, 1, "block").(string) {
			l[0], l[1] = l[1], l[0]
		}
		s.file["additions"] = l
	}
	module := func(j Judgement) FinalityModule {
		return moduleFunc(func(c FinalityClaim) (Judgement, string) {
			b := base.Blocks[c.Evidence[0]]
			if hexOf(c.Hash[:]) != b.Hash || dec(c.Number) != b.Number || c.ChainID != "84532" || keccak(c.Header) != c.Hash {
				t.Errorf("the claim is %v", c)
			}
			return j, "somebody"
		})
	}
	own := func(blocks ...int) (out []TrustedBlock) {
		for _, b := range blocks {
			out = append(out, TrustedBlock{"84532", base.Blocks[b].Hash})
		}
		return out
	}
	check := func(name string, o Options, verdict, reason string, basis Basis) *Answer {
		t.Helper()
		o.ReleaseList = s.list
		a, err := Verify(s.bytes(t), o)
		if err != nil {
			t.Fatal(err)
		}
		if a.Verdict != verdict || a.ReasonName() != reason || a.Block != basis {
			t.Errorf("%s: got %s %s %v, want %s %s %v", name, a.Verdict, a.ReasonName(), a.Block, verdict, reason, basis)
		}
		return a
	}
	proofs(2, 3)
	a := check("both", Options{Finality: module(Holds), Require: []string{"finality:2"}}, Verified, "", Basis{"finality", 2})
	if len(a.Finality) != 2 || a.Finality[0].RestsOn != "somebody" {
		t.Errorf("finality is %v", a.Finality)
	}
	check("level", Options{Finality: module(Holds), Require: []string{"finality:3"}}, Unverifiable, "finality_level", Basis{"finality", 2})
	check("false", Options{Finality: module(DoesNotHold)}, Refused, "finality_invalid", Basis{"none", 1})
	a = check("no-module", Options{}, Unverifiable, "finality_not_judged", Basis{"none", 1})
	if !has(a.NotShown, "finality_not_judged") {
		t.Errorf("not shown is %v", a.NotShown)
	}
	a = check("no-module-and-the-caller", Options{TrustedBlocks: own(0, 1)}, Verified, "", Basis{"caller", 1})
	if !has(a.NotShown, "finality_not_judged") || !has(a.Trust, "block_from_caller") {
		t.Errorf("not shown is %v, trust %v", a.NotShown, a.Trust)
	}
	proofs(3, 0)
	check("one", Options{Finality: module(Holds)}, Unverifiable, "block_authentication", Basis{"none", 1})
	check("one-and-the-caller", Options{Finality: module(Holds), TrustedBlocks: own(1)}, Verified, "", Basis{"caller", 1})
	check("another-chain", Options{TrustedBlocks: []TrustedBlock{{"1", base.Blocks[0].Hash}}}, Refused, "block_authentication", Basis{"none", 1})
	s.file["additions"] = []any{object{"block": slotKey(3), "core": "", "evidence": "0x00", "format": "zkev-add/1", "kind": "finality", "level": 2}}
	check("another-block", Options{Finality: moduleFunc(func(FinalityClaim) (Judgement, string) { return Holds, "" })}, Refused,
		"finality_invalid", Basis{"none", 1})
}

// TestCaller: what is wrong with the words of the caller is no answer.
func TestCaller(t *testing.T) {
	hash := slotKey(1)
	for name, o := range map[string]Options{
		"require":          {Require: []string{"signed"}},
		"require-empty":    {Require: []string{""}},
		"block-hash":       {TrustedBlocks: []TrustedBlock{{"1", "0x01"}}},
		"block-bare":       {TrustedBlocks: []TrustedBlock{{"1", hash[2:]}}},
		"block-chain":      {TrustedBlocks: []TrustedBlock{{"0x1", hash}}},
		"block-chain-0":    {TrustedBlocks: []TrustedBlock{{"01", hash}}},
		"slot":             {ExpectedState: []ExpectedSlot{{hash, hash, hash}}},
		"block-chain-wide": {TrustedBlocks: []TrustedBlock{{new(big.Int).Lsh(big.NewInt(1), 256).String(), hash}}},
		"block-chain-less": {TrustedBlocks: []TrustedBlock{{"-1", hash}}},
		"block-hash-1x":    {TrustedBlocks: []TrustedBlock{{"1", "1x" + hash[2:]}}},
		"slot-slot":        {ExpectedState: []ExpectedSlot{{hash[:42], "0x01", hash}}},
		"slot-value":       {ExpectedState: []ExpectedSlot{{hash[:42], hash, "1"}}},
	} {
		if a, err := Verify([]byte("{}"), o); err == nil {
			t.Errorf("%s: got %s", name, a.Verdict)
		}
	}
	a, err := Verify([]byte("{}"), Options{Require: []string{"proven", "finality:2", "finality:3", "authority"}})
	if err != nil || a.Verdict != Refused || a.ReasonName() != "format" {
		t.Errorf("%v %v", a, err)
	}
}

// TestReleaseLists: a list that breaks a rule of ZKEV1.md 5 or 5.1 is none.
func TestReleaseLists(t *testing.T) {
	seven := func(n string) string { return "0x" + strings.Repeat(n, 32) }
	five := func(o object) object {
		delete(o, "allowedExecutorVersions")
		delete(o, "requiredFlags")
		o["statementVersion"], o["role"] = 5, "payments"
		o["rules"] = []any{object{"level": 2, "version": 9}}
		o["intentProgramA"], o["intentProgramB"] = seven("01"), seven("02")
		o["batchProgramA"], o["batchProgramB"] = seven("ba"), seven("bb")
		o["anchor"], o["adapter"] = "0x"+strings.Repeat("0a", 20), "0x"+strings.Repeat("0b", 20)
		return o
	}
	clone := func(v any) object {
		var out object
		d := json.NewDecoder(strings.NewReader(string(canonicalBytes(t, v))))
		d.UseNumber()
		if err := d.Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	load := func() (object, object) {
		l := readRoom(t, "release-lists/test-only-two-releases.json").(object)
		return l, at(l, "releases", 0).(object)
	}
	pair := func(version, level int) any { return object{"level": level, "version": version} }
	add := func(rel object, rows ...any) { rel["deployments"] = append(rel["deployments"].([]any), rows...) }
	first := func(rel object) object { return at(rel, "deployments", 0).(object) }
	for _, c := range []struct {
		name   string
		good   bool
		change func(l, rel object)
	}{
		{"as-it-is", true, func(l, rel object) {}},
		{"one-id-twice", false, func(l, rel object) { at(l, "releases", 1).(object)["id"] = rel["id"] }},
		{"one-start-twice", false, func(l, rel object) { at(l, "releases", 1).(object)["validFrom"] = rel["validFrom"] }},
		{"one-build-twice", false, func(l, rel object) { rel["kernels"] = append(rel["kernels"].([]any), at(rel, "kernels", 0)) }},
		{"no-release", false, func(l, rel object) { l["releases"] = []any{} }},
		{"key-more", false, func(l, rel object) { l["x"] = 1 }},
		{"other-format", false, func(l, rel object) { l["format"] = "certen-release-list/2" }},
		{"both-pairs", true, func(l, rel object) {
			a, b := five(clone(first(rel))), five(clone(first(rel)))
			b["role"], b["adapter"], b["minHeaderHeight"] = "control", "0x"+strings.Repeat("0c", 20), "2"
			add(rel, a, b)
		}},
		{"rules-none", false, func(l, rel object) { r := five(clone(first(rel))); r["rules"] = []any{}; add(rel, r) }},
		{"rules-five", false, func(l, rel object) {
			r := five(clone(first(rel)))
			r["rules"] = []any{pair(9, 2), pair(9, 3), pair(9, 4), pair(9, 5), pair(9, 6)}
			add(rel, r)
		}},
		{"rules-four", true, func(l, rel object) {
			r := five(clone(first(rel)))
			r["rules"] = []any{pair(9, 2), pair(9, 3), pair(10, 0), pair(10, 5)}
			add(rel, r)
		}},
		{"rules-fall", false, func(l, rel object) {
			r := five(clone(first(rel)))
			r["rules"] = []any{pair(10, 0), pair(9, 3)}
			add(rel, r)
		}},
		{"rules-equal", false, func(l, rel object) {
			r := five(clone(first(rel)))
			r["rules"] = []any{pair(9, 2), pair(9, 2)}
			add(rel, r)
		}},
		{"rules-too-low", false, func(l, rel object) { r := five(clone(first(rel))); r["rules"] = []any{pair(9, 1)}; add(rel, r) }},
		{"rules-65535", false, func(l, rel object) { r := five(clone(first(rel))); r["rules"] = []any{pair(9, 65535)}; add(rel, r) }},
		{"role", false, func(l, rel object) { r := five(clone(first(rel))); r["role"] = "both"; add(rel, r) }},
		{"one-program", false, func(l, rel object) {
			r := five(clone(first(rel)))
			r["intentProgramB"] = r["intentProgramA"]
			add(rel, r)
		}},
		{"program-of-version-4", false, func(l, rel object) {
			r := five(clone(first(rel)))
			r["intentProgramB"] = first(rel)["intentProgramA"]
			add(rel, r)
		}},
		{"height-0", false, func(l, rel object) { r := five(clone(first(rel))); r["minHeaderHeight"] = "0"; add(rel, r) }},
		{"anchor-is-light-client", false, func(l, rel object) { r := five(clone(first(rel))); r["anchor"] = r["lightClient"]; add(rel, r) }},
		{"adapter-twice", false, func(l, rel object) {
			a, b := five(clone(first(rel))), five(clone(first(rel)))
			b["anchor"] = "0x" + strings.Repeat("0c", 20)
			add(rel, a, b)
		}},
		{"one-anchor-two-programs", false, func(l, rel object) {
			a, b := five(clone(first(rel))), five(clone(first(rel)))
			b["adapter"], b["intentProgramA"] = "0x"+strings.Repeat("0c", 20), seven("03")
			add(rel, a, b)
		}},
	} {
		l, rel := load()
		c.change(l, rel)
		if _, err := ParseReleaseList(canonicalBytes(t, l)); (err == nil) != c.good {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
	l, _ := load()
	b := canonicalBytes(t, l)
	for name, x := range map[string][]byte{"two-newlines": append(b[:len(b):len(b)], "\n\n"...), "space": append([]byte(" "), b...), "empty": {}} {
		if _, err := ParseReleaseList(x); err == nil {
			t.Errorf("%s is a list", name)
		}
	}
}

// TestHostileSizes: files made to cost much are answered soon.
func TestHostileSizes(t *testing.T) {
	big := func(open, unit, end string) []byte {
		return []byte(open + strings.Repeat(unit, (maxFile-len(open)-len(end))/len(unit)) + end)
	}
	core := string(canonicalBytes(t, readRoom(t, "bases/executed-wrapped-cfdc0555.json")))
	wrap := func(additions, segments string) (string, string, string) {
		return `{"additions":[` + additions, segments, `],"core":` + core + `,"format":"zkev-file/1","segments":[]}`
	}
	for name, x := range map[string][]byte{
		"too-large":       make([]byte, maxFile+1),
		"lists":           big("", "[", ""),
		"objects":         big("", `{"a":`, ""),
		"digits":          big(`{"a":`, "9", "}"),
		"text":            big(`{"a":"`, "a", `"}`),
		"escapes":         big(`{"a":"`, `\u0001`, `"}`),
		"empty-additions": big(wrap(`{"kind":"x"}`, `,{"kind":"x"}`)),
		"list-of-lists":   big(wrap(`{"kind":"x","y":[0`, `,0`)),
	} {
		start := time.Now()
		a, err := Verify(x, Options{})
		if err != nil || a.Verdict == Verified {
			t.Errorf("%s: %v %v", name, a, err)
			continue
		}
		if large := a.ReasonName() == "too_large"; large != (len(x) > maxFile) {
			t.Errorf("%s: %s", name, a.ReasonName())
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %s", name, d)
		} else {
			t.Logf("%s: %s in %s", name, a.ReasonName(), d)
		}
	}
	if _, err := ParseReleaseList(make([]byte, maxFile+1)); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Errorf("a release list above the limit: %v", err)
	}
}

// TestAnswerKeys: the keys of the answer object, in the order of ZKEV1.md 8.
func TestAnswerKeys(t *testing.T) {
	a := newV5(didNotRun).build(t).verify(t, Options{ExpectedState: []ExpectedSlot{{slotKey(0)[:42], slotKey(1), slotKey(2)}}})
	d := json.NewDecoder(strings.NewReader(string(a.JSON())))
	var keys []string
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if s, ok := tok.(string); ok && depth == 1 {
			keys = append(keys, s)
			var skip json.RawMessage
			if err := d.Decode(&skip); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if tok == json.Delim('{') {
			depth++
		}
	}
	want := strings.Fields("verdict reason detail evidenceHash evidenceSize release releaseList verifyingKeys intentProven actionKey" +
		" outcome effects block blocks finality approvers furtherApprovers expectedState checks trust notShown summary")
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("the keys are %v", keys)
	}
	if !strings.Contains(a.Text(), "VERIFIED") || !strings.Contains(a.Text(), a.Summary[0]) {
		t.Errorf("the text is %s", a.Text())
	}
}
