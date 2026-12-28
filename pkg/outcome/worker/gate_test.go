package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

type verifier func(file []byte) ([]byte, error)

func (f verifier) Verify(_ context.Context, file []byte) ([]byte, error) { return f(file) }

// phases are what the gateway is to hear of a leg.
func phases(t *testing.T, s store.Store, k store.Key) string {
	t.Helper()
	all, err := s.Pushes(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range all {
		var m struct{ Phase, HoldReason string }
		if err := json.Unmarshal(p.Body, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.TrimSuffix(m.Phase+":"+m.HoldReason, ":"))
	}
	return strings.Join(out, " ")
}

// Nothing can be written before the separate verifier has said `verified` of the same bytes, the same leg and the same outcome.
func TestGate(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	st := judge(t, w.worker(nil), l)
	// honest answers as ZKEV1.md section 8 has it, from the file alone
	honest := func(file []byte) map[string]any {
		var f struct{ Core json.RawMessage }
		if err := json.Unmarshal(file, &f); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"verdict": "verified", "reason": nil, "evidenceHash": evidence.Hash(f.Core),
			"actionKey": map[string]any{"chainId": "84532", "kernel": l.Kernel, "kind": 1, "legIndex": l.Index, "txHash": l.TxHash},
			"outcome": map[string]any{"status": st.Status, "reason": nil, "leaf": st.Leaf, "authorization": st.Authorization, "transaction": st.Tx,
				"block": map[string]any{"hash": st.BlockHash, "number": fmt.Sprint(st.Block), "timestamp": fmt.Sprint(st.Time)}},
			"effects": map[string]any{"declaration": nil, "verdict": st.Effect, "which": []int{}, "why": nil}}
	}
	in := func(m map[string]any, name string) map[string]any { return m[name].(map[string]any) }
	for name, x := range map[string]struct {
		edit func(m map[string]any)
		hold string
	}{
		"verified":             {func(m map[string]any) {}, ""},
		"refused":              {func(m map[string]any) { m["verdict"], m["reason"] = "refused", "addition_unused" }, "evidence_refused:addition_unused"},
		"unverifiable":         {func(m map[string]any) { m["verdict"], m["reason"] = "unverifiable", "segment_missing" }, "evidence_unverifiable:segment_missing"},
		"a reason in no form":  {func(m map[string]any) { m["verdict"], m["reason"] = "refused", "Bad Reason" }, "verifier_crashed"},
		"another word":         {func(m map[string]any) { m["verdict"] = "ok" }, "verifier_crashed"},
		"verified, but why":    {func(m map[string]any) { m["reason"] = "state" }, "evidence_refused:gate_mismatch"},
		"other evidence":       {func(m map[string]any) { m["evidenceHash"] = l.TxHash }, "evidence_refused:gate_mismatch"},
		"another chain":        {func(m map[string]any) { in(m, "actionKey")["chainId"] = "8453" }, "evidence_refused:gate_mismatch"},
		"another kernel":       {func(m map[string]any) { in(m, "actionKey")["kernel"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"another kind":         {func(m map[string]any) { in(m, "actionKey")["kind"] = 2 }, "evidence_refused:gate_mismatch"},
		"another leg":          {func(m map[string]any) { in(m, "actionKey")["legIndex"] = 5 }, "evidence_refused:gate_mismatch"},
		"another transaction":  {func(m map[string]any) { in(m, "actionKey")["txHash"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"no outcome":           {func(m map[string]any) { m["outcome"] = nil }, "evidence_refused:gate_mismatch"},
		"another status":       {func(m map[string]any) { in(m, "outcome")["status"] = "not_executed" }, "evidence_refused:gate_mismatch"},
		"another reason":       {func(m map[string]any) { in(m, "outcome")["reason"] = "epoch_moved" }, "evidence_refused:gate_mismatch"},
		"another leaf":         {func(m map[string]any) { in(m, "outcome")["leaf"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"another proof":        {func(m map[string]any) { in(m, "outcome")["authorization"] = "verifier_not_in_release" }, "evidence_refused:gate_mismatch"},
		"another EVM run":      {func(m map[string]any) { in(m, "outcome")["transaction"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"another block":        {func(m map[string]any) { in(in(m, "outcome"), "block")["hash"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"another block number": {func(m map[string]any) { in(in(m, "outcome"), "block")["number"] = "1" }, "evidence_refused:gate_mismatch"},
		"another block time":   {func(m map[string]any) { in(in(m, "outcome"), "block")["timestamp"] = "1" }, "evidence_refused:gate_mismatch"},
		"declared effects":     {func(m map[string]any) { in(m, "effects")["declaration"] = "0x00" }, "evidence_refused:gate_mismatch"},
		"effects that fail":    {func(m map[string]any) { in(m, "effects")["which"] = []int{0} }, "evidence_refused:gate_mismatch"},
		"effects with a why":   {func(m map[string]any) { in(m, "effects")["why"] = "x" }, "evidence_refused:gate_mismatch"},
		"two verdicts":         {func(m map[string]any) { m["Verdict"] = "refused" }, "verifier_crashed"},
		"other effects":        {func(m map[string]any) { in(m, "effects")["verdict"] = "shown" }, "evidence_refused:gate_mismatch"},
		"no effects":           {func(m map[string]any) { m["effects"] = nil }, "evidence_refused:gate_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			x1 := w.worker(nil)
			alarms := 0
			x1.Log = func(f string, _ ...any) {
				if strings.HasPrefix(f, "ALARM") {
					alarms++
				}
			}
			st := judge(t, x1, l)
			var judged []byte
			v, err := x1.Gate(ctx, verifier(func(file []byte) ([]byte, error) {
				judged = bytes.Clone(file)
				m := honest(file)
				x.edit(m)
				file[0] = 'X' // what the verifier does to its bytes is its own affair
				return json.Marshal(m)
			}), l)
			now, _ := x1.Store.State(ctx, l.Key)
			if x.hold == "" {
				if err != nil || now.Phase != store.Verified || alarms != 0 {
					t.Fatal(now, err, alarms)
				}
				leg, s, file, err := v.Open()
				if err != nil || leg.Key != l.Key || s != now || !bytes.Equal(file, judged) {
					t.Fatal("the writer does not get what was judged", err)
				}
				if got := phases(t, x1.Store, l.Key); got != "seen observed evidence_built verified" {
					t.Fatal(got)
				}
				if v, err := x1.Gate(ctx, verifier(func(file []byte) ([]byte, error) { return json.Marshal(honest(file)) }), l); err != nil || v == nil {
					t.Fatal("a writer that was stopped after the gate cannot ask again: ", err)
				}
				return
			}
			want := 1
			if strings.HasPrefix(x.hold, "evidence_unverifiable") { // what is missing may come, so an operator is called after some hours
				want = 0
			}
			if v != nil || err == nil || now.Hold != x.hold || now.Evidence != st.Evidence || alarms != want {
				t.Fatalf("%+v %v, %d alarms", now, err, alarms)
			}
			if _, _, _, err := v.Open(); err == nil {
				t.Fatal("something to write from")
			}
			if got := phases(t, x1.Store, l.Key); got != "seen observed evidence_built held:"+x.hold {
				t.Fatal(got)
			}
		})
	}

	x := w.worker(nil)
	if _, err := x.Gate(ctx, nil, l); err == nil {
		t.Fatal("a leg that nobody knows")
	}
	if err := x.Store.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Gate(ctx, nil, l); err == nil {
		t.Fatal("a leg without evidence")
	}
	judge(t, x, l)
	if v, err := x.Gate(ctx, verifier(func([]byte) ([]byte, error) { return nil, errors.New("exit status 1") }), l); v != nil || err == nil {
		t.Fatal("a verifier that crashed")
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Hold != "verifier_crashed" || s.Retry != 0 {
		t.Fatalf("%+v", s)
	}
	if _, _, _, err := new(Verified).Open(); err == nil {
		t.Fatal("a leg that has not been through the gate")
	}
	if legs, _ := x.Store.Legs(ctx); len(legs) != 1 {
		t.Fatal("a held leg is looked at again")
	}
}

// What the verifier has refused is the same file in the next pass. It is not built and judged again, with an alarm each time, until worker or
// verifier is another one.
func TestRefusalWaitsForAnotherVersion(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Build = "worker 1, verifier 1"
	heard := alarms(x)
	add(t, x, l)
	refuse := verifier(func([]byte) ([]byte, error) { return []byte(`{"verdict":"refused","reason":"format"}`), nil })
	for range 5 {
		if s := look(t, x, l); s.Phase == store.Built {
			_, _ = x.Gate(ctx, refuse, l)
		}
	}
	if s, _ := x.Store.State(ctx, l.Key); s.Hold != "evidence_refused:format" || s.Refused != x.Build || len(*heard) != 1 {
		t.Fatalf("%+v %v", s, *heard)
	}
	if v, err := x.Gate(ctx, refuse, l); v != nil || err == nil {
		t.Fatal("a refused leg goes through the gate")
	}
	later(x, 25*time.Hour)
	look(t, x, l)
	if refused, late := called(*heard); refused != 2 || late != 1 { // the refusal once a day, and once that the leg's outcome is late
		t.Fatal("a day later:", *heard)
	}
	x.Build = "worker 1, verifier 2"
	if s := look(t, x, l); s.Phase != store.Built || s.Refused != "" {
		t.Fatalf("%+v", s)
	}
	if got := phases(t, x.Store, l.Key); got != "seen observed evidence_built held:evidence_refused:format held" {
		t.Fatal(got)
	}
	// A verifier that crashes is tried again, and that is one cause and one alarm.
	crash := verifier(func([]byte) ([]byte, error) { return nil, errors.New("exit status 3") })
	*heard = nil
	for range 3 {
		look(t, x, l)
		if _, err := x.Gate(ctx, crash, l); err == nil {
			t.Fatal("it crashed")
		}
	}
	if len(*heard) != 1 {
		t.Fatal(*heard)
	}
	if got := phases(t, x.Store, l.Key); !strings.HasSuffix(got, "held:evidence_refused:format held held:verifier_crashed") {
		t.Fatal("told again in each pass:", got)
	}
}

// called gives the alarms about what is refused, and those about an outcome that is late, which are for the same leg but not the same cause.
func called(heard []string) (refused, late int) {
	for _, a := range heard {
		if strings.HasPrefix(a, "ALARM "+outcomeOf) && strings.Contains(a, ": "+outcomeLate+": ") {
			late++
		} else if strings.Contains(a, "evidence_refused") {
			refused++
		}
	}
	return refused, late
}

// What the verifier could not judge is asked about again after a while, with the same file: the customer hears of one hold, and an operator only when it
// lasts. What it refused is not asked about again.
func TestUnverifiableIsAskedAgain(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	x.Build = "worker 1, verifier 1"
	add(t, x, l)
	look(t, x, l)
	heard, asked := alarms(x), 0
	answer := `{"verdict":"unverifiable","reason":"block_authentication"}`
	v := verifier(func([]byte) ([]byte, error) { asked++; return []byte(answer), nil })
	for range 2 {
		_, _ = x.Gate(ctx, v, l)
		look(t, x, l)
	}
	if asked != 1 || len(*heard) != 0 {
		t.Fatalf("asked %d times at once, %v", asked, *heard)
	}
	later(x, time.Hour)
	_, _ = x.Gate(ctx, v, l)
	if asked != 2 {
		t.Fatal("not asked again after an hour")
	}
	later(x, 3*time.Hour)
	if s := look(t, x, l); s.Hold != "evidence_unverifiable:block_authentication" || len(*heard) != 3 { // and the final block that stands still, and the outcome that is late
		t.Fatalf("%+v %v", s, *heard)
	}
	if refused, late := called(*heard); refused != 0 || late != 1 {
		t.Fatal(*heard)
	}
	if got := phases(t, x.Store, l.Key); got != "seen observed evidence_built held:evidence_unverifiable:block_authentication" {
		t.Fatal(got)
	}
	answer = `{"verdict":"refused","reason":"format"}`
	if _, err := x.Gate(ctx, v, l); asked != 3 || err == nil {
		t.Fatal(asked, err)
	}
	later(x, 48*time.Hour)
	if _, _ = x.Gate(ctx, v, l); asked != 3 {
		t.Fatal("a refusal is asked about again")
	}
}

// The gateway charges for `observed`. While nodes hide the run, the window seems to have passed, and it hears of a hold only.
func TestNothingIsChargedBeforeTheEvidence(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Mine(cfdcEnd+1, 0)
	w.s.Finish()
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	w.set(func(m string, p []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if m != "eth_getLogs" {
			return r, nil
		}
		return simchain.Dropping(func(_ common.Address, topics []common.Hash) bool { return topics[0] == executed })(m, p, r)
	})
	wantHold(t, judge(t, x, l), "log_gap")
	if s, _ := x.Store.State(ctx, l.Key); s.Status != rules.NotExecuted {
		t.Fatalf("the test shows too little: %+v", s)
	}
	if got := phases(t, x.Store, l.Key); got != "held:log_gap" {
		t.Fatal(got)
	}
	w.set(nil)
	if s := judge(t, x, l); s.Status != rules.Executed {
		t.Fatalf("%+v", s)
	}
	if got := phases(t, x.Store, l.Key); got != "held:log_gap seen observed evidence_built" {
		t.Fatal(got)
	}
}

// The gate comes back to a leg while the worker builds its evidence anew. What the gate has verified is for the writer, and the worker's answer is late.
func TestGateIsFaster(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	s := judge(t, x, l)
	s.Phase, s.Hold, s.Refused = store.Held, "evidence_unverifiable:state", "an older version"
	if err := x.Store.SetState(ctx, l.Key, s); err != nil {
		t.Fatal(err)
	}
	heard, fast := alarms(x), s
	fast.Phase, fast.Hold, fast.Refused = store.Verified, "", ""
	first := true
	w.set(func(m string, _ []json.RawMessage, r json.RawMessage) (json.RawMessage, error) {
		if first && m == "eth_getLogs" {
			first = false
			if err := x.Store.SetState(ctx, l.Key, fast); err != nil {
				t.Error(err)
			}
		}
		return r, nil
	}, nil)
	if err := x.Store.DropLogs(ctx, base, w.s.Kernel); err != nil {
		t.Fatal(err)
	}
	if now := look(t, x, l); now != fast || first || len(*heard) != 0 {
		t.Errorf("%+v %v", now, *heard)
	}
	if now, err := x.Store.Trouble(ctx, subject(l.Key), noAnswer, x.now().Add(2*time.Hour), time.Hour); err != nil || now {
		t.Error("that somebody was late counts as a chain without an answer", err)
	}
}
