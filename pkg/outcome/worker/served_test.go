package worker

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/release"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/served"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const listAccount = "acc://a.acme/list"

// version is one with the verifiers of the releases, or none, on the chain; begins is its `from`.
func (w *world) version(l served.List, begins uint64, has bool, sha string) served.List {
	w.t.Helper()
	rel := w.list.InForce(base, uint64(after.Unix()))
	if sha == "" {
		sha = strings.TrimPrefix(rel.SHA256, "0x")
	}
	d := map[string]any{"format": "certen-served-list/1", "account": listAccount, "version": len(l) + 1, "previous": nil, "from": begins, "note": "a test",
		"chains": []any{map[string]any{"chainId": fmt.Sprint(base), "name": "b", "state": "off"}}, "releases": []any{map[string]any{"id": rel.ID, "validFrom": 1, "sha256": sha, "builds": []any{}}},
		"verifiers": []any{}, "programs": map[string]any{}, "factories": []any{}, "midnight": []any{}}
	if len(l) > 0 {
		d["previous"] = l[len(l)-1].SHA256
	}
	if has {
		of := []any{}
		for _, r := range rel.On(base) {
			of = append(of, map[string]any{"release": rel.ID, "partition": "p", "chains": []any{fmt.Sprint(base)}, "adapter": r.Adapter, "adapterCodeHash": r.AdapterCodeHash, "anchor": r.Anchor, "lightClient": r.LightClient, "programs": "p1"})
		}
		d["verifiers"], d["programs"] = of, map[string]any{"p1": map[string]any{}}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		w.t.Fatal(err)
	}
	if l, err = l.Add(listAccount, raw, 1, fmt.Sprintf("%064x", len(l))); err != nil {
		w.t.Fatal(err)
	}
	return l
}

// reader has read this much, and no node answers it now.
func (w *world) reader(l served.List, void ...served.Void) *served.Reader {
	w.t.Helper()
	file := filepath.Join(w.t.TempDir(), "served.json")
	raw, err := json.Marshal(map[string]any{"account": listAccount, "next": len(l) + len(void), "versions": l, "void": void})
	if err == nil && l != nil {
		err = os.WriteFile(file, raw, 0o600)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return served.New(served.Config{Account: listAccount, File: file}, nil, 1, w.t.Logf)
}

// A leg that ran through a verifier is judged when a version that was in force while it was under way has the verifier, also a chain that is off by now. One that never
// ran through any needs none.
func TestTheListOfWhoIsServed(t *testing.T) {
	t.Parallel()
	w := start(t)
	run := w.s.Until(simchain.RunCfdc, true)
	w.s.Until(simchain.Run27a6, true)
	w.s.Finish()
	h, err := w.worker(nil).Chains[base].Header(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	decided := h.Time
	for name, x := range map[string]struct {
		list served.List
		hold string
	}{
		"it has the verifier":                      {w.version(nil, 1, true, ""), ""},
		"it does not":                              {w.version(nil, 1, false, ""), notServed},
		"nothing was read":                         {nil, servedUnread},
		"none had begun at the start of the leg":   {w.version(nil, cfdcTime+1, false, ""), ""},
		"one began an hour before the leg":         {w.version(nil, cfdcTime-3600, false, ""), notServed},
		"one began less than an hour before":       {w.version(nil, cfdcTime-3599, false, ""), ""},
		"taken out while the leg was under way":    {w.version(w.version(nil, 1, true, ""), cfdcTime+1, false, ""), ""},
		"taken out an hour before the leg":         {w.version(w.version(nil, 1, true, ""), cfdcTime-3600, false, ""), notServed},
		"taken out less than an hour before":       {w.version(w.version(nil, 1, true, ""), cfdcTime-3599, false, ""), ""},
		"taken in while it was under way":          {w.version(w.version(nil, 1, false, ""), decided, true, ""), ""},
		"taken in after the block that decided it": {w.version(w.version(nil, 1, false, ""), decided+1, true, ""), notServed},
	} {
		t.Run(name, func(t *testing.T) {
			k := w.worker(nil)
			k.Served = w.reader(x.list)
			s := judge(t, k, w.leg(cfdc, cfdcTime))
			if x.hold == "" {
				built(t, k, s, rules.Executed, "", rules.ProvenOnChain, run)
				return
			}
			wantHold(t, s, x.hold)
			if x.hold == notServed { // a person has looked at it; another payment's word does not count
				l := w.leg(cfdc, cfdcTime)
				tx := strings.TrimPrefix(l.TxHash, "0x")
				k.Served = w.reader(x.list)
				k.Served.Accepted = []served.Accepted{{ChainID: base + 1, Kernel: l.Kernel, TxHash: tx, Why: "w"}, {ChainID: base, Kernel: l.Kernel, TxHash: strings.Repeat("ab", 32), Why: "w"},
					{ChainID: base, Kernel: "0x" + strings.Repeat("ab", 20), TxHash: tx, Why: "w"}}
				wantHold(t, judge(t, k, w.leg(cfdc, cfdcTime)), x.hold)
				k.Served.Accepted = append(k.Served.Accepted, served.Accepted{ChainID: base, Kernel: "0x" + strings.ToUpper(l.Kernel[2:]), TxHash: tx, Why: "w"})
				built(t, k, judge(t, k, w.leg(cfdc, cfdcTime)), rules.Executed, "", rules.ProvenOnChain, run)
				return
			}
			k.Served = w.reader(w.version(nil, 1, true, "")) // the held leg goes on by itself
			built(t, k, judge(t, k, w.leg(cfdc, cfdcTime)), rules.Executed, "", rules.ProvenOnChain, run)
		})
	}
	k := w.worker(nil)
	k.Served = w.reader(w.version(nil, 1, false, ""))
	if s := judge(t, k, w.leg(old80b4, old80b4Time)); s.Phase != store.Built {
		t.Fatalf("a leg without a verifier of ours: %+v", s)
	}
}

// A change of control that takes the verifier out may still run through it (the relayer reads what it does), so what the chain says of it is written down.
func TestAControlThroughAVerifierThatWasTakenOut(t *testing.T) {
	t.Parallel()
	const at = 1796885683
	f := startFive(t, proveCff7, release.ControlOnly)
	in := f.prove(at, level3, 33)
	f.run(at+5, simchain.ControlCff7)
	f.s.Finish()
	x := f.worker(nil)
	x.Served = f.reader(f.version(nil, 1, false, ""))
	f.file(x, judge(t, x, f.leg(cff7, cff7Time)), rules.Executed, in)
}

func TestWhatAPersonHearsOfTheList(t *testing.T) {
	t.Parallel()
	w := start(t)
	rows, list := w.list.InForce(base, uint64(after.Unix())).On(base), "the served list "+listAccount
	void := served.Void{Tx: "ab", Why: "it is no JSON", Seen: after.Unix()}
	k := w.worker(nil)
	raised := func() string {
		t.Helper()
		raw, err := k.Report(ctx)
		var r struct{ Alarms map[string][3]string }
		if err == nil {
			err = json.Unmarshal(raw, &r)
		}
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		has := 0
		for _, x := range rows { // each has its own alarm, and all of them count as one here
			name := fmt.Sprintf("verifier %s on chain %d: %s", x.Adapter, base, configuredNotServed)
			if a, ok := r.Alarms[name]; ok && a[0] == "warn" {
				has++
				delete(r.Alarms, name)
			}
		}
		if has == len(rows) {
			out = append(out, configuredNotServed)
		} else if has != 0 {
			t.Errorf("%d of %d verifiers", has, len(rows))
		}
		for _, name := range []string{list + ": " + servedUnread, list + ": " + servedSilent, "entry ab of the served list: " + entryVoid, "release " + w.list[0].ID + ": " + releaseDiffers} {
			if a, ok := r.Alarms[name]; ok {
				out = append(out, name[strings.LastIndex(name, " ")+1:]+" "+a[0])
				delete(r.Alarms, name)
			}
		}
		if len(r.Alarms) != 0 {
			t.Errorf("others: %v", r.Alarms)
		}
		return strings.Join(out, ", ")
	}
	k.Served = w.reader(nil)
	k.ReadServed(ctx)
	if got := raised(); got != servedUnread+" urgent" {
		t.Fatalf("at once: %q", got)
	}
	k.Served = w.reader(w.version(nil, 1, false, strings.Repeat("a", 64)), void)
	k.ReadServed(ctx) // no node answers, for less than an hour
	if got := raised(); got != entryVoid+" warn, "+releaseDiffers+" urgent" {
		t.Fatalf("%q", got)
	}
	later(k, 25*time.Hour)
	k.ReadServed(ctx)
	if got := raised(); got != configuredNotServed+", "+servedSilent+" urgent, "+entryVoid+" warn, "+releaseDiffers+" urgent" {
		t.Fatalf("a day later: %q", got)
	}
	later(k, 7*24*time.Hour)
	k.Served = w.reader(w.version(nil, 1, true, ""), void)
	k.ReadServed(ctx)
	if got := raised(); got != servedSilent+" urgent" {
		t.Fatalf("all is well but the nodes: %q", got)
	}
	// What was told of a release and its verifiers ends with the release, and nothing else does.
	for _, x := range [][2]string{{"verifier 0x01 on chain 1", configuredNotServed}, {"release gone", releaseDiffers}, {"someone else", "gate_refusal"}} {
		if err := k.trouble(ctx, x[0], x[1], "of before"); err != nil {
			t.Fatal(err)
		}
	}
	k.ReadServed(ctx)
	left, err := k.Store.Troubles(ctx)
	if err != nil || len(left) != 2 || left[0].Subject != "someone else" || left[1].Kind != servedSilent {
		t.Fatalf("%+v %v", left, err)
	}
}
