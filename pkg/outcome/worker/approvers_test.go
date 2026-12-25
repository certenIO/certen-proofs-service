package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const byWhom = `{"authorities":[{"authority":"acc://a.acme/book","page":"acc://a.acme/book/1","version":1,"threshold":1,"signers":[{"key":"0xa8","type":"ed25519"}]}]}`

// What the separate verifier says of the approvers is passed on as it is. Names are checked only by the verdict `verified`, and a verifier that knows no approvers says nothing.
func TestWhatIsSaidOfTheApprovers(t *testing.T) {
	for name, x := range map[string]struct {
		line    string
		checked bool
		want    string // approvers, checked, reason
	}{
		"names":                              {`"reason":null,"approvers":` + byWhom, true, byWhom + " true "},
		"names with spaces":                  {`"approvers": ` + strings.ReplaceAll(byWhom, ":", ": "), true, strings.ReplaceAll(byWhom, "acc://", "acc: //") + " true "},
		"names, and no verdict":              {`"reason":"block_not_trusted","approvers":` + byWhom, false, byWhom + " false block_not_trusted"},
		"names, and a reason in no form":     {`"reason":"Bad Reason","approvers":` + byWhom, false, byWhom + " false "},
		"not given":                          {`"approvers":"not_shown","checks":[],"notShown":["accumulate_not_proven","authority_not_given"]`, true, store.NotShown + " false authority_not_given"},
		"unverifiable, by the check's name":  {`"approvers":"not_shown","checks":[{"id":"state","reason":null},{"id":"authority","reason":"authority_bytes_missing"}],"notShown":["authority_unverifiable"]`, true, store.NotShown + " false authority_bytes_missing"},
		"unverifiable, and the check is off": {`"approvers":"not_shown","checks":[{"id":"authority","reason":"No Name"}],"notShown":["authority_unverifiable"]`, true, store.NotShown + " false authority_unverifiable"},
		"a verifier of today":                {`"approvers":"not_shown","checks":[{"id":"state","reason":null}],"notShown":["accumulate_not_proven"]`, true, ""},
		"a verifier without the word":        {`"checks":[]`, true, ""},
		"too many":                           {`"approvers":{"a":"` + strings.Repeat("x", store.MostSaid) + `"}`, true, store.NotShown + " false approvers_too_large"},
		"another form":                       {`"approvers":[1]`, true, "error"},
		"text that is no UTF-8":              {`"approvers":{"a":"` + string([]byte{0xff}) + `"}`, true, "error"},
		"null":                               {`"approvers":null`, true, "error"},
		"checks in another form":             {`"checks":{},"approvers":` + byWhom, true, "error"},
	} {
		is, err := approvers([]byte("{"+x.line+"}"), x.checked)
		got := ""
		if err != nil {
			got = "error"
		} else if is != nil {
			got = fmt.Sprintf("%s %v %s", is.Said, is.Checked, is.Reason)
		}
		if name == "names with spaces" {
			var a, b any
			if json.Unmarshal([]byte(strings.TrimSuffix(got, " true ")), &a) != nil || json.Unmarshal([]byte(strings.TrimSuffix(x.want, " true ")), &b) != nil || fmt.Sprint(a) != fmt.Sprint(b) || strings.Contains(got, `": `) {
				t.Errorf("%s: %s", name, got)
			}
			continue
		}
		if got != x.want {
			t.Errorf("%s: %.300s, want %.300s", name, got, x.want)
		}
	}
}

// deaf keeps nothing of approvers.
type deaf struct{ store.Store }

func (deaf) SetApprovers(context.Context, string, *store.Approvers) error {
	return errors.New("no room")
}

// The answer stands with the very file that was asked about, whoever asked. A newer file of the same evidence has its own or none, and nothing that goes wrong with the names
// holds the leg up.
func TestTheApproversStandWithTheirFile(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	x := w.worker(nil)
	st := judge(t, x, l)
	said := `"approvers":` + byWhom + `,"checks":[],"notShown":[]`
	verdict, about := "verified", l.TxHash
	v := verifier(func(file []byte) ([]byte, error) {
		reason := "null"
		if verdict != "verified" {
			reason = `"block_not_trusted"`
		}
		line := fmt.Sprintf(`{"verdict":%q,"reason":%s,"evidenceHash":%q,"actionKey":{"chainId":"84532","kernel":%q,"kind":1,"legIndex":%d,"txHash":%q},
			"outcome":{"status":%q,"reason":null,"leaf":%q,"authorization":%q,"transaction":%q,"block":{"hash":%q,"number":"%d","timestamp":"%d"}},
			"effects":{"declaration":null,"verdict":%q,"which":[],"why":null},"blocks":[{"role":"a","number":"1","hash":"0x1"}],%s}`,
			verdict, reason, st.Evidence, l.Kernel, l.Index, about, st.Status, st.Leaf, st.Authorization, st.Tx, st.BlockHash, st.Block, st.Time, st.Effect, said)
		file[0] = 'X' // these bytes are a stranger's now
		return []byte(line), nil
	})
	is := func(s store.Store, file, want string) {
		t.Helper()
		got := ""
		if a, err := s.Approvers(ctx, file); err == nil {
			got = fmt.Sprintf("%s %v %s", a.Said, a.Checked, a.Reason)
		} else if !errors.Is(err, store.ErrAbsent) {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s, want %s", got, want)
		}
	}
	if _, err := x.Gate(ctx, v, l); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")

	newer := []byte("the same evidence with more beside it")
	is(x.Store, evidence.Hash(newer), "")
	said = `"approvers":"not_shown","notShown":["authority_not_given"]`
	if _, err := x.Rests(ctx, v, append([]byte{}, newer...), l, st); err != nil {
		t.Fatal(err)
	}
	is(x.Store, evidence.Hash(newer), store.NotShown+" false authority_not_given")
	is(x.Store, st.File, byWhom+" true ")

	// Another answer about the same file: without a verdict the names are not checked. One about another leg changes nothing, and a verifier that knows no approvers takes them away.
	own, err := x.Store.File(ctx, st.File)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() error { _, err := x.Rests(ctx, v, append([]byte{}, own...), l, st); return err }
	verdict, said = "unverifiable", `"approvers":`+byWhom
	if err := ask(); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" false block_not_trusted")
	verdict = "verified"
	if _, err := x.Reread(ctx, v, l, own); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")
	own, _ = x.Store.File(ctx, st.File)
	about, said = "0x00", `"approvers":{"authorities":["another's"]}`
	if err := ask(); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")
	about, said = l.TxHash, `"approvers":"not_shown","notShown":[]`
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, "")

	for name, words := range map[string]string{"another form": `"approvers":[1]`, "checks in another form": `"checks":{},"notShown":7,"approvers":` + byWhom, "no room": `"approvers":` + byWhom} {
		y := w.worker(nil)
		judge(t, y, l)
		if name == "no room" {
			y.Store = deaf{y.Store}
		}
		heard := ""
		y.Log = func(f string, a ...any) { heard += fmt.Sprintf(f, a...) + "\n" }
		said = words
		if _, err := y.Gate(ctx, v, l); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s, _ := y.Store.State(ctx, l.Key); s.Phase != store.Verified || !strings.Contains(heard, "is not kept") || strings.Contains(heard, "ALARM") {
			t.Fatalf("%s: %+v %s", name, s, heard)
		}
		is(y.Store, st.File, "")
	}
}

// moody keeps nothing of approvers while it is off. asked counts the tries.
type moody struct {
	store.Store
	mu    sync.Mutex
	off   bool
	asked int
	hangs chan struct{} // not nil: a try waits until it ends
}

func (f *moody) SetApprovers(ctx context.Context, file string, a *store.Approvers) error {
	f.mu.Lock()
	f.asked++
	off, hangs := f.off, f.hangs
	f.mu.Unlock()
	if hangs != nil {
		<-hangs
	}
	if off {
		return errors.New("no room")
	}
	return f.Store.SetApprovers(ctx, file, a)
}

func (f *moody) set(off bool, hangs chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.off, f.hangs = off, hangs
}

func (f *moody) tries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

// owing is a worker over a store that can fail, with a clock and a log of its own. says gives it an answer about one file.
type owing struct {
	*Worker
	f     *moody
	mu    sync.Mutex
	at    time.Time
	heard string
}

func owes(t *testing.T) *owing {
	o := &owing{f: &moody{Store: store.NewMemory()}, at: time.Unix(1_800_000_000, 0)}
	o.Worker = &Worker{Store: o.f, Now: func() time.Time { o.mu.Lock(); defer o.mu.Unlock(); return o.at }, Log: func(f string, a ...any) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.heard += fmt.Sprintf(f, a...) + "\n"
	}}
	return o
}

func (o *owing) on(d time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.at = o.at.Add(d)
}

func (o *owing) log() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.heard
}

const ownFile = "0x01"

func (o *owing) says(word, names string) {
	var a verdict
	line := []byte(`{"verdict":"` + word + `","reason":` + map[bool]string{true: "null", false: `"state"`}[word == "verified"] + `,"outcome":{},"effects":{},"actionKey":{"chainId":"0"},
		"approvers":` + names + `}`)
	if err := a.read(line); err != nil {
		panic(err)
	}
	a.Outcome.Block.Number, a.Outcome.Block.Timestamp = "0", "0"
	o.approved(ctx, ownFile, store.Leg{}, store.State{}, line, a)
}

func (o *owing) gives(t *testing.T, want string) {
	t.Helper()
	got := ""
	if a, err := o.Approvers(ctx, ownFile); err == nil {
		got = fmt.Sprintf("%s %v %s", a.Said, a.Checked, a.Reason)
	} else if !errors.Is(err, store.ErrAbsent) {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}

func until(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in 10 s: %s", what)
		}
	}
}

// AR-1. Names that were checked are not given as checked after a later answer that takes it back, whether its names have a form that is read, and whether it can be kept.
func TestALaterAnswerTakesCheckedBack(t *testing.T) {
	for name, x := range map[string]struct {
		words string
		off   bool
		want  string
	}{
		"refused":                            {byWhom, false, byWhom + " false state"},
		"refused, not kept":                  {byWhom, true, byWhom + " false state"},
		"refused, in another form":           {`[1]`, false, ""},
		"refused, in another form, not kept": {`[1]`, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			o := owes(t)
			o.says("verified", byWhom)
			o.gives(t, byWhom+" true ")
			o.f.set(x.off, nil)
			o.says("refused", x.words)
			o.gives(t, x.want)
			if !x.off {
				if a, err := o.Store.Approvers(ctx, ownFile); err == nil && a.Checked {
					t.Fatal("the store still has them as checked")
				}
			}
		})
	}
	o := owes(t) // and names are not checked before they are kept
	o.f.set(true, nil)
	o.says("verified", byWhom)
	o.gives(t, "")
}

// AR-2. An answer that could not be kept is tried again, after a time that grows, until it is kept. The log has each try. Only the newest answer about a file is kept.
func TestAnAnswerThatIsNotKeptIsTriedAgain(t *testing.T) {
	o := owes(t)
	o.f.set(true, nil)
	o.says("refused", byWhom)
	running, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { defer close(ended); o.keep(running, time.Millisecond) }()
	defer func() { stop(); <-ended }()
	n := 1
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour} {
		until(t, "a line in the log", func() bool {
			return strings.Count(o.log(), "tried again in "+wait.String()+":") > 0 && o.f.tries() == n
		})
		o.on(wait - time.Second)
		time.Sleep(20 * time.Millisecond)
		if got := o.f.tries(); got != n {
			t.Fatalf("%d tries before %s have passed, want %d", got, wait, n)
		}
		o.on(time.Second)
		n++
		until(t, "another try", func() bool { return o.f.tries() == n })
	}
	until(t, "the last line", func() bool { return strings.Count(o.log(), "tried again in 1h0m0s:") == 3 })
	o.says("verified", byWhom) // newer
	o.f.set(false, nil)
	o.on(time.Hour)
	until(t, "it is kept", func() bool { return strings.Contains(o.log(), "is kept now") })
	o.gives(t, byWhom+" true ")
	n = o.f.tries()
	o.on(24 * time.Hour)
	time.Sleep(20 * time.Millisecond)
	if o.f.tries() != n || strings.Contains(o.log(), "ALARM") {
		t.Fatalf("what is kept is tried again: %s", o.log())
	}
}

// A store that hangs over one answer holds no other up: the next one waits beside the leg, and in the end the newest stands.
func TestAnAnswerThatHangsHoldsNoLegUp(t *testing.T) {
	o := owes(t)
	hangs := make(chan struct{})
	o.f.set(false, hangs)
	first := make(chan struct{})
	go func() { defer close(first); o.says("verified", byWhom) }()
	until(t, "the first try", func() bool { return o.f.tries() == 1 })
	second := make(chan struct{})
	go func() { defer close(second); o.says("refused", byWhom) }()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Error("the second answer waits for the first")
	}
	o.f.set(false, nil)
	close(hangs)
	<-first
	<-second
	o.gives(t, byWhom+" false state") // the first came into the store after the second was known
	running, stop := context.WithCancel(ctx)
	stop()
	o.keep(running, time.Hour)
	if a, err := o.Store.Approvers(ctx, ownFile); err != nil || a.Checked {
		t.Fatalf("%+v %v", a, err)
	}
}

// What is owed when the worker ends is tried a last time, also when its time has not come, and the log says what is lost.
func TestWhatIsOwedAtTheEndIsNotKeptWithoutALine(t *testing.T) {
	o := owes(t)
	running, stop := context.WithCancel(ctx)
	stop()
	o.f.set(true, nil)
	o.says("refused", byWhom)
	o.f.set(false, nil)
	o.keep(running, time.Hour)
	if _, err := o.Store.Approvers(ctx, ownFile); err != nil {
		t.Fatal(err)
	}
	o.f.set(true, nil)
	o.says("refused", `[1]`)
	o.keep(running, time.Hour)
	if !strings.Contains(o.log(), "is not kept: the worker ends") {
		t.Fatal(o.log())
	}
}

// The loop of the gate is what tries again.
func TestTheGateKeepsWhatIsOwed(t *testing.T) {
	o := owes(t)
	o.f.set(true, nil)
	o.says("refused", byWhom)
	o.f.set(false, nil)
	o.on(time.Minute)
	running, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { defer close(ended); o.Gates(running, nil, time.Millisecond) }()
	until(t, "it is kept", func() bool { _, err := o.Store.Approvers(ctx, ownFile); return err == nil })
	stop()
	<-ended
}
