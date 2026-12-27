package feed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// payments are records of transactions with legs on these chains, by their hash.
type payments map[string]accumulate.Record

func (p payments) add(t *testing.T, chains ...int64) string {
	t.Helper()
	return p.of(t, 1, chains...)
}

// of is one of this kind.
func (p payments) of(t *testing.T, kind uint8, chains ...int64) string {
	t.Helper()
	b := real(t)
	in, err := accumulate.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	was := derivation.EncodeIndex(in.Legs)
	in.Legs[0].Kind = kind
	in.Legs[0].ChainID, in.Legs[0].NotBefore = big.NewInt(chains[0]), in.Legs[0].NotBefore+uint64(len(p)) // each is another transaction
	for _, c := range chains[1:] {
		g := in.Legs[0]
		g.ChainID = big.NewInt(c)
		in.Legs = append(in.Legs, g)
	}
	// 01 header, 02 body; the body is 01 05, 02 entry; the entry is 01 03 and an 02 for each item, the first of which is the index
	part := func(n byte, x []byte) []byte { return append(binary.AppendUvarint([]byte{n}, uint64(len(x))), x...) }
	n, w := binary.Uvarint(b[1:])
	head, rest := b[1+w:1+w+int(n)], b[bytes.Index(b, was)+len(was):]
	entry := slices.Concat([]byte{1, 3}, part(2, derivation.EncodeIndex(in.Legs)), rest)
	b = append(part(1, head), part(2, append([]byte{1, 5}, part(2, entry)...))...)
	if in, err = accumulate.Open(b); err != nil {
		t.Fatal(err)
	}
	tx := hex.EncodeToString(in.TxHash[:])
	p[tx] = accumulate.Record{Transaction: b, Block: 7}
	return tx
}

// real is a payment on Kermit, as its node gave it.
var real = func() func(*testing.T) []byte {
	var kept []byte
	return func(t *testing.T) []byte {
		t.Helper()
		if kept != nil {
			return bytes.Clone(kept)
		}
		raw, err := os.ReadFile("../accumulate/testdata/kermit.json")
		if err != nil {
			t.Fatal(err)
		}
		var all []struct {
			Message json.RawMessage
			Entry   json.RawMessage
			Commits map[string]json.RawMessage
		}
		if err := json.Unmarshal(raw, &all); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer := all[0].Commits[r.URL.Query().Get("height")]
			if r.Method == http.MethodPost {
				var q struct {
					Params struct{ Query map[string]any }
				}
				_ = json.NewDecoder(r.Body).Decode(&q)
				result := all[0].Message
				if q.Params.Query["queryType"] == "chain" {
					result = all[0].Entry
				}
				answer, _ = json.Marshal(map[string]json.RawMessage{"result": result})
			}
			_, _ = w.Write(answer)
		}))
		defer srv.Close()
		const tx = "cfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
		hash, _ := hex.DecodeString(tx)
		record, _, err := accumulate.Read(context.Background(), []accumulate.Node{{Operator: "a", API: srv.URL + "/v3", Comet: []string{srv.URL}}}, [32]byte(hash))
		if err != nil {
			t.Fatal(err)
		}
		kept = record.Transaction
		return bytes.Clone(kept)
	}
}()

type rig struct {
	*Feed
	m     *store.Memory
	p     payments
	now   time.Time
	asked map[string]int
	fails map[string]error
	ops   int
	log   []string
	// elsewhere is what the config gives to another writer.
	elsewhere map[uint64]string
}

func newRig(lists ...List) *rig {
	r := &rig{m: store.NewMemory(), p: payments{}, now: time.Unix(1_800_000_000, 0), asked: map[string]int{}, fails: map[string]error{}, ops: 2,
		elsewhere: map[uint64]string{6436000: MidnightWriter, 6436001: MidnightWriter, 6436002: MidnightWriter, 6436099: MidnightWriter}}
	r.Feed = r.feed(lists...)
	return r
}

// feed is the same worker after a start.
func (r *rig) feed(lists ...List) *Feed {
	return &Feed{Lists: lists, Need: 2, Serves: map[uint64]bool{84532: true}, Elsewhere: r.elsewhere, Store: r.m, Now: func() time.Time { return r.now },
		Log: func(f string, a ...any) { r.log = append(r.log, fmt.Sprintf(f, a...)) },
		Read: func(_ context.Context, h [32]byte) (accumulate.Record, int, error) {
			tx := hex.EncodeToString(h[:])
			r.asked[tx]++
			if err := r.fails[tx]; err != nil {
				return accumulate.Record{}, 0, err
			}
			return r.p[tx], r.ops, nil
		}}
}

func (r *rig) rounds(t *testing.T, n int, every time.Duration) {
	t.Helper()
	for range n {
		if err := r.round(context.Background()); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(every)
	}
}

func (r *rig) said(what string) (n int) {
	for _, l := range r.log {
		if strings.Contains(l, what) {
			n++
		}
	}
	return n
}

func (r *rig) legs(t *testing.T) int {
	t.Helper()
	l, err := r.m.All(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func write(t *testing.T, file string, txs ...string) {
	t.Helper()
	list := []map[string]any{}
	for _, tx := range txs {
		list = append(list, map[string]any{"tx": tx, "chain": 1}) // more than is needed may stand there
	}
	raw, _ := json.Marshal(map[string]any{"payments": list})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPaymentsAreTakenOnce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	var answer func(http.ResponseWriter)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w) }))
	defer srv.Close()
	r := newRig(List{Name: "file", From: file}, List{Name: "address", From: srv.URL + "/?key=secret"})
	a, b := r.p.add(t, 84532), r.p.add(t, 84532)
	write(t, file, a)
	answer = func(w http.ResponseWriter) {
		fmt.Fprintf(w, `{"payments":[{"tx":"0x%s"},{"tx":"%s"}]}`, strings.ToUpper(b), a)
	}
	r.rounds(t, 3, time.Minute)
	if r.legs(t) != 2 || r.asked[a] != 1 || r.asked[b] != 1 {
		t.Fatalf("%d legs, asked %v, %v", r.legs(t), r.asked, r.log)
	}
	// After a start what is there whole is not read again.
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 2, time.Minute)
	if r.asked[a] != 1 || r.asked[b] != 1 {
		t.Fatalf("read again: %v", r.asked)
	}
	// One list is away: the other one goes on, and after a quarter of an hour there is an alarm, without the address.
	answer = func(w http.ResponseWriter) { http.Error(w, "no", 503) }
	c := r.p.add(t, 84532)
	write(t, file, a, c)
	r.rounds(t, 1, 14*time.Minute)
	r.rounds(t, 1, 2*time.Minute)
	if r.legs(t) != 3 || r.said("ALARM") != 0 {
		t.Fatalf("%d legs, %v", r.legs(t), r.log)
	}
	r.rounds(t, 3, time.Minute)
	if r.said("ALARM the list address: no_answer: HTTP 503") != 1 {
		t.Fatal(r.log)
	}
	srv.Close()
	if _, err := r.get(context.Background(), r.Lists[1]); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("the address of a list would be in the log: %v", err)
	}
}

func TestWhatIsNoList(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	a := r.p.add(t, 84532)
	for name, text := range map[string]string{"nothing": "", "another form": `{"wanted":[]}`, "cut off": `{"payments":[{"tx":"` + a, "a bad entry": `{"payments":[{"tx":"` + a + `"},{"tx":"zz"}]}`,
		"a short hash": `{"payments":[{"tx":"` + a[:62] + `"},{"tx":"` + a + `"}]}`} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := r.get(context.Background(), r.Lists[0]); err == nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	write(t, file)
	if got, err := r.get(context.Background(), r.Lists[0]); err != nil || len(got) != 0 {
		t.Errorf("an empty list is one: %v %v", got, err)
	}
	for name, l := range map[string][]List{"no name": {{From: "x"}}, "no place": {{Name: "x"}}, "twice": {{Name: "x", From: "a"}, {Name: "x", From: "b"}},
		"two places": {{Name: "x", From: "a", Gateway: true}}, "the gateway's is complete": {{Name: "x", Gateway: true, Complete: true}}} {
		if Check(l, true) == nil {
			t.Error(name)
		}
	}
	good := []List{{Name: "x", From: "a", Complete: true}, {Name: "y", Gateway: true}}
	if err := Check(good, true); err != nil || Check(good, false) == nil || Check(good[:1], false) != nil {
		t.Error("a list of the gateway", err)
	}
}

func TestWhatCannotBeRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	a, b := r.p.add(t, 84532), r.p.add(t, 84532)
	r.fails[a] = errors.New("not delivered")
	write(t, file, a, b)
	r.rounds(t, 60, time.Minute)
	if r.legs(t) != 1 || r.asked[a] != 6 { // at 0, 1, 3, 7, 15 and 31 minutes
		t.Fatalf("%d legs, asked %v", r.legs(t), r.asked)
	}
	r.rounds(t, 40, time.Hour)
	if n := r.asked[a]; n < 10 || n > 16 || r.said("ALARM payment "+a+": cannot_be_taken: not delivered") != 1 {
		t.Fatalf("asked %d times, %v", n, r.log)
	}
	delete(r.fails, a)
	r.rounds(t, 7, time.Hour)
	if r.legs(t) != 2 {
		t.Fatal("it is never taken")
	}

	// A list that is away drops nothing: the wait for what cannot be read goes on.
	r.fails[a] = errors.New("not delivered")
	r.done[a] = false
	r.rounds(t, 1, time.Second)
	r.Lists = append(r.Lists, List{Name: "away", From: file + "x"})
	write(t, file, b)
	n := r.asked[a]
	r.rounds(t, 1, time.Second)
	write(t, file, a, b)
	if r.rounds(t, 1, time.Hour); r.asked[a] != n {
		t.Fatal("it is asked again at once")
	}
	r.Lists = r.Lists[:1]
	delete(r.fails, a)
	r.rounds(t, 1, time.Hour)

	// One operator less than wanted, and bytes that end the program.
	c, d := r.p.add(t, 84532), strings.Repeat("ab", 32)
	write(t, file, a, b, c, d)
	r.ops = 1
	r.rounds(t, 1, time.Hour)
	if r.legs(t) != 2 || r.asked[c] != 1 || r.asked[d] != 1 {
		t.Fatalf("one operator's word is taken: %v", r.asked)
	}
	r.ops = 2
	read := r.Read
	r.Read = func(ctx context.Context, h [32]byte) (accumulate.Record, int, error) {
		if hex.EncodeToString(h[:]) == d {
			panic("planted")
		}
		return read(ctx, h)
	}
	r.rounds(t, 1, time.Hour)
	if r.legs(t) != 3 {
		t.Fatal("what cannot be read keeps the next one out")
	}

	// Many at once: the nodes of Accumulate are asked a few at a time.
	var many []string
	for range 45 {
		many = append(many, r.p.add(t, 84532))
	}
	write(t, file, many...)
	for _, want := range []int{23, 43, 48} {
		if r.rounds(t, 1, time.Minute); r.legs(t) != want {
			t.Fatalf("%d legs, want %d", r.legs(t), want)
		}
	}
	if len(r.again) != 0 {
		t.Fatalf("what no list names any more is kept: %v", r.again)
	}
}

func TestALegThatIsNotServed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	a := r.p.add(t, 1)
	write(t, file, a)
	r.rounds(t, 30, time.Hour)
	if r.legs(t) != 0 || r.said("ALARM payment "+a+": cannot_be_taken: its leg 0 is on chain 1") != 1 {
		t.Fatalf("%d legs, %v", r.legs(t), r.log)
	}
	// The leg beside it is taken, and after a start such a payment is looked at again: the config may have the chain now.
	b := r.p.add(t, 84532, 1)
	write(t, file, b)
	r.rounds(t, 1, time.Hour)
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 1, time.Hour)
	r.Serves[1] = true
	r.rounds(t, 1, time.Hour)
	if r.legs(t) != 3 || r.asked[b] != 3 || !r.done[a] { // and the first payment, which no list names any more but for which somebody was called
		t.Fatalf("%d legs, asked %v", r.legs(t), r.asked)
	}
	in, err := accumulate.Open(r.p[a].Transaction)
	if err != nil {
		t.Fatal(err)
	}
	delete(r.Serves, 1)
	good := in.Legs[0]
	good.ChainID = big.NewInt(84532)
	late := good
	late.NotAfter = 1 << 60
	in.Legs = append(in.Legs, late, good)
	if legs, _, err := r.served(in, 2, r.p[a]); err == nil || len(legs) != 1 || legs[0].Index != 2 {
		t.Fatalf("the leg that is served comes without its place, or not at all: %v %v", legs, err)
	}
}

func TestAListThatLeavesOneOut(t *testing.T) {
	dir := t.TempDir()
	all, part := filepath.Join(dir, "all.json"), filepath.Join(dir, "part.json")
	r := newRig(List{Name: "all", From: all, Complete: true}, List{Name: "part", From: part})
	a, b := r.p.add(t, 84532), r.p.add(t, 84532)
	write(t, all, a)
	write(t, part, b)
	r.rounds(t, 24, time.Hour)
	if r.legs(t) != 2 || r.said("ALARM") != 0 {
		t.Fatalf("%d legs, %v", r.legs(t), r.log)
	}
	r.rounds(t, 2, time.Hour)
	if r.said("ALARM payment "+b+" in the list all: not_named: only named by part") != 1 || r.said("ALARM") != 1 {
		t.Fatal(r.log)
	}
	// While the complete list does not answer it leaves nothing out, and once it names the payment the trouble is over.
	write(t, all, a, b)
	r.rounds(t, 1, time.Hour)
	if err := os.Remove(all); err != nil {
		t.Fatal(err)
	}
	r.rounds(t, 30, time.Hour)
	write(t, all, a)
	r.rounds(t, 23, time.Hour)
	if r.said("not_named") != 1 {
		t.Fatalf("the time before counts: %v", r.log)
	}
}

// The config wanted one operator and now wants two. What was taken with one is read again after the start, and only that.
func TestMoreOperatorsAreWanted(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	a := r.p.add(t, 84532)
	write(t, file, a)
	r.Need, r.ops = 1, 1
	r.rounds(t, 2, time.Minute)
	r.ops = 2
	for _, want := range []int{2, 2} {
		r.Feed = r.feed(r.Lists...)
		r.rounds(t, 2, time.Minute)
		if l, err := r.m.All(context.Background()); err != nil || len(l) != 1 || l[0].Operators != 2 || r.asked[a] != want {
			t.Fatalf("%v, asked %d times, %v", l, r.asked[a], err)
		}
	}
}

// What was the matter before a start ends after it as well: else the next time the alarm would come at once.
func TestNamedAgainAfterAStart(t *testing.T) {
	one, all := filepath.Join(t.TempDir(), "one.json"), filepath.Join(t.TempDir(), "all.json")
	r := newRig(List{Name: "one", From: one}, List{Name: "all", From: all, Complete: true})
	a := r.p.add(t, 84532)
	write(t, one, a)
	write(t, all)
	r.rounds(t, 1, time.Hour)
	r.Feed = r.feed(r.Lists...)
	write(t, all, a)
	r.rounds(t, 1, 48*time.Hour)
	write(t, all)
	r.rounds(t, 2, time.Hour)
	if r.said("not_named") != 0 {
		t.Fatal(r.log)
	}
	r.rounds(t, 24, time.Hour)
	if r.said("not_named") != 1 {
		t.Fatal(r.log)
	}
}

// The gateway's list is asked for as the config says, and what is wrong with it is told like that of any other list.
func TestListOfTheGateway(t *testing.T) {
	r := newRig(List{Name: "gateway", Gateway: true})
	a, code := r.p.add(t, 84532), 200
	r.Gateway = func(context.Context) (*http.Response, error) {
		if code == 0 {
			return nil, errors.New("https://secret/")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(`{"payments":[{"tx":"` + a + `"}]}`))}, nil
	}
	if r.rounds(t, 1, time.Minute); r.legs(t) != 1 {
		t.Fatal(r.log)
	}
	for _, x := range []struct {
		code int
		want string
	}{{401, "HTTP 401"}, {0, "no answer"}} {
		code = x.code
		if _, err := r.get(context.Background(), r.Lists[0]); err == nil || err.Error() != x.want {
			t.Errorf("%d: %v", code, err)
		}
	}
}

// What waits for signatures is asked about every ten minutes, for days, and nobody is called: not about it, and not about the complete list that does
// not name it. When it is executed it is taken. One that no node knows is told of as before.
func TestWhatWaitsForSignatures(t *testing.T) {
	dir := t.TempDir()
	own, all := filepath.Join(dir, "own.json"), filepath.Join(dir, "all.json")
	r := newRig(List{Name: "own", From: own}, List{Name: "all", From: all, Complete: true})
	a := r.p.add(t, 84532)
	write(t, own, a)
	write(t, all)
	r.fails[a] = errors.New("not found")
	r.rounds(t, 1, 20*time.Hour)
	r.fails[a] = fmt.Errorf("a: %w", accumulate.ErrPending)
	r.asked[a] = 0
	r.rounds(t, 60, time.Minute)
	if n := r.asked[a]; n != 6 {
		t.Errorf("asked %d times in an hour", n)
	}
	r.rounds(t, 7*24, time.Hour)
	if r.said("ALARM") != 0 {
		t.Fatal(r.log)
	}
	r.fails[a] = errors.New("not found")
	r.rounds(t, 23, time.Hour)
	if r.said("ALARM") != 0 {
		t.Fatalf("the clock of a trouble goes on while it waits: %v", r.log)
	}
	r.rounds(t, 12, time.Hour)
	if r.said("cannot_be_taken") != 1 || r.said("not_named") != 1 {
		t.Fatal(r.log)
	}
	delete(r.fails, a)
	if r.rounds(t, 7, time.Hour); r.legs(t) != 1 {
		t.Fatal("it is never taken")
	}
}

// However many wait for signatures, or cannot be read, a new payment is read in the next round, and each of the others in its turn.
func TestManyThatWaitKeepNoOtherOut(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	var many []string
	for i := range 900 {
		tx := fmt.Sprintf("%064x", i+1)
		r.fails[tx] = accumulate.ErrPending
		many = append(many, tx)
	}
	write(t, file, many...)
	r.rounds(t, 90, 30*time.Second)
	for _, tx := range many {
		if n := r.asked[tx]; n != 2 {
			t.Fatalf("%s was asked about %d times", tx, n)
		}
	}
	a := r.p.add(t, 84532)
	write(t, file, append(many, a)...)
	if r.rounds(t, 1, time.Minute); r.legs(t) != 1 {
		t.Fatal("a new payment waits for those that cannot be read")
	}
}

// VR-F52: a leg on a Midnight network is not this worker's. Its evidence is the Midnight writer's (certen-exec-result/1, module mn), so the feed names
// it served_elsewhere once, takes no leg of it, raises no trouble and does not read the payment again. The legs beside it are taken.
func TestAMidnightLegIsServedElsewhere(t *testing.T) {
	file := filepath.Join(t.TempDir(), "l.json")
	r := newRig(List{Name: "file", From: file})
	only, both := r.p.add(t, 6436001), r.p.add(t, 84532, 6436001)
	write(t, file, only, both)
	r.rounds(t, 30, time.Hour)
	alarms, err := r.m.Alarms(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	named := func(tx string, leg int) string {
		return fmt.Sprintf("payment %s: leg %d on chain 6436001: %s by %s", tx, leg, ServedElsewhere, MidnightWriter)
	}
	if r.legs(t) != 1 || len(alarms) != 0 || r.said("ALARM") != 0 || r.said("cannot_be_taken") != 0 || len(r.again) != 0 ||
		r.asked[only] != 1 || r.asked[both] != 1 || !r.done[only] || !r.done[both] || r.said(named(only, 0)) != 1 || r.said(named(both, 1)) != 1 {
		t.Fatalf("%d legs, alarms %v, asked %v, again %v\n%v", r.legs(t), alarms, r.asked, r.again, r.log)
	}
	if l, err := r.m.All(context.Background()); err != nil || l[0].ChainID != 84532 || strings.TrimPrefix(l[0].TxHash, "0x") != both {
		t.Fatalf("%v %v", l, err)
	}
	// After a start the payment with a leg here is not read again; the other is read once more, and said once more, and no more.
	r.Feed = r.feed(r.Lists...)
	r.rounds(t, 30, time.Hour)
	if r.asked[both] != 1 || r.asked[only] != 2 || r.said(named(only, 0)) != 2 || r.said("ALARM") != 0 || len(r.again) != 0 {
		t.Fatalf("asked %v\n%v", r.asked, r.log)
	}
}

// What the config gives to the Midnight writer is the four networks that CERTEN reserves for it, and nothing else: another chain that the config does
// not have stays a refusal, and a Midnight network that the config has is served like any other.
func TestOnlyMidnightIsServedElsewhere(t *testing.T) {
	r := newRig()
	b := r.p.add(t, 84532)
	in, err := accumulate.Open(r.p[b].Transaction)
	if err != nil {
		t.Fatal(err)
	}
	leg := func(chain int64) accumulate.Intent {
		x := in
		x.Legs = slices.Clone(in.Legs)
		x.Legs[0].ChainID = big.NewInt(chain)
		return x
	}
	for _, c := range []int64{6436000, 6436001, 6436002, 6436099} {
		if legs, elsewhere, err := r.served(leg(c), 2, r.p[b]); err != nil || len(legs) != 0 || len(elsewhere) != 1 || elsewhere[0].ChainID != uint64(c) || elsewhere[0].Leg != 0 || elsewhere[0].By != MidnightWriter {
			t.Errorf("%d: %v %v %v", c, legs, elsewhere, err)
		}
	}
	for _, c := range []int64{1, 6435999, 6436003, 6436098, 6436100} {
		if legs, elsewhere, err := r.served(leg(c), 2, r.p[b]); err == nil || len(legs) != 0 || len(elsewhere) != 0 {
			t.Errorf("%d: %v %v %v", c, legs, elsewhere, err)
		}
	}
	// A chain id is a full 32-byte word: one above 2^64 that ends like a Midnight id is not Midnight.
	for _, c := range []int64{6436001, 6436099} {
		x := leg(c)
		x.Legs[0].ChainID = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(c))
		if legs, elsewhere, err := r.served(x, 2, r.p[b]); err == nil || len(legs) != 0 || len(elsewhere) != 0 {
			t.Errorf("2^64+%d: %v %v %v", c, legs, elsewhere, err)
		}
	}
	r.Serves[6436001] = true
	if legs, elsewhere, err := r.served(leg(6436001), 2, r.p[b]); err != nil || len(legs) != 1 || len(elsewhere) != 0 {
		t.Errorf("a Midnight network in the config: %v %v %v", legs, elsewhere, err)
	}
	// Its window is no matter here: the Midnight writer tells its status.
	late := leg(6436001)
	late.Legs[0].NotAfter = 1 << 60
	delete(r.Serves, 6436001)
	if legs, elsewhere, err := r.served(late, 2, r.p[b]); err != nil || len(legs) != 0 || len(elsewhere) != 1 {
		t.Errorf("a late Midnight leg: %v %v %v", legs, elsewhere, err)
	}
}
