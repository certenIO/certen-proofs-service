package store_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/lights"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

var ctx = context.Background()

func TestMemory(t *testing.T) { conformance(t, store.NewMemory()) }

// TestPostgres makes a schema and a login of its own in the database of CERTEN_TEST_DB, and takes both away again. The login may write what the
// worker writes, and owns nothing.
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("CERTEN_TEST_DB")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI: a database test that did not run is not a green one")
		}
		t.Log("CERTEN_TEST_DB is not set: the PostgreSQL store is tested in CI")
		return
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "outcome_" + hex.EncodeToString(b)
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	one, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	do := func(q string) {
		t.Helper()
		if _, err := one.ExecContext(ctx, q); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	do("CREATE SCHEMA " + name)
	defer func() {
		do("DROP SCHEMA " + name + " CASCADE")
		do("DROP ROLE " + name)
	}()
	do("SET search_path = " + name)
	do("CREATE ROLE " + name + " LOGIN PASSWORD '" + name + "'")
	open := func(user *url.Userinfo) (*store.Postgres, error) {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if user != nil {
			u.User = user
		}
		q := u.Query()
		q.Set("search_path", name)
		u.RawQuery = q.Encode()
		return store.OpenPostgres(ctx, u.String())
	}
	login := url.UserPassword(name, name)
	do("GRANT USAGE ON SCHEMA " + name + " TO " + name)
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "tables") {
		t.Fatalf("a database without the tables: %v", err)
	}
	do(store.Schema)
	do("GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA " + name + " TO " + name)
	if _, err := open(nil); err == nil || !strings.Contains(err.Error(), "superuser") {
		t.Fatalf("the administrator's login: %v", err)
	}
	p, err := open(login)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	conformance(t, p)
	if err := p.Alone(ctx); err != nil {
		t.Fatal(err)
	}
	second, err := open(login)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.Alone(ctx); err == nil {
		t.Fatal("two workers run on one database")
	}
	// one table of its own is one too many
	do("ALTER TABLE kernel_logs OWNER TO " + name)
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "owns the tables") {
		t.Fatalf("the owner of a table: %v", err)
	}
	for _, q := range []string{"DELETE FROM kernel_evidence", "UPDATE kernel_evidence SET size = 1", "TRUNCATE kernel_evidence CASCADE"} {
		if _, err := one.ExecContext(ctx, q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func conformance(t *testing.T, s store.Store) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	same := func(got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
	}
	absent := func(err error) {
		t.Helper()
		if !errors.Is(err, store.ErrAbsent) {
			t.Fatalf("not absent: %v", err)
		}
	}
	leg := func(tx string, chainID uint64) store.Leg {
		return store.Leg{Key: store.Key{ChainID: chainID, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: "0x" + strings.Repeat(tx, 32)}, Index: 1, Operators: 2,
			Record: accumulate.Record{Transaction: []byte{1, 2}, Block: 7, Time: 1796859032, Receipt: accumulate.Receipt{Anchor: "0x01", Entries: []accumulate.Entry{{Hash: "0x02", Right: true}}}}}
	}
	a, b := leg("aa", 84532), leg("bb", 18446744073709551615)
	ok(s.AddLeg(ctx, a))
	ok(s.AddLeg(ctx, b))
	core := []byte(`{"a":1}`)
	name := evidence.Hash(core)
	ok(s.PutFile(ctx, name, core))
	ok(s.PutFile(ctx, name, core))
	got, err := s.File(ctx, name)
	ok(err)
	same(got, core)
	_, err = s.File(ctx, "0x00")
	absent(err)

	legs, err := s.Legs(ctx)
	ok(err)
	same(legs, []store.Leg{a, b})
	_, err = s.State(ctx, leg("cc", 1).Key)
	absent(err)
	absent(s.SetState(ctx, leg("cc", 1).Key, store.State{}))
	held := store.State{Phase: store.Held, Hold: "state_pending", Detail: "x", Status: "not_executed", Reason: "window_passed", Authorization: "not_proven_on_chain",
		Block: 18446744073709551615, BlockHash: "0x03", Leaf: "0x04"}
	built := store.State{Phase: store.Built, Status: "executed", Authorization: "proven_on_chain", Effect: "no_effect_declared", Block: 5, Time: 99, BlockHash: "0x03", Tx: "0x05",
		Leaf: "0x04", Evidence: name, Size: len(core), File: name}
	refused := built
	refused.Phase, refused.Hold, refused.Refused, refused.Retry = store.Held, "evidence_refused:x", "v1", 1797000000
	built.Final = true
	for _, x := range []store.State{held, {}, held, refused, built} {
		ok(s.SetState(ctx, a.Key, x))
		st, err := s.State(ctx, a.Key)
		ok(err)
		same(st, x)
	}
	news := func(k store.Key, bodies ...string) {
		t.Helper()
		st, err := s.State(ctx, k)
		ok(err)
		raw := [][]byte{}
		for _, b := range bodies {
			raw = append(raw, []byte(b))
		}
		ok(s.SetState(ctx, k, st, raw...))
	}
	said := func(got []store.Push, err error) (out []string) {
		t.Helper()
		ok(err)
		for _, p := range got {
			out = append(out, p.TxHash[2:4]+" "+string(p.Body)+p.End)
		}
		return out
	}
	news(a.Key, "1", "2")
	news(b.Key, "3")
	news(a.Key, "4")
	absent(s.SetState(ctx, leg("cc", 1).Key, store.State{}, []byte("5")))
	same(said(s.WaitingPushes(ctx)), []string{"aa 1", "aa 2", "bb 3", "aa 4"})
	waiting, err := s.WaitingPushes(ctx)
	ok(err)
	same(waiting[2].Key, b.Key)
	ok(s.EndPush(ctx, waiting[0].ID, store.Taken))
	same(said(s.WaitingPushes(ctx)), []string{"aa 2", "bb 3", "aa 4"})
	ok(s.EndPush(ctx, waiting[1].ID, store.Refused))
	same(said(s.WaitingPushes(ctx)), []string{"bb 3"})
	same(said(s.Pushes(ctx, a.Key)), []string{"aa 1taken", "aa 2refused", "aa 4"})
	absent(s.EndPush(ctx, 1<<40, store.Taken))

	// After a decision nothing that comes before it is told, whoever is late. Another decision is told: the gateway then has two, and says so.
	turn := leg("dd", 1)
	ok(s.AddLeg(ctx, turn))
	tell := func(phase string, more ...string) []byte {
		return []byte(`{"phase":"` + phase + `"` + strings.Join(more, "") + `}`)
	}
	decided := func(x store.State, pushes ...[]byte) {
		t.Helper()
		was, err := s.State(ctx, turn.Key)
		ok(err)
		if err := s.SetState(ctx, turn.Key, x, pushes...); !errors.Is(err, store.ErrDecided) {
			t.Fatalf("%+v after %+v: %v", x, was, err)
		}
		is, err := s.State(ctx, turn.Key)
		ok(err)
		same(is, was)
	}
	ok(s.SetState(ctx, turn.Key, held, tell("seen"), tell("held")))
	ok(s.SetState(ctx, turn.Key, held, tell("seen", `,"final":true`)))
	ok(s.SetState(ctx, turn.Key, built, tell("observed"), tell("evidence_built")))
	decided(built, tell("held"), tell("seen"))
	ok(s.SetState(ctx, turn.Key, held, tell("held")))
	decided(held, tell("seen"))
	ok(s.SetState(ctx, turn.Key, built, tell("observed", `,"blockNumber":6`)))
	told := len(said(s.Pushes(ctx, turn.Key)))
	same(told, 7)
	// What is verified stays so for everybody but the gate, which holds it with its own evidence. What is written stays for good.
	verified := built
	verified.Phase = store.Verified
	whole := s.(interface {
		Whole(context.Context, string) (string, error)
	})
	_, err = whole.Whole(ctx, verified.Evidence) // built, and not verified yet
	absent(err)
	ok(s.SetState(ctx, turn.Key, verified, tell("verified")))
	file, err := whole.Whole(ctx, verified.Evidence)
	ok(err)
	same(file, verified.File)
	_, err = whole.Whole(ctx, "0x"+strings.Repeat("98", 32))
	absent(err)
	other := refused
	other.Evidence = "0x" + strings.Repeat("99", 32)
	for _, x := range []store.State{{}, held, built, other} {
		decided(x, tell("held"))
	}
	ok(s.SetState(ctx, turn.Key, verified))
	ok(s.SetState(ctx, turn.Key, refused))
	ok(s.SetState(ctx, turn.Key, verified))
	written := verified
	written.Phase = "written"
	ok(s.SetState(ctx, turn.Key, written))
	for _, x := range []store.State{{}, held, built, refused, verified} {
		decided(x)
	}
	same(len(said(s.Pushes(ctx, turn.Key))), told+1)

	late := a
	late.Record.Time++
	ok(s.AddLeg(ctx, late)) // a finished leg keeps the record that its evidence was made of
	st, err := s.State(ctx, a.Key)
	ok(err)
	ok(s.SetState(ctx, a.Key, store.State{}))
	legs, err = s.Legs(ctx)
	ok(err)
	same(legs, []store.Leg{a, b})
	ok(s.SetState(ctx, a.Key, st))
	ok(s.AddLeg(ctx, a)) // a second intake does not begin again
	again := b
	again.Record.Time++ // the first record was wrong, and nothing is finished
	ok(s.AddLeg(ctx, again))
	legs, err = s.Legs(ctx)
	ok(err)
	same(legs, []store.Leg{again})
	more, fewer := again, again
	more.Operators++
	fewer.Record.Time++ // the word of fewer operators does not replace that of more
	ok(s.AddLeg(ctx, more))
	ok(s.AddLeg(ctx, fewer))
	legs, err = s.Legs(ctx)
	ok(err)
	same(legs, []store.Leg{more})
	all, err := s.All(ctx) // the finished ones as well
	ok(err)
	same([]bool{slices.ContainsFunc(all, func(l store.Leg) bool { return l.Key == a.Key }), slices.ContainsFunc(all, func(l store.Leg) bool { return l.Key == b.Key })}, []bool{true, true})

	now := time.Unix(1797000000, 0)
	raised := func(subject, kind string, after time.Duration, want bool) {
		t.Helper()
		got, err := s.Trouble(ctx, subject, kind, now.Add(after), time.Hour)
		ok(err)
		same(got, want)
	}
	raised("a", "x", 0, false)
	raised("a", "x", 59*time.Minute, false)
	raised("a", "y", 59*time.Minute, false)
	raised("a", "x", time.Hour, true)
	raised("a", "x", 24*time.Hour, false)
	raised("a", "y", 2*time.Hour, true)
	raised("a", "x", 25*time.Hour, true)
	raised("b", "x", 25*time.Hour, false)
	ok(s.TroubleOver(ctx, "a"))
	raised("a", "x", 60*time.Hour, false)
	raised("b", "x", 60*time.Hour, true)
	raised("d", "x", 0, false)
	raised("d", "y", 0, false)
	ok(s.TroubleOver(ctx, "d", "y", "z"))
	raised("d", "x", time.Hour, false)
	raised("d", "y", time.Hour, true)
	if at, err := s.Trouble(ctx, "c", "x", now, 0); err != nil || !at {
		t.Fatal("no alarm at once", err)
	}
	alarms, err := s.Alarms(ctx) // not b and d with the kind x: nobody was called for d x, and what is over is gone
	ok(err)
	for i := range alarms {
		alarms[i].Since = alarms[i].Since.UTC()
	}
	same(alarms, []store.Alarm{{Subject: "c", Kind: "x", Since: now.UTC()}, {Subject: "d", Kind: "y", Since: now.UTC()}, {Subject: "b", Kind: "x", Since: now.Add(25 * time.Hour).UTC()}})

	troubles, err := s.Troubles(ctx) // those that nobody was called for as well
	ok(err)
	same(troubles, []store.InTrouble{{Subject: "a", Kind: "x"}, {Subject: "b", Kind: "x", Raised: true}, {Subject: "c", Kind: "x", Raised: true},
		{Subject: "d", Kind: "x"}, {Subject: "d", Kind: "y", Raised: true}})

	ok(s.PutHop(ctx, 1, "0xl", 3, 5, []byte("h")))
	got, err = s.Hop(ctx, 1, "0xl", 3, 5)
	ok(err)
	same(got, []byte("h"))
	ok(s.PutHop(ctx, 1, "0xl", 3, 5, []byte("i")))
	got, err = s.Hop(ctx, 1, "0xl", 3, 5)
	ok(err)
	same(got, []byte("i"))
	ok(s.PutHop(ctx, 1, "0xl", 3, 5, nil)) // a bad one is thrown out
	got, err = s.Hop(ctx, 1, "0xl", 3, 5)
	ok(err)
	same(got, []byte{})
	_, err = s.Hop(ctx, 1, "0xl", 4, 5)
	absent(err)
	ok(s.PutTransaction(ctx, common.Hash{1}, []byte("t")))
	got, err = s.Transaction(ctx, common.Hash{1})
	ok(err)
	same(got, []byte("t"))
	_, err = s.Transaction(ctx, common.Hash{2})
	absent(err)

	x, y := common.Address{1}, common.Address{2}
	log := func(a common.Address, block uint64, index uint) types.Log {
		return types.Log{Address: a, Topics: []common.Hash{{9}}, Data: []byte{1, 2, 3}, BlockNumber: block, Index: index, TxHash: common.Hash{5}, BlockHash: common.Hash{6}}
	}
	none := lights.Cursor{}
	c5, c9 := lights.Cursor{Number: 5, Hash: common.Hash{55}}, lights.Cursor{Number: 9, Hash: common.Hash{99}}
	at, logs, err := s.Logs(ctx, 1, x)
	ok(err)
	same(at, none)
	same(len(logs), 0)
	ok(s.AddLogs(ctx, 1, []common.Address{x, y}, none, c5, []types.Log{log(x, 2, 11), log(y, 2, 12), log(x, 4, 0), log(common.Address{3}, 4, 1)}))
	ok(s.AddLogs(ctx, 1, []common.Address{x}, c5, c9, []types.Log{log(x, 9, 2)}))
	if err := s.AddLogs(ctx, 1, []common.Address{y, x}, c5, c9, []types.Log{log(y, 9, 3)}); !errors.Is(err, store.ErrMoved) {
		t.Fatalf("a cursor that another has moved: %v", err)
	}
	if err := s.AddLogs(ctx, 1, []common.Address{y}, none, c9, nil); !errors.Is(err, store.ErrMoved) {
		t.Fatalf("a second start: %v", err)
	}
	at, logs, err = s.Logs(ctx, 1, x)
	ok(err)
	same(at, c9)
	same(logs, []types.Log{log(x, 2, 11), log(x, 4, 0), log(x, 9, 2)})
	at, logs, err = s.Logs(ctx, 1, y)
	ok(err)
	same(at, c5)
	same(logs, []types.Log{log(y, 2, 12)})
	ok(s.DropLogs(ctx, 1, x))
	at, _, err = s.Logs(ctx, 1, x)
	ok(err)
	same(at, none)
}
