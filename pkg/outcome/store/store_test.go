package store_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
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

func TestMemory(t *testing.T) {
	conformance(t, store.NewMemory())
	finals(t, store.NewMemory())
	corrections(t, store.NewMemory())
	fixes(t, store.NewMemory())
	rebuilt(t, store.NewMemory())
	numbers(t, store.NewMemory())
}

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
		do("DROP ROLE IF EXISTS " + name + "_reader")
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
	// A database of the worker before the writer: its tables, its grants and its rows. It takes the additions and loses nothing.
	before, _, _ := strings.Cut(store.Schema, "-- What the writer of the permanent entries keeps")
	do(before)
	do("GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA " + name + " TO " + name)
	do("CREATE ROLE " + name + "_reader")
	do("GRANT SELECT ON kernel_leg_outcomes TO " + name + "_reader")
	do(`INSERT INTO kernel_leg_outcomes (chain_id, kernel, kind, tx_hash, leg_index, accumulate_operators, accumulate_record, phase, hold_reason)
		VALUES (77, '0x' || repeat('cd', 20), 1, '0x' || repeat('ef', 32), 0, 2, '{}', 'held', 'old')`)
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "schemamigrate -outcome") {
		t.Fatalf("a database without the new tables: %v", err)
	}
	owner, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := owner.Query()
	q.Set("search_path", name)
	owner.RawQuery = q.Encode()
	as, err := sql.Open("postgres", owner.String())
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	for range 2 {
		if err := store.Migrate(ctx, as); err != nil {
			t.Fatal(err)
		}
	}
	var phase string
	if err := one.QueryRowContext(ctx, "SELECT hold_reason FROM kernel_leg_outcomes WHERE chain_id = 77 AND entry_tx IS NULL").Scan(&phase); err != nil || phase != "old" {
		t.Fatal("the old row is not what it was: ", phase, err)
	}
	do("DELETE FROM kernel_leg_outcomes WHERE chain_id = 77")
	// A database that has all but the list of the files that are given: those with finality that it has are put on it.
	// A database of the version before this one: it takes the three newest tables, with the worker's grants, and keeps the row that it has.
	do("DROP TABLE kernel_unproven_slots; DROP TABLE kernel_early_slots; DROP TABLE kernel_named_slots")
	do("INSERT INTO kernel_slot_proofs (evidence_sha256, sha256, addition) VALUES ('0x' || repeat('ab', 32), '0x' || encode(sha256('old'), 'hex'), 'old')")
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "schemamigrate -outcome") {
		t.Fatalf("a database without the named slots: %v", err)
	}
	for range 2 {
		if err := store.Migrate(ctx, as); err != nil {
			t.Fatal(err)
		}
	}
	if err := one.QueryRowContext(ctx, "SELECT convert_from(addition, 'UTF8') FROM kernel_slot_proofs WHERE evidence_sha256 = '0x' || repeat('ab', 32)").Scan(&phase); err != nil || phase != "old" {
		t.Fatal("the proof that was kept before is not what it was: ", phase, err)
	}
	// The first tables for named slots had no operator, and not the third table: a database with them gets what it lacks, and its rows stay. Until then no worker starts on it.
	do(`INSERT INTO kernel_named_slots (chain_id, kernel, kind, tx_hash, not_after, slots) VALUES (77, '0x' || repeat('ab', 20), 1, '0x' || repeat('cd', 32), 5, '{}')`)
	do(`INSERT INTO kernel_early_slots (chain_id, kernel, kind, tx_hash, block_number, block_hash, state_root, nodes, operator)
		VALUES (77, '0x' || repeat('ab', 20), 1, '0x' || repeat('cd', 32), 4, '0x' || repeat('01', 32), '0x' || repeat('02', 32), '[]', 'a')`)
	for _, lost := range []string{"ALTER TABLE kernel_early_slots DROP COLUMN operator", "DROP TABLE kernel_unproven_slots", "ALTER TABLE kernel_early_slots DROP COLUMN operator; DROP TABLE kernel_unproven_slots"} {
		do(lost)
		if _, err := open(login); err == nil || !strings.Contains(err.Error(), "schemamigrate -outcome") {
			t.Errorf("after %s: %v", lost, err)
		}
		if err := store.Migrate(ctx, as); err != nil {
			t.Fatal(lost, err)
		}
		q, err := open(login)
		if err != nil {
			t.Errorf("after %s and the migration: %v", lost, err)
			continue
		}
		k := store.Key{ChainID: 77, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: "0x" + strings.Repeat("cd", 32)}
		if e, err := q.EarlyAt(ctx, k, common.HexToHash("0x"+strings.Repeat("01", 32))); err != nil || e.Block != 4 || e.Operator == "" {
			t.Errorf("after %s the kept proof is %+v %v", lost, e, err)
		}
		q.Close()
		var may bool
		if err := one.QueryRowContext(ctx, "SELECT has_table_privilege($1, $2, 'UPDATE')", name, name+".kernel_unproven_slots").Scan(&may); err != nil || !may {
			t.Errorf("after %s the worker may not write why: %v", lost, err)
		}
	}
	do("DELETE FROM kernel_early_slots; DELETE FROM kernel_named_slots")
	// The newest table of all: a database without it takes it, and until then no worker starts.
	do("DROP TABLE kernel_approvals")
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "schemamigrate -outcome") {
		t.Fatalf("a database without who approved: %v", err)
	}
	for range 2 {
		if err := store.Migrate(ctx, as); err != nil {
			t.Fatal(err)
		}
	}
	if q, err := open(login); err != nil {
		t.Fatal(err)
	} else {
		tx := "0x" + strings.Repeat("ef", 32)
		for _, raw := range []string{"first", "second"} {
			if err := q.PutApproval(ctx, tx, []byte(raw)); err != nil {
				t.Fatal("the worker may not keep who approved: ", err)
			}
		}
		if raw, err := q.Approval(ctx, tx); err != nil || string(raw) != "first" {
			t.Fatalf("who approved is %q %v", raw, err)
		}
		q.Close()
	}
	do("DELETE FROM kernel_slot_proofs")
	do("DROP TABLE kernel_slot_proofs")
	if _, err := open(login); err == nil || !strings.Contains(err.Error(), "schemamigrate -outcome") {
		t.Fatalf("a database without the newest table: %v", err)
	}
	do("DROP TABLE kernel_file_approvers")
	do("DROP TABLE kernel_accepted_files")
	do(`INSERT INTO kernel_evidence (sha256, bytes, size) VALUES ('0x' || encode(sha256('final'), 'hex'), 'final', 5)`)
	do(`INSERT INTO kernel_leg_finality (evidence_sha256, blocks, level, file_sha256, checked_by) VALUES ('0x' || repeat('ab', 32), '[]', 3, '0x' || encode(sha256('final'), 'hex'), 'x')`)
	if err := store.Migrate(ctx, as); err != nil {
		t.Fatal(err)
	}
	if err := one.QueryRowContext(ctx, "SELECT file_sha256 FROM kernel_accepted_files WHERE evidence_sha256 = '0x' || repeat('ab', 32)").Scan(&phase); err != nil || phase != evidence.Hash([]byte("final")) {
		t.Fatal("a file that was given before is not given any more: ", phase, err)
	}
	do("DELETE FROM kernel_accepted_files; DELETE FROM kernel_leg_finality")
	// Whoever could read the legs can read what is said of them afterwards, and write nothing of it.
	for _, table := range []string{"kernel_outcome_corrections", "kernel_correction_entries"} {
		var reads, writes bool
		if err := one.QueryRowContext(ctx, "SELECT has_table_privilege($1, $2, 'SELECT'), has_table_privilege($1, $2, 'INSERT')", name+"_reader", name+"."+table).Scan(&reads, &writes); err != nil || !reads || writes {
			t.Errorf("a login that reads the legs, on %s: reads %v, writes %v, %v", table, reads, writes, err)
		}
	}
	if _, err := open(nil); err == nil || !strings.Contains(err.Error(), "superuser") {
		t.Fatalf("the administrator's login: %v", err)
	}
	p, err := open(login)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	conformance(t, p)
	finals(t, p)
	slotProofs(t, p)
	earlySlots(t, p)
	do("DELETE FROM kernel_leg_outcomes WHERE chain_id = 79")
	said(t, p)
	do("DELETE FROM kernel_file_approvers")
	unanswered(t, p, func(d time.Duration) {
		do(fmt.Sprintf("UPDATE kernel_file_approvers SET asked_at = asked_at - interval '%d seconds'", int(d.Seconds())))
	})
	corrections(t, p)
	fixes(t, p)
	rebuilt(t, p)
	numbers(t, p)
	// The database itself keeps the chain of corrections whole, also when two programs pass the store's own look at the same time.
	if _, err := one.ExecContext(ctx, `INSERT INTO kernel_correction_entries (chain_id, kernel, kind, tx_hash, evidence_sha256, corrects, state, account, worker, entry, entry_hash, envelope, envelope_tx, expire,
			accumulate_tx, position, receipt)
		SELECT chain_id, kernel, kind, tx_hash, evidence_sha256, corrects, 'written', account, worker, 'fork', '0x' || encode(sha256(sha256('fork')), 'hex'), 'e', '0x' || repeat('f', 64), 1, accumulate_tx, 99, '{}'
		FROM kernel_correction_entries WHERE entry = 'one' AND state = 'written'`); err == nil || !strings.Contains(err.Error(), "one_correction") {
		t.Fatalf("one entry was corrected twice from one database: %v", err)
	}
	// A row without a declaration is what it was before the worker could judge one, and a row that says something else is no state.
	l := store.Leg{Key: store.Key{ChainID: 78, Kernel: "0x" + strings.Repeat("ab", 20), Kind: 1, TxHash: "0x" + strings.Repeat("dd", 32)}, Operators: 2}
	if err := p.AddLeg(ctx, l); err != nil {
		t.Fatal(err)
	}
	for want, s := range map[string]store.State{"no_effect_declared": {Effect: "no_effect_declared"}, "unmet 0x06 0,3 -": {Effect: "unmet", Declaration: "0x06", Unmet: "0,3"},
		"unprovable - - invalid_declaration": {Effect: "unprovable", Why: "invalid_declaration"}} {
		s.Phase, s.Status = store.Observed, "executed"
		var text string
		if err := errors.Join(p.SetState(ctx, l.Key, s), one.QueryRowContext(ctx, "SELECT effects FROM kernel_leg_outcomes WHERE chain_id = 78").Scan(&text)); err != nil || text != want {
			t.Fatalf("the column effects: %q %v, want %q", text, err, want)
		}
	}
	do("UPDATE kernel_leg_outcomes SET effects = 'unmet 0x06' WHERE chain_id = 78")
	if s, err := p.State(ctx, l.Key); err == nil {
		t.Fatalf("a row that cannot be read: %+v", s)
	}
	do("DELETE FROM kernel_leg_outcomes WHERE chain_id = 78")
	databaseRules(t, one)
	waits(t, one, p)
	earlier, err := open(login)
	if err != nil {
		t.Fatal(err)
	}
	if err := earlier.Alone(ctx); err != nil {
		t.Fatal(err)
	}
	earlier.Close() // and with it the lock, as soon as the server has seen the end
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if err = p.Alone(ctx); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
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
	for _, q := range []string{"DELETE FROM kernel_evidence", "UPDATE kernel_evidence SET size = 1", "TRUNCATE kernel_evidence CASCADE",
		"DELETE FROM kernel_write_backs", "TRUNCATE kernel_write_backs", "DELETE FROM kernel_outcome_rulings", "UPDATE kernel_outcome_rulings SET reason = 'x'", "TRUNCATE kernel_outcome_rulings",
		"DELETE FROM kernel_alarm_closings", "UPDATE kernel_alarm_closings SET reason = 'x'", "TRUNCATE kernel_alarm_closings",
		"DELETE FROM kernel_outcome_corrections", "UPDATE kernel_outcome_corrections SET block_number = 1", "TRUNCATE kernel_outcome_corrections",
		"DELETE FROM kernel_correction_entries", "TRUNCATE kernel_correction_entries",
		"DELETE FROM proof_finality_capture", "UPDATE proof_finality_capture SET bytes = 'x'", "TRUNCATE proof_finality_capture"} {
		if _, err := one.ExecContext(ctx, q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// claims is what the writer needs of a store: at most one claim that can still come to something, and nothing sent that changes.
func claims(t *testing.T, s store.Store, verified store.State, a, b store.Leg) {
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bad := func(err, want error) {
		t.Helper()
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	phase := func(l store.Leg, want string) {
		t.Helper()
		st, err := s.State(ctx, l.Key)
		ok(err)
		if st.Phase != want {
			t.Fatalf("%s, want %s", st.Phase, want)
		}
	}
	ok(s.AddLeg(ctx, a))
	ok(s.AddLeg(ctx, b))
	ok(s.SetState(ctx, a.Key, verified))
	entry := []byte("entry")
	first := sha256.Sum256(entry)
	twice := sha256.Sum256(first[:])
	claim := func(l store.Leg, tx string) store.WriteBack {
		return store.WriteBack{Key: l.Key, Account: "acc://a", Worker: "w", Entry: entry, EntryHash: "0x" + hex.EncodeToString(twice[:]), Envelope: []byte(`{"x":1}`),
			EnvelopeTx: "0x" + strings.Repeat(tx, 32), Expire: 1000}
	}
	writing := verified
	writing.Phase = store.Writing
	naked := claim(a, "a0")
	naked.Envelope = nil
	bad(s.Claim(ctx, naked, writing), nil)
	phase(a, store.Verified)
	ok(s.Claim(ctx, claim(a, "a1"), writing, []byte("w")))
	bad(s.Claim(ctx, claim(a, "a2"), writing), store.ErrClaimed) // a second one of the leg
	ok(s.SetState(ctx, b.Key, verified))
	bad(s.Claim(ctx, claim(b, "a1"), writing), store.ErrClaimed) // the same transaction for another leg
	phase(b, store.Verified)                                     // all or nothing
	open, err := s.WriteBacks(ctx, store.Claimed)
	ok(err)
	if len(open) != 1 || open[0].Key != a.Key || string(open[0].Envelope) != `{"x":1}` || open[0].Expire != 1000 || string(open[0].Entry) != "entry" || open[0].State != store.Claimed {
		t.Fatalf("%+v", open)
	}
	held := verified
	held.Phase, held.Hold, held.Retry = store.Held, store.SubmitUnknown, 1
	bad(s.GiveUp(ctx, open[0].ID, 1000, held), nil) // not after its end
	phase(a, store.Writing)
	ok(s.GiveUp(ctx, open[0].ID, 1001, held))
	bad(s.GiveUp(ctx, open[0].ID, 1002, held), store.ErrAbsent)
	phase(a, store.Held)
	ok(s.SetState(ctx, a.Key, verified))
	ok(s.Claim(ctx, claim(a, "a3"), writing))
	written := verified
	written.Phase, written.EntryHash, written.EntryTx, written.EntryPosition = store.Written, claim(a, "a3").EntryHash, "0x"+strings.Repeat("a3", 32), 0
	land := claim(a, "a3")
	land.Tx, land.Position = written.EntryTx, 0
	bad(s.Land(ctx, land, written), nil) // without a receipt
	land.Receipt = []byte(`{"anchor": "0x01"}`)
	ok(s.Land(ctx, land, written))
	phase(a, store.Written)
	bad(s.Claim(ctx, claim(a, "a4"), writing), store.ErrClaimed)
	bad(s.Land(ctx, land, written), store.ErrClaimed)
	// one that stood on the account already
	there := land
	there.Key, there.Tx, there.Position = b.Key, "0x"+strings.Repeat("b1", 32), 7
	stood := written
	stood.EntryTx, stood.EntryPosition = there.Tx, 7
	ok(s.Land(ctx, there, stood))
	rows, err := s.WriteBacks(ctx, store.Landed)
	ok(err)
	if len(rows) != 2 || rows[0].EnvelopeTx == "" || rows[0].Tx != land.Tx || rows[1].Envelope != nil || rows[1].Position != 7 || len(rows[1].Receipt) == 0 || rows[1].Since.IsZero() {
		t.Fatalf("%+v", rows)
	}
	left, err := s.Unwritten(ctx)
	ok(err)
	for _, l := range left {
		if l.Key == a.Key || l.Key == b.Key {
			t.Fatal("a written leg is due")
		}
	}
	r := store.Ruling{Key: a.Key, EntryTx: land.Tx, Position: 3, Ruling: store.SameOutcome, Operator: "o", Reason: "r"}
	ok(s.Rule(ctx, r))
	bad(s.Rule(ctx, r), store.ErrClaimed)
	for _, edit := range []func(*store.Ruling){func(r *store.Ruling) { r.Ruling = "x" }, func(r *store.Ruling) { r.Operator = "" }, func(r *store.Ruling) { r.Reason = "" }} {
		x := r
		x.EntryTx = there.Tx
		edit(&x)
		bad(s.Rule(ctx, x), nil)
	}
	all, err := s.Rulings(ctx)
	ok(err)
	if !reflect.DeepEqual(all, []store.Ruling{r}) {
		t.Fatalf("%+v", all)
	}
}

// The rules stand in the database, not only in the code: whoever has the worker's login cannot break them.
// waits: one session waits for a row that another one holds, and the worker's login sees it.
func waits(t *testing.T, one *sql.Conn, p *store.Postgres) {
	t.Helper()
	look := func(want int) {
		t.Helper()
		var locks int
		for range 40 { // it counts from the first second on
			var err error
			if _, locks, err = p.Waits(ctx); err != nil {
				t.Fatal(err)
			}
			if locks == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%d sessions wait for a lock, not %d", locks, want)
	}
	look(0)
	for _, q := range []string{"BEGIN", "LOCK TABLE kernel_troubles"} {
		if _, err := one.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error)
	go func() { done <- p.TroubleOver(ctx, "nothing") }()
	look(1)
	if _, err := one.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	look(0)
	// more than the pool holds: somebody waits for a connection
	var all sync.WaitGroup
	for range 60 {
		all.Go(func() { _, _, _ = p.Waits(ctx) })
	}
	all.Wait()
	if pool, _, err := p.Waits(ctx); err != nil || pool == 0 {
		t.Errorf("nobody waited for a connection: %d %v", pool, err)
	}
}

func databaseRules(t *testing.T, one *sql.Conn) {
	t.Helper()
	for q, want := range map[string]string{
		"UPDATE kernel_write_backs SET worker = 'x' WHERE state = 'written'":                           "has ended",
		"UPDATE kernel_write_backs SET state = 'claimed', given_up_at = NULL WHERE state = 'not_sent'": "has ended",
		"UPDATE kernel_leg_outcomes SET phase = 'written' WHERE phase = 'evidence_built'":              "written_has_its_entry",
	} {
		if _, err := one.ExecContext(ctx, q); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", q, err)
		}
	}
	insert := `INSERT INTO kernel_write_backs (chain_id, kernel, kind, tx_hash, state, account, worker, entry, entry_hash, envelope, envelope_tx, expire)
		SELECT chain_id, kernel, kind, tx_hash, 'claimed', 'a', 'w', '\x01', '0x' || encode(sha256(sha256('\x01')), 'hex'), '\x02', '0x' || repeat($1, 64), 1000 FROM kernel_leg_outcomes WHERE phase = 'verified' OR phase IS NULL LIMIT 1`
	if _, err := one.ExecContext(ctx, insert, "7"); err != nil {
		t.Fatal(err)
	}
	if _, err := one.ExecContext(ctx, insert, "8"); err == nil || !strings.Contains(err.Error(), "one_claim") {
		t.Errorf("a second claim: %v", err)
	}
	for _, q := range []string{"envelope = '\\x03'", "expire = 5000", "entry = '\\x05', entry_hash = '0x' || encode(sha256(sha256('\\x05')), 'hex')", "envelope_tx = '0x' || repeat('9', 64)"} {
		if _, err := one.ExecContext(ctx, "UPDATE kernel_write_backs SET "+q+" WHERE state = 'claimed'"); err == nil || !strings.Contains(err.Error(), "does not change") {
			t.Errorf("%s: %v", q, err)
		}
	}
	if _, err := one.ExecContext(ctx, "UPDATE kernel_write_backs SET state = 'not_sent', given_up_at = 1000 WHERE state = 'claimed'"); err == nil {
		t.Error("given up before its end")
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
	unmet, unreadable, wrapped := built, built, built
	unmet.Effect, unmet.Declaration, unmet.Unmet = "unmet", "0x06", "0,11"
	unreadable.Effect, unreadable.Why = "unprovable", "invalid_declaration"
	wrapped.Effect, wrapped.Declaration, wrapped.Why = "unprovable", "0x06", "wrapped_execution"
	for _, x := range []store.State{held, {}, held, refused, unmet, unreadable, wrapped, built} {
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
	same(said(s.WaitingPushes(ctx)), []string{"bb 3", "aa 4"}) // it keeps nothing back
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
	written.Phase = store.Written
	if err := s.SetState(ctx, turn.Key, written); err == nil {
		t.Fatal("written, and nobody knows where")
	}
	written.EntryHash, written.EntryTx, written.EntryPosition = "0x"+strings.Repeat("11", 32), "0x"+strings.Repeat("22", 32), 0
	ok(s.SetState(ctx, turn.Key, written))
	for _, x := range []store.State{{}, held, built, refused, verified} {
		decided(x)
	}
	same(len(said(s.Pushes(ctx, turn.Key))), told+1)
	claims(t, s, verified, leg("e1", 1), leg("e2", 1))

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

	pay := "payment " + strings.Repeat("ab", 32)
	for _, last := range []bool{false, true} { // ended by a person: once, then for good
		if at, err := s.Trouble(ctx, pay, "x", now, 0); err != nil || !at {
			t.Fatalf("after an end that is not for good: %v %v", at, err)
		}
		if ended, err := s.Ended(ctx, pay); err != nil || ended != last {
			t.Errorf("ended before the call: %v %v", ended, err)
		}
		ok(s.CloseAlarm(ctx, pay, "eva", "why", last))
		if ended, err := s.Ended(ctx, pay); err != nil || !ended {
			t.Errorf("not ended after it: %v %v", ended, err)
		}
	}
	if at, err := s.Trouble(ctx, pay, "y", now, 0); err != nil || at {
		t.Fatalf("after an end for good: %v %v", at, err)
	}
	for _, x := range []struct {
		subject, who, why string
		last              bool
	}{{"", "eva", "why", false}, {"b", "", "why", false}, {"b", "eva", "", false}, {"b", "eva", "why", true}, {pay + "0", "eva", "why", true}} {
		if err := s.CloseAlarm(ctx, x.subject, x.who, x.why, x.last); err == nil {
			t.Fatalf("ended: %+v", x)
		}
	}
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
