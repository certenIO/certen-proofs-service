package accwrite

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// C07-A12 on the true database: two processes with a connection of their own each, at the same time, and one of them dies at each of its steps.
func TestTwoWorkersOnPostgres(t *testing.T) {
	dsn := os.Getenv("CERTEN_TEST_DB")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI: a database test that did not run is not a green one")
		}
		t.Log("CERTEN_TEST_DB is not set: two writers on one PostgreSQL are tested in CI")
		return
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "entry_" + hex.EncodeToString(b)
	at, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := at.Query()
	q.Set("search_path", name)
	at.RawQuery = q.Encode()
	admin, err := sql.Open("postgres", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	do := func(q string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	do("CREATE SCHEMA " + name)
	do("CREATE ROLE " + name + " LOGIN PASSWORD '" + name + "'")
	defer func() {
		do("DROP SCHEMA " + name + " CASCADE")
		do("DROP ROLE " + name)
	}()
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	do("GRANT USAGE ON SCHEMA " + name + " TO " + name)
	do("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + name + " TO " + name)
	login := *at
	login.User = url.UserPassword(name, name)
	open := func() *store.Postgres {
		p, err := store.OpenPostgres(ctx, login.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p
	}
	first, second := open(), open()
	both := func(w *world, one, two *Writer) {
		quiet := func(string, ...any) {}
		one.Log, two.Log = quiet, quiet
		done := make(chan struct{})
		go func() { _ = one.Pass(ctx); close(done) }()
		err := two.Pass(ctx)
		if <-done; err != nil {
			t.Fatal(err)
		}
		w.l.block(30 * time.Second)
	}
	for n := byte(1); n <= 60; n++ {
		w := newWorld(t)
		w.store = second
		l := w.leg(second, base, n, "")
		one, err := w.writer(&fused{first, &fuse{left: int(n), after: n%2 == 0}})
		if err != nil {
			t.Fatal(err)
		}
		two := w.start()
		for range 4 {
			both(w, one, two)
		}
		w.passes(two, 30)
		w.written(l)
	}
}
