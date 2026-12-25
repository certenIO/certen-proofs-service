package identity

import (
	"context"
	"testing"
)

func TestTheTablesAreMadeOnceAndKept(t *testing.T) {
	db, _ := testDB(t) // made by Migrate
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO user_identity_challenges VALUES ('u', 'acc://a.acme', 'acc://a.acme/book/1', repeat('a', 64), now())`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 3)
	for range 3 {
		go func() { done <- Migrate(ctx, db) }()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	if err := db.QueryRow(`SELECT count(*) FROM user_identity_challenges`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("a second run is to change no row: %d, %v", rows, err)
	}
	if _, err := db.Exec(`DROP TABLE user_identity_proofs`); err != nil {
		t.Fatal(err)
	}
	if Migrate(ctx, db) == nil {
		t.Fatal("half of the tables is no state to go on from in silence")
	}
}
