package pgopen

import (
	"strings"
	"testing"
)

func TestABrokenAddressIsNotRepeated(t *testing.T) {
	for _, address := range []string{
		"postgres://user:hunter2%zz@db:5432/x", "postgres://user:hunter2#1@db:5432/x", "postgres://user:hunter2/1@db:5432/x", "postgres://user:hunter2@db:port/x",
		"host=db password=hunter2 word", "password='hunter2",
	} {
		db, err := Open("SOME_DATABASE_URL", address)
		if err == nil {
			db.Close()
			t.Errorf("%s is read", address)
		} else if !strings.Contains(err.Error(), "SOME_DATABASE_URL cannot be read") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"postgres://user:pass@db:5432/x?sslmode=disable&search_path=a", "host=db password='a b' sslmode=disable"} {
		db, err := Open("SOME_DATABASE_URL", address)
		if err != nil {
			t.Fatal(err)
		}
		db.Close()
	}
}
