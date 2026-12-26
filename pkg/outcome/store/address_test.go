package store

import (
	"context"
	"strings"
	"testing"
)

func TestABrokenAddressIsNotRepeated(t *testing.T) {
	_, err := OpenPostgres(context.Background(), "postgres://user:hunter2%zz@db:5432/x")
	if err == nil || !strings.Contains(err.Error(), "OUTCOME_DATABASE_URL cannot be read") || strings.Contains(err.Error(), "hunter2") {
		t.Error(err)
	}
}
