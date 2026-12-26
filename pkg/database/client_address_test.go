package database

import (
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/config"
)

func TestABrokenAddressIsNotRepeated(t *testing.T) {
	_, err := NewClient(&config.Config{DatabaseURL: "postgres://user:hunter2%zz@db:5432/x"})
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL cannot be read") || strings.Contains(err.Error(), "hunter2") {
		t.Error(err)
	}
}
