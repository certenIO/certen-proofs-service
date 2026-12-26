package identity

import (
	"io"
	"log"
	"strings"
	"testing"
)

func TestABrokenAddressIsNotRepeated(t *testing.T) {
	_, err := FromEnv(t.Context(), func(k string) string {
		return map[string]string{"IDENTITY_DATABASE_URL": "postgres://user:hunter2%zz@db:5432/x",
			"IDENTITY_ACCUMULATE_NODES": `[{"operator":"a","api":"https://a.example/v3"},{"operator":"b","api":"https://b.example/v3"}]`}[k]
	}, log.New(io.Discard, "", 0))
	if err == nil || !strings.Contains(err.Error(), "IDENTITY_DATABASE_URL cannot be read") || strings.Contains(err.Error(), "hunter2") {
		t.Error(err)
	}
}
