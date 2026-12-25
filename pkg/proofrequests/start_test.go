package proofrequests

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/database"
)

func TestTheSettings(t *testing.T) {
	const db = "postgres://u:secret@127.0.0.1:1/x?sslmode=disable&connect_timeout=1" // nothing listens there
	for name, x := range map[string]struct {
		env      map[string]string
		payments bool
		says     string
	}{
		"nothing set":             {nil, false, ""},
		"read only":               {map[string]string{"OUTCOME_DATABASE_URL": db}, true, ""},
		"on without a database":   {map[string]string{"PROOF_REQUESTS": "on"}, false, "needs OUTCOME_DATABASE_URL"},
		"another word":            {map[string]string{"PROOF_REQUESTS": "true", "OUTCOME_DATABASE_URL": db}, false, "is `on` or not set"},
		"no deadline":             {map[string]string{"PROOF_REQUESTS": "on", "OUTCOME_DATABASE_URL": db, "PROOF_REQUEST_ON_DEMAND_DEADLINE": "0s"}, false, "at least 1m"},
		"a broken address":        {map[string]string{"OUTCOME_DATABASE_URL": "postgres://u:secret%zz@db/x"}, false, "OUTCOME_DATABASE_URL cannot be read"},
		"a broken address, on":    {map[string]string{"PROOF_REQUESTS": "on", "OUTCOME_DATABASE_URL": "postgres://u:secret%zz@db/x"}, false, "OUTCOME_DATABASE_URL cannot be read"},
		"a database that is away": {map[string]string{"PROOF_REQUESTS": "on", "OUTCOME_DATABASE_URL": db}, false, "PROOF_REQUESTS=on: "},
	} {
		f, p, err := FromEnv(context.Background(), func(k string) string { return x.env[k] }, &database.Repositories{}, log.New(io.Discard, "", 0))
		if f != nil || (p != nil) != x.payments || (err != nil) != (x.says != "") {
			t.Errorf("%s: %v %v %v", name, f, p, err)
		}
		if err != nil && (!strings.Contains(err.Error(), x.says) || strings.Contains(err.Error(), "secret")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
