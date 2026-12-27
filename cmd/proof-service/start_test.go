package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// TestTheProgram is not a test: TestTheProgramRefusesToStart runs it as a process of its own, which is the service.
func TestTheProgram(t *testing.T) {
	if os.Getenv("PROOF_SERVICE_IS_RUN") == "yes" {
		os.Args = os.Args[:1]
		if os.Getenv("PROOF_SERVICE_COMMAND") != "" {
			os.Args = append(os.Args, os.Getenv("PROOF_SERVICE_COMMAND"))
		}
		main()
	}
}

// A misspelt command starts no service.
func TestAnyOtherWordIsRefused(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTheProgram$")
	c.Env = append(os.Environ(), "PROOF_SERVICE_IS_RUN=yes", "PROOF_SERVICE_COMMAND=chekc")
	if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), `"chekc" is not understood`) {
		t.Errorf("%v\n%.1000s", err, out)
	}
}

type lines struct {
	sync.Mutex
	s strings.Builder
}

func (l *lines) Write(b []byte) (int, error) { l.Lock(); defer l.Unlock(); return l.s.Write(b) }
func (l *lines) String() string              { l.Lock(); defer l.Unlock(); return l.s.String() }

// Each wrong setting ends the start of the program under its own name; what gives no answer does not (VR C14-A11).
func TestTheProgramRefusesToStart(t *testing.T) {
	const kermit, mainnet = "5cd146ba4ba40712ab002936d29ef213a7e2ff4ebc0b5ec4183b1ae8af00d5ff", "b166048d9c3c89417ea3aec01afa0e671332391e08660f9d8c1ee6605bacb79b"
	dsn := os.Getenv("CERTEN_TEST_DB")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI")
		}
		t.Log("CERTEN_TEST_DB is not set: the start of the program is tested in CI")
		return
	}
	b := make([]byte, 40)
	_, _ = rand.Read(b)
	name, paid := "start_"+hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:])
	at, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := at.Query()
	q.Set("search_path", name)
	at.RawQuery = q.Encode()
	db, err := sql.Open("postgres", at.String())
	if err != nil {
		t.Fatal(err)
	}
	do := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	do("CREATE SCHEMA " + name)
	t.Cleanup(func() {
		do("DELETE FROM public.intent_lifecycle WHERE user_id = 'start-test'")
		do("DROP SCHEMA " + name + " CASCADE")
		db.Close()
	})
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if err := identity.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	do("INSERT INTO kernel_leg_outcomes (chain_id, kernel, kind, tx_hash, leg_index, accumulate_operators, accumulate_record) SELECT 84532, '0x' || repeat('11', 20), 1, '0x' || $1::text, 0, 2, '{}'", paid)
	do("INSERT INTO user_identity_proofs (uid, identity, key_page, page_version, public_key, message, signature, proven_at, checked_at) VALUES ('u', 'acc://a.acme', 'acc://a.acme/book/1', 1, repeat('ab', 32), 'm', repeat('ab', 64), now(), now())")
	do("INSERT INTO public.intent_lifecycle (intent_id, accum_tx_hash, status, target_chains, leg_count, legs_completed, legs_failed, execution_mode, user_id, created_at) SELECT 'kernel:' || h, h, 'complete', '{84532}', 1, 1, 0, 'kernel_v1', 'start-test', now() - interval '11 minutes' FROM unnest(ARRAY[$1::text, repeat('e1', 32), repeat('e2', 32)]) h", paid)

	// The network: which it is, and what it has.
	node := func(genesis string, has ...string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var q struct {
				Params struct {
					Scope string
					Query map[string]any
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			if q.Params.Query["queryType"] == "chain" && q.Params.Query["name"] == "bpt" {
				fmt.Fprintf(w, `{"result":{"entry":%q}}`, genesis)
				return
			}
			for _, x := range has {
				if q.Params.Scope == x {
					fmt.Fprint(w, `{"result":{}}`)
					return
				}
			}
			fmt.Fprint(w, `{"error":{"code":-33404,"message":"not found"}}`)
		}))
		t.Cleanup(s.Close)
		return s.URL + "/v3"
	}
	tx, page := "acc://"+paid+"@unknown", "acc://a.acme/book/1"
	nodes := func(api string) string { return `[{"operator":"a","api":"` + api + `"}]` }
	bare := *at
	bare.RawQuery = "sslmode=disable" // the shared tables alone
	empty := bare
	empty.Path = "/template1"
	gone := "postgres://u:s3cret@127.0.0.1:1/x?sslmode=disable&connect_timeout=1"

	for what, x := range map[string]struct {
		env  map[string]string
		want string // nothing: it starts
	}{
		"all is right":                {nil, ""},
		"another network":             {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(mainnet, tx, page))}, "IDENTITY_ACCUMULATE_NODES: the node of a is of the main network"},
		"that network is wanted":      {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(mainnet, tx, page)), "ACCUM_GENESIS": mainnet}, ""},
		"no genesis":                  {map[string]string{"ACCUM_GENESIS": "s3cret"}, "ACCUM_GENESIS is not 64 hex digits"},
		"a node that is away":         {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes("http://127.0.0.1:1/v3")}, ""},
		"payments of another network": {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(kermit, page))}, "; OUTCOME_DATABASE_URL: Kermit (5cd146ba4ba4) has none of the 1 newest payments"},
		"identities of another":       {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(kermit, tx))}, "IDENTITY_DATABASE_URL: Kermit (5cd146ba4ba4) has none of the 1 newest key pages"},
		"another network's proofs":    {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(kermit, page))}, "refusing to start: DATABASE_URL: Kermit (5cd146ba4ba4) has none of the "},
		"a network after its reset":   {map[string]string{"IDENTITY_ACCUMULATE_NODES": nodes(node(mainnet)), "ACCUM_GENESIS": mainnet, "DATABASE_FROM_BEFORE_RESET": mainnet}, ""},
		"another reset":               {map[string]string{"DATABASE_FROM_BEFORE_RESET": mainnet}, "DATABASE_FROM_BEFORE_RESET is not the network of ACCUM_GENESIS"},
		"no outcome database":         {map[string]string{"OUTCOME_DATABASE_URL": bare.String()}, "OUTCOME_DATABASE_URL: "},
		"an outcome database away":    {map[string]string{"OUTCOME_DATABASE_URL": gone}, ""},
		"no identity database":        {map[string]string{"IDENTITY_DATABASE_URL": bare.String()}, "IDENTITY_DATABASE_URL: "},
		"no shared database":          {map[string]string{"DATABASE_URL": empty.String()}, "(DATABASE_URL)"},
	} {
		t.Run(what, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, port, _ := net.SplitHostPort(l.Addr().String())
			l.Close()
			env := map[string]string{"PROOF_SERVICE_IS_RUN": "yes", "DATABASE_URL": dsn, "DATABASE_REQUIRED": "true", "DEVELOPMENT_MODE": "true", "API_HOST": "127.0.0.1", "API_PORT": port, "PATH": os.Getenv("PATH"), "HOME": os.Getenv("HOME"),
				"OUTCOME_DATABASE_URL": at.String(), "IDENTITY_DATABASE_URL": at.String(), "IDENTITY_ACCUMULATE_NODES": nodes(node(kermit, tx, page)), "IDENTITY_ONE_OPERATOR_NETWORK": "DevNet"}
			for k, v := range x.env {
				env[k] = v
			}
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTheProgram$")
			for k, v := range env {
				c.Env = append(c.Env, k+"="+v)
			}
			var out lines
			c.Stdout, c.Stderr = &out, &out
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { _ = c.Wait(); close(ended) }()
			started := false
			for !started {
				select {
				case <-ended:
				case <-time.After(50 * time.Millisecond):
					started = strings.Contains(out.String(), "API server listening")
					continue
				}
				break
			}
			stop()
			<-ended
			if started != (x.want == "") || !strings.Contains(out.String(), x.want) {
				t.Errorf("started: %v, want %q\n%.3000s", started, x.want, out.String())
			}
			// `check` says the same, once, and serves nothing
			asking, end := context.WithTimeout(t.Context(), time.Minute)
			defer end()
			asked := exec.CommandContext(asking, os.Args[0], "-test.run=^TestTheProgram$")
			asked.Env = append(c.Env, "PROOF_SERVICE_COMMAND=check")
			table, _ := asked.CombinedOutput()
			code := asked.ProcessState.ExitCode()
			if strings.Contains(string(table), "API server listening") || strings.Contains(string(table), "s3cret") ||
				x.want == "" && !(code == 0 && !strings.Contains(string(table), "NO ANSWER") || code == 2 && strings.Contains(string(table), "NO ANSWER  ")) || x.want != "" && code != 1 {
				t.Errorf("check: exit code %d\n%.3000s", code, table)
			}
			if strings.Contains(out.String(), "s3cret") {
				t.Errorf("a secret is told: %s", out.String())
			}
		})
	}
}
