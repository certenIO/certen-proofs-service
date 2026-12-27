package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
	"github.com/certen/proofs-service/pkg/startcheck"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

// world is a set-up in which everything fits, and what a test changes of it.
type world struct {
	genesis, network, comet string // of the Accumulate nodes
	headerTime              int64  // of the light clients' first header
	known                   bool   // whether the network has the database's payments
	chain                   uint64 // the third provider's
	token                   int    // the gateway's answer
	said                    string
	away                    bool // the third provider
	fork                    bool // the third provider has the chain's id, and other blocks
}

const (
	kermit  = "5cd146ba4ba40712ab002936d29ef213a7e2ff4ebc0b5ec4183b1ae8af00d5ff"
	mainnet = "b166048d9c3c89417ea3aec01afa0e671332391e08660f9d8c1ee6605bacb79b"
	paid    = "cfdc0555a22ea4f6c6615fd1d315ea8344cd26a9f81b562b322ae0b6c7d3bcfe"
)

func on(t *testing.T, host string, h http.HandlerFunc) string {
	t.Helper()
	l, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

// config makes the world and the worker's config for it.
func (w *world) config(t *testing.T) Config {
	accumulateNode := func(host string) string {
		return on(t, host, func(out http.ResponseWriter, r *http.Request) {
			answer := func(result any) { _ = json.NewEncoder(out).Encode(map[string]any{"result": result}) }
			missing := func() { fmt.Fprint(out, `{"error":{"code":-33404,"message":"not found"}}`) }
			switch r.URL.Path {
			case "/status":
				answer(map[string]any{"node_info": map[string]any{"network": w.comet}})
				return
			case "/commit":
				if r.URL.Query().Get("height") != "100" {
					missing()
					return
				}
				answer(map[string]any{"signed_header": map[string]any{"header": map[string]any{"height": "100", "time": time.Unix(w.headerTime, 5).UTC()}}})
				return
			}
			var q struct {
				Method string
				Params struct {
					Scope string
					Query map[string]any
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			switch {
			case q.Method == "node-info":
				answer(map[string]any{"network": w.network})
			case q.Params.Query["queryType"] == "chain" && q.Params.Scope == "acc://dn.acme/ledger" && q.Params.Query["name"] == "bpt":
				answer(map[string]any{"entry": w.genesis})
			case w.known && q.Params.Scope == "acc://"+paid+"@unknown":
				answer(map[string]any{"recordType": "message"})
			default:
				missing()
			}
		})
	}
	provider := func(host string, third bool) string {
		return on(t, host, func(out http.ResponseWriter, r *http.Request) {
			var q struct {
				ID     json.RawMessage
				Method string
				Params []json.RawMessage
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			id := uint64(84532)
			if third {
				id = w.chain
				if w.away {
					out.WriteHeader(http.StatusBadGateway)
					return
				}
			}
			out.Header().Set("Content-Type", "application/json")
			if q.Method == "eth_chainId" {
				fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":"0x%x"}`, q.ID, id)
				return
			}
			if third && w.fork && q.Method == "eth_getBlockByNumber" {
				var n hexutil.Big
				_ = json.Unmarshal(q.Params[0], &n)
				h, _ := json.Marshal(&types.Header{Number: n.ToInt(), Difficulty: new(big.Int)})
				fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":%s}`, q.ID, h)
				return
			}
			fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"pruned"}}`, q.ID)
		})
	}
	list := filepath.Join(t.TempDir(), "list.json")
	var doc map[string]any
	if err := json.Unmarshal(simchain.Releases, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc["releases"].([]any) {
		for _, d := range r.(map[string]any)["deployments"].([]any) {
			d := d.(map[string]any)
			d["chainIdHash"] = evidence.Hash([]byte("DevNet.BVN1"))
			c := d["checkpoint"].(map[string]any)
			c["height"], c["timeSeconds"] = "100", "1700000000"
		}
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(list, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	one, two := accumulateNode("127.0.0.1"), accumulateNode("127.0.0.2")
	gateway := on(t, "127.0.0.1", func(out http.ResponseWriter, _ *http.Request) { out.WriteHeader(w.token); fmt.Fprint(out, w.said) })
	c := Config{ReleaseList: list, Gateway: gateway, Accumulate: []accumulate.Node{{Operator: "a", API: one + "/v3", Comet: []string{one}}, {Operator: "b", API: two + "/v3", Comet: []string{two}}}}
	chains, _ := json.Marshal([]any{map[string]any{"chainId": 84532, "from": 1, "pin": map[string]any{"number": 1, "hash": "0x" + strings.Repeat("11", 32)}, "providers": []any{
		map[string]any{"operator": "x", "url": provider("127.0.0.1", false)}, map[string]any{"operator": "y", "url": provider("127.0.0.2", false)},
		map[string]any{"operator": "z", "url": provider("127.0.0.3", true) + "/key-s3cret"}}}})
	if err := json.Unmarshal(chains, &c.Chains); err != nil {
		t.Fatal(err)
	}
	return c
}

// login is a database with the worker's tables and one payment, and a login for them.
func login(t *testing.T) (address string, admin *sql.DB) {
	t.Helper()
	ctx, b := context.Background(), make([]byte, 8)
	_, _ = rand.Read(b)
	name := "start_" + hex.EncodeToString(b)
	at, err := url.Parse(os.Getenv("CERTEN_TEST_DB"))
	if err != nil {
		t.Fatal(err)
	}
	q := at.Query()
	q.Set("search_path", name)
	at.RawQuery = q.Encode()
	if admin, err = sql.Open("postgres", at.String()); err != nil {
		t.Fatal(err)
	}
	do := func(q string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	do("CREATE SCHEMA " + name)
	do("CREATE ROLE " + name + " LOGIN PASSWORD '" + name + "'")
	t.Cleanup(func() {
		do("DROP SCHEMA " + name + " CASCADE")
		do("DROP ROLE " + name)
		admin.Close()
	})
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	do("GRANT USAGE ON SCHEMA " + name + " TO " + name)
	do("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + name + " TO " + name)
	at.User = url.UserPassword(name, name)
	return at.String(), admin
}

// The program itself: `run` with a wrong set-up ends by name, and with a right one it runs until it is stopped.
func TestTheProgramRefusesToStart(t *testing.T) {
	if os.Getenv("CERTEN_TEST_DB") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI")
		}
		t.Log("CERTEN_TEST_DB is not set: the start of the program is tested in CI")
		return
	}
	commit = "abc"
	defer func() { commit = "" }()
	t.Setenv("OUTCOME_SERVICE_TOKEN_SECRET", "the-s3cret")
	for name, x := range map[string]struct {
		edit func(*world)
		want string
	}{
		"all is right":               {func(*world) {}, ""},
		"a wrong EVM chain":          {func(w *world) { w.chain = 1 }, "chains[84532].providers: "},
		"another Accumulate network": {func(w *world) { w.genesis = mainnet }, "accumulate: "},
		"a list of another network":  {func(w *world) { w.headerTime = 1 }, "releaseList: "},
		"another network's database": {func(w *world) { w.known = false }, "OUTCOME_DATABASE_URL: "},
		"another secret":             {func(w *world) { w.token, w.said = 401, "Invalid service token: signature-mismatch" }, "OUTCOME_SERVICE_TOKEN_SECRET: "},
	} {
		t.Run(name, func(t *testing.T) {
			address, _ := login(t)
			t.Setenv("OUTCOME_DATABASE_URL", address)
			db, err := store.OpenPostgres(context.Background(), address)
			if err != nil {
				t.Fatal(err)
			}
			err = db.AddLeg(context.Background(), store.Leg{Key: store.Key{ChainID: 84532, Kernel: "0x" + strings.Repeat("11", 20), Kind: 1, TxHash: "0x" + paid}, Operators: 2})
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			w := world{genesis: kermit, network: "DevNet", comet: "DevNet.BVN1", headerTime: 1700000000, known: true, chain: 84532, token: 200}
			x.edit(&w)
			c := w.config(t)
			at := func(n accumulate.Node) map[string]any {
				return map[string]any{"operator": n.Operator, "api": n.API, "comet": n.Comet}
			}
			var providers []any
			for _, p := range c.Chains[0].Providers {
				providers = append(providers, map[string]any{"operator": p.Operator, "url": p.URL})
			}
			raw, _ := json.Marshal(map[string]any{"releaseList": c.ReleaseList, "gateway": c.Gateway, "accumulate": []any{at(c.Accumulate[0]), at(c.Accumulate[1])},
				"chains": []any{map[string]any{"chainId": 84532, "from": 1, "requestsPerSecond": 100, "pin": map[string]any{"number": 1, "hash": "0x" + strings.Repeat("11", 32)}, "providers": providers}}})
			file := filepath.Join(t.TempDir(), "c.json")
			if err := os.WriteFile(file, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			var out lockedBuffer
			for {
				err = command(ctx, []string{"run", "--config", file}, &out, 100*time.Millisecond)
				if err == nil || !strings.Contains(err.Error(), "another worker runs") { // the lock of the run before, which is of the whole database
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			ran := ctx.Err() != nil
			if x.want == "" && (err != nil || !ran) || x.want != "" && (ran || err == nil || !strings.Contains(err.Error(), "refusing to start: "+x.want)) {
				t.Errorf("ran until it was stopped: %v; %v\n%.1500s", ran, err, out.String())
			}
			// `check` says the same, once, and starts nothing; it runs beside a worker that has the lock
			locked, err2 := store.OpenPostgres(context.Background(), address)
			if err2 != nil {
				t.Fatal(err2)
			}
			defer locked.Close()
			for locked.Alone(context.Background()) != nil {
				time.Sleep(20 * time.Millisecond)
			}
			var table lockedBuffer
			var code startcheck.Exit
			is := command(context.Background(), []string{"check", "--config", file}, &table, time.Hour)
			errors.As(is, &code)
			said := table.String()
			if x.want == "" && (is != nil || strings.Count(said, "right ") != strings.Count(said, "\n")-strings.Count(said, "NOTE")) ||
				x.want != "" && (code != startcheck.SomeWrong || !strings.Contains(said, "WRONG      "+x.want)) || strings.Contains(said, "s3cret") {
				t.Errorf("check: %v\n%s", is, said)
			}
			if x.want == "" {
				t.Setenv("OUTCOME_DATABASE_URL", "postgres://u:s3cret@127.0.0.1:1/x?sslmode=disable")
				var away lockedBuffer
				is = command(context.Background(), []string{"check", "--config", file}, &away, time.Hour)
				if errors.As(is, &code); code != startcheck.SomeSilent || !strings.Contains(away.String(), "NO ANSWER  OUTCOME_DATABASE_URL: ") || strings.Contains(away.String(), "s3cret") {
					t.Errorf("check without its database: %v\n%s", is, away.String())
				}
			}
			if strings.Contains(fmt.Sprint(err)+out.String(), "s3cret") {
				t.Error("a secret is told")
			}
		})
	}
}
