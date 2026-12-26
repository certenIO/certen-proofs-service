package worker

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// twoStores gives two connections to one new schema in the database of CERTEN_TEST_DB, which goes away in the end; none without that database.
func twoStores(t *testing.T) []store.Store {
	t.Helper()
	dsn := os.Getenv("CERTEN_TEST_DB")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CERTEN_TEST_DB is required in CI: a database test that did not run is not a green one")
		}
		return nil
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "slots_" + hex.EncodeToString(b)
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
	var out []store.Store
	for range 2 {
		p, err := store.OpenPostgres(ctx, at.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		out = append(out, p)
	}
	return out
}

// meets holds back the first writer until the other worker has read the same: so every round is the one in which a slot could be lost.
type meets struct {
	store.Store
	once sync.Once
	both *sync.WaitGroup
}

func (m *meets) Whole(ctx context.Context, core string) (string, error) {
	return m.Store.(interface {
		Whole(ctx context.Context, core string) (string, error)
	}).Whole(ctx, core)
}

func (m *meets) PutSlotProof(ctx context.Context, core, was string, raw []byte) error {
	m.once.Do(func() { m.both.Done(); m.both.Wait() })
	return m.Store.PutSlotProof(ctx, core, was, raw)
}

// Two workers on one store, asked at the same moment about different slots of one leg: the file has to name them all (review T210, P-2).
func TestTwoWorkersKeepTheSlotsOfOneLeg(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.DeployKernel, true)
	ran := w.s.Mine(w.s.Time()+10, 0)
	w.s.Finish()
	w.s.Finish()
	at := w.s.Kernel
	memory := store.NewMemory()
	for name, stores := range map[string][]store.Store{"memory": {memory, memory}, "PostgreSQL": twoStores(t)} {
		if stores == nil {
			t.Log("CERTEN_TEST_DB is not set: two workers on one PostgreSQL are tested in CI")
			continue
		}
		for round := range 10 {
			id := hex.EncodeToString([]byte{0xa0, byte(round)})
			core := "0x" + strings.Repeat(id, 16)
			k := store.Key{ChainID: base, Kernel: strings.ToLower(at.Hex()), Kind: 1, TxHash: core}
			s := store.State{Phase: store.Verified, Status: "executed", Block: ran, BlockHash: w.s.BlockHash(ran).Hex(), Evidence: evidence.Hash([]byte(core)), File: evidence.Hash([]byte(core))}
			if err := errors.Join(stores[0].PutFile(ctx, s.File, []byte(core)), stores[0].AddLeg(ctx, store.Leg{Key: k, Operators: 2}), stores[0].PutStates(ctx, map[store.Key]store.State{k: s})); err != nil {
				t.Fatal(name, err)
			}
			var both, done sync.WaitGroup
			both.Add(2)
			for i, one := range stores {
				x := w.worker(one)
				x.Store = &meets{Store: one, both: &both}
				ask := func(slot byte) {
					if _, got, err := x.Slots(ctx, s.Evidence, k, map[common.Address][]common.Hash{at: {{30: 9, 31: slot}}}); err != nil || len(got[at]) != 1 {
						t.Errorf("%s, round %d, slot %d: %v %v", name, round, slot, got, err)
					}
				}
				for n := range 4 {
					done.Go(func() { ask(byte(10*i + n)) })
				}
			}
			done.Wait()
			raw, err := stores[1].SlotProof(ctx, s.Evidence)
			var x evidence.Slots
			if err := errors.Join(err, json.Unmarshal(raw, &x)); err != nil || len(x.Accounts) != 1 || len(x.Accounts[0].Slots) != 8 {
				t.Fatalf("%s, round %d: of 8 slots there are %+v %v", name, round, x.Accounts, err)
			}
		}
	}
}
