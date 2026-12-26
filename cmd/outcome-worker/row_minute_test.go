package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/feed"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// payment is the real one of the testdata with another start of its window, so each n is another transaction.
func payment(t *testing.T, n int) (string, accumulate.Record) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/server/testdata/kernel_payment.json")
	if err != nil {
		t.Fatal(err)
	}
	var r accumulate.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	in, err := accumulate.Open(r.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	was := derivation.EncodeIndex(in.Legs)
	in.Legs[0].NotBefore += uint64(n)
	// 01 header, 02 body; the body is 01 05, 02 entry; the entry is 01 03 and an 02 for each item, the first of which is the index
	part := func(n byte, x []byte) []byte {
		return append(binary.AppendUvarint([]byte{n}, uint64(len(x))), x...)
	}
	b := r.Transaction
	size, w := binary.Uvarint(b[1:])
	head, rest := b[1+w:1+w+int(size)], b[bytes.Index(b, was)+len(was):]
	entry := slices.Concat([]byte{1, 3}, part(2, derivation.EncodeIndex(in.Legs)), rest)
	r.Transaction = append(part(1, head), part(2, append([]byte{1, 5}, part(2, entry)...))...)
	if in, err = accumulate.Open(r.Transaction); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(in.TxHash[:]), r
}

// C07-A10: an accepted payment has a row within a minute of its discovery, with the time between two looks that the worker runs with. The clock is
// synctest's. Forty found in one second are the most that the feed takes in a minute (feed.perRound).
func TestAPaymentHasARowWithinAMinuteOfItsDiscovery(t *testing.T) {
	const found = 40
	records, txs := map[string]accumulate.Record{}, []string{}
	for n := range found {
		tx, r := payment(t, n)
		records[tx], txs = r, append(txs, tx)
	}
	file := filepath.Join(t.TempDir(), "l.json")
	list := func(txs []string) {
		p := []map[string]string{}
		for _, tx := range txs {
			p = append(p, map[string]string{"tx": tx})
		}
		raw, _ := json.Marshal(map[string]any{"payments": p})
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list(nil)
	synctest.Test(t, func(t *testing.T) {
		s := store.NewMemory()
		f := &feed.Feed{Lists: []feed.List{{Name: "discovery", From: file}}, Need: 2, Serves: map[uint64]bool{84532: true}, Store: s, Now: time.Now, Log: func(string, ...any) {},
			Read: func(_ context.Context, h [32]byte) (accumulate.Record, int, error) {
				if r, ok := records[hex.EncodeToString(h[:])]; ok {
					return r, 2, nil
				}
				return accumulate.Record{}, 0, fmt.Errorf("no such transaction")
			}}
		ctx, stop := context.WithCancel(t.Context())
		ended := make(chan struct{})
		go func() { f.Run(ctx, every); close(ended) }()
		time.Sleep(10*every + time.Second) // discovered just after a look: the longest wait
		rows := func() int {
			synctest.Wait()
			l, err := s.All(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return len(l)
		}
		if rows() != 0 {
			t.Fatal("rows before anything was found")
		}
		at := time.Now()
		list(txs)
		for rows() < found {
			if time.Since(at) > time.Minute {
				t.Fatalf("a minute after the discovery %d of %d payments have a row", rows(), found)
			}
			time.Sleep(time.Second)
		}
		t.Logf("%d rows %s after the discovery", rows(), time.Since(at))
		stop()
		<-ended
	})
}
