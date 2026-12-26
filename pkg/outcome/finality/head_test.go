package finality

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
)

var ctx = context.Background()

func read(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPins(t *testing.T) {
	p, err := Pins("")
	if err != nil {
		t.Fatal(err)
	}
	old, err := lift.EmbeddedPins()
	if err != nil {
		t.Fatal(err)
	}
	mine, was := p.EthSepolia.Anchors, old.EthSepolia.Anchors
	if len(mine) <= len(was) || mine[0].CommitteeRoot != was[0].CommitteeRoot || mine[0].BlockRoot != was[0].BlockRoot {
		t.Fatal("the pins do not begin with the committee that the library knows")
	}
	if _, err := Pins("testdata/finality_update.ssz"); err == nil {
		t.Fatal("a file that holds no pins was taken")
	}
}

// node answers as a beacon node did on 2026-12-24, in period 1448: the update that says what is final, and the committees from 1445 on.
func node(t *testing.T, update []byte) string {
	t.Helper()
	all := read(t, "updates-1444-4.bin")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/eth/v1/beacon/light_client/finality_update" {
			_, _ = w.Write(update)
			return
		}
		from, _ := strconv.Atoi(r.URL.Query().Get("start_period"))
		count, _ := strconv.Atoi(r.URL.Query().Get("count"))
		b := all
		for p := 1444; len(b) > 0; p++ {
			n := 8 + int(binary.LittleEndian.Uint64(b))
			if p >= from && p < from+count {
				_, _ = w.Write(b[:n])
			}
			b = b[n:]
		}
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func source(t *testing.T, urls ...string) *head {
	t.Helper()
	p, err := Pins("")
	if err != nil {
		t.Fatal(err)
	}
	return &head{urls: urls, pins: p, http: http.DefaultClient, log: t.Logf, now: time.Now}
}

func TestHeadFromTheNewestPin(t *testing.T) {
	update := read(t, "finality_update.ssz")
	bad := bytes.Clone(update)
	bad[60] ^= 1 // another block than the committee has signed
	h := source(t, node(t, bad), node(t, update))
	lc, slot, err := h.FinalizedAt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if lc.AnchorKind != 1 || lc.AnchorPeriod != 1445 || len(lc.Links) != 3 || slot/8192 != 1448 {
		t.Fatalf("kind %d, period %d, %d links, slot %d", lc.AnchorKind, lc.AnchorPeriod, len(lc.Links), slot)
	}
	if _, _, err := source(t, node(t, bad)).FinalizedAt(ctx); err == nil {
		t.Fatal("a node that lies was believed")
	}
}

func TestHeadBeyondThePins(t *testing.T) {
	late := bytes.Clone(read(t, "finality_update.ssz"))
	binary.LittleEndian.PutUint64(late[len(late)-8:], (1445+65)*8192)
	_, _, err := source(t, node(t, late)).FinalizedAt(ctx)
	var c lift.PendingCarrier
	if !errors.As(err, &c) || c.PendingState().Reason != "finality_ledger_incomplete" {
		t.Fatal(err)
	}
	// End is the first second of that period, by the clock of the beacon chain: genesis 2022-06-20 14:00:00 UTC, and 8192 slots of 12 seconds for each period.
	p, err := Pins("")
	if err != nil {
		t.Fatal(err)
	}
	if at, err := End(p); err != nil || at.Unix() != 1655733600+(1445+65)*8192*12 {
		t.Fatal(at, err)
	}
}
