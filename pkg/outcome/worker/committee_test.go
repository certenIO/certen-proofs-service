package worker

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/mr-tron/base58"

	"github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/adiri"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
)

// The real certificates of Adiri's epochs 0 to 651, as the finality package recorded them, behind a node that can withhold or change them.
func TestAdiriCommittee(t *testing.T) {
	t.Parallel()
	file, err := os.ReadFile("../../../lift/pkg/finality/adiri/testdata/finality_adiri3/evidence/live-513643-epoch651.bin")
	if err != nil {
		t.Fatal(err)
	}
	c, err := finality.DecodeContainer(file, finality.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body, err := adiri.DecodeBody(c.Body, finality.DefaultLimits(), 0)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := adiri.DecodeCFA1(body.CFA1, finality.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	digests, err := chain.RecordDigests()
	if err != nil {
		t.Fatal(err)
	}
	headers := map[uint64]*types.Header{}
	for _, raw := range body.Spine {
		var h types.Header
		if err := rlp.DecodeBytes(raw, &h); err != nil {
			t.Fatal(err)
		}
		headers[h.Number.Uint64()] = &h
	}
	end := chain.Records[651].FinalState
	known := uint64(652) // the first epoch without a certificate on this node
	forged := -1
	record := func(e int) any {
		r := chain.Records[e]
		keys := func(table uint8) (out []string) {
			for _, k := range chain.Tables[table] {
				out = append(out, base58.Encode(k))
			}
			return out
		}
		parent, signers := make([]byte, 32), []uint16{}
		if e > 0 {
			parent = digests[e-1][:]
		}
		for _, s := range r.Signers {
			signers = append(signers, uint16(s))
		}
		final := r.FinalState.Hash
		if e == forged {
			final[0] ^= 1
		}
		return []any{map[string]any{"epoch": e, "committee": keys(r.CommitteeIdx), "next_committee": keys(r.NextIdx), "parent_hash": base58.Encode(parent),
			"final_state":     map[string]any{"number": r.FinalState.Number, "hash": "0x" + hex.EncodeToString(final[:])},
			"final_consensus": map[string]any{"number": r.FinalConsensus.Number, "hash": base58.Encode(r.FinalConsensus.Hash[:])}},
			map[string]any{"epoch_hash": base58.Encode(digests[e][:]), "signature": base58.Encode(r.Signature[:]), "signed_authorities": base58.Encode(adiri.EncodeRoaring(signers))}}
	}
	most := 100
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		type ask struct {
			ID     int
			Method string
			Params []json.RawMessage
		}
		var asks []ask
		if json.Unmarshal(raw, &asks) != nil {
			http.Error(w, "not a batch", http.StatusBadRequest)
			return
		}
		if len(asks) > most {
			_, _ = io.WriteString(w, simchain.TooLarge)
			return
		}
		out := []map[string]any{}
		for _, q := range asks {
			a := map[string]any{"jsonrpc": "2.0", "id": q.ID}
			switch q.Method {
			case "tn_getCurrentEpoch":
				a["result"] = 652
			case "tn_epochRecord":
				var e uint64
				_ = json.Unmarshal(q.Params[0], &e)
				if e >= known {
					a["error"] = map[string]any{"code": -32001, "message": "Not Found."}
				} else {
					a["result"] = record(int(e))
				}
			default:
				var n hexutil.Uint64
				_ = json.Unmarshal(q.Params[0], &n)
				a["result"] = headers[uint64(n)]
			}
			out = append(out, a)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	pins, err := finality.EmbeddedPins()
	if err != nil {
		t.Fatal(err)
	}

	a := NewAdiriCommittee(srv.URL, pins)
	for range 2 {
		n, h, ok, err := a.Last(ctx)
		if err != nil || !ok || n != end.Number || h != common.Hash(end.Hash) {
			t.Fatal(n, h, ok, err)
		}
	}
	leg := headers[513643]
	if ok, err := a.Certified(ctx, leg); err != nil || !ok {
		t.Fatal(ok, err)
	}
	after := *headers[end.Number]
	after.Number = new(hexutil.Big).ToInt().SetUint64(end.Number + 1)
	if ok, err := a.Certified(ctx, &after); err != nil || ok {
		t.Fatal("a block of the open epoch is certified", err)
	}
	other := *leg
	other.Extra = []byte("another block")
	if ok, err := a.Certified(ctx, &other); err == nil || ok {
		t.Fatal("another block of the same number is certified")
	}
	// The last certificate is not there yet: the block of that epoch waits, and the end is the one of the epoch before, whose header this
	// recording does not have, so that it is an error and not an answer.
	known = 651
	b := NewAdiriCommittee(srv.URL, pins)
	if ok, err := b.Certified(ctx, leg); err != nil || ok {
		t.Fatal(ok, err)
	}
	if _, _, ok, err := b.Last(ctx); ok || err == nil {
		t.Fatal("a certificate without its block")
	}
	// A worker that found the end when epoch 651 was still open keeps it as long as there is no newer certificate, and then goes on.
	c2 := NewAdiriCommittee(srv.URL, pins)
	c2.open, c2.last = 651, chain.Records[650].FinalState
	if n, h, ok, err := c2.Last(ctx); err != nil || !ok || n != c2.last.Number || h != common.Hash(c2.last.Hash) {
		t.Fatal(n, h, ok, err)
	}
	known = 652
	if n, h, ok, err := c2.Last(ctx); err != nil || !ok || n != end.Number || h != common.Hash(end.Hash) {
		t.Fatal("the last certificate does not move on: ", n, h, ok, err)
	}
	known, forged = 652, 651
	if _, _, ok, err := NewAdiriCommittee(srv.URL, pins).Last(ctx); ok || err == nil {
		t.Fatal("a changed record is certified")
	}
	// What the node says of a whole batch is in the error.
	most, forged = 50, -1
	if _, _, ok, err := NewAdiriCommittee(srv.URL, pins).Last(ctx); ok || err == nil || !strings.Contains(err.Error(), "error -32010: The batch request was too large") {
		t.Fatal(ok, err)
	}
}
