package authority

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// kermit answers like a node, from what Kermit answered on 2026-12-24.
type kermit struct {
	accounts map[string]json.RawMessage                       // the answer with a receipt
	lists    map[string]json.RawMessage                       // the chains
	chains   map[string]map[string]map[uint64]json.RawMessage // the entries
	txs      map[string]json.RawMessage
}

func newKermit(t *testing.T) *kermit {
	k := &kermit{map[string]json.RawMessage{}, map[string]json.RawMessage{}, map[string]map[string]map[uint64]json.RawMessage{}, map[string]json.RawMessage{}}
	for _, a := range recorded(t) {
		var r struct {
			Result json.RawMessage
		}
		if err := json.Unmarshal([]byte(a.Answer), &r); err != nil || r.Result == nil {
			t.Fatal(a.Params, err)
		}
		q, scope := a.Params.Query, lower(a.Params.Scope)
		switch {
		case strings.Contains(scope, "@"):
			k.txs[strings.TrimPrefix(scope, "acc://")[:64]] = r.Result
		case q.QueryType == "default":
			k.accounts[scope] = r.Result
		case q.Range == nil:
			k.lists[scope] = r.Result
		default:
			var in struct{ Records []json.RawMessage }
			if err := json.Unmarshal(r.Result, &in); err != nil {
				t.Fatal(err)
			}
			if k.chains[scope] == nil {
				k.chains[scope] = map[string]map[uint64]json.RawMessage{}
			}
			if k.chains[scope][q.Name] == nil {
				k.chains[scope][q.Name] = map[uint64]json.RawMessage{}
			}
			for i, x := range in.Records {
				k.chains[scope][q.Name][q.Range.Start+uint64(i)] = x
			}
		}
	}
	return k
}

func (k *kermit) source(_ context.Context, scope string, query map[string]any) (json.RawMessage, error) {
	scope = lower(scope)
	if query["queryType"] == "default" {
		if query["includeReceipt"] == true && k.accounts[scope] != nil {
			return k.accounts[scope], nil
		}
		return nil, errors.New("not served")
	}
	name, _ := query["name"].(string)
	if name == "" {
		if k.lists[scope] == nil {
			return nil, errors.New("no such account")
		}
		return k.lists[scope], nil
	}
	c := k.chains[scope][name]
	if e, ok := query["entry"].(string); ok {
		for i := uint64(0); c[i] != nil; i++ {
			var r struct{ Entry string }
			if err := json.Unmarshal(c[i], &r); err != nil {
				return nil, err
			}
			if r.Entry == e {
				return c[i], nil
			}
		}
		return nil, errors.New("not found")
	}
	r := query["range"].(map[string]any)
	list := []json.RawMessage{}
	for i := r["start"].(uint64); i < r["start"].(uint64)+r["count"].(uint64) && c[i] != nil; i++ {
		list = append(list, c[i])
	}
	return json.Marshal(map[string]any{"records": list})
}

// leg is a transaction of the recording, with what its core would prove.
type leg struct {
	tx, account, chain string
	height, index      uint64 // of the header after its block; its place on the main chain
	commit             uint64 // the header that was recorded
}

var (
	twoOfTwo = leg{"bca5f69289885fbda3a0ad8bf5b118c77a6a432a8599612a69bf249e2b341f34", "acc://zklc-kt-79009d.acme/ms-kernel", "DevNet.BVN1", 18911315, 1, 20511107}
	oneBook  = leg{"23d829d21fa30a88c2ca807d0fcb7129e041fe240fa5f67d55b329feca65806c", "acc://zklc-kt-79009d.acme/dl-kernel", "DevNet.BVN1", 18911335, 1, 20511107}
	sixOfSix = leg{"f9db0e25552820e9d8d9ceda4e19076a4f5d24f0c3816babfa782806d2673053", "acc://zklc-kt-21de1a.acme/kernel", "DevNet.BVN2", 20483231, 13, 20506999}
)

func commitAt(t *testing.T, height uint64) Commit {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("testdata/commit-%d.json", height))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ReadCommit(raw)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Result struct {
			SignedHeader struct {
				Commit struct {
					BlockID struct{ Hash string } `json:"block_id"`
				}
			} `json:"signed_header"`
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil || !strings.EqualFold(in.Result.SignedHeader.Commit.BlockID.Hash, hex.EncodeToString(c.Hash[:])) {
		t.Fatalf("the header hashes to %x, and was signed as %s", c.Hash, in.Result.SignedHeader.Commit.BlockID.Hash)
	}
	return c
}

// facts of the leg, its place on the main chain and its block being those that Kermit shows.
func (l leg) facts(t *testing.T, k *kermit, c Commit) Facts {
	t.Helper()
	tx, err := bytes32(l.tx)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Entry string
		Value struct {
			Message struct {
				Transaction struct{ Header, Body json.RawMessage }
			}
		}
	}
	if err := json.Unmarshal(k.chains[l.account]["main"][l.index], &in); err != nil || in.Entry != l.tx {
		t.Fatalf("entry %d of %s is %s: %v", l.index, l.account, in.Entry, err)
	}
	whole, err := json.Marshal(map[string]any{"header": in.Value.Message.Transaction.Header, "body": in.Value.Message.Transaction.Body})
	if err != nil {
		t.Fatal(err)
	}
	var txn protocol.Transaction
	if err := txn.UnmarshalJSON(whole); err != nil {
		t.Fatal(err)
	}
	raw, err := txn.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return Facts{Core: "0x" + strings.Repeat("c0", 32), Account: l.account, Tx: tx, Raw: raw, Height: l.height, Index: l.index, ChainID: l.chain,
		Headers: map[uint64][32]byte{c.Height: c.Hash}}
}

func TestBuildFromKermit(t *testing.T) {
	k := newKermit(t)
	for name, x := range map[string]leg{"two of two": twoOfTwo, "a delegate": oneBook, "six of six": sixOfSix} {
		c := commitAt(t, x.commit)
		f := x.facts(t, k, c)
		a, err := Build(context.Background(), k.source, f, c, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		raw, err := evidence.Bytes(a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Check(raw, f)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		out, _ := json.Marshal(got)
		t.Logf("%s, %d bytes: %s", name, len(raw), out)
	}
}
