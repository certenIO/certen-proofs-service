package status

import (
	"encoding/json"
	"strings"

	"github.com/certen/proofs-service/lift/pkg/kernel/derivation"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Corrected is the word (`phase`) of version 2 of the messages: another outcome of the leg holds now than the one that was told. A gateway that has version 1
// only answers it with 400, as every word that it does not know. Then the message stays in the store and is sent again, and it keeps no other one waiting.
const Corrected = "corrected"

// version2 are the fields of a message that version 1 does not have. The outcome that holds now stands in the fields of version 1.
type version2 struct {
	message
	Version    int   `json:"version"`    // 2
	Correction int   `json:"correction"` // 1 for the first correction of the leg, and so on. The highest holds; the same number may come twice, the second time with entryTx
	Was        facts `json:"was"`        // the outcome before
	Replaced   struct {
		Number    uint64 `json:"number"`
		Hash      string `json:"hash"`
		FoundHash string `json:"foundHash"`
	} `json:"replacedBlock"` // the block of the outcome before that the chain does not have any more, and what it has there. hash = foundHash: none was replaced, a person ruled
}

type facts struct {
	Outcome        string `json:"outcome"`
	Reason         string `json:"reason,omitempty"`
	BlockNumber    uint64 `json:"blockNumber"`
	BlockHash      string `json:"blockHash"`
	ExecuteTx      string `json:"executeTx,omitempty"`
	EvidenceSHA256 string `json:"evidenceSha256"`
}

func factsOf(s store.State) facts {
	f := facts{Outcome: s.Status, BlockNumber: s.Block, BlockHash: s.BlockHash, EvidenceSHA256: strings.TrimPrefix(s.Evidence, "0x")}
	if s.Status == rules.Executed {
		f.ExecuteTx = s.Tx
	} else {
		f.Reason = s.Reason
	}
	return f
}

// Correction is the message that the number-th change of a leg's outcome holds now. entryTx is the transaction that says it on the account, or empty while there
// is none. Nothing can be told of a leg whose window the gateway cannot read (News).
func Correction(leg store.Leg, legs []derivation.Leg, was store.State, now store.Change, number int, entryTx string) [][]byte {
	if legs[leg.Index].NotAfter > MaxNumber {
		return nil
	}
	f := factsOf(now.State)
	m := version2{Version: 2, Correction: number, Was: factsOf(was)}
	m.message = message{Phase: Corrected, Outcome: f.Outcome, Reason: f.Reason, BlockNumber: f.BlockNumber, BlockHash: f.BlockHash, ExecuteTx: f.ExecuteTx, EvidenceSHA256: f.EvidenceSHA256,
		EntryTx: strings.TrimPrefix(entryTx, "0x")}
	m.about(leg, legs)
	m.Replaced.Number, m.Replaced.Hash, m.Replaced.FoundHash = now.Number, now.Hash, now.Found
	raw, _ := json.Marshal(m) // strings and numbers only
	return [][]byte{raw}
}

func corrects(body []byte) bool { return word(body) == Corrected }

// word is the phase of a message.
func word(body []byte) string {
	var m struct{ Phase string }
	_ = json.Unmarshal(body, &m) // what is no message has none
	return m.Phase
}

// Denied says whether the gateway has another outcome of a leg than the first one with evidence: it has refused that, and no correction was made since. It is so when an
// older version of this program has told an outcome before there was evidence, and the evidence says another one.
func Denied(said []store.Push) (out bool) {
	for _, p := range said {
		if corrects(p.Body) {
			return false
		}
		out = out || p.End == store.Refused && store.Decided(p.Body)
	}
	return out
}

// Upheld is the message by which such a gateway hears that the outcome with this evidence holds: a correction in which no block was replaced and a person has decided. What it
// has shown before has no evidence, so nothing can be named in `was` but the outcome that holds; the gateway keeps beside it what it had told. entryTx is that of the
// entry on the account, or empty.
func Upheld(leg store.Leg, legs []derivation.Leg, is store.State, entryTx string) [][]byte {
	return Correction(leg, legs, is, store.Change{State: is, Number: is.Block, Hash: is.BlockHash, Found: is.BlockHash}, 1, entryTx)
}

// Shift is how many corrections the gateway has heard of that are none in the store (Upheld). The numbers of the others follow them.
func Shift(said []store.Push) (n int) {
	for _, p := range said {
		var m struct {
			Phase, EvidenceSha256 string
			Was                   struct{ EvidenceSha256 string }
		}
		if json.Unmarshal(p.Body, &m) == nil && m.Phase == Corrected && m.EvidenceSha256 == m.Was.EvidenceSha256 {
			n = 1
		}
	}
	return n
}
