package authority

import (
	"crypto/sha256"
	"encoding/json"
)

// pair is the hash of two nodes.
func pair(a, b [32]byte) [32]byte { return sha256.Sum256(append(a[:], b[:]...)) }

// transaction is one of a main chain, opened.
type transaction struct {
	header, body []byte
	signature    []byte // the one that began an updateKey
}

func (t transaction) hash() [32]byte { return pair(sha256.Sum256(t.header), sha256.Sum256(t.body)) }

// transactionNode encodes a transaction that a node shows.
func transactionNode(header, body json.RawMessage) (t transaction, err error) {
	h, err := numbered(header)
	if err != nil || h["hashLock"] != nil {
		return t, errWire
	}
	x := one{}
	if err = fieldsJSON(x, forms["header"], h); err != nil {
		return t, err
	}
	if t.header, err = encode("header", x); err != nil {
		return t, err
	}
	y, err := fromJSON("body", body)
	if err != nil {
		return t, err
	}
	t.body, err = encodeUnion("body", y)
	return t, err
}

// messageBytes encodes a message of a signature chain that a node shows. A signature stands there without its message around it.
func messageBytes(raw json.RawMessage) ([]byte, error) {
	var m struct {
		Type      string
		Signature json.RawMessage
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	kind := "message"
	if m.Type == "signature" {
		kind, raw = "signature", m.Signature
	}
	x, err := fromJSON(kind, raw)
	if err != nil {
		return nil, err
	}
	return encodeUnion(kind, x)
}

// message reads the bytes of an entry of a signature chain.
func message(b []byte) (kind string, x one, err error) {
	if len(b) == 64 {
		return "", nil, errWire
	}
	kind = "signature"
	if len(b) > 1 && (b[1] == 6 || b[1] == 7) {
		kind = "message"
	}
	x, err = decodeUnion(kind, b)
	return kind, x, err
}
