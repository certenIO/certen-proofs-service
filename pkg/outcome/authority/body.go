package authority

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"slices"

	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// writeData has a hash of its own, so it is never opened on the main chain of a page or a data account.
const writeDataBody = 5

// decodeBody reads the body of a transaction. The kinds that change a page are read field by field; of any other kind only the number is needed, and
// Accumulate's own library says that the bytes are one: written again from what it says in JSON, which keeps no unknown byte, they are the same.
// It panics over some bytes that are none, such as an operation of no kind (02 01 00) in an updateAccountAuth.
func decodeBody(raw []byte) (body one, err error) {
	defer func() {
		if recover() != nil {
			body, err = nil, errWire
		}
	}()
	if len(raw) < 2 || raw[0] != 1 {
		return nil, errWire
	}
	t, n := binary.Uvarint(raw[1:])
	if n <= 0 || t == writeDataBody {
		return nil, errWire
	}
	if slices.ContainsFunc(unions["body"], func(m member) bool { return m.n == t }) {
		return decodeUnion("body", raw)
	}
	b, err := protocol.UnmarshalTransactionBody(raw)
	if err != nil {
		return nil, err
	}
	j, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if unknownBytes(j) {
		return nil, errWire
	}
	again, err := protocol.UnmarshalTransactionBodyJSON(j)
	if err != nil {
		return nil, err
	}
	if out, err := again.MarshalBinary(); err != nil || !bytes.Equal(out, raw) {
		return nil, errWire
	}
	return one{"type": t}, nil
}

// unknownBytes says whether what Accumulate's library read holds bytes that it does not know: it carries them along as "$epilogue", so that
// writing it again gives them too.
func unknownBytes(j []byte) bool {
	var v any
	if json.Unmarshal(j, &v) != nil {
		return true
	}
	var has func(any) bool
	has = func(v any) bool {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if k == "$epilogue" || has(x) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(v, has)
		}
		return false
	}
	return has(v)
}
