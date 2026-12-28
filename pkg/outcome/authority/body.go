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
func decodeBody(raw []byte) (one, error) {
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
	again, err := protocol.UnmarshalTransactionBodyJSON(j)
	if err != nil {
		return nil, err
	}
	if out, err := again.MarshalBinary(); err != nil || !bytes.Equal(out, raw) {
		return nil, errWire
	}
	return one{"type": t}, nil
}
