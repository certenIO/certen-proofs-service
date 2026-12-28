package authority

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// Commit is a header of a partition's consensus, from the answer of its node to /commit. Hash is computed, never taken from the node.
type Commit struct {
	Height  uint64
	ChainID string
	AppHash [32]byte
	Hash    [32]byte
	Time    time.Time
	aunts   [4][32]byte
}

func protoBytes(n byte, b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append(binary.AppendUvarint([]byte{n<<3 | 2}, uint64(len(b))), b...)
}

func protoNumber(n byte, v uint64) []byte {
	if v == 0 {
		return nil
	}
	return binary.AppendUvarint([]byte{n << 3}, v)
}

func inner(a, b [32]byte) [32]byte { return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...)) }

// ReadCommit opens the answer of /commit.
func ReadCommit(raw []byte) (c Commit, err error) {
	var in struct {
		Result struct {
			SignedHeader struct {
				Header struct {
					Version struct{ Block, App string }
					ChainID string `json:"chain_id"`
					Height  string
					Time    time.Time
					Last    struct {
						Hash  string
						Parts struct {
							Total uint64
							Hash  string
						}
					} `json:"last_block_id"`
					LastCommit string `json:"last_commit_hash"`
					Data       string `json:"data_hash"`
					Validators string `json:"validators_hash"`
					Next       string `json:"next_validators_hash"`
					Consensus  string `json:"consensus_hash"`
					App        string `json:"app_hash"`
					Results    string `json:"last_results_hash"`
					Evidence   string `json:"evidence_hash"`
					Proposer   string `json:"proposer_address"`
				}
			} `json:"signed_header"`
		}
	}
	if err = json.Unmarshal(raw, &in); err != nil {
		return c, err
	}
	h := in.Result.SignedHeader.Header
	number := func(s string) uint64 {
		if s == "" {
			return 0
		}
		n, e := strconv.ParseUint(s, 10, 63)
		err = errors.Join(err, e)
		return n
	}
	bytesOf := func(s string) []byte { b, e := hex.DecodeString(s); err = errors.Join(err, e); return b }
	c.Height, c.Time, c.ChainID = number(h.Height), h.Time, h.ChainID
	app := bytesOf(h.App)
	if len(app) != 32 {
		return c, errors.New("a header without the hash of a state")
	}
	copy(c.AppHash[:], app)
	parts := append(protoNumber(1, h.Last.Parts.Total), protoBytes(2, bytesOf(h.Last.Parts.Hash))...)
	fields := [][]byte{
		append(protoNumber(1, number(h.Version.Block)), protoNumber(2, number(h.Version.App))...),
		protoBytes(1, []byte(h.ChainID)),
		protoNumber(1, c.Height),
		append(protoNumber(1, uint64(h.Time.Unix())), protoNumber(2, uint64(h.Time.Nanosecond()))...),
		append(protoBytes(1, bytesOf(h.Last.Hash)), append(binary.AppendUvarint([]byte{2<<3 | 2}, uint64(len(parts))), parts...)...),
	}
	for _, s := range []string{h.LastCommit, h.Data, h.Validators, h.Next, h.Consensus, h.App, h.Results, h.Evidence, h.Proposer} {
		fields = append(fields, protoBytes(1, bytesOf(s)))
	}
	leaf := make([][32]byte, len(fields))
	for i, f := range fields {
		leaf[i] = sha256.Sum256(append([]byte{0}, f...))
	}
	low := inner(inner(inner(leaf[0], leaf[1]), inner(leaf[2], leaf[3])), inner(inner(leaf[4], leaf[5]), inner(leaf[6], leaf[7])))
	c.aunts = [4][32]byte{leaf[11], inner(leaf[8], leaf[9]), inner(leaf[12], leaf[13]), low}
	c.Hash = inner(low, inner(inner(inner(leaf[8], leaf[9]), inner(leaf[10], leaf[11])), inner(leaf[12], leaf[13])))
	return c, err
}

func (c Commit) header() evidence.AuthorityHeader {
	h := evidence.AuthorityHeader{AppHash: evidence.Hex(c.AppHash[:]), Height: strconv.FormatUint(c.Height, 10)}
	for _, a := range c.aunts {
		h.Aunts = append(h.Aunts, evidence.Hex(a[:]))
	}
	return h
}
