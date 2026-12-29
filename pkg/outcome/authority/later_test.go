package authority

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// What a node of the release 5 rehearsal network (KourouPatch level 2) answered for the Directory's anchors as of its block 11520, and the start of the
// receipt: the hash of the account's bytes.
const (
	laterAnchors = `{"type":"anchorLedger","url":"acc://dn.acme/anchors","minorBlockSequenceNumber":200,"majorBlockIndex":1,"majorBlockTime":"2026-12-29T12:00:01Z","sequence":[` +
		`{"url":"acc://bvn-BVN1.acme","received":41,"delivered":41,"lastBlockIndex":14686},{"url":"acc://bvn-BVN2.acme","received":136,"delivered":136,"lastBlockIndex":14716},` +
		`{"url":"acc://bvn-BVN3.acme","received":37,"delivered":37,"lastBlockIndex":13883},{"url":"acc://dn.acme","received":199,"delivered":199}]}`
	laterHash = "da3454b9d553d6a713ce7ae9adef2d594edf3c5b0374107b2882c22c523419f1"
)

func TestAnchorsWithTheBlockOfTheLastAnchor(t *testing.T) {
	read := func(s string) (*draft, error) { d := &draft{}; return d, d.decode(json.RawMessage(s)) }
	d, err := read(laterAnchors)
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(d.raw); hex.EncodeToString(h[:]) != laterHash {
		t.Fatalf("the account hashes to %x", h)
	}
	if d.kind != anchorLedger || d.name != "acc://dn.acme/anchors" || strings.Join(d.partitions, " ") != "acc://bvn-bvn1.acme acc://bvn-bvn2.acme acc://bvn-bvn3.acme acc://dn.acme" {
		t.Fatal(d.kind, d.name, d.partitions)
	}
	// without the member the bytes are the ones of before the patch, and a zero is not written
	plain, err := read(strings.NewReplacer(`,"lastBlockIndex":14686`, "", `,"lastBlockIndex":14716`, "", `,"lastBlockIndex":13883`, "").Replace(laterAnchors))
	if err != nil {
		t.Fatal(err)
	}
	zero, err := read(strings.NewReplacer("14686", "0", "14716", "0", "13883", "0").Replace(laterAnchors))
	if err != nil || string(zero.raw) != string(plain.raw) || len(plain.raw) != len(d.raw)-3*3 {
		t.Fatal(err, len(plain.raw), len(d.raw))
	}
	for _, bad := range []string{`"x"`, "-1", `1,"$epilogue":"0601"`} {
		if _, err := read(strings.Replace(laterAnchors, "14686", bad, 1)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

// Only this field, written as Accumulate writes it, is known; any other bytes at that place still refuse the account.
func TestOtherLaterBytesRefuseTheAnchors(t *testing.T) {
	d := &draft{}
	if err := d.decode(json.RawMessage(laterAnchors)); err != nil {
		t.Fatal(err)
	}
	entry := func(end string) string { // the entry of BVN1, with this at its end
		b, _ := hex.DecodeString("01136163633a2f2f62766e2d42564e312e61636d6503290429" + end)
		return string(append([]byte{byte(len(b))}, b...))
	}
	was := entry("06de72")
	if strings.Count(string(d.raw), was) != 1 {
		t.Fatalf("the entry is not found in %x", d.raw)
	}
	for end, good := range map[string]bool{"06de72": true, "": true, "0601": true, "0600": false, "06de7200": false, "06de7206de72": false, "06de720701": false, "0701": false, "06": false, "0681808080808080808080": false, "068100": false} {
		_, _, _, _, err := systemAccount([]byte(strings.Replace(string(d.raw), was, entry(end), 1)))
		if (err == nil) != good {
			t.Errorf("%q: %v", end, err)
		}
	}
}
