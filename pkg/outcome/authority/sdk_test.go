package authority

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"testing"
)

// The cases of the SDK's verifier (packages/verify/test/zkev-authority.test.ts), with what it answered: two checkers of one rule must not differ.
func TestAsTheSDKAnswers(t *testing.T) {
	f, err := os.Open("testdata/sdk-cases.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	s := bufio.NewScanner(z)
	s.Buffer(nil, 64<<20)
	ran, skipped := 0, 0
	for s.Scan() {
		var c struct {
			Name, Addition, Network, Source, TxHash, Transaction, Height, Entry string
			N                                                                   int
			Heads                                                               [][2]string
			Want                                                                struct {
				Authorities []Approval
				Reason      string
			}
		}
		if err := json.Unmarshal(s.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		var a struct {
			Core   string
			Header struct{ Steps []any }
		}
		if err := json.Unmarshal([]byte(c.Addition), &a); err != nil || c.N != 1 || len(a.Header.Steps) > 0 { // two additions, and paths of headers, are judged by the caller
			skipped++
			continue
		}
		ran++
		height, _ := strconv.ParseUint(c.Height, 10, 64)
		entry, _ := strconv.ParseUint(c.Entry, 10, 64)
		facts := Facts{Core: a.Core, Account: c.Source, Tx: hashOf(c.TxHash), Raw: unhex(c.Transaction), Height: height, Index: entry, ChainID: c.Network, Headers: map[uint64][32]byte{}}
		for _, h := range c.Heads {
			n, _ := strconv.ParseUint(h[0], 10, 64)
			facts.Headers[n] = hashOf(h[1])
		}
		got, err := Check([]byte(c.Addition), facts)
		reason := ""
		var finding *Finding
		switch {
		case errors.As(err, &finding):
			reason = finding.Name
		case err != nil:
			reason = err.Error()
		}
		if reason != c.Want.Reason {
			t.Errorf("%s: %q, the SDK says %q (%v)", c.Name, reason, c.Want.Reason, err)
		} else if reason == "" && !reflect.DeepEqual(got.Authorities, c.Want.Authorities) {
			g, _ := json.Marshal(got.Authorities)
			w, _ := json.Marshal(c.Want.Authorities)
			t.Errorf("%s: %s, the SDK says %s", c.Name, g, w)
		}
	}
	if err := s.Err(); err != nil || ran < 300 {
		t.Fatal(ran, skipped, err)
	}
	t.Logf("%d cases as the SDK answers, %d skipped", ran, skipped)
}
