package authority

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// The two accounts that only the system writes, whose chains hold the state roots of partitions: the ledger of a partition and its anchors. They are
// read with Accumulate's own library, as they hold transactions of any kind; what does not encode to the same bytes again is none.
func systemAccount(raw []byte) (url string, kind uint64, index uint64, partitions []string, err error) {
	a, err := protocol.UnmarshalAccount(raw)
	if err != nil {
		return "", 0, 0, nil, err
	}
	if again, err := a.MarshalBinary(); err != nil || !bytes.Equal(again, raw) {
		return "", 0, 0, nil, errWire
	}
	if j, err := json.Marshal(a); err != nil || unknownBytes(j) {
		return "", 0, 0, nil, errWire
	}
	switch x := a.(type) {
	case *protocol.SystemLedger:
		return x.Url.String(), systemLedger, x.Index, nil, nil
	case *protocol.AnchorLedger:
		for _, s := range x.Sequence {
			if s == nil || s.Url == nil {
				return "", 0, 0, nil, errWire
			}
			partitions = append(partitions, lower(s.Url.String()))
		}
		return x.Url.String(), anchorLedger, 0, partitions, nil
	}
	return "", 0, 0, nil, fmt.Errorf("%w: a %v", errWire, a.Type())
}

// chainsKnown says whether an account of this kind has these chains. Their names are not under the root, so the list is a rule.
func chainsKnown(x *account, names []string) bool {
	return slices.ContainsFunc(chainLists(x), func(l []string) bool { return slices.Equal(names, l) })
}

// chainLists are the lists that an account of this kind and URL may have.
func chainLists(x *account) [][]string {
	of := func(l ...[]string) []string { return slices.Concat(l...) }
	switch x.kind {
	case systemLedger:
		// KourouPatch1 adds the hash of every block, and the outcomes from the first transaction on
		bpt, end := []string{"bpt", "bpt-index", "main"}, []string{"root", "root-index"}
		blocks := append([]string{"block-hash", "block-hash-index"}, bpt...)
		return [][]string{of(bpt, end), of(blocks, end), of(blocks, []string{"outcome", "outcome-index"}, end)}
	case anchorLedger:
		parts := []string{"directory"}
		if x.url == "acc://dn.acme/anchors" {
			for _, p := range x.partitions {
				if s, ok := strings.CutPrefix(p, "acc://bvn-"); ok && strings.HasSuffix(s, ".acme") {
					if s = strings.TrimSuffix(s, ".acme"); !slices.Contains(parts, s) {
						parts = append(parts, s)
					}
				}
			}
			slices.Sort(parts)
		}
		var want []string
		for _, p := range parts {
			for _, e := range []string{"-bpt", "-bpt-index", "-root", "-root-index"} {
				want = append(want, "anchor("+p+")"+e)
			}
		}
		return [][]string{of(want, []string{"anchor-sequence", "anchor-sequence-index", "main", "main-index", "major-block", "signature", "signature-index"})}
	}
	return [][]string{fourChains, sixChains}
}

// another checks root k (from 1): an entry that only the system writes, of an account that is open already. It gives the partition whose state root it is.
func (c *checker) another(k int, r evidence.AuthorityRoot) error {
	if r.Account >= len(c.accounts) {
		return refuse("root", "root %d names an account that is not under an earlier root", k)
	}
	a := c.accounts[r.Account]
	where := fmt.Sprintf("%s in %s of %s", r.Hash, r.Chain, a.url)
	here := c.roots[a.root].partition
	h := hashOf(r.Hash)
	o := a.chains[r.Chain]
	if o == nil || !slices.ContainsFunc(o.entries, func(e item) bool { return e.hash == h }) {
		return refuse("root", "%s", where)
	}
	partition := ""
	switch a.kind {
	case systemLedger:
		index := a.chains["bpt-index"]
		if a.url != here+"/ledger" || r.Chain != "bpt" || index == nil || len(index.entries) == 0 {
			return refuse("root", "%s", where)
		}
		if index.entries[len(index.entries)-1].block > a.index {
			return refuse("root", "%s is older than its chain", a.url)
		}
		partition = here
	case anchorLedger:
		x, ok := strings.CutPrefix(r.Chain, "anchor(")
		x, ok2 := strings.CutSuffix(x, ")-bpt")
		if !ok || !ok2 || a.url != here+"/anchors" || here != "acc://dn.acme" && x != "directory" {
			return refuse("root", "%s", where)
		}
		partition = partitionURL(x)
	default:
		return refuse("root", "%s", where)
	}
	c.roots = append(c.roots, root{hash: h, partition: partition, account: r.Account})
	return nil
}
