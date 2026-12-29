package authority

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// saver is what a live saver kept: by account the roots, newest first, and the answers under them.
type saver struct {
	roots map[string][][32]byte
	raw   map[string]json.RawMessage
	asked []string
}

func (s *saver) Roots(_ context.Context, account string) [][32]byte { return s.roots[account] }

func (s *saver) State(_ context.Context, account string, root [32]byte) json.RawMessage {
	s.asked = append(s.asked, account)
	return s.raw[account+hexOf(root)]
}

func (s *saver) put(account string, root [32]byte, raw json.RawMessage) {
	if _, ok := s.raw[account+hexOf(root)]; !ok {
		s.roots[account] = append(s.roots[account], root)
	}
	s.raw[account+hexOf(root)] = raw
}

// saved is what a saver has that read every account when its root was the present one: the receipt ends there.
func (n *network) saved() *saver {
	n.t.Helper()
	k := &saver{roots: map[string][][32]byte{}, raw: map[string]json.RawMessage{}}
	for _, url := range slices.Sorted(maps.Keys(n.at)) {
		was := n.history
		n.history = true
		raw, err := n.source(context.Background(), url, map[string]any{"queryType": "default", "includeReceipt": map[string]any{"forHeight": n.at[url].block}})
		n.history = was
		if err != nil {
			n.t.Fatal(err)
		}
		var in map[string]any
		var x answer
		if err := errors.Join(json.Unmarshal(raw, &in), json.Unmarshal(raw, &x)); err != nil {
			n.t.Fatal(err)
		}
		r := in["receipt"].(map[string]any)
		list := r["entries"].([]any)
		r["entries"] = list[:len(list)-1] // without the way on to the present root
		if raw, err = json.Marshal(in); err != nil {
			n.t.Fatal(err)
		}
		d := &draft{account: account{url: url}}
		if err := d.decode(x.Account); err != nil {
			n.t.Fatal(err)
		}
		path := []hop{}
		hashes := [][32]byte{}
		for _, e := range x.Receipt.Entries[:len(x.Receipt.Entries)-1] {
			h, _ := bytes32(e.Hash)
			hashes, path = append(hashes, h), append(path, hopTo(h, e.Right))
		}
		v := pair(pair(sumOf(d.raw), hashes[0]), hashes[1])
		k.put(url, climb(v, accountKey(url), path[2:], false), raw)
		k.put(url, climb(v, accountKey(url), path[2:], true), raw)
	}
	return k
}

func withKept(t *testing.T, n *network, k Kept, f Facts, head Commit) (string, *evidence.Authority, error) {
	t.Helper()
	a, err := BuildKept(context.Background(), n.source, k, f, head, nil)
	if err != nil {
		return "", nil, err
	}
	raw, err := evidence.Bytes(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Check(raw, f)
	if err != nil {
		return "", nil, err
	}
	out, _ := json.Marshal(got)
	return string(out), a, nil
}

var places = []struct{ name, paying, pages string }{
	{"a block partition from a block partition", "BVN1", "BVN2"},
	{"the directory from a block partition", "BVN1", "Directory"},
	{"a block partition from the directory", "Directory", "BVN2"},
}

// Nodes that keep no past state, as an ordinary node, and what was kept when it was new.
func TestKeptStatesDoWithoutHistory(t *testing.T) {
	for _, at := range places {
		for name, x := range map[string]leg{"two of two": twoOfTwo, "a delegate": oneBook} {
			t.Run(at.name+", "+name, func(t *testing.T) {
				n, f, head := moved(t, x, at.paying, at.pages)
				k := n.saved()
				n.history = false
				if _, err := Build(context.Background(), n.source, f, head, nil); !errors.Is(err, ErrState) {
					t.Fatalf("without what was kept: %v", err)
				}
				got, _, err := withKept(t, n, k, f, head)
				if err != nil {
					t.Fatal(err)
				}
				if want := onOnePartition(t, x); got != want {
					t.Fatalf("%s, and on one partition %s", got, want)
				}
			})
		}
	}
}

// The saver did not have the page under the newest root that was anchored, only under one before it. That one stands in the chain as well.
func TestKeptUnderAnOlderRoot(t *testing.T) {
	for _, at := range places {
		t.Run(at.name, func(t *testing.T) {
			fresher = true
			defer func() { fresher = false }()
			n, f, head := moved(t, twoOfTwo, at.paying, at.pages)
			k := n.saved()
			n.history = false
			got, a, err := withKept(t, n, k, f, head)
			if err != nil {
				t.Fatal(err)
			}
			if want := onOnePartition(t, twoOfTwo); got != want {
				t.Fatalf("%s, and on one partition %s", got, want)
			}
			if want := map[bool]int{true: 2, false: 1}[at.paying == "BVN1" && at.pages == "BVN2"]; len(a.Roots) != want {
				t.Fatalf("%d roots", len(a.Roots)) // a root that was tried in vain does not stay
			}
		})
	}
}

// A root that no anchors account holds is not used, whatever was kept under it.
func TestKeptUnderARootThatWasNotAnchored(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	k := n.saved()
	n.history = false
	for url := range k.roots {
		if n.at[url].partition == "BVN2" {
			for _, r := range k.roots[url] {
				delete(k.raw, url+hexOf(r))
			}
			k.roots[url] = [][32]byte{sum("never anchored")}
			k.raw[url+hexOf(sum("never anchored"))] = json.RawMessage(`{}`)
		}
	}
	if _, _, err := withKept(t, n, k, f, head); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}

// What was kept is not believed: a false state gives no name, and does not stand in the way of a node that has the true one.
func TestAFalseKeptState(t *testing.T) {
	other := json.RawMessage(nil)
	for name, spoil := range map[string]func(json.RawMessage) json.RawMessage{
		"another account's": func(json.RawMessage) json.RawMessage { return other },
		"no JSON":           func(json.RawMessage) json.RawMessage { return json.RawMessage(`<html>`) },
		"null":              func(json.RawMessage) json.RawMessage { return json.RawMessage(`null`) },
		"no receipt":        func(json.RawMessage) json.RawMessage { return json.RawMessage(`{"account":{"type":"keyPage"}}`) },
		"no hash": func(r json.RawMessage) json.RawMessage {
			return json.RawMessage(strings.Replace(string(r), `"hash":"`, `"hash":"zz`, 1))
		},
		"another threshold": func(r json.RawMessage) json.RawMessage {
			return json.RawMessage(strings.Replace(strings.Replace(string(r), `"acceptThreshold":2`, `"acceptThreshold":1`, 1), `"entryHash"`, `"entryhash2"`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
			k := n.saved()
			other = k.raw["acc://bvn-bvn1.acme/anchors"+hexOf(k.roots["acc://bvn-bvn1.acme/anchors"][0])]
			changed := 0
			for key, raw := range k.raw {
				if is := spoil(raw); string(is) != string(raw) {
					k.raw[key] = is
					changed++
				}
			}
			if changed == 0 {
				t.Fatal("nothing was spoiled")
			}
			got, _, err := withKept(t, n, k, f, head) // the nodes have history here
			if err != nil {
				t.Fatal(err)
			}
			if want := onOnePartition(t, twoOfTwo); got != want {
				t.Fatalf("%s, and on one partition %s", got, want)
			}
			n.history = false
			if got, _, err := withKept(t, n, k, f, head); err == nil {
				t.Fatalf("a false state gave %s", got)
			}
		})
	}
}

// A kept state is asked for before a node's past state is.
func TestKeptComesFirst(t *testing.T) {
	n, f, head := moved(t, twoOfTwo, "BVN1", "BVN2")
	k, past := n.saved(), 0
	_, err := BuildKept(context.Background(), func(ctx context.Context, scope string, q map[string]any) (json.RawMessage, error) {
		if _, is := q["includeReceipt"].(map[string]any); is {
			past++
		}
		return n.source(ctx, scope, q)
	}, k, f, head, nil)
	if err != nil || past != 0 {
		t.Fatalf("%d questions for a past state, %v", past, err)
	}
}
