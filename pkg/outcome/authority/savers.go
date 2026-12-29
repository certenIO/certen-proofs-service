package authority

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// A saver reads the accounts that approvals rest on while their state is new, and serves the answers (approvers_live.py of the adapter):
//
//	GET <saver>/v1/<sha256 of the URL in lower case>          {"states": [{"root": "64 hex digits"}]}, the newest first
//	GET <saver>/v1/<sha256 of the URL in lower case>/<root>   the answer of the node, with its receipt
//
// Nothing that it says is believed: a state counts only if its receipt leads to the root, and Check judges what is made of it.

const (
	saverTime  = 5 * time.Second // for one answer
	saverBytes = 4 << 20
	saverFails = 3 // so many failures one after the other, and a saver is not asked again for this payment
	mostSavers = 8
)

// CheckSavers says what is wrong with the addresses of savers.
func CheckSavers(from []string) error {
	if len(from) > mostSavers {
		return fmt.Errorf("approversFrom: more than %d addresses", mostSavers)
	}
	for i, x := range from {
		u, err := url.Parse(x)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("approversFrom: entry %d is no plain http(s) address", i+1)
		}
		if slices.Contains(from[:i], x) {
			return fmt.Errorf("approversFrom: entry %d stands there twice", i+1)
		}
	}
	return nil
}

// Savers are asked in turn for the states of one payment. They keep their failures, so make one for each capture.
func Savers(from []string) Kept {
	if len(from) == 0 {
		return nil
	}
	s := &savers{lists: map[string][]savedRoot{}}
	for _, x := range from {
		s.of = append(s.of, &saving{at: strings.TrimRight(x, "/")})
	}
	return s
}

type saving struct {
	at    string
	fails int
}

// savedRoot is a root under which one of them has an account.
type savedRoot struct {
	root [32]byte
	by   []*saving
}

type savers struct {
	mu    sync.Mutex
	of    []*saving
	lists map[string][]savedRoot
}

var saverClient = http.Client{Timeout: saverTime, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// get is one answer; nil when there is none, and after a few failures nobody is asked.
func (x *saving) get(ctx context.Context, path string) []byte {
	if x.fails >= saverFails {
		return nil
	}
	x.fails++ // until it has answered
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, x.at+path, nil)
	if err != nil {
		return nil
	}
	res, err := saverClient.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, saverBytes+1))
	if err != nil || len(raw) > saverBytes || res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotFound {
		return nil
	}
	if x.fails = 0; res.StatusCode == http.StatusNotFound {
		return nil
	}
	return raw
}

func (s *savers) list(ctx context.Context, account string) []savedRoot {
	if l, ok := s.lists[account]; ok {
		return l
	}
	of := [][][32]byte{}
	longest := 0
	for _, x := range s.of {
		var in struct{ States []struct{ Root string } }
		roots := [][32]byte{}
		if json.Unmarshal(x.get(ctx, saverPath(account)), &in) == nil {
			for _, y := range in.States {
				if h, err := bytes32(y.Root); err == nil {
					roots = append(roots, h)
				}
			}
		}
		of, longest = append(of, roots), max(longest, len(roots))
	}
	// in turns, so that a long list of one does not hide what another one has
	out := []savedRoot{}
	where := map[[32]byte]int{}
	for i := range longest {
		for k, roots := range of {
			if i >= len(roots) {
				continue
			}
			at, ok := where[roots[i]]
			if !ok {
				at = len(out)
				where[roots[i]] = at
				out = append(out, savedRoot{root: roots[i]})
			}
			if !slices.Contains(out[at].by, s.of[k]) {
				out[at].by = append(out[at].by, s.of[k])
			}
		}
	}
	s.lists[account] = out
	return out
}

func saverPath(account string) string {
	h := sha256.Sum256([]byte(account))
	return "/v1/" + hexed(h[:])
}

func (s *savers) Roots(ctx context.Context, account string) (out [][32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.list(ctx, account) {
		out = append(out, h.root)
	}
	return out
}

func (s *savers) State(ctx context.Context, account string, root [32]byte) json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.list(ctx, account) {
		if h.root != root {
			continue
		}
		for _, x := range h.by {
			if raw := x.get(ctx, saverPath(account)+"/"+hexed(root[:])); leads(raw, account, root) {
				return raw
			}
		}
	}
	return nil
}

// leads says whether an answer is the account's and its receipt goes through the root. So a wrong one of one saver does not hide a good one of another.
func leads(raw []byte, account string, root [32]byte) bool {
	var x answer
	if json.Unmarshal(raw, &x) != nil || len(x.Receipt.Entries) < 2 {
		return false
	}
	d := &draft{}
	d.url = account
	if d.decode(x.Account) != nil || lower(d.name) != account {
		return false
	}
	ok, err := d.reaches(x.Receipt, root)
	return ok && err == nil
}
