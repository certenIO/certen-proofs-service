package accumulate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/pkg/startcheck"
)

// A network is told by the first entry of its Directory's state chain (`bpt` of acc://dn.acme/ledger): the hash of the whole state at its genesis. The first entry of
// the root chain will not do: it is the same on Kermit and on the main network. Read on 2026-12-26 from the public nodes.
const (
	Kermit  = "5cd146ba4ba40712ab002936d29ef213a7e2ff4ebc0b5ec4183b1ae8af00d5ff"
	Mainnet = "b166048d9c3c89417ea3aec01afa0e671332391e08660f9d8c1ee6605bacb79b"
)

var genesisForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// WantedGenesis reads the setting of that name: the network that a service is for. Empty: Kermit. After a reset of Kermit it names the new one.
func WantedGenesis(setting, value string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(value)); {
	case v == "":
		return Kermit, nil
	case genesisForm.MatchString(v):
		return v, nil
	}
	return "", fmt.Errorf("%s is not 64 hex digits (the first entry of the chain bpt of acc://dn.acme/ledger)", setting)
}

func called(genesis string) string {
	name := map[string]string{Kermit: "Kermit", Mainnet: "the main network"}[genesis]
	if name == "" {
		name = "a network this program does not know"
	}
	return fmt.Sprintf("%s (%s)", name, genesis[:12])
}

// Genesis asks a node for the first entry.
func (n Node) Genesis(ctx context.Context) (string, error) {
	var c struct{ Entry string }
	if err := n.query(ctx, "acc://dn.acme/ledger", map[string]any{"queryType": "chain", "name": "bpt", "index": 0}, &c); err != nil {
		return "", err
	}
	if c.Entry = strings.ToLower(c.Entry); !genesisForm.MatchString(c.Entry) {
		return "", errors.New("the node gives no first entry of the Directory's state chain")
	}
	return c.Entry, nil
}

// OnNetwork is startcheck.Wrong when the node is of another network than the wanted one.
func (n Node) OnNetwork(ctx context.Context, want string) error {
	is, err := n.Genesis(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", n.Operator, err)
	}
	if is != want {
		return startcheck.Wrong("the node of %s is of %s, and this service is for %s", n.Operator, called(is), called(want))
	}
	return nil
}

// NetworkChecks are a question for each node, under the name of the setting that lists them.
func NetworkChecks(setting string, nodes []Node, want string) (out []startcheck.Check) {
	for _, n := range nodes {
		out = append(out, startcheck.Check{Setting: setting, Ask: func(ctx context.Context) error { return n.OnNetwork(ctx, want) }})
	}
	return out
}

// KnowsAny is for a database that may be another network's. It is startcheck.Wrong when every node of the wanted network says that it has none of these records (a transaction
// as `acc://<hash>@unknown`, or an account). One that it has is enough, and an empty list says nothing. what tells people what they are.
func KnowsAny(ctx context.Context, nodes []Node, want, what string, records []string) error {
	var errs []error
	for _, r := range records {
		for _, n := range nodes {
			if err := n.OnNetwork(ctx, want); err != nil { // it has no say about this network's records, and is refused under its own name
				errs = append(errs, err)
				continue
			}
			err := n.query(ctx, r, map[string]any{"queryType": "default"}, new(json.RawMessage))
			if err == nil {
				return nil
			}
			if !errors.Is(err, ErrNotOnMainChain) { // the API's word for "not found"
				errs = append(errs, fmt.Errorf("%s: %w", n.Operator, err))
			}
		}
	}
	if len(errs) > 0 || len(records) == 0 {
		if err := errors.Join(errs...); err != nil {
			return errors.New(err.Error()) // no node's own wrongness goes on under this setting
		}
		return nil
	}
	return startcheck.Wrong("%s has none of the %d newest %s in it: the database is another network's, or from before a reset", called(want), len(records), what)
}

// Transactions are the names of transactions for KnowsAny, from bare hashes.
func Transactions(hashes []string) []string {
	var out []string
	for _, h := range hashes {
		if h = strings.TrimPrefix(strings.ToLower(h), "0x"); genesisForm.MatchString(h) {
			out = append(out, "acc://"+h+"@unknown")
		}
	}
	return out
}

// Partitions are the names that the CometBFT nodes give of their chains, such as DevNet.BVN1, each with the way to the time of one of its headers.
func (n Node) Partitions(ctx context.Context) (map[string]func(ctx context.Context, height uint64) (time.Time, error), error) {
	out := map[string]func(context.Context, uint64) (time.Time, error){}
	for _, at := range n.Comet {
		var s struct {
			NodeInfo struct{ Network string } `json:"node_info"`
		}
		q, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(at, "/")+"/status", nil)
		if err != nil {
			return nil, ethrpc.RedactError(err)
		}
		if err := call(q, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", n.Operator, err)
		}
		if !strings.Contains(s.NodeInfo.Network, ".") {
			return nil, fmt.Errorf("%s: a CometBFT node does not name its chain", n.Operator)
		}
		out[s.NodeInfo.Network] = func(ctx context.Context, height uint64) (time.Time, error) { return n.commit(ctx, at, height) }
	}
	return out, nil
}

// CometOnNetwork is startcheck.Wrong when a CometBFT node belongs to another network than the API beside it, by the names that both give.
func (n Node) CometOnNetwork(ctx context.Context) error {
	i, err := n.Info(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", n.Operator, err)
	}
	all, err := n.Partitions(ctx)
	if err != nil {
		return err
	}
	if i.Network == "" {
		return fmt.Errorf("%s: the node does not name its network", n.Operator)
	}
	for name := range all {
		if network, _, _ := strings.Cut(name, "."); !strings.EqualFold(network, i.Network) {
			return startcheck.Wrong("a CometBFT node of %s is of %.60q, and its API is of the network %.40q", n.Operator, name, i.Network)
		}
	}
	return nil
}

// Query is one query of the API, as the node answers it. It is not believed: whoever takes it checks what it rests on.
func (n Node) Query(ctx context.Context, scope string, query map[string]any) (out json.RawMessage, err error) {
	err = n.query(ctx, scope, query, &out)
	return out, err
}

// PartitionOf is the partition of an account, as the node's receipt for it names it.
func (n Node) PartitionOf(ctx context.Context, account string) (string, error) {
	var x struct{ Receipt struct{ Partition string } }
	if err := n.query(ctx, account, map[string]any{"queryType": "default", "includeReceipt": true}, &x); err != nil {
		return "", err
	}
	if x.Receipt.Partition == "" {
		return "", errors.New("the node does not name the partition of the account")
	}
	return x.Receipt.Partition, nil
}

// CommitAnswer is the /commit of a height of a partition, whole. The consensus nodes stand in any order and the heights of the partitions are near each
// other, so a header says of which one it is.
func (n Node) CommitAnswer(ctx context.Context, partition string, height uint64) ([]byte, error) {
	var errs []error
	for _, url := range n.Comet {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/commit?height=%d", strings.TrimRight(url, "/"), height), nil)
		if err != nil {
			return nil, ethrpc.RedactError(err)
		}
		var out json.RawMessage
		if err := call(req, &out); err != nil {
			errs = append(errs, err)
			continue
		}
		var x struct {
			SignedHeader struct {
				Header struct {
					ChainID string `json:"chain_id"`
				}
			} `json:"signed_header"`
		}
		if err := json.Unmarshal(out, &x); err != nil {
			errs = append(errs, err)
			continue
		}
		if id := x.SignedHeader.Header.ChainID; !strings.EqualFold(id[strings.LastIndex(id, ".")+1:], partition) {
			continue // another partition's
		}
		return json.Marshal(map[string]any{"result": out})
	}
	return nil, errors.Join(fmt.Errorf("no consensus node gave header %d of %.40q", height, partition), errors.Join(errs...))
}
