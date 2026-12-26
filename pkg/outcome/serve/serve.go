// Package serve gives the evidence of the outcome worker to CERTEN's gateway, in the form in which the Midnight writer gives its own:
//
//	GET /v1/evidence/{sha256 of the core}/files   {"core": "..", "file": "..", "finalityLevel": 3, "approvers": .., "approversChecked": .., "approversReason": ".."}
//	GET /v1/evidence/{sha256 of the file}         the bytes
//	GET /v1/evidence/{sha256 of the core}/slots?chain=84532&kernel=0x..&tx=..&slot=0x{account}:0x{slot}&slot=..
//	                                              {"core": "..", "block": "123", "blockHash": "0x..", "slots": [{"account", "slot", "value"}]}
//
// Only files that the separate verifier has accepted are given, by either question; the store holds others too, that nobody has judged or that were refused. When
// finality has replaced a file, it is not there any more: ask for the files again.
//
// The file is the newest one. finalityLevel is the level (1, 2 or 3) that the separate verifier gave to every block it rests on, by proofs in that file; 1: the file
// proves no finality.
//
// The last three say who approved the payment, as the separate verifier found it in that very file: approvers is its object with the names, or "not_shown";
// approversChecked is true only when it called the file verified; approversReason is why the names are not shown, or not checked. None of the three is there when the
// verifier said nothing of approvers. What it said of another file with the same core is never given for this one.
//
// The third question is about the leg of kind EXECUTE that ran and that this core is about: what 1 to 16 storage slots held after the block in which it ran, in the order asked, each
// by a Merkle proof from the state root of that block (T-213). Zero is an answer by proof as well. When no node gives the proofs, that is 503: ask again. 410: every
// node of the chain said that it has not the state of that block any more, so nobody can prove it later either;
// where a chain is read through a single node, it has said so twice, half an hour apart.
// The proofs of all slots that were asked about come into the newest file as its addition `slots`, once that file has a finality level of 2 or 3: then it is another file.
//
//	GET /metrics                                  numbers for Prometheus (package numbers)
//
// It reads only, and it names no payment: who may see what is decided by the gateway. It belongs on an inner network. 404 is said only when the store has
// answered; anything else is 503, so that a fault never reads as "there is none".
package serve

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/chain"
	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Source is the part of a store that is read. Hashes have 0x.
type Source interface {
	Whole(ctx context.Context, core string) (file string, err error)
	Accepted(ctx context.Context, file string) ([]byte, error)
	Finality(ctx context.Context, core string) (store.Finality, error)
	Approvers(ctx context.Context, file string) (store.Approvers, error)
}

// Prover is a Source that can ask the chains, too.
type Prover interface {
	Slots(ctx context.Context, core string, k store.Key, want map[common.Address][]common.Hash) (store.Block, map[common.Address]map[common.Hash]common.Hash, error)
}

// Metered is a Source with numbers for Prometheus, given at /metrics. They name no payment and nobody.
type Metered interface {
	Metrics() http.Handler
}

const slow = 10 * time.Second

// asking is how long the nodes may take for storage proofs, one after the other. It is shorter than the server's WriteTimeout.
const asking = 45 * time.Second

// MostSlots is how many slots one question may name.
const MostSlots = 16

var aSlot = regexp.MustCompile(`^(0x[0-9a-f]{40}):(0x[0-9a-f]{64})$`)

// slotsOf reads the question of what slots held. false: it has not the form of one.
func slotsOf(q url.Values) (k store.Key, want map[common.Address][]common.Hash, ok bool) {
	id, err := strconv.ParseUint(q.Get("chain"), 10, 63)
	k = store.Key{ChainID: id, Kernel: q.Get("kernel"), Kind: 1, TxHash: "0x" + q.Get("tx")}
	list := q["slot"]
	if err != nil || !isAddress.MatchString(k.Kernel) || !isHash(q.Get("tx")) || len(list) == 0 || len(list) > MostSlots {
		return k, nil, false
	}
	want = map[common.Address][]common.Hash{}
	for _, s := range list {
		m := aSlot.FindStringSubmatch(s)
		if m == nil {
			return k, nil, false
		}
		a := common.HexToAddress(m[1])
		want[a] = append(want[a], common.HexToHash(m[2]))
	}
	return k, want, true
}

var isAddress = regexp.MustCompile(`^0x[0-9a-f]{40}$`)

func isHash(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

// Handler answers the questions. That of the slots needs a Source that is a Prover.
func Handler(s Source, log func(string, ...any)) http.Handler {
	answer := func(w http.ResponseWriter, r *http.Request, get func(ctx context.Context, hash string) ([]byte, string, error)) {
		hash := r.PathValue("hash")
		if !isHash(hash) {
			http.Error(w, "no such evidence", http.StatusNotFound)
			return
		}
		wait := slow
		if strings.HasSuffix(r.URL.Path, "/slots") {
			wait = asking
		}
		ctx, stop := context.WithTimeout(r.Context(), wait)
		defer stop()
		raw, kind, err := get(ctx, "0x"+hash)
		switch {
		case errors.Is(err, store.ErrAbsent):
			http.Error(w, "no such evidence", http.StatusNotFound)
		case errors.Is(err, chain.ErrStateGone):
			log("evidence %s: %v", hash, err)
			http.Error(w, "the state is gone", http.StatusGone)
		case err != nil:
			log("evidence %s cannot be given: %v", hash, err)
			http.Error(w, "not now", http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", kind)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(raw) // the caller checks the hash
		}
	}
	mux := http.NewServeMux()
	if m, ok := s.(Metered); ok {
		if h := m.Metrics(); h != nil {
			mux.Handle("GET /metrics", h)
		}
	}
	mux.HandleFunc("GET /v1/evidence/{hash}/files", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, func(ctx context.Context, core string) ([]byte, string, error) {
			file, err := s.Whole(ctx, core)
			if err != nil {
				return nil, "", err
			}
			level := uint8(1)
			if f, err := s.Finality(ctx, core); err == nil && f.File == file { // else the file rose between the two questions
				level = f.Level
			} else if err != nil && !errors.Is(err, store.ErrAbsent) {
				return nil, "", err
			}
			var names *store.Approvers
			if a, err := s.Approvers(ctx, file); err == nil {
				names = &a
			} else if !errors.Is(err, store.ErrAbsent) {
				return nil, "", err
			}
			raw, err := json.Marshal(struct {
				Core  string `json:"core"`
				File  string `json:"file"`
				Level uint8  `json:"finalityLevel"`
				*store.Approvers
			}{core[2:], file[2:], level, names})
			return raw, "application/json", err
		})
	})
	if p, ok := s.(Prover); ok {
		mux.HandleFunc("GET /v1/evidence/{hash}/slots", func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			k, want, ok := slotsOf(q)
			if !ok {
				http.Error(w, "this names no slots of a leg", http.StatusBadRequest)
				return
			}
			answer(w, r, func(ctx context.Context, core string) ([]byte, string, error) {
				b, got, err := p.Slots(ctx, core, k, want)
				if err != nil {
					return nil, "", err
				}
				type slot struct {
					Account string `json:"account"`
					Slot    string `json:"slot"`
					Value   string `json:"value"`
				}
				list := []slot{}
				for _, s := range q["slot"] {
					a, at, _ := strings.Cut(s, ":")
					v, ok := got[common.HexToAddress(a)][common.HexToHash(at)]
					if !ok {
						return nil, "", fmt.Errorf("there is no value for %s", s)
					}
					list = append(list, slot{a, at, v.Hex()})
				}
				raw, err := json.Marshal(struct {
					Core  string `json:"core"`
					Block string `json:"block"`
					Hash  string `json:"blockHash"`
					Slots []slot `json:"slots"`
				}{core[2:], b.Number, b.Hash, list})
				return raw, "application/json", err
			})
		})
	}
	mux.HandleFunc("GET /v1/evidence/{hash}", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, func(ctx context.Context, hash string) ([]byte, string, error) {
			raw, err := s.Accepted(ctx, hash)
			if err == nil && evidence.Hash(raw) != hash {
				err = errors.New("the bytes in the store have another hash")
			}
			return raw, "application/octet-stream", err
		})
	})
	return mux
}

// Start listens on the address and serves until the returned function is called. An address that cannot be used is an error now, not later.
func Start(address string, s Source, log func(string, ...any)) (stop func(), err error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: Handler(s, log), ReadHeaderTimeout: slow, ReadTimeout: slow, WriteTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			log("ALARM the evidence is not served any more: %v", err)
		}
	}()
	log("evidence is served on %s", l.Addr())
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), slow)
		defer cancel()
		_ = server.Shutdown(ctx)
		_ = server.Close()
		<-ended
	}, nil
}
