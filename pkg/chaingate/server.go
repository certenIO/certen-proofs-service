package chaingate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	"github.com/certen/proofs-service/pkg/strictjson"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

// Loopback refuses a listen address other machines could reach.
func Loopback(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %s: only a loopback address is allowed", listen)
	}
	return nil
}

// Handler serves /rpc/<chain>, /orders and /health.
func (g *Gate) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /rpc/{chain}", g.serveRPC)
	m.HandleFunc("POST /orders", g.serveOrder)
	m.HandleFunc("GET /orders/{id}", g.serveOrderState)
	m.HandleFunc("GET /health", g.serveHealth)
	return http.MaxBytesHandler(m, 4<<20)
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, code int, name, reason string) {
	writeJSON(w, code, map[string]string{"error": name, "reason": reason})
}

// caller is the job whose token the request carries; without one it answers the request and returns "".
func (g *Gate) caller(w http.ResponseWriter, r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		if job := g.jobOf(t); job != "" {
			return job
		}
	}
	refuse(w, http.StatusUnauthorized, "UNKNOWN_CALLER", "the token belongs to no job")
	return ""
}

func (g *Gate) serveOrder(w http.ResponseWriter, r *http.Request) {
	job := g.caller(w, r)
	if job == "" {
		return
	}
	var ask struct {
		ID         string          `json:"id"`
		Chain      int64           `json:"chain"`
		To         *common.Address `json:"to"`
		Data       hexutil.Bytes   `json:"data"`
		GasFloor   uint64          `json:"gasFloor"`
		GasCeiling uint64          `json:"gasCeiling"`
		NotAfter   int64           `json:"notAfter"`
	}
	// an unknown member is refused, "value" among them: this gate moves no money of its own
	if err := strictjson.Decode(r.Body, &ask); err != nil || (ask.To == nil && len(ask.Data) > 0) {
		refuse(w, http.StatusBadRequest, "BAD_ORDER", fmt.Sprintf("the order cannot be read, or has data and no address (%v)", err))
		return
	}
	if ask.To == nil { // a tick: the job's empty transfer to itself, for a chain that makes no block until one is wanted
		if wk := g.workers[ask.Chain][job]; wk != nil {
			ask.To = &wk.from
		} else {
			ask.To = new(common.Address) // Place names what is wrong with the chain
		}
	}
	o, err := g.Place(&Order{ID: ask.ID, Chain: ask.Chain, Job: job, To: *ask.To, Data: ask.Data, GasFloor: ask.GasFloor,
		GasCeiling: ask.GasCeiling, NotAfter: ask.NotAfter})
	var no *RefusedError
	switch {
	case errors.As(err, &no):
		refuse(w, http.StatusConflict, no.Code, no.Reason)
	case err != nil:
		refuse(w, http.StatusInternalServerError, "NOT_SAVED", err.Error())
	default:
		writeJSON(w, http.StatusOK, g.orders.view(o))
	}
}

func (g *Gate) serveOrderState(w http.ResponseWriter, r *http.Request) {
	job := g.caller(w, r)
	if job == "" {
		return
	}
	o := g.orders.get(job + "/" + r.PathValue("id"))
	if o == nil {
		refuse(w, http.StatusNotFound, "UNKNOWN_ORDER", "no such order")
		return
	}
	writeJSON(w, http.StatusOK, g.orders.view(o))
}

type jobHealth struct {
	Address   common.Address `json:"address"`
	MaxTxGas  uint64         `json:"maxTxGas"` // the most gas one of its transactions may have
	Balance   string         `json:"balanceWei,omitempty"`
	Open      map[State]int  `json:"open"`
	OldestSec int64          `json:"oldestOpenSeconds"`
	InFlight  int64          `json:"inFlightSeconds,omitempty"` // how long the one in flight has been so: over 900 is an alarm
	Waiting   string         `json:"waiting,omitempty"`         // what the oldest open order waits for
	LastError string         `json:"lastError,omitempty"`
	NoGood    int            `json:"refusedForGood,omitempty"` // queued orders that no provider will ever take as they are: an alarm
	NoCost    int            `json:"costUnknown,omitempty"`    // final orders whose cost is still being asked for: not zero for long is an alarm
}

func (g *Gate) serveHealth(w http.ResponseWriter, _ *http.Request) {
	providers, jobs := map[int64][]providerHealth{}, map[int64]map[string]jobHealth{}
	for id, c := range g.chains {
		providers[id], jobs[id] = c.health(), map[string]jobHealth{}
		for name, wk := range g.workers[id] {
			v := jobHealth{Address: wk.from, MaxTxGas: wk.maxTxGas, Open: map[State]int{}}
			wk.mu.Lock()
			if wk.balance != nil {
				v.Balance = wk.balance.String()
			}
			v.LastError = ethrpc.RedactText(wk.lastErr)
			for _, since := range wk.flying {
				v.InFlight = max(v.InFlight, int64(time.Since(since).Seconds()))
			}
			wk.mu.Unlock()
			for i, o := range g.orders.list(func(o *Order) bool { return o.Chain == id && o.Job == name && o.open() }) {
				if i == 0 {
					v.OldestSec, v.Waiting = int64(time.Since(o.Created).Seconds()), ethrpc.RedactText(o.Reason)
				}
				v.Open[o.State]++
				if strings.HasPrefix(o.Reason, noGood) {
					v.NoGood++
				}
			}
			v.NoCost = len(g.orders.list(wk.withoutCost))
			jobs[id][name] = v
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"stopNew": g.stopped(), "providers": providers, "jobs": jobs})
}

// =============================================================================
// Reads: the JSON-RPC methods the proving and relaying programs use, each answered by two agreeing providers
// =============================================================================

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (g *Gate) serveRPC(w http.ResponseWriter, r *http.Request) {
	if g.caller(w, r) == "" { // readers use up the same providers the sender needs
		return
	}
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	answer := func(result interface{}, e *rpcError) {
		out := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID}
		if e != nil {
			out["error"] = e
		} else {
			out["result"] = result
		}
		writeJSON(w, http.StatusOK, out)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		answer(nil, &rpcError{Code: -32700, Message: "one request per call: " + err.Error()})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("chain"), 10, 64)
	c := g.chains[id]
	if err != nil || c == nil {
		answer(nil, &rpcError{Code: -32000, Message: "this gate does not serve that chain"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	select {
	case c.reads <- struct{}{}:
		defer func() { <-c.reads }()
	case <-ctx.Done():
		answer(nil, &rpcError{Code: -32002, Message: "too many reads at one time"})
		return
	}
	res, err := c.read(ctx, req.Method, req.Params)
	var rv *RevertError
	switch {
	case errors.As(err, &rv):
		answer(nil, &rpcError{Code: 3, Message: rv.Message, Data: rv.Data.String()})
	case err != nil:
		answer(nil, &rpcError{Code: -32001, Message: ethrpc.RedactText(err.Error())})
	default:
		answer(res, nil)
	}
}

// block resolves a block parameter. "latest" is a recent block, "finalized" the newest one two providers call final; both
// are held by every provider that answers.
func (c *chain) block(ctx context.Context, p json.RawMessage) (*types.Header, error) {
	if len(p) == 0 || string(p) == "null" {
		return c.latest(ctx)
	}
	var s string
	if json.Unmarshal(p, &s) == nil {
		switch s {
		case "latest":
			return c.latest(ctx)
		case "finalized":
			return c.finalized(ctx)
		case "earliest":
			s = "0x0"
		}
		n, err := hexutil.DecodeUint64(s)
		if err != nil {
			return nil, fmt.Errorf("block %q is not served: use latest, finalized, earliest, a number or a hash", s)
		}
		return c.headerAt(ctx, n)
	}
	var byHash struct {
		Hash common.Hash `json:"blockHash"`
	}
	if err := json.Unmarshal(p, &byHash); err != nil || byHash.Hash == (common.Hash{}) {
		return nil, errors.New("the block parameter is not understood")
	}
	return c.headerOf(ctx, byHash.Hash)
}

func (c *chain) read(ctx context.Context, method string, p []json.RawMessage) (interface{}, error) {
	arg := func(i int) json.RawMessage {
		if i < len(p) {
			return p[i]
		}
		return nil
	}
	switch method {
	case "eth_chainId":
		return hexutil.Uint64(c.id), nil // every provider was checked for it before it was asked anything
	case "eth_blockNumber":
		h, err := c.latest(ctx)
		if err != nil {
			return nil, err
		}
		return hexutil.Uint64(h.Number.Uint64()), nil
	case "eth_getBlockByNumber", "eth_getBlockByHash":
		if string(arg(1)) == "true" {
			return nil, errors.New("full transactions are not served")
		}
		if len(p) == 0 {
			return nil, errors.New(method + " needs a block")
		}
		if method == "eth_getBlockByHash" {
			return c.block(ctx, json.RawMessage(`{"blockHash":`+string(p[0])+`}`))
		}
		return c.block(ctx, p[0])
	case "eth_call", "eth_getCode", "eth_getBalance", "eth_getStorageAt":
		n := 1
		if method == "eth_getStorageAt" {
			n = 2
		}
		if len(p) < n {
			return nil, fmt.Errorf("%s needs %d parameters", method, n)
		}
		h, err := c.block(ctx, arg(n))
		if err != nil {
			return nil, err
		}
		if method == "eth_call" {
			if len(p) > 4 {
				return nil, errors.New("eth_call takes a call, a block, and the overrides of state and block")
			}
			return c.agreedCall(ctx, p[0], p[min(2, len(p)):], h.Hash())
		}
		args := make([]interface{}, n)
		for i := range args {
			args[i] = p[i]
		}
		return c.agreedState(ctx, method, args, h.Hash())
	case "eth_estimateGas":
		if len(p) < 1 || len(p) > 3 || (len(p) > 1 && string(p[1]) != `"latest"`) {
			return nil, errors.New("eth_estimateGas takes a call, \"latest\", and the overrides of the state")
		}
		return c.estimate(ctx, p)
	case "eth_getTransactionReceipt":
		var h common.Hash
		if err := json.Unmarshal(arg(0), &h); err != nil {
			return nil, fmt.Errorf("transaction hash: %w", err)
		}
		r, err := c.receipt(ctx, h)
		if errors.Is(err, ethereum.NotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return r, nil
	case "eth_getLogs":
		var f map[string]interface{}
		if err := json.Unmarshal(arg(0), &f); err != nil {
			return nil, fmt.Errorf("log filter: %w", err)
		}
		if one := f["blockHash"]; one != nil {
			var h common.Hash // anything but a hash would slip past the limit on blocks
			if s, ok := one.(string); !ok || h.UnmarshalText([]byte(s)) != nil {
				return nil, errors.New("log filter: blockHash is not a block's hash")
			}
		} else { // a provider that lags would answer "none" for blocks it does not have
			for _, k := range []string{"fromBlock", "toBlock"} {
				if f[k] == nil {
					return nil, fmt.Errorf("log filter: %s is required", k)
				}
				raw, err := json.Marshal(f[k])
				if err != nil {
					return nil, err
				}
				h, err := c.block(ctx, raw)
				if err != nil {
					return nil, fmt.Errorf("log filter %s: %w", k, err)
				}
				f[k] = hexutil.Uint64(h.Number.Uint64())
			}
			if from, to := f["fromBlock"].(hexutil.Uint64), f["toBlock"].(hexutil.Uint64); to > from && uint64(to-from) > c.maxLogs {
				return nil, fmt.Errorf("log filter: at most %d blocks at a time", c.maxLogs)
			}
		}
		return c.agreedLogs(ctx, f)
	}
	return nil, fmt.Errorf("method %s is not served by this gate", method)
}
