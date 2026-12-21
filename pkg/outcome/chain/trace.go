package chain

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
)

// Frame is a call of a trace.
type Frame struct {
	To    common.Address
	Input []byte
}

// ErrNotThere: a node gave its trace, and what was looked for is not in it, or not in what came in the time for one question. Only so long a trace is
// searched in part: anybody can make one that takes a node longer, so what must be found at once needs another source.
var ErrNotThere = errors.New("the trace does not show it")

// Trace gives the calls that a transaction made to these addresses, whatever contract made them, to `take`, until that has found what it looks for or
// fails. Nothing proves a trace, so take must prove what it takes. Where one node's trace does not have it the next node is asked: each answer begins
// with a new take, and no two run at the same time, nor one after Trace has returned.
//
// Anybody can make a call whose trace is longer than the memory here, for a cent. So a trace is read as it comes, and only the calls to these addresses
// are kept, one at a time. Calls that failed are left out: they did nothing, and cost next to nothing.
func (c *Chain) Trace(ctx context.Context, hash common.Hash, to []common.Address, take func() func(Frame) (bool, error)) error {
	var lock sync.Mutex
	over := false
	defer func() {
		lock.Lock()
		over = true
		lock.Unlock()
	}()
	_, err := anyOf(ctx, c, "trace of "+hash.Hex(), func(ctx context.Context, r *rpc.Client) (bool, error) {
		n := c.node(r)
		for wait := time.Second; ; wait *= 2 {
			use := take()
			err := trace(ctx, n.url, hash, to, func(f Frame) (bool, error) {
				lock.Lock()
				defer lock.Unlock()
				if over {
					return false, errors.New("another node was faster")
				}
				found, err := use(f)
				over = found
				return found, err
			})
			if err == nil || !ethrpc.IsTransient(err) {
				return true, err
			}
			select { // a free node that has had enough of us for a moment
			case <-ctx.Done():
				return false, err
			case <-time.After(wait):
			}
		}
	}, nil)
	return err
}

// refusal is an error that the node gave for an answer.
type refusal struct {
	Code    int
	Message string
}

func (e *refusal) Error() string  { return e.Message }
func (e *refusal) ErrorCode() int { return e.Code }

func trace(ctx context.Context, url string, hash common.Hash, to []common.Address, take func(Frame) (bool, error)) error {
	ask := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"debug_traceTransaction","params":["%s",{"tracer":"callTracer"}]}`, hash)
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(ask))
	if err != nil {
		return err
	}
	q.Header.Set("Content-Type", "application/json")
	a, err := http.DefaultClient.Do(q)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(a.Body, 500))
		return rpc.HTTPError{StatusCode: a.StatusCode, Status: a.Status, Body: said}
	}
	r := reader{json.NewDecoder(&cut{r: bufio.NewReaderSize(a.Body, 1<<16)}), to, take}
	if t, err := r.Token(); err != nil || t != json.Delim('{') {
		return errors.Join(errors.New("the answer is no object"), err)
	}
	for r.More() {
		name, err := r.Token()
		if err != nil {
			return err
		}
		switch name {
		case "result":
			found, err := r.frame(0)
			switch {
			case found:
				return nil
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				return fmt.Errorf("%w as far as it came in %s", ErrNotThere, readTimeout)
			case err == nil:
				return ErrNotThere
			}
			return err
		case "error":
			var e *refusal
			if err := r.Decode(&e); err != nil {
				return err
			}
			if e != nil {
				return e
			}
			continue
		}
		if err := r.skip(); err != nil {
			return err
		}
	}
	return errors.New("an answer without a result")
}

// reader takes a trace apart while it comes.
type reader struct {
	*json.Decoder
	to   []common.Address
	take func(Frame) (bool, error)
}

// deepest is how many calls can stand in each other, and some more for what else is in a trace.
const deepest = 1100

var errDeep = errors.New("a trace that is deeper than the EVM allows")

// frame reads one call with those inside it. found: what was looked for is there, and nothing more is read.
func (r *reader) frame(depth int) (found bool, err error) {
	if depth > deepest {
		return false, errDeep
	}
	if t, err := r.Token(); err != nil || t != json.Delim('{') {
		return false, errors.Join(errors.New("a call that is no object"), err)
	}
	var to *common.Address
	var input string
	failed := false
	wanted := func() bool { return to == nil || slices.Contains(r.to, *to) }
	for r.More() {
		name, err := r.Token()
		if err != nil {
			return false, err
		}
		switch name {
		case "to", "input", "error":
			t, err := r.Token()
			if err != nil {
				return false, err
			}
			text, ok := t.(string)
			if !ok && t != nil {
				return false, fmt.Errorf("the %s of a call is no text", name)
			}
			switch name {
			case "to":
				a := common.HexToAddress(text)
				to = &a
			case "input":
				input = text
			case "error":
				failed = text != ""
			}
			if !wanted() {
				input = ""
			}
		case "calls":
			t, err := r.Token()
			if err != nil || t == nil {
				if err != nil {
					return false, err
				}
				continue
			}
			if t != json.Delim('[') {
				return false, errors.New("the calls of a call are no list")
			}
			for r.More() {
				if found, err := r.frame(depth + 1); found || err != nil {
					return found, err
				}
			}
			if _, err := r.Token(); err != nil {
				return false, err
			}
		default:
			if err := r.skip(); err != nil {
				return false, err
			}
		}
	}
	if _, err := r.Token(); err != nil {
		return false, err
	}
	if failed || to == nil || !wanted() || len(input) <= 2 {
		return false, nil
	}
	in, err := hexutil.Decode(input)
	if err != nil {
		return false, fmt.Errorf("the input of a call: %w", err)
	}
	return r.take(Frame{*to, in})
}

// skip reads over one value.
func (r *reader) skip() error {
	for depth := 0; ; {
		t, err := r.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
		if depth > deepest {
			return errDeep
		}
	}
}

// longest is how much of one text is read: the rest is left out. No call reaches it: the 8 MB that this is as an input cost 134 million gas.
const longest = 2 + 16<<20

// cut gives JSON on, with long texts cut. So a node that makes up a text without end does not fill the memory.
type cut struct {
	r      *bufio.Reader
	in     bool // within a text
	escape bool // after a backslash
	n      int  // how long the text is
	full   bool // the rest of it is left out
}

func (c *cut) Read(b []byte) (int, error) {
	for {
		n, err := c.r.Read(b)
		out := b[:0]
		for _, x := range b[:n] {
			switch {
			case !c.in:
				c.in, c.n, c.full = x == '"', 0, false
			case c.escape:
				c.escape = false
			case x == '"':
				c.in = false
				out = append(out, x)
				continue
			default:
				c.escape = x == '\\'
				c.full = c.full || c.n+6 > longest // an escape is up to six long, and is not cut in two
			}
			if c.n++; !c.full {
				out = append(out, x)
			}
		}
		if len(out) > 0 || err != nil {
			return len(out), err
		}
	}
}
