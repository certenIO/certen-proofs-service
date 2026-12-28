package chain

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/rpc"
)

type said string

func (s said) Error() string { return string(s) }
func (said) ErrorCode() int  { return -32000 }

// The words count only in an answer of the node itself, and not on a page of a proxy that stands before it.
func TestOnlyTheNodeItselfSaysThatTheStateIsGone(t *testing.T) {
	text := "missing trie node " + strings.Repeat("ab", 32) + " (path )"
	for _, x := range []struct {
		err  error
		gone bool
	}{{said(text), true}, {fmt.Errorf("account: %w", said(text)), true}, {errors.New(text), false}, {rpc.HTTPError{StatusCode: 502, Status: text, Body: []byte(text)}, false}} {
		if forgotten(x.err) != x.gone {
			t.Errorf("%T: %v", x.err, !x.gone)
		}
	}
}
