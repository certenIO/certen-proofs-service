package accumulate

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The names of the approvers take hundreds of questions. A new connection for each, with TLS, would cost several times the question itself.
func TestAConnectionIsUsedAgain(t *testing.T) {
	for _, size := range []int{10, 3000, 20000, 200000} {
		var made atomic.Int64
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"a":"%s"}}`, strings.Repeat("x", size))
			w.(http.Flusher).Flush()
			fmt.Fprintln(w) // the end comes after the JSON, as a part of its own
		}))
		s.Config.ConnState = func(_ net.Conn, c http.ConnState) {
			if c == http.StateNew {
				made.Add(1)
			}
		}
		s.Start()
		for range 10 {
			if _, err := (Node{API: s.URL}).Query(context.Background(), "acc://a.acme", map[string]any{"queryType": "default"}); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
		if n := made.Load(); n != 1 {
			t.Errorf("%d connections for ten answers of %d bytes", n, size)
		}
	}
}
