package verify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

func TestRemote(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "v") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	list, socket := filepath.Join(dir, "l"), filepath.Join(dir, "s")
	if err := os.WriteFile(list, []byte("list"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := Program{File: self, Hash: evidence.Hash(raw), Releases: list, Timeout: 5 * time.Second}
	r := Remote{Socket: socket, Hash: p.Hash, Releases: evidence.Hash([]byte("list")), Timeout: 10 * time.Second}
	ctx := context.Background()
	refused := []byte(`{"core":{"leg":{"chainId":"84532"},"say":{"first":{"verdict":"refused"},"exit":[1,1]}}}`)
	bad := func(what string, r Remote, file []byte, want string) {
		t.Helper()
		if line, err := r.Verify(ctx, file); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %s %v", what, line, err)
		}
	}
	bad("nobody listens", r, refused, "gives no answer")
	if err := os.WriteFile(socket, nil, 0o600); err != nil { // of a process that was killed
		t.Fatal(err)
	}
	l, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	done := make(chan error)
	go func() { done <- Serve(serving, l, p, func(string, ...any) {}) }()
	if line, err := r.Verify(ctx, refused); err != nil || string(line) != `{"verdict":"refused"}` {
		t.Errorf("%s %v", line, err)
	}
	if _, err := Listen(socket); err == nil {
		t.Error("two verifiers on one socket")
	}
	other := r
	other.Hash = evidence.Hash([]byte("x"))
	bad("another verifier", other, refused, "another verifier")
	other = r
	other.Releases = other.Hash + "0"
	bad("another list", other, refused, "another release list")
	bad("a crash", r, []byte(`{"core":{"leg":{"chainId":"84532"},"say":{"first":{},"exit":[3,3]}}}`), "ends with 3")
	hurry := r
	hurry.Timeout = 300 * time.Millisecond
	bad("it hangs", hurry, []byte(`{"core":{"leg":{"chainId":"84532"},"say":{"first":{},"sleep":4000,"exit":[0,0]}}}`), "deadline")
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	bad("it is away again", r, refused, "gives no answer")
}
