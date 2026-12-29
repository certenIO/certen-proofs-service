package verify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/worker"
)

// A verifier that hangs over a file with approvers, and over the same without them, holds the leg for two of its times and no longer. That is no refusal.
func TestAVerifierThatHangsHasTwoOfItsTimes(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	const patience = 2 * time.Second
	p := Program{File: self, Hash: evidence.Hash(raw), Releases: "list.json", Timeout: patience}
	file := []byte(`{"additions":[{"format":"zkev-add/1","kind":"authority"}],"core":{"leg":{"chainId":"84532"},"say":{"exit":[0,0],"first":{},"sleep":60000}},"format":"zkev-file/1","segments":[]}`)
	asked := 0
	begun := time.Now()
	_, _, _, err = worker.Taken(context.Background(), file, func(file []byte) ([]byte, error) {
		if asked++; strings.Contains(string(file), "authority") != (asked == 1) {
			t.Errorf("question %d is about %s", asked, file)
		}
		return p.Verify(context.Background(), file)
	})
	if took := time.Since(begun); err == nil || errors.Is(err, worker.ErrOther) || !strings.Contains(err.Error(), "no answer in") || asked != 2 || took < 2*patience || took > 3*patience {
		t.Fatalf("%d questions in %s: %v", asked, took, err)
	}
}

// The worker hears from the container whether the verifier took all its time, or crashed: only after a crash it asks a second time.
func TestTheContainerSaysThatTheTimeWasOver(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	list, socket := filepath.Join(dir, "list.json"), filepath.Join(dir, "s")
	if err := os.WriteFile(list, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		_ = Serve(ctx, l, Program{File: self, Hash: evidence.Hash(raw), Releases: list, Timeout: 2 * time.Second}, func(string, ...any) {})
	}()
	r := Remote{Socket: socket, Hash: evidence.Hash(raw), Releases: evidence.Hash([]byte("{}")), Timeout: 30 * time.Second}
	for say, over := range map[string]bool{`"sleep":60000`: true, `"raw":"Segmentation fault"`: false} {
		_, err := r.Verify(ctx, []byte(`{"additions":[],"core":{"leg":{"chainId":"84532"},"say":{"exit":[0,0],"first":{},`+say+`}},"format":"zkev-file/1","segments":[]}`))
		if err == nil || errors.Is(err, context.DeadlineExceeded) != over || !errors.Is(err, errAnswered) {
			t.Errorf("%s: %v", say, err)
		}
	}
}
