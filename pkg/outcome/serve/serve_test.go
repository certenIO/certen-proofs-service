package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

type broken struct {
	Source
	err  error
	file []byte
}

func (b *broken) Whole(c context.Context, h string) (string, error) {
	if b.err != nil {
		return "", b.err
	}
	return b.Source.Whole(c, h)
}

func (b *broken) Accepted(c context.Context, h string) ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	if b.file != nil {
		return b.file, nil
	}
	return b.Source.Accepted(c, h)
}

func TestEvidenceIsGiven(t *testing.T) {
	ctx, raw := context.Background(), []byte(`{"format":"zkev-file/1"}`)
	core, file := evidence.Hash([]byte("core")), evidence.Hash(raw)
	key := store.Key{ChainID: 84532, Kernel: strings.ToLower(common.HexToAddress("0x01").Hex()), Kind: 1, TxHash: "0x" + strings.Repeat("ab", 32)}
	b := &broken{}
	var said []string
	log := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	h := Handler(b, log)
	ask := func(method, path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "http://x"+path, nil))
		return w.Code, w.Body.String()
	}
	list, get := "/v1/evidence/"+core[2:]+"/files", "/v1/evidence/"+file[2:]
	// Only what the separate verifier has verified is named, and only that is given.
	for _, phase := range []string{store.Built, store.Held, store.Verified, "writing", "written"} {
		m := store.NewMemory()
		is := store.State{Phase: phase, Evidence: core, File: file}
		if phase == store.Written {
			is.EntryTx, is.EntryHash = "0x01", "0x02"
		}
		if err := errors.Join(m.PutFile(ctx, file, raw), m.AddLeg(ctx, store.Leg{Key: key, Operators: 2}), m.SetState(ctx, key, is)); err != nil {
			t.Fatal(err)
		}
		b.Source = m
		want := http.StatusOK
		if phase == store.Built || phase == store.Held {
			want = http.StatusNotFound
		}
		if code, body := ask("GET", list); code != want || want == http.StatusOK && body != `{"core":"`+core[2:]+`","file":"`+file[2:]+`","finalityLevel":1}` {
			t.Errorf("%s: %d %s", phase, code, body)
		}
		if code, body := ask("GET", get); code != want || (body == string(raw)) != (want == http.StatusOK) {
			t.Errorf("the file, %s: %d %s", phase, code, body)
		}
	}
	if code, body := ask("GET", get); code != http.StatusOK || body != string(raw) {
		t.Fatal(code, body)
	}
	for _, path := range []string{"/v1/evidence/" + strings.Repeat("00", 32), "/v1/evidence/" + strings.Repeat("00", 32) + "/files", "/v1/evidence/" + strings.ToUpper(file[2:]),
		"/v1/evidence/0x" + file[2:], "/v1/evidence/x", "/v1/evidence/x/files", "/v1/evidence/", "/"} {
		if code, _ := ask("GET", path); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _ := ask("POST", get); code != http.StatusMethodNotAllowed {
		t.Error(code)
	}
	// A fault is never "there is none", and what is wrong is for the log.
	b.err = errors.New("postgres://secret")
	for _, path := range []string{list, get} {
		if code, body := ask("GET", path); code != http.StatusServiceUnavailable || strings.Contains(body, "secret") {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	b.err, b.file = nil, []byte("changed")
	if code, body := ask("GET", get); code != http.StatusServiceUnavailable || strings.Contains(body, "changed") {
		t.Error(code, body)
	}
	if len(said) != 3 {
		t.Error(said)
	}
}

func TestStart(t *testing.T) {
	var at string
	log := func(f string, a ...any) { at = fmt.Sprintf(f, a...) }
	stop, err := Start("127.0.0.1:0", store.NewMemory(), log)
	if err != nil {
		t.Fatal(err)
	}
	address := strings.TrimPrefix(at, "evidence is served on ")
	r, err := http.Get("http://" + address + "/v1/evidence/" + strings.Repeat("00", 32))
	if err != nil || r.StatusCode != http.StatusNotFound {
		t.Fatal(r, err)
	}
	_, _ = io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if _, err := Start(address, store.NewMemory(), log); err == nil {
		t.Error("an address in use is no error")
	}
	stop()
	if _, err := http.Get("http://" + address); err == nil {
		t.Error("it serves after the stop")
	}
}

// A file that stands in the store and that no leg rests on, such as one that the separate verifier has refused or that finality has replaced, is not given.
func TestOnlyAcceptedFilesAreGiven(t *testing.T) {
	ctx, m := context.Background(), store.NewMemory()
	hash := func(s string) string { return evidence.Hash([]byte(s)) }
	put := func(name string) {
		if err := m.PutFile(ctx, hash(name), []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"own", "final2", "final3", "made", "refused", "early"} {
		put(name)
	}
	good, bad := store.Key{ChainID: 84532, Kernel: "0x01", Kind: 1, TxHash: "0x02"}, store.Key{ChainID: 84532, Kernel: "0x01", Kind: 1, TxHash: "0x03"}
	if err := errors.Join(m.AddLeg(ctx, store.Leg{Key: good}), m.AddLeg(ctx, store.Leg{Key: bad}),
		m.SetState(ctx, good, store.State{Phase: store.Verified, Evidence: hash("core"), File: hash("own")}),
		m.SetState(ctx, bad, store.State{Phase: store.Held, Hold: "evidence_rejected", Evidence: hash("core2"), File: hash("refused"), Refused: "x"}),
		m.SetFinality(ctx, store.Finality{Core: hash("core"), Level: 2, File: hash("final2"), By: "x"}),
		m.SetFinality(ctx, store.Finality{Core: hash("core"), Level: 3, File: hash("final3"), By: "x"}),
		m.SetFinality(ctx, store.Finality{Core: hash("core2"), Level: 3, File: hash("early"), By: "x"})); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"own": 200, "final3": 200, "final2": 404, "made": 404, "refused": 404, "early": 404} {
		w := httptest.NewRecorder()
		Handler(m, t.Logf).ServeHTTP(w, httptest.NewRequest("GET", "http://x/v1/evidence/"+hash(name)[2:], nil))
		if w.Code != want || (w.Body.String() == name) != (want == 200) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// The newest file is named, with the level that the separate verifier gave it.
func TestTheNewestFileAndItsLevel(t *testing.T) {
	ctx, m := context.Background(), store.NewMemory()
	core, old, final := evidence.Hash([]byte("core")), evidence.Hash([]byte("old")), evidence.Hash([]byte("new"))
	key := store.Key{ChainID: 84532, Kernel: "0x01", Kind: 1, TxHash: "0x02"}
	if err := errors.Join(m.AddLeg(ctx, store.Leg{Key: key}), m.SetState(ctx, key, store.State{Phase: store.Verified, Evidence: core, File: old}),
		m.SetFinality(ctx, store.Finality{Core: core, Level: 3, File: final, By: "x"})); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	Handler(m, t.Logf).ServeHTTP(w, httptest.NewRequest("GET", "http://x/v1/evidence/"+core[2:]+"/files", nil))
	if want := `{"core":"` + core[2:] + `","file":"` + final[2:] + `","finalityLevel":3}`; w.Body.String() != want {
		t.Fatal(w.Body.String())
	}
}
