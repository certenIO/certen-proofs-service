package chain

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

var here, there = common.Address{1}, common.Address{2}

// traced reads an answer, and gives the first bytes of the inputs that were shown to it.
func traced(ctx context.Context, t *testing.T, answer func(io.Writer), until byte) ([]byte, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w) }))
	defer srv.Close()
	var got []byte
	err := trace(ctx, srv.URL, common.Hash{}, []common.Address{here}, func(f Frame) (bool, error) {
		if f.To != here {
			t.Errorf("a call to %s", f.To)
		}
		got = append(got, f.Input[0])
		return f.Input[0] == until, nil
	})
	return got, err
}

// What a trace may look like. Only what calls to the address had for an input is shown, whatever the order of the names.
func TestTraceOfAnyForm(t *testing.T) {
	call := func(to common.Address, n int, more string) string {
		return fmt.Sprintf(`{"from":"0x00","to":"%s","input":"0x%02x","output":"0x99"%s}`, to, n, more)
	}
	deep := func(n int) string {
		return strings.Repeat(`{"calls":[`, n) + call(here, 9, "") + strings.Repeat(`]}`, n)
	}
	for name, x := range map[string]struct {
		answer, want string
		err          string
	}{
		"inside":             {`{"jsonrpc":"2.0","id":1,"result":` + call(there, 1, `,"calls":[`+call(here, 2, "")+`,`+call(there, 3, "")+`,`+call(here, 9, "")+`]`) + `}`, "\x02\x09", ""},
		"the result first":   {`{"result":` + call(here, 9, "") + `,"error":null,"id":1}`, "\x09", ""},
		"an error of null":   {`{"error":null,"result":` + call(here, 9, "") + `}`, "\x09", ""},
		"the address last":   {`{"result":{"calls":[{"input":"0x03","to":"` + there.Hex() + `"}],"value":{"a":[1,{"to":2}]},"input":"0x09","to":"` + here.Hex() + `"}}`, "\x09", ""},
		"a call that failed": {`{"result":` + call(there, 1, `,"calls":[`+call(here, 9, `,"error":"execution reverted"`)+`]`) + `}`, "", "does not show"},
		"a creation":         {`{"result":{"type":"CREATE","to":null,"input":"0x09","calls":null}}`, "", "does not show"},
		"no input":           {`{"result":{"to":"` + here.Hex() + `","input":"0x"}}`, "", "does not show"},
		"deep":               {`{"result":` + deep(1024) + `}`, "\x09", ""},
		"deeper than any":    {`{"result":` + deep(1200) + `}`, "", "deeper"},
		"deep elsewhere":     {`{"result":{"x":` + strings.Repeat("[", 1200), "", "deeper"},
		"no hex":             {`{"result":{"to":"` + here.Hex() + `","input":"0x0"}}`, "", "input of a call"},
		"a number":           {`{"result":{"to":"` + here.Hex() + `","input":7}}`, "", "no text"},
		"nothing":            {`{"result":null}`, "", "no object"},
		"a list":             {`[]`, "", "no object"},
		"only an id":         {`{"id":1}`, "", "without a result"},
		"refused":            {`{"id":1,"error":{"code":-32601,"message":"no such method"}}`, "", "no such method"},
		"cut off":            {`{"result":` + `{"calls":[` + call(here, 2, ""), "\x02", "EOF"},
	} {
		got, err := traced(context.Background(), t, func(w io.Writer) { _, _ = io.WriteString(w, x.answer) }, 9)
		if string(got) != x.want || (x.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %x, %v", name, got, err)
		}
		if not := errors.Is(err, ErrNotThere); not != (x.err == "does not show") {
			t.Errorf("%s: is it a whole trace? %v", name, not)
		}
	}
}

// Anybody can make a call whose trace is longer than the memory here. It is read all the same, to the call that counts, in little memory.
func TestLongTrace(t *testing.T) {
	big, peak, from := strings.Repeat("00", 1<<20), uint64(0), runtime.MemStats{}
	runtime.GC()
	runtime.ReadMemStats(&from)
	got, err := traced(context.Background(), t, func(w io.Writer) {
		fmt.Fprintf(w, `{"result":{"to":"%s","input":"0x01","calls":[`, there)
		for range 100 { // 400 MB
			fmt.Fprintf(w, `{"to":"%s","input":"0x%s","output":"0x%s"},`, there, big, big)
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc-min(from.HeapAlloc, m.HeapAlloc))
		}
		fmt.Fprintf(w, `{"to":"%s","input":"0x09"}]}}`, here)
	}, 9)
	if err != nil || string(got) != "\x09" {
		t.Errorf("%x %v", got, err)
	}
	if peak > 100<<20 {
		t.Errorf("%d MB of memory", peak>>20)
	}
	// One text without end is cut.
	r := json.NewDecoder(&cut{r: bufio.NewReader(strings.NewReader(`["` + strings.Repeat("a", longest+1000) + `","b\"\\",{"c":"` + strings.Repeat(`\"`, longest) + `"},1]`))})
	var v []any
	if err := r.Decode(&v); err != nil || len(v) != 4 || v[1] != `b"\` || v[3] != 1.0 {
		t.Fatal(len(v), err)
	}
	long := []byte(v[0].(string))
	if len(long) < longest-10 || len(long) > longest || len(bytes.Trim(long, "a")) != 0 {
		t.Errorf("%d bytes are left", len(long))
	}
	if n := len(v[2].(map[string]any)["c"].(string)); n < longest/2-10 || n > longest/2 {
		t.Errorf("%d of the escapes are left", n)
	}
}

// The time ends the reading. A trace that was coming counts as one that does not show it; an answer that had not begun is none.
func TestTimeOfATrace(t *testing.T) {
	for name, x := range map[string]struct {
		begins string
		not    bool
	}{"it was coming": {`{"result":{"calls":[`, true}, "nothing came": {``, false}} {
		ctx, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
		at := time.Now()
		_, err := traced(ctx, t, func(w io.Writer) {
			_, _ = io.WriteString(w, x.begins)
			for x.begins != "" && ctx.Err() == nil {
				if _, err := io.WriteString(w, `{"to":"0x00","input":"0x01"},`); err != nil {
					return
				}
			}
			<-ctx.Done()
		}, 9)
		stop()
		if err == nil || errors.Is(err, ErrNotThere) != x.not || time.Since(at) > 5*time.Second {
			t.Errorf("%s: %v after %s", name, err, time.Since(at))
		}
	}
	// the caller's own end is no answer
	ctx, stop := context.WithCancel(context.Background())
	_, err := traced(ctx, t, func(w io.Writer) {
		_, _ = io.WriteString(w, `{"result":{"calls":[`)
		w.(http.Flusher).Flush()
		time.Sleep(100 * time.Millisecond)
		stop()
	}, 9)
	if err == nil || errors.Is(err, ErrNotThere) {
		t.Error(err)
	}
}
