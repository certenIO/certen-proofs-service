package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

const byWhom = `{"authorities":[{"authority":"acc://a.acme/book","page":"acc://a.acme/book/1","version":1,"threshold":1,"signers":[{"key":"0xa8","type":"ed25519"}]}]}`

// What the separate verifier says of the approvers is passed on as it is. Names are checked only by the verdict `verified`, and a verifier that knows no approvers says nothing.
func TestWhatIsSaidOfTheApprovers(t *testing.T) {
	for name, x := range map[string]struct {
		line    string
		checked bool
		want    string // approvers, checked, reason
	}{
		"names":                              {`"reason":null,"approvers":` + byWhom, true, byWhom + " true "},
		"names with spaces":                  {`"approvers": ` + strings.ReplaceAll(byWhom, ":", ": "), true, strings.ReplaceAll(byWhom, "acc://", "acc: //") + " true "},
		"names, and no verdict":              {`"reason":"block_not_trusted","approvers":` + byWhom, false, byWhom + " false block_not_trusted"},
		"names, and a reason in no form":     {`"reason":"Bad Reason","approvers":` + byWhom, false, byWhom + " false "},
		"not given":                          {`"approvers":"not_shown","checks":[],"notShown":["accumulate_not_proven","authority_not_given"]`, true, store.NotShown + " false authority_not_given"},
		"unverifiable, by the check's name":  {`"approvers":"not_shown","checks":[{"id":"state","reason":null},{"id":"authority","reason":"authority_bytes_missing"}],"notShown":["authority_unverifiable"]`, true, store.NotShown + " false authority_bytes_missing"},
		"unverifiable, and the check is off": {`"approvers":"not_shown","checks":[{"id":"authority","reason":"No Name"}],"notShown":["authority_unverifiable"]`, true, store.NotShown + " false authority_unverifiable"},
		"a verifier of today":                {`"approvers":"not_shown","checks":[{"id":"state","reason":null}],"notShown":["accumulate_not_proven"]`, true, ""},
		"a verifier without the word":        {`"checks":[]`, true, ""},
		"too many":                           {`"approvers":{"a":"` + strings.Repeat("x", store.MostSaid) + `"}`, true, store.NotShown + " false approvers_too_large"},
		"another form":                       {`"approvers":[1]`, true, "error"},
		"null":                               {`"approvers":null`, true, "error"},
		"checks in another form":             {`"checks":{},"approvers":` + byWhom, true, "error"},
	} {
		is, err := approvers([]byte("{"+x.line+"}"), x.checked)
		got := ""
		if err != nil {
			got = "error"
		} else if is != nil {
			got = fmt.Sprintf("%s %v %s", is.Said, is.Checked, is.Reason)
		}
		if name == "names with spaces" {
			var a, b any
			if json.Unmarshal([]byte(strings.TrimSuffix(got, " true ")), &a) != nil || json.Unmarshal([]byte(strings.TrimSuffix(x.want, " true ")), &b) != nil || fmt.Sprint(a) != fmt.Sprint(b) || strings.Contains(got, `": `) {
				t.Errorf("%s: %s", name, got)
			}
			continue
		}
		if got != x.want {
			t.Errorf("%s: %.300s, want %.300s", name, got, x.want)
		}
	}
}

// deaf keeps nothing of approvers.
type deaf struct{ store.Store }

func (deaf) SetApprovers(context.Context, string, *store.Approvers) error {
	return errors.New("no room")
}

// The answer stands with the very file that was asked about, whoever asked. A newer file of the same evidence has its own or none, and nothing that goes wrong with the names
// holds the leg up.
func TestTheApproversStandWithTheirFile(t *testing.T) {
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	l := w.leg(cfdc, cfdcTime)
	x := w.worker(nil)
	st := judge(t, x, l)
	said := `"approvers":` + byWhom + `,"checks":[],"notShown":[]`
	verdict, about := "verified", l.TxHash
	v := verifier(func(file []byte) ([]byte, error) {
		reason := "null"
		if verdict != "verified" {
			reason = `"block_not_trusted"`
		}
		line := fmt.Sprintf(`{"verdict":%q,"reason":%s,"evidenceHash":%q,"actionKey":{"chainId":"84532","kernel":%q,"kind":1,"legIndex":%d,"txHash":%q},
			"outcome":{"status":%q,"reason":null,"leaf":%q,"authorization":%q,"transaction":%q,"block":{"hash":%q,"number":"%d","timestamp":"%d"}},
			"effects":{"declaration":null,"verdict":%q,"which":[],"why":null},"blocks":[{"role":"a","number":"1","hash":"0x1"}],%s}`,
			verdict, reason, st.Evidence, l.Kernel, l.Index, about, st.Status, st.Leaf, st.Authorization, st.Tx, st.BlockHash, st.Block, st.Time, st.Effect, said)
		file[0] = 'X' // these bytes are a stranger's now
		return []byte(line), nil
	})
	is := func(s store.Store, file, want string) {
		t.Helper()
		got := ""
		if a, err := s.Approvers(ctx, file); err == nil {
			got = fmt.Sprintf("%s %v %s", a.Said, a.Checked, a.Reason)
		} else if !errors.Is(err, store.ErrAbsent) {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s, want %s", got, want)
		}
	}
	if _, err := x.Gate(ctx, v, l); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")

	newer := []byte("the same evidence with more beside it")
	is(x.Store, evidence.Hash(newer), "")
	said = `"approvers":"not_shown","notShown":["authority_not_given"]`
	if _, err := x.Rests(ctx, v, append([]byte{}, newer...), l, st); err != nil {
		t.Fatal(err)
	}
	is(x.Store, evidence.Hash(newer), store.NotShown+" false authority_not_given")
	is(x.Store, st.File, byWhom+" true ")

	// Another answer about the same file: without a verdict the names are not checked. One about another leg changes nothing, and a verifier that knows no approvers takes them away.
	own, err := x.Store.File(ctx, st.File)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() error { _, err := x.Rests(ctx, v, append([]byte{}, own...), l, st); return err }
	verdict, said = "unverifiable", `"approvers":`+byWhom
	if err := ask(); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" false block_not_trusted")
	verdict = "verified"
	if _, err := x.Reread(ctx, v, l, own); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")
	own, _ = x.Store.File(ctx, st.File)
	about, said = "0x00", `"approvers":{"authorities":["another's"]}`
	if err := ask(); !errors.Is(err, ErrOther) {
		t.Fatal(err)
	}
	is(x.Store, st.File, byWhom+" true ")
	about, said = l.TxHash, `"approvers":"not_shown","notShown":[]`
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	is(x.Store, st.File, "")

	for name, words := range map[string]string{"another form": `"approvers":[1]`, "checks in another form": `"checks":{},"notShown":7,"approvers":` + byWhom, "no room": `"approvers":` + byWhom} {
		y := w.worker(nil)
		judge(t, y, l)
		if name == "no room" {
			y.Store = deaf{y.Store}
		}
		heard := ""
		y.Log = func(f string, a ...any) { heard += fmt.Sprintf(f, a...) + "\n" }
		said = words
		if _, err := y.Gate(ctx, v, l); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s, _ := y.Store.State(ctx, l.Key); s.Phase != store.Verified || !strings.Contains(heard, "is not kept") || strings.Contains(heard, "ALARM") {
			t.Fatalf("%s: %+v %s", name, s, heard)
		}
		is(y.Store, st.File, "")
	}
}
