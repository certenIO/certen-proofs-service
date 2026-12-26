package chaingate

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// C06-A6. Of three providers one lies and one is down: no read is answered, no order is concluded (a transaction may leave: its nonce is
// the lower of two answers and binds it to one run), /health names the dead one, and when both are back the order has run
// once. The near miss: with the third one down alone, the two that agree are enough.
func TestOneLiesAndOneIsDown(t *testing.T) {
	for name, nonce := range map[string]string{"nonce too high": "0x63", "nonce too low": "0x0"} {
		t.Run(name, func(t *testing.T) { oneLiesAndOneIsDown(t, nonce, false) })
	}
}

// The same, and /health has to say that the two that are left disagree. It did not at d41c89f: it called the liar "good", and the job's
// last error was "not mined within the wait".
func TestTheLieIsSaidWhileAnotherIsDown(t *testing.T) { oneLiesAndOneIsDown(t, "0x63", true) }

func oneLiesAndOneIsDown(t *testing.T, nonce string, said bool) {
	down := func(string, []json.RawMessage, json.RawMessage) string { return "down" }
	lies := func(m string, _ []json.RawMessage, _ json.RawMessage) string {
		return map[string]string{"eth_getTransactionCount": `"result":"` + nonce + `"`, "eth_getStorageAt": `"result":"` + slot(99).Hex() + `"`,
			"eth_getTransactionReceipt": noReceipt, "eth_getBalance": `"result":"0x1"`}[m]
	}
	n := startNode(t, "--block-time", "1", "--slots-in-an-epoch", "1")
	r := newRig(t, n, "relayer")
	liar, dead := startProxy(t, n, 2, nil), startProxy(t, n, 3, nil)
	r.rpcs(n.urls()[0], liar.url, dead.url)
	g, _ := r.open(func(w *worker) { w.chain.oddFor = time.Second })
	read := func() (string, string) {
		_, out := post(t, g.Handler(), "/rpc/31337", token("relayer"), fmt.Sprintf(`{"id":1,"method":"eth_getStorageAt","params":["%s","%s","latest"]}`, counter, slot(1)))
		if e, _ := out["error"].(map[string]interface{}); e != nil {
			return "", e["message"].(string)
		}
		return out["result"].(string), ""
	}

	dead.set(down)
	place(t, g, order("a", 1))
	finalWhileMining(t, n, g, "a")
	once(t, n, 1)
	if v, e := read(); v != slot(1).Hex() || e != "" {
		t.Fatalf("one down alone: %q %q", v, e)
	}

	liar.set(lies)
	place(t, g, order("b", 2))
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if v, e := read(); v != "" || !strings.Contains(e, "disagree") && !strings.Contains(e, "too few") {
			t.Fatalf("a read was answered: %q %q", v, e)
		}
	}
	if o := named(g, "b"); o.State != Queued && o.State != Sent || o.Success != nil || len(o.Tries) > 1 || n.times(2) > 1 {
		t.Fatalf("a decision on a lie: %+v", o)
	}
	untilHealth(t, g, "127.0.0.3", "down is named", func(h providerHealth) bool { return h.State == "failing" || h.State == "resting" })
	// Of two that differ nobody can say which one lies: the disagreement is what is reported, and the dead one by name.
	h := health(t, g)
	if providersOf(t, g)["127.0.0.3"].LastError == "" {
		t.Errorf("health does not name the dead one")
	}
	if said && !strings.Contains(h, "disagree") {
		t.Errorf("health does not say that two disagree")
	}
	if v := providersOf(t, g); said && (v["127.0.0.1"].Disagrees == "" || v["127.0.0.2"].Disagrees == "" || v["127.0.0.3"].Disagrees != "" || v["127.0.0.1"].State == "failing") {
		t.Errorf("health does not name the two, or blames the honest one: %+v", v)
	}
	t.Logf("health: %s", h)

	liar.set(nil)
	dead.set(nil)
	finalWhileMining(t, n, g, "b")
	once(t, n, 2)
	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		untilHealth(t, g, host, "they agree again", func(h providerHealth) bool { return h.Disagrees == "" })
	}
}
