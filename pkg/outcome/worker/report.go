package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Beat says that something which works beside the chains' rounds has done a round. From the first time on, the report grows old when it hangs.
func (w *Worker) Beat(name string) { w.beats.Store(name, w.now()) }

// Beats are when each of them last did a round, and when each chain's last one ended.
func (w *Worker) Beats() map[string]time.Time {
	out := map[string]time.Time{}
	w.beats.Range(func(k, t any) bool {
		name, ok := k.(string)
		if c, is := k.(*Chain); is {
			if name, ok = "legs of no chain", true; c != nil { // see rounds
				name = fmt.Sprint("chain ", c.ID)
			}
		}
		if ok {
			out[name] = t.(time.Time)
		}
		return true
	})
	return out
}

// Report says what a person must look at, in the form of the watch: {"at": unix seconds, "alarms": {name: [level, text, first step]}}. Its time is the
// end of the chain's round that ended longest ago, so that the report of a worker of which one chain hangs grows old too. servedElsewhere are the
// legs that another writer serves, by its name; without a feed, and until the feed has read the store, it is not there.
func (w *Worker) Report(ctx context.Context) ([]byte, error) {
	at := w.now()
	w.beats.Range(func(_, t any) bool {
		if t := t.(time.Time); t.Before(at) {
			at = t
		}
		return true
	})
	list, err := w.Store.Alarms(ctx)
	if err != nil {
		return nil, err
	}
	alarms, now, over := map[string][3]string{}, w.now(), map[any]bool{}
	w.details.Range(func(k, _ any) bool { over[k] = true; return true })
	for _, a := range list {
		name, _, _ := strings.Cut(a.Kind, ":")
		level := "urgent"
		if patience[name] >= 24*time.Hour && name != stillHeld { // what a stranger can cause
			level = "warn"
		}
		if name == finalityOverdue && !strings.HasSuffix(a.Kind, twice) || name == notPinned || name == entryVoid { // there are days until a leg lacks it, and then it is overdue
			level = "warn"
		}
		text := a.Subject + ": " + a.Kind + ", since " + a.Since.UTC().Format("2006-01-02 15:04") + " UTC"
		if name == outcomeLate {
			text += fmt.Sprintf(" (%d minutes)", now.Sub(a.Since)/time.Minute)
		}
		key := [2]string{a.Subject, a.Kind}
		if x, ok := w.details.Load(key); ok {
			text += ": " + x.(string)
		}
		delete(over, key)
		alarms[a.Subject+": "+name] = [3]string{level, text,
			"docker logs of the outcome worker, the lines with this name"}
	}
	for k := range over { // it has ended, or nobody was called yet: then the next look says it again
		w.details.Delete(k)
	}
	var others *[]store.Elsewhere
	if w.Others != nil {
		if x := w.Others(); x != nil {
			others = &x
		}
	}
	return json.Marshal(struct {
		At     int64                `json:"at"`
		Alarms map[string][3]string `json:"alarms"`
		Others *[]store.Elsewhere   `json:"servedElsewhere,omitempty"`
		One    string               `json:"oneOperatorNetwork,omitempty"`
	}{at.Unix(), alarms, others, w.OneOperatorNetwork})
}
