package worker

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Beat says that something which works beside the chains' rounds has done a round. From the first time on, the report grows old when it hangs.
func (w *Worker) Beat(name string) { w.beats.Store(name, w.now()) }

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
	alarms := map[string][3]string{}
	for _, a := range list {
		name, _, _ := strings.Cut(a.Kind, ":")
		level := "urgent"
		if patience[name] >= 24*time.Hour && name != stillHeld { // what a stranger can cause
			level = "warn"
		}
		if name == finalityOverdue && !strings.HasSuffix(a.Kind, twice) || name == notPinned { // there are days until a leg lacks it, and then it is overdue
			level = "warn"
		}
		alarms[a.Subject+": "+name] = [3]string{level, a.Subject + ": " + a.Kind + ", since " + a.Since.UTC().Format("2006-01-02 15:04") + " UTC",
			"docker logs of the outcome worker, the lines with this name"}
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
