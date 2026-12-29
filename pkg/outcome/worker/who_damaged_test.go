package worker

import (
	"testing"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/simchain"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// A kept row that is damaged, or of another build, costs the file its approvers and nothing else.
func TestADamagedRowOfApproversDoesNotKeepTheLegFromItsEvidence(t *testing.T) {
	t.Parallel()
	w := start(t)
	w.s.Until(simchain.RunCfdc, true)
	w.s.Finish()
	x, l := w.worker(nil), w.leg(cfdc, cfdcTime)
	plain := judge(t, x, l)
	for name, row := range map[string]string{
		"cut":                    `{"accounts":[],"core":"CORE","format":"zkev-add/1"`,
		"another order":          `{"core":"CORE","accounts":[],"kind":"authority"}`,
		"a number":               `{"accounts":[1.5],"core":"CORE","kind":"authority"}`,
		"a name twice":           `{"accounts":[],"accounts":[],"core":"CORE","kind":"authority"}`,
		"another kind":           `{"accounts":[],"core":"CORE","format":"zkev-add/1","kind":"approval"}`, // no reader could take it out of the file again
		"no kind":                `{"accounts":[],"core":"CORE","format":"zkev-add/1"}`,
		"a kind that is no word": `{"accounts":[],"core":"CORE","format":"zkev-add/1","kind":5}`,
		"no object":              `[{"core":"CORE"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			x, l := captured(t, w, row)
			later(x, 7*time.Hour)
			s, err := x.Judge(ctx, l)
			if err != nil || s.Phase != store.Built {
				t.Fatalf("the payment gets no evidence: %q %v", s.Phase, err)
			}
			if s.File != plain.File || s.Evidence != plain.Evidence {
				t.Error("not the file of a leg of which nobody knows who approved it")
			}
		})
	}
	x, l = captured(t, w, anApproval)
	s := judge(t, x, l)
	if file, _ := x.Store.File(ctx, s.File); !names(file) {
		t.Error("a good row is not in the file")
	}
}
