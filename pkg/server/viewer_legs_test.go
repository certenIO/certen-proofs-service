package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// A signed-in user who has proven nothing reads no kernel payment, not even by its hash. (This file compiles on the code before pkg/identity.)
func TestAUserWithoutAProvenIdentityReadsNoKernelLegs(t *testing.T) {
	p := lifecycle.Payment{TxHash: hash64(), Principal: "acc://alice.acme/kernel", Legs: []lifecycle.Leg{{ChainID: "84532", Phase: "seen"}}}
	h := NewTransactionCenterHandlers(nil, "", quietLog()).WithKernelPayments(&payments{list: []lifecycle.Payment{p}})
	for name, c := range map[string]struct {
		who  Principal
		want int
	}{
		"a user": {Principal{Type: PrincipalUser, UID: "uid1"}, 404}, "a user id that reads like the identity": {Principal{Type: PrincipalUser, UID: "alice.acme"}, 404},
		"a service": {Principal{Type: PrincipalService}, 200},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/intents/"+p.IntentID()+"/legs", nil)
		w := httptest.NewRecorder()
		h.HandleIntentRouting(w, r.WithContext(WithPrincipal(r.Context(), c.who)))
		if w.Code != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}
