package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// IdentityProofs is identity.Service.
type IdentityProofs interface {
	Identities
	Ask(ctx context.Context, uid, identity, page string) (*identity.Challenge, error)
	Prove(ctx context.Context, uid, identity, publicKey, signature string) (*identity.Proof, error)
	Proven(ctx context.Context, uid string) ([]identity.Proof, error)
}

// IdentityHandlers let a signed-in user prove an identity:
//
//	GET  /api/v1/identities             the proven ones
//	POST /api/v1/identities/challenge   {identity, key_page}: the text to sign
//	POST /api/v1/identities/prove       {identity, public_key, signature}
type IdentityHandlers struct {
	proofs IdentityProofs // nil: not known here
	logger *log.Logger
}

func NewIdentityHandlers(proofs IdentityProofs, logger *log.Logger) *IdentityHandlers {
	return &IdentityHandlers{proofs, logger}
}

func (h *IdentityHandlers) Handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := PrincipalFrom(r.Context())
	if !ok || p.Type != PrincipalUser || p.UID == "" {
		h.refuse(w, http.StatusForbidden, "USER_ONLY", "Only a signed-in user has identities to prove")
		return
	}
	if h.proofs == nil {
		h.refuse(w, http.StatusServiceUnavailable, "IDENTITY_PROOFS_NOT_CONFIGURED", "This service cannot prove identities")
		return
	}
	var in struct {
		Identity  string `json:"identity"`
		KeyPage   string `json:"key_page"`
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	want, part := http.MethodPost, strings.TrimPrefix(r.URL.Path, "/api/v1/identities")
	if part == "" {
		want = http.MethodGet
	}
	if part != "" && part != "/challenge" && part != "/prove" {
		h.refuse(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
		return
	}
	if r.Method != want {
		h.refuse(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only "+want+" is allowed")
		return
	}
	if want == http.MethodPost {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			h.refuse(w, http.StatusBadRequest, "INVALID_REQUEST", "The body is not the JSON that this route takes")
			return
		}
	}
	var out any
	var err error
	switch part {
	case "":
		var list []identity.Proof
		list, err = h.proofs.Proven(r.Context(), p.UID)
		out = map[string]any{"identities": list}
	case "/challenge":
		out, err = h.proofs.Ask(r.Context(), p.UID, in.Identity, in.KeyPage)
	default:
		out, err = h.proofs.Prove(r.Context(), p.UID, in.Identity, in.PublicKey, in.Signature)
	}
	if err != nil {
		h.failed(w, err)
		return
	}
	h.write(w, http.StatusOK, out)
}

func (h *IdentityHandlers) failed(w http.ResponseWriter, err error) {
	for _, x := range []struct {
		err    error
		status int
		code   string // empty: the error's own text begins with it
	}{
		{identity.ErrIdentity, 400, ""}, {identity.ErrPage, 400, ""}, {identity.ErrNoQuestion, 409, ""}, {identity.ErrSignature, 403, ""}, {identity.ErrTooMany, 409, ""},
		{identity.ErrUnchecked, 503, ""}, {accumulate.ErrNoSuchPage, 403, "KEY_PAGE_NOT_FOUND"}, {accumulate.ErrNotAuthority, 403, "KEY_PAGE_NOT_AUTHORITY"},
		{accumulate.ErrKeyNotOnPage, 403, "KEY_NOT_ON_PAGE"},
	} {
		if !errors.Is(err, x.err) {
			continue
		}
		code, text := x.code, x.err.Error()
		if code == "" {
			code, text, _ = strings.Cut(text, ": ")
		}
		h.refuse(w, x.status, code, text)
		return
	}
	h.logger.Printf("Error with a user's identities: %v", err)
	h.refuse(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The identities cannot be read or written now")
}

func (h *IdentityHandlers) refuse(w http.ResponseWriter, status int, code, text string) {
	h.write(w, status, map[string]any{"error": map[string]string{"code": code, "message": text}})
}

func (h *IdentityHandlers) write(w http.ResponseWriter, status int, out any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(out); err != nil {
		h.logger.Printf("Error encoding response: %v", err)
	}
}
