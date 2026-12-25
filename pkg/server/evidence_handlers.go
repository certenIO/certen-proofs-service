package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// errNoEvidence: the outcome worker has no such file.
var errNoEvidence = errors.New("no such evidence")

// mostEvidence is the largest file that is passed on.
const mostEvidence = 64 << 20

// EvidenceFrom reads a file by its bare SHA-256 from the inner address of the outcome worker (package serve of the worker, evidenceListen).
func EvidenceFrom(address string) (func(ctx context.Context, sha string) ([]byte, error), error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("OUTCOME_EVIDENCE_URL must be an http address without a login")
	}
	client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, sha string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(address, "/")+"/v1/evidence/"+sha, nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		switch res.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound:
			return nil, errNoEvidence
		default:
			return nil, fmt.Errorf("the outcome worker answered %d", res.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, mostEvidence+1))
		if err == nil && len(raw) > mostEvidence {
			err = errors.New("the file is too large")
		}
		return raw, err
	}, nil
}

// Level says which file about an outcome has the highest finality, and how high it is: 1 is included, 2 and 3 are those of the chain's finality rules.
type Level struct {
	File  string `json:"file"` // its bare hash
	Level uint8  `json:"finalityLevel"`
}

// LevelsFrom asks the same address as from (EvidenceFrom) for the newest file about a core, whose bare hash is given.
func LevelsFrom(from func(ctx context.Context, path string) ([]byte, error)) func(ctx context.Context, core string) (Level, error) {
	return func(ctx context.Context, core string) (l Level, err error) {
		raw, err := from(ctx, core+"/files")
		if err == nil {
			err = json.Unmarshal(raw, &l)
		}
		if err == nil && (!bareTx.MatchString(l.File) || l.Level < 1 || l.Level > 3) {
			err = errors.New("the outcome worker names no file, or no level")
		}
		return l, err
	}
}

// EvidenceHandlers give the evidence file of a leg: GET /api/v1/kernel/evidence/{transaction hash}/{leg index}. With it anybody checks the outcome
// offline (`certen-verify FILE`, of @certen.io/proof-verify). That file is the leg's own and never changes. The same path with /newest behind it gives the file about the
// same outcome that has the highest finality until now, and with /level what level that one has.
type EvidenceHandlers struct {
	payments *Viewer // nil: not known here
	file     func(ctx context.Context, sha string) ([]byte, error)
	level    func(ctx context.Context, core string) (Level, error) // nil: not known here
	logger   *log.Logger
}

// WithLevels takes the source of the finality levels.
func (h *EvidenceHandlers) WithLevels(level func(ctx context.Context, core string) (Level, error)) *EvidenceHandlers {
	h.level = level
	return h
}

// NewEvidenceHandlers takes the source of the payments, and of the files. Without one of them the route refuses by name.
func NewEvidenceHandlers(p KernelPayments, file func(ctx context.Context, sha string) ([]byte, error), logger *log.Logger) *EvidenceHandlers {
	return &EvidenceHandlers{payments: viewer(p), file: file, logger: logger}
}

var bareTx = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (h *EvidenceHandlers) Handle(w http.ResponseWriter, r *http.Request) {
	refuse := (&IdentityHandlers{logger: h.logger}).refuse
	if r.Method != http.MethodGet {
		refuse(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET is allowed")
		return
	}
	tx, index, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/kernel/evidence/"), "/")
	index, which, more := strings.Cut(index, "/")
	n, err := strconv.Atoi(index)
	if tx = strings.TrimPrefix(strings.ToLower(tx), lifecycle.IntentIDPrefix); err != nil || n < 0 || !bareTx.MatchString(tx) || more && which != "newest" && which != "level" {
		refuse(w, http.StatusBadRequest, "INVALID_PATH", "The path is a transaction hash and the index of a leg, and may end in /newest or /level")
		return
	}
	if h.payments == nil || h.file == nil || more && h.level == nil {
		refuse(w, http.StatusServiceUnavailable, "KERNEL_EVIDENCE_NOT_CONFIGURED", "This service cannot give evidence files")
		return
	}
	p, err := h.payments.Payment(r.Context(), tx)
	switch {
	case err != nil:
		h.logger.Printf("Error reading a kernel payment: %v", err)
		refuse(w, http.StatusServiceUnavailable, kernelUnavailable, kernelUnavailableText)
		return
	case p == nil || n >= len(p.Legs):
		refuse(w, http.StatusNotFound, "INTENT_NOT_FOUND", "You have no kernel payment with this transaction and leg")
		return
	case !p.Legs[n].Proven():
		refuse(w, http.StatusConflict, "KERNEL_LEG_NOT_PROVEN", "The outcome of this leg is not proven, so there is no evidence of it")
		return
	}
	sha := strings.TrimPrefix(p.Legs[n].FileSHA256, "0x")
	if more {
		var is Level
		if is, err = h.level(r.Context(), strings.TrimPrefix(p.Legs[n].CoreSHA256, "0x")); err != nil {
			h.logger.Printf("Error reading the finality level of leg %d of %s: %v", n, tx, err)
			refuse(w, http.StatusServiceUnavailable, "KERNEL_EVIDENCE_UNAVAILABLE", "The outcome of this leg is proven, and its evidence cannot be read now")
			return
		}
		if which == "level" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "private, no-store")
			_ = json.NewEncoder(w).Encode(struct {
				Level uint8  `json:"finality_level"`
				File  string `json:"file_sha256"`
			}{is.Level, "0x" + is.File})
			return
		}
		sha = is.File
	}
	raw, err := h.file(r.Context(), sha)
	if sum := sha256.Sum256(raw); err == nil && hex.EncodeToString(sum[:]) != sha {
		err = errors.New("the file that was given has another hash")
	}
	if err != nil {
		// Also when the worker has no such file: a proven leg has one, so this is a fault and not "there is none".
		h.logger.Printf("Error reading the evidence %s: %v", sha, err)
		refuse(w, http.StatusServiceUnavailable, "KERNEL_EVIDENCE_UNAVAILABLE", "The outcome of this leg is proven, and its evidence cannot be read now")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="certen-evidence-%s-leg%d.json"`, tx[:16], n))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}
