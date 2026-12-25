// Package serve gives the evidence of the outcome worker to CERTEN's gateway, in the form in which the Midnight writer gives its own:
//
//	GET /v1/evidence/{sha256 of the core}/files   {"core": "..", "file": "..", "finalityLevel": 3, "approvers": .., "approversChecked": .., "approversReason": ".."}
//	GET /v1/evidence/{sha256 of the file}         the bytes
//
// Only files that the separate verifier has accepted are given, by either question; the store holds others too, that nobody has judged or that were refused. When
// finality has replaced a file, it is not there any more: ask for the files again.
//
// The file is the newest one. finalityLevel is the level (1, 2 or 3) that the separate verifier gave to every block it rests on, by proofs in that file; 1: the file
// proves no finality.
//
// The last three say who approved the payment, as the separate verifier found it in that very file: approvers is its object with the names, or "not_shown";
// approversChecked is true only when it called the file verified; approversReason is why the names are not shown, or not checked. None of the three is there when the
// verifier said nothing of approvers. What it said of another file with the same core is never given for this one.
//
// It reads only, and it names no payment: who may see what is decided by the gateway. It belongs on an inner network. 404 is said only when the store has
// answered; anything else is 503, so that a fault never reads as "there is none".
package serve

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Source is the part of a store that is read. Hashes have 0x.
type Source interface {
	Whole(ctx context.Context, core string) (file string, err error)
	Accepted(ctx context.Context, file string) ([]byte, error)
	Finality(ctx context.Context, core string) (store.Finality, error)
	Approvers(ctx context.Context, file string) (store.Approvers, error)
}

const slow = 10 * time.Second

func isHash(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

// Handler answers the two questions.
func Handler(s Source, log func(string, ...any)) http.Handler {
	answer := func(w http.ResponseWriter, r *http.Request, get func(ctx context.Context, hash string) ([]byte, string, error)) {
		hash := r.PathValue("hash")
		if !isHash(hash) {
			http.Error(w, "no such evidence", http.StatusNotFound)
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), slow)
		defer stop()
		raw, kind, err := get(ctx, "0x"+hash)
		switch {
		case errors.Is(err, store.ErrAbsent):
			http.Error(w, "no such evidence", http.StatusNotFound)
		case err != nil:
			log("evidence %s cannot be given: %v", hash, err)
			http.Error(w, "not now", http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", kind)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(raw) // the caller checks the hash
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/evidence/{hash}/files", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, func(ctx context.Context, core string) ([]byte, string, error) {
			file, err := s.Whole(ctx, core)
			if err != nil {
				return nil, "", err
			}
			level := uint8(1)
			if f, err := s.Finality(ctx, core); err == nil && f.File == file { // else the file rose between the two questions
				level = f.Level
			} else if err != nil && !errors.Is(err, store.ErrAbsent) {
				return nil, "", err
			}
			var names *store.Approvers
			if a, err := s.Approvers(ctx, file); err == nil {
				names = &a
			} else if !errors.Is(err, store.ErrAbsent) {
				return nil, "", err
			}
			raw, err := json.Marshal(struct {
				Core  string `json:"core"`
				File  string `json:"file"`
				Level uint8  `json:"finalityLevel"`
				*store.Approvers
			}{core[2:], file[2:], level, names})
			return raw, "application/json", err
		})
	})
	mux.HandleFunc("GET /v1/evidence/{hash}", func(w http.ResponseWriter, r *http.Request) {
		answer(w, r, func(ctx context.Context, hash string) ([]byte, string, error) {
			raw, err := s.Accepted(ctx, hash)
			if err == nil && evidence.Hash(raw) != hash {
				err = errors.New("the bytes in the store have another hash")
			}
			return raw, "application/octet-stream", err
		})
	})
	return mux
}

// Start listens on the address and serves until the returned function is called. An address that cannot be used is an error now, not later.
func Start(address string, s Source, log func(string, ...any)) (stop func(), err error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: Handler(s, log), ReadHeaderTimeout: slow, ReadTimeout: slow, WriteTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			log("ALARM the evidence is not served any more: %v", err)
		}
	}()
	log("evidence is served on %s", l.Addr())
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), slow)
		defer cancel()
		_ = server.Shutdown(ctx)
		_ = server.Close()
		<-ended
	}, nil
}
