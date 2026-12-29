package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/startcheck"
)

// The verifier in a container of its own, which has no network at all: Serve runs there, Remote in the worker. Between them is a unix socket in a folder
// that both containers have, and nothing else.

const (
	mostFile   = 64 << 20 // bytes of evidence in one question
	hashOf     = "X-Verifier-Hash"
	releasesOf = "X-Releases-Hash"
)

// Listen takes the socket. One that a killed process has left behind is taken over; one behind which somebody answers is not.
func Listen(socket string) (net.Listener, error) {
	if c, err := net.DialTimeout("unix", socket, time.Second); err == nil {
		c.Close()
		return nil, errors.New("another verifier answers on " + socket)
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", socket)
}

// Serve answers until ctx ends, one question at a time. It answers only a worker that has the same verifier and the same release list.
func Serve(ctx context.Context, l net.Listener, p Program, log func(string, ...any)) error {
	turn := make(chan struct{}, 1)
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			file, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mostFile))
			if err != nil {
				http.Error(w, "the evidence cannot be read", http.StatusBadRequest)
				return
			}
			select {
			case turn <- struct{}{}:
				defer func() { <-turn }()
			case <-r.Context().Done():
				return
			}
			list, err := os.ReadFile(p.Releases)
			if err == nil && (r.Header.Get(hashOf) != p.Hash || r.Header.Get(releasesOf) != evidence.Hash(list)) {
				http.Error(w, "this container has another verifier, or another release list, than the worker", http.StatusConflict)
				return
			}
			var line []byte
			if err == nil {
				line, err = p.Verify(r.Context(), file)
			}
			if err != nil {
				if r.Context().Err() == nil {
					log("no answer: %v", err)
				}
				code := http.StatusBadGateway
				if errors.Is(err, context.DeadlineExceeded) {
					code = http.StatusGatewayTimeout // the worker asks a second time after a crash, and not after this
				}
				http.Error(w, err.Error(), code)
				return
			}
			_, _ = w.Write(line)
		})}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Remote asks the verifier behind a socket.
type Remote struct {
	Socket         string
	Hash, Releases string // of the verifier's file and of the release list, as the worker has them
	Timeout        time.Duration
}

// Same is startcheck.Wrong when the container has another verifier, or another release list, than the worker. It gives an empty file, which no verifier takes; what matters is
// that the container looks at the two hashes first.
func (r Remote) Same(ctx context.Context) error {
	_, err := r.Verify(ctx, nil)
	if errors.Is(err, errOther) {
		return startcheck.Wrong("%v", err)
	}
	if errors.Is(err, errAnswered) {
		return nil
	}
	return err
}

// errOther: the container has not the worker's files. errAnswered: it has them, and gave no verdict.
var errOther, errAnswered = errors.New("the verifier's container is not the worker's"), errors.New("the verifier's container")

// Verify gives the program's answer, as Program does. While nobody listens there is none, and the leg waits.
func (r Remote) Verify(ctx context.Context, file []byte) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, r.Timeout)
	defer stop()
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://verifier/", bytes.NewReader(file))
	if err != nil {
		return nil, err
	}
	q.Header.Set(hashOf, r.Hash)
	q.Header.Set(releasesOf, r.Releases)
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", r.Socket)
	}}}
	a, err := c.Do(q)
	if err != nil {
		return nil, fmt.Errorf("the verifier's container gives no answer: %w", err)
	}
	defer a.Body.Close()
	line, err := io.ReadAll(io.LimitReader(a.Body, most+1))
	if err != nil {
		return nil, err
	}
	if a.StatusCode == http.StatusConflict {
		return nil, fmt.Errorf("%w: %.300s", errOther, line)
	}
	if a.StatusCode == http.StatusGatewayTimeout {
		return nil, fmt.Errorf("%w: %.300s: %w", errAnswered, line, context.DeadlineExceeded)
	}
	if a.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %.300s", errAnswered, line)
	}
	if len(line) > most {
		return nil, errors.New("the verifier's answer has no end")
	}
	return line, nil
}
