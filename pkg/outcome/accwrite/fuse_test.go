package accwrite

import (
	"context"
	"errors"
	"io/fs"
	"sync"

	"github.com/certen/proofs-service/pkg/outcome/store"
)

var errDead = errors.New("no answer")

func fileMode(m uint32) fs.FileMode { return fs.FileMode(m) }

// fuse ends a process at its nth step: before the step is done, or after it, when its answer is lost.
type fuse struct {
	mu    sync.Mutex
	left  int
	after bool
	dead  bool
}

// burn says whether the process is dead when this step begins.
func (f *fuse) burn() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dead {
		return errDead
	}
	if f.left--; f.left == 0 {
		f.dead = true
		return errDead
	}
	return nil
}

func (f *fuse) step(do func() error) error {
	f.mu.Lock()
	last := f.left == 1 && !f.dead && f.after
	f.mu.Unlock()
	if last {
		_ = do()
		return f.burn()
	}
	if err := f.burn(); err != nil {
		return err
	}
	return do()
}

// fused is a store that a dying process uses.
type fused struct {
	store.Store
	f *fuse
}

func (s *fused) Unwritten(c context.Context) (out []store.Leg, err error) {
	err = s.f.step(func() (err error) { out, err = s.Store.Unwritten(c); return err })
	return out, err
}

func (s *fused) WriteBacks(c context.Context, state string) (out []store.WriteBack, err error) {
	err = s.f.step(func() (err error) { out, err = s.Store.WriteBacks(c, state); return err })
	return out, err
}

func (s *fused) SetState(c context.Context, k store.Key, x store.State, p ...[]byte) error {
	return s.f.step(func() error { return s.Store.SetState(c, k, x, p...) })
}

func (s *fused) Claim(c context.Context, b store.WriteBack, x store.State, p ...[]byte) error {
	return s.f.step(func() error { return s.Store.Claim(c, b, x, p...) })
}

func (s *fused) GiveUp(c context.Context, id int64, at uint64, x store.State, p ...[]byte) error {
	return s.f.step(func() error { return s.Store.GiveUp(c, id, at, x, p...) })
}

func (s *fused) Land(c context.Context, b store.WriteBack, x store.State, p ...[]byte) error {
	return s.f.step(func() error { return s.Store.Land(c, b, x, p...) })
}
