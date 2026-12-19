package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/rules"
	"github.com/certen/proofs-service/pkg/outcome/store"
)

// Pass looks once at every chain's light clients and at every leg without finished evidence. One that fails keeps no other one waiting.
func (w *Worker) Pass(ctx context.Context) error {
	for _, c := range w.Chains {
		if err := w.follow(ctx, c); err != nil && ctx.Err() == nil {
			w.Log("chain %d: the light clients: %v", c.ID, err)
		}
	}
	legs, err := w.Store.Legs(ctx)
	if err != nil {
		return err
	}
	for _, l := range legs {
		was, err := w.Store.State(ctx, l.Key)
		if err != nil {
			return err
		}
		is, err := w.Judge(ctx, l)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			w.Log("leg %s on chain %d: %v", l.TxHash, l.ChainID, err)
		case is != was:
			w.Log("leg %s on chain %d: %s %s %s %s %s", l.TxHash, l.ChainID, is.Phase, is.Status, is.Reason, is.Hold, is.Detail)
			if is.Hold != was.Hold {
				w.alarm(l, is)
			}
		}
	}
	return ctx.Err()
}

// alarm calls an operator for a hold that does not end by itself, or that breaks what the rules rest on.
func (w *Worker) alarm(l store.Leg, s store.State) {
	switch name, _, _ := strings.Cut(s.Hold, ":"); name {
	case "epoch_too_short", "foreign_leaf", "block_time_invalid", "chain_reset", "evidence_refused", "verifier_crashed":
		w.Log("ALARM leg %s on chain %d is held: %s: %s", l.TxHash, l.ChainID, s.Hold, s.Detail)
	}
}

// follow reads every light client up to the newest final block, so that the hops behind wrapped steps are kept while nodes still have them.
func (w *Worker) follow(ctx context.Context, c *Chain) error {
	if err := c.CheckPin(ctx); err != nil {
		return err
	}
	final, err := c.Final(ctx)
	if err != nil {
		return err
	}
	seen := []string{}
	for _, r := range w.Releases {
		for _, row := range r.On(c.ID) {
			if slices.Contains(seen, row.LightClient) {
				continue
			}
			seen = append(seen, row.LightClient)
			if _, err := w.lights(ctx, c, row, final, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// Run goes on until ctx ends. It may be stopped at any point: what a pass has not written, the next one finds again.
func (w *Worker) Run(ctx context.Context, every time.Duration) error {
	for {
		if err := w.Pass(ctx); err != nil && ctx.Err() == nil {
			w.Log("the pass ended early: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

// Bundle puts a core and all the files it needs into one zkev-file/1.
func Bundle(ctx context.Context, s store.Store, core string) ([]byte, error) {
	raw, err := s.File(ctx, core)
	if err != nil {
		return nil, err
	}
	var c evidence.Core
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	out := evidence.File{Core: raw, Additions: []json.RawMessage{}, Segments: []string{}}
	chainID, err := strconv.ParseUint(c.Leg.ChainID, 10, 64)
	if err != nil {
		return nil, err
	}

	states, records := [][]byte{}, [][]byte{}
	epochs := slices.Clone(c.Outcome.Epochs)
	additions, err := s.Additions(ctx, core)
	if err != nil {
		return nil, err
	}
	for _, a := range additions {
		if a.Kind == "records" {
			records = append(records, a.Bytes)
			continue
		}
		var x evidence.State
		if err := json.Unmarshal(a.Bytes, &x); err != nil {
			return nil, err
		}
		states, epochs = append(states, a.Bytes), append(epochs, x.Later.Epochs...)
	}
	byBlock := func(a, b []byte) int {
		var x, y evidence.Records
		_, _ = json.Unmarshal(a, &x), json.Unmarshal(b, &y) // our own bytes
		return bytes.Compare([]byte(x.Block), []byte(y.Block))
	}
	slices.SortFunc(states, byBlock)
	slices.SortFunc(records, byBlock)

	type file struct {
		header string
		a, b   uint64
		raw    []byte
	}
	var controls, hops []file
	seen := map[string]bool{}
	for _, e := range epochs {
		if seen[e.TxHash] {
			continue
		}
		seen[e.TxHash] = true
		raw, err := s.Control(ctx, chainID, c.Leg.Kernel, e.TxHash)
		if err != nil {
			return nil, err
		}
		var x evidence.Control
		if err := json.Unmarshal(raw, &x); err != nil {
			return nil, err
		}
		controls = append(controls, file{x.Event.Header, uint64(x.Event.Index), uint64(x.Event.LogIndex), raw})
	}
	if c.Authorization.Steps != nil {
		way := path{steps: *c.Authorization.Steps, segments: map[string][]byte{}}
		for _, l := range append([]rules.StepList{way.steps.Updates}, way.steps.Backfills...) {
			for _, name := range l.Segments {
				segment, err := s.File(ctx, name)
				if err != nil {
					return nil, err
				}
				way.segments[name] = segment
			}
		}
		for _, name := range sortedKeys(way.segments) {
			out.Segments = append(out.Segments, evidence.Hex(way.segments[name]))
		}
		if err := way.each(func(x rules.Step) error {
			if x.Kind != "wrapped" {
				return nil
			}
			from, err1 := strconv.ParseUint(x.From, 10, 64)
			to, err2 := strconv.ParseUint(x.To, 10, 64)
			raw, err := s.Hop(ctx, chainID, *c.Authorization.LightClient, from, to)
			hops = append(hops, file{a: from, b: to, raw: raw})
			return errors.Join(err1, err2, err)
		}); err != nil {
			return nil, err
		}
	}
	for _, list := range [][]file{controls, hops} {
		slices.SortFunc(list, func(x, y file) int {
			if c := bytes.Compare([]byte(x.header), []byte(y.header)); c != 0 {
				return c
			}
			if x.a != y.a {
				return int(int64(x.a) - int64(y.a))
			}
			return int(int64(x.b) - int64(y.b))
		})
		for _, f := range list {
			out.Additions = append(out.Additions, f.raw)
		}
	}
	for _, list := range [][][]byte{records, states} {
		for _, raw := range list {
			out.Additions = append(out.Additions, raw)
		}
	}
	return evidence.Bytes(&out)
}

func sortedKeys(m map[string][]byte) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
