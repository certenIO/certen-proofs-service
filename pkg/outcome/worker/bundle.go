package worker

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"slices"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// files are what stands beside a core: exactly those that this pass has judged with it. Nothing that an earlier pass found gets in, so a wrong answer
// of then cannot spoil what is right now.
type files struct {
	receipts       map[string]receipt // of every CONTROL of the kernel, by its transaction
	epochs         []string           // the CONTROLs that the core and the state name
	hops           []hop
	records, state []byte
	authority      []byte // who approved; nil when it could not be taken
}

type receipt struct {
	event *evidence.Inclusion
	raw   []byte
}

type hop struct {
	from, to uint64
	raw      []byte
}

// bundle is the zkev-file/1 of the leg: the core, its segments, and the additions in the order of ZKEV1.
func (p *pass) bundle(core []byte, way *path) ([]byte, error) {
	out := evidence.File{Core: core, Additions: []json.RawMessage{}, Segments: []string{}}
	receipts := []receipt{}
	for _, tx := range slices.Compact(slices.Sorted(slices.Values(p.files.epochs))) {
		receipts = append(receipts, p.files.receipts[tx])
	}
	slices.SortFunc(receipts, func(a, b receipt) int {
		return cmp.Or(cmp.Compare(a.event.Header, b.event.Header), cmp.Compare(a.event.Index, b.event.Index), cmp.Compare(a.event.LogIndex, b.event.LogIndex))
	})
	for _, r := range receipts {
		out.Additions = append(out.Additions, r.raw)
	}
	slices.SortFunc(p.files.hops, func(a, b hop) int { return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to)) })
	for _, h := range slices.CompactFunc(p.files.hops, func(a, b hop) bool { return bytes.Equal(a.raw, b.raw) }) {
		out.Additions = append(out.Additions, h.raw)
	}
	for _, raw := range [][]byte{p.files.records, p.files.state, p.files.authority} {
		if raw != nil {
			out.Additions = append(out.Additions, raw)
		}
	}
	if way != nil {
		for _, name := range slices.Sorted(maps.Keys(way.segments)) {
			out.Segments = append(out.Segments, evidence.Hex(way.segments[name]))
		}
	}
	return evidence.Bytes(&out)
}
