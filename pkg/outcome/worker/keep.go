package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
	"github.com/certen/proofs-service/pkg/outcome/release"
)

// ErrCore: the chain does not give the outcome of the core that is to stay, so nothing that the chain has now can stand beside it.
var ErrCore = errors.New("the core that is to stay does not fit the chain")

// stays is a core that is kept while what stands beside it is made anew. The core rests on the deciding block and on blocks before it only, so it is as good as before
// while the chain has that block; the state and the records beside it are of a later block, which may be replaced. What two judgements of one outcome may say in
// different words (the release, the header steps) is taken from the core. The separate verifier judges the file as any other.
type stays struct {
	raw      []byte
	core     evidence.Core
	segments map[string][]byte
}

func keeps(file []byte) (*stays, error) {
	var f evidence.File
	if err := json.Unmarshal(file, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCore, err)
	}
	s := stays{raw: f.Core, segments: map[string][]byte{}}
	if err := json.Unmarshal(f.Core, &s.core); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCore, err)
	}
	for _, x := range f.Segments {
		raw := common.FromHex(x)
		s.segments[evidence.Hash(raw)] = raw
	}
	return &s, nil
}

// release is the one that the core names.
func (s *stays) release(list release.List) (release.Release, error) {
	i := slices.IndexFunc(list, func(r release.Release) bool { return r.ID == s.core.Release.ID && r.SHA256 == s.core.Release.SHA256 })
	if i < 0 {
		return release.Release{}, fmt.Errorf("%w: it names the release %q, which is not in the list", ErrCore, s.core.Release.ID)
	}
	return list[i], nil
}

// instead gives the bytes of the core in the place of those that were made now, and puts its header steps into the path.
func (s *stays) instead(now *evidence.Core, way *path) ([]byte, error) {
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	was := &s.core
	if a, b := was.Outcome, now.Outcome; was.Leg != now.Leg || a.Status != b.Status || a.Block != b.Block || text(a.Reason) != text(b.Reason) {
		return nil, fmt.Errorf("%w: it says %s %s, and the chain says %s %s now, or by another block", ErrCore, a.Status, text(a.Reason), b.Status, text(b.Reason))
	}
	if a, b := was.Authorization, now.Authorization; a.Status != b.Status || text(a.Adapter) != text(b.Adapter) || (a.Steps == nil) != (way == nil) {
		return nil, fmt.Errorf("%w: it says %s by the verifier %q, and the chain says %s by %q", ErrCore, a.Status, text(a.Adapter), b.Status, text(b.Adapter))
	}
	if way == nil {
		return s.raw, nil
	}
	way.steps, way.segments = *was.Authorization.Steps, s.segments
	if err := way.wraps(); err != nil {
		return nil, fmt.Errorf("%w: its header steps: %v", ErrCore, err)
	}
	return s.raw, nil
}
