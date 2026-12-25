// Package finality makes the finality additions of finished legs (ZKEV1.md 9.1) without any validator: it watches Ethereum Sepolia for what can only be seen
// for a while, builds for each block that a leg's evidence rests on the proofs of level 2 and 3 with the finality library of lift/, puts them beside the
// unchanged core, and keeps the new file when the separate verifier confirms it.
package finality

import (
	_ "embed"
	"errors"
	"os"
	"time"

	lift "github.com/certen/proofs-service/lift/pkg/finality"
)

//go:embed finality-pins.json
var pins []byte

// pinsHash is that of the pins in the published verifier. The library's own pins know only the sync committee of period 1378, and a proof may lead over 64
// periods: they end at 1442. These know those up to 1445, each derived from the one before,
// and the implementations of Base's dispute games of 2026-11-04 and 2026-12-05 (T-145).
const pinsHash = "c490f4703a65ada98b694ce42281ba374ac3bbed9207ea78e6539ea9cc8dc10f"

// Pins gives the pins of a file, or those of this program when it is "".
func Pins(file string) (*lift.Pins, error) {
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		return lift.ParsePinsOverride(raw)
	}
	p, err := lift.ParsePinsOverride(pins)
	if err != nil {
		return nil, err
	}
	if sum, _ := p.Identity(); sum != pinsHash {
		return nil, errors.New("the pins in this program are not those of the published verifier")
	}
	return p, nil
}

// End is when the pins end: from then on no light client proof leads from the newest pinned sync committee to the head of Ethereum Sepolia, and so no new proof
// of finality is made for any chain that rests on it (head.from, tooOld). A new committee has to be pinned before.
func End(p *lift.Pins) (time.Time, error) {
	eth, err := p.Sepolia()
	if err != nil {
		return time.Time{}, err
	}
	const slots, seconds = 32, 12 // of an epoch, of a slot
	last := eth.Anchors[len(eth.Anchors)-1].Period + uint64(eth.MaxLinks)
	return time.Unix(int64(eth.GenesisTime+(last+1)*eth.EpochsPerPeriod*slots*seconds), 0), nil
}
