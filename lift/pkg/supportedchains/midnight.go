// Copyright 2026 Certen Protocol

package supportedchains

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// =============================================================================
// Midnight networks
// =============================================================================
//
// Midnight is not an EVM chain: it has no EVM chain id, no gas, no anchor contract and no RPC providers in the sense the
// EVM catalogue configures. Its networks are catalogued here, in the same package and under the same two levels
// (catalogue and enabled set), but in their own list, so that no EVM table, boot check or loop over All ever meets one.
// A Midnight member settles through the Midnight lane (pkg/midnightlane), never through the EVM batch path.
//
// The chain ids are CERTEN's own (checked free on chainlist.org on 2026-12-03): 6436 is "MIDN" on a phone keypad.

// Family of every Midnight network.
const FamilyMidnight = "midnight"

// MidnightChain is one catalogued Midnight network.
type MidnightChain struct {
	ID int64
	// Name is the canonical slug ("midnight-preprod").
	Name string
	// NetworkID is Midnight's own network id: what its addresses' Bech32m prefixes and its SDK name the network
	// ("mainnet", "preview", "preprod", "undeployed").
	NetworkID   string
	DisplayName string
	Testnet     bool
	// NativeSymbol and NativeDecimals are the unshielded native token (NIGHT, 6 decimals: 1 NIGHT = 10^6 STAR).
	NativeSymbol   string
	NativeDecimals uint8
	ExplorerURL    string
	// GenesisHash is the block 0 hash this build settles on ("" for a network not pinned, such as a local one, which
	// is new every time it starts). CERTEN_CHAIN_GENESIS_<id> overrides it, as for EVM chains.
	GenesisHash string
}

// Midnight is the catalogue of Midnight networks.
var Midnight = []MidnightChain{
	{ID: 6436000, Name: "midnight-mainnet", NetworkID: "mainnet", DisplayName: "Midnight", NativeSymbol: "NIGHT", NativeDecimals: 6},
	{ID: 6436001, Name: "midnight-preview", NetworkID: "preview", DisplayName: "Midnight Preview", Testnet: true, NativeSymbol: "NIGHT", NativeDecimals: 6},
	{ID: 6436002, Name: "midnight-preprod", NetworkID: "preprod", DisplayName: "Midnight Preprod", Testnet: true, NativeSymbol: "NIGHT", NativeDecimals: 6},
	{ID: 6436099, Name: "midnight-local", NetworkID: "undeployed", DisplayName: "Midnight (local)", Testnet: true, NativeSymbol: "NIGHT", NativeDecimals: 6},
}

// LookupMidnight returns the Midnight network with that id.
func LookupMidnight(id int64) (MidnightChain, bool) {
	for _, c := range Midnight {
		if c.ID == id {
			return c, true
		}
	}
	return MidnightChain{}, false
}

// IsMidnight reports whether the id is a catalogued Midnight network.
func IsMidnight(id int64) bool {
	_, ok := LookupMidnight(id)
	return ok
}

// MidnightIDs are the catalogued Midnight networks' ids, ascending.
func MidnightIDs() []int64 {
	out := make([]int64, 0, len(Midnight))
	for _, c := range Midnight {
		out = append(out, c.ID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PinnedGenesis is the genesis this build settles on for the network, and whether it is pinned at all.
func (c MidnightChain) PinnedGenesis() (string, bool, error) {
	if raw, set := os.LookupEnv(GenesisEnvFor(c.ID)); set {
		h, err := parseGenesisHash(raw)
		if err != nil {
			return "", false, fmt.Errorf("%s: %w", GenesisEnvFor(c.ID), err)
		}
		return h, true, nil
	}
	if c.GenesisHash == "" {
		return "", false, nil
	}
	h, err := parseGenesisHash(c.GenesisHash)
	return h, err == nil, err
}

// MidnightEnabledEnv names the Midnight networks CERTEN settles on now, by chain id ("6436002"). Unlike EnabledEnv it is
// optional: unset or empty enables none, and a validator then refuses every Midnight leg by name. Every validator must
// carry the same value, for the same reason as EnabledEnv. Each named network needs its Midnight configuration
// (indexer, node, submitter, validator roster), refused at boot by name when missing.
const MidnightEnabledEnv = "CERTEN_MIDNIGHT_CHAINS"

// ParseMidnightEnabled reads a MidnightEnabledEnv value, ascending. Empty enables none; an entry that is not a
// catalogued Midnight network, or is repeated, is refused by name.
func ParseMidnightEnabled(raw string) ([]int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	seen := map[int64]bool{}
	var out []int64
	for _, part := range strings.Split(raw, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a chain id", MidnightEnabledEnv, part)
		}
		if !IsMidnight(id) {
			return nil, fmt.Errorf("%s names chain %d, which is not a Midnight network this build knows (%v)",
				MidnightEnabledEnv, id, MidnightIDs())
		}
		if seen[id] {
			return nil, fmt.Errorf("%s names chain %d twice", MidnightEnabledEnv, id)
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// MidnightEnabledFromEnv reads MidnightEnabledEnv.
func MidnightEnabledFromEnv() ([]int64, error) {
	return ParseMidnightEnabled(os.Getenv(MidnightEnabledEnv))
}

// IsMidnightEnabled reports whether the network is catalogued and named in MidnightEnabledEnv. An unreadable value
// enables nothing (and the validator does not start with one).
func IsMidnightEnabled(id int64) bool {
	ids, err := MidnightEnabledFromEnv()
	if err != nil {
		return false
	}
	for _, e := range ids {
		if e == id {
			return true
		}
	}
	return false
}
