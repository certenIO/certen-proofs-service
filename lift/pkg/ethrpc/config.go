package ethrpc

import (
	"fmt"
	"github.com/certen/proofs-service/lift/pkg/envvar"
	"github.com/certen/proofs-service/lift/pkg/supportedchains"
	"log"
	"os"
	"strings"
	"time"
)

// Environment variables, in the order the pool will try them.
//
// The split exists so the cost ranking is explicit in configuration rather than implied by code.
// ETHEREUM_URL stays exactly what it has always been — the single primary endpoint every existing
// consumer reads — so nothing breaks for a deployment that never sets the fallback vars.
const (
	// EnvPrimary is the free/cheap endpoint tried first. Existing var; unchanged meaning.
	EnvPrimary = "ETHEREUM_URL"
	// EnvPrimaryAlt is consulted when EnvPrimary is unset, matching the existing config precedence.
	EnvPrimaryAlt = "ETHEREUM_SEPOLIA_RPC_URL"
	// EnvFallbacks is a comma-separated list of paid providers, used only when cheaper ones refuse.
	EnvFallbacks = "ETHEREUM_URL_FALLBACKS"
	// EnvInfura and EnvAlchemy are conveniences so each provider can be set on its own line.
	// Both are appended after EnvFallbacks, and duplicates are dropped.
	EnvInfura  = "INFURA_SEPOLIA_URL"
	EnvAlchemy = "ALCHEMY_SEPOLIA_URL"
	// EnvCooldownSeconds overrides how long a refusing endpoint is skipped.
	EnvCooldownSeconds = "ETHEREUM_RPC_COOLDOWN_SECONDS"
)

// EndpointsFromEnv builds the ordered endpoint list.
//
// Order is the cost ranking and is deliberate: free first, paid only as fallback. Callers that want
// a different order should set ETHEREUM_URL_FALLBACKS explicitly rather than relying on this.
func EndpointsFromEnv() []string {
	primary := os.Getenv(EnvPrimary)
	if primary == "" {
		primary = os.Getenv(EnvPrimaryAlt)
	}
	return ParseEndpoints(
		primary,
		os.Getenv(EnvFallbacks),
		os.Getenv(EnvInfura),
		os.Getenv(EnvAlchemy),
	)
}

// CooldownFromEnv reads the cooldown override: unset means DefaultCooldown, and a value that is not a
// positive whole number of seconds is refused (it used to become the default).
func CooldownFromEnv() (time.Duration, error) {
	return envvar.Seconds(EnvCooldownSeconds, DefaultCooldown, 1)
}

// FromEnv builds a Pool from the environment.
//
// A single-endpoint deployment gets a pool of one, which behaves exactly like the previous direct
// ethclient.Dial — so adopting this is safe before any fallback provider is configured.
func FromEnv(logger *log.Logger) (*Pool, error) {
	urls := EndpointsFromEnv()
	if len(urls) == 0 {
		return nil, fmt.Errorf("ethrpc: neither %s nor %s is set", EnvPrimary, EnvPrimaryAlt)
	}
	cooldown, err := CooldownFromEnv()
	if err != nil {
		return nil, err
	}
	return NewPool(urls, cooldown, logger)
}

// =============================================================================
// PER-CHAIN ENDPOINTS
// =============================================================================
//
// The vars above are Ethereum-only (ETHEREUM_URL, INFURA_SEPOLIA_URL, …). Every other chain got a
// single publicnode endpoint and no fallback tier, so the moment one of them refuses an archive
// eth_getLogs — which publicnode always does — Phase 7 cannot observe a leg on that chain and the
// proof cycle stalls exactly as Ethereum's did from 2026-07-26 to 2026-08-03.
//
// That is invisible until a multi-leg intent spans networks, at which point the second leg fails
// for RPC reasons that look like an aggregation bug. Naming the vars by chain removes the trap:
// adding a chain is configuration, not code.

// ChainEnvPrefix converts a chain key to its environment-variable prefix.
//
// "base-sepolia" and "Base Sepolia" both become "BASE_SEPOLIA", so the caller can pass whatever
// spelling the intent used.
func ChainEnvPrefix(chainKey string) string {
	up := strings.ToUpper(strings.TrimSpace(chainKey))
	for _, sep := range []string{" ", "-", "."} {
		up = strings.ReplaceAll(up, sep, "_")
	}
	return up
}

// EndpointVariablesForChain names, in the order EndpointsForChain reads them (and so in cost order), every environment variable that
// holds an endpoint list of the chain. It is the one table behind EndpointsForChain: a check that must name the variables of a chain
// (the finality runtime's startup validation, the read-only deploy check) reads it instead of keeping a copy.
func EndpointVariablesForChain(chainKey string) []string {
	p := ChainEnvPrefix(chainKey)
	if p == "" {
		return []string{EnvPrimary, EnvPrimaryAlt, EnvFallbacks, EnvInfura, EnvAlchemy}
	}
	var names []string
	if p == "ETHEREUM_SEPOLIA" || p == "SEPOLIA" || p == "ETHEREUM" {
		// Ethereum Sepolia is the chain the original vars were written for. Honour both spellings so existing configuration keeps
		// working and a per-chain override is still possible.
		names = []string{p + "_RPC_URL", EnvPrimary, EnvPrimaryAlt, p + "_URL_FALLBACKS", EnvFallbacks, EnvInfura, EnvAlchemy}
	} else {
		names = []string{p + "_RPC_URL", p + "_URL_FALLBACKS", "INFURA_" + p + "_URL", "ALCHEMY_" + p + "_URL"}
	}
	seen := map[string]bool{}
	out := names[:0]
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// EndpointsForChain builds the ordered endpoint list for one chain, cheapest first.
//
// Reads <PREFIX>_RPC_URL as primary, then <PREFIX>_URL_FALLBACKS, INFURA_<PREFIX>_URL and
// ALCHEMY_<PREFIX>_URL as paid fallbacks (EndpointVariablesForChain). Ethereum keeps its existing variables: a deployment that
// has only ETHEREUM_URL set behaves exactly as before.
func EndpointsForChain(chainKey string) []string {
	if ChainEnvPrefix(chainKey) == "" {
		return EndpointsFromEnv()
	}
	names := EndpointVariablesForChain(chainKey)
	values := make([]string, len(names))
	for i, n := range names {
		values[i] = os.Getenv(n)
	}
	return ParseEndpoints(values...)
}

// PoolForChain builds a Pool for one chain.
//
// Returns an error rather than falling back to Ethereum's endpoints: dialing the wrong chain would
// observe the wrong transactions and attest a result that never happened there.
func PoolForChain(chainKey string, logger *log.Logger) (*Pool, error) {
	urls := EndpointsForChain(chainKey)
	if len(urls) == 0 {
		return nil, fmt.Errorf("ethrpc: no endpoint configured for chain %q (set %s_RPC_URL)",
			chainKey, ChainEnvPrefix(chainKey))
	}
	cooldown, err := CooldownFromEnv()
	if err != nil {
		return nil, err
	}
	return NewPool(urls, cooldown, logger)
}

// ChainKeyForID maps an EVM chain ID to the key used for its environment variables.
//
// A catalogued chain's key is its catalogue entry's (supportedchains.Chain.RPCKey) - the one source the configuration and
// the strategy registry read too. The retired chains below are not catalogued and are never settled on; their keys stay
// so the operator tools that read their history still find their providers (RB8 restores each through the catalogue).
//
// Returns "" for a chain this build does not know, and callers must then fall back to that chain's own single URL rather
// than to Ethereum's — see EndpointsForChainID.
func ChainKeyForID(chainID int64) string {
	if c, ok := supportedchains.Lookup(chainID); ok {
		return c.RPCKey
	}
	switch chainID {
	case 1:
		return "ethereum"
	case 11155420:
		return "optimism-sepolia"
	case 80002:
		return "polygon-amoy"
	case 97:
		return "bsc-testnet"
	case 1287:
		return "moonbase-alpha"
	case 296:
		return "hedera-testnet"
	}
	return ""
}

// EndpointsForChainID resolves a chain's endpoints from its numeric ID, with primary as the
// last-resort entry.
//
// NEVER mixes another chain's endpoints in. A pool built from Ethereum's fallback variables while
// watching Base would rotate onto Ethereum on the first refusal and observe an entirely different
// chain's logs — the observation would look successful and be meaningless. An unknown chain gets
// its own URL alone, which is strictly what it had before per-chain resolution existed.
func EndpointsForChainID(chainID int64, primary string) []string {
	key := ChainKeyForID(chainID)
	if key == "" {
		return ParseEndpoints(primary)
	}
	return ParseEndpoints(append([]string{primary}, EndpointsForChain(key)...)...)
}
