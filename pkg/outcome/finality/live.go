package finality

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/certen/proofs-service/lift/pkg/ethrpc"
	lift "github.com/certen/proofs-service/lift/pkg/finality"
	"github.com/certen/proofs-service/lift/pkg/finality/arbfinal"
	"github.com/certen/proofs-service/lift/pkg/finality/basefinal"
	"github.com/certen/proofs-service/lift/pkg/finality/runtime"
)

// Live says whether the contracts on Ethereum Sepolia on which the finality of a chain rests are, now, the pinned ones. An operator of a chain may put
// another one in their place on any day, and from then on no proof of level 3 holds until it is pinned: Base does it with each release of its prover.
type Live struct {
	pins *lift.Pins
	urls []string
}

// NewLive reads by the nodes, and holds against the pins, of the config.
func NewLive(c Config) (*Live, error) {
	pins, err := Pins(c.Pins)
	if err != nil {
		return nil, err
	}
	urls := c.L1RPC
	if len(urls) == 0 {
		urls = runtime.DefaultL1RPCURLs
	}
	return &Live{pins, urls}, nil
}

// Chains are those whose finality rests on contracts.
func (l *Live) Chains() []uint64 { return []uint64{lift.ChainBaseSepolia, lift.ChainArbitrumSepolia} }

// Unpinned names the live contracts that no pin knows, by the answers of every node: what one of them shows is enough. An error is no answer: no node gave
// a whole one, and none showed such a contract.
func (l *Live) Unpinned(ctx context.Context, chain uint64) ([]string, error) {
	var out []string
	var errs []error
	whole := false
	for _, url := range l.urls {
		found, err := func() ([]string, error) {
			ctx, stop := context.WithTimeout(ctx, time.Minute)
			defer stop()
			c, err := ethclient.DialContext(ctx, url)
			if err != nil {
				return nil, err
			}
			defer c.Close()
			id, err := c.ChainID(ctx)
			if err != nil {
				return nil, err
			}
			if id.Uint64() != lift.ChainSepolia {
				return nil, fmt.Errorf("a node of chain %s, and not of Ethereum Sepolia", id)
			}
			r := &look{ctx: ctx, c: c}
			switch chain {
			case lift.ChainBaseSepolia:
				r.base(l.pins)
			case lift.ChainArbitrumSepolia:
				r.arbitrum(l.pins)
			default:
				return nil, fmt.Errorf("the finality of chain %d rests on no contract", chain)
			}
			return r.missing, r.err
		}()
		for _, x := range found {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
		if err != nil {
			errs = append(errs, ethrpc.RedactError(err))
		}
		whole = whole || err == nil
	}
	if len(out) > 0 || whole {
		return out, nil
	}
	return nil, errors.Join(errs...)
}

// look is one look by one node. After the first error nothing more is asked.
type look struct {
	ctx     context.Context
	c       *ethclient.Client
	missing []string
	err     error
}

func (r *look) call(to common.Address, method string, args ...[]byte) (out common.Hash) {
	if r.err != nil {
		return out
	}
	data := crypto.Keccak256([]byte(method))[:4]
	for _, a := range args {
		data = append(data, common.LeftPadBytes(a, 32)...)
	}
	raw, err := r.c.CallContract(r.ctx, ethereum.CallMsg{To: &to, Data: data}, nil)
	if err == nil && len(raw) != 32 {
		err = fmt.Errorf("%s of %s answers with %d bytes", method, to, len(raw))
	}
	r.err = err
	return common.BytesToHash(raw)
}

func (r *look) address(to common.Address, method string, args ...[]byte) common.Address {
	h := r.call(to, method, args...)
	if a := common.BytesToAddress(h[12:]); r.err != nil || a != (common.Address{}) {
		return a
	}
	r.err = fmt.Errorf("%s of %s gives no address", method, to)
	return common.Address{}
}

func (r *look) code(of common.Address) (hash common.Hash) {
	if r.err != nil {
		return hash
	}
	raw, err := r.c.CodeAt(r.ctx, of, nil)
	if err == nil && len(raw) == 0 {
		err = fmt.Errorf("there is no code at %s", of)
	}
	r.err = err
	return crypto.Keccak256Hash(raw)
}

func (r *look) behind(proxy common.Address, slot common.Hash) common.Address {
	if r.err != nil {
		return common.Address{}
	}
	raw, err := r.c.StorageAt(r.ctx, proxy, slot, nil)
	r.err = err
	return common.BytesToAddress(raw)
}

// add names a contract. The answer of a node that failed on the way is not used.
func (r *look) add(known bool, role string, at common.Address, code common.Hash) {
	if r.err == nil && !known {
		r.missing = append(r.missing, fmt.Sprintf("%s %s with the code %s", role, at, code))
	}
}

// implementation is where a proxy of EIP-1967 keeps the address of its logic.
var implementation = common.HexToHash("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")

func (r *look) base(pins *lift.Pins) {
	p, err := basefinal.ParsePins(pins)
	if r.err = err; err != nil {
		return
	}
	portal, system := common.Address(p.Portal), common.Address(p.SystemConfig)
	registry := r.address(portal, "anchorStateRegistry()")
	factory := r.address(registry, "disputeGameFactory()")
	for _, x := range []struct {
		proxy       common.Address
		outer, role string
	}{
		{portal, basefinal.RoleOPProxy, basefinal.RolePortalImpl}, {system, basefinal.RoleOPProxy, basefinal.RoleSysCfgImpl},
		{registry, basefinal.RoleOPProxy, basefinal.RoleASRImpl}, {factory, basefinal.RoleOPProxy, basefinal.RoleDGFImpl},
		{r.address(system, "superchainConfig()"), basefinal.RoleSuperchainPrx, basefinal.RoleSuperchainImpl},
	} {
		code := r.code(x.proxy)
		r.add(p.Proxy[code] == x.outer, x.outer, x.proxy, code)
		logic := r.behind(x.proxy, implementation)
		code = r.code(logic)
		r.add(p.Impl[code].Role == x.role, x.role, logic, code)
	}
	kind := r.call(registry, "respectedGameType()")
	game := r.address(factory, "gameImpls(uint32)", kind[:])
	code := r.code(game)
	row := p.Impl[code]
	r.add(row.Complete(p.Layouts) && common.Address(row.Impl) == game && new(big.Int).SetBytes(kind[:]).Cmp(big.NewInt(int64(row.GameType))) == 0 &&
		common.Address(row.ASR) == registry, fmt.Sprintf("%s of type %d,", basefinal.RoleGameImpl, kind.Big()), game, code)
}

func (r *look) arbitrum(pins *lift.Pins) {
	p, err := arbfinal.LoadPins(pins)
	if r.err = err; err != nil {
		return
	}
	var bridge struct {
		Bridge common.Address `json:"bridge"`
	}
	if r.err = json.Unmarshal(pins.Sections["arb_sepolia"], &bridge); r.err != nil {
		return
	}
	for _, x := range []struct {
		at   common.Address
		role string
	}{
		{r.behind(p.Rollup, p.AdminSlot), "rollup_admin_logic"}, {r.behind(p.Rollup, p.UserSlot), "rollup_user_logic"},
		{r.behind(bridge.Bridge, implementation), "bridge_impl"}, {p.WalletImpl, "validator_wallet_logic"},
	} {
		code := r.code(x.at)
		r.add(p.LogicPins[code] == x.role, x.role, x.at, code)
	}
}
