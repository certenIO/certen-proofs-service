// Made by tools/lift from pkg/execution/effects_shortfall_test.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package execution

import (
	"testing"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestEventPresenceFollowsTheSuccessGatesRule(t *testing.T) {
	weth := common.HexToAddress("0x4200000000000000000000000000000000000006")
	approval := crypto.Keccak256Hash([]byte("Approval(address,address,uint256)"))
	logs := []LogEntry{{Address: weth, Topics: []common.Hash{approval}, Data: []byte{1}}}
	if !eventPresent(logs, ExpectedEvent{Contract: weth, Topic0: approval}) {
		t.Fatal("the emitted event is present")
	}
	if eventPresent(logs, ExpectedEvent{Contract: common.HexToAddress("0x01"), Topic0: approval}) {
		t.Fatal("the same topic from another contract is not the committed event")
	}
	if eventPresent(logs, ExpectedEvent{Contract: weth, Topic0: approval, DataHash: [32]byte(crypto.Keccak256Hash([]byte{2}))}) {
		t.Fatal("a committed data hash the log does not match is absent")
	}
	if !eventPresent(logs, ExpectedEvent{Contract: weth, Topic0: approval, DataHash: [32]byte(crypto.Keccak256Hash([]byte{1}))}) {
		t.Fatal("a matching data hash is present")
	}
}
