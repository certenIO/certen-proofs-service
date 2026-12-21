// Copied from certen-contracts/kernel-spec/validator-kit/derivation/check.go (kernel-spec draft of 2026-12-04).
// Byte-identical to the source below this header; do not edit here, change the source and re-copy.

package derivation

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// Authority is one entry of a data account's own authority list, as read from its state.
type Authority struct {
	URL      string
	Disabled bool
}

// AccountState is what a validator read for the principal account in one state.
type AccountState struct {
	Exists      bool
	Type        uint64 // Accumulate account type; DataAccount = 11
	Authorities []Authority
}

const AccountTypeDataAccount = 11

// Observed is everything a validator has read about one candidate transaction. The caller is responsible for
// how each value was obtained; the comments say what the derivation requires of that.
type Observed struct {
	// HeaderBytes: the transaction header as encoded (the bytes hashed into the transaction hash).
	HeaderBytes []byte
	// PrincipalText: field 1 of the header, as written.
	PrincipalText string
	// HeaderHasFields5to8: true if Expire, HoldUntil, Authorities or HashLock is present (D-2).
	HeaderHasFields5to8 bool
	// HeaderHasUnknownFields: true if any field numbered above 8 is present (D-2).
	HeaderHasUnknownFields bool
	// UserTransaction: the message is a user transaction, not a synthetic or system message (D-1).
	UserTransaction bool
	// BodyWithoutEntry: the WriteData body bytes with field 2 (the entry) removed (D-1).
	BodyWithoutEntry []byte
	// EntryIsDoubleHash: the entry's own type is DoubleHash (D-1).
	EntryIsDoubleHash bool
	// Items: every data item of the entry, in order, as read from this validator's own node, never from the
	// party asking for a signature (D-11).
	Items [][]byte
	// RecordAccountID: the key under which the account record and its main chain were read (D-9). Never
	// computed from PrincipalText.
	RecordAccountID [32]byte
	// Before, After: the account in the states under headers N and N+1 of D-12 (D-7 route a).
	Before, After AccountState
	// SoleEntryInBlock: the transaction is the only entry added to the account's main chain in block N. When
	// true, D-7 is shown by route (b) on After alone and Before is not read.
	SoleEntryInBlock bool
	// HeaderN1Time: the time of header N+1 (D-8), seconds.
	HeaderN1Time uint64
	// D12Holds: the caller established D-12 (the hash is an entry of the main chain added in block N) and
	// D-10 (the account routes to the partition this validator serves, on the bound network) and that the
	// transaction executed successfully.
	D12Holds, D10Holds, Executed bool
}

// Result is one leaf per leg, for the chains and kernels the index names.
type Result struct {
	TxHash    [32]byte
	EntryHash [32]byte
	Legs      []Leg
	Leaves    [][32]byte
}

var ErrRule = errors.New("derivation: rule failed")

func fail(rule, why string) error { return fmt.Errorf("%w: %s: %s", ErrRule, rule, why) }

// Check applies D-1, D-2, D-4..D-9, D-11 to what was observed and returns every leaf of the transaction. Any
// failure means no leaf at all. D-3 holds by construction here: the entry hash is computed from the items.
func Check(o Observed) (*Result, error) {
	if !o.Executed || !o.D12Holds {
		return nil, fail("D-12", "not shown executed and added in block N")
	}
	if !o.D10Holds {
		return nil, fail("D-10", "account does not route to this partition and network")
	}
	if !o.UserTransaction {
		return nil, fail("D-1", "not a user transaction")
	}
	if !bytes.Equal(o.BodyWithoutEntry, BodyWriteData) && !bytes.Equal(o.BodyWithoutEntry, BodyWriteDataWriteToState) {
		return nil, fail("D-1", "body is not a non-scratch WriteData")
	}
	if !o.EntryIsDoubleHash {
		return nil, fail("D-1", "entry is not DoubleHash")
	}
	if o.HeaderHasFields5to8 || o.HeaderHasUnknownFields {
		return nil, fail("D-2", "header carries Expire, HoldUntil, Authorities or HashLock")
	}
	id, err := PrincipalAccountID(o.PrincipalText)
	if err != nil {
		return nil, fail("D-9", err.Error())
	}
	if id != o.RecordAccountID {
		return nil, fail("D-9", "principal text does not name the proven record")
	}
	states := []AccountState{o.Before, o.After}
	if o.SoleEntryInBlock {
		states = states[1:]
	}
	for _, st := range states {
		if err := checkAuthorities(st); err != nil {
			return nil, fail("D-7", err.Error())
		}
	}
	if len(o.Items) == 0 {
		return nil, fail("D-4", "no items")
	}
	legs, err := ParseIndex(o.Items[0])
	if err != nil {
		return nil, fail("D-4", err.Error())
	}
	if len(o.Items) != 1+len(legs) {
		return nil, fail("D-11", "item count is not 1 + n")
	}
	for i, g := range legs {
		if Keccak(o.Items[1+i]) != g.PayloadHash {
			return nil, fail("D-11", fmt.Sprintf("item %d does not hash to leg %d's payloadHash", 1+i, i))
		}
		if g.NotAfter > o.HeaderN1Time+MaxWindow {
			return nil, fail("D-8", "notAfter more than 7 days after header N+1")
		}
	}
	r := &Result{EntryHash: EntryHash(o.Items), Legs: legs}
	r.TxHash = TxHash(o.HeaderBytes, o.BodyWithoutEntry, r.EntryHash)
	for _, g := range legs {
		r.Leaves = append(r.Leaves, Leaf(g, id, r.TxHash))
	}
	return r, nil
}

func checkAuthorities(st AccountState) error {
	if !st.Exists {
		return errors.New("account absent")
	}
	if st.Type != AccountTypeDataAccount {
		return errors.New("not a DataAccount")
	}
	if len(st.Authorities) == 0 {
		return errors.New("empty authority list (inherited)")
	}
	for _, a := range st.Authorities {
		if !a.Disabled {
			return nil
		}
	}
	return errors.New("every authority disabled")
}

// PrincipalAccountID checks the kernel URL grammar byte for byte (CertenKernel._checkUrl, KERNEL_SPEC 1.1, D-9)
// and returns sha256 of the text after "acc://". Grammar: "acc://" host ("/" segment)+ ; host = label ("."
// label)* ; label = [a-z0-9-]+ ; segment = one or more of a-z 0-9 - _ . ~ $ & + = : @, never only dots;
// 9 to 255 bytes.
func PrincipalAccountID(u string) ([32]byte, error) {
	n := len(u)
	if n < 9 || n > 255 || u[:6] != "acc://" {
		return [32]byte{}, errors.New("not acc://, too short or too long")
	}
	inHost, run, dots := true, 0, 0
	for i := 6; i < n; i++ {
		c := u[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if inHost {
			switch {
			case c == '/':
				if run == 0 {
					return [32]byte{}, errors.New("empty host label")
				}
				inHost, run = false, 0
			case c == '.':
				if run == 0 {
					return [32]byte{}, errors.New("empty host label")
				}
				run = 0
			case alnum:
				run++
			default:
				return [32]byte{}, fmt.Errorf("byte %q not allowed in host", c)
			}
			continue
		}
		if c == '/' {
			if run == 0 || dots == run {
				return [32]byte{}, errors.New("empty or dot-only segment")
			}
			run, dots = 0, 0
			continue
		}
		if !(alnum || strings.IndexByte("._~$&+=:@", c) >= 0) {
			return [32]byte{}, fmt.Errorf("byte %q not allowed in path", c)
		}
		if c == '.' {
			dots++
		}
		run++
	}
	if inHost || run == 0 || dots == run {
		return [32]byte{}, errors.New("no path, empty or dot-only last segment")
	}
	return Sha256([]byte(u[6:])), nil
}
