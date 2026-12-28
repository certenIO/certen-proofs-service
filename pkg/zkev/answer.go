package zkev

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Verdicts of an answer and of a check.
const (
	Verified     = "verified"
	Refused      = "refused"
	Unverifiable = "unverifiable"
)

// Answer is the answer object of ZKEV1.md 8, in the order of its keys there.
type Answer struct {
	Verdict       string         `json:"verdict"`
	Reason        *string        `json:"reason"`
	Detail        string         `json:"detail"`
	EvidenceHash  *string        `json:"evidenceHash"`
	EvidenceSize  *string        `json:"evidenceSize"`
	Release       *ReleaseName   `json:"release"`
	ReleaseList   ListName       `json:"releaseList"`
	VerifyingKeys KeyNames       `json:"verifyingKeys"`
	IntentProven  *bool          `json:"intentProven"`
	ActionKey     *ActionKey     `json:"actionKey"`
	Outcome       *Outcome       `json:"outcome"`
	Effects       *Effects       `json:"effects"`
	Block         Basis          `json:"block"`
	Blocks        []BlockAnswer  `json:"blocks"`
	Finality      []FinalityFact `json:"finality"`
	Approvers     string         `json:"approvers"`
	// FurtherApprovers is who has to approve this payment besides the authorities of its account; nil where ActionKey is.
	FurtherApprovers *FurtherApprovers `json:"furtherApprovers"`
	ExpectedState    []SlotAnswer      `json:"expectedState"`
	Checks           []Check           `json:"checks"`
	Trust            []string          `json:"trust"`
	NotShown         []string          `json:"notShown"`
	Summary          []string          `json:"summary"`

	kernelCall string
	missing    []string
}

// ReleaseName names the release that judged the file, and whose list it is from.
type ReleaseName struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Source string `json:"source"`
}

// ListName names the release list.
type ListName struct {
	ReadAt string `json:"readAt"`
	SHA256 string `json:"sha256"`
}

// KeyNames names the two verifying keys that are built in.
type KeyNames struct {
	Risc0 string `json:"risc0"`
	Sp1   string `json:"sp1"`
}

// ActionKey names one leg.
type ActionKey struct {
	ChainID  string `json:"chainId"`
	Kernel   string `json:"kernel"`
	Kind     uint64 `json:"kind"`
	LegIndex uint64 `json:"legIndex"`
	TxHash   string `json:"txHash"`
}

// BlockName is a block of the target chain.
type BlockName struct {
	Hash      string `json:"hash"`
	Number    string `json:"number"`
	Timestamp string `json:"timestamp"`
}

// Outcome is what became of the leg.
type Outcome struct {
	Status        string    `json:"status"`
	Reason        *string   `json:"reason"`
	Block         BlockName `json:"block"`
	Transaction   *string   `json:"transaction"`
	Leaf          string    `json:"leaf"`
	Authorization string    `json:"authorization"`
}

// Effects is ZKEV1.md 7.5.
type Effects struct {
	Declaration *string  `json:"declaration"`
	Verdict     string   `json:"verdict"`
	Which       []string `json:"which"`
	Why         *string  `json:"why"`
}

// Basis says what shows that a block is on its chain.
type Basis struct {
	Basis string `json:"basis"`
	Level int    `json:"level"`
}

// BlockAnswer is one block that the answer rests on.
type BlockAnswer struct {
	Role   string `json:"role"`
	Number string `json:"number"`
	Hash   string `json:"hash"`
	Basis  string `json:"basis"`
	Level  int    `json:"level"`
}

// FinalityFact is one finality proof of the file that holds.
type FinalityFact struct {
	Block   string `json:"block"`
	Level   int    `json:"level"`
	RestsOn string `json:"restsOn"`
}

// SlotAnswer is the answer for one storage slot that the caller asked for (ZKEV1.md 9.8).
type SlotAnswer struct {
	Account string  `json:"account"`
	Slot    string  `json:"slot"`
	Value   string  `json:"value"`
	Result  string  `json:"result"`
	Found   *string `json:"found,omitempty"`
	Why     *string `json:"why,omitempty"`
}

// Check is one line of what was checked.
type Check struct {
	ID      string  `json:"id"`
	Verdict string  `json:"verdict"`
	Reason  *string `json:"reason"`
	Detail  string  `json:"detail"`
}

// ReasonName is the reason, or the empty text.
func (a *Answer) ReasonName() string {
	if a.Reason == nil {
		return ""
	}
	return *a.Reason
}

// KernelCall is "direct" or "wrapped" for a leg that ran, else empty.
func (a *Answer) KernelCall() string { return a.kernelCall }

// Missing names everything that is not shown and stands in the way of verified, each once, in the order of the alphabet.
func (a *Answer) Missing() []string { return a.missing }

// Exit codes of a command line (ZKEV1.md 8).
const (
	ExitVerified      = 0
	ExitRefused       = 1
	ExitUnverifiable  = 2
	ExitNoAnswer      = 3
	ExitNotProven     = 4
	ExitSlotNotAsHeld = 5
)

// ExitCode is the exit code for this answer.
func (a *Answer) ExitCode() int {
	switch a.Verdict {
	case Refused:
		return ExitRefused
	case Unverifiable:
		return ExitUnverifiable
	}
	for _, s := range a.ExpectedState {
		if s.Result != slotMet {
			return ExitSlotNotAsHeld
		}
	}
	if a.IntentProven == nil || !*a.IntentProven {
		return ExitNotProven
	}
	return ExitVerified
}

// JSON writes the answer as one line.
func (a *Answer) JSON() []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(a); err != nil {
		return nil // no field of an answer can fail to encode
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// headword is what the exit code says, in the words of the command in TypeScript for the codes 4 and 5.
func (a *Answer) headword() string {
	switch a.ExitCode() {
	case ExitNotProven:
		return "OUTCOME VERIFIED, INTENT NOT SHOWN"
	case ExitSlotNotAsHeld:
		return "OUTCOME VERIFIED, BUT NOT THE STATE THAT YOU EXPECT"
	}
	return strings.ToUpper(a.Verdict)
}

// Text writes the answer for a person.
func (a *Answer) Text() string {
	var b strings.Builder
	b.WriteString(a.headword())
	if a.Reason != nil {
		fmt.Fprintf(&b, " (%s)", *a.Reason)
	}
	fmt.Fprintf(&b, "\n%s\n", a.Detail)
	for _, s := range a.Summary {
		fmt.Fprintf(&b, "\n%s\n", s)
	}
	if len(a.ExpectedState) > 0 {
		b.WriteString("\nStorage slots\n")
		for _, s := range a.ExpectedState {
			more := ""
			if s.Found != nil {
				more = ", found " + *s.Found
			}
			if s.Why != nil {
				more = ", " + *s.Why
			}
			fmt.Fprintf(&b, "  %s slot %s expected %s: %s%s\n", s.Account, s.Slot, s.Value, s.Result, more)
		}
	}
	if len(a.Blocks) > 0 {
		b.WriteString("\nBlocks\n")
		for _, x := range a.Blocks {
			basis := x.Basis
			if basis == basisFinality {
				basis = fmt.Sprintf("%s, level %d", basis, x.Level)
			}
			fmt.Fprintf(&b, "  %s %s  %s: %s\n", x.Number, x.Hash, x.Role, basis)
		}
	}
	b.WriteString("\nChecks\n")
	for _, c := range a.Checks {
		reason := ""
		if c.Reason != nil {
			reason = " (" + *c.Reason + ")"
		}
		fmt.Fprintf(&b, "  %-12s %s%s: %s\n", c.Verdict, c.ID, reason, c.Detail)
	}
	if a.EvidenceHash != nil {
		fmt.Fprintf(&b, "\nEvidence %s, %s bytes\n", *a.EvidenceHash, *a.EvidenceSize)
	}
	return b.String()
}
