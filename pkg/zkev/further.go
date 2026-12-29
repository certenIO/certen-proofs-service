package zkev

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Who has to approve one payment besides the authorities of its account: field 7 of its Accumulate header (ZKEV1.md 8). No verdict depends on it.

const (
	mostFurther    = 16
	longestFurther = 1024
	accScheme      = "acc://"

	furtherNone       = "none"
	furtherNamed      = "named"
	furtherUnreadable = "unreadable"
	approvalNotShown  = "not_shown"
)

// FurtherApprovers is what the header of the payment says. Unreadable: it names some, and this program cannot say whom.
type FurtherApprovers struct {
	State     string            `json:"state"`
	Approvers []FurtherApprover `json:"approvers,omitempty"`
	Why       string            `json:"why,omitempty"`
}

// FurtherApprover is one of them, as the payment names it. This program does not judge the addition authority, so Approved is never "shown" here.
type FurtherApprover struct {
	Approver string  `json:"approver"`
	Approved string  `json:"approved"`
	Page     *string `json:"page"`
	Version  *uint64 `json:"version"`
}

// readFurther reads the names by the rule of the light client (STATEMENTS 20.4), and as text. Each name stands there once.
func readFurther(names [][]byte) *FurtherApprovers {
	not := func(format string, a ...any) *FurtherApprovers {
		return &FurtherApprovers{State: furtherUnreadable, Why: fmt.Sprintf(format, a...)}
	}
	if len(names) == 0 {
		return &FurtherApprovers{State: furtherNone}
	}
	if len(names) > mostFurther {
		return not("%d names, more than %d", len(names), mostFurther)
	}
	out := &FurtherApprovers{State: furtherNamed}
	seen := map[string]bool{}
	for i, b := range names {
		switch {
		case len(b) > longestFurther:
			return not("name %d has %d bytes, more than %d", i+1, len(b), longestFurther)
		case !utf8.Valid(b):
			return not("name %d is not text in UTF-8", i+1)
		case !strings.HasPrefix(lowerASCII(string(b)), accScheme):
			return not("name %d is no address of Accumulate (acc://)", i+1)
		}
		if key := lowerASCII(string(b)); !seen[key] {
			seen[key] = true
			out.Approvers = append(out.Approvers, FurtherApprover{Approver: string(b), Approved: approvalNotShown})
		}
	}
	return out
}

// lowerASCII leaves all other letters: they are other names.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// lines has one line for each name, so that nobody takes the payment for one without them.
func (f *FurtherApprovers) lines(proven bool) []string {
	switch {
	case f == nil || f.State == furtherNone:
		return nil
	case f.State == furtherUnreadable:
		return []string{"The payment names further approvers, and the list cannot be read: " + f.Why + ". Do not take it for a payment without them."}
	}
	more := ""
	if proven {
		more = " By Accumulate's rules the payment runs only once it has; this program does not judge by which page and key."
	}
	var out []string
	for _, a := range f.Approvers {
		out = append(out, "Further approver "+quotedName(a.Approver)+", named by the payment itself: NOT SHOWN that it approved."+more)
	}
	return out
}

// quotedName puts a name that could be taken for a part of the sentence into quotes, in printable ASCII: letter for letter as the verifier in TypeScript.
func quotedName(s string) string {
	plain := len(s) > len("acc://")
	for i := 0; plain && i < len(s); i++ {
		c := s[i]
		plain = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.~/@:%-", c) >= 0
	}
	if plain {
		return s
	}
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a string always encodes
	return asciiLine(strings.TrimSuffix(b.String(), "\n"))
}

func asciiLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}
