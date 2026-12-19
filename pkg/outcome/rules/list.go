package rules

import "reflect"

// This file is the release list's own rules (C07 DESIGN.md, draft 6, C9): which entries of its data account count, and when a
// reading of it may judge a deciding block.

// PublishLead is how long before its validFrom a release must be on Accumulate, in seconds.
const PublishLead = 3600

// ListEntry is one WriteData of the list's account. Time is the time of Accumulate header N+1, N being the block that executed it,
// as for a leg. Book is the authority that approved it. Release is nil when the entry is not one release in the list's format.
type ListEntry struct {
	MainChain bool     `json:"mainChain"` // false: a scratch write, which is only in the data index
	Position  uint64   `json:"position"`  // on the account's main chain
	Time      uint64   `json:"time"`
	Book      string   `json:"book"`
	Release   *Release `json:"release"`
}

// ListRead is the list as one node gave it. Time is the time of the newest header the node had then.
type ListRead struct {
	Operator string      `json:"operator"`
	Time     uint64      `json:"time"`
	Entries  []ListEntry `json:"entries"`
}

// Why an entry is void. Void is for everybody and for ever; each raises an alarm, and none stops a writer.
const (
	voidNotMainChain  = "not_on_main_chain"
	voidWrongBook     = "wrong_signer"
	voidMalformed     = "malformed"
	voidNamesAsserter = "names_asserter" // certen-release-list/1 has no effect asserter: certen-effects/1 is not frozen
	voidLate          = "published_late"
	voidSameTime      = "valid_from_taken"
)

// ValidReleases are the releases that count, in list order, and for each entry why it is void, or "". The first entry that is void
// for no other reason need not be early.
func ValidReleases(book string, entries []ListEntry) ([]Release, []string, error) {
	var rs []Release
	void := make([]string, len(entries))
	taken := map[uint64]bool{}
	last := -1
	for i, e := range entries {
		if e.MainChain {
			if last >= 0 && (e.Position <= entries[last].Position || e.Time < entries[last].Time) {
				return nil, nil, ErrFacts
			}
			last = i
		}
		switch {
		case !e.MainChain:
			void[i] = voidNotMainChain
		case e.Book != book:
			void[i] = voidWrongBook
		case e.Release == nil || len(e.Release.Rows) == 0:
			void[i] = voidMalformed
		case e.Release.Asserter != "":
			void[i] = voidNamesAsserter
		case len(rs) > 0 && e.Release.ValidFrom < e.Time+PublishLead:
			void[i] = voidLate
		case taken[e.Release.ValidFrom]:
			void[i] = voidSameTime
		default:
			taken[e.Release.ValidFrom] = true
			rs = append(rs, *e.Release)
		}
	}
	return rs, void, nil
}

// SameRelease is the test of worker and gate, each with the valid releases it holds: both must judge a deciding block with timestamp d
// by one release. The lists as a whole may differ. A release that is published while one of them has not been updated stops only the
// legs it is in force for.
func SameRelease(worker, gate []Release, d uint64) bool {
	return len(worker) > 0 && len(gate) > 0 && reflect.DeepEqual(inForce(worker, d), inForce(gate, d))
}

// ReleaseAt is the release that judges a deciding block with timestamp d, or the state that holds the leg. Only readings at or after
// d count: an entry such a node did not have yet is in a later block, so its validFrom is after d. Nodes of two operators are
// needed, and all readings that count must give the same release.
func ReleaseAt(book string, reads []ListRead, d uint64) (Release, string, error) {
	var found *Release
	operators := map[string]bool{}
	for _, r := range reads {
		if r.Time < d {
			continue
		}
		rs, _, err := ValidReleases(book, r.Entries)
		if err != nil {
			return Release{}, "", err
		}
		if len(rs) == 0 {
			continue // nothing is published yet
		}
		operators[r.Operator] = true
		x := inForce(rs, d)
		if found != nil && !reflect.DeepEqual(*found, x) {
			return Release{}, holdProvidersDisagree, nil
		}
		found = &x
	}
	if len(operators) < 2 {
		return Release{}, holdReleaseListOld, nil
	}
	return *found, "", nil
}
