package zkev

import (
	"bytes"
	"strings"
	"testing"
)

type batchCase struct {
	name   string
	want   string
	unseen bool // for a verified one: the answer has the line proof_checked_by_contract
	change func(m *madeBatch)
}

func runBatchCases(t *testing.T, base string, cases []batchCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := openBatch(t, base)
			c.change(m)
			a := m.make(t).verify(t, Options{prove: standInProofs(m.good)})
			if said(a) != c.want {
				t.Fatalf("got %s (%s), want %s", said(a), a.Detail, c.want)
			}
			if a.Verdict != Verified {
				return
			}
			if has(a.Trust, "proof_checked_by_contract") != c.unseen || !has(a.Trust, "checked_by_contract") {
				t.Errorf("trust is %v", a.Trust)
			}
			if last := a.Blocks[len(a.Blocks)-1]; last.Role != "batch" && m.place == "" {
				t.Errorf("the last block is %q", last.Role)
			}
		})
	}
}

func flip(w *word, at int) { w[at] ^= 1 }

func wideWord(w *word) { w[23] = 1 }

func inLeaf(i int, f func(*word)) func(*madeBatch) { return func(m *madeBatch) { f(&m.leaf[i]) } }

func inCall(i int) func(*madeBatch) {
	return func(m *madeBatch) { m.calledLeaf = func(l *[leafWords]word) { flip(&l[i], 31) } }
}

func inSection(i int, f func(*word)) func(*madeBatch) { return func(m *madeBatch) { f(&m.section[i]) } }

func set(n uint64) func(*word) { return func(w *word) { *w = wordOf(n) } }

func turned(at int) func(*word) { return func(w *word) { flip(w, at) } }

func payLog(change func(l *synthLog)) func(*madeBatch) {
	return func(m *madeBatch) { m.logs = func(l []synthLog) []synthLog { change(&l[2]); return l } }
}

func sectionLog(change func(l *synthLog)) func(*madeBatch) {
	return func(m *madeBatch) { m.batchLogs = func(l []synthLog) []synthLog { change(&l[0]); return l } }
}

func to(a address) *address { return &a }

// TestBatchSection: the event of the section, its place and its words (ZKEV1.md 6.1b, 1 and 2).
func TestBatchSection(t *testing.T) {
	runBatchCases(t, sharedRan, []batchCase{
		{"as-it-is", "verified", false, func(m *madeBatch) {}},
		{"another-word-7", "verified", false, inSection(7, turned(0))},
		{"partition", "refused chain_id_hash", false, inSection(0, turned(0))},
		{"anchor", "refused statement_anchor", false, inSection(1, turned(31))},
		{"anchor-with-high-bytes", "refused statement_anchor", false, inSection(1, turned(0))},
		{"height-wide", "refused batch_section", false, inSection(2, wideWord)},
		{"height-not-reached", "refused step_chain_gap", false, inSection(2, turned(31))},
		{"start-hash", "refused header_hash", false, inSection(3, turned(0))},
		{"start-validators", "refused header_hash", false, inSection(4, turned(31))},
		{"start-seconds", "refused header_hash", false, inSection(5, turned(31))},
		{"start-seconds-wide", "refused batch_section", false, inSection(5, wideWord)},
		{"start-nanos", "refused header_hash", false, inSection(6, turned(31))},
		{"start-nanos-highest", "refused header_hash", false, inSection(6, set(999999999))},
		{"start-nanos-a-second", "refused batch_section", false, inSection(6, set(1e9))},
		{"start-nanos-wide", "refused batch_section", false, inSection(6, wideWord)},
		{"ledger-height-wide", "refused batch_section", false, inSection(8, wideWord)},
		{"ledger-height-of-the-event", "refused batch_section", false, func(m *madeBatch) {
			m.logs = func(l []synthLog) []synthLog { l[1].data[31] ^= 1; return l }
		}},
		{"ledger-hash-of-the-event", "refused batch_section", false, func(m *madeBatch) {
			m.logs = func(l []synthLog) []synthLog { l[1].data[32] ^= 1; return l }
		}},
		{"no-payment", "refused batch_section", false, inSection(10, set(0))},
		{"one-payment", "verified", false, inSection(10, set(1))},
		{"64-payments", "verified", false, inSection(10, set(64))},
		{"65-payments", "refused batch_section", false, inSection(10, set(65))},
		{"payments-wide", "refused batch_section", false, inSection(10, wideWord)},

		{"another-topic", "refused batch_section", false, sectionLog(func(l *synthLog) { flip(&l.topics[0], 0) })},
		{"another-hash-in-the-topic", "refused batch_section", false, sectionLog(func(l *synthLog) { flip(&l.topics[1], 0) })},
		{"a-topic-more", "refused batch_section", false, sectionLog(func(l *synthLog) { l.topics = append(l.topics, word{}) })},
		{"a-topic-less", "refused batch_section", false, sectionLog(func(l *synthLog) { l.topics = l.topics[:1] })},
		{"from-another-contract", "refused batch_section", false, sectionLog(func(l *synthLog) { l.from = otherAddress })},
		{"offset", "refused batch_section", false, sectionLog(func(l *synthLog) { l.data[31] = 64 })},
		{"length", "refused batch_section", false, sectionLog(func(l *synthLog) { l.data[63]-- })},
		{"a-byte-more", "refused batch_section", false, sectionLog(func(l *synthLog) { l.data = append(l.data, 0) })},
		{"a-word-more", "refused batch_section", false, sectionLog(func(l *synthLog) { l.data = append(l.data, make([]byte, 32)...) })},
		{"a-word-more-under-its-own-hash", "refused batch_section", false, func(m *madeBatch) {
			m.batchLogs = func(l []synthLog) []synthLog {
				l[0].data = append(l[0].data, make([]byte, 32)...)
				l[0].topics[1] = sha(l[0].data[64:])
				return l
			}
			m.logs = func(l []synthLog) []synthLog {
				l[2].topics[2] = sha(joined(m.section[:]), make([]byte, 32))
				return l
			}
		}},
		{"a-byte-less", "refused batch_section", false, sectionLog(func(l *synthLog) { l.data = l.data[:479] })},
		{"another-section-of-this-anchor", "refused batch_section", false, sectionLog(func(l *synthLog) {
			l.data[64+7*32] ^= 1
			l.topics[1] = sha(l.data[64:])
		})},

		{"in-one-transaction", "verified", true, func(m *madeBatch) { m.place = "one-transaction" }},
		{"in-one-transaction-after", "refused batch_section", false, func(m *madeBatch) { m.place = "one-transaction-after" }},
		{"in-one-block", "verified", false, func(m *madeBatch) { m.place = "one-block" }},
		{"in-one-block-after", "refused batch_section", false, func(m *madeBatch) { m.place = "one-block-after" }},
		{"in-a-later-block", "refused batch_section", false, func(m *madeBatch) { m.place = "swapped" }},
		{"signed-for-another-chain", "refused transaction_chain", false, func(m *madeBatch) { w := wordOf(5); m.batchChain = &w }},
		{"a-node-more", "refused node_unused", false, func(m *madeBatch) {
			m.core = func(a object) {
				b := a["batch"].(object)
				b["nodes"] = moreNodes(t, b["nodes"].([]string))
			}
		}},
		{"no-such-log", "refused receipt", false, func(m *madeBatch) { m.core = func(a object) { a["batch"].(object)["logIndex"] = 1 } }},
	})
}

func moreNodes(t testing.TB, nodes []string) []string {
	raw := [][]byte{enc(rlpList{bytes.Repeat([]byte{7}, 40), []byte{1}})}
	for _, n := range nodes {
		raw = append(raw, unhex(n[2:]))
	}
	return sortedNodes(raw)
}

// TestBatchSectionBytes: no byte of the section in the event can change alone.
func TestBatchSectionBytes(t *testing.T) {
	m := openBatch(t, sharedRan)
	for i := range m.section {
		m.section[i] = filled(byte(i + 1))
	}
	section, anchor := joined(m.section[:]), m.anchor()
	good := func() *logEntry {
		return &logEntry{address: anchor, topics: []word{topicBatchSectionAccepted, sha(section)},
			data: append(joined([]word{wordOf(32), wordOf(416)}), section...)}
	}
	if !bytes.Equal(good().acceptedSection(anchor), section) {
		t.Fatal("the event is not read")
	}
	for i := 0; i < 480; i++ {
		for bit := byte(1); bit != 0; bit <<= 1 {
			l := good()
			if l.data[i] ^= bit; l.acceptedSection(anchor) != nil {
				t.Errorf("byte %d, bit %x", i, bit)
			}
		}
	}
}

// TestBatchForm: the event says whether a payment is one of a batch, and the key batch is there exactly then.
func TestBatchForm(t *testing.T) {
	const form = "refused authorization_form"
	insert := func(at int) func(*madeBatch) {
		return func(m *madeBatch) {
			m.logs = func(l []synthLog) []synthLog {
				out := append([]synthLog{}, l[:at]...)
				return append(append(out, synthLog{otherAddress, []word{{1}}, nil}), l[at:]...)
			}
		}
	}
	runBatchCases(t, sharedRan, []batchCase{
		{"no-key", form, false, func(m *madeBatch) { m.core = func(a object) { delete(a, "batch") } }},
		{"null", "refused format", false, func(m *madeBatch) { m.core = func(a object) { a["batch"] = nil } }},
		{"no-event", form, false, func(m *madeBatch) { m.logs = func(l []synthLog) []synthLog { return l[:2] } }},
		{"a-log-between", form, false, insert(2)},
		{"a-log-before-the-second", "refused intent_proven_log", false, insert(1)},
		{"a-log-after", "verified", false, insert(3)},
		{"from-another-contract", form, false, payLog(func(l *synthLog) { l.from = otherAddress })},
		{"another-event", form, false, payLog(func(l *synthLog) { flip(&l.topics[0], 0) })},
		{"for-another-transaction", form, false, payLog(func(l *synthLog) { flip(&l.topics[1], 0) })},
		{"a-topic-less", form, false, payLog(func(l *synthLog) { l.topics = l.topics[:2] })},
		{"a-word-more", form, false, payLog(func(l *synthLog) { l.data = append(l.data, make([]byte, 32)...) })},
		{"a-word-less", form, false, payLog(func(l *synthLog) { l.data = l.data[:32] })},
		{"another-section", "refused batch_section", false, payLog(func(l *synthLog) { flip(&l.topics[2], 0) })},
		{"not-the-first", "verified", false, func(m *madeBatch) { m.first = 0 }},
	})
	runCases(t, []fileCase{
		{"version-4", ranWrapped, func(_ *testing.T, s *synthFile) {
			a := s.core()["authorization"].(object)
			a["batch"] = a["event"]
		}, Refused, "authorization_form"},
		{"not-proven", "not-executed-window-not-proven-cfdc0555", func(t *testing.T, s *synthFile) {
			s.core()["authorization"].(object)["batch"] = baseFile(t, ranWrapped).core()["authorization"].(object)["event"]
		}, Refused, "authorization_form"},
	})
}

// TestBatchLeaf: the payment in the call, its path, and the words that it gives the statement (ZKEV1.md 6.1b, 3).
func TestBatchLeaf(t *testing.T) {
	const leaf = "refused batch_leaf"
	steps := func(n int, right uint64) func(*madeBatch) {
		return func(m *madeBatch) {
			m.path, m.right = nil, wordOf(right)
			for i := 0; i < n; i++ {
				m.path = append(m.path, filled(byte(i+1)))
			}
		}
	}
	kept := func(change func(m *madeBatch)) func(*madeBatch) {
		return func(m *madeBatch) {
			m.rootKept = true
			change(m)
		}
	}
	runBatchCases(t, sharedRan, []batchCase{
		{"call-word-0", leaf, false, inCall(0)},
		{"call-word-1", leaf, false, inCall(1)},
		{"call-word-2", leaf, false, inCall(2)},
		{"call-word-3", "refused statement_account", false, inCall(3)},
		{"call-word-4", leaf, false, inCall(4)},
		{"call-word-5", leaf, false, inCall(5)},
		{"call-word-6", leaf, false, inCall(6)},
		{"call-word-7", leaf, false, inCall(7)},
		{"call-word-8", leaf, false, inCall(8)},
		{"call-word-9", leaf, false, inCall(9)},
		{"another-leaf-under-the-root", leaf, false, func(m *madeBatch) { m.rootKept = true; flip(&m.leaf[5], 0) }},
		{"section-of-the-call", leaf, false, func(m *madeBatch) {
			m.calledSection = func(b []byte) []byte { b[7*32] ^= 1; return b }
		}},
		{"section-of-415-bytes", "verified", true, func(m *madeBatch) { m.calledSection = func(b []byte) []byte { return b[:415] } }},

		{"leaf-of-319-bytes", "verified", true, func(m *madeBatch) { m.leafBytes = func(b []byte) []byte { return b[:319] } }},
		{"leaf-of-352-bytes", "verified", true, func(m *madeBatch) {
			m.leafBytes = func(b []byte) []byte { return append(b, make([]byte, 32)...) }
		}},

		{"no-step", "verified", false, steps(0, 0)},
		{"six-steps", "verified", false, steps(6, 0x2a)},
		{"six-steps-all-right", "verified", false, steps(6, 0x3f)},
		{"seven-steps", "verified", true, steps(7, 0)},
		{"side-of-step-0", leaf, false, kept(func(m *madeBatch) { flip(&m.right, 31) })},
		{"side-of-step-1", leaf, false, kept(func(m *madeBatch) { m.right[31] ^= 2 })},
		{"side-of-no-step", "verified", true, kept(func(m *madeBatch) { m.right[31] ^= 4 })},
		{"side-of-no-step-far-up", "verified", true, kept(func(m *madeBatch) { m.right[0] = 1 })},
		{"side-without-steps", "verified", true, steps(0, 1)},
		{"a-step-changed", leaf, false, kept(func(m *madeBatch) { flip(&m.path[1], 0) })},
		{"steps-swapped", leaf, false, kept(func(m *madeBatch) { m.path[0], m.path[1] = m.path[1], m.path[0] })},
		{"a-step-less", leaf, false, kept(func(m *madeBatch) { m.path, m.right = m.path[:1], wordOf(lastEight(m.right)&1) })},
		{"a-step-more", leaf, false, kept(func(m *madeBatch) { m.path = append(m.path, word{}) })},

		{"to-another-contract", "verified", true, func(m *madeBatch) { m.leafTo = to(otherAddress) }},
		{"another-function", "verified", true, func(m *madeBatch) { m.leafInput = func(b []byte) []byte { b[0] ^= 1; return b } }},
		{"a-byte-after", "verified", true, func(m *madeBatch) { m.leafInput = func(b []byte) []byte { return append(b, 0) } }},
		{"wrapped-and-another-root", "verified", true, kept(func(m *madeBatch) { m.leafTo = to(otherAddress); flip(&m.section[11], 0) })},
		{"wrapped-and-another-word-3", "verified", true, func(m *madeBatch) { m.leafTo = to(otherAddress); flip(&m.leaf[3], 0) }},
		{"another-hash-of-the-header", "verified", false, inLeaf(5, turned(0))},

		{"transaction", "refused intent_proven_log", false, inLeaf(0, turned(0))},
		{"account", "refused statement_account", false, inLeaf(1, turned(0))},
		{"entry", "refused leaf_mismatch", false, inLeaf(2, turned(0))},
		{"height-0", "refused header_height", false, inLeaf(4, set(0))},
		{"height-wide", "refused header_height", false, inLeaf(4, wideWord)},
		{"height-anywhere", "verified", false, inLeaf(4, set(5))},
		{"place-wide", "refused statement_range", false, inLeaf(7, wideWord)},
		{"rules-not-listed", "refused executor_version", false, inLeaf(8, set(9|3<<16))},
		{"rules-not-named", "refused executor_version", false, inLeaf(8, set(0))},
		{"rules-wide", "refused executor_version", false, inLeaf(8, func(w *word) { w[27] = 1 })},

		{"flag-6", "verified", false, inLeaf(9, set(13|64))},
		{"flag-6-wrapped", "verified", true, func(m *madeBatch) { m.leaf[9], m.leafTo = wordOf(13|64), to(otherAddress) }},
		{"flag-1", "refused flags_unknown", false, inLeaf(9, set(13|2))},
		{"flag-4", "refused flags_unknown", false, inLeaf(9, set(13|16))},
		{"flag-7", "refused flags_unknown", false, inLeaf(9, set(13|128))},
		{"flag-6-far-up", "refused flags_unknown", false, inLeaf(9, func(w *word) { w[0] = 64 })},
		{"flag-6-far-up-wrapped", "refused flags_unknown", false, func(m *madeBatch) { m.leaf[9][0], m.leafTo = 64, to(otherAddress) }},
		{"flag-6-and-no-results", "refused flags_required", false, inLeaf(9, set(12|64))},
		{"flag-6-and-no-own-authority", "refused flags_required", false, inLeaf(9, set(9|64))},
		{"flag-6-and-unread", "refused unknown_fields", false, inLeaf(9, set(13|32|64))},
		{"flag-6-in-the-event-alone", leaf, false, func(m *madeBatch) { m.event = &[2]uint64{131081, 13 | 64} }},
		{"flag-6-in-the-payment-alone", leaf, false, func(m *madeBatch) { m.leaf[9], m.event = wordOf(13|64), &[2]uint64{131081, 13} }},
		{"flag-6-lost-by-a-later-proof", leaf, false, func(m *madeBatch) {
			m.first, m.leaf[9], m.event = 0, wordOf(13|64), &[2]uint64{131081, 13}
		}},
		{"flag-6-stays-in-a-later-proof", "verified", true, func(m *madeBatch) {
			m.first, m.leaf[9], m.event = 0, wordOf(13|32|64), &[2]uint64{131081, 13 | 64}
		}},
		{"first-with-another-record", leaf, false, func(m *madeBatch) { m.leaf[9], m.event = wordOf(12), &[2]uint64{131081, 13} }},
		{"first-with-other-rules", leaf, false, func(m *madeBatch) { m.leaf[8], m.event = wordOf(10), &[2]uint64{131081, 13} }},
	})
}

// TestBatchTime: the time of the payment is that of its leaf, and not that of T (ZKEV1.md 6.1b, Headers).
func TestBatchTime(t *testing.T) {
	const week = 604800
	number := func(n uint64) *uint64 { return &n }
	at := func(from func(end uint64) uint64, change func(m *madeBatch)) func(*madeBatch) {
		return func(m *madeBatch) {
			m.leaf[6] = wordOf(from(notAfterOf(t, m)))
			change(m)
		}
	}
	same := func(*madeBatch) {}
	runBatchCases(t, sharedRan, []batchCase{
		{"another-time", "verified", false, func(m *madeBatch) { m.leaf[6] = wordOf(lastEight(m.leaf[6]) + 1) }},
		{"another-time-in-the-core", "refused leg_time", false, func(m *madeBatch) { m.legTime = number(lastEight(m.leaf[6]) + 1) }},
		{"time-of-T-in-the-core", "refused leg_time", false, func(m *madeBatch) {
			m.legTime, m.leaf[6] = number(lastEight(m.section[5])), wordOf(lastEight(m.section[5])-1)
		}},
		{"time-wide", "refused leg_time", false, inLeaf(6, wideWord)},
		{"another-time-in-the-event", "refused batch_leaf", false, payLog(func(l *synthLog) { l.data[63] ^= 1 })},
		{"another-hash-in-the-event", "refused batch_leaf", false, payLog(func(l *synthLog) { l.data[0] ^= 1 })},
		{"another-time-in-the-event-wrapped", "refused leg_time", false, func(m *madeBatch) {
			m.leafTo = to(otherAddress)
			payLog(func(l *synthLog) { l.data[63] ^= 1 })(m)
		}},
		{"a-segment-is-missing", "unverifiable segment_missing", false, func(m *madeBatch) { // nothing behind it is judged
			m.legTime = number(lastEight(m.leaf[6]) + 1)
			m.core = func(a object) { a["steps"].(object)["updates"].(object)["segments"] = []any{slotKey(7)} }
		}},
		{"seven-days", "verified", false, at(func(end uint64) uint64 { return end - week }, same)},
		{"seven-days-and-a-second", "refused time_rule", false, at(func(end uint64) uint64 { return end - week - 1 }, same)},
		{"seven-days-and-a-second-wrapped", "refused time_rule", false, at(func(end uint64) uint64 { return end - week - 1 },
			func(m *madeBatch) { m.leafTo = to(otherAddress) })},
	})
}

func notAfterOf(t testing.TB, m *madeBatch) uint64 {
	in, err := parseIntent(unhex(headerText(at(m.s.core(), "intent", "transaction"))))
	if err != nil {
		t.Fatal(err)
	}
	legs, _ := parseIndex(in.items[0])
	return legs[0].notAfter
}

// TestBatchProof: the call of proveBatch (ZKEV1.md 6.1b, 4).
func TestBatchProof(t *testing.T) {
	word0 := func(i int, f func(*word)) func(*madeBatch) {
		return func(m *madeBatch) { m.public = func(w []word) []word { f(&w[i]); return w } }
	}
	chains := func(ids ...uint64) func(*madeBatch) {
		return func(m *madeBatch) {
			m.chains = nil
			for _, n := range ids {
				m.chains = append(m.chains, wordOf(n))
			}
		}
	}
	many := func(n int) []uint64 {
		out := []uint64{84532}
		for i := 1; i < n; i++ {
			out = append(out, 90000+uint64(i))
		}
		return out
	}
	runBatchCases(t, sharedRan, []batchCase{
		{"statement", "refused statement_id", false, word0(0, turned(0))},
		{"statement-of-one-payment", "refused statement_id", false, word0(0, func(w *word) { *w = statementIDs[5] })},
		{"guest-version-0", "refused guest_version", false, word0(1, set(0))},
		{"guest-version-5", "refused guest_version", false, word0(1, set(5))},
		{"guest-version-wide", "refused guest_version", false, word0(1, turned(0))},
		{"other-sections", "refused batch_section", false, word0(2, turned(0))},
		{"public-values-longer", "verified", true, func(m *madeBatch) { m.public = func(w []word) []word { return append(w, word{}) } }},
		{"public-values-shorter", "verified", true, func(m *madeBatch) { m.public = func(w []word) []word { return w[:2] } }},

		{"the-third-of-five", "verified", false, func(m *madeBatch) { m.before, m.after = 2, 2 }},
		{"the-last-of-eight", "verified", false, func(m *madeBatch) { m.before = 7 }},
		{"nine", "verified", true, func(m *madeBatch) { m.after = 8 }},
		{"a-byte-after-the-sections", "verified", true, func(m *madeBatch) { m.rest = []byte{1} }},
		{"no-whole-second-section", "verified", true, func(m *madeBatch) { m.rest = make([]byte, 415) }},
		{"another-index", "refused batch_section", false, func(m *madeBatch) { m.before, m.after, m.index = 1, 1, wordOf(2) }},
		{"an-index-too-far", "verified", true, func(m *madeBatch) { m.index = wordOf(1) }},
		{"an-index-wide", "verified", true, func(m *madeBatch) { m.index = word{0: 1} }},

		{"one-chain", "verified", false, chains(84532)},
		{"32-chains", "verified", false, chains(many(32)...)},
		{"33-chains", "refused statement_chain", false, chains(many(33)...)},
		{"no-chain", "refused statement_chain", false, chains()},
		{"another-chain", "refused statement_chain", false, chains(5)},
		{"chains-fall", "refused statement_chain", false, chains(84532, 5)},
		{"a-chain-twice", "refused statement_chain", false, chains(84532, 84532)},
		{"hash-of-another-list", "refused statement_chain", false, func(m *madeBatch) { m.listKept = true; flip(&m.section[12], 0) }},
		{"the-chain-itself", "refused statement_chain", false, func(m *madeBatch) { m.listKept = true; m.section[12] = wordOf(84532) }},
		{"hash-of-another-list-wrapped", "verified", true, func(m *madeBatch) {
			m.listKept, m.batchTo = true, to(otherAddress)
			flip(&m.section[12], 0)
		}},

		{"proofs-do-not-hold", "refused proof_invalid", false, func(m *madeBatch) { m.good = false }},
		{"proofs-out-of-reach", "verified", true, func(m *madeBatch) { m.good, m.batchTo = false, to(otherAddress) }},
		{"proof-A-longer", "verified", true, func(m *madeBatch) { m.proofs = func(a, _ *[]byte) { *a = append(*a, 0) } }},
		{"proof-A-shorter", "verified", true, func(m *madeBatch) { m.proofs = func(a, _ *[]byte) { *a = (*a)[1:] } }},
		{"proof-B-longer", "verified", true, func(m *madeBatch) { m.proofs = func(_, b *[]byte) { *b = append(*b, 0) } }},
		{"proof-B-shorter", "verified", true, func(m *madeBatch) { m.proofs = func(_, b *[]byte) { *b = (*b)[1:] } }},
		{"another-function", "verified", true, func(m *madeBatch) { m.batchInput = func(b []byte) []byte { b[0] ^= 1; return b } }},
		{"a-byte-after", "verified", true, func(m *madeBatch) { m.batchInput = func(b []byte) []byte { return append(b, 0) } }},
		{"both-out-of-reach", "verified", true, func(m *madeBatch) { m.leafTo, m.batchTo = to(otherAddress), to(otherAddress) }},

		// Two faults: the first in the order of the text names the refusal.
		{"order-event-before-section", "refused batch_section", false, func(m *madeBatch) {
			flip(&m.section[0], 0)
			payLog(func(l *synthLog) { flip(&l.topics[2], 0) })(m)
		}},
		{"order-place-before-section", "refused batch_section", false, func(m *madeBatch) { m.place = "one-block-after"; flip(&m.section[0], 0) }},
		{"order-partition-before-anchor", "refused chain_id_hash", false, func(m *madeBatch) { flip(&m.section[0], 0); flip(&m.section[1], 0) }},
		{"order-anchor-before-ranges", "refused statement_anchor", false, func(m *madeBatch) { wideWord(&m.section[2]); flip(&m.section[1], 0) }},
		{"order-section-before-leaf", "refused batch_section", false, func(m *madeBatch) { m.section[10] = word{}; inCall(0)(m) }},
		{"order-leaf-before-proof", "refused batch_leaf", false, func(m *madeBatch) { inCall(0)(m); word0(0, turned(0))(m) }},
		{"order-id-before-version", "refused statement_id", false, func(m *madeBatch) {
			m.public = func(w []word) []word { flip(&w[0], 0); flip(&w[1], 0); return w }
		}},
		{"order-version-before-sections", "refused guest_version", false, func(m *madeBatch) {
			m.public = func(w []word) []word { flip(&w[2], 0); flip(&w[1], 0); return w }
		}},
		{"order-sections-before-chains", "refused batch_section", false, func(m *madeBatch) { chains(5)(m); word0(2, turned(0))(m) }},
		{"order-chains-before-proofs", "refused statement_chain", false, func(m *madeBatch) { chains(5)(m); m.good = false }},
		{"order-proofs-before-words", "refused proof_invalid", false, func(m *madeBatch) { m.good = false; flip(&m.leaf[1], 0) }},
		{"order-words-before-steps", "refused statement_account", false, func(m *madeBatch) { flip(&m.leaf[1], 0); flip(&m.section[3], 0) }},
		{"order-steps-before-time", "refused header_hash", false, func(m *madeBatch) { wideWord(&m.leaf[6]); flip(&m.section[3], 0) }},
	})
}

// TestBatchProofReal: without the stand-in of these tests the two proofs are judged by the real check.
func TestBatchProofReal(t *testing.T) {
	m := openBatch(t, sharedRan)
	if a := m.make(t).verify(t, Options{}); said(a) != "refused selector" {
		t.Errorf("invented proofs: %s", said(a))
	}
}

// TestBatchNotRun: the state of a payment that was proven in a batch and did not run (ZKEV1.md 6.1b, 9.2 checks 6 and 7).
func TestBatchNotRun(t *testing.T) {
	record := func(change func(s *[5]word)) func(*madeBatch) { return func(m *madeBatch) { m.record = change } }
	client := func(change func(s *[3]word)) func(*madeBatch) { return func(m *madeBatch) { m.client = change } }
	const other = "refused anchor_record"
	cases := []batchCase{
		{"as-it-is", "verified", false, func(m *madeBatch) {}},
		{"time", other, false, record(func(s *[5]word) { flip(&s[4], 31) })},
		{"time-wide", other, false, record(func(s *[5]word) { flip(&s[4], 0) })},
		{"no-time", other, false, record(func(s *[5]word) { s[4] = word{} })},
		{"time-of-T", other, false, func(m *madeBatch) {
			m.leaf[6] = wordOf(lastEight(m.section[5]) - 1)
			m.record = func(s *[5]word) { s[4] = m.section[5] }
		}},
		{"account", other, false, record(func(s *[5]word) { flip(&s[0], 0) })},
		{"entry", other, false, record(func(s *[5]word) { flip(&s[1], 0) })},
		{"account-id", other, false, record(func(s *[5]word) { flip(&s[2], 0) })},
		{"no-record", other, false, record(func(s *[5]word) { s[3][7] = 0 })},
		{"flag-6-later", other, false, record(func(s *[5]word) { s[3][15] |= 64 })},
		{"flag-6", "verified", false, inLeaf(9, set(13|64))},
		{"flag-6-lost", other, false, func(m *madeBatch) {
			m.leaf[9], m.record = wordOf(13|64), func(s *[5]word) { s[3][15] &^= 64 }
		}},
		{"start-not-held", "refused header_anchored", false, client(func(s *[3]word) { s[0] = word{} })},
		{"start-hash", "refused header_fork", false, client(func(s *[3]word) { flip(&s[0], 0) })},
		{"start-validators", "refused header_fork", false, client(func(s *[3]word) { flip(&s[1], 0) })},
		{"start-seconds", "refused header_fork", false, client(func(s *[3]word) { flip(&s[2], 31) })},
		{"start-nanos", "refused header_fork", false, client(func(s *[3]word) { flip(&s[2], 23) })},
		{"wrapped", "verified", true, func(m *madeBatch) { m.leafTo, m.batchTo = to(otherAddress), to(otherAddress) }},
		{"wrapped-and-the-account-id-of-the-record", other, false, func(m *madeBatch) { m.leafTo = to(otherAddress); flip(&m.leaf[3], 0) }},
		{"not-the-first", "refused intent_proven_log", false, func(m *madeBatch) { m.first = 0 }},
		{"low-height", "verified", false, inLeaf(4, set(1))},
		{"height-0", "refused header_height", false, inLeaf(4, set(0))},
	}
	for _, hide := range []struct{ name, slot string }{{"time-not-shown", "ab" + strings.Repeat("00", 27)}} {
		cases = append(cases, batchCase{hide.name, "unverifiable state", false, func(m *madeBatch) {
			// A mark in the slot tells its node from others. What is not shown is not judged.
			m.record = func(s *[5]word) { s[4][0] = 0xab }
			m.hidden = func(n string) bool { return strings.Contains(n, hide.slot) }
		}})
	}
	runBatchCases(t, sharedNotRun, cases)
}

// TestRecordTime5: the fifth slot of the record is there for every row of version 5, also when the payment was proven alone.
func TestRecordTime5(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(slots map[word]word, key word)
	}{
		{"version-4-without-its-node", "", func(s map[word]word, k word) { s[k] = word{0: 0xab, 31: 77} }},
		{"as-it-is", "", func(map[word]word, word) {}},
		{"another", "anchor_record", func(s map[word]word, k word) { w := s[k]; w[31] ^= 1; s[k] = w }},
		{"wide", "anchor_record", func(s map[word]word, k word) { w := s[k]; w[0] = 1; s[k] = w }},
		{"none", "anchor_record", func(s map[word]word, k word) { delete(s, k) }},
	} {
		tx, anchor := word{5}, address{9}
		packed := word{7: 1, 31: 3}
		copy(packed[8:16], []byte{0, 2, 0, 9, 0, 0, 0, 13})
		slots := map[word]word{recordSlot(tx, 0): {1}, recordSlot(tx, 1): {2}, recordSlot(tx, 2): {4}, recordSlot(tx, 3): packed, recordSlot(tx, 4): wordOf(77)}
		c.change(slots, recordSlot(tx, 4))
		root, all := synthState(map[address]synthAccount{anchor: {code: word{3}, slots: slots}})
		version := uint64(5)
		if strings.HasPrefix(c.name, "version-4") { // a record of version 4 has four slots, and nobody asks for a fifth
			version = 4
			var shown []string
			for _, n := range all {
				if !strings.Contains(n, "ab"+strings.Repeat("00", 30)+"4d") {
					shown = append(shown, n)
				}
			}
			if len(shown) != len(all)-1 {
				t.Fatal("the node of the fifth slot is not found")
			}
			all = shown
		}
		nodes := &nodeSet{hexes: bareHex(all)}
		if err := nodes.open(); err != nil {
			t.Fatal(err)
		}
		ev := &proofEvent{first: true}
		ev.words[3], ev.words[7], ev.words[9], ev.words[11], ev.words[12] = wordOf(3), word{1}, word{2}, wordOf(131081), wordOf(13)
		v := &verifier{a: &Answer{}, c: &core{txHash: tx, time: 77}, account: word{4}, stmt: &statement{words: ev.words, event: ev},
			row: &deployment{version: version, anchor: anchor, anchorCode: word{3}}}
		if err := v.checkAnchorRecord(&stateView{w: &block{}, proof: newStateProof(root, nodes)}); (err == nil) != (c.want == "") || (err != nil && nameOf(err) != c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.want == "" && (nodes.unused() || len(v.unverified) > 0) {
			t.Errorf("%s: a slot of the record was not read, or one too many", c.name)
		}
	}
}

// TestBatchPrograms: the ids of the two programs of P_batch in a row for version 5 (ZKEV1.md 5.1).
func TestBatchPrograms(t *testing.T) {
	ids := []string{"batchProgramA", "batchProgramB", "intentProgramA", "intentProgramB"}
	parse := func(change func(five, four object)) error {
		s := &v5Set{}
		readV5(t, "files.json", s)
		list := s.full(t, s.Lists[0]).(object)
		var five, four object
		for _, d := range at(list, "releases", 0, "deployments").([]any) {
			if row := d.(object); row["statementVersion"] != nil {
				five = row
			} else {
				four = row
			}
		}
		change(five, four)
		_, err := ParseReleaseList(canonicalBytes(t, list))
		return err
	}
	if err := parse(func(_, _ object) {}); err != nil {
		t.Fatal(err)
	}
	for i, a := range ids {
		if parse(func(five, _ object) { delete(five, a) }) == nil {
			t.Errorf("a row without %s", a)
		}
		if parse(func(five, _ object) { five[a] = nil }) == nil {
			t.Errorf("%s is null", a)
		}
		for _, b := range ids[i+1:] {
			if parse(func(five, _ object) { five[a] = five[b] }) == nil {
				t.Errorf("%s is %s", a, b)
			}
		}
		for _, b := range ids[2:] {
			if parse(func(five, four object) { five[a] = four[b] }) == nil {
				t.Errorf("%s is %s of version 4", a, b)
			}
		}
	}
	for _, a := range ids[:2] {
		if parse(func(five, four object) { four[a] = five[a] }) == nil {
			t.Errorf("a row for version 4 with %s", a)
		}
	}
}

// TestBatchBlock: the block of the section is one that the answer rests on, and a finality proof for it gets its header.
func TestBatchBlock(t *testing.T) {
	s := openBatch(t, sharedRan).make(t)
	a := s.verify(t, Options{prove: standInProofs(true)})
	if len(a.Blocks) != 3 || a.Blocks[2].Role != "batch" || a.Blocks[1].Role != "the proof" {
		t.Fatalf("the blocks are %v", a.Blocks)
	}
	hash := a.Blocks[2].Hash
	o := Options{prove: standInProofs(true), ReleaseList: s.list}
	for _, b := range a.Blocks[:2] {
		o.TrustedBlocks = append(o.TrustedBlocks, TrustedBlock{"84532", b.Hash})
	}
	if b, err := Verify(s.bytes(t), o); err != nil || said(b) != "unverifiable block_authentication" {
		t.Errorf("nobody names the block of the section: %v %v", b, err)
	}
	s.file["additions"] = []any{object{"block": hash, "core": slotKey(0), "evidence": "0x01", "format": "zkev-add/1", "kind": "finality", "level": 2}}
	asked := false
	o.Finality = moduleFunc(func(c FinalityClaim) (Judgement, string) {
		h := keccak(c.Header)
		asked = h == c.Hash && hexOf(h[:]) == hash
		return Holds, "a stand-in"
	})
	if b, err := Verify(s.bytes(t), o); err != nil || said(b) != "verified" || !asked {
		t.Errorf("a finality proof for the block of the section: %v %v, asked %v", b, err, asked)
	}
}
