package zkev

import "strings"

// The names of trust and notShown, and the sentences of the summary (ZKEV1.md 8).

func (v *verifier) fillTrust(end *failure) {
	a := v.a
	a.Trust = []string{"accumulate_consensus", "release_list", "target_chain_consensus"}
	if end != nil {
		return
	}
	trust := map[string]bool{}
	for _, b := range a.Blocks {
		if b.Basis == basisCaller {
			trust["block_from_caller"] = true
		}
	}
	trust["checked_by_contract"] = v.executed() || (v.stmt != nil && v.stmt.batch != nil)
	for _, s := range v.states {
		if s.foreign {
			trust["kernel_other_verifiers"] = true
		}
	}
	if v.proven() {
		trust["proof_systems"] = true
		trust["proof_checked_by_contract"] = v.stmt.wrapped() || v.stmt.behind
		trust["rules_not_examined"] = !v.normal()
	}
	a.Trust = nil
	for _, n := range []string{"accumulate_consensus", "block_from_caller", "checked_by_contract", "kernel_other_verifiers",
		"proof_checked_by_contract", "proof_systems", "release_list", "rules_not_examined", "target_chain_consensus"} {
		if trust[n] || trustText[n].always {
			a.Trust = append(a.Trust, n)
		}
	}
	judged := false
	for _, s := range a.ExpectedState {
		judged = judged || s.Result != slotNotShown
	}
	for _, n := range []struct {
		name string
		on   bool
	}{
		{"accumulate_not_proven", !v.proven()},
		{"authority_not_given", true},
		{"finality_not_judged", len(v.unjudged) > 0},
		{"leg_time_unproven", !v.proven()},
		{"release_list_older_than_block", v.d.time > v.list.readAt},
		{"slot_writer", judged},
		{"verifier_not_in_release", v.c.status == statusNotInRelease},
	} {
		if n.on {
			a.NotShown = append(a.NotShown, n.name)
		}
	}
}

type trustLine struct {
	always bool
	text   string
}

var trustText = map[string]trustLine{
	"accumulate_consensus":      {true, "the consensus of Accumulate: more than two thirds of its validators were honest."},
	"target_chain_consensus":    {true, "the consensus of the target chain."},
	"release_list":              {true, ""},
	"block_from_caller":         {false, "you, for the blocks that you named: that they are on the chain is not checked here."},
	"checked_by_contract":       {false, "the contracts of the target chain: the kernel, its verifier and the anchor checked what this program cannot see. Which other verifiers the account accepts is not said."},
	"kernel_other_verifiers":    {false, "whoever holds a verifier of this account that is not in the release: that party can also move this account."},
	"proof_checked_by_contract": {false, "the code of the anchor, which checked a proof whose bytes are not shown here."},
	"proof_systems":             {false, "that nobody can forge a proof of SP1 and of RISC Zero (two Groth16 circuits, the setups behind them, the curve BN254); that the programs named in the release list do what their specification says; and that the two verifying keys, which are built into this program and are not in the release list, are the right ones. The two are two proof systems and not two programs: here they share the code for the field, the curve and SHA-256. They are two implementations only together with the other verifier, in TypeScript."},
	"rules_not_examined":        {false, "that the rules by which Accumulate ran the block give the parts that the proof read the same meaning: the release list does not name them, or the ledger does not, or the results are missing, or the ledger held something that the program did not read."},
}

var notShownText = map[string]string{
	"accumulate_not_proven":         "that anyone signed the transaction, or that Accumulate holds it.",
	"authority_not_given":           "who approved the leg.",
	"finality_not_judged":           "whether a finality proof of the file holds: this verifier cannot judge it.",
	"leg_time_unproven":             "when Accumulate executed the transaction. The time of the leg is only stated.",
	"release_list_older_than_block": "what a newer release list says. The deciding block is later than the reading of the list used here.",
	"slot_writer":                   "which transaction of the block wrote a storage slot, and what the slot holds later. A value is the one after the whole block.",
	"verifier_not_in_release":       "anything about the authorisation: the leg goes through a verifier that the release does not hold.",
}

// headline claims no more than what is proven.
func (v *verifier) headline() string {
	c := v.c
	leg, tx, kernel := dec(c.legIndex), hexOf(c.txHash[:]), hexOf(c.kernel[:])
	did := " ran on account " + kernel + ", chain " + c.chainID + "."
	if !v.executed() {
		did = " did not run on account " + kernel + ", chain " + c.chainID + ", and can no longer run (" + c.reason + ")."
	}
	if v.proven() {
		return "Leg " + leg + " of Accumulate transaction " + tx + did
	}
	return "NOT SHOWN: that anyone signed transaction " + tx + ", or that Accumulate holds it. Leg " + leg +
		" of the file's transaction with this hash" + did
}

func (v *verifier) fillSummary() {
	a := v.a
	say := func(s string) { a.Summary = append(a.Summary, s) }
	switch {
	case a.Verdict == Refused:
		say("The file is refused (" + *a.Reason + "). It says nothing about the leg.")
		return
	case a.Verdict == Unverifiable && a.Outcome == nil:
		say("NOT VERIFIED (" + *a.Reason + "). The file does not show what became of the leg.")
		return
	case a.Verdict == Unverifiable:
		say("NOT VERIFIED (" + *a.Reason + "). What follows holds only if the missing part is as the file has it.")
	}
	say(v.headline())
	for _, line := range a.FurtherApprovers.lines(a.Verdict == Verified && a.IntentProven != nil && *a.IntentProven) {
		say(line)
	}
	for _, f := range a.Finality {
		rests := f.RestsOn
		if rests == "" {
			rests = "nothing that the module names"
		}
		say("Final at level " + dec(uint64(f.Level)) + ": block " + f.Block + ". It rests on " + rests + ".")
	}
	for _, n := range a.NotShown {
		say("Not shown: " + notShownText[n])
	}
	for _, n := range a.Trust {
		text := trustText[n].text
		if n == "release_list" {
			whose := "the one built into this program"
			if !v.embedded {
				whose = "the one that you gave"
			}
			text = "the release list " + a.ReleaseList.SHA256 + ", " + whose + ", read at " + a.ReleaseList.ReadAt +
				". A newer list may refuse what this one accepts."
		}
		say("Trusted: " + strings.TrimSpace(text))
	}
	if a.Outcome != nil {
		say("Not known: whether this outcome was corrected later. That stands on CERTEN's results account on Accumulate, which was not read here.")
	}
}
