# Findings of the second implementation of zkev/1

This package was written from `ZKEV1.md` (draft 9), `public-inputs.md`, the refusal list and the two schemas alone, without the
verifier in TypeScript, the reference in Python or their reviews. Each entry names a place where the text has more than one
reading, or where text and vectors differ: the place, the readings, what the vectors of the room say, and what is done here.
"No vector" means that the 1,056 vectors of the room do not decide it: there the two verifiers may give different answers.

## A. Text and vectors differ

1. **`authority_not_given` (8, table of `notShown`).** Text: present when the file has no `authority` addition. Vectors: all 42
   lists of `notShown` lack it, on files without that addition. Likely the vectors were cut together with the authority part.
   *Here:* as the text says. The test wants the name on every file and nothing else beside the vector's list.
2. **`effects_format` (7.5, 5, REFUSALS).** Text of 7.5: when the release names an asserter **and a call of the payload targets
   it**. Text of 5: a named asserter is let through to section 7, "which answers `effects_format`". Vector
   `executed-cfdc0555/effect-asserter-named`: `effects_format`, though the one call goes to 0x2222… and the asserter is
   0xa7a7…. The form of a named asserter is in no text. *Here:* every leg under a release that names an asserter is
   `unverifiable{effects_format}`, also a leg that did not run (no vector for that).
3. **Which times the creation of the kernel in D switches off (7.4, Adiri).** Text: "The parent counts only when the kernel was
   not created in D", said of every time below. Vectors (`ends/the-kernel-is-made-in-a-first-block-that-is-earlier-…` and three
   more): that holds only for "too late". "The parent is later than D" and rule 1 count in any case. *Here:* as the vectors.
4. **`evidenceHash` for a wrong container (8).** Text: `null` when the file was refused "before a core of the right shape was
   found". Vectors: `null` for `segment-twice` and `file-unknown-key`, but the hash for any fault inside `additions`. So
   `segments` is read before the core and `additions` after it, which no text says. *Here:* so.
5. **The null of `actionKey`, `outcome`, `effects` (8).** The vectors have the three `null` together. The text says it of
   `outcome` only. *Here:* together.

## B. Order: which name a file with two faults gets

The order decides the top name, so two verifiers can differ on a file with two faults. No vector unless said.

6. **`addition_unknown`, `addition_core` and `format` (8, 1 and 2).** Is the shape of a known addition that stands after an unknown
   one judged first? *Here:* the shape of all known additions, then the first unknown kind, then `addition_core` in file order.
7. **Two unknown additions (3).** Their order inside one unknown kind has no rule, so a repeat cannot be judged. *Here:* they rise by
   kind; inside the kind nothing is asked.
8. **`authority_form` for two additions `authority` (3).** It is named in the rules of shape, and stands in step 14 of the order.
   *Here:* in step 1. Beyond shape and limits this program does not judge `authority`.
9. **`kernel_url` against `kernel_build` (7.2).** *Here:* the grammar first, then the build, the address and the source.
10. **Inside Groth16 (6.3 against 8).** 6.3 has one list for both stacks; 8 says "proof A, proof B". *Here:* the list of 6.3 over both
    stacks. So a wrong selector of B comes before a false proof A. The pair vectors agree.
11. **A step whose proof is `null` and whose statement is wrong (6.4).** *Here:* `step_statement` first, then `stack_missing`.
12. **Several wrong CONTROL files (9.3).** "In the order of the chain" fits files that an element names. *Here:* every file is opened in
    file order (`receipt`, `transaction_chain`, wrong log, second file), then the elements are compared in chain order.
13. **A row before the named one with the same anchor (9.2, 5).** `proof_event_missing` and `canonical_choice` both apply. Vector
    `second-adapter-shown`: `proof_event_missing` first. *Here:* the element is asked for and judged, then `canonical_choice`.
14. **The words that a wrapped call does not show (6.2).** *Here:* 0, 1, 2, 5, 6, 13 and 14 are passed over, and word 4 has no hash to
    compare. The others are judged in the order of their numbers.

## C. Missing parts: what is still judged

15. **After a missing segment (6.4, 8).** *Here:* the files given for the later segments are still checked for hash, format and cut.
    The steps in them, the named heights behind them and `step_not_needed` are not.
16. **A later proof whose record is not shown (9.2, 5).** *Here:* its event is judged all the same, as it is wrong under any record.
    Its block is not among `blocks` (vector `proof-that-no-record-asks-for-and-a-record-not-shown`).
17. **`node_unused` of a records file (9.4).** *Here:* judged unless a segment is missing. A records file in which a node is missing shows
    nothing: `step_record_missing`, and it is `step_not_needed` when it shows no header at all.
18. **A CONTROL file and no state (9.3).** For a leg that did not run the answer is `unverifiable{state}`, which is there anyway.

## D. Not said

19. **External segment files that nobody names.** `step_not_needed` speaks of a `zkev-file/1`. *Here:* a file from outside that no path
    names is passed over. One name both inside and outside: the one inside counts.
20. **Nodes below 32 bytes (2.2, A.1).** A listed node of less than 32 bytes that is not the root can never be asked for by its hash:
    `node_unused`. An embedded child of 32 bytes or more: no form of a trie. Children that the walk does not follow are only checked to be
    empty, a hash or a list.
21. **`creationHash`.** That it is the hash of `creationCode` is not a rule of the list, and the vectors have lists where it is not. A
    wrong one shows as `kernel_address`. *Here:* not checked.
22. **The file of the release list ends in a line feed**, and its hash is over the canonical bytes without it. *Here:* one line feed at
    the end is taken. Two are no list.
23. **`rules_not_examined` for a leg that did not run (8).** "The anchor's record" can be the one after the event or the one in W, and a
    later proof can make it normal. *Here:* the one after the event, as for a leg that ran.
24. **Work that a file can ask for.** Records files times wrapped steps grows as a product. *Here:* above 1,048,576 readings the answer is
    `too_large`. Direct steps cost two pairings each and are bounded by the size of the file alone: a file of 64 MiB can hold
    20,000 and more, which takes minutes. A limit on steps in the text would help both verifiers.
25. **`--payment` of the command line.** The text does not say what a file about another payment gives. *Here:* no answer (exit 3), as it
    says nothing against the file. A refused file keeps exit 1, and one without an outcome exit 2.
26. **Finality evidence.** How it is judged is outside the texts of the room. *Here:* an interface (`FinalityModule`). The command has no
    module, so a proof there is `finality_not_judged`.

## E. What this program does not judge

27. **`authority` (9.6, annex B)** is out of its scope. A file with it gets `approvers: not_shown`, a line under `checks`, and
    `authority_not_given` under `notShown`. No vector of the room has such an addition, so none is left out by name.
28. **Version 5 of the statement and `slots`** have no vector in the room. They are tested with files made in `synth_test.go`, by the
    reading of one person. No true proof of version 5 exists here, so a direct call is tested up to the pairing.
