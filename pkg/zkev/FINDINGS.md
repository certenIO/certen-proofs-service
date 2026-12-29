# Findings of the second implementation of zkev/1

This package was written from `ZKEV1.md` (draft 9), `public-inputs.md`, the refusal list and the two schemas alone. Each entry names
a place where the text had more than one reading, or where text and vectors differed. After that the two verifiers were compared
on files with two faults and with random changes, and each entry got **one rule**. The rule is what the verifier in TypeScript
0.7.0 does, wherever the text allows it, as files and answers are out there. "TS differs" marks the places where it does not
follow the text. The numbers are those of the first round.

## A. Text and vectors

1. **`authority_not_given` (8).** As the text says: on every answer about a file without that addition. The vectors leave the name out,
   and the test adds it. In a refused answer the name can be missing (entry 29).
2. **`effects_format` (7.5, 5).** For every leg that **ran** under a release that names an asserter. A leg that did not run has no
   effects under any release.
3. **What the creation of the kernel in D switches off (7.4, Adiri).** Only "the parent is too late".
4. **`evidenceHash` for a wrong container (8).** `segments` is read before the core, so a fault there gives `null`. A fault in `additions`
   leaves the hash.
5. **`actionKey`, `outcome`, `effects` (8)** are `null` together.

## B. Order

6. **Additions (3).** One after the other in the order of the file, all rules for one before the next is looked at: `kind` is text
   (`format`), it is known (`addition_unknown`), the shape (`format`), the sizes (`too_large`), the lists of `slots` (`format`), the core
   (`addition_core`), the place after the one before (`format`).
7. **Two unknown additions (3).** The first one ends the check, so the second is never seen.
8. **Two additions `authority` (3).** `authority_form`, in step 14, after `finality`.
9. **`kernel_url`, `kernel_build`, `kernel_address`, `kernel_source` (7.2)**, in this order.
10. **Groth16 (6.3).** All checks of proof A up to its equation, then all of proof B.
11. **A step without a proof and with a wrong statement (6.4).** `step_statement`, then `stack_missing`.
12. **CONTROL files (9.3).** Each file by itself in the order of the file, with the form of its changes; then the elements in the order of
    the chain; then a file that nobody asks for.
13. **A row before the named one with the same anchor (9.2, 5).** Judged only where the state shows the record. In version 5
    `canonical_choice` before the element is looked at. In version 4 the element first. *TS differs:* in version 4 it lets the
    file pass when the element is good (`TestTwinRow4`).
14. **The words that a wrapped call does not show (6.2)** are passed over.

## C. Missing parts: what is still judged

15. **After a missing segment (6.4).** The walk ends there: updates first, then each backfill. What stands before it was judged, and
    nothing behind it is.
16. **A later proof whose record is not shown (9.2, 5).** Its row is passed over, and the element that names the row with it. *TS differs:*
    it takes the element for the next row, and refuses a file that is not wrong (`TestHiddenRow`).
17. **`node_unused` of a records file (9.4).** Judged unless a segment is missing, file by file after `step_not_needed`. A read that met a
    missing node leaves the nodes that it used unused.
18. **A CONTROL file and no state (9.3).** Nothing is added to the `state` that is missing anyway.

## D. Not said

19. **External segment files that nobody names** are passed over. One name both inside and outside: they hold the same bytes.
20. **Nodes (2.2, A.1).** A walk judges what it meets: the node, its path, the child it follows, the value it ends at. Other children
    and the size of a node are not judged. The nonce and the balance of an account are not read.
21. **`creationHash`.** That it is the hash of `creationCode` is not checked. A wrong one shows as `kernel_address`.
22. **The file of the release list ends in a line feed**, and its hash is over the canonical bytes without it. Two are no list.
23. **`rules_not_examined` for a leg that did not run (8).** By the record directly after the event.
24. **Work that a file can ask for.** At most 4,096 steps and 64 records files, else `too_large` (`TestStepLimits`). *TS differs:* it has no
    limit yet.
25. **`--payment` of the command line.** A file about another payment gives no answer (exit 3), as it says nothing against the file.
    The command line in TypeScript has no such option.
26. **Finality evidence.** An interface (`FinalityModule`). The command has no module, so a proof there is `finality_not_judged`.

## E. What this program does not judge

27. **`authority` (9.6, annex B)** is out of its scope. A file with it gets `approvers: not_shown`, a line under `checks`, and
    `authority_not_given` under `notShown`.
28. **Version 5 of the statement** is tested with the files that the other verifiers share (`testdata/v5.zip`, from the commit 7ff4580 of
    the verifier in TypeScript) and with files made in `synth_test.go` and `batch_cases_test.go`. No true proof of version 5 or of a batch
    exists here, so a stand-in takes the proofs of the invented programs. The proofs of the steps are real.

## F. From the comparison

29. **A refused file.** Only `verdict`, `reason`, the hash and size, and the fields that are then empty have a rule. `release`, `trust`,
    `notShown` and `checks` hold what a verifier had met by then.
30. **`authorization_status` of a leg that ran (8, 7 and 8).** After the outcome and the three addresses, as the text has it. *TS differs:* it
    judges the status inside the outcome.
31. **`not_proven` (8).** Whenever `intentProven` is not `true`, also when it is `null` because the outcome is open
    (`TestProvenAndOpen`). *TS differs:* it looks at the status and at the blocks only. The top answer is the same.
32. **The zero address is no verifier (7.4)**, so removing it is `epoch_history` (`TestRemoveNobody`). *TS differs:* it takes a free place for it.
33. **The launch set (7.4).** One code hash for each verifier, at most four, none twice and none zero, else `epoch_history`. No kernel can be
    made with another. *TS differs:* it cuts the longer list off, which only a made-up creation can show.
34. **Addresses in topics (A.5)** are the low 20 bytes. The others are not judged.
35. **The order of a node set (2.2)** is judged when the set is opened, directly after the header of its block. A set that is never opened
    is not judged.
36. **An event (7.3).** Header, nodes, transaction and receipt, `node_unused`, the log; then the rules for its log; then `transaction_chain`; then
    where it stands.
37. **The elements of `epochs` against D (7.4, 9.3).** In the replay an element is below D's number or carries D's hash. That number and hash
    belong together is judged with its receipt.
38. **`finality_not_judged` (9.1).** A check names it only when nobody else speaks for the block. `notShown` has it in any case.

## G. A payment of a batch (6.1b)

39. **A log that is `IntentInBatch` in its name only.** With another number of topics or words, another address or another transaction it is
    not that event, so the payment is not one of a batch, and a key `batch` is `authorization_form`.
40. **Where the key `batch` is judged.** After all rules for the event of the proof, also in a row for version 4. For a leg that is not
    proven it is judged with the other keys, in step 8.
41. **The proofs of a batch come before the words of the payment.** Step 10 of section 8 has the words first, 6.1b the proofs. 6.1b is the
    rule for a batch.
42. **`blocks` (8)** does not say where `batch` stands. Here it is the last one, directly after `the proof`: that is when it is first needed.
43. **`checked_by_contract` (8)** is there for every payment of a batch, also when the leg did not run, as 6.1b says. The table of section 8
    names only legs that ran.
44. **Word 7 of the section** has no rule in 6.1b, so nothing is judged of it, not even its width.
45. **The time of the payment above 64 bits** is `leg_time`, as no `leg.time` can be equal to it.
46. **A missing segment (6.4).** `leg_time` and `time_rule` are not judged then, though the time of a payment of a batch does not come from
    the steps.
47. **Flags above 64 bits (6.1a).** Where the proof and the event say the same, there is no contradiction, and word 12 is `flags_unknown`.
    This verifier said `intent_proven_log` until it ran the shared files.
48. **`furtherApprovers` (8)** is told for every file that names a leg. This program does not judge the addition `authority`, so it says `not_shown` for each name,
    where the verifier in TypeScript can name the page. The names, and what is unreadable, are the same (`testdata/further-approvers.json`),
    and so are the words for a name (`testdata/further-words.json`).
