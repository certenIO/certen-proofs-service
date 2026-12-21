"""Makes state_vectors_f.json: cases of state_vectors.json changed as the vectors of C08 change whole files, for the names of zkev/1 section F
that CheckState gave otherwise (outcome_form, state_events). Each case names the C08 vectors (packages/verify/test/fixtures/zk/core-vectors.json)
whose change it makes; zkev_ref.py gives those vectors the same name. state_vectors.json stays as it is: `supersedes` names the one case of it
whose answer section F changes, with the old answer, the new, and the C08 vectors that make the same change.
`rowOrder` holds cases of rule 15 that C08 has no vector of: the later proofs stand in the order of the release's rows, whatever the order of
their blocks. The worker's TestRule15LaterProofsInRowOrder makes such a whole file, which zkev_ref.py verifies, and refuses with proof_event_missing
when its two proofs are swapped.
usage: python make_section_f.py   (writes next to itself)
"""
import copy, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
V = json.load(open(os.path.join(HERE, "state_vectors.json"), encoding="utf-8"))
BY = {c["name"]: c for c in V["cases"]}
OLD = "the run of afterTx in a core that does not need it"


def at_w(c, event, first=None):
    x = {"number": c["state"]["number"], "hash": c["state"]["hash"], "event": event}
    if first is not None:
        x["first"] = first
    return x


def run(tx, leaf="Z"):
    return {"run": {"txHash": tx, "leaf": leaf, "verifier": "A1"}}


def proof(anchor, tx="leg"):
    return {"proof": {"anchor": anchor, "txHash": tx}}


def case(name, base, c08, want, change):
    c = copy.deepcopy(BY[base])
    change(c)
    c.pop("facts", None)  # the change makes it no honest case any more
    c.update(name=name, base=base, c08=c08, want=want)
    c.setdefault("releases", V["releases"])
    return c


def core_after_run(c):
    created = c["core"]["created"]
    c["core"]["afterRun"] = {"number": created["number"], "hash": created["hash"], "event": run("pre", "P")}


def later(*xs):
    return lambda c: c["state"].setdefault("later", []).extend(x(c) for x in xs)


def first_proof(f):
    return lambda c: f(c["state"]["later"][0])


N = "not-executed-"
CASES = [
    case("afterRun in the core of a leg without afterTx", "W later, nothing happened",
         [N + "window-not-proven-synthetic/after-tx-not-asked-for"], "outcome_form", core_after_run),
    case("afterRun in the core of a moved epoch, without afterTx", "D has the time of its parent",
         [N + "epoch-moved-synthetic/after-tx-not-asked-for"], "outcome_form", core_after_run),
    case(OLD, OLD, [N + "epoch-moved-with-an-after-tx-synthetic/after-tx-not-asked-for"], "outcome_form", lambda c: None),
    case("a later run of a transaction that nothing asks for", "W later, nothing happened",
         [N + "window-later-state-cfdc0555/after-tx-not-asked-for-later"], "state_events", later(lambda c: at_w(c, run("pre", "P")))),
    case("the moved epoch's afterTx ran after D, and it is shown", "epoch_moved needs no word about afterTx that ran by D",
         [N + "epoch-moved-before-the-earlier-leg-ran-synthetic/earlier-leg-ran-after-the-block-and-is-shown"], "state_events",
         lambda c: (later(lambda c: at_w(c, run("pre", "P")))(c), c["state"].update(afterUsed=True))),
    case("a later proof on an anchor that no record asks for", "the first proof is between D and W",
         [N + "window-later-state-cfdc0555/later-proof-not-asked-for"], "state_events", later(lambda c: at_w(c, proof("N2"), True))),
    case("a later proof of another transaction", "the first proof is between D and W",
         [N + "proven-after-the-block-cfdc0555/proof-of-another-intent"], "state_events", later(lambda c: at_w(c, proof("N1", "other"), True))),
    case("the later proof twice", "the first proof is between D and W",
         [N + "proven-after-the-block-cfdc0555/later-proof-twice"], "state_events", lambda c: c["state"]["later"].append(copy.deepcopy(c["state"]["later"][0]))),
    case("a later proof that is not the first", "the first proof is between D and W",
         [N + "proven-after-the-block-cfdc0555/later-proof-not-the-first", N + "proven-after-the-block-cfdc0555/later-proof-ledger-event-address"],
         "state_events", first_proof(lambda x: x.update(first=False))),
    case("a later proof from another address", "the first proof is between D and W",
         [N + "proven-after-the-block-cfdc0555/later-proof-address"], "state_events", first_proof(lambda x: x["event"]["proof"].update(anchor="N9"))),
    case("a later run of another hash", "another leaf under the leg's hash ran after D",
         [N + "hash-used-again-synthetic/later-use-of-another-hash"], "state_events", first_proof(lambda x: x["event"]["run"].update(txHash="other"))),
    case("a later CONTROL in the place of a run", "another leaf under the leg's hash ran after D",
         [N + "hash-used-again-synthetic/later-use-of-the-other-kind"], "state_events",
         first_proof(lambda x: x.update(event={"control": {"txHash": "leg", "leaf": "Z", "verifier": "A1", "newEpoch": "e"}}))),
    case("a run of the hash of a CONTROL leg", "a CONTROL with another leaf under the hash of a CONTROL leg, after D",
         [N + "control-hash-used-again-synthetic/later-run-shown-for-a-control-leg", N + "control-hash-used-again-synthetic/later-use-in-legrun-too"],
         "state_events", later(lambda c: at_w(c, run("leg")))),
]

P = N + "proven-after-the-block-cfdc0555/"
C = N + "control-hash-used-again-synthetic/"
OTHERS = [  # cases of state_vectors.json that section F names otherwise, as zkev_ref.py names the C08 vectors of the same change
    ("a second proof event after D does not hide the first", [P + "later-proof-not-the-first"]),
    ("a CONTROL that ran is shown as epoch_moved, explained by an EXECUTE of the same hash after D", [C + "later-run-shown-for-a-control-leg"]),
    ("a record at W whose proof event is missing, with the proof event of another hash shown", [P + "proof-of-another-intent"]),
    ("a CONTROL among the other logs after D", [N + "hash-used-again-synthetic/later-use-of-the-other-kind"]),
]
CASES += [case(n, n, c08, "state_events", lambda c: None) for n, c08 in OTHERS]
SUPER = [{"name": OLD, "was": BY[OLD]["want"], "now": "outcome_form", "c08": CASES[2]["c08"]}] + \
    [{"name": n, "was": BY[n]["want"], "now": "state_events", "c08": c08} for n, c08 in OTHERS]


def two_rows(order):
    def change(c):
        c["core"]["created"]["event"]["create"]["set"].append({"address": "A2", "codeHash": "adapter"})
        s = c["state"]
        s["slots"][1] = {"address": "A2", "codeHash": "adapter"}
        s["records"] = ["N1", "N2"]
        at = {"N1": ("14", 14), "N2": ("13", 13)}  # row 2 proves first
        s["later"] = [{"number": at[n][1], "hash": "b" + at[n][0], "first": True, "event": proof(n)} for n in order]
    return change


B = "the first proof is between D and W"
ROW_ORDER = [
    case("two later proofs in the order of the rows, the second row's in the earlier block", B, [], "", two_rows(["N1", "N2"])),
    case("two later proofs in the order of their blocks, not of the rows", B, [], "proof_event_missing", two_rows(["N2", "N1"])),
]

out = {"format": "certen-outcome-state-vectors-f/1", "source": V["format"], "nextEpoch": V["nextEpoch"], "cases": CASES,
       "supersedes": SUPER, "rowOrder": ROW_ORDER}
with open(os.path.join(HERE, "state_vectors_f.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
