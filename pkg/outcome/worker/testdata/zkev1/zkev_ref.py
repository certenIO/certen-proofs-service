#!/usr/bin/env python3
"""Reference verifier of zkev/1, written from spec/ZKEV1.md. It is the oracle of the vectors, not the product verifier.

usage: python zkev_ref.py <evidence.json> [--release-list file] [--trusted-block chainId:hash]... [--require name]...
exit: 0 verified and the intent is proven, 1 refused, 2 unverifiable, 3 no answer, 4 verified, but nobody showed that the intent was signed

Every rule is one call of need() or of Session.unver(). rule_kill.py switches each off in turn and shows that a vector notices.
"""
import json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bn254, release_list  # noqa: E402
from zkev_lib import *  # noqa: E402,F403

HERE = os.path.dirname(os.path.abspath(__file__))
STATEMENT_4 = sha256(b"ZKLC/P_intent/v4")
OLD_STATEMENTS = {sha256(b"ZKLC/P_intent/v%d" % i) for i in (1, 2, 3)}
STEP_3, AGG_1 = sha256(b"ZKLC/P_step/v3"), sha256(b"ZKLC/P_agg/v1")
KNOWN_FLAGS, KERNEL_FLAGS = 29, 12
STATEMENT_5 = sha256(b"ZKLC/P_intent/v5")
BATCH = sha256(b"ZKLC/P_batch/v1")
EXTRA_AUTHORITIES = 64  # word 12, only from a batch: the transaction names more authorities than the account has
RESULTS, UNKNOWN_FIELDS = 1, 32  # version 5
NO_CODE = keccak(b"")
ZERO = bytes(32)
T_PROVEN = keccak(b"IntentProven(bytes32,bytes32,bytes32,uint64,uint64,uint32,uint32)")
T_LEDGER = keccak(b"IntentLedgerHeaders(bytes32,uint64,bytes32,uint64,bytes32)")
T_LEDGER_5 = keccak(b"IntentLedgerHeader(bytes32,uint64,bytes32,bool)")
T_SECTION = keccak(b"BatchSectionAccepted(bytes32,bytes)")
T_IN_BATCH = keccak(b"IntentInBatch(bytes32,bytes32,bytes32,uint64)")
T_EXECUTED = keccak(b"Executed(bytes32,bytes32,address)")
T_CONTROL = keccak(b"ControlApplied(bytes32,bytes32,address,bytes32)")
T_CREATED = keccak(b"KernelCreated(string,string,bytes32,bytes32)")
T_ADDED, T_REMOVED = keccak(b"VerifierAdded(address,bytes32)"), keccak(b"VerifierRemoved(address)")
EMPTY = (bytes(20), ZERO)  # a free place in the verifier set
MAX_OPS = 4  # operations in one CONTROL

H32, ADDR, HEX = hexstr(32), hexstr(20), hexstr()
INCLUSION = {"header": HEX, "index": small(0, 1 << 31), "logIndex": small(0, 1 << 31), "nodes": [HEX]}
RECEIPT = {"anchor": H32, "entries": [{"hash": H32, "right": boolean}]}
CHANGE = Either({"add": ADDR, "codeHash": H32}, {"remove": ADDR})
EPOCHS = [{"blockHash": H32, "blockNumber": num(64), "changes": [CHANGE], "salt": H32, "txHash": H32}]
STEP = Kinds(
    direct={"kind": text, "from": num(64), "to": num(64), "programA": H32, "programB": H32, "proofA": Null(HEX), "proofB": Null(HEX), "publicValues": HEX},
    wrapped={"kind": text, "from": num(64), "to": num(64), "headerHash": H32, "nextValidatorsHash": H32, "seconds": num(64), "nanos": small(0, 10 ** 9 - 1)})
PATH = {"rest": [STEP], "segments": [H32], "to": num(64)}
STEPS = {"backfills": [PATH], "updates": PATH}
ADIRI = 2017  # the chain whose block time may run back where one of its epochs ends and the next begins (7.4)
SEGMENT = 100  # the steps in one segment file
SEGMENT_FILE = {"chainId": num(256), "format": oneof("zkev-seg/1"), "lightClient": ADDR, "steps": [STEP]}
AUTHORIZATION = {
    "status": oneof("proven_on_chain", "not_proven_on_chain", "verifier_not_in_release"),
    "adapter": Null(ADDR), "anchor": Null(ADDR), "lightClient": Null(ADDR), "event": Null(INCLUSION),
    "steps": Null(STEPS),
    "accumulateReceipt": Null(RECEIPT)}
CORE = {
    "format": oneof("zkev/1"),
    "release": {"id": text, "sha256": H32},
    "leg": {"chainId": num(256), "kernel": ADDR, "kind": small(1, 2), "legIndex": small(0, 15), "time": num(64), "txHash": H32},
    "intent": {"transaction": HEX},
    "kernel": {"creationHash": H32, "salt": H32, "principalUrl": text, "controlUrl": text, "launchVerifiers": [ADDR], "launchCodeHashes": [H32]},
    "authorization": Either(AUTHORIZATION, {**AUTHORIZATION, "batch": INCLUSION}),  # 6.1b
    "outcome": {
        "status": oneof("executed", "not_executed"),
        "reason": Null(oneof("epoch_moved", "after_tx_unused", "window_passed")),
        "block": HEX, "parent": Null(HEX), "event": Null(INCLUSION), "created": Null(INCLUSION), "epochs": EPOCHS, "afterRun": Null(INCLUSION)},
}
ADD = oneof("zkev-add/1")
ADDITIONS = {  # `control` and `hop` name no core: one file serves every core that asks for it
    "control": {"event": INCLUSION, "format": ADD, "kind": text},
    "hop": {"format": ADD, "from": num(64), "kind": text, "steps": [STEP], "to": num(64)},
    "records": {"block": HEX, "core": H32, "format": ADD, "kind": text, "nodes": [HEX]},
    "finality": {"block": H32, "core": H32, "evidence": HEX, "format": ADD, "kind": text, "level": small(0, 9)},
    "state": {"block": HEX, "core": H32, "epochEnds": Null({"after": [HEX], "before": [HEX]}), "format": ADD, "kind": text, "nodes": [HEX],
              "later": {"afterRun": Null(INCLUSION), "epochs": EPOCHS, "legRun": Null(INCLUSION), "proofs": [{"adapter": ADDR, "event": INCLUSION}]}},
}
# the place of an addition among those of its kind
ADDITION_KEY = {"control": lambda a: tuple(a["event"][k] for k in ("header", "index", "logIndex")), "finality": lambda a: (a["block"], a["level"]),
                "hop": lambda a: (int(a["from"]), int(a["to"])), "records": lambda a: (a["block"],), "state": lambda a: (a["block"],)}
ONLY_WEAKER = ("block_authentication", "finality_not_judged", "finality_level", "authority", "not_proven")
CANNOT = "cannot judge"  # what a finality module says about evidence of a kind, or of a chain, for which it has no rule or no pins
KEYS = {"risc0": tohex(bn254.risc0_key_digest()), "sp1": "0x" + bn254.KEYS["sp1"]["verifierHash"]}  # built in, not from the release list


class Session:
    def __init__(self):
        self.checks, self.trust, self.unverifiable = [], ["accumulate_consensus", "release_list", "target_chain_consensus"], []
        self.not_shown = []  # what the reader might take for shown
        self.actionKey = self.outcome = self.effects = self.release = self.D = None
        self.files, self.given, self.read = {}, set(), set()  # segment files; those in the container; those that a path names
        self.records, self.hops, self.hopped = [], {}, set()  # for wrapped steps: records files; {(from, to): steps}; the hops that a step asked for
        self.blocks = []  # (role, header): the blocks that must be authenticated (1.1)

    def ok(self, check, detail=""):
        self.checks.append({"id": check, "verdict": "ok", "reason": None, "detail": detail})

    def unver(self, check, reason, detail):
        self.unverifiable.append((reason, detail))
        self.checks.append({"id": check, "verdict": "unverifiable", "reason": reason, "detail": detail})

    def rests_on(self, role, h):
        if all(h["hash"] != x["hash"] for _, x in self.blocks):
            self.blocks.append((role, h))

    def fact(self, check, f):
        """run f on the state. A missing node is unverifiable, a malformed one is refused."""
        try:
            return f()
        except Missing as e:
            self.unver(check, "state", "no node %s" % e)
        except (ValueError, TypeError, IndexError) as e:
            raise Refused("state_form", check + ": " + str(e))
        return None


def read_header(raw, where):
    try:
        return decode_header(unhex(raw))
    except (ValueError, TypeError, IndexError) as e:
        raise Refused("header_rlp", where + ": " + str(e))


def inclusion(inc, where):
    """-> header, transaction, logs of a successful receipt"""
    h = read_header(inc["header"], where)
    nodes = Nodes(inc["nodes"], where)
    key = rlp_encode(minimal(inc["index"]))
    try:
        tx, rc = nodes.get(h["txs"], key), nodes.get(h["receipts"], key)
        need(tx is not None and rc is not None, "receipt", where + ": no transaction at this index")
        t = decode_envelope(tx)
        kind, good, logs = decode_receipt(rc)
        need(kind == t["type"], "receipt", where + ": type")
    except Missing as e:
        raise Refused("receipt", where + ": no node " + str(e))
    except (ValueError, TypeError, IndexError) as e:
        raise Refused("receipt", where + ": " + str(e))
    need(good, "receipt", where + ": the transaction failed")
    need(nodes.all_used(), "node_unused", where)
    need(inc["logIndex"] < len(logs), "receipt", where + ": no such log")
    return h, t, logs


_cache = {}


def cached(f, *a):
    k = (f.__name__,) + a
    if k not in _cache:
        _cache[k] = f(*a)
    return _cache[k]


def both_stacks(program_a, program_b, pv, proof_a, proof_b, where):
    need(proof_a is not None and proof_b is not None, "stack_missing", where)
    for f, program, proof in ((bn254.check_a, program_a, proof_a), (bn254.check_b, program_b, proof_b)):
        bad = cached(f, program, pv, proof)
        need(bad is None, bad, where)


def verify_core(core, lst, S, files):
    """files: the additions by kind"""
    adds = files["state"]
    ref, kern, auth, out = core["leg"], core["kernel"], core["authorization"], core["outcome"]
    # ---- 3 release
    S.release = dict(core["release"])
    rel = next((r for r in lst["releases"] if r["id"] == S.release["id"]), None)
    need(rel is not None, "release_unknown", S.release["id"])
    need(tohex(sha256(canonical(rel))) == S.release["sha256"], "release_unknown", "the hash is not that of " + S.release["id"])
    chain = int(ref["chainId"])
    rows = [r for r in rel["deployments"] if int(r["chainId"]) == chain]
    need(rows, "chain_not_in_release", ref["chainId"])
    S.actionKey = {k: ref[k] for k in ("chainId", "kernel", "kind", "legIndex", "txHash")}
    S.ok("release", rel["id"])

    # ---- 4 intent and leg
    try:
        tx_hash, principal, items, entry_hash = decode_transaction(unhex(core["intent"]["transaction"]))
    except (ValueError, IndexError) as e:
        raise Refused("intent_encoding", str(e))
    need(tohex(tx_hash) == ref["txHash"], "intent_mismatch", "the transaction hashes to " + tohex(tx_hash))
    try:
        legs = decode_index(items[0])
    except ValueError as e:
        raise Refused("index_invalid", str(e))
    need(len(items) == len(legs) + 1, "index_invalid", "item count")
    need(ref["legIndex"] < len(legs), "leg_mismatch", "no such leg")
    leg, kernel = legs[ref["legIndex"]], unhex(ref["kernel"])
    need(leg["chainId"] == chain, "leg_mismatch", "chain")
    need(leg["kernel"] == kernel, "leg_mismatch", "kernel")
    need(leg["kind"] == ref["kind"], "leg_mismatch", "kind")
    proven, executed = auth["status"] == "proven_on_chain", out["status"] == "executed"
    if executed and proven:  # a release adapter opens every item (KernelAdapterV4.open)
        need(all(len(x) != 64 for x in items), "item_64_bytes")
        need(all(keccak(x) == y["payloadHash"] for x, y in zip(items[1:], legs)), "leaf_mismatch", "a payload is not the one the index names")
    S.ok("intent", "leg %d of %d" % (ref["legIndex"], len(legs)))

    # ---- 5 kernel
    need(url_ok(kern["principalUrl"]) and url_ok(kern["controlUrl"]), "kernel_url")
    build = next((b for b in rel["kernels"] if b["creationHash"] == kern["creationHash"]), None)
    need(build is not None, "kernel_build", kern["creationHash"])
    args = constructor_args(kern["principalUrl"], kern["controlUrl"], [unhex(x) for x in kern["launchVerifiers"]],
                            [unhex(x) for x in kern["launchCodeHashes"]])
    address = keccak(b"\xff" + unhex(build["deployer"]) + unhex(kern["salt"]) + keccak(unhex(build["creationCode"]) + args))[12:]
    need(address == kernel, "kernel_address", "the construction gives " + tohex(address))
    ids = {1: sha256(kern["principalUrl"][6:].encode()), 2: sha256(kern["controlUrl"][6:].encode())}
    need(principal == (kern["principalUrl"] if leg["kind"] == 1 else kern["controlUrl"]), "kernel_source", principal)
    leaf = leaf_of(leg, ids[leg["kind"]], tx_hash)
    S.ok("kernel", "address from its construction")

    # ---- 6 the deciding block
    D = S.D = read_header(out["block"], "outcome.block")
    S.rests_on("the deciding block", D)
    if D["timestamp"] > int(lst["readAt"]):
        S.not_shown.append("release_list_older_than_block")
    need((out["parent"] is None) == executed, "outcome_form", "parent")
    need((out["created"] is None) == executed, "outcome_form", "created")
    need((out["event"] is None) != executed, "outcome_form", "event")
    parent = None
    if not executed:
        parent = read_header(out["parent"], "outcome.parent")
        need(parent["hash"] == D["parent"], "parent_link")
    past = [r for r in lst["releases"] if int(r["validFrom"]) <= D["timestamp"]]
    force = max(past or lst["releases"][:1], key=lambda r: int(r["validFrom"]))  # before the first one, the first one
    need(force["id"] == rel["id"], "release_not_in_force", "in force: " + force["id"])
    S.ok("block", "number %d" % D["number"])

    # ---- 7 outcome
    by_adapter = {r["adapter"]: r for r in rows}
    is_ours = lambda r: (unhex(r["adapter"]), unhex(r["adapterCodeHash"]))
    ours = {is_ours(r) for r in rows}
    adapter = exec_tx = chosen = None
    views = []
    if executed:
        need(out["reason"] is None and out["epochs"] == [] and out["afterRun"] is None, "outcome_form", "executed")
        check_controls(files["control"], [], kernel, chain, S)
        adapter, exec_tx = check_executed(out, leg, kernel, tx_hash, leaf, chain, D, S)
        S.trust.append("checked_by_contract")
        S.ok("outcome", "executed")
    else:  # the order is that of C07 section 11, item 11
        need(out["reason"] is not None, "outcome_form", "not executed")
        need(out["afterRun"] is None or leg["afterTx"] != ZERO, "outcome_form", "afterRun without afterTx")
        if not adds:
            S.unver("state", "state", "the file holds no state proof, so nothing shows that the leg did not run")
        views = [open_view(a, D, S) for a in adds]
        check_times(chain, D, parent)
        created = check_created(out["created"], kernel, chain, D, S)
        who, codes = [[unhex(x) for x in kern[k]] for k in ("launchVerifiers", "launchCodeHashes")]
        history = History(launch_set(who, codes, kernel), created)
        code = bytearray(unhex(build["runtimeCode"]))
        for offsets, i in ((build["principalHashOffsets"], 1), (build["controlHashOffsets"], 2)):
            for o in offsets:
                code[o:o + 32] = ids[i]
        replay(out["epochs"], history, None, D, S, kernel)
        for v in views:
            check_history(v, history, keccak(bytes(code)), kernel, leg, tx_hash, D, S)
            if not all_ours([x for x in v["kernel"]["set"] if None not in x], ours):
                S.trust.append("kernel_other_verifiers")
        leaves = check_controls(files["control"], [x for h in [history] + [v["history"] for v in views] for x in h.controls], kernel, chain, S, bool(adds))
        for v in views:
            check_unused(v, kernel, leg, tx_hash, leaf, leaves, chain, S)
        check_after(out, views, leg, kernel, chain, D, S)
        need(D["timestamp"] >= int(ref["time"]), "before_leg", "the deciding block is older than the leg")
        check_not_executed(out, leg, int(ref["time"]), D, parent, history, chain)
        for v in views:
            check_ends(v["ends"], out["reason"], leg, int(ref["time"]), D, parent, history, chain, S)
        chosen = history.sets[history.epochs.index(leg["epoch"]) if leg["epoch"] in history.epochs else -1]
        S.ok("outcome", "not executed: " + out["reason"])

    # ---- 8 adapter, anchor, light client
    claimed = (auth["adapter"], auth["anchor"], auth["lightClient"])
    row = None
    if proven:
        S.trust.append("proof_systems")
        need(None not in claimed and None not in (auth["event"], auth["steps"]) and auth["accumulateReceipt"] is None, "authorization_form")
        need(claimed[0] in by_adapter, "adapter_not_in_release", claimed[0])
        row = by_adapter[claimed[0]]
        need(claimed[1] == row["anchor"], "anchor_not_in_release", claimed[1])
        need(claimed[2] == row["lightClient"], "light_client_not_in_release", claimed[2])
    else:
        need(claimed == (None, None, None) and auth["event"] is None and auth["steps"] is None and auth["accumulateReceipt"] is not None and "batch" not in auth,
             "authorization_form")
    if executed:
        need(auth["status"] == ("proven_on_chain" if adapter in by_adapter else "verifier_not_in_release"), "authorization_status", "the leg ran through " + adapter)
        need(not proven or adapter == claimed[0], "canonical_choice", "the leg ran through another release adapter")
    for v in views:
        check_records(v, auth, tx_hash, chain, [r for r in rows if is_ours(r) in chosen], S)
    if proven:
        need(executed or is_ours(row) in chosen, "authorization_status", "the kernel did not trust this adapter")
        steps = [auth["steps"]["updates"]] + auth["steps"]["backfills"]
        asked = sum(len(p["rest"]) + 100 * len(p["segments"]) for p in steps) + sum(len(x["steps"]) for x in files["hop"])
        need(asked <= 4096 and len(files["records"]) <= 64, "too_large", "%d steps, %d records files" % (asked, len(files["records"])))
        S.records, S.hops = [Record(x, S) for x in files["records"]], {(x["from"], x["to"]): x["steps"] for x in files["hop"]}
        facts = check_proven(out["event"], auth, leg, int(ref["time"]), executed, row, tx_hash, entry_hash, ids[leg["kind"]], principal, chain, D, S)
        for v in views:
            check_anchored(v, facts, int(ref["time"]), row, tx_hash, ids[leg["kind"]], S)
    else:
        need(executed or (auth["status"] == "not_proven_on_chain") == all_ours(chosen, ours), "authorization_status", "the verifier set says otherwise")
        check_receipt(auth["accumulateReceipt"], tx_hash)
        S.not_shown += ["accumulate_not_proven", "leg_time_unproven"]
        need(not files["records"] and not files["hop"] and not S.given, "step_not_needed", "records, hops or segments for a leg without steps")
        if auth["status"] == "verifier_not_in_release":
            S.not_shown.append("verifier_not_in_release")
            S.ok("authorization", "not judged: the kernel's verifier is not in this release")
        else:
            S.ok("authorization", "not proven on this chain at or before the deciding block")
    for v in views:
        if v["whole"]:
            need(v["state"].nodes.all_used(), "node_unused", "state")
        S.ok("state", "at block %d" % v["W"]["number"])

    # ---- 12 effects
    if not executed:
        S.effects = {"declaration": None, "verdict": "not_executed", "which": [], "why": None}
    elif rel["effectAsserter"] is None:
        S.effects = {"declaration": None, "verdict": "no_effect_declared", "which": [], "why": None}
    else:
        S.unver("effects", "effects_format", "this version cannot read effect declarations")
    S.outcome = {"authorization": auth["status"], "leaf": tohex(leaf), "reason": out["reason"], "status": out["status"],
                 "block": {"hash": tohex(D["hash"]), "number": str(D["number"]), "timestamp": str(D["timestamp"])},
                 "transaction": None if exec_tx is None else tohex(exec_tx)}


def open_view(add, D, S):
    """one `state` addition: its block W, the state of W, and what happened between D and W. whole: no node was missing so far"""
    W = read_header(add["block"], "state.block")
    S.rests_on("the block of the state", W)
    need(W["number"] > D["number"] or W["hash"] == D["hash"], "state_before_block", "a block before the deciding one, or another with its number")
    ends = add["epochEnds"] and {k: [read_header(x, "state.epochEnds") for x in add["epochEnds"][k]] for k in ("before", "after")}
    for x in (ends["before"] + ends["after"]) if ends else ():
        S.rests_on("an end of the chain's epoch", x)
    return {"W": W, "ends": ends, "state": State(W["state"], Nodes(add["nodes"], "state")), "later": add["later"], "whole": True, "kernel": None}


def look(v, S, check, f):
    """a fact from the state of W, or None when a node is missing"""
    got = S.fact(check, f)
    v["whole"] = v["whole"] and got is not None
    return got


def check_history(v, history, code, kernel, leg, tx_hash, D, S):
    """the CONTROLs by D and those up to W lead to the epoch and to the four verifier slots of W, as the kernel stores them"""
    later, W = v["later"], v["W"]
    ks = {k: look(v, S, "kernel_state", lambda f=f: f(v["state"])) for k, f in kernel_parts(kernel, leg, tx_hash).items()}
    ks = v["kernel"] = in_places(ks)
    need(ks["code"] in (None, code), "kernel_code", "no code, or other code")
    h = v["history"] = replay(later["epochs"], history.copy(), D, W, S, kernel)
    for x in [later["afterRun"], later["legRun"]] + [x["event"] for x in later["proofs"]]:
        need(x is None or is_later(read_header(x["header"], "a later event"), D, W), "epoch_history", "an event on the wrong side of the deciding block")
    need(ks["epoch"] in (None, h.epochs[-1]), "epoch_history", "the history ends at another epoch")
    need(all(x in (None, y) for a, b in zip(ks["set"], h.sets[-1], strict=True) for x, y in zip(a, b)), "epoch_history", "the history ends at another verifier set")


def check_controls(files, wanted, kernel, chain, S, all_named=True):
    """9.3: the receipts of the CONTROLs. wanted: (element, the epoch that the chain gives, the set before it and after it), in the order of the chain -> {hash: leaf}.
    all_named: nothing is missing that could name another one"""
    have, leaves = {}, {}
    for f in files:
        _, log, logs = found = kernel_log(f["event"], "the receipt of a CONTROL", "control_receipt", kernel, T_CONTROL, 3, chain)
        need(log["topics"][1] not in have, "control_receipt", "two files for one CONTROL")
        have[log["topics"][1]] = found, changes_before(logs, f["event"]["logIndex"], kernel)
    for x, epoch, before, now in wanted:
        tx_hash = unhex(x["txHash"])
        if tx_hash not in have:
            S.unver("control_receipt", "control_receipt_missing", "no file for the CONTROL " + x["txHash"])
            continue
        (h, log, _), changes = have[tx_hash]
        need((h["hash"], h["number"]) == (unhex(x["blockHash"]), int(x["blockNumber"])), "control_receipt", "from another block than the core names")
        need(log["data"][32:] == epoch, "control_receipt", "the CONTROL leads to another epoch")
        need(changes == x["changes"], "control_receipt", "other changes of the verifiers, or in another order")
        asked = lambda some: any(v != EMPTY and bytes(12) + v[0] == log["topics"][2] for v in some)
        need(asked(before), "control_receipt", "certified by none of the verifiers before it")
        need(not removes(x) or asked(now), "control_receipt", "a removal certified by a verifier that is gone after it")
        leaves[tx_hash] = log["data"][:32]
    need(not all_named or set(have) <= {unhex(x["txHash"]) for x, *_ in wanted}, "control_receipt", "a file that no CONTROL in the core or the state asks for")
    return leaves


def changes_before(logs, at, kernel):
    """the kernel's changes of its verifiers since the CONTROL, or the creation, before this one in the same transaction"""
    mine = [(i, y) for i, y in enumerate(logs[:at]) if y["address"] == kernel and y["topics"]]
    since = max([i for i, y in mine if y["topics"][0] in (T_CONTROL, T_CREATED)], default=-1)
    out = []
    for i, y in mine:
        if i > since and y["topics"][0] in (T_ADDED, T_REMOVED):
            added = y["topics"][0] == T_ADDED
            need(len(y["topics"]) == 2 and len(y["data"]) == (32 if added else 0), "control_receipt", "a change of another form")
            who = tohex(y["topics"][1][12:])
            out.append({"add": who, "codeHash": tohex(y["data"])} if added else {"remove": who})
    return out


def check_unused(v, kernel, leg, tx_hash, leaf, leaves, chain, S):
    """the leg's own replay slot. Another verifier of the kernel can use the same hash for something else, after D"""
    run, ks = v["later"]["legRun"], v["kernel"]
    need(run is None or leg["kind"] == 1, "state_events", "a later CONTROL is in `epochs`, not in `legRun`")
    shown = run is not None or (leg["kind"] == 2 and any(unhex(x["txHash"]) == tx_hash for x in v["later"]["epochs"]))
    if ks["used"] is not None:
        need(ks["used"] == ZERO or shown, "replay_slot_set", "the leg ran")
        need(ks["used"] == word(1) or not shown, "replay_slot_set", "a run is shown, and the state does not hold the hash as used")
    other = leaves.get(tx_hash) if leg["kind"] == 2 else None
    if run is not None:
        other = run_of(run, "a later run of the same hash", kernel, T_EXECUTED, tx_hash, "state_events", chain, S)[1]
    need(other != leaf, "replay_slot_set", "the leg itself ran")


def check_after(out, views, leg, kernel, chain, D, S):
    """whether the leg named by afterTx had run by D: its slot in the state of W, and the one event that set it"""
    T = "after_tx_unproven"
    asks = out["reason"] != "epoch_moved" and leg["afterTx"] != ZERO
    if out["afterRun"] is not None:
        x = run_of(out["afterRun"], "the run of afterTx", kernel, T_EXECUTED, leg["afterTx"], T, chain, S)[0]
        need(is_by(x, D), T, "after the deciding block")
    for v in views:
        run = v["later"]["afterRun"]
        need(asks or run is None, "state_events", "no use for `afterRun`")
        if asks:
            shown = (out["afterRun"] is not None) + (run is not None)
            ran = look(v, S, "after_tx", lambda v=v: v["state"].slot(v["state"].account(kernel), keccak(keccak(word(1) + leg["afterTx"]) + word(12))))
            need(ran is None or ran == word(shown), T, "the slot and the events shown disagree")
        if run is not None:
            run_of(run, "the run of afterTx", kernel, T_EXECUTED, leg["afterTx"], T, chain, S)


def kernel_parts(kernel, leg, tx_hash):
    """what the state says of the kernel, each slot on its own: {name: how to read it}"""
    slot = lambda key: lambda st: st.slot(st.account(kernel), key)
    out = {"code": lambda st: (st.account(kernel) or {"code": b""})["code"], "epoch": slot(1), "used": slot(keccak(keccak(word(leg["kind"]) + tx_hash) + word(12)))}
    return {**out, **{i: slot(i) for i in range(2, 10)}}


def in_places(ks):
    """the eight slots of the verifiers as four places. None: not shown"""
    return dict({k: ks[k] for k in ("code", "epoch", "used")}, set=[(ks[i] and ks[i][12:], ks[i + 4]) for i in range(2, 6)])


def read_kernel(st, kernel, leg, tx_hash):
    return in_places({k: f(st) for k, f in kernel_parts(kernel, leg, tx_hash).items()})


def all_ours(members, ours):
    """every verifier of the set is an adapter of the release, by address and code hash"""
    return all(v == EMPTY or v in ours for v in members)


def is_later(h, D, W):
    """h comes after D and not after W, if its number is true"""
    return D["number"] < h["number"] < W["number"] or (h["hash"] == W["hash"] and W["hash"] != D["hash"])


def is_by(h, D):
    """h is D or comes before it, if its number is true"""
    return h["number"] < D["number"] or h["hash"] == D["hash"]


def kernel_log(inc, where, reason, kernel, topic0, topics, chain, S=None):
    """-> header, log, logs: the event `topic0` of this kernel. S: the answer rests on its block. A CONTROL's block is named in the core"""
    h, t, logs = inclusion(inc, where)
    log = logs[inc["logIndex"]]
    need(log["address"] == kernel and log["topics"][:1] == [topic0] and len(log["topics"]) == topics, reason, where + ": not this event of this kernel")
    need(t["chainId"] in (None, chain), "transaction_chain", where)
    if S:
        S.rests_on(where, h)
    return h, log, logs


class History:
    """the kernel's epochs, the verifier set during each, the block of its creation and of every CONTROL. `before`: CONTROLs in blocks before D.
    `controls`: the elements with the epoch that each gives, and the set before and after each"""

    def __init__(self, launch, created):
        self.epochs, self.sets, self.before, self.blocks = [ZERO], [(launch + [EMPTY] * 4)[:4]], 0, [created]
        self.controls = []

    def copy(self):
        h = History([], None)
        h.epochs, h.sets, h.before, h.blocks = list(self.epochs), list(self.sets), self.before, list(self.blocks)
        return h


def may_come(who, code, now, kernel):
    """7.4: what the kernel asks of each verifier that comes, as far as a file shows it"""
    need(all(v[0] != who for v in now), "epoch_history", "a verifier is added that was there")
    need(who not in (EMPTY[0], kernel), "epoch_history", "the zero address or the kernel itself as a verifier")
    need(code not in (ZERO, keccak(b"")), "epoch_history", "a verifier with the code hash of an address without code")


def launch_set(who, codes, kernel):
    need(1 <= len(who) == len(codes) <= 4, "epoch_history", "not one to four verifiers, each with a code hash")
    out = []
    for v in zip(who, codes):
        may_come(*v, out, kernel)
        out.append(v)
    return out


def replay(epochs, h, after, until, S, kernel):
    """7.4: CONTROLs in their order. With after=None: those up to D (`until`). Else those after D (`after`), up to W"""
    h.controls = []
    for x in epochs:
        now, head = list(h.sets[-1]), {"hash": unhex(x["blockHash"]), "number": int(x["blockNumber"])}
        S.rests_on("a CONTROL", head)
        need(h.blocks[-1]["number"] <= head["number"], "epoch_history", "the CONTROLs are not in the order of the chain")
        need(is_by(head, until) if after is None else is_later(head, after, until), "epoch_history", "a CONTROL on the wrong side of the deciding block")
        h.blocks.append(head)
        h.before += after is None and head["hash"] != until["hash"]
        need(len(x["changes"]) <= MAX_OPS, "epoch_history", "more changes than one CONTROL can make")
        for y in x["changes"]:
            who = unhex(y["add"] if "add" in y else y["remove"])
            if "add" in y:
                may_come(who, unhex(y["codeHash"]), now, kernel)
                need(EMPTY in now, "epoch_history", "a fifth verifier")
                now[now.index(EMPTY)] = (who, unhex(y["codeHash"]))
            else:
                place = next((i for i in range(4) if now[i][0] == who), None)
                need(place is not None and who != EMPTY[0], "epoch_history", "a verifier is removed that was not there")
                now[place] = EMPTY
        need(not removes(x) or any(v != EMPTY for v in now), "epoch_history", "a CONTROL that leaves no verifier")
        h.epochs.append(keccak(h.epochs[-1] + unhex(x["salt"]) + unhex(x["txHash"])))
        h.sets.append(now)
        h.controls.append((x, h.epochs[-1], h.sets[-2], now))
    return h


def removes(x):
    return any("remove" in y for y in x["changes"])


def read_record(st, row, tx_hash, full=False, get=lambda f: f()):
    """the anchor's record. get: how to take one slot. None: not shown. A record whose flag byte is not 1 is none, whatever else is there"""
    at = lambda: st.account(unhex(row["anchor"]))
    base = keccak(tx_hash + word(0))
    s3 = get(lambda: st.slot(at(), plus(base, 3)))
    r = {"exists": None, "height": None, "index": None, "flags": None, "executor": None}
    if s3 is not None:
        r = {"exists": s3[7] == 1, "height": int.from_bytes(s3[24:], "big"), "index": int.from_bytes(s3[16:24], "big"),
             "flags": int.from_bytes(s3[12:16], "big"), "executor": int.from_bytes(s3[8:12], "big")}
    if full:
        r["code"] = get(lambda: tohex((at() or {"code": b""})["code"]))
        if r["exists"] is not False:
            r["account"], r["commitment"], r["accountId"] = [get(lambda i=i: st.slot(at(), plus(base, i))) for i in range(3)]
        if r["exists"] and "rules" in row:
            r["time"] = get(lambda: st.slot(at(), plus(base, 4)))
    return r


def check_receipt(r, h):
    for e in r["entries"]:
        x = unhex(e["hash"])
        h = sha256(h + x) if e["right"] else sha256(x + h)
    need(tohex(h) == r["anchor"], "accumulate_receipt")


def check_executed(out, leg, kernel, tx_hash, leaf, chain, D, S):
    """-> the adapter in the log, and the transaction"""
    need(out["event"]["header"] == out["block"], "event_block")
    _, t, logs = inclusion(out["event"], "outcome.event")
    log = logs[out["event"]["logIndex"]]
    need(log["address"] == kernel, "executed_log", "address")
    need(log["topics"][:1] == [T_EXECUTED if leg["kind"] == 1 else T_CONTROL] and len(log["topics"]) == 3, "executed_log", "event")
    need(log["topics"][1] == tx_hash, "executed_log", "transaction hash")
    need(log["data"][:32] == leaf, "executed_log", "leaf")
    need(t["chainId"] in (None, chain), "transaction_chain")
    need(leg["notBefore"] <= D["timestamp"] <= leg["notAfter"], "window_rule")
    adapter = tohex(log["topics"][2][12:])
    S.ok("kernel_call", "direct" if is_kernel_call(t, kernel, leg["kind"]) else "wrapped")
    return adapter, t["hash"]


def check_created(event, kernel, chain, D, S):
    h, _, _ = kernel_log(event, "the kernel's creation", "created_log", kernel, T_CREATED, 1, chain, S)
    need(is_by(h, D), "kernel_not_created", "the kernel is younger than the deciding block")
    return h


def check_times(chain, D, parent):
    need(parent["timestamp"] <= D["timestamp"] or (chain == ADIRI and D["epoch"] > 0), "block_time_invalid", "the deciding block is older than the block before it")


def check_not_executed(out, leg, born, D, parent, h, chain):

    def dead(time, controls):
        """C2: why the leg can never run after a block with this time and so many CONTROLs, or None. One block has one answer"""
        if leg["epoch"] in h.epochs[:controls]:
            return "epoch_moved"
        if time <= leg["notAfter"]:
            return None
        return "window_passed" if leg["afterTx"] == ZERO or out["afterRun"] is not None else "after_tx_unused"
    now = dead(D["timestamp"], len(h.epochs) - 1)
    need(out["reason"] == now, "outcome_reason", "the reason at this block is %s" % now)
    need(out["afterRun"] is None or now == "window_passed", "outcome_form", "this reason has no use for `afterRun`")
    # the block before decides, unless the kernel was not there yet
    before = dead(parent["timestamp"], h.before)
    if chain == ADIRI and now == "epoch_moved" and before != "epoch_moved":
        before = None  # whether time alone had ended it for good is judged by check_ends
    need(parent["timestamp"] < born or h.blocks[0]["hash"] == D["hash"] or not before, "canonical_choice", "an earlier block decides")


def check_ends(ends, reason, leg, born, D, parent, h, chain, S):
    """7.4, Adiri: the deciding block is the lowest that is dead for good. Time alone ends a leg for good only when the next epoch of the chain
    starts too late for it as well"""
    up = lambda x: x["timestamp"] >= born and x["timestamp"] > leg["notAfter"]
    here = h.epochs.index(leg["epoch"]) if leg["epoch"] in h.epochs[:-1] else None
    left = None if here is None else h.blocks[here + 1]["number"]  # the block in which the kernel left the leg's epoch
    moved, first = reason == "epoch_moved", False
    ask_before = ask_after = False
    if chain == ADIRI:
        first = bool(ends) and len(ends["before"]) == 2 and ends["before"][1]["hash"] == D["hash"]
        was_up = moved and h.blocks[0]["hash"] != D["hash"] and up(parent)
        ask_before = D["epoch"] > 0 and ((left is not None and left < D["number"]) or was_up or parent["timestamp"] > D["timestamp"])
        ask_after = not moved or (was_up and not first)
    if not (ask_before or ask_after):
        need(ends is None, "epoch_edges", "nobody asks for the ends of an epoch")
        return
    if ends is None:
        S.unver("epoch_ends", "epoch_edges_missing", "the ends of the chain's epoch %d are not shown" % D["epoch"])
        return
    for asked, pair, e in ((ask_after, ends["after"], D["epoch"]), (ask_before, ends["before"], D["epoch"] - 1)):
        need(len(pair) == (2 if asked else 0), "epoch_edges", "a pair of blocks too many, or one that is missing")
        if asked:
            a, b = pair
            need(a["number"] + 1 == b["number"] and a["hash"] == b["parent"], "epoch_edges", "not two blocks in a row")
            need((a["epoch"], b["epoch"]) == (e, e + 1), "epoch_edges", "not the end of epoch %d" % e)
    need(first or parent["timestamp"] <= D["timestamp"], "block_time_invalid", "older than the block before it, inside an epoch")
    if ask_after:
        if moved:
            need(not up(ends["after"][1]), "canonical_choice", "the block before was the end of it")
        else:
            need(up(ends["after"][1]), "block_time_invalid", "the leg can still run in the next epoch")
    need(not (first and was_up and up(D)), "canonical_choice", "the last block of the epoch before was the end of it")
    if ask_before and left is not None:
        a = ends["before"][0]
        need(left > a["number"] or a["timestamp"] < born, "canonical_choice", "the kernel had left the epoch by the last block of the epoch before")


def judge_ends(v):
    """an ends vector: the rule of check_ends alone, with blocks given by their numbers, times and epochs, as C07 has them"""
    S, block = Session(), lambda x: {"number": x[0], "hash": x[1], "parent": x[2], "timestamp": x[3], "epoch": x[4]}
    D, parent, leg = block(v["block"]), {"timestamp": v["parentTime"]}, {"epoch": v["leftAt"] and ZERO or b"never left", "notAfter": v["notAfter"], "afterTx": ZERO}
    h = History([], {"number": v["created"], "hash": D["hash"] if v["created"] == D["number"] else "created"})
    if v["leftAt"]:
        h.epochs, h.blocks, h.before = [ZERO, b"next"], h.blocks + [{"number": v["leftAt"]}], int(v["leftAt"] < D["number"])
    ends = v["ends"] and {k: [block(x) for x in v["ends"][k]] for k in ("before", "after")}
    try:
        check_times(ADIRI, D, parent)
        need(D["timestamp"] >= v["time"], "before_leg")
        check_not_executed({"reason": v["reason"], "afterRun": None}, leg, v["time"], D, parent, h, ADIRI)
        check_ends(ends, v["reason"], leg, v["time"], D, parent, h, ADIRI, S)
    except Refused as e:
        return "refused", e.reason
    return ("unverifiable", S.unverifiable[0][0]) if S.unverifiable else ("verified", None)


def run_of(event, where, kernel, topic0, tx_hash, reason, chain, S):
    """-> header, leaf: the kernel's event for this hash"""
    h, log, _ = kernel_log(event, where, reason, kernel, topic0, 3, chain, S)
    need(log["topics"][1] == tx_hash, reason, "another transaction")
    return h, log["data"][:32]


def check_records(v, auth, tx_hash, chain, rows, S):
    """6.5: the first row of the kernel's set whose anchor held a record at D. A record made after D is shown as such"""
    left, shown = list(v["later"]["proofs"]), []
    for r in rows:
        if r["adapter"] == auth["adapter"]:
            break  # check_anchored compares it
        got = read_record(v["state"], r, tx_hash, get=lambda f: look(v, S, "anchor_state", f))
        if got["exists"] is None and left and left[0]["adapter"] == r["adapter"]:
            left.pop(0)  # whether the anchor asks for this event is not shown
        if not got["exists"]:
            continue
        if "rules" in r:  # two adapters, one anchor: one event, for the first of them
            need(all(x["adapter"] != auth["adapter"] or x["anchor"] != r["anchor"] for x in rows), "canonical_choice", "an adapter before this one has the same anchor")
            if r["anchor"] in shown:
                continue
            shown.append(r["anchor"])
        need(left and left[0]["adapter"] == r["adapter"], "proof_event_missing", "an anchor holds a record, and its first event is not shown")
        nxt = first_proof(left.pop(0)["event"], r, tx_hash, chain, "state_events", S)[3]
        need("rules" not in r or nxt["data"][64:] == word(1), "state_events", "not the first proof")
        need(all(x["adapter"] != auth["adapter"] or x["anchor"] != r["anchor"] for x in rows), "canonical_choice", "an adapter before this one has the same anchor")
    need(not v["whole"] or not left, "state_events", "a proof that no record asks for")


def first_proof(event, row, tx_hash, chain, reason, S):
    """-> header, transaction, log, log after it: the first IntentProven of this anchor for this hash. In version 5: one that made or changed the record; the last word of the log after it says whether it was the first"""
    anchor, new = unhex(row["anchor"]), "rules" in row
    h, tx, logs = inclusion(event, "proof")
    i = event["logIndex"]
    log = logs[i]
    need(log["address"] == anchor and log["topics"][:1] == [T_PROVEN] and len(log["topics"]) == 3 and len(log["data"]) == 160, reason, "event")
    need(log["topics"][1] == tx_hash, reason, "transaction hash")
    nxt = logs[i + 1] if i + 1 < len(logs) else {"address": b"", "topics": [], "data": b""}
    need(nxt["address"] == anchor and nxt["topics"] == [T_LEDGER_5 if new else T_LEDGER, tx_hash] and len(nxt["data"]) == (96 if new else 128), reason, "not the first proof")
    need(not new or nxt["data"][64:] in (ZERO, word(1)), reason, "neither the first proof nor a later one")
    need(tx["chainId"] in (None, chain), "transaction_chain", "proof")
    S.rests_on("the proof" if new else "the first proof", h)
    third = logs[i + 2] if new and i + 2 < len(logs) else None
    batch = third if third and third["address"] == anchor and len(third["topics"]) == 3 and third["topics"][:2] == [T_IN_BATCH, tx_hash] and len(third["data"]) == 64 else None
    return h, tx, log, nxt, batch


def check_proven(run, auth, leg, born, ran, row, tx_hash, entry_hash, account_id, principal, chain, D, S):
    """-> what the records of the anchor and the light client must hold"""
    anchor = unhex(row["anchor"])
    # ---- 9 the event of the first proof
    h, tx, log, nxt, batch = first_proof(auth["event"], row, tx_hash, chain, "intent_proven_log", S)
    need(is_by(h, D), "intent_proven_log", "after the deciding block")
    if ran and h["hash"] == D["hash"]:
        need((auth["event"]["index"], auth["event"]["logIndex"]) < (run["index"], run["logIndex"]), "intent_proven_log", "after the leg ran")
    d, g = words(log["data"]), words(nxt["data"])
    need("rules" not in row or ran or g[2] == word(1), "intent_proven_log", "not the first proof")
    need((batch is not None) == ("batch" in auth), "authorization_form", "batch")
    if batch is not None:
        return check_in_batch(h, tx, log, d, g, batch, auth, leg, born, ran, row, tx_hash, entry_hash, account_id, principal, chain, S)
    if "rules" in row:
        return check_proven_5(tx, log, d, g, auth, leg, born, ran, row, tx_hash, entry_hash, account_id, principal, S)
    call = direct_args(tx, anchor, (SEL_PROVE,), 608)
    heights = [int.from_bytes(x, "big") for x in (d[1], g[0], g[2])]
    if call is not None:
        pv = words(call[0])
        said = [(3, d[1]), (7, log["topics"][2]), (9, d[0]), (10, d[2]), (11, d[4]), (12, d[3]), (15, g[1]), (16, g[0]), (17, g[3]),
                (18, g[2])]
        need(all(pv[k] == v for k, v in said), "intent_proven_log", "the event differs from the statement")
    else:  # words 4 and 14 are in no event. The anchor compared them with the light client and with the leaf
        pv = [STATEMENT_4, word(4), unhex(row["chainIdHash"]), d[1], None, word(chain), word(anchor), log["topics"][2], log["topics"][1], d[0], d[2],
              d[4], d[3], ZERO, None, g[1], g[0], g[3], g[2]]
        S.trust.append("proof_checked_by_contract")
    S.ok("authorization", "wrapped" if call is None else "direct")
    # ---- 10 the statement and the proofs
    check_statement(pv, row, chain, principal, account_id, tx_hash, entry_hash, ran)
    S.ok("statement", "P_intent version 4")
    if call is not None:
        both_stacks(unhex(row["intentProgramA"]), unhex(row["intentProgramB"]), call[0], call[1], call[2], "intent")
        S.ok("groth16", "both stacks")
    # ---- 11 headers
    return pv, heights, check_headers(auth["steps"], row, heights, (pv[4], pv[15], pv[17]), leg, born, ran, S)


def check_proven_5(tx, log, d, g, auth, leg, born, ran, row, tx_hash, entry_hash, account_id, principal, S):
    """steps 9 to 11 for P_intent version 5 (6.1a, 6.5a)"""
    call = direct_args_5(tx, unhex(row["anchor"]), 544)
    first = g[2] == word(1)
    record = int.from_bytes(d[3], "big"), int.from_bytes(d[4], "big")  # flags and rules that the anchor holds after this proof
    if call is None:  # words 4, 5 and 14 are in no event
        pv = [STATEMENT_5, word(5), unhex(row["chainIdHash"]), d[1], None, None, word(unhex(row["anchor"])), log["topics"][2], log["topics"][1], d[0], d[2], d[4], d[3], ZERO, None, g[1], g[0]]
        S.trust.append("proof_checked_by_contract")
    else:
        pv = words(call[0])
        need(all(pv[k] == v for k, v in ((3, d[1]), (7, log["topics"][2]), (9, d[0]), (10, d[2]), (15, g[1]), (16, g[0]))), "intent_proven_log", "the event differs from the statement")
        said = int.from_bytes(pv[12], "big"), int.from_bytes(pv[11], "big")
        need(made_by(said, record), "intent_proven_log", "no anchor makes this record of the statement")
        need(said == record or not first, "intent_proven_log", "the first proof makes the record that it says")
        S.trust += ["proof_checked_by_contract"] if said != record else []
    S.ok("authorization", "wrapped" if call is None else "direct")
    check_statement_5(pv, call and call[3], row, principal, account_id, tx_hash, entry_hash, ran)
    adapter_takes(record, leg, ran, row, S)
    S.ok("statement", "P_intent version 5")
    if call is not None:
        both_stacks(unhex(row["intentProgramA"]), unhex(row["intentProgramB"]), call[0], call[1], call[2], "intent")
        S.ok("groth16", "both stacks")
    heights = [int.from_bytes(pv[3], "big"), int.from_bytes(pv[16], "big")]
    return pv, heights, check_headers(auth["steps"], row, heights, (pv[4], pv[15]), leg, born, ran, S), record


def adapter_takes(record, leg, ran, row, S):
    """6.5a: the rule of the adapter, on the record"""
    flags, rules = record
    listed = any(rules == x["version"] + 65536 * x["level"] for x in row["rules"])
    normal = listed and flags & (RESULTS | UNKNOWN_FIELDS) == RESULTS
    S.trust += [] if normal else ["rules_not_examined"]
    if ran and row["role"] == "payments":
        need(listed, "executor_version", str(rules))
        need(flags & UNKNOWN_FIELDS == 0, "unknown_fields")
        need(flags & RESULTS, "flags_required", str(flags))
    elif ran:
        need(leg["kind"] == 2 and not normal, "adapter_role", "a payment, or a record that the other adapter takes")


def check_in_batch(h, tx, log, d, g, named, auth, leg, born, ran, row, tx_hash, entry_hash, account_id, principal, chain, S):
    """6.1b: a payment that the anchor recorded out of a section of a batch"""
    anchor, num = unhex(row["anchor"]), lambda x: int.from_bytes(x, "big")
    header_hash, header_time = words(named["data"])
    vouched = []  # what only the code of the anchor vouches for
    # 1 the event of the section
    at, take, logs = inclusion(auth["batch"], "batch")
    e = logs[auth["batch"]["logIndex"]]
    need(e["address"] == anchor and len(e["topics"]) == 2 and e["topics"][0] == T_SECTION, "batch_section", "event")
    held = abi_read(e["data"], ("bytes",))
    need(held is not None and len(held[0]) == 416, "batch_section", "data")
    section = held[0]
    need(sha256(section) == e["topics"][1] == named["topics"][2], "batch_section", "another section")
    need(take["chainId"] in (None, chain), "transaction_chain", "batch")
    place = lambda x: (x["index"], x["logIndex"])
    need(place(auth["batch"]) < place(auth["event"]) if at["hash"] == h["hash"] else at["number"] < h["number"], "batch_section", "after the payment")
    S.rests_on("the batch", at)
    # 2 its words
    s = words(section)
    need(tohex(s[0]) == row["chainIdHash"], "chain_id_hash", "section")
    need(s[1] == word(anchor), "statement_anchor", "section")
    need(max(num(s[i]) for i in (2, 5, 8, 10)) <= U64 and num(s[6]) < 10 ** 9 and 1 <= num(s[10]) <= 64, "batch_section", "range")
    need((g[0], g[1]) == (s[8], s[9]), "batch_section", "another ledger header")
    # 3 the payment in it
    record, first = (num(d[3]), num(d[4])), g[2] == word(1)
    said, own_id = record, None
    call = direct_leaf(tx, anchor)
    if call is None:
        vouched.append("the payment")
    else:
        need(call[0] == section, "batch_leaf", "another section")
        x = sha256(b"\0" + call[1])
        for i, other in enumerate(call[2]):
            x = sha256(b"\1" + (x + other if call[3] >> i & 1 else other + x))
        need(x == s[11], "batch_leaf", "path")
        w = words(call[1])
        need([w[0], w[1], w[2], w[4], w[5], w[6], w[7]] == [tx_hash, log["topics"][2], d[0], d[1], header_hash, header_time, d[2]], "batch_leaf", "the events differ from it")
        said, own_id = (num(w[9]), num(w[8])), w[3]
        need(made_by(said, record) and (said == record or not first), "batch_leaf", "no anchor makes this record of it")
        vouched += ["an earlier proof"] if said != record else []
    S.ok("authorization", ("wrapped" if call is None else "direct") + ", in a batch")
    # 4 the proof
    call = direct_batch(take, anchor)
    if call is None:
        vouched.append("the proof")
    else:
        p = words(call[0])
        need(p[0] == BATCH, "statement_id", "batch")
        need(num(p[1]) == 1, "guest_version", "batch")
        need(p[2] == sha256(call[2]) and call[2][416 * call[3]:][:416] == section, "batch_section", "the proof is for others")
        good_chains([num(x) for x in call[1]], s[12], row)
        both_stacks(unhex(row["batchProgramA"]), unhex(row["batchProgramB"]), call[0], call[4], call[5], "batch")
        S.ok("groth16", "both stacks, for the batch")
    S.trust += ["proof_checked_by_contract"] if vouched else []
    # the words of the statement
    pv = [STATEMENT_5, word(5), unhex(row["chainIdHash"]), d[1], header_hash, None, word(anchor), log["topics"][2], tx_hash, d[0], d[2], word(said[1]), word(said[0]), ZERO, own_id, s[9], s[8]]
    check_statement_5(pv, None, row, principal, account_id, tx_hash, entry_hash, ran, EXTRA_AUTHORITIES)
    adapter_takes(record, leg, ran, row, S)
    S.trust += [] if "checked_by_contract" in S.trust else ["checked_by_contract"]
    S.ok("statement", "P_intent version 5, proven in a batch")
    # the header that the batch starts from
    start = num(s[2])
    known = follow(auth["steps"], row, [start], (s[3],), S)
    if known is not None:
        need(known[start] == (s[3], s[4], num(s[5]), num(s[6])), "header_hash", "the start of the batch")
        need(num(header_time) == born, "leg_time", "the statement's header has the time %d" % num(header_time))
        need(not ran or leg["notAfter"] <= num(header_time) + WEEK, "time_rule")
        S.ok("headers", "from the checkpoint")
    return pv, [start], known or {}, record


def anchor_records(old, p):
    """what `_record` of CertenAnchorZKV5 holds after a proof that says p = (flags, rules), or None when it reverts or changes nothing"""
    if old is None:
        return p
    rules = p[1]
    if old[1] != rules:
        if (old[0] ^ p[0]) & UNKNOWN_FIELDS == 0:
            return None
        rules = old[1] if p[0] & UNKNOWN_FIELDS else rules
    now = ((old[0] | p[0]) & ~UNKNOWN_FIELDS) | (old[0] & p[0] & UNKNOWN_FIELDS), rules
    return None if now == old else now


def sayings(*records):
    """every pair of flags and rules that a proof beside these records can have, as far as it matters: their other flags have to be the same"""
    rest = {r[0] & ~(RESULTS | UNKNOWN_FIELDS) for r in records}
    return [(f | rest.copy().pop(), rules) for f in (0, 1, 32, 33) for rules in {r[1] for r in records}] if len(rest) == 1 else []


def made_by(said, record):
    """whether some record before it, or none, and this proof make this record"""
    return any(anchor_records(old, said) == record for old in [None, *sayings(said, record)]) if sayings(said, record) else False


def becomes(was, now):
    """whether later proofs can make `now` of the record `was`"""
    seen, left = {was}, [was]
    while left:
        old = left.pop()
        for p in sayings(was, now):
            x = anchor_records(old, p)
            if x is not None and x not in seen:
                seen.add(x)
                left.append(x)
    return now in seen


def check_anchored(v, facts, time, row, tx_hash, account_id, S):
    """6.4, 6.5 in the state of W: the anchor's record is the statement, and the light client holds the headers that the steps lead to"""
    pv, heights, known = facts[:3]  # known is empty when a segment file is missing: the state is read all the same
    rec = read_record(v["state"], row, tx_hash, True, lambda f: look(v, S, "anchor_state", f))
    need(rec["code"] in (None, row["anchorCodeHash"]), "anchor_code")
    n = [None if x is None else int.from_bytes(x, "big") for x in pv]
    need(rec["exists"] is not False, "anchor_record", "none")
    need(all(x in (None, y) for x, y in ((rec["account"], pv[7]), (rec["commitment"], pv[9]), (rec["accountId"], account_id))), "anchor_record", "account or commitment")
    if rec["exists"] and len(facts) == 4:
        need((rec["height"], rec["index"]) == (n[3], n[10]), "anchor_record", "height or index")
        need(becomes(facts[3], (rec["flags"], rec["executor"])), "anchor_record", "flags or rules")
        need(rec["time"] in (None, word(time)), "anchor_record", "the time of its header")
    elif rec["exists"]:
        need((rec["height"], rec["index"], rec["executor"]) == (n[3], n[10], n[11]), "anchor_record", "height, index or executor")
        need(rec["flags"] & n[12] == n[12] and (rec["flags"] ^ n[12]) & ~17 == 0, "anchor_record", "flags")
    lc = read_headers(v["state"], row, heights, lambda f: look(v, S, "header_state", f))
    need(lc["code"] in (None, row["lightClientCodeHash"]), "light_client_code")
    for x in heights:
        need(lc[x] is not None, "header_anchored", "the light client has no header %d" % x)
        need(not known or all(a in (None, b) for a, b in zip(lc[x], known[x], strict=True)), "header_fork", "height %d" % x)
    if known and v["whole"]:
        S.ok("anchored", "the light client holds these headers")


def read_headers(st, row, want, get=lambda f: f()):
    """{"code", height: header, or None when the light client has none}. get: how to take one slot. None in a header: not shown"""
    at = lambda: st.account(unhex(row["lightClient"]))
    out = {"code": get(lambda: tohex((at() or {"code": b""})["code"]))}
    for x in sorted(want):
        b = keccak(word(x) + word(3))
        s = [get(lambda: st.slot(at(), b))]
        if s[0] != ZERO:
            s += [get(lambda j=j: st.slot(at(), plus(b, j))) for j in (1, 2)]
        out[x] = None if s[0] == ZERO else (s[0], s[1], s[2] and int.from_bytes(s[2][24:], "big"), s[2] and int.from_bytes(s[2][20:24], "big"))
    return out


class NoSegment(Exception):
    """a segment file that nobody gave"""


def check_headers(steps, row, heights, hashes, leg, born, ran, S):
    """6.4 -> {height: header} of the named heights"""
    known = follow(steps, row, heights, hashes, S)
    if known is None:
        return {}
    base = known[heights[0]]
    need(base[2] == born, "leg_time", "the statement's header has the time %d" % base[2])
    need(not ran or leg["notAfter"] <= base[2] + WEEK, "time_rule")
    S.ok("headers", "from the checkpoint")
    return known


def follow(steps, row, heights, hashes, S):
    """from the checkpoint to every named height -> {height: header}, or None without a segment file"""
    cp = row["checkpoint"]
    start = (int(cp["height"]), (unhex(cp["headerHash"]), unhex(cp["nextValsHash"]), int(cp["timeSeconds"]), int(cp["timeNanos"])))
    up, needed, ends, last = dict([start]), set(), {}, 0  # up: every header on the update path
    try:
        end, _ = walk(steps["updates"], row, up, start, S)
        for p in steps["backfills"]:
            need(p["segments"] or p["rest"], "step_not_needed", "an empty path")
            (b, header), root = walk(p, row, up, None, S)
            need(b not in up and b in heights, "step_not_needed", "a path to height %d" % b)
            need(b > last, "step_not_needed", "the paths do not ascend, or one is there twice")
            needed.add(root)
            ends[b] = header
            last = b
    except NoSegment as e:
        S.unver("headers", "segment_missing", "no file for segment " + str(e))
        return None
    known = {**up, **ends}
    for x, want in zip(heights, hashes, strict=True):
        need(x in known, "step_chain_gap", "no path to header %d" % x)
        need(want is None or known[x][0] == want, "header_hash", "height %d" % x)
    needed |= set(heights)
    need(end[0] in needed or end[0] == start[0], "step_not_needed", "updates after the last one needed")
    need(S.given <= S.read, "step_not_needed", "a segment that no path names")
    need(set(S.hops) <= S.hopped, "step_not_needed", "a hop that no wrapped step asks for")
    for r in S.records:
        need(r.covers, "step_not_needed", "a records file that shows no header of a wrapped step")
        need(r.state.nodes.all_used(), "node_unused", "records")
    return {x: known[x] for x in heights}


def judge_steps(v, row):
    """a step vector: the steps alone, with v["size"] steps in a segment, since no real path has 100 yet. The records are given without a trie"""
    global SEGMENT
    S, usual = Session(), SEGMENT
    row = dict(row, checkpoint=v["checkpoint"] or row["checkpoint"])
    S.files = {n: unhex(x) for n, x in v["segments"].items()}
    S.records, S.hops = [Given(x) for x in v["records"]], {(x["from"], x["to"]): x["steps"] for x in v["hops"]}
    try:
        SEGMENT = v["size"]
        shape(v["steps"], STEPS)
        shape([x["steps"] for x in v["hops"]], [[STEP]])
        heights = sorted(v["named"], key=int)
        follow(v["steps"], row, [int(h) for h in heights], [unhex(v["named"][h]) for h in heights], S)
    except Refused as e:
        return "refused", e.reason
    finally:
        SEGMENT = usual
    return ("unverifiable", S.unverifiable[0][0]) if S.unverifiable else ("verified", None)


class Given:
    """one record of a light client, in a step vector"""

    def __init__(self, x):
        self.x, self.covers = x, False
        self.state = State(None, Nodes([], ""))

    def header(self, row, height):
        x = self.x
        if int(x["height"]) != height:
            return None
        self.covers = True
        return row["lightClientCodeHash"], (unhex(x["headerHash"]), unhex(x["nextValidatorsHash"]), int(x["seconds"]), x["nanos"])


def walk(path, row, up, at, S):
    """along one path -> its last (height, header), and the height it starts from. at: where the updates start. A backfill path (None) starts at
    a header on the update path"""
    backfill, root = at is None, None
    for s in all_steps(path, row, S):
        a, b = int(s["from"]), int(s["to"])
        if at is None:
            need(a in up, "step_chain_gap", "the update path has no header %d" % a)
            at = a, up.get(a)
        root = a if root is None else root
        need(a == at[0], "step_chain_gap", "a step from %d, after header %d" % (a, at[0]))
        need(b > a, "step_statement", "height")
        at = b, (check_step if s["kind"] == "direct" else wrapped_step)(s, row, at[1], backfill, S)
        if not backfill:
            up.update([at])
    need(at is not None and int(path["to"]) == at[0], "step_not_needed", "the path does not end at its `to`")
    return at, root


def all_steps(path, row, S):
    need(len(path["rest"]) < SEGMENT, "step_cut", "a full segment in the core")
    for name in path["segments"]:
        raw = S.files.get(name)
        if raw is None:
            raise NoSegment(name)
        S.read.add(name)
        need(sha256(raw) == unhex(name), "segment_hash", name)
        try:
            g = parse(raw)
            shape(g, SEGMENT_FILE, "segment")
        except Refused as e:
            raise Refused("segment_format", str(e))
        need((g["chainId"], g["lightClient"]) == (row["chainId"], row["lightClient"]), "segment_format", "of another light client")
        need(len(g["steps"]) == SEGMENT, "step_cut", "%d steps in a segment" % len(g["steps"]))
        yield from g["steps"]
    yield from path["rest"]


class Record:
    """a `records` file: the light client's storage at some final block, for one or more wrapped steps"""

    def __init__(self, add, S):
        W = read_header(add["block"], "records.block")
        S.rests_on("the block of a records file", W)
        self.state, self.covers = State(W["state"], Nodes(add["nodes"], "records")), False

    def header(self, row, height):
        """-> code hash, header, or None where this file does not show that height"""
        was = set(self.state.nodes.used)
        try:
            got = read_headers(self.state, row, [height])
        except Missing:
            self.state.nodes.used = was
            return None
        except (ValueError, TypeError, IndexError) as e:
            raise Refused("state_form", "records: " + str(e))
        self.covers = True
        return got["code"], got[height]


def wrapped_step(s, row, start, backfill, S):
    """a wrapped step states a header. A hop of direct steps proves it from the header before it, and the light client holds it"""
    end = (unhex(s["headerHash"]), unhex(s["nextValidatorsHash"]), int(s["seconds"]), s["nanos"])
    need(end[2:] > start[2:], "step_statement", "time")
    shown = [x for x in (r.header(row, int(s["to"])) for r in S.records) if x is not None]
    if not shown:
        S.unver("headers", "step_record_missing", "nothing shows that the light client holds header " + s["to"])
    for code, header in shown:
        need(code == row["lightClientCodeHash"], "light_client_code", "records")
        need(header == end, "step_record", "the light client holds another header at %s, or none" % s["to"])
    S.hopped.add((s["from"], s["to"]))
    steps = S.hops.get((s["from"], s["to"]))
    if not steps:
        S.unver("headers", "step_hop_missing", "nothing proves the way from %s to %s" % (s["from"], s["to"]))
        return end
    at = int(s["from"]), start
    for p in steps:
        need(p["kind"] == "direct", "step_statement", "a wrapped step in a hop")
        need(int(p["from"]) == at[0], "step_chain_gap", "in the hop to " + s["to"])
        at = int(p["to"]), check_step(p, row, at[1], False, S)
    need(at == (int(s["to"]), end), "step_hop", "the proofs end at another header than the step")
    return end


def check_statement(pv, row, chain, principal, account_id, tx_hash, entry_hash, ran):
    """ran: the rules that only the adapter has bind an executed leg. The anchor records more than the adapter accepts (6.1)"""
    n = [None if x is None else int.from_bytes(x, "big") for x in pv]
    need(pv[0] not in OLD_STATEMENTS, "statement_version")
    need(pv[0] == STATEMENT_4, "statement_id")
    need(n[1] == 4, "guest_version", str(n[1]))
    need(tohex(pv[2]) == row["chainIdHash"], "chain_id_hash")
    need((int(row["minHeaderHeight"]) if ran else 1) <= n[3] <= U64, "header_height", str(n[3]))
    need(n[5] == chain, "statement_chain", str(n[5]))
    need(pv[6] == word(unhex(row["anchor"])), "statement_anchor")
    need(pv[7] == sha256(principal.encode()), "statement_account", "word 7")
    need(pv[8] == tx_hash, "statement_tx")
    need(pv[9] == entry_hash, "leaf_mismatch", "entry hash")
    need(n[10] <= U64, "statement_range", "word 10")
    need(n[11] in row["allowedExecutorVersions"], "executor_version", str(n[11]))
    need(n[12] & ~KNOWN_FLAGS == 0, "flags_unknown", str(n[12]))
    must = row["requiredFlags"] | (KERNEL_FLAGS if ran else 0)
    need(n[12] & must == must, "flags_required", str(n[12]))
    need(n[13] == 0, "statement_range", "word 13")
    need(pv[14] in (None, account_id), "statement_account", "word 14")
    need(n[16] <= U64 and n[18] <= U64, "header_height", "ledger headers")


def good_chains(chains, named, row):
    """6.1a, word 5"""
    need(0 < len(chains) < 33 and sorted(set(chains)) == chains and int(row["chainId"]) in chains and sha256(abi_chains(chains)) == named, "statement_chain", str(chains)[:200])


def check_statement_5(pv, chains, row, principal, account_id, tx_hash, entry_hash, ran, more_flags=0):
    """6.1a. chains: the list in a direct call, or None"""
    n = [None if x is None else int.from_bytes(x, "big") for x in pv]
    need(pv[0] not in OLD_STATEMENTS | {STATEMENT_4}, "statement_version")
    need(pv[0] == STATEMENT_5, "statement_id")
    need(n[1] == 5, "guest_version", str(n[1]))
    need(tohex(pv[2]) == row["chainIdHash"], "chain_id_hash")
    need((int(row["minHeaderHeight"]) if ran else 1) <= n[3] <= U64, "header_height", str(n[3]))
    if chains is not None:
        good_chains(chains, pv[5], row)
    need(pv[6] == word(unhex(row["anchor"])), "statement_anchor")
    need(pv[7] == sha256(principal.encode()), "statement_account", "word 7")
    need(pv[8] == tx_hash, "statement_tx")
    need(pv[9] == entry_hash, "leaf_mismatch", "entry hash")
    need(n[10] <= U64, "statement_range", "word 10")
    lowest = row["rules"][0]
    need(n[11] < 1 << 32 and (n[11] == 0 or (n[11] & 65535, n[11] >> 16) >= (lowest["version"], lowest["level"])), "executor_version", str(n[11]))
    need(n[12] & ~(RESULTS | KERNEL_FLAGS | UNKNOWN_FIELDS | more_flags) == 0, "flags_unknown", str(n[12]))
    need(not ran or n[12] & KERNEL_FLAGS == KERNEL_FLAGS, "flags_required", str(n[12]))
    need(n[13] == 0, "statement_range", "word 13")
    need(pv[14] in (None, account_id), "statement_account", "word 14")
    need(n[16] <= U64, "header_height", "ledger header")


def check_step(s, row, start, backfill, S):
    raw = unhex(s["publicValues"])
    agg = len(raw) == 480 and row["aggProgramA"] is not None and not backfill
    need(agg or len(raw) == 512, "step_statement", "the length of the public values")
    w = words(raw)
    n = [int.from_bytes(x, "big") for x in w]
    need(w[0] == (AGG_1 if agg else STEP_3), "step_statement", "statement")
    need(n[1] == (1 if agg else 3), "step_statement", "version")
    need(tohex(w[2]) == row["chainIdHash"], "step_statement", "another partition")
    need((n[3], n[8]) == (int(s["from"]), int(s["to"])), "step_statement", "heights")
    need((w[4], w[5], n[6], n[7]) == start, "step_statement", "it does not start at the stored header")
    need(n[8] > n[3], "step_statement", "height")
    need((n[11], n[12]) > (n[6], n[7]) and n[11] <= U64 and n[12] < 10 ** 9, "step_statement", "time")
    need(agg or n[15] >= 1, "step_statement", "item count")
    need(agg or not backfill or n[15] == 1, "step_statement", "a backfill of more than one item")
    need((s["programA"], s["programB"]) == ((row["aggProgramA"], row["aggProgramB"]) if agg else (row["stepProgramA"], row["stepProgramB"])), "step_statement", "other programs")
    both_stacks(unhex(s["programA"]), unhex(s["programB"]), raw, s["proofA"] and unhex(s["proofA"]), s["proofB"] and unhex(s["proofB"]), "step")
    return (w[9], w[10], n[11], n[12])


def sized(v):
    """2.1: a set of nodes above what this verifier takes"""
    for k, x in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
        need(k != "nodes" or len(x) <= MAX_NODES, "too_large", "nodes")
        sized(x)


def proven(S, basis):
    """whether Accumulate executed the intent. None: nobody can say, as long as one block of the answer may be made up"""
    return None if S.outcome is None or basis == "none" else S.outcome["authorization"] == "proven_on_chain"


def verify(raw, lst, trusted_blocks=(), require=(), release_source="embedded", finality=None, segments=None):
    """raw: bytes of a core or of a zkev-file/1. trusted_blocks: (chainId, hash) that the caller vouches for.
    lst: a list that release_list.check_list takes; main() asks it.
    finality(evidence, chainId, number, hash, level) -> None, CANNOT, or why it is refused. segments: {name: bytes}, the segment files beside the file."""
    S = Session()
    core_raw, blocks, basis, level, unjudged = None, [], "none", 1, set()
    verdict, reason, detail = "verified", None, None
    try:
        v, own = parse(raw), raw
        adds, S.files = [], dict(segments or {})
        if v.get("format") == "zkev-file/1":
            need(set(v) == {"additions", "core", "format", "segments"} and isinstance(v["additions"], list) and isinstance(v["core"], dict), "format", "container")
            need(isinstance(v["segments"], list) and all(HEX(x) for x in v["segments"]), "format", "segments")
            given = [(sha256(unhex(x)), unhex(x)) for x in v["segments"]]
            need(all(a < b for (a, _), (b, _) in zip(given, given[1:])), "format", "segments are not in order, or one is there twice")
            S.given = {tohex(n) for n, _ in given}
            S.files.update({tohex(n): x for n, x in given})
            adds, v = v["additions"], v["core"]
            own = canonical(v)
        shape(v, CORE)
        sized(v)
        core_raw = own
        S.ok("format", "%d bytes" % len(core_raw))
        last = ("",)
        for a in adds:
            need(isinstance(a, dict) and isinstance(a.get("kind"), str), "format", "addition")
            need(a["kind"] in ADDITIONS, "addition_unknown", a["kind"][:40])
            shape(a, ADDITIONS[a["kind"]], "addition")
            sized(a)
            need("core" not in a or unhex(a["core"]) == sha256(core_raw), "addition_core")
            need(a["kind"] != "state" or v["outcome"]["status"] == "not_executed", "addition_core", "a state for a leg that ran")
            key = (a["kind"],) + ADDITION_KEY[a["kind"]](a)
            need(key > last, "format", "additions are not in order, or one is there twice")
            last = key
        verify_core(v, lst, S, {k: [a for a in adds if a["kind"] == k] for k in ADDITIONS})
        chain = int(v["leg"]["chainId"])
        # ---- 14 finality
        final = {}
        for a in adds:
            if a["kind"] != "finality":
                continue
            h = next((h for _, h in S.blocks if tohex(h["hash"]) == a["block"]), None)
            need(h is not None, "finality_invalid", "for a block that the answer does not rest on")
            need(a["level"] in (2, 3), "finality_invalid", "level")
            bad = CANNOT if finality is None else finality(unhex(a["evidence"]), chain, h["number"], h["hash"], a["level"])
            if bad == CANNOT:  # that says nothing about the file
                unjudged.add(h["hash"])
                continue
            need(bad is None, "finality_invalid", str(bad))
            final[h["hash"]] = max(a["level"], final.get(h["hash"], 1))
        # ---- 15 the blocks
        here, abroad = {x for c, x in trusted_blocks if c == chain}, {x for c, x in trusted_blocks if c != chain}
        for role, h in S.blocks:
            need(h["hash"] in here or h["hash"] not in abroad, "block_authentication", "the caller says that block %d is of another chain" % h["number"])
            by = "finality" if h["hash"] in final else "caller" if h["hash"] in here else "none"
            blocks.append({"role": role, "number": str(h["number"]), "hash": tohex(h["hash"]), "basis": by, "level": final.get(h["hash"], 1)})
        S.not_shown += ["finality_not_judged"] if unjudged else []
        for b in blocks[::-1]:
            if b["basis"] == "none":
                if unhex(b["hash"]) in unjudged:
                    S.unver("finality", "finality_not_judged", "this verifier cannot judge the finality proof of block %s (%s)" % (b["number"], b["role"]))
                else:
                    S.unver("block_authentication", "block_authentication", "nothing shows that block %s is on the chain (%s)" % (b["number"], b["role"]))
                S.unverifiable.insert(0, S.unverifiable.pop())  # it comes before every other missing part
        bases = {b["basis"] for b in blocks}
        basis, level = "none" if "none" in bases else "caller" if "caller" in bases else "finality", min(b["level"] for b in blocks)
        S.trust += ["block_from_caller"] if "caller" in bases else []
        for r in require:
            if r == "authority":
                S.unver("require", "authority", "the file does not show who approved")
            elif r == "proven":
                if not proven(S, basis) or any(x not in ONLY_WEAKER for x, _ in S.unverifiable):  # with an open outcome nobody can say
                    S.unver("require", "not_proven", "no proof that Accumulate executed this transaction, so nothing shows that it was signed")
            elif r not in ("finality:2", "finality:3"):
                raise ValueError("unknown requirement " + r)
            elif level < int(r[-1]):
                S.unver("require", "finality_level", "level %d, asked for %s" % (level, r[-1]))
        if S.unverifiable:
            verdict, (reason, detail) = "unverifiable", S.unverifiable[0]
    except Refused as e:
        # a file above what this verifier takes says nothing about the leg
        verdict, reason, detail = "unverifiable" if e.reason == "too_large" else "refused", e.reason, e.detail
        S.checks.append({"id": reason, "verdict": verdict, "reason": reason, "detail": detail})
    facts = verdict != "refused" and reason != "too_large" and all(r in ONLY_WEAKER for r, _ in S.unverifiable)
    if not facts:
        S.actionKey = S.outcome = S.effects = None
    return {"verdict": verdict, "reason": reason, "detail": detail, "evidenceHash": core_raw and tohex(sha256(core_raw)), "evidenceSize": core_raw and str(len(core_raw)),
            "release": None if S.release is None else dict(S.release, source=release_source),
            "releaseList": {"readAt": lst["readAt"], "sha256": tohex(sha256(canonical(lst)))}, "verifyingKeys": KEYS,
            "intentProven": proven(S, basis), "actionKey": S.actionKey, "outcome": S.outcome,
            "effects": S.effects, "block": {"basis": basis, "level": level} if facts else {"basis": "none", "level": 1},
            "blocks": [] if verdict == "refused" or reason == "too_large" else blocks, "approvers": "not_shown",
            "checks": S.checks, "trust": sorted(set(S.trust)), "notShown": sorted(set(S.not_shown)),
            "summary": summary(verdict, reason, detail, S, lst, release_source)}


TRUST = {
    "accumulate_consensus": "Accumulate's own validators, for what is on Accumulate.",
    "release_list": "The release list {source}, {sha256}, read at {readAt}: the addresses, programs and checkpoints {published}. A newer list may refuse "
                    "what this one accepts.",
    "target_chain_consensus": "The target chain's consensus.",
    "proof_systems": "That nobody can forge a proof of both SP1 and RISC Zero: their Groth16 circuits, the setups behind them and the curve BN254. That the two programs "
                     "in the release list do what their specification says. That the two verifying keys built into this verifier are the right ones: SP1 {sp1}, RISC Zero {risc0}. "
                     "Both proofs are checked here with the same curve code and the same SHA-256, so a mistake there would count for both.",
    "block_from_caller": "You gave the hash of one or more blocks. This answer is only as good as your source for them.",
    "checked_by_contract": "What the contracts checked when the leg ran is not checked again here: that the leg ran once only, and that the account's verifier accepted it. "
                           "Which other verifiers the account accepts is not shown.",
    "kernel_other_verifiers": "The account also accepts a verifier that is not in the release list. That party can move it too.",
    "rules_not_examined": "The rules by which Accumulate ran this transaction are not shown to be ones that the release list names: the proof found others, or none, or left out the block's "
                          "results, or the ledger held a part that it did not read. What it says of the execution then rests on those rules giving the parts it read the same meaning.",
    "proof_checked_by_contract": "The zero-knowledge proof of the intent is not in a form that can be checked here. The anchor contract checked it.",
}
NOT_SHOWN = {
    "accumulate_not_proven": "That Accumulate holds this transaction, or that anyone signed it. What the account did does not depend on it.",
    "finality_not_judged": "Whether a finality proof in the file holds: this verifier has no module, no rule or no pins for it. It was not counted.",
    "leg_time_unproven": "The time at which Accumulate took the leg. It is only stated.",
    "release_list_older_than_block": "Whether a newer release list refuses this. The one used here was read at {readAt}, before the deciding block.",
    "verifier_not_in_release": "Who let this leg pass, or could have. A verifier of the account is not in the release list.",
}


def headline(k, o):
    """the first sentence. It claims no more than what is proven"""
    ran, where = o["status"] == "executed", "account %s, chain %s" % (k["kernel"], k["chainId"])
    end = "ran on %s." % where if ran else "did not run on %s, and can no longer run (%s)." % (where, o["reason"])
    if o["authorization"] == "proven_on_chain":
        return "Leg %d of Accumulate transaction %s %s" % (k["legIndex"], k["txHash"], end)
    return "NOT SHOWN: that anyone signed transaction %s, or that Accumulate holds it. Leg %d of the file's transaction with this hash %s" % (k["txHash"], k["legIndex"], end)


def summary(verdict, reason, detail, S, lst, source):
    if verdict == "refused":
        return ["Refused: %s. %s" % (reason, detail)]
    names = dict(KEYS, **{"embedded": {"source": "in this verifier", "published": "in it"},
                           "caller": {"source": "that you gave", "published": "in it are only as good as your source for them"}}[source], readAt=lst["readAt"], sha256=tohex(sha256(canonical(lst))))
    s = [headline(S.actionKey, S.outcome), "Deciding block: %s." % S.outcome["block"]["number"]] if verdict == "verified" else ["Not established: %s. %s" % (reason, detail)]
    s += ["Not shown: who approved."] + ["Not shown: " + NOT_SHOWN[t].format(**names) for t in sorted(set(S.not_shown))]
    return s + ["Trusted: " + TRUST[t].format(**names) for t in sorted(set(S.trust))]


def main(argv):
    path, lst, source, blocks, req = None, os.path.join(HERE, "..", "..", "spec", "release-list.json"), "embedded", [], []
    it = iter(argv)
    for a in it:
        if a == "--release-list":
            lst, source = next(it), "caller"
        elif a == "--trusted-block":
            c, h = next(it).split(":")
            blocks.append((int(c), unhex(h)))
        elif a == "--require":
            req.append(next(it))
        else:
            path = a
    lst = json.load(open(lst))
    release_list.check_list(lst)  # else no answer
    r = verify(open(path, "rb").read(), lst, blocks, req, source)
    print(json.dumps(r, indent=1, sort_keys=True))
    return {"verified": 0 if r["intentProven"] else 4, "refused": 1, "unverifiable": 2}[r["verdict"]]


if __name__ == "__main__":
    try:
        code = main(sys.argv[1:])
    except Exception as e:  # never an answer
        print("no answer: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        code = 3
    sys.exit(code)
