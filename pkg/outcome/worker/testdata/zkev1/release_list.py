#!/usr/bin/env python3
"""The published form of the release list (spec/RELEASE-LIST-PROPOSAL.md, approved, used by nothing yet), and the rules that a reader repeats.

usage: python release_list.py <release-list.json> <vectors.json>     checks the vectors

The rules are those of C07 C9 (pkg/outcome/rules/list.go). What is new here is only the form: what stands on Accumulate, and what a
list file says about each entry.
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zkev_lib import *  # noqa: E402,F403

LEAD = 3600  # seconds between the entry and its validFrom
ENTRY_LIMIT = 20480  # bytes: Accumulate takes no larger transaction, and a release has about 90,000
VOID = ("not_on_main_chain", "wrong_signer", "malformed", "names_asserter", "id_taken", "published_late", "valid_from_taken")
H32 = hexstr(32)
# what is written on Accumulate: the release by its hash
ENTRY = {"format": oneof("certen-release-entry/1"), "id": text, "sha256": H32, "validFrom": num(64)}
# what the list file says about one entry. `release` holds the bytes that the entry names, as hex, or null when the entry names none
PUBLISHED = {"book": text, "data": hexstr(), "mainChain": boolean, "position": Null(num(64)), "release": Null(hexstr()), "time": num(64), "txHash": H32,
             "void": Null(oneof(*VOID))}
LIST = {"account": text, "book": text, "entries": [PUBLISHED], "format": oneof("certen-release-list-published/1"), "readAt": num(64)}

ADDR, HEX = hexstr(20), hexstr()
ROW_4 = {**{k: ADDR for k in ("adapter", "anchor", "lightClient", "verifierA", "verifierB")},
       **{k: H32 for k in ("adapterCodeHash", "anchorCodeHash", "lightClientCodeHash", "verifierACodeHash", "verifierBCodeHash", "chainIdHash",
                           "intentProgramA", "intentProgramB", "stepProgramA", "stepProgramB")},
       "aggProgramA": Null(H32), "aggProgramB": Null(H32), "chainId": num(256), "partition": text, "minHeaderHeight": num(64), "requiredFlags": small(0, 29),
       "allowedExecutorVersions": [small(1, 255)],
       "checkpoint": {"height": num(64), "headerHash": H32, "nextValsHash": H32, "timeSeconds": num(64), "timeNanos": num(64)}}
# 5.1: a deployment for P_intent version 5
ROW_5 = {**{k: x for k, x in ROW_4.items() if k not in ("requiredFlags", "allowedExecutorVersions")}, "statementVersion": small(5, 5), "role": oneof("payments", "control"),
         "rules": [{"version": small(9, 65534), "level": small(0, 65534)}], "batchProgramA": H32, "batchProgramB": H32}
ROW = Either(ROW_4, ROW_5)
# release.schema.json. An asserter has a void reason of its own
RELEASE = {"id": text, "validFrom": num(64), "deployments": [ROW], "effectAsserter": lambda v: True,
           "kernels": [{"creationCode": HEX, "creationHash": H32, "runtimeCode": HEX, "deployer": ADDR, "principalHashOffsets": [small(0, 24576)],
                        "controlHashOffsets": [small(0, 24576)]}]}
USED = {"format": oneof("certen-release-list/1"), "readAt": num(64), "releases": [RELEASE]}


def usable(r):
    """rows, kernel builds, no build twice, and 5.1 for the deployments of version 5"""
    builds, rows = [k["creationHash"] for k in r["kernels"]], r["deployments"]
    if not rows or not builds or len(set(builds)) != len(builds):
        return False
    of_anchor = lambda x: {k: y for k, y in x.items() if k not in ("adapter", "adapterCodeHash", "minHeaderHeight", "role")}
    for i, x in enumerate(rows):
        if "rules" not in x:
            continue
        pairs = [(p["version"], p["level"]) for p in x["rules"]]
        if not 1 <= len(pairs) <= 4 or pairs[0] < (9, 2) or any(a >= b for a, b in zip(pairs, pairs[1:])):
            return False
        mine = [x[k] for k in ("intentProgramA", "intentProgramB", "batchProgramA", "batchProgramB")]
        if len(set(mine)) != 4 or int(x["minHeaderHeight"]) == 0 or x["anchor"] == x["lightClient"]:
            return False
        for j, y in enumerate(rows):
            if "rules" not in y and {y["intentProgramA"], y["intentProgramB"]} & set(mine):
                return False
            if i != j and y["chainId"] == x["chainId"] and (y["adapter"] == x["adapter"] or (y["anchor"] == x["anchor"] and of_anchor(y) != of_anchor(x))):
                return False
    return True


def check_list(v):
    """the list that a verifier works with (release.schema.json). Raises when it is none: then there is no answer"""
    shape(v, USED)
    once = [[r["id"] for r in v["releases"]], [r["validFrom"] for r in v["releases"]]]
    if not v["releases"] or not all(usable(r) for r in v["releases"]) or any(len(set(x)) != len(x) for x in once):
        raise ValueError("the release list is empty somewhere, or has an id, a validFrom or a creationHash twice, or has a deployment for version 5 that no anchor can be")


def release_of(e):
    """the release that an entry names, or None when it names none in the right form. Raises Missing when the bytes are not here"""
    raw = unhex(e["data"])
    if len(raw) > ENTRY_LIMIT:
        return None
    try:
        x = parse(raw)
        shape(x, ENTRY)
    except Refused:
        return None
    if e["release"] is None or tohex(sha256(unhex(e["release"]))) != x["sha256"]:
        raise Missing(x["sha256"])
    try:
        r = parse(unhex(e["release"]))
        shape(r, RELEASE)
    except Refused:
        return None
    return r if usable(r) and (r["id"], r["validFrom"]) == (x["id"], x["validFrom"]) else None


def read(v):
    """-> the releases that count, in the order of the account. Refuses a list that says something else of an entry than the rules do"""
    shape(v, LIST)
    out, ids, dates, last = [], set(), set(), None
    for i, e in enumerate(v["entries"]):
        need(e["mainChain"] == (e["position"] is not None), "list_order", "only an entry of the main chain has a position")
        need(int(e["time"]) <= int(v["readAt"]), "list_order", "an entry is younger than the reading")
        if e["mainChain"]:
            at = int(e["position"]), int(e["time"])
            need(last is None or (at[0] > last[0] and at[1] >= last[1]), "list_order", "the entries are not in the order of the account")
            last = at
        r = release_of(e) if e["mainChain"] and e["book"] == v["book"] else None
        void = ("not_on_main_chain" if not e["mainChain"] else "wrong_signer" if e["book"] != v["book"] else "malformed" if r is None
                else "names_asserter" if r["effectAsserter"] is not None
                else "id_taken" if r["id"] in ids  # the first valid one counts: one slip must not stop every verifier
                else "published_late" if out and int(r["validFrom"]) < int(e["time"]) + LEAD
                else "valid_from_taken" if r["validFrom"] in dates else None)
        need(e["void"] == void, "list_void", "entry %d: %s by the rules" % (i, void))
        if void is None:
            ids.add(r["id"])
            dates.add(r["validFrom"])
            out.append(r)
    return out


def ignored(v):
    """the entries of a file that read() takes, which do not count: [(position in the file, reason)]. Whoever builds a list from an account says them in his answer"""
    return [(i, e["void"]) for i, e in enumerate(v["entries"]) if e["void"] is not None]


def in_force(releases, d):
    """the release for a block with time d: the latest begun, or else the first of the list"""
    return max([r for r in releases if int(r["validFrom"]) <= d] or releases[:1], key=lambda r: int(r["validFrom"]))


def release_at(readings, d):
    """readings: [(operator, list file)]. -> release, or the name of what holds the leg"""
    found, operators = None, set()
    for who, v in readings:
        releases = read(v)
        if int(v["readAt"]) < d or not releases:
            continue
        operators.add(who)
        r = in_force(releases, d)
        if found is not None and r != found:
            return "providers_disagree"
        found = r
    return found if len(operators) >= 2 else "release_list_old"


def published(v, embedded):
    """a vector's short form -> a list file. `release`: {"of": id in the embedded list, "set": {key: other value}, "twice": [key of a
    list whose first element stands there twice], "reverse": [key of a list in the other order]}, or null. `names`: what the entry
    says in place of the id or the validFrom of its release"""
    entries = []
    for e in v["entries"]:
        e = dict(e)
        s, names = e.pop("release"), e.pop("names", {})
        if s is not None:
            r = dict(next(x for x in embedded["releases"] if x["id"] == s["of"]), **s["set"])
            r.update({k: r[k][:1] + r[k] for k in s.get("twice", ())}, **{k: r[k][::-1] for k in s.get("reverse", ())})
            raw = canonical(r)
            e["data"] = tohex(canonical({"format": "certen-release-entry/1", "id": r["id"], "sha256": tohex(sha256(raw)), "validFrom": r["validFrom"], **names}))
            e["release"] = tohex(raw)
        entries.append(dict(e, release=e.get("release")))
    return {"account": v["account"], "book": v["book"], "entries": entries, "format": "certen-release-list-published/1", "readAt": v["readAt"]}


def main(embedded, vectors):
    embedded, n = json.load(open(embedded)), 0
    for v in json.load(open(vectors))["vectors"]:
        for d, want in v["inForce"].items():
            got = release_at([(r["operator"], published(dict(v, **r), embedded)) for r in v["readings"]], int(d))
            got = got if isinstance(got, str) else got["id"]
            if got != want:
                raise SystemExit("%s at %s: %s, expected %s" % (v["name"], d, got, want))
            n += 1
    print("%d answers as expected" % n)


if __name__ == "__main__":
    main(*sys.argv[1:3])
