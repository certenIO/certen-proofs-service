"""Makes step_vectors.json and release_vectors.json (C7 and C9 of C07 DESIGN.md, draft 5).

A second implementation of the bytes, on purpose: nothing here calls the Go code, so the two can only agree by both following the
text. The proofs are stand-ins: proof A starts with sha256(publicValues), and a vector's "prove" is exactly that test.
usage: python make_vectors.py   (writes next to itself)
"""
import hashlib, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
sha = lambda b: hashlib.sha256(b).hexdigest()
h32 = lambda s: "0x" + sha(s.encode())
word = lambda n: n.to_bytes(32, "big")
canon = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":")).encode()


def write(name, v):
    with open(os.path.join(HERE, name), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(v, indent=1) + "\n")


# ---------------------------------------------------------------- steps
def header(h, fork=""):
    return {"height": h, "hash": h32(f"header {h}{fork}"), "nextVals": h32("set"), "seconds": 1000 + h, "nanos": h % 7}


LC = {"chainId": "84532", "address": "0x" + "1c" * 20, "chainIdHash": h32("kermit-bvn2"), "stepA": h32("step a"), "stepB": h32("step b"),
      "aggA": h32("agg a"), "aggB": h32("agg b"), "checkpoint": header(100)}


def call(a, b, agg=False, items=1, pad=0):
    pv = [bytes.fromhex(sha(b"ZKLC/P_agg/v1" if agg else b"ZKLC/P_step/v3")), word(1 if agg else 3), bytes.fromhex(LC["chainIdHash"][2:]),
          word(a["height"]), bytes.fromhex(a["hash"][2:]), bytes.fromhex(a["nextVals"][2:]), word(a["seconds"]), word(a["nanos"]),
          word(b["height"]), bytes.fromhex(b["hash"][2:]), bytes.fromhex(b["nextVals"][2:]), word(b["seconds"]), word(b["nanos"]),
          bytes(32), bytes(32)] + ([] if agg else [word(items)])
    pv = b"".join(pv)
    return {"publicValues": "0x" + pv.hex(), "proofA": "0x" + (bytes.fromhex(sha(pv)) + bytes(324) + bytes(pad)).hex(), "proofB": "0x" + (b"\x0b" * 260).hex()}


def step(a, e):
    b, c = e["to"], e.get("call")
    s = {"from": str(a["height"]), "to": str(b["height"])}
    n = (len(c["publicValues"]) - 2) // 2 if c else 0
    if c and len(c["proofA"]) == 714 and len(c["proofB"]) == 522 and (n == 512 or n == 480 and not e.get("backfill")):
        ids = ("stepA", "stepB") if n == 512 else ("aggA", "aggB")
        return s | c | {"kind": "direct", "programA": LC[ids[0]], "programB": LC[ids[1]]}
    return s | {"kind": "wrapped", "headerHash": b["hash"], "nextValidatorsHash": b["nextVals"], "seconds": str(b["seconds"]), "nanos": b["nanos"]}


def cut(steps, to, size, files):
    segs = []
    while len(steps) >= size:
        raw = canon({"chainId": LC["chainId"], "format": "zkev-seg/1", "lightClient": LC["address"], "steps": steps[:size]})
        segs.append("0x" + sha(raw))
        files[segs[-1]] = raw.decode()
        steps = steps[size:]
    return {"rest": steps, "segments": segs, "to": str(to)}


def paths(events, named, size):
    """For each named height walk back to the checkpoint; the part made of updates is shared."""
    by = {e["to"]["height"]: e for e in events}
    ups = [e for e in events if not e.get("backfill")]
    before = {e["to"]["height"]: (ups[i - 1]["to"] if i else LC["checkpoint"]) for i, e in enumerate(ups)}
    files, backs, top = {}, [], 100
    for h in sorted(set(named)):
        tail, at = [], h
        while at != 100 and by[at].get("backfill"):
            e = by[at]
            src = LC["checkpoint"] if e["from"] == 100 else by[e["from"]]["to"]
            tail.insert(0, step(src, e))
            at = e["from"]
        top = max(top, at)
        if tail:
            backs.append(cut(tail, h, size, files))
    main = [step(before[e["to"]["height"]], e) for e in ups if e["to"]["height"] <= top]
    return {"backfills": backs, "updates": cut(main, top, size, files)}, files


def up(a, b, how="direct"):
    e = {"to": header(b)}
    if how != "wrapped":
        e["call"] = call(header(a), header(b), agg=how == "agg", items=b - a, pad=32 if how == "padded" else 0)
    return e


def fill(a, b, how="direct"):
    e = up(a, b, how)
    if how == "direct":
        e["call"] = call(header(a), header(b))
    return e | {"backfill": True, "from": a}


def direct_word(st, i, v):
    raw = bytearray.fromhex(st["publicValues"][2:])
    raw[32 * i:32 * i + 32] = v
    st["publicValues"] = "0x" + raw.hex()
    st["proofA"] = "0x" + sha(bytes(raw)) + st["proofA"][66:]


def steps():
    u = [up(100, 110), up(110, 120, "wrapped"), up(120, 130), up(130, 140, "agg"), up(140, 150, "padded"), up(150, 160), up(160, 170), up(170, 180)]
    b = [fill(120, 121), fill(121, 123), fill(123, 125, "wrapped"), fill(125, 126), fill(130, 131), fill(100, 105)]
    ev = u[:6] + b[:2] + u[6:7] + b[2:] + u[7:]
    build = []

    def ok(name, events, named, size=3):
        s, files = paths(events, named, size)
        build.append({"name": name, "size": size, "events": events, "named": named, "steps": s, "files": files})
        return s, files

    ok("the checkpoint itself is named: no step", [], [100])
    ok("fewer steps than a segment", ev, [110, 120])
    ok("exactly one segment, nothing beside it", ev, [130])
    ok("later events change nothing", ev[:3], [130])
    ok("direct, wrapped, aggregate and padded steps over two segments and a rest", ev, [160, 170, 110])
    ok("a path of backfills longer than a segment", ev, [126, 120])
    ok("two backfilled heights, one on the path of the other, and one from the checkpoint", ev, [126, 123, 105])
    ok("a height from updates above the start of a backfill", ev, [131, 160])
    ok("one height named three times", ev, [140, 140, 140])

    # 2,345 wrapped updates at the real size: only the names of the files are given
    many = [{"to": header(h)} for h in range(101, 101 + 2345)]
    s, files = paths(many, [2445], 1000)
    long = {"rule": "update i (1 to 2345) is wrapped and stores height 100+i: hash sha256('header <height>'), nextVals sha256('set'), seconds 1000+height, nanos height mod 7",
            "count": 2345, "segments": s["updates"]["segments"], "lengths": [len(files[n]) for n in s["updates"]["segments"]], "restSha256": "0x" + sha(canon(s["updates"]["rest"]))}

    check = []
    named = {"126": header(126)["hash"], "160": header(160)["hash"], "110": header(110)["hash"]}
    base, bfiles = paths(ev, [126, 160, 110], 3)
    records = {str(h): header(h) for h in (120, 125, 150)}

    def case(name, want, mut=None, n=None, size=3):
        c = json.loads(json.dumps({"name": name, "size": size, "steps": base, "files": bfiles, "records": records, "named": n or named, "want": want}))
        if mut:
            mut(c)
        check.append(c)

    def reseg(c, path, k, f):
        """Changes segment k of a path and names it by its new hash: what somebody who makes his own files can do."""
        old = path["segments"][k]
        g = json.loads(c["files"].pop(old))
        f(g)
        raw = canon(g)
        path["segments"][k] = "0x" + sha(raw)
        c["files"][path["segments"][k]] = raw.decode()

    U = lambda c: c["steps"]["updates"]
    B = lambda c: c["steps"]["backfills"][0]
    case("every step is shown", "")
    case("a segment file is not there", "segment_missing", lambda c: c["files"].pop(U(c)["segments"][0]))
    case("a file under the name of another", "segment_hash", lambda c: c["files"].update({U(c)["segments"][0]: c["files"][U(c)["segments"][1]]}))
    case("the two segments change places", "step_chain_gap", lambda c: U(c)["segments"].reverse())
    case("a segment is left out", "step_chain_gap", lambda c: U(c)["segments"].pop(0))
    case("a segment of two steps", "step_cut", lambda c: reseg(c, U(c), 1, lambda g: g["steps"].pop()))
    case("a segment of another light client", "segment_format", lambda c: reseg(c, U(c), 0, lambda g: g.update(lightClient="0x" + "22" * 20)))
    case("a segment of another chain", "segment_format", lambda c: reseg(c, U(c), 0, lambda g: g.update(chainId="1")))

    def spaced(c):
        raw = c["files"].pop(U(c)["segments"][0]) + "\n"
        U(c)["segments"][0] = "0x" + sha(raw.encode())
        c["files"][U(c)["segments"][0]] = raw
    case("a segment with a line end after it", "segment_format", spaced)

    def inline(c):
        g = json.loads(c["files"][U(c)["segments"].pop()])
        U(c)["rest"] = g["steps"] + U(c)["rest"]
    case("a full segment left in the core", "step_cut", inline)
    case("a proof in a segment does not hold", "groth16", lambda c: reseg(c, U(c), 0, lambda g: g["steps"][0].update(proofA="0x" + "00" * 356)))
    case("a proof in the core does not hold", "groth16", lambda c: B(c)["rest"][0].update(proofA="0x" + "00" * 356))
    case("no record for a wrapped step", "step_record_missing", lambda c: c["records"].pop("120"))
    case("the record of a wrapped step is another header", "step_record", lambda c: c["records"].update({"120": header(120, " fork")}))
    case("the time of a wrapped step is not the recorded one", "step_record", lambda c: reseg(c, U(c), 0, lambda g: g["steps"][1].update(seconds="1121")))
    case("a direct step starts from another header of the same height", "step_statement",
         lambda c: reseg(c, U(c), 0, lambda g: direct_word(g["steps"][2], 4, bytes(32))))
    case("a direct step ends at another height than it says", "step_statement", lambda c: B(c)["rest"][0].update(to="127"))
    case("a step of another Accumulate partition", "step_statement", lambda c: reseg(c, U(c), 0, lambda g: direct_word(g["steps"][0], 2, bytes(32))))
    case("a step without an item", "step_statement", lambda c: reseg(c, U(c), 0, lambda g: direct_word(g["steps"][0], 15, bytes(32))))
    case("a backfill of two hops", "step_statement", lambda c: direct_word(B(c)["rest"][0], 15, word(2)))
    case("a height above 64 bits", "step_statement", lambda c: reseg(c, U(c), 0, lambda g: direct_word(g["steps"][0], 8, word(2**64 + 110))))
    case("a step that names another program", "step_statement", lambda c: B(c)["rest"][0].update(programA=LC["aggA"]))
    case("a wrapped step that also carries a proof", "step_statement", lambda c: reseg(c, U(c), 0, lambda g: g["steps"][1].update(proofA="0x00")))
    case("the update path is longer than needed", "step_not_needed", None, {"126": named["126"], "110": named["110"]})
    case("a path to a height nobody names", "step_not_needed", None, {"160": named["160"]})
    case("a named height without a path", "step_chain_gap", lambda c: c["steps"]["backfills"].clear())
    case("the statement names another hash", "header_hash", None, named | {"110": header(110, " fork")["hash"]})
    case("the statement names another hash for a backfilled height", "header_hash", None, named | {"126": header(126, " fork")["hash"]})
    case("a wrong end", "step_not_needed", lambda c: U(c).update(to="150"))
    case("a backfill path given twice", "step_not_needed", lambda c: c["steps"]["backfills"].append(B(c)))
    write("step_vectors.json", {"format": "certen-step-vectors/1", "prove": "proofA starts with sha256(publicValues)", "lightClient": LC, "build": build, "long": long, "check": check})


# ------------------------------------------------------------- releases
def releases():
    HOUR, book = 3600, "acc://list.acme/book"
    T = lambda hh, mm=0, ss=0: hh * HOUR + mm * 60 + ss
    rel = lambda t, n="A1", **k: {"validFrom": t, "rows": [{"adapter": n, "codeHash": "adapter", "anchor": "N" + n[1:]}]} | k
    ent = lambda p, t, r, **k: {"mainChain": True, "position": p, "time": t, "book": book, "release": r} | k
    R1, R2 = rel(T(8)), rel(T(11), "A2")
    e1, e2 = ent(0, T(9), R1), ent(1, T(10), R2)
    cases = []

    def case(name, entries, d, want=None, hold="", void=None, reads=None):
        reads = reads or [{"operator": o, "time": max(T(20), d), "entries": entries} for o in ("one", "two")]
        cases.append({"name": name, "reads": reads, "d": d, "hold": hold, "want": want, "void": void if void is not None else [""] * len(entries)})

    case("the first release, published after its validFrom", [e1], T(9, 30), R1)
    case("D exactly at a validFrom", [e1, e2], T(11), R2)
    case("D one second before it", [e1, e2], T(11) - 1, R1)
    late = ent(1, T(12), R2)
    case("late: published at 12:00 with validFrom 11:00, D at 11:30", [e1, late], T(11, 30), R1, void=["", "published_late"])
    case("late: the same list, D after both", [e1, late], T(15), R1, void=["", "published_late"])
    case("early by exactly one hour", [e1, ent(1, T(10), R2)], T(12), R2)
    case("one second less", [e1, ent(1, T(10, 0, 1), R2)], T(12), R1, void=["", "published_late"])
    case("two entries with one validFrom: the lower position counts", [e1, e2, ent(2, T(10), rel(T(11), "A3"))], T(12), R2, void=["", "", "valid_from_taken"])
    case("a second entry with the validFrom of the first", [ent(0, T(9), rel(T(14))), ent(1, T(10), rel(T(14), "A2"))], T(15), rel(T(14)), void=["", "valid_from_taken"])
    case("a void entry does not take its validFrom", [e1, ent(1, T(10), rel(T(11), "A3"), book="acc://other.acme/book"), ent(2, T(10), R2)], T(12), R2, void=["", "wrong_signer", ""])
    case("does not parse", [e1, ent(1, T(10), None)], T(12), R1, void=["", "malformed"])
    case("a release without a row", [e1, ent(1, T(10), {"validFrom": T(11), "rows": []})], T(12), R1, void=["", "malformed"])
    case("signed by another book", [e1, e2 | {"book": "acc://certen-protocol.acme/book"}], T(12), R1, void=["", "wrong_signer"])
    case("a scratch write", [e1, e2 | {"mainChain": False, "position": 0}], T(12), R1, void=["", "not_on_main_chain"])
    case("names an effect asserter", [e1, ent(1, T(10), R2 | {"asserter": "E1"})], T(12), R1, void=["", "names_asserter"])
    case("the first entry is void: the next one is the first, and need not be early",
         [ent(0, T(9), R1, book="acc://other.acme/book"), ent(1, T(10), rel(T(8), "A2"))], T(10, 30), rel(T(8), "A2"), void=["wrong_signer", ""])
    f, g = ent(0, T(9), rel(T(16))), ent(1, T(10), rel(T(12), "A2"))
    case("D before every validFrom: the first of the list", [f], T(11), f["release"])
    case("the same D when a later entry names an earlier time: still the first of the list", [f, g], T(11), f["release"])
    case("that later entry from its validFrom on", [f, g], T(12), g["release"])
    case("and the first again from its own", [f, g], T(16), f["release"])
    old = {"operator": "one", "time": T(9, 50), "entries": [e1]}
    new = {"operator": "two", "time": T(11, 30), "entries": [e1, e2]}
    case("read too early: release 2 of 10:00 is in force at 11:00, D is 11:05, one node stands at 09:50", [], T(11, 5), hold="release_list_old", reads=[old, new], void=[""])
    case("one second too early", [], T(11, 5), hold="release_list_old", reads=[new, new | {"operator": "one", "time": T(11, 5) - 1}], void=["", ""])
    case("read exactly at D", [], T(11, 5), R2, reads=[new, new | {"operator": "one", "time": T(11, 5)}], void=["", ""])
    case("an old reading beside two good ones does no harm", [], T(11, 5), R2, reads=[new, old, new | {"operator": "three"}], void=["", ""])
    case("two nodes of one operator", [], T(11, 5), hold="release_list_old", reads=[new, new], void=["", ""])
    case("two operators give different lists", [], T(11, 5), hold="providers_disagree", reads=[new, old | {"time": T(12)}], void=["", ""])
    case("one node already has a release that was published after D", [], T(10, 30), R1,
         reads=[{"operator": "one", "time": T(10, 30), "entries": [e1]}, {"operator": "two", "time": T(13), "entries": [e1, ent(1, T(10, 40), rel(T(12), "A2"))]}], void=[""])
    case("nothing is published", [], T(11), hold="release_list_old")
    write("release_vectors.json", {"format": "certen-release-vectors/1", "book": book, "cases": cases})


steps()
releases()
