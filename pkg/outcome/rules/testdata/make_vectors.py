"""Makes step_vectors.json and release_vectors.json (C7 and C9 of C07 DESIGN.md, draft 6).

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


def step(a, e, lc=LC):
    b, c = e["to"], e.get("call")
    s = {"from": str(a["height"]), "to": str(b["height"])}
    n = (len(c["publicValues"]) - 2) // 2 if c else 0
    if c and len(c["proofA"]) == 714 and len(c["proofB"]) == 522 and (n == 512 or n == 480 and not e.get("backfill") and "aggA" in lc):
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


def paths(events, named, size, lc=LC):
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
            tail.insert(0, step(src, e, lc))
            at = e["from"]
        top = max(top, at)
        if tail:
            backs.append(cut(tail, h, size, files))
    main = [step(before[e["to"]["height"]], e, lc) for e in ups if e["to"]["height"] <= top]
    return {"backfills": backs, "updates": cut(main, top, size, files)}, files


def up(a, b, how="direct"):
    e = {"to": header(b)}
    if how != "wrapped":
        e["call"] = call(header(a), header(b), agg=how == "agg", items=b - a, pad=32 if how == "padded" else 0)
        if how == "padded B":
            e["call"]["proofB"] += "00" * 32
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

    def ok(name, events, named, size=3, lc=None):
        s, files = paths(events, named, size, lc or LC)
        build.append({"name": name, "size": size, "events": events, "named": named, "steps": s, "files": files} | ({"lightClient": lc} if lc else {}))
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

    # the shape of a call in the builder: each of these is wrapped for one reason
    ok("proof B has 32 bytes more", [up(100, 110, "padded B")], [110])
    ok("a backfill with 480 bytes, under the aggregate programs", [up(100, 110), fill(100, 105, "agg")], [105])
    bare = {k: v for k, v in LC.items() if k not in ("aggA", "aggB")}
    ok("480 bytes where the light client has no aggregate programs", [up(100, 110, "agg")], [110], lc=bare)

    # 2,345 wrapped updates at the real size: only the names of the files are given
    many = [{"to": header(h)} for h in range(101, 101 + 2345)]
    s, files = paths(many, [2445], 100)
    long = {"rule": "update i (1 to 2345) is wrapped and stores height 100+i: hash sha256('header <height>'), nextVals sha256('set'), seconds 1000+height, nanos height mod 7",
            "count": 2345, "segments": s["updates"]["segments"], "lengths": [len(files[n]) for n in s["updates"]["segments"]], "restSha256": "0x" + sha(canon(s["updates"]["rest"]))}

    check = []
    named = {"126": header(126)["hash"], "160": header(160)["hash"], "110": header(110)["hash"]}
    base, bfiles = paths(ev, [126, 160, 110], 3)
    records = {str(h): header(h) for h in (120, 125, 150)}

    direct = lambda a, b, **k: step(a, {"to": b, "call": call(a, b, **k)})
    H = header
    hop = lambda a, b, *steps: {"from": str(a), "to": str(b), "steps": list(steps)}
    hops = [hop(110, 120, direct(H(110), H(115)), direct(H(115), H(120))), hop(123, 125, direct(H(123), H(125), items=2)), hop(140, 150, direct(H(140), H(150), agg=True))]

    def case(name, want, mut=None, n=None, size=3, lc=None):
        c = json.loads(json.dumps({"name": name, "size": size, "steps": base, "files": bfiles, "records": records, "hops": hops, "named": n or named, "want": want} | ({"lightClient": lc} if lc else {})))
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

    # ---- a wrapped step needs a hop (review 5, B1)
    hopof = lambda c, a: next(h for h in c["hops"] if h["from"] == str(a))
    drop = lambda c, a: c["hops"].remove(hopof(c, a))
    case("no hop for a wrapped update", "step_hop_missing", lambda c: drop(c, 110))
    case("no hop for a wrapped backfill", "step_hop_missing", lambda c: drop(c, 123))
    case("a hop without a step", "step_hop_missing", lambda c: hopof(c, 110).update(steps=[]))
    case("a hop, but no record", "step_record_missing", lambda c: c["records"].pop("125"))
    case("the hop of a wrapped update in one proof", "", lambda c: hopof(c, 110).update(steps=[direct(H(110), H(120))]))
    case("a hop of ten proofs", "", lambda c: hopof(c, 110).update(steps=[direct(H(h), H(h + 1)) for h in range(110, 120)]))
    case("a hop of ten proofs, one left out", "step_chain_gap", lambda c: hopof(c, 110).update(steps=[direct(H(h), H(h + 1)) for h in range(110, 120) if h != 114]))
    case("a hop that starts at another height", "step_chain_gap", lambda c: hopof(c, 110)["steps"].pop(0))
    case("a hop that starts at another header of that height", "step_statement", lambda c: hopof(c, 110).update(steps=[direct(header(110, " fork"), H(120))]))
    case("a hop that starts with another validator set", "step_statement", lambda c: hopof(c, 110).update(steps=[direct(H(110) | {"nextVals": h32("other set")}, H(120))]))
    case("a hop that ends too early", "step_hop", lambda c: hopof(c, 110)["steps"].pop())
    case("a hop that ends too late", "step_hop", lambda c: hopof(c, 110)["steps"].append(direct(H(120), H(121))))
    case("a hop that ends at another header of that height", "step_hop", lambda c: hopof(c, 110).update(steps=[direct(H(110), header(120, " fork"))]))
    case("a hop that ends with another validator set", "step_hop", lambda c: hopof(c, 110).update(steps=[direct(H(110), H(120) | {"nextVals": h32("other set")})]))
    case("the second proof of a hop does not hold", "groth16", lambda c: hopof(c, 110)["steps"][1].update(proofA="0x" + "00" * 356))
    case("a wrapped step inside a hop", "step_statement", lambda c: hopof(c, 110).update(steps=[step(H(110), {"to": H(120)})]))

    def lie(c, steps, recs=(), hs=()):
        c.update(steps={"backfills": [], "updates": {"rest": steps, "segments": [], "to": steps[-1]["to"]}}, files={}, records={str(h): H(h) for h in recs}, hops=list(hs))
    n160, w = {"160": named["160"]}, lambda a, b: step(H(a), {"to": H(b)})
    case("every update before a wrapped one left out", "step_hop_missing", lambda c: lie(c, [w(100, 150), direct(H(150), H(160))], recs=[150]), n160)
    case("the same with a proof from the start: another hash, and a header that is proven", "",
         lambda c: lie(c, [w(100, 150), direct(H(150), H(160))], recs=[150], hs=[hop(100, 150, direct(H(100), H(150), items=50))]), n160)
    case("a wrapped step over 250 updates, at the real size", "step_hop_missing", lambda c: lie(c, [w(100, 2600)], recs=[2600]), {"2600": H(2600)["hash"]}, size=100)
    case("the same with a proof", "", lambda c: lie(c, [w(100, 2600)], recs=[2600], hs=[hop(100, 2600, direct(H(100), H(2600), agg=True))]), {"2600": H(2600)["hash"]}, size=100)
    n125 = {"125": H(125)["hash"]}
    case("a wrapped backfill shown as an update", "step_hop_missing", lambda c: lie(c, [w(100, 125)], recs=[125]), n125)

    # ---- one for each rule of a step (review 5, B3). The last backfill, 125 to 126, is changed: no later step sees its end
    last = lambda c: B(c)["rest"][0]
    word_of = lambda i, v: (lambda c: direct_word(last(c), i, v))
    val = lambda h: bytes.fromhex(h[2:])
    case("the start's next validators are not those of the header reached", "step_statement", word_of(5, val(h32("invented set"))))
    case("another statement", "step_statement", word_of(0, val(h32("ZKLC/P_step/v4"))))
    case("another version of the statement", "step_statement", word_of(1, word(4)))
    case("the start's seconds are not those of the header reached", "step_statement", word_of(6, word(1124)))
    case("the start's nanoseconds are not those of the header reached", "step_statement", word_of(7, word(5)))
    case("the start's height is above 64 bits", "step_statement", word_of(3, word(2**64 + 125)))
    case("the end's height is above 64 bits", "step_statement", word_of(8, word(2**64 + 126)))
    case("the end's seconds are above 64 bits", "step_statement", word_of(11, word(2**64 + 1126)))
    case("the end's nanoseconds are 10^9", "step_statement", word_of(12, word(10**9)))
    case("the end's nanoseconds are above 32 bits", "step_statement", word_of(12, word(2**32)))
    case("the end's nanoseconds are above 64 bits", "step_statement", word_of(12, word(2**64)))
    case("the end is earlier than the start", "step_statement", word_of(11, word(1124)))
    case("the end is one nanosecond later", "", lambda c: (word_of(11, word(1125))(c), word_of(12, word(7))(c)))
    case("the end has the time of the start", "step_statement", lambda c: (word_of(11, word(1125))(c), word_of(12, word(6))(c)))
    case("the end is one nanosecond earlier", "step_statement", lambda c: (word_of(11, word(1125))(c), word_of(12, word(5))(c)))
    case("a direct step to its own height", "step_statement", lambda c: (word_of(8, word(125))(c), last(c).update(to="125")))

    def stale(c):
        g = header(150) | {"seconds": 1140, "nanos": 0}
        c["records"]["150"] = g
        c["hops"] = [h for h in c["hops"] if h["from"] != "140"]
        reseg(c, U(c), 1, lambda s: s["steps"][1].update(seconds="1140", nanos=0))
    case("a wrapped step that ends at the time of its start, as its record says", "step_statement", stale)

    def apart(c):
        reseg(c, U(c), 0, lambda g: g["steps"][1].update({"from": "111"}))
        hopof(c, 110)["from"] = "111"
    case("a wrapped step that does not start where the path stands", "step_chain_gap", apart)
    case("proof A has 32 bytes more", "step_statement", lambda c: last(c).update(proofA=last(c)["proofA"] + "00" * 32))
    case("proof B has 32 bytes more", "step_statement", lambda c: last(c).update(proofB=last(c)["proofB"] + "00" * 32))
    case("proof B is one byte short", "step_statement", lambda c: last(c).update(proofB=last(c)["proofB"][:-2]))
    case("a proof in upper case", "step_statement", lambda c: last(c).update(proofB="0x" + "0B" * 260))
    case("public values in upper case", "step_statement", lambda c: last(c).update(publicValues="0x" + last(c)["publicValues"][2:].upper()))
    case("a height with a leading zero", "step_statement", lambda c: last(c).update(to="0126"))
    case("a start with a leading zero", "step_statement", lambda c: last(c).update({"from": "0125"}))
    case("seconds with a leading zero", "step_statement", lambda c: reseg(c, U(c), 0, lambda g: g["steps"][1].update(seconds="01120")))
    case("a backfill with 480 bytes, under the aggregate programs", "step_statement", lambda c: B(c)["rest"].__setitem__(0, direct(H(125), H(126), agg=True)))
    case("480 bytes where the light client has no aggregate programs", "step_statement", lambda c: lie(c, [direct(H(100), H(160), agg=True)]), n160, lc=bare)
    nameless = {k: v for k, v in direct(H(100), H(160), agg=True).items() if k not in ("programA", "programB")}
    case("the same, and the step names no program", "step_statement", lambda c: lie(c, [nameless]), n160, lc=bare)
    case("only a backfilled height is named: the update its path starts from is needed", "", lambda c: U(c).update(json.loads(json.dumps(paths(ev, [126], 3)[0]["updates"]))), {"126": named["126"]})

    def from_zero(c):
        c["steps"]["backfills"][0] = {"rest": [direct(H(100), H(126)) | {"from": "0"}], "segments": [], "to": "126"}
    case("a path of backfills that starts at a height nobody stored", "step_chain_gap", from_zero)
    two, tfiles = paths(ev, [105, 126, 160, 110], 3)
    case("two paths of backfills", "", lambda c: c.update(steps=two, files=tfiles), named | {"105": H(105)["hash"]})
    case("the same in the other order", "step_not_needed", lambda c: c.update(steps=two | {"backfills": two["backfills"][::-1]}, files=tfiles), named | {"105": H(105)["hash"]})
    write("step_vectors.json", {"format": "certen-step-vectors/2", "prove": "proofA starts with sha256(publicValues)", "lightClient": LC, "build": build, "long": long, "check": check})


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

    # worker and gate hold valid releases that need not be the same list (review 5, N2)
    R3, gate = rel(T(13), "A3"), []

    def same(name, worker, held, d, want):
        gate.append({"name": name, "worker": worker, "gate": held, "d": d, "same": want})
    same("one list", [R1, R2], [R1, R2], T(12), True)
    same("the worker has a release that is not in force yet", [R1, R2, R3], [R1, R2], T(13) - 1, True)
    same("from its validFrom on the gate must have it", [R1, R2, R3], [R1, R2], T(13), False)
    same("an old D, long after it", [R1, R2, R3], [R1, R2], T(9), True)
    same("the gate is ahead of the worker, D before the new release", [R1], [R1, R2], T(10), True)
    same("the gate is ahead of the worker, D after it", [R1], [R1, R2], T(12), False)
    same("one validFrom, another anchor", [R1], [json.loads(json.dumps(R1).replace("N1", "N7"))], T(12), False)
    same("the same rows from another validFrom", [R1], [R1 | {"validFrom": T(7)}], T(12), False)
    same("D before every validFrom: the first of each list", [R2, R1], [R2], T(1), True)
    same("the gate holds no release", [R1], [], T(12), False)
    same("the worker holds no release", [], [R1], T(12), False)
    write("release_vectors.json", {"format": "certen-release-vectors/2", "book": book, "cases": cases, "gate": gate})


steps()
releases()
