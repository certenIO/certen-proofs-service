"""Lets the reference verifier of zkev/1 (zkev_ref.py, a copy: see MANIFEST) judge the files that the tests of the worker have made.

  python judge.py <release list> <directory>

The directory holds <name>.json, beside it <name>.list when the test made the file with a release list of its own, and <name>.want with all that the worker said of it and that its gate compares (section 8 of ZKEV1.md). Each file is verified once to learn
which blocks it needs, and once with those blocks trusted, as a caller does who has its own node. Two things of the simulated chains are no part
of zkev/1, and are allowed for here (three with the proofs, below): anvil keeps the slot that was cleared in a storage trie, with an empty value, and a history that was signed for
Base Sepolia stands in for Adiri's. And there is no real proof of version 5 for a history of version 4: simchain/five.go invents both, and those of a batch, all bytes the same.
Exactly those, and only for the program ids that simchain invents with them, are not calculated; whatever else the file says of them is judged.
"""
import glob, json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import zkev_lib  # noqa: E402
import release_list  # noqa: E402
import zkev_ref  # noqa: E402

ADIRI, adiri, need, good = 2017, False, zkev_ref.need, (set(), set())
for c in list(vars(zkev_lib).values()):
    if isinstance(c, type) and "slot" in vars(c):
        def slot(self, account, key, real=c.slot):
            empty = account is not None and self.nodes.get(account["storage"], zkev_lib.keccak(zkev_lib.word(key))) == b"\x80"
            return bytes(32) if empty else real(self, account, key)
        c.slot = slot
invented = {bytes([0xA1]) * 356: bytes([0xA5]) * 32, bytes([0xB1]) * 260: bytes([0xB5]) * 32,  # simchain.IntentProgramA and B
            bytes([0xA2]) * 356: bytes([0xA6]) * 32, bytes([0xB2]) * 260: bytes([0xB6]) * 32}  # simchain.BatchProgramA and B
for name in ("check_a", "check_b"):
    def check(program, public_values, proof, real=getattr(zkev_ref.bn254, name)):
        return None if invented.get(bytes(proof)) == bytes(program) else real(program, public_values, proof)
    check.__name__ = name  # zkev_ref keeps answers by it
    setattr(zkev_ref.bn254, name, check)
zkev_ref.need = lambda ok, reason, *detail: None if adiri and reason == "transaction_chain" else need(ok, reason, *detail)

releases, folder = sys.argv[1:]
releases = json.load(open(releases))
release_list.check_list(releases)  # as zkev_ref.py's main does: no answer from a list that is none
for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
    raw, want = open(path, "rb").read(), json.load(open(path[:-5] + ".want"))
    own = path[:-5] + ".list"
    lst = json.load(open(own)) if os.path.exists(own) else releases
    release_list.check_list(lst)
    chain = int(json.loads(raw)["core"]["leg"]["chainId"])
    adiri = chain == ADIRI
    r = zkev_ref.verify(raw, lst)
    r = zkev_ref.verify(raw, lst, trusted_blocks=[(chain, bytes.fromhex(b["hash"][2:])) for b in r["blocks"]])
    o = r["outcome"] or {}
    block = o.get("block") or {}
    got = {"status": o.get("status"), "reason": o.get("reason") or "", "authorization": o.get("authorization"), "leaf": o.get("leaf"),
           "transaction": o.get("transaction") or "", "number": block.get("number"), "hash": block.get("hash"), "timestamp": block.get("timestamp"),
           "evidence": r["evidenceHash"], "effects": (r["effects"] or {}).get("verdict")}
    if r["verdict"] != "verified" or got != want:
        print("%s: %s %s %s\n got %s\nwant %s" % (os.path.basename(path), r["verdict"], r["reason"], r["detail"], got, want))
    else:
        good[adiri].add(raw)
print("verified %d and %d on Adiri" % (len(good[0]), len(good[1])))
