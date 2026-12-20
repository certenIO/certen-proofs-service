"""Lets the reference verifier of zkev/1 (zkev_ref.py, a copy: see MANIFEST) judge the files that the tests of the worker have made.

  python judge.py <release list> <directory>

The directory holds <name>.json, and <name>.want with the status, reason, authorization and block that the worker said. Each file is verified once to learn
which blocks it needs, and once with those blocks trusted, as a caller does who has its own node. Two things of the simulated chains are no part
of zkev/1, and are allowed for here: anvil keeps the slot that was cleared in a storage trie, with an empty value, and a history that was signed for
Base Sepolia stands in for Adiri's.
"""
import glob, json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import zkev_lib  # noqa: E402
import zkev_ref  # noqa: E402

ADIRI, adiri, need, good = 2017, False, zkev_ref.need, set()
for c in list(vars(zkev_lib).values()):
    if isinstance(c, type) and "slot" in vars(c):
        def slot(self, account, key, real=c.slot):
            empty = account is not None and self.nodes.get(account["storage"], zkev_lib.keccak(zkev_lib.word(key))) == b"\x80"
            return bytes(32) if empty else real(self, account, key)
        c.slot = slot
zkev_ref.need = lambda ok, reason, *detail: None if adiri and reason == "transaction_chain" else need(ok, reason, *detail)

releases, folder = sys.argv[1:]
releases = json.load(open(releases))
for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
    raw, want = open(path, "rb").read(), json.load(open(path[:-5] + ".want"))
    chain = int(json.loads(raw)["core"]["leg"]["chainId"])
    adiri = chain == ADIRI
    r = zkev_ref.verify(raw, releases)
    r = zkev_ref.verify(raw, releases, trusted_blocks=[(chain, bytes.fromhex(b["hash"][2:])) for b in r["blocks"]])
    o = r["outcome"] or {}
    got = [r["verdict"], o.get("status"), o.get("reason") or "", o.get("authorization"), (o.get("block") or {}).get("number")]
    if got != ["verified"] + want:
        print("%s: %s, want %s: %s %s" % (os.path.basename(path), got, want, r["reason"], r["detail"]))
    elif not adiri:
        good.add(raw)
print("verified %d" % len(good))
