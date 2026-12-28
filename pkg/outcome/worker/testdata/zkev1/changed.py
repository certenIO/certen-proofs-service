"""Changes an evidence file in many ways, and lets the reference verifier judge each: none may be verified, and none may end without an answer.

  python changed.py <release list> <file> <number of changes> <seed>

judge.py prepares the reference for the simulated chains, and here it has no file of its own. The blocks that the unchanged file needs are trusted.
"""
import copy, json, os, random, sys, tempfile

sys.dont_write_bytecode = True  # the manifest names every file of this directory
listed, path, count, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
with tempfile.TemporaryDirectory() as empty:
    sys.argv = ["judge.py", listed, empty]
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import judge  # noqa: E402
ref, rnd = judge.zkev_ref, random.Random(seed)
raw, releases = open(path, "rb").read(), json.load(open(listed))
judge.release_list.check_list(releases)
whole = json.loads(raw)
chain = int(whole["core"]["leg"]["chainId"])
trusted = [(chain, bytes.fromhex(b["hash"][2:])) for b in ref.verify(raw, releases)["blocks"]]
judge_it = lambda b: ref.verify(b, releases, trusted_blocks=trusted)
if judge_it(raw)["verdict"] != "verified" or not whole["core"]["authorization"].get("batch"):
    sys.exit("the file itself is not verified, or shows no batch")


def places(v, at=()):
    """The place of every value in the file."""
    yield at
    for k in v if isinstance(v, dict) else range(len(v)) if isinstance(v, list) else ():
        yield from places(v[k], at + (k,))


def turned(s):
    """The text with one character for another of its kind."""
    if len(s) < 3:
        return s + "0"
    i = rnd.randrange(2 if s.startswith("0x") else 0, len(s))
    return s[:i] + rnd.choice([c for c in ("0123456789abcdef" if s.startswith("0x") else "0123456789" if s.isdigit() else "abcxyz") if c != s[i]]) + s[i + 1:]


def changed(tree, at):
    """The file with the value at this place turned, taken away, put twice, or shorter."""
    x = copy.deepcopy(tree)
    on = x
    for k in at[:-1]:
        on = on[k]
    k, v = at[-1], on[at[-1]]
    if isinstance(v, str) and rnd.random() < 0.7:
        on[k] = rnd.choice([turned(v), turned(v), v[:-2], v + "00"])
    elif isinstance(v, bool) or v is None:
        on[k] = rnd.choice([0, "", [], {}])
    elif isinstance(v, int):
        on[k] = rnd.choice([v + 1, v - 1, v + 2 ** 32, str(v), -v - 1])
    elif isinstance(on, list) and rnd.random() < 0.5:
        on.insert(k, copy.deepcopy(v))
    elif rnd.random() < 0.5:
        del on[k]
    else:
        on[k] = None
    if at[0] == "core" and rnd.random() < 0.8:  # what stands beside the core names the new one: the core itself is judged
        for a in x["additions"]:
            if "core" in a:
                a["core"] = ref.tohex(ref.sha256(ref.canonical(x["core"])))
    return x


of_batch = [p for p in places(whole) if p[:3] == ("core", "authorization", "batch") and len(p) > 2]
everywhere = [p for p in places(whole) if p]
seen, said = {raw}, {}
while len(seen) <= count:
    if rnd.random() < 0.15:  # the bytes, as they come
        i = rnd.randrange(len(raw))
        new = rnd.choice([raw[:i] + bytes([raw[i] ^ 1 << rnd.randrange(8)]) + raw[i + 1:], raw[:i], raw[:i] + b" " + raw[i:]])
    else:
        new = ref.canonical(changed(whole, rnd.choice(rnd.choice([of_batch, everywhere]))))
    if new in seen:
        continue
    seen.add(new)
    try:
        r = judge_it(new)
    except Exception as e:
        sys.exit("no answer to change %d: %s: %s\n%s" % (len(seen) - 1, type(e).__name__, e, new[:3000]))
    if r["verdict"] == "verified":
        open(path + ".taken", "wb").write(new)
        sys.exit("change %d is verified" % (len(seen) - 1))
    said[r["reason"]] = said.get(r["reason"], 0) + 1
print("%d changed files, none verified: %s" % (count, json.dumps(said, sort_keys=True)))
