"""Encodings used by the zkev/1 reference verifier: canonical JSON, RLP, Merkle-Patricia, Accumulate transactions, the kernel index.

Standard library, plus keccak-256 from pycryptodome. No network. Written from spec/ZKEV1.md, SPEC-B 1 and 3, DerivationV1.sol.
"""
import hashlib, json, re, sys

from Crypto.Hash import keccak as _k

OFF = set()   # rule_kill only: (file, line) of need() calls that are switched off
HIT = set()   # (file, line) of need() calls that refused
MAX_FILE, MAX_NODES, MAX_NEST = 64 << 20, 8192, 64
U64, U256, WEEK = (1 << 64) - 1, (1 << 256) - 1, 7 * 86400


def sha256(b):
    return hashlib.sha256(b).digest()


def keccak(b):
    return _k.new(digest_bits=256, data=b).digest()


class Refused(Exception):
    def __init__(self, reason, detail=""):
        Exception.__init__(self, reason + ": " + detail)
        self.reason, self.detail = reason, detail


class Missing(Exception):
    """a trie node that the file does not hold"""


def need(ok, reason, detail=""):
    if ok:
        return
    f = sys._getframe(1)
    site = (f.f_code.co_filename.replace("\\", "/").rsplit("/", 1)[-1], f.f_lineno)
    if site in OFF:
        return
    HIT.add(site)
    raise Refused(reason, detail)


def unhex(s):
    return bytes.fromhex(s[2:])


def tohex(b):
    return "0x" + b.hex()


def word(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else x.rjust(32, b"\0")


def words(b):
    return [b[i:i + 32] for i in range(0, len(b), 32)]


# ------------------------------------------------------------------ 2.1 canonical JSON
def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _pairs(p):
    d = dict(p)
    if len(d) != len(p):
        raise ValueError("duplicate key")
    return d


def _no(x):
    raise ValueError("number form " + str(x))


def parse(raw):
    need(len(raw) <= MAX_FILE, "too_large", "file")
    try:
        v = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs, parse_float=_no, parse_constant=_no)
        same = canonical(v) == raw
    except (ValueError, RecursionError) as e:
        raise Refused("format", "not JSON of the allowed form: " + str(e)[:80])
    need(same, "format", "bytes are not the canonical encoding")
    need(isinstance(v, dict), "format", "not an object")
    return v


# ---- shapes: a dict is an object with exactly these keys, a list [x] is an array of x, a function tests a leaf
def hexstr(n=None):
    pat = re.compile(r"0x([0-9a-f]{2})*\Z" if n is None else r"0x[0-9a-f]{%d}\Z" % (2 * n))
    return lambda v: isinstance(v, str) and pat.match(v) is not None


def num(bits):
    return lambda v: isinstance(v, str) and re.match(r"(0|[1-9][0-9]{0,77})\Z", v) is not None and int(v) < 1 << bits


def small(lo, hi):
    return lambda v: type(v) is int and lo <= v <= hi


def oneof(*a):
    return lambda v: isinstance(v, str) and v in a


def text(v):
    return isinstance(v, str) and len(v) <= 4096 and all(0x20 <= ord(c) <= 0x7e for c in v)


def boolean(v):
    return type(v) is bool


class Null:
    def __init__(self, s):
        self.s = s


class Kinds:
    def __init__(self, **k):
        self.k = k


class Either:
    """an object of one of several forms, told apart by its keys"""

    def __init__(self, *forms):
        self.forms = forms


def shape(v, s, at="core"):
    if isinstance(s, Null):
        if v is not None:
            shape(v, s.s, at)
    elif isinstance(s, Kinds):
        need(isinstance(v, dict) and isinstance(v.get("kind"), str) and v["kind"] in s.k, "format", at + ".kind")
        shape(v, s.k[v["kind"]], at)
    elif isinstance(s, Either):
        form = next((f for f in s.forms if isinstance(v, dict) and set(f) == set(v)), None)
        need(form is not None, "format", at + ": none of the forms")
        shape(v, form, at)
    elif isinstance(s, dict):
        need(isinstance(v, dict) and set(v) == set(s), "format", at + ": not an object, or unknown or missing keys")
        for k in s:
            shape(v[k], s[k], at + "." + k)
    elif isinstance(s, list):
        need(isinstance(v, list), "format", at + " is not an array")
        for i, x in enumerate(v):
            shape(x, s[0], "%s[%d]" % (at, i))
    else:
        need(s(v), "format", at)


# ------------------------------------------------------------------ RLP and Merkle-Patricia
def rlp_decode(b):
    """one item, all of b. Lists may be 64 deep"""
    v, n = _rlp(b, 0, len(b), 0)
    if n != len(b):
        raise ValueError("bytes after the RLP item")
    return v


def _rlp(b, p, last, deep):
    """the item at p. It ends at or before `last`, the end of the list that holds it"""
    if p >= last:
        raise ValueError("RLP ends early")
    c = b[p]
    if c < 0x80:
        return b[p:p + 1], p + 1
    if c <= 0xbf:
        n, p = _rlp_len(b, p, c, 0x80, last)
        if n == 1 and b[p] < 0x80:
            raise ValueError("RLP byte not in its short form")
        return b[p:p + n], p + n
    n, p = _rlp_len(b, p, c, 0xc0, last)
    if deep >= MAX_NEST:
        raise ValueError("RLP lists too deep")
    end, out = p + n, []
    while p < end:
        v, p = _rlp(b, p, end, deep + 1)
        out.append(v)
    return out, p


def _rlp_len(b, p, c, base, last):
    if c - base <= 55:
        n, p = c - base, p + 1
    else:
        k = c - base - 55
        x = b[p + 1:p + 1 + k]
        if p + 1 + k > last or x[0] == 0 or int.from_bytes(x, "big") <= 55:
            raise ValueError("RLP length not minimal")
        n, p = int.from_bytes(x, "big"), p + 1 + k
    if p + n > last:
        raise ValueError("RLP ends early")
    return n, p


def rlp_encode(v):
    if isinstance(v, list):
        body, base = b"".join(rlp_encode(x) for x in v), 0xc0
    else:
        if len(v) == 1 and v[0] < 0x80:
            return v
        body, base = v, 0x80
    if len(body) <= 55:
        return bytes([base + len(body)]) + body
    n = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(n)]) + n + body


def minimal(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def uint(b, limit=U64):
    if not isinstance(b, bytes) or b[:1] == b"\0" or int.from_bytes(b, "big") > limit:
        raise ValueError("not a minimal integer")
    return int.from_bytes(b, "big")


EMPTY_ROOT = keccak(b"\x80")


class Nodes:
    """2.2: ascending by keccak, unique, each used."""

    def __init__(self, nodes, where):
        self.m, last = {}, b""
        for x in nodes:
            raw = unhex(x)
            h = keccak(raw)
            need(h > last, "format", where + ": nodes are not in ascending order or repeat")
            self.m[h], last = raw, h
        self.used = set()

    def all_used(self):
        return len(self.used) == len(self.m)

    def _load(self, h):
        if h not in self.m:
            raise Missing(tohex(h))
        self.used.add(h)
        return rlp_decode(self.m[h])

    def get(self, root, key):
        """the value, or None when the trie proves that the key is absent"""
        if root == EMPTY_ROOT:
            return None
        nib = [x for c in key for x in (c >> 4, c & 15)]
        node = self._load(root)
        while True:
            if not isinstance(node, list) or len(node) not in (2, 17):
                raise ValueError("not a trie node")
            if len(node) == 17:
                if not nib:
                    return node[16] or None
                nxt, nib = node[nib[0]], nib[1:]
            else:
                p = node[0]
                if not isinstance(p, bytes) or not p or p[0] >> 4 > 3 or (not p[0] >> 4 & 1 and p[0] & 15):
                    raise ValueError("bad path")
                path = ([p[0] & 15] if p[0] >> 4 & 1 else []) + [x for c in p[1:] for x in (c >> 4, c & 15)]
                if p[0] >> 4 & 2:
                    if path != nib:
                        return None
                    if not isinstance(node[1], bytes) or not node[1]:
                        raise ValueError("bad leaf")
                    return node[1]
                if not path:
                    raise ValueError("empty extension")
                if nib[:len(path)] != path:
                    return None
                nxt, nib = node[1], nib[len(path):]
            if isinstance(nxt, list):
                node = nxt
            elif nxt == b"":
                return None
            elif len(nxt) == 32:
                node = self._load(nxt)
            else:
                raise ValueError("bad child")


# ------------------------------------------------------------------ Accumulate encodings (SPEC-B 1, 3)
def uvarint(b, p):
    n = s = 0
    for i in range(10):
        if p >= len(b):
            break
        c = b[p]
        p += 1
        n |= (c & 127) << s
        s += 7
        if c < 128:
            if (i and c == 0) or n > U64:
                break
            return n, p
    raise ValueError("bad uvarint")


def lv(b, p):
    n, p = uvarint(b, p)
    if n >= 1 << 24 or p + n > len(b):
        raise ValueError("a value runs past the end")
    return b[p:p + n], p + n


def merkle(hs):
    pend = []
    for h in hs:
        i = 0
        while i < len(pend) and pend[i] is not None:
            h, pend[i] = sha256(pend[i] + h), None
            i += 1
        if i == len(pend):
            pend.append(None)
        pend[i] = h
    r = None
    for h in pend:
        if h is not None:
            r = h if r is None else sha256(h + r)
    return r


def decode_transaction(raw):
    """-> (txHash, principal, items, entryHash). Raises ValueError."""
    f, p = uvarint(raw, 0)
    header, p = lv(raw, p)
    g, p = uvarint(raw, p)
    body, p = lv(raw, p)
    if (f, g) != (1, 2) or p != len(raw):
        raise ValueError("not a header and a body")
    if len(header) == 64:
        raise ValueError("a header of 64 bytes")
    last, q, principal = 0, 0, None
    while q < len(header):
        f, q = uvarint(header, q)
        if not 1 <= f <= 8 or f < last or (f == last and f != 7):
            raise ValueError("header fields")
        last = f
        if f == 2:
            if q + 32 > len(header) or header[q:q + 32] == bytes(32):
                raise ValueError("initiator")
            q += 32
        else:
            v, q = lv(header, q)
            if not v:
                raise ValueError("an empty field is written")
            if f == 1:
                principal = v
    if principal is None:
        raise ValueError("no principal")
    if body[:3] != b"\x01\x05\x02":
        raise ValueError("the body is not WriteData with an entry")
    entry, q = lv(body, 3)
    rest = body[q:]
    if rest not in (b"", b"\x04\x01"):
        raise ValueError("body fields after the entry")
    if entry[:2] != b"\x01\x03":
        raise ValueError("the entry is not a DoubleHash entry")
    items, q = [], 2
    while q < len(entry):
        f, q = uvarint(entry, q)
        if f != 2:
            raise ValueError("entry fields")
        x, q = lv(entry, q)
        items.append(x)
    if not items:
        raise ValueError("no items")
    entry_hash = sha256(merkle([sha256(x) for x in items]))
    return sha256(sha256(header) + sha256(sha256(b"\x01\x05" + rest) + entry_hash)), principal.decode("ascii"), items, entry_hash


INDEX_MAGIC = b"CERTEN-KERNEL-INDEX".ljust(32, b"\0")


def decode_index(b):
    """DerivationV1.legCount and find: the legs, or ValueError."""
    if len(b) < 352 or b[:32] != INDEX_MAGIC or int.from_bytes(b[32:64], "big") != 1:
        raise ValueError("not an index of version 1")
    n = int.from_bytes(b[64:96], "big")
    if not 1 <= n <= 16 or len(b) != 96 + 256 * n:
        raise ValueError("leg count")
    legs, seen = [], set()
    for i in range(n):
        w = words(b[96 + 256 * i:352 + 256 * i])
        v = [int.from_bytes(x, "big") for x in w]
        if v[0] == 0 or v[1] == 0 or v[1] >> 160 or v[2] not in (1, 2) or v[6] > U64 or v[5] > v[6] or v[6] - v[5] > WEEK:
            raise ValueError("leg %d" % i)
        if (v[0], v[1]) in seen:
            raise ValueError("a kernel is named twice")
        seen.add((v[0], v[1]))
        legs.append({"chainId": v[0], "kernel": w[1][12:], "kind": v[2], "payloadHash": w[3], "epoch": w[4], "notBefore": v[5],
                     "notAfter": v[6], "afterTx": w[7]})
    if n != 1 and any(x["kind"] == 2 for x in legs):
        raise ValueError("a control leg stands alone")
    return legs


LEAF_TAG = keccak(b"certen:kernel:v1")


def leaf_of(leg, account_id, tx):
    return keccak(b"".join(word(x) for x in (LEAF_TAG, 1, leg["chainId"], leg["kernel"], account_id, leg["kind"], leg["payloadHash"], tx,
                                             leg["epoch"], leg["notBefore"], leg["notAfter"], leg["afterTx"])))


def url_ok(u):
    """KERNEL_SPEC 1.1, CertenKernel._checkUrl"""
    if not 9 <= len(u) <= 255 or not u.startswith("acc://"):
        return False
    host, slash, path = u[6:].partition("/")
    if not slash or not all(re.fullmatch(r"[a-z0-9-]+", x) for x in host.split(".")):
        return False
    return all(re.fullmatch(r"[a-z0-9\-._~$&+=:@]+", x) and x.strip(".") for x in path.split("/"))


# ------------------------------------------------------------------ contract ABI
def abi_bytes(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def abi_tuple(parts):
    """head of offsets, then the encoded dynamic parts"""
    head, tail = b"", b""
    for p in parts:
        head += word(32 * len(parts) + len(tail))
        tail += p
    return head + tail


def constructor_args(principal, control, verifiers, hashes):
    arr = lambda xs: word(len(xs)) + b"".join(word(x) for x in xs)
    return abi_tuple([abi_bytes(principal.encode()), abi_bytes(control.encode()), arr(verifiers), arr(hashes)])


SEL_PROVE = keccak(b"proveIntent(bytes,bytes,bytes)")[:4]
SEL_PROVE_5 = keccak(b"proveIntent(bytes,uint256[],bytes,bytes)")[:4]
SEL_UPDATE = keccak(b"update(bytes,bytes,bytes)")[:4]
SEL_BACKFILL = keccak(b"backfill(bytes,bytes,bytes)")[:4]


def direct_args_5(tx, to, length):
    """6.2 for version 5: (publicValues, proofA, proofB, chains) if the transaction is a direct call, else None"""
    b = tx["input"][4:]
    if tx["type"] not in (0, 1, 2, 4) or tx["to"] != to or tx["input"][:4] != SEL_PROVE_5:
        return None
    at = 128 + 32 + length  # the length is a multiple of 32
    pv, n = b[160:at], int.from_bytes(b[at:at + 32], "big")
    if 32 * n > len(b):
        return None
    chains = [int.from_bytes(b[at + 32 + 32 * i:at + 64 + 32 * i], "big") for i in range(n)]
    at += 32 + 32 * n
    a = b[at + 32:at + 388]
    c = b[at + 32 + 384 + 32:at + 32 + 384 + 292]
    return (pv, a, c, chains) if abi_tuple([abi_bytes(pv), abi_chains(chains)[32:], abi_bytes(a), abi_bytes(c)]) == b else None


SEL_BATCH = keccak(b"proveBatch(bytes,uint256[],bytes,uint256,bytes,bytes)")[:4]
SEL_LEAF = keccak(b"recordLeaf(bytes,bytes,bytes32[],uint256)")[:4]


def abi_read(b, kinds):
    """The arguments of an input without its selector, by their kinds ("bytes", "words" for an array of words, "number"), if b is their canonical encoding, else None"""
    if len(b) < 32 * len(kinds):
        return None
    out, head, tail = [], b"", b""
    for i, kind in enumerate(kinds):
        x = int.from_bytes(b[32 * i:32 * i + 32], "big")
        if kind == "number":
            out.append(x)
            head += word(x)
            continue
        if x != 32 * len(kinds) + len(tail) or len(b) < x + 32:
            return None
        n = int.from_bytes(b[x:x + 32], "big")
        size = 32 * n if kind == "words" else n
        if x + 32 + size > len(b):
            return None
        value = b[x + 32:x + 32 + size]
        out.append(words(value) if kind == "words" else value)
        head += word(x)
        tail += word(n) + value + bytes(-size % 32)
    return out if head + tail == b else None


def direct_batch(tx, to):
    """6.1b: (public values, chains, sections, index, proof A, proof B) of a direct `proveBatch`, else None"""
    a = tx["type"] in (0, 1, 2, 4) and tx["to"] == to and tx["input"][:4] == SEL_BATCH and abi_read(tx["input"][4:], ("bytes", "words", "bytes", "number", "bytes", "bytes"))
    good = a and (len(a[0]), len(a[4]), len(a[5])) == (96, 356, 260) and len(a[2]) in range(416, 8 * 416 + 1, 416) and a[3] < len(a[2]) // 416
    return a if good else None


def direct_leaf(tx, to):
    """6.1b: (section, leaf, path, right) of a direct `recordLeaf`, else None"""
    a = tx["type"] in (0, 1, 2, 4) and tx["to"] == to and tx["input"][:4] == SEL_LEAF and abi_read(tx["input"][4:], ("bytes", "bytes", "words", "number"))
    return a if a and (len(a[0]), len(a[1])) == (416, 320) and len(a[2]) <= 6 and a[3] < 2 ** len(a[2]) else None


def abi_chains(chains):
    """abi.encode(uint256[])"""
    return b"".join(x.to_bytes(32, "big") for x in [32, len(chains), *chains])


def direct_args(tx, to, selectors, length):
    """6.2: (publicValues, proofA, proofB) if the transaction is a direct call, else None"""
    sel = tx["input"][:4]
    if tx["type"] not in (0, 1, 2, 4) or tx["to"] != to or sel not in selectors:
        return None
    args, off = [], 100
    for size in (length, 356, 260):
        args.append(tx["input"][off + 32:off + 32 + size])
        off += 32 + size + (-size % 32)
    return args if sel + abi_tuple([abi_bytes(a) for a in args]) == tx["input"] else None


def step_args(tx, light_client, row):
    """6.2 for a header: the arguments of a direct `update` or `backfill`, or None. Only `update` takes an aggregate, where the row has its programs"""
    args = direct_args(tx, light_client, (SEL_UPDATE, SEL_BACKFILL), 512)
    if args is None and row["aggProgramA"] is not None:
        args = direct_args(tx, light_client, (SEL_UPDATE,), 480)
    return args


SIG_EXECUTE = b"execute((uint32,bytes32,bytes32,uint64,uint64,bytes32),(address,uint256,bytes,uint256,bool)[],address,bytes)"
SIG_CONTROL = b"control((uint32,bytes32,bytes32,uint64,uint64,bytes32),(uint8,address,bytes32)[],bytes32,address,bytes)"


def is_kernel_call(tx, kernel, kind):
    """7.3: the transaction calls the kernel itself, and its input is the canonical encoding of its own decoded arguments"""
    raw = tx["input"]
    if tx["type"] not in (0, 1, 2, 4) or tx["to"] != kernel or raw[:4] != keccak(SIG_EXECUTE if kind == 1 else SIG_CONTROL)[:4]:
        return False
    b = raw[4:]

    def u(p, bits=256):
        if p + 32 > len(b) or int.from_bytes(b[p:p + 32], "big") >> bits:
            raise ValueError("ends early, or too wide")
        return int.from_bytes(b[p:p + 32], "big")

    def data(p):
        n = u(p)
        if p + 32 + n > len(b):
            raise ValueError("ends early")
        return abi_bytes(b[p + 32:p + 32 + n])
    try:
        fields = word(u(0, 32)) + b[32:96] + word(u(96, 64)) + word(u(128, 64)) + b[160:192]
        at, more = u(192), kind - 1  # `control` has the salt after the list
        n = u(at)
        if n > len(b):
            return False
        if kind == 1:
            call = lambda p: b"".join(word(x) for x in (u(p, 160), u(p + 32), 160, u(p + 96), u(p + 128, 1))) + data(p + u(p + 64))
            body = word(n) + abi_tuple([call(at + 32 + u(at + 32 + 32 * i)) for i in range(n)])
        else:
            body = word(n) + b"".join(word(u(p, 8)) + word(u(p + 32, 160)) + word(u(p + 64)) for p in range(at + 32, at + 32 + 96 * n, 96))
        size = 32 * (9 + more)
        end = 224 + 32 * more
        return b == fields + word(size) + b[224:end] + word(u(end, 160)) + word(size + len(body)) + body + data(u(end + 32))
    except ValueError:
        return False


# ------------------------------------------------------------------ target chain pieces
def decode_header(raw):
    f = rlp_decode(raw)
    if not isinstance(f, list) or not 15 <= len(f) <= 32 or any(not isinstance(x, bytes) for x in f) \
            or [len(f[i]) for i in (0, 3, 4, 5)] != [32] * 4 or len(f[14]) != 8:
        raise ValueError("not a block header")
    return {"hash": keccak(raw), "parent": f[0], "state": f[3], "txs": f[4], "receipts": f[5], "number": uint(f[8]), "timestamp": uint(f[11]),
            "epoch": int.from_bytes(f[14][:4], "big")}  # `epoch`: on Adiri only


def decode_envelope(raw):
    t = 0 if raw[0] >= 0xc0 else raw[0]
    out = {"type": t, "hash": keccak(raw), "to": None, "input": b"", "chainId": None}
    if t == 0:
        f = rlp_decode(raw)
        if len(f) != 9:
            raise ValueError("legacy transaction")
        v = uint(f[6], U256)
        out.update(to=f[3], input=f[5], chainId=(v - 35) // 2 if v >= 35 else None)
    elif t in (1, 2, 4):
        f = rlp_decode(raw[1:])
        i = 4 if t == 1 else 5
        if len(f) != {1: 11, 2: 12, 4: 13}[t]:
            raise ValueError("typed transaction")
        out.update(to=f[i], input=f[i + 2], chainId=uint(f[0], U256))
    if not isinstance(out["to"] or b"", bytes) or not isinstance(out["input"], bytes):
        raise ValueError("a list in the place of `to` or `input`")
    return out


def decode_receipt(raw):
    """-> (type, succeeded, logs)"""
    t = 0 if raw[0] >= 0xc0 else raw[0]
    r = rlp_decode(raw if t == 0 else raw[1:])
    if not isinstance(r, list) or len(r) < 4 or not isinstance(r[3], list):
        raise ValueError("receipt form")
    logs = []
    for x in r[3]:
        if len(x) != 3 or len(x[0]) != 20 or not isinstance(x[1], list) or any(len(y) != 32 for y in x[1]) or not isinstance(x[2], bytes):
            raise ValueError("log form")
        logs.append({"address": x[0], "topics": x[1], "data": x[2]})
    return t, r[0] == b"\x01", logs


def plus(slot, i):
    return word((int.from_bytes(slot, "big") + i) & U256)


class State:
    """account and storage facts under one state root"""

    def __init__(self, root, nodes):
        self.root, self.nodes = root, nodes

    def account(self, a):
        v = self.nodes.get(self.root, keccak(a))
        if v is None:
            return None
        f = rlp_decode(v)
        if not isinstance(f, list) or len(f) != 4 or len(f[2]) != 32 or len(f[3]) != 32:
            raise ValueError("account form")
        return {"storage": f[2], "code": f[3]}

    def slot(self, acc, key):
        v = None if acc is None else self.nodes.get(acc["storage"], keccak(word(key)))
        if v is None:
            return bytes(32)
        x = rlp_decode(v)
        if not isinstance(x, bytes) or not 0 < len(x) <= 32 or x[0] == 0:
            raise ValueError("slot value form")
        return word(x)
