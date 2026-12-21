"""BN254 pairing check and the two Groth16 wrappers of spec/public-inputs.md. Python standard library only.

Oracle code: it is written from the formulas and shares nothing with the TypeScript or the Solidity verifier.
The verifying keys are read from keys.json, which tools/zkev/extract_keys.py writes from the vendored sources.
"""
import hashlib, json, os

P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
LOOP = 29793968203157093288  # 6u + 2, u = 4965661367192848881
KEYS = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.json")))


def sha256(b):
    return hashlib.sha256(b).digest()


# ---- Fp2 = Fp[i]/(i^2 + 1), as (c0, c1)
def f2mul(a, b):
    x, y = a[0] * b[0], a[1] * b[1]
    return ((x - y) % P, ((a[0] + a[1]) * (b[0] + b[1]) - x - y) % P)


def f2add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def f2sub(a, b):
    return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)


def f2inv(a):
    d = pow(a[0] * a[0] + a[1] * a[1], -1, P)
    return (a[0] * d % P, -a[1] * d % P)


def f2pow(a, e):
    r = (1, 0)
    while e:
        if e & 1:
            r = f2mul(r, a)
        a = f2mul(a, a)
        e >>= 1
    return r


XI = (9, 1)
B2 = f2mul((3, 0), f2inv(XI))
G1X, G1Y, G2X = f2pow(XI, (P - 1) // 3), f2pow(XI, (P - 1) // 2), f2pow(XI, (P * P - 1) // 3)
assert f2pow(XI, (P * P - 1) // 2) == (P - 1, 0)


# ---- Fp12 = Fp2[w]/(w^6 - xi), six coefficients
def f12mul(a, b):
    t = [[0, 0] for _ in range(11)]
    for i, x in enumerate(a):
        if x == (0, 0):
            continue
        for j, y in enumerate(b):
            if y == (0, 0):
                continue
            u, v = x[0] * y[0], x[1] * y[1]
            t[i + j][0] += u - v
            t[i + j][1] += (x[0] + x[1]) * (y[0] + y[1]) - u - v
    out = []
    for i in range(6):
        c0, c1 = t[i]
        if i < 5:
            h0, h1 = t[i + 6]
            c0, c1 = c0 + 9 * h0 - h1, c1 + h0 + 9 * h1
        out.append((c0 % P, c1 % P))
    return out


ONE = [(1, 0)] + [(0, 0)] * 5


# ---- curves, affine, None is infinity
def g1_on(p):
    return p is None or (p[1] * p[1] - p[0] ** 3 - 3) % P == 0


def g1_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)


def mul(add, p, k):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def g1_neg(p):
    return None if p is None else (p[0], -p[1] % P)


def g2_on(q):
    return q is None or f2mul(q[1], q[1]) == f2add(f2mul(f2mul(q[0], q[0]), q[0]), B2)


def _slope(a, b):
    if a[0] == b[0]:
        if f2add(a[1], b[1]) == (0, 0):
            return None
        return f2mul(f2mul((3, 0), f2mul(a[0], a[0])), f2inv(f2add(a[1], a[1])))
    return f2mul(f2sub(b[1], a[1]), f2inv(f2sub(b[0], a[0])))


def _chord(a, b, m):
    x = f2sub(f2sub(f2mul(m, m), a[0]), b[0])
    return (x, f2sub(f2mul(m, f2sub(a[0], x)), a[1]))


def g2_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    m = _slope(a, b)
    return None if m is None else _chord(a, b, m)


def g2_neg(q):
    return None if q is None else (q[0], (-q[1][0] % P, -q[1][1] % P))


def g2_in_subgroup(q):
    return q is None or mul(g2_add, q, R) is None


def _miller(f, p, q):
    def line(f, t, u):
        m = _slope(t, u)
        c1 = (-m[0] * p[0] % P, -m[1] * p[0] % P)
        c3 = f2sub(f2mul(m, t[0]), t[1])
        return f12mul(f, [(p[1], 0), c1, (0, 0), c3, (0, 0), (0, 0)]), _chord(t, u, m)
    g, t = ONE, q
    for b in bin(LOOP)[3:]:
        g = f12mul(g, g)
        g, t = line(g, t, t)
        if b == "1":
            g, t = line(g, t, q)
    conj = lambda a: (a[0], -a[1] % P)
    q1 = (f2mul(conj(q[0]), G1X), f2mul(conj(q[1]), G1Y))
    q2 = (f2mul(q[0], G2X), q[1])  # minus pi^2(q)
    g, t = line(g, t, q1)
    g, t = line(g, t, q2)
    return f12mul(f, g)


HARD = (P ** 6 + 1) // R
assert (P ** 6 + 1) % R == 0


def pairing_is_one(pairs):
    """product of e(p, q) == 1. Points must be checked before."""
    f = ONE
    for p, q in pairs:
        if p is not None and q is not None:
            f = _miller(f, p, q)
    r, e, b = ONE, HARD, f
    while e:
        if e & 1:
            r = f12mul(r, b)
        b = f12mul(b, b)
        e >>= 1
    # r^(p^6 - 1) == 1  <=>  r is in Fp6  <=>  the odd coefficients are zero
    return all(r[i] == (0, 0) for i in (1, 3, 5)) and any(c != (0, 0) for c in r)


def _g1(b):
    x, y = int.from_bytes(b[:32], "big"), int.from_bytes(b[32:64], "big")
    if x >= P or y >= P:
        raise ValueError("coordinate")
    p = None if (x, y) == (0, 0) else (x, y)
    if not g1_on(p):
        raise ValueError("G1 point is not on the curve")
    return p


def _g2(b):
    v = [int.from_bytes(b[i:i + 32], "big") for i in range(0, 128, 32)]
    if max(v) >= P:
        raise ValueError("coordinate")
    q = None if v == [0, 0, 0, 0] else ((v[1], v[0]), (v[3], v[2]))
    if not g2_on(q):
        raise ValueError("G2 point is not on the curve")
    if not g2_in_subgroup(q):
        raise ValueError("G2 point is not in the subgroup")
    return q


_pt1 = lambda k: (int(k[0]), int(k[1]))
_pt2 = lambda k: ((int(k[0]), int(k[1])), (int(k[2]), int(k[3])))


def groth16(key, inputs, proof256):
    """key in the plain (not negated) form. Returns True, or False with the reason."""
    if any(not 0 <= x < R for x in inputs):
        return False
    try:
        a, b, c = _g1(proof256[:64]), _g2(proof256[64:192]), _g1(proof256[192:256])
    except ValueError:
        return False
    k = KEYS[key]
    acc = _pt1(k["ic"][0])
    for x, p in zip(inputs, k["ic"][1:], strict=True):
        acc = g1_add(acc, mul(g1_add, _pt1(p), x))
    return pairing_is_one([(g1_neg(a), b), (_pt1(k["alpha"]), _pt2(k["beta"])), (acc, _pt2(k["gamma"])), (c, _pt2(k["delta"]))])


# ---- stack A: SP1 v6.1.0. Returns None, or the refusal name.
def check_a(program, public_values, proof):
    k = KEYS["sp1"]
    if len(proof) != 356:
        return "trailing_bytes" if len(proof) > 356 else "proof_length"
    if proof[:4] != bytes.fromhex(k["verifierHash"])[:4]:
        return "selector"
    w = [int.from_bytes(proof[4 + 32 * i:36 + 32 * i], "big") for i in range(3)]
    if w[0] != 0:
        return "exit_code"
    if w[1] != int(k["vkRoot"], 16):
        return "vk_root"
    digest = int.from_bytes(sha256(public_values), "big") & ((1 << 253) - 1)
    ok = groth16("sp1", [int.from_bytes(program, "big"), digest, 0, w[1], w[2]], proof[100:356])
    return None if ok else "groth16_a"


def risc0_selector():
    k = KEYS["risc0"]
    h = sha256(sha256(b"risc0.Groth16ReceiptVerifierParameters") + bytes.fromhex(k["controlRoot"])
               + bytes.fromhex(k["bn254ControlId"])[::-1] + risc0_key_digest() + b"\x03\x00")
    return h[:4]


def risc0_key_digest():
    k = KEYS["risc0"]
    w = lambda n: int(n).to_bytes(32, "big")
    g2 = lambda q: sha256(w(q[1]) + w(q[0]) + w(q[3]) + w(q[2]))
    tail = bytes(32)
    for p in reversed(k["ic"]):
        tail = sha256(sha256(b"risc0_groth16.VerifyingKey.IC") + sha256(w(p[0]) + w(p[1])) + tail + b"\x02\x00")
    return sha256(sha256(b"risc0_groth16.VerifyingKey") + sha256(w(k["alpha"][0]) + w(k["alpha"][1]))
                  + g2(k["beta"]) + g2(k["gamma"]) + g2(k["delta"]) + tail + b"\x05\x00")


def claim_digest(image, public_values):
    out = sha256(sha256(b"risc0.Output") + sha256(public_values) + bytes(32) + b"\x02\x00")
    return sha256(sha256(b"risc0.ReceiptClaim") + bytes(32) + image + bytes.fromhex(KEYS["risc0"]["postState"]) + out
                  + bytes(8) + b"\x04\x00")


# ---- stack B: RISC Zero v3.1.0
def check_b(image, public_values, seal):
    k = KEYS["risc0"]
    if len(seal) != 260:
        return "trailing_bytes" if len(seal) > 260 else "proof_length"
    if seal[:4] != risc0_selector():
        return "selector"
    split = lambda d: [int.from_bytes(d[:16], "little"), int.from_bytes(d[16:], "little")]
    inputs = split(bytes.fromhex(k["controlRoot"])) + split(claim_digest(image, public_values)) + [int(k["bn254ControlId"], 16)]
    return None if groth16("risc0", inputs, seal[4:]) else "groth16_b"
