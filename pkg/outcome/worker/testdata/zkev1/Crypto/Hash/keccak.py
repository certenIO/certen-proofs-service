"""keccak-256 under the name that the reference imports, so that no package has to be installed. Wrong here, it refuses every file."""
M = (1 << 64) - 1
RC, r = [], 1
for _ in range(24):
    c = 0
    for j in range(7):
        c |= (r & 1) << ((1 << j) - 1)
        r = r << 1 ^ (0x171 if r >> 7 else 0)
    RC.append(c)
PI, x, y = [], 1, 0
for t in range(24):
    x, y = y, (2 * x + 3 * y) % 5
    PI.append((x + 5 * y, (t + 1) * (t + 2) // 2 % 64))


def permute(a):
    for c in RC:
        p = [a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20] for i in range(5)]
        d = [p[i - 1] ^ (p[(i + 1) % 5] << 1 | p[(i + 1) % 5] >> 63) & M for i in range(5)]
        a = [v ^ d[i % 5] for i, v in enumerate(a)]
        last = a[1]
        for at, by in PI:
            a[at], last = (last << by | last >> 64 - by) & M, a[at]
        a = [a[i] ^ ~a[i // 5 * 5 + (i + 1) % 5] & a[i // 5 * 5 + (i + 2) % 5] for i in range(25)]
        a[0] ^= c
    return a


class new:
    def __init__(self, digest_bits, data):
        assert digest_bits == 256
        a, data = [0] * 25, bytes(data) + b"\1" + bytes(135 - len(data) % 136)
        data = data[:-1] + bytes([data[-1] | 0x80])
        for i in range(0, len(data), 136):
            for k in range(17):
                a[k] ^= int.from_bytes(data[i + 8 * k:i + 8 * k + 8], "little")
            a = permute(a)
        self.out = b"".join(v.to_bytes(8, "little") for v in a[:4])

    def digest(self):
        return self.out
