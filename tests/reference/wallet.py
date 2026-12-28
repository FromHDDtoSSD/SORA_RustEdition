"""Generate public fixtures, never use these predictable keys for funds.
Run in the full C++ checkout. Requires cryptography >=45 and libdb-dev.
"""
from hashlib import sha256, sha512, sha3_256, sha3_512, new, blake2s
from pathlib import Path
import re
import sqlite3
from struct import pack
from subprocess import run, check_output
import tempfile

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

here = Path(__file__).resolve().parent
src = here.parents[2] / "src"
out = here.parent / "data"
order = ec.SECP256K1().group_order
password = b"public test only"


def word(n):
    return pack("<I", n)


def vec(data):
    return (bytes([len(data)]) if len(data) < 253 else b"\xfd" + pack("<H", len(data))) + data


def raw(n):
    return n.to_bytes(32, "big")


def point(n):
    return ec.derive_private_key(n % order, ec.SECP256K1()).public_key()


def pub(n, compressed=True):
    form = PublicFormat.CompressedPoint if compressed else PublicFormat.UncompressedPoint
    return point(n).public_bytes(Encoding.X962, form)


def der(n, compressed=True):
    # Use the old explicit-parameter SEC1 encoding, including compressed G.
    source = (src / "key/privkey.cpp").read_text().split("int CFirmKey::ec_privkey_export_der")[1]
    parts = re.findall(r"unsigned char (?:begin|middle)\[\] = \{([^}]+)", source)
    a, b = [bytes(int(x, 16) for x in re.findall(r"0x\w+", p)) for p in
            (parts[:2] if compressed else parts[2:4])]
    return a + raw(n) + b + pub(n, compressed)


def h160(data):
    return new("ripemd160", sha256(data).digest()).digest()


def padded(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def aes(key, iv, data):
    ctx = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return ctx.update(padded(data)) + ctx.finalize()


def records(test, exe):
    def digest(data):
        d = sha256(sha256(data).digest()).digest()
        return sha3_256(d).digest() if test else d

    def mac(key, msg, size=128):
        h = {64: sha3_256 if test else sha256, 128: sha3_512 if test else sha512}[size]
        block = key.ljust(size, b"\0")
        inner = h(bytes(x ^ 54 for x in block) + msg).digest()
        return h(bytes(x ^ 92 for x in block) + inner).digest()

    root = 98765
    chain = bytes(range(32))

    def child(i):
        h = mac(chain, pub(root) + pack(">I", i))
        return (root + int.from_bytes(h[:32], "big")) % order

    def aggregate(start, n):
        return sum(child(i) for i in range(start, start + n)) % order

    salt = b"SorachanCoin quantum resistance salt\n"
    pq = b""
    for i in range(0, 256, 64):
        salt += str(i).encode()
        pq += mac(salt, raw(root))
    lamport = b"".join(blake2s(pq[i:i + 32]).digest() for i in range(0, 256, 32))
    fips = check_output([exe, "read-seed"], input=pq[:32])
    assert len(fips) == 1312

    result = []

    def put(tag, data, suffix=b""):
        result.append((vec(tag.encode()) + suffix, data))

    s = b"abcdefgh"
    h = sha3_512 if test else sha512
    d = h(password + s).digest()
    for _ in range(199 + int(test)):
        d = h(d).digest()
    master = bytes(range(32))
    put("mkey", vec(aes(d[:32], d[32:48], master)) + vec(s) +
        word(2 if test else 0) + word(200) + vec(b""), word(1))
    for key in [int.from_bytes(b"\1" * 32, "big"), child(0)]:
        put("ckey", vec(aes(master, digest(pub(key))[:16], raw(key))), vec(pub(key)))
    put("key", vec(der(53)), vec(pub(53)))
    put("wkey", word(0) + vec(der(54, False)) + bytes(16) + vec(b"test"), vec(pub(54, False)))
    salt = bytes(range(32, 64))
    iv = b"SorachanCoinSeed"
    ext = bytes(9) + chain + b"\0" + raw(root)
    enc = aes(mac(salt, password, 64), iv, ext + iv)
    count = 4 if test else 500
    put("hdkeyseed", vec(enc) + word(count) + vec(salt) + word(1), vec(pub(root)))
    put("hdpubkeys", (bytes([count]) if count < 253 else b"\xfd" + pack("<H", count)) +
        b"".join(vec(pub(child(i))) for i in range(count)))
    put("hdusedkey", word(4))
    put("qaipubkey", vec(lamport))
    put("fips204pubkey", vec(fips))
    size = lambda n: pack("<I" if test else "<Q", n)
    info = word(1) + size(100) + word(2)
    for version in range(1, 5):
        pk = pub(child(version - 1))
        tag = bytes([2, version])
        if version in (2, 3):
            start = 500 + (version - 2) * 50
            key = aggregate(start, 50)
            key_id = h160(pub(key)[1:])
            info += key_id + word(start) + size(50) + vec(b"")
            if version == 3:
                shared = point(key * aggregate(501, 5000)).public_numbers()
                if shared.y % 2:
                    shared = point(-key * aggregate(501, 5000)).public_numbers()
                secret = digest(raw(shared.x)[::-1] + raw(shared.y)[::-1])
                msg = b"legacy message[]"
                token = aes(secret, iv, msg) + digest(padded(msg)) + iv
                ai = b"\1" + vec(token) + b"\3" + pack("<q", 1785385350) + key_id + b"\1" + h160(token)
                key_id = h160(h160(token) + key_id)
            tag += key_id
        tag = tag.ljust(33, b"\xff")
        if version == 3:
            put("aitx03", ai, vec(tag))
        code = b"\x51" + vec(pk) + vec(b"\2" + h160(fips if version == 4 else lamport) +
                                       bytes(12)) + vec(tag) + b"\x53\xae"
        if version == 1:
            put("cscript", vec(code), h160(code))
        else:
            put("cscriptethsora", vec(code) + h160(pk) + bytes(20), h160(code))
    put("schnorrwalletinfo", info, vec(pub(root)))
    return result


with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "fixture"
    cpp = src / "quantum/mldsa_fips204"
    sources = sorted(p for p in cpp.glob("*.cpp") if p.name != "randombytes.cpp")
    run(["c++", "-std=c++17", "-I", cpp, here / "qai4.cpp", *sources, "-o", exe], check=True)
    write = Path(tmp) / "write"
    run(["cc", here / "write_bdb.c", "-ldb", "-o", write], check=True)
    btree = Path(tmp) / "main.bdb"
    run([write, btree], input=b"".join(pack("<II", len(k), len(v)) + k + v
                                      for k, v in records(False, exe)), check=True)
    (out / "legacy-main.bdb").write_bytes(btree.read_bytes())
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE key_value(key BLOB PRIMARY KEY, value BLOB NOT NULL)")
    db.executemany("INSERT INTO key_value VALUES(?,?)", records(True, exe))
    db.commit()
    (out / "legacy-test.sqlite").write_bytes(db.serialize())
