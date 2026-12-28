"""Regenerate public test vector from the original tree. Linux, cryptography >=45.
Only for tests. The prebuilt fixture needs no C++ or Python in cargo test.
"""
from hashlib import sha256, new
from pathlib import Path
import subprocess
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

here = Path(__file__).resolve().parent
cpp = here.parents[2] / "src/quantum/mldsa_fips204"


def digest(b):
    return sha256(sha256(b).digest()).digest()


def h160(b):
    return new("ripemd160", sha256(b).digest()).digest()


def push(b):
    if len(b) <= 75:
        return bytes([len(b)]) + b
    if len(b) <= 255:
        return bytes([76, len(b)]) + b
    return b"\x4d" + len(b).to_bytes(2, "little") + b


def chunks(b):
    return b"".join(push(b[i:i + 520]) for i in range(0, len(b), 520))


def tx(script):
    size = len(script)
    length = bytes([size]) if size < 253 else b"\xfd" + size.to_bytes(2, "little")
    return (bytes.fromhex("01000000004e726901") + bytes(range(32)) + bytes(4) +
            length + script + bytes.fromhex("ffffffff01a086010000000000015100000000"))


with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "fixture"
    sources = sorted(p for p in cpp.glob("*.cpp") if p.name != "randombytes.cpp")
    subprocess.run(["c++", "-std=c++17", "-I", cpp, here / "qai4.cpp",
                    *sources, "-o", exe], check=True)
    pk = subprocess.check_output([exe], input=b"")
    assert len(pk) == 1312
    key = ec.derive_private_key(1234, ec.SECP256K1())
    pub = key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    commitment = b"\x02" + h160(pk) + bytes(12)
    rand = b"\x02\x04" + bytes(range(20)) + b"\xff" * 11
    fields = push(pub) + push(commitment) + push(rand)
    redeem = b"\x51" + fields + b"\x53\xae"
    ehash = digest(tx(redeem) + b"\x01\0\0\0")
    alg = ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)
    esig = push(key.sign(ehash, alg) + b"\x01")
    preimage = esig + fields + push(ehash) + b"\x54\x51"
    msg = digest(bytes([len(preimage)]) + preimage)
    signed = subprocess.check_output([exe], input=msg)
    assert signed.startswith(pk) and len(signed) == 1312 + 2420
    proof = chunks(signed[1312:] + b"\x01") + push(ehash) + chunks(pk)
    raw = tx(proof + b"\0" + esig + push(redeem))
    (here.parent / "data/qai4.tx").write_bytes(raw)

    # A second vector matches the fixed C++ wallet marker, the compact
    # low-S ECDSA encoding used by libsecp256k1 and pure ML-DSA-44.
    tag = b"\x02\x04" + b"\xff" * 31
    fields = push(pub) + push(commitment) + push(tag)
    redeem = b"\x51" + fields + b"\x53\xae"
    ehash = digest(tx(redeem) + b"\x01\0\0\0")
    r, s = utils.decode_dss_signature(key.sign(ehash, alg))
    order = ec.SECP256K1().group_order
    low = utils.encode_dss_signature(r, min(s, order - s))
    key.public_key().verify(low, ehash, alg)
    esig = push(low + b"\x01")
    preimage = esig + fields + push(ehash) + b"\x54\x51"
    msg = digest(bytes([len(preimage)]) + preimage)
    signed = subprocess.check_output([exe], input=msg)
    assert signed.startswith(pk) and len(signed) == 1312 + 2420
    proof = chunks(signed[1312:] + b"\x01") + push(ehash) + chunks(pk)
    raw = tx(proof + b"\0" + esig + push(redeem))
    (here.parent / "data/qai4-wallet.tx").write_bytes(raw)
