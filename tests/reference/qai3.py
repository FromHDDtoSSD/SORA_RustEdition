"""Public CAIToken03 interoperability fixture. Run from a full checkout.
Uses cryptography for the public reference keys and SORA's own ctaes.c.
Python, a C compiler and the C source are only needed to regenerate it.
"""
from ctypes import CDLL, create_string_buffer
from hashlib import sha256, sha3_256
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric import ec

here = Path(__file__).resolve().parent
src = here.parents[2] / "src"


def public(n):
    return ec.derive_private_key(n, ec.SECP256K1()).public_key().public_numbers()


def checksum(data, test):
    h = sha256(sha256(data).digest()).digest()
    return sha3_256(h).digest() if test else h


# Public test keys only. C++ serializes the even-y shared point in
# secp256k1_ge_storage on little-endian hosts.
sender = 1234
recipient = 5678
shared = public(sender * recipient)
if shared.y % 2:
    shared = public(ec.SECP256K1().group_order - sender * recipient)
raw = shared.x.to_bytes(32, "little") + shared.y.to_bytes(32, "little")
reply = public(4321).x.to_bytes(32, "big").hex()
body = ("SORA テスト [" + reply + "]").encode()
padded = body + bytes([16 - len(body) % 16]) * (16 - len(body) % 16)
iv = bytes(range(16))

with TemporaryDirectory() as tmp:
    path = Path(tmp) / "reference.so"
    run(["cc", "-fPIC", "-shared", "-I", src, src / "crypto/ctaes/ctaes.c",
         "-o", path], check=True)
    lib = CDLL(str(path))
    for net in ["main", "test"]:
        test = net == "test"
        ctx = create_string_buffer(15 * 16)
        lib.AES256_init(ctx, checksum(raw, test))
        prev, data = iv, b""
        for i in range(0, len(padded), 16):
            block = bytes(a ^ b for a, b in zip(prev, padded[i:i+16]))
            result = create_string_buffer(16)
            lib.AES256_encrypt(ctx, 1, result, block)
            prev = result.raw
            data += prev
        token = data + checksum(padded, test) + iv
        (here.parent / f"data/qai3-{net}.token").write_bytes(token)
