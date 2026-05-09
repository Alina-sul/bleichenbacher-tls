"""PKCS#1 v1.5 helpers used by the Bleichenbacher attack.

These helpers exist so the attack code in `bleichenbacher.py` can stay
focused on the algorithm itself, and so `tests/test_bleichenbacher.py`
can build conforming ciphertexts by hand for synthetic-oracle testing.

PKCS#1 v1.5 type-2 (encryption) padding for an RSA modulus of byte length k:

        EM  =  0x00 || 0x02 || PS || 0x00 || M

where PS is `k - 3 - len(M)` non-zero random bytes. The "validity" bit
that the server leaks is whether the decrypted EM starts with `0x00 0x02`;
this module's `is_pkcs1_v15_conforming` reproduces that check exactly.
"""

import os


def i2osp(x: int, length: int) -> bytes:
    """Integer-to-octet-string primitive (RFC 8017 §4.1)."""
    if x < 0 or x >= (1 << (8 * length)):
        raise ValueError("integer does not fit in the requested length")
    return x.to_bytes(length, "big")


def os2ip(b: bytes) -> int:
    """Octet-string-to-integer primitive (RFC 8017 §4.2)."""
    return int.from_bytes(b, "big")


def encode_pkcs1_v15(message: bytes, k: int) -> bytes:
    """Wrap `message` in PKCS#1 v1.5 type-2 padding for an RSA modulus of `k` bytes."""
    if len(message) > k - 11:
        raise ValueError("message too long for the given modulus")
    ps_len = k - 3 - len(message)
    # PS must be non-zero — re-roll any zero bytes.
    ps = bytearray(os.urandom(ps_len))
    for i in range(ps_len):
        while ps[i] == 0:
            ps[i] = os.urandom(1)[0]
    return b"\x00\x02" + bytes(ps) + b"\x00" + message


def is_pkcs1_v15_conforming(em: bytes) -> bool:
    """Return True iff `em` begins with the PKCS#1 v1.5 type-2 marker `0x00 0x02`.

    This is the bit a Bleichenbacher-vulnerable server leaks on each query.
    A fully RFC-compliant TLS server would additionally verify the `0x00`
    separator and the resulting message length, but the basic attack only
    needs the prefix check above.
    """
    return len(em) >= 2 and em[0] == 0x00 and em[1] == 0x02
