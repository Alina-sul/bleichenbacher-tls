"""Algorithm-level test for the Bleichenbacher attack.

Uses an in-process oracle (no network, no Docker) backed by a freshly
generated RSA-2048 keypair. Encrypts a known plaintext under PKCS#1 v1.5,
runs the attack against the in-process oracle, and asserts that the
recovered plaintext matches.

This test exercises only the algorithm in `bleichenbacher.py`; the live
TLS oracle is exercised separately by `tests/test_integration.py` once
the vulnerable container is available.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from attacker_scripts import bleichenbacher, pkcs1


@pytest.fixture(scope="module")
def keypair():
    """Fresh RSA-1024 keypair for fast unit-test iteration.

    The algorithm itself is key-size-agnostic; we use 1024 here so the test
    finishes in ~10–60 seconds in pure-Python pow(). The integration test
    against the live nginx server exercises the full 2048-bit case.
    """
    sk = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pk = sk.public_key()
    n = pk.public_numbers().n
    e = pk.public_numbers().e
    d = sk.private_numbers().d
    return n, e, d


def _make_oracle(n, d):
    """Wrap a private key into a callable that mimics the leak we patched into nginx."""
    k = (n.bit_length() + 7) // 8

    def oracle(c: int) -> bool:
        m = pow(c, d, n)
        em = pkcs1.i2osp(m, k)
        return pkcs1.is_pkcs1_v15_conforming(em)

    return oracle


def test_recover_known_plaintext(keypair):
    n, e, d = keypair
    k = (n.bit_length() + 7) // 8

    plaintext = b"the quick brown fox"
    em = pkcs1.encode_pkcs1_v15(plaintext, k=k)
    c = pow(pkcs1.os2ip(em), e, n)

    oracle = _make_oracle(n, d)
    queries = [0]

    def counting_oracle(c_query: int) -> bool:
        queries[0] += 1
        if queries[0] % 1000 == 0:
            print(f"  oracle query {queries[0]}", flush=True)
        return oracle(c_query)

    def progress(iteration, num_intervals, log2_remaining):
        print(
            f"  iter={iteration} intervals={num_intervals} "
            f"log2_remaining={log2_remaining} queries={queries[0]}",
            flush=True,
        )

    m_recovered = bleichenbacher.attack(c, n, e, counting_oracle, progress=progress)

    em_recovered = pkcs1.i2osp(m_recovered, k)

    # The recovered EM must conform to PKCS#1 v1.5 and end with the original
    # plaintext after the 0x00 separator.
    assert pkcs1.is_pkcs1_v15_conforming(em_recovered)
    sep = em_recovered.index(b"\x00", 2)
    assert em_recovered[sep + 1 :] == plaintext

    # Sanity check on cost: a correct implementation needs ~10^4..10^6 queries
    # for a 2048-bit modulus. Anything outside this range is suspicious.
    assert 1_000 < queries[0] < 10_000_000
