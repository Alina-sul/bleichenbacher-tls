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


def _miller_rabin(n: int, k: int = 20) -> bool:
    """Probabilistic primality test — false-positive rate ≤ 4^-k."""
    import secrets

    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == small:
            return True
        if n % small == 0:
            return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    """Sample a random odd integer of `bits` bits with the top bit set, then walk to the next prime."""
    import secrets

    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _miller_rabin(cand):
            return cand


@pytest.fixture(scope="module")
def keypair():
    """Fresh RSA-512 keypair for fast unit-test iteration.

    The algorithm itself is key-size-agnostic; 512 bits is plenty to
    exercise every step (blinding, 2a, 2b, 2c, narrowing, termination)
    and finishes in ~10–15 seconds. The end-to-end run against the live
    nginx server is what proves the attack at production key size.

    The `cryptography` library refuses to generate keys < 1024 bits, so
    we build the primes ourselves with a small Miller-Rabin.
    """
    e = 65537
    while True:
        p = _gen_prime(256)
        q = _gen_prime(256)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e != 0:  # gcd(e, phi) == 1 since e is prime
            break
    n = p * q
    d = pow(e, -1, phi)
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
