"""Capture a target ciphertext from the lab server.

In the threat model the attacker has previously recorded a TLS handshake
to the vulnerable server and now wishes to recover the PreMasterSecret
from that handshake's ClientKeyExchange ciphertext. For the lab we play
both roles: we connect to the server ourselves, take note of its RSA
public key, generate a fresh PreMasterSecret, encrypt it under the
public key with PKCS#1 v1.5 padding, and persist the (n, e, ciphertext,
plaintext) tuple to disk so the attack can be rerun reproducibly.

Usage:

    python -m attacker_scripts.capture --out captures/handshake.json
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import pkcs1, tls_client


DEFAULT_HOST = "localhost"
DEFAULT_PORT = 4443
DEFAULT_OUT = Path("captures/handshake.json")


def capture(host: str, port: int) -> dict:
    """Open one handshake, build a TLS-style PreMasterSecret, encrypt it, return the artefacts."""
    n, e = tls_client.fetch_server_public_key(host, port)
    k = (n.bit_length() + 7) // 8

    # TLS 1.2 PreMasterSecret: client_version (2 bytes) || 46 random bytes.
    pms = b"\x03\x03" + os.urandom(46)

    em = pkcs1.encode_pkcs1_v15(pms, k=k)
    c = pow(pkcs1.os2ip(em), e, n)

    return {
        "host": host,
        "port": port,
        "modulus_n_hex": format(n, "x"),
        "exponent_e": e,
        "modulus_byte_length": k,
        "ciphertext_hex": format(c, "x"),
        "plaintext_pms_hex": pms.hex(),
        "encoded_message_hex": em.hex(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", default=DEFAULT_PORT, type=int)
    ap.add_argument("--out", default=DEFAULT_OUT, type=Path)
    args = ap.parse_args()

    try:
        artefact = capture(args.host, args.port)
    except ConnectionError as exc:
        import sys

        print(f"server refused the TLS handshake: {exc}", file=sys.stderr)
        print(
            "the capture advertises only TLS_RSA_WITH_AES_128_CBC_SHA. A server "
            "that refuses this cipher has no RSA-PKCS#1 v1.5 oracle surface — "
            "expected behaviour against the hardened image.",
            file=sys.stderr,
        )
        return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w") as fh:
        json.dump(artefact, fh, indent=2)

    print(f"captured handshake against {args.host}:{args.port}")
    print(f"  modulus n: {artefact['modulus_byte_length'] * 8} bits")
    print(f"  ciphertext: {len(artefact['ciphertext_hex']) // 2} bytes")
    print(f"  saved to: {args.out}")
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
