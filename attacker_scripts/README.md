# Attacker scripts

Python implementation of Bleichenbacher's chosen-ciphertext padding-oracle
attack against the lab's vulnerable nginx server.

## Files

| File | Purpose |
| ---- | ------- |
| `pkcs1.py` | PKCS#1 v1.5 type-2 padding helpers (encode, decode, conformance check). |
| `bleichenbacher.py` | The attack algorithm. Pure Python, key-size-agnostic, oracle injected. |
| `tls_client.py` | Minimal raw-socket TLS 1.2 client used for both the capture step and each oracle query. |
| `oracle.py` | Wraps `tls_client.query_oracle` into the `oracle(c) -> bool` callable that `bleichenbacher.attack` consumes. |
| `capture.py` | Records one TLS handshake against the live server and saves the ciphertext + public-key parameters as JSON for the attack. |
| `run.py` | Loads a capture, drives the attack, prints the recovered PreMasterSecret. |

## Usage

Pre-requisite: the vulnerable container is built and running, the
self-signed cert has been generated, and the venv is set up.

```bash
# 1. Capture a target ciphertext from a real handshake to localhost:4443.
python -m attacker_scripts.capture --out captures/handshake.json

# 2. Run the attack against the captured ciphertext.
python -m attacker_scripts.run captures/handshake.json
```

`run.py` prints progress every 5 seconds (iteration, interval count, log2
of the remaining plaintext-space size, oracle-query count) and finishes
by reporting the recovered PreMasterSecret in hex. When the capture file
contains the ground-truth plaintext (it does, since the lab plays both
roles), the runner verifies the recovered value matches and exits
non-zero if it does not.

## Tests

```bash
pytest tests/test_pkcs1.py tests/test_bleichenbacher.py
```

`test_bleichenbacher.py` runs the full attack against an in-process
oracle (no network) backed by a freshly generated RSA-1024 keypair —
this completes in ~1–2 minutes and validates that the algorithm itself
is correct independently of the live server.
