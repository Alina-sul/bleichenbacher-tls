# Architecture

## Components

- `vulnerable_server/` — Dockerised nginx linked against a patched
  OpenSSL 1.0.1u that exposes a Bleichenbacher-style padding oracle.
  Accepts only RSA key-exchange cipher suites in TLS 1.0/1.1/1.2 and
  refuses TLS 1.3. This is the target of the attack.
- `secure_server/` — Stock Debian 12 nginx with TLS 1.2 (EC)DHE-only
  cipher suites and TLS 1.3 enabled. Refuses RSA key exchange entirely.
  Demonstrates the mitigation: there is no RSA-encrypted PreMasterSecret
  message on the wire to attack.
- `attacker_scripts/` — Python implementation of Bleichenbacher's 1998
  chosen-ciphertext attack. Treats `vulnerable_server` as a padding
  oracle and recovers the plaintext PreMasterSecret from a captured
  `ClientKeyExchange` ciphertext. Oracle queries run in parallel via a
  16-thread pool.
- `captures/` — JSON files holding the public-key parameters and the
  RSA-encrypted PreMasterSecret recorded from one normal TLS handshake.
  The attack runs against these as offline inputs; the live server is
  only used as the oracle.

## Network layout

Both servers run inside Docker via `docker-compose.yml`:

| Service     | Container port | Host port | Role                          |
| ----------- | -------------- | --------- | ----------------------------- |
| vulnerable  | 4443           | 4443      | attack target                 |
| secure      | 8443           | 8443      | mitigation reference          |

The attacker scripts run on the host and connect to `localhost:4443`
for the attack and to `localhost:8443` to demonstrate the mitigation.
No traffic leaves the developer's machine.

## Data flow during the attack

1. `attacker_scripts.capture` opens one normal TLS 1.2 handshake against
   `vulnerable_server`, parses the certificate to extract the RSA public
   key `(N, e)`, builds a fresh 48-byte PreMasterSecret, encrypts it
   under PKCS#1 v1.5, and saves `(N, e, c, M)` to `captures/`.
2. `attacker_scripts.run` reads the capture and drives
   `attacker_scripts.bleichenbacher.attack`, passing in a `TLSOracle`
   instance that submits each chosen ciphertext to the live
   `vulnerable_server` as the body of a fresh `ClientKeyExchange`.
3. For each query, the patched OpenSSL emits one of two alerts:
   `bad_record_mac` (good padding — the server reached the junk
   Finished step) or `decrypt_error` (bad padding — the server bailed
   out before key derivation). The TLS client classifies the alert and
   returns a single boolean to the algorithm.
4. After enough oracle queries the algorithm narrows the plaintext
   interval down to a single value and recovers the 48-byte
   PreMasterSecret.
5. The runner verifies the recovered PMS matches the value saved at
   capture time and prints `MATCH` or `MISMATCH`.
