# Architecture

## Components

- `vulnerable_server/` — A Dockerised nginx instance configured to accept
  TLS handshakes that use RSA key exchange with PKCS#1 v1.5 padding. This
  is the target of the attack.
- `secure_server/` — A second Dockerised instance with hardened TLS
  settings (RSA key exchange disabled, modern AEAD cipher suites, TLS 1.3
  preferred). Demonstrates a successful mitigation. Populated in a later
  step.
- `attacker_scripts/` — Python implementation of Bleichenbacher's 1998
  chosen-ciphertext attack. Treats `vulnerable_server` as a padding
  oracle and recovers the plaintext PreMasterSecret from a captured
  `ClientKeyExchange` ciphertext. Populated in a later step.
- `captures/` — Binary dumps of TLS records collected from a recorded
  session against the vulnerable server. The attack runs against these
  offline; the live server is only used as the oracle.

## Network layout

Both servers run inside Docker via `docker-compose.yml`:

| Service     | Container port | Host port | Role                          |
| ----------- | -------------- | --------- | ----------------------------- |
| vulnerable  | 4443           | 4443      | attack target                 |
| secure      | 8443           | 8443      | mitigation reference (later)  |

The attacker scripts run on the host and connect to `localhost:4443`. No
traffic leaves the developer's machine.

## Data flow during the attack

1. A reference TLS 1.2 session is recorded against the vulnerable server.
   The captured `ClientKeyExchange` ciphertext `c` and the application
   data that followed are saved under `captures/`.
2. The Python attacker reads `c` and the server's RSA public key (from
   the same recorded handshake).
3. The attacker iteratively constructs new ciphertexts `c · sᵉ mod N`
   and submits each one to the live vulnerable server inside a fresh
   handshake. The server's reaction (alert message, alert timing, or
   absence thereof) leaks one bit of information about whether the
   decrypted plaintext begins with `0x00 0x02` — the PKCS#1 v1.5 marker.
4. After enough oracle queries the attacker narrows the plaintext
   interval down to a single value and recovers the 48-byte
   PreMasterSecret.
5. From the PreMasterSecret plus the public handshake transcript the
   attacker derives the session keys and decrypts the captured
   application data.
