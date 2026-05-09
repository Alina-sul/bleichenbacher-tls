# Threat Model

## Setting

A single host runs two TLS servers in containers; an attacker on the same
host can open arbitrary connections to either. The attacker has previously
recorded a complete TLS 1.2 handshake and the encrypted application data
that followed against the vulnerable server, and now wishes to recover the
session keys offline by replaying the captured `ClientKeyExchange`
ciphertext through the live server as a padding oracle.

## In scope

- RSA key exchange in TLS 1.2 and earlier, with PKCS#1 v1.5 padding of the
  encrypted PreMasterSecret.
- Recovery of the plaintext PreMasterSecret from a captured
  `ClientKeyExchange` message using only the server's response (or lack of
  it) to malformed handshakes.
- Demonstration that disabling RSA key exchange — and/or enforcing TLS 1.3
  — closes the oracle and prevents the recovery.

## Out of scope

- Attacks against the certificate chain. The lab uses a self-signed
  certificate; trust decisions are not part of the attack surface here.
- Diffie–Hellman or elliptic-curve key exchange. The vulnerable server is
  configured to refuse these; the attack relies on RSA key transport.
- Downgrade attacks against modern clients. The vulnerable server only
  accepts ≤TLS 1.2 and RSA cipher suites; clients that already refuse such
  suites will simply fail to connect, which is correct behaviour and is
  not the property under test.
- Network-layer denial of service or live traffic interception. The
  attacker is assumed to already hold the captured records.
- Side channels other than the padding-oracle response (e.g. cache or
  power side channels) — these are well-studied but orthogonal.

## Goal

Decrypt one captured `ClientKeyExchange` ciphertext and recover the
corresponding 48-byte PreMasterSecret, then derive the TLS 1.2 session
keys from it and decrypt the recorded application data. The success
criterion is producing the cleartext payload that was originally sent
over the recorded session.
