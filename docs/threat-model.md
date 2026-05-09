# Threat Model

## Setting

A single host runs two TLS servers in containers; an attacker on the same
host can open arbitrary connections to either. The attacker has previously
recorded one TLS 1.2 handshake against the vulnerable server and now
wishes to recover the 48-byte PreMasterSecret offline by replaying the
captured `ClientKeyExchange` ciphertext through the live server as a
padding oracle.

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

Recover the 48-byte PreMasterSecret encoded in one captured
`ClientKeyExchange` ciphertext. The success criterion is the
end-to-end runner emitting `MATCH — recovered PMS equals the captured
plaintext.` after running Bleichenbacher's algorithm against the live
server as a padding oracle. Deriving the TLS 1.2 session keys and
decrypting recorded application data is a straightforward extension
of having the PMS but is out of scope for this lab.
