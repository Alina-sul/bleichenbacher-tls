# Analysis

This document is the technical post-mortem for the lab. It explains —
in three parts — why the vulnerable configuration leaks the
PreMasterSecret, what specifically the patch removes, and why the
hardened configuration closes the surface entirely.

The numbers in §1 below are the numbers actually observed against the
lab's containers; they are not estimates.

## 1. What we observed

| | Vulnerable server (4443) | Hardened server (8443) |
|---|---|---|
| Patched OpenSSL 1.0.1u | yes | no (stock OpenSSL 3.x) |
| Negotiated cipher | TLS_RSA_WITH_AES_128_CBC_SHA | refused; only ECDHE-RSA-* and TLS 1.3 AEAD accepted |
| Server Temp Key (PFS) | absent — RSA key transport | ECDH X25519 |
| Alert on **valid** PKCS#1 padding | `bad_record_mac` (20) | n/a — no RSA-PMS message ever sent |
| Alert on **invalid** PKCS#1 padding | `decrypt_error` (51) | n/a |
| End-to-end attack outcome | PMS recovered in **133 s** with **134 884 oracle queries** | attacker scripts cannot complete a handshake; exit status 2 |

The two-alert distinction in row four is the entire attack surface: a
single bit per oracle query, used to narrow the plaintext interval.

## 2. Why the vulnerable server leaks

### 2.1 Where the bit lives in the protocol

In TLS ≤ 1.2 with an RSA key-exchange cipher suite, the client
generates a 48-byte PreMasterSecret, encrypts it under the server's
RSA public key with PKCS#1 v1.5 padding, and ships the resulting
ciphertext as the body of the `ClientKeyExchange` handshake message
(RFC 5246 §7.4.7.1). PKCS#1 v1.5 type-2 encoding (RFC 8017 §7.2.1)
expands a message `M` to a string of length `k` (the modulus byte
length) shaped like

    EM = 0x00 || 0x02 || PS || 0x00 || M

where `PS` is a string of `k - 3 - len(M)` non-zero random bytes. The
server decrypts and verifies these structural properties; on failure
it cannot use the recovered "PMS" because there is no recovered PMS.

Bleichenbacher (CRYPTO '98) showed that *whether* decryption was
structurally successful is a single bit of information, and that an
attacker armed with that bit and the multiplicative property of RSA
can recover the plaintext of any chosen ciphertext using on the order
of 2²⁰ queries for a 2048-bit modulus. The attack iterates a list `M`
of possible plaintext intervals, picks a multiplier `s`, asks the
oracle whether `c · sᵉ mod N` is conforming, and uses the answer to
intersect each interval in `M` with the conforming range
`[2B, 3B − 1]` (where `B = 2^(8(k−2))`). Section 3 of the paper details
the four cases (blinding, first search, multi-interval search, and
single-interval bracket search); the implementation in
`attacker_scripts/bleichenbacher.py` mirrors that structure exactly.

### 2.2 What RFC 5246 prescribes — and why

RFC 5246 §7.4.7.1 has been aware of this attack since the protocol's
1999 ancestor and mandates a specific countermeasure:

> In any case, a TLS server MUST NOT generate an alert if processing
> an RSA-encrypted premaster secret message fails, or the version
> number is not as expected. Instead, it MUST continue the handshake
> with a randomly generated premaster secret. […] The best way to
> avoid vulnerability to [Bleichenbacher's] attack is to treat
> incorrectly formatted messages in a manner indistinguishable from
> correctly formatted RSA blocks.

The mitigation has two halves, both essential:

1. *Decrypt always succeeds.* If RSA-PKCS#1 v1.5 verification fails,
   the server substitutes a freshly generated random 48-byte buffer
   and uses **that** as the PreMasterSecret.
2. *The substitution is constant-time.* Both branches must take
   indistinguishable wall-clock time, otherwise the attacker recovers
   the bit through timing instead of through alerts.

Stock OpenSSL 1.0.1u (and every OpenSSL since) implements both. The
relevant function is `ssl3_get_client_key_exchange` in
`ssl/s3_srvr.c`; the section we attack is bracketed by the comment
"We must not leak whether a decryption failure occurs because of
Bleichenbacher's attack" in the upstream source.

### 2.3 What the patch removes

The lab Dockerfile applies
`vulnerable_server/openssl-disable-bleichenbacher-mitigation.patch`
before compiling OpenSSL. The patch is a single-hunk diff against
`ssl/s3_srvr.c`. In the upstream source the mitigation looks like

```c
if (RAND_bytes(rand_premaster_secret,
               sizeof(rand_premaster_secret)) <= 0)
    goto err;
decrypt_len =
    RSA_private_decrypt((int)n, p, p, rsa, RSA_PKCS1_PADDING);
ERR_clear_error();

decrypt_good =
    constant_time_eq_int_8(decrypt_len, SSL_MAX_MASTER_KEY_LENGTH);
/* version_good = … */
/* … several pages of constant-time selection that copy
   rand_premaster_secret over p when decrypt_good is zero … */
for (j = 0; j < sizeof(rand_premaster_secret); j++) {
    p[j] = constant_time_select_8(decrypt_good, p[j],
                                  rand_premaster_secret[j]);
}
```

After the patch, the same block becomes

```c
decrypt_len =
    RSA_private_decrypt((int)n, p, p, rsa, RSA_PKCS1_PADDING);
ERR_clear_error();

if (decrypt_len < 0) {
    al = SSL_AD_DECRYPT_ERROR;
    SSLerr(SSL_F_SSL3_GET_CLIENT_KEY_EXCHANGE,
           SSL_R_DECRYPTION_FAILED);
    goto f_err;
}
```

The two halves of the mitigation are gone:

- The random PMS substitution is no longer attempted; on failure the
  server jumps straight to `f_err`, which calls `ssl3_send_alert` with
  the alert level set to fatal and the description set to
  `decrypt_error` (RFC 5246 §7.2.2 alert 51).
- The constant-time selection is also gone — the success path executes
  the master-key derivation and continues to a junk Finished
  verification, while the failure path closes the connection
  immediately. The two paths diverge in observable behaviour (alert
  type, total bytes on the wire, time on the wire) the moment
  `RSA_private_decrypt` returns.

The lab attacker reads the bit off the wire. With our junk Finished
record at the end of the handshake, the success path reaches the MAC
verification step inside `ssl3_get_finished`, finds that the MAC tag
of all-zero plaintext does not match the expected value, and emits
`bad_record_mac` (alert 20). The failure path emits `decrypt_error`
(alert 51) before any of that runs. `attacker_scripts/tls_client.py`
classifies these as the oracle's `True` and `False` answers
respectively; `attacker_scripts/probe.py` exhibits the difference
explicitly:

```
$ python -m attacker_scripts.probe
server pubkey: 2048 bits, e=65537
good ciphertext → alert 20 (bad_record_mac)
bad  ciphertext → alert 51 (decrypt_error)
oracle is LEAKING (alerts differ).
```

## 3. Why the hardened server is safe

The mitigation in §2.2 patches a leak inside an *existing* attack
surface. The hardened server takes a more emphatic approach: it
removes the surface itself. There is no longer a moment in the
handshake at which the server decrypts an RSA-encrypted blob chosen
by the attacker, because no such blob is ever sent.

`secure_server/nginx.conf` applies two settings:

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:
             ECDHE-RSA-AES256-GCM-SHA384:
             ECDHE-RSA-CHACHA20-POLY1305';
```

Both halves matter independently:

- **TLS 1.3 (RFC 8446)** dropped static-RSA key transport from the
  protocol entirely. The `ClientKeyExchange` message no longer
  exists; key agreement is always (EC)DHE. There is no place in the
  TLS 1.3 handshake where the server decrypts an attacker-chosen RSA
  ciphertext, so a Bleichenbacher-style padding oracle cannot exist
  in a TLS 1.3-only deployment.
- **TLS 1.2 with ECDHE-only suites** keeps the protocol available for
  legacy clients, but constrains the negotiated key-exchange method
  so that the server's RSA private key is used only as a *signature*
  on the ephemeral DH parameters, never as the key-transport
  decryption target. The attacker has nothing to feed into the
  oracle.

Concretely, when the lab attacker scripts run against port 8443 the
ClientHello they construct advertises a single cipher suite,
`TLS_RSA_WITH_AES_128_CBC_SHA`, because that is the cipher the attack
needs. The server's reply is a fatal `handshake_failure` alert (40)
emitted before the certificate is even sent, because the offered
suite is not in the configured list. The probe and capture commands
both surface this with exit status 2 and a one-line explanation. The
attack code never gets a public key to encrypt under, never sends a
ClientKeyExchange, and never observes an oracle bit.

## 4. Real-world relevance and limits of the lab

The lab is deliberately scoped down. Three observations matter for an
honest write-up:

- **The lab leaks via alert types; ROBOT and Marvin leak via timing.**
  ROBOT (Böck, Somorovsky, Young, USENIX 2017) showed that several
  major TLS server implementations had reintroduced
  Bleichenbacher-distinguishable behaviour even though they thought
  they were following RFC 5246 §7.4.7.1. The Marvin attack (Kario,
  2023) demonstrated that even well-mitigated stacks still leak a
  weak timing signal that suffices given enough queries. Both lines
  of work argue for the §3 approach: stop using RSA key transport.
- **`bleichenbacher.attack` does not implement Bardou's optimisations.**
  The textbook 1998 algorithm is enough to make the attack tractable
  inside the controlled lab (~135 K queries on a 2048-bit modulus).
  Bardou et al. (CRYPTO 2012) describe trimming and skipping
  optimisations that reduce the query count by roughly an order of
  magnitude in realistic settings. Implementing them would not change
  the oracle's nature or the defence; it would only make the gap
  between attacker and defender wider.
- **A self-signed certificate masks an orthogonal attack class.** The
  lab uses self-signed certs throughout because the attack we are
  studying does not depend on any certificate-chain weakness.
  Production deployments must additionally validate certificates
  end-to-end; that machinery is out of scope here.
