# Bleichenbacher's TLS Padding Oracle Attack

End-to-end laboratory demonstration of Bleichenbacher's 1998 chosen-ciphertext
attack against an RSA-PKCS#1 v1.5 TLS handshake, together with a hardened
server configuration that mitigates it.

## Repository layout

```
.
├── vulnerable_server/   nginx + OpenSSL configured with RSA key exchange
├── secure_server/       nginx + OpenSSL configured with strong key exchange
├── attacker_scripts/    Python implementation of the attack
├── captures/            recorded ciphertexts used as attack input
├── docs/                threat model, architecture, and analysis
├── docker-compose.yml   builds and runs the lab containers
└── README.md            this file
```

See [`docs/threat-model.md`](docs/threat-model.md) for what is and is not in
scope, and [`docs/architecture.md`](docs/architecture.md) for how the
components interact.

## Setup

1. Install Docker and Docker Compose.
2. Generate the lab certificate (key material is intentionally not committed):
   ```bash
   bash vulnerable_server/certs/generate.sh
   ```
3. Build and start the vulnerable target:
   ```bash
   docker compose up -d --build vulnerable
   ```
4. Confirm that the server is reachable and is in fact using RSA key exchange:
   ```bash
   openssl s_client -connect localhost:4443 -tls1_2 -cipher AES128-SHA </dev/null
   ```
   The handshake should complete with `Cipher : AES128-SHA` and **no**
   `Server Temp Key` line, confirming that no (EC)DHE took place and that the
   premaster secret was transported under RSA-PKCS#1 v1.5 — the surface that
   Bleichenbacher's attack targets.

## Attack

To be added with `attacker_scripts/` in a later step.

## Mitigation

To be added with `secure_server/` in a later step.

## Disclaimer

The vulnerable container is for local educational use only. It deliberately
configures cipher suites and protocol versions that are unsafe in production
and must not be exposed to any network beyond the developer's own host.
