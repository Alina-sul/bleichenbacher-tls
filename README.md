# Bleichenbacher's TLS Padding Oracle Attack

End-to-end laboratory demonstration of Bleichenbacher's 1998
chosen-ciphertext attack against an RSA-PKCS#1 v1.5 TLS handshake,
together with a hardened server configuration that mitigates it.

## What this lab contains

- **A vulnerable TLS server** (`vulnerable_server/`) — nginx linked
  against OpenSSL 1.0.1u with a small patch that disables the
  RFC 5246 §7.4.7.1 random-PreMasterSecret countermeasure. Listens on
  port **4443** and accepts only RSA key-exchange cipher suites in TLS
  1.0/1.1/1.2.
- **A Python attacker** (`attacker_scripts/`) — pure-Python
  implementation of Bleichenbacher's algorithm plus a minimal
  raw-socket TLS 1.2 client. Treats the vulnerable server as a padding
  oracle and recovers the PreMasterSecret from a captured
  `ClientKeyExchange` ciphertext.
- **A hardened TLS server** (`secure_server/`) — stock nginx with TLS
  1.2 (EC)DHE-only suites and TLS 1.3 enabled. Listens on port
  **8443**. Demonstrates the mitigation: the very RSA-encrypted
  PreMasterSecret message that the attack relies on is no longer on
  the wire.

## Repository layout

```
.
├── vulnerable_server/                                 nginx + patched OpenSSL 1.0.1u
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── openssl-disable-bleichenbacher-mitigation.patch
│   └── certs/                                         self-signed RSA-2048 (gitignored)
├── secure_server/                                     stock nginx, TLS 1.3 / ECDHE only
│   ├── Dockerfile
│   ├── nginx.conf
│   └── certs/                                         self-signed RSA-2048 (gitignored)
├── attacker_scripts/                                  Python attack code
│   ├── pkcs1.py
│   ├── bleichenbacher.py                              the algorithm
│   ├── tls_client.py                                  raw-socket TLS 1.2 client
│   ├── oracle.py                                      bridges algorithm ↔ TLS client
│   ├── probe.py                                       quick leak smoke-check
│   ├── capture.py                                     records a target ciphertext
│   └── run.py                                         end-to-end attack runner
├── tests/                                             pytest unit tests
├── captures/                                          recorded ciphertexts (gitignored)
├── docs/                                              threat model, architecture
├── docker-compose.yml
└── README.md                                          (this file)
```

## Prerequisites

- **Docker Desktop** running.
- **Python 3.9+** with `venv`.
- **OpenSSL** on the host (used by the cert-generation scripts and by
  the manual handshake checks below).

## Quick start — one command

`run_lab.sh` is the single-entry-point runner. It performs setup, then
walks through every step of both flows in order with a banner per step
and a `✓` / `✗` marker after each:

```bash
./run_lab.sh              # setup + attack + defense (the full demo)
./run_lab.sh setup        # certs and Python venv only
./run_lab.sh attack       # vulnerable-server attack flow only
./run_lab.sh defense      # hardened-server mitigation flow only
./run_lab.sh help
```

Set `DEMO_PAUSE=1` to pause for `Enter` before each step (handy when
recording a walkthrough):

```bash
DEMO_PAUSE=1 ./run_lab.sh attack
```

The remaining sections below document the same steps individually for
readers who want to understand what `run_lab.sh` automates.

## One-time setup (manual)

```bash
# 1. Generate a self-signed RSA-2048 cert for each server. These are
#    gitignored and must be regenerated on a fresh checkout.
bash vulnerable_server/certs/generate.sh
bash secure_server/certs/generate.sh

# 2. Set up the Python virtual environment and install dependencies.
python3 -m venv .venv
.venv/bin/pip install -r attacker_scripts/requirements.txt pytest
```

## Running the vulnerable lab — the attack

```bash
# 1. Build and start the vulnerable container (port 4443).
#    First build takes ~10–15 minutes (compiles OpenSSL 1.0.1u + nginx
#    1.16.1 from source). Subsequent starts are instant.
docker compose up -d --build vulnerable

# 2. Sanity-check the TLS handshake. Expect:
#       Cipher : AES128-SHA
#       (no `Server Temp Key` line — confirms RSA key transport, no PFS)
openssl s_client -connect localhost:4443 -tls1_2 -cipher AES128-SHA </dev/null

# 3. Verify that the patched OpenSSL is leaking the PKCS#1 v1.5
#    padding-validity bit. The probe sends a known-good and a
#    known-bad ciphertext as ClientKeyExchange and prints the alerts
#    the server replies with. Expect:
#       good ciphertext → alert 20 (bad_record_mac)
#       bad  ciphertext → alert 51 (decrypt_error)
#       oracle is LEAKING (alerts differ).
.venv/bin/python -m attacker_scripts.probe

# 4. Capture a target ciphertext from a real TLS handshake and save
#    the (n, e, ciphertext, ground-truth PMS) tuple to disk.
.venv/bin/python -m attacker_scripts.capture --out captures/handshake.json

# 5. Run the attack. This drives Bleichenbacher's algorithm against the
#    live server, treating each TLS handshake as one oracle query.
#    Progress is printed every 5 seconds; with the parallel oracle
#    enabled the full attack typically takes 2–5 minutes for a 2048-bit
#    modulus on this hardware. The runner verifies that the recovered
#    PreMasterSecret matches the value saved during capture.
.venv/bin/python -u -m attacker_scripts.run captures/handshake.json
```

A successful run finishes with a `MATCH — recovered PMS equals the
captured plaintext.` line.

## Running the secure lab — the mitigation

```bash
# 1. Build and start the hardened container (port 8443). Uses a stock
#    Debian 12 nginx; build is ~30 seconds.
docker compose up -d --build secure

# 2. Confirm that RSA key exchange is REFUSED. Expect a
#    `handshake failure` alert because the server offers no
#    TLS_RSA_WITH_* cipher suite.
openssl s_client -connect localhost:8443 -tls1_2 -cipher AES128-SHA </dev/null

# 3. Confirm that forward-secret cipher suites WORK. Expect the
#    handshake to succeed and a `Server Temp Key: ECDH, X25519` line
#    that proves the key agreement is (EC)DHE, not RSA key transport.
openssl s_client -connect localhost:8443 -tls1_2 -cipher 'ECDHE-RSA-AES128-GCM-SHA256' </dev/null
openssl s_client -connect localhost:8443 -tls1_3 </dev/null

# 4. Run the same attacker tooling against the hardened server.
#    Both `probe` and `capture` advertise only TLS_RSA_WITH_AES_128_CBC_SHA
#    in their ClientHello, so they cannot complete a handshake at all
#    and exit with status 2 plus a one-line explanation. There is no
#    oracle to attack because the RSA-encrypted PreMasterSecret message
#    is simply never sent.
.venv/bin/python -m attacker_scripts.probe  --port 8443
.venv/bin/python -m attacker_scripts.capture --port 8443 --out /tmp/discard.json
```

## Running the unit tests

```bash
.venv/bin/pytest tests/ -v
```

`tests/test_pkcs1.py` covers the PKCS#1 v1.5 helpers and runs in a
fraction of a second. `tests/test_bleichenbacher.py` runs the full
attack against an in-process oracle (no network, no Docker) backed by a
freshly generated RSA-1024 keypair — this completes in ~1–2 minutes and
proves the algorithm itself is correct independently of the live
server.

## Stopping the lab

```bash
docker compose down
```

## Notes

- See [`docs/threat-model.md`](docs/threat-model.md) for what is and is
  not in scope, and [`docs/architecture.md`](docs/architecture.md) for
  how the components fit together.
