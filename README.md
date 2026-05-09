# Bleichenbacher's TLS Padding Oracle Attack

End-to-end laboratory demonstration of Bleichenbacher's 1998
chosen-ciphertext attack against an RSA-PKCS#1 v1.5 TLS handshake,
together with a hardened server configuration that mitigates it.

## Quick start

`run_lab.sh` is the single entry point. It does setup, walks the
vulnerable-server attack flow, then walks the hardened-server defense
flow, with a banner per step and a `✓` / `✗` marker after each:

```bash
./run_lab.sh              # full demo: setup + attack + defense
./run_lab.sh setup        # certs and Python venv only
./run_lab.sh attack       # vulnerable-server attack flow only
./run_lab.sh defense      # hardened-server mitigation flow only
./run_lab.sh help
```

Set `DEMO_PAUSE=1` to wait for `Enter` before each step (handy when
recording a walkthrough):

```bash
DEMO_PAUSE=1 ./run_lab.sh attack
```

A successful attack finishes with `MATCH — recovered PMS equals the
captured plaintext.` after roughly 2–5 minutes against a 2048-bit RSA
key.

## What this lab contains

- **A vulnerable TLS server** (`vulnerable_server/`) — nginx linked
  against OpenSSL 1.0.1u with a small patch that disables the
  RFC 5246 §7.4.7.1 random-PreMasterSecret countermeasure. Listens on
  port **4443** and accepts only RSA key-exchange cipher suites in
  TLS 1.0/1.1/1.2.
- **A Python attacker** (`attacker_scripts/`) — pure-Python
  implementation of Bleichenbacher's algorithm plus a minimal
  raw-socket TLS 1.2 client. Treats the vulnerable server as a
  padding oracle and recovers the PreMasterSecret from a captured
  `ClientKeyExchange` ciphertext. Oracle queries run in parallel via
  a 16-thread pool to keep wall-clock time short.
- **A hardened TLS server** (`secure_server/`) — stock nginx with
  TLS 1.2 (EC)DHE-only suites and TLS 1.3 enabled. Listens on port
  **8443**. Demonstrates the mitigation: the very RSA-encrypted
  PreMasterSecret message that the attack relies on is no longer on
  the wire.

## Repository layout

```
.
├── run_lab.sh                                          one-command demo runner
├── docker-compose.yml
├── vulnerable_server/                                  nginx + patched OpenSSL 1.0.1u
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── openssl-disable-bleichenbacher-mitigation.patch
│   └── certs/                                          self-signed RSA-2048 (gitignored)
├── secure_server/                                      stock nginx, TLS 1.3 / ECDHE only
│   ├── Dockerfile
│   ├── nginx.conf
│   └── certs/                                          self-signed RSA-2048 (gitignored)
├── attacker_scripts/                                   Python attack code
│   ├── pkcs1.py                                        PKCS#1 v1.5 helpers
│   ├── bleichenbacher.py                               the algorithm
│   ├── tls_client.py                                   raw-socket TLS 1.2 client
│   ├── oracle.py                                       parallel padding-oracle wrapper
│   ├── probe.py                                        leak smoke-check
│   ├── capture.py                                      records a target ciphertext
│   └── run.py                                          end-to-end attack runner
├── tests/                                              pytest unit tests
├── captures/                                           recorded ciphertexts (gitignored)
├── docs/
│   ├── analysis.md                                     focused technical analysis
│   ├── REPORT.md                                       full project report
│   ├── architecture.md
│   └── threat-model.md
└── README.md                                           (this file)
```

## Prerequisites

- **Docker Desktop** running.
- **Python 3.9+** with `venv`.
- **OpenSSL** on the host (used by the cert-generation scripts and the
  manual handshake checks below).

## Manual walkthrough

The same flows that `run_lab.sh` automates, broken down individually
for readers who want to understand or modify each step.

### One-time setup

```bash
# Self-signed RSA-2048 cert for each server. Gitignored, regenerate on fresh checkout.
bash vulnerable_server/certs/generate.sh
bash secure_server/certs/generate.sh

# Python virtual environment and dependencies.
python3 -m venv .venv
.venv/bin/pip install -r attacker_scripts/requirements.txt pytest
```

### Vulnerable lab — the attack (port 4443)

```bash
# 1. Build and start the vulnerable container. First build takes
#    ~10 minutes (compiles OpenSSL 1.0.1u + nginx 1.16.1 from source);
#    subsequent starts are instant.
docker compose up -d --build vulnerable

# 2. Sanity-check the TLS handshake. Expect Cipher : AES128-SHA and
#    NO `Server Temp Key` line — confirms RSA key transport, no PFS.
openssl s_client -connect localhost:4443 -tls1_2 -cipher AES128-SHA </dev/null

# 3. Verify the patched OpenSSL is leaking the padding-validity bit.
#    Expect: good ciphertext → alert 20 (bad_record_mac);
#            bad  ciphertext → alert 51 (decrypt_error).
.venv/bin/python -m attacker_scripts.probe

# 4. Capture a target ciphertext from a real handshake.
.venv/bin/python -m attacker_scripts.capture --out captures/handshake.json

# 5. Run the attack — typically 2–5 minutes for 2048-bit RSA. Finishes
#    with `MATCH — recovered PMS equals the captured plaintext.`
.venv/bin/python -u -m attacker_scripts.run captures/handshake.json
```

### Hardened lab — the mitigation (port 8443)

```bash
# 1. Build and start the hardened container (~30 seconds; stock nginx).
docker compose up -d --build secure

# 2. Confirm RSA key exchange is REFUSED — expect `handshake failure`.
openssl s_client -connect localhost:8443 -tls1_2 -cipher AES128-SHA </dev/null

# 3. Confirm forward-secret suites WORK — expect a successful handshake
#    with `Server Temp Key: ECDH, X25519`.
openssl s_client -connect localhost:8443 -tls1_2 -cipher 'ECDHE-RSA-AES128-GCM-SHA256' </dev/null
openssl s_client -connect localhost:8443 -tls1_3 </dev/null

# 4. Run the same attacker tooling against the hardened server. Both
#    probe and capture advertise only TLS_RSA_WITH_AES_128_CBC_SHA, so
#    the server refuses the handshake and they exit with status 2.
.venv/bin/python -m attacker_scripts.probe  --port 8443
.venv/bin/python -m attacker_scripts.capture --port 8443 --out /tmp/discard.json
```

## Unit tests

```bash
.venv/bin/pytest tests/ -v
```

`tests/test_pkcs1.py` covers the PKCS#1 v1.5 helpers in milliseconds.
`tests/test_bleichenbacher.py` runs the full attack against an
in-process oracle (no network, no Docker) backed by a freshly
generated RSA-512 keypair — completes in ~2 seconds and proves the
algorithm itself is correct independently of the live server.

## Stopping the lab

```bash
docker compose down
```

## Documentation

- [`docs/REPORT.md`](docs/REPORT.md) — full project report (abstract,
  background, implementation, results, mitigation, references).
- [`docs/analysis.md`](docs/analysis.md) — focused technical
  post-mortem: what was observed, why the vulnerable server leaks,
  why the hardened server is safe.
- [`docs/threat-model.md`](docs/threat-model.md) — what is and is not
  in scope.
- [`docs/architecture.md`](docs/architecture.md) — how the components
  interact.
