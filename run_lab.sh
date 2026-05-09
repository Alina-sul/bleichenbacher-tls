#!/usr/bin/env bash
# Single-entry-point runner for the lab.
#
# Usage:
#   ./run_lab.sh              run setup + attack + defense (default)
#   ./run_lab.sh setup        regenerate certs and (re)create the Python venv
#   ./run_lab.sh attack       attack flow against the vulnerable server
#   ./run_lab.sh defense      mitigation flow against the hardened server
#   ./run_lab.sh help         show this banner
#
# Set DEMO_PAUSE=1 to pause for Enter between every step (handy when
# recording a walkthrough).

set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

# Colours (disabled automatically when stdout is not a terminal).
if [[ -t 1 ]]; then
    BOLD=$'\033[1m'; CYAN=$'\033[36m'; GREEN=$'\033[32m'; RED=$'\033[31m'
    DIM=$'\033[2m'; RESET=$'\033[0m'
else
    BOLD=""; CYAN=""; GREEN=""; RED=""; DIM=""; RESET=""
fi

step_num=0

step() {
    step_num=$((step_num + 1))
    local title=$1
    local cmd=${2:-}
    echo
    echo "${BOLD}${CYAN}── Step ${step_num}: ${title}${RESET}"
    [[ -n $cmd ]] && echo "${DIM}\$ ${cmd}${RESET}"
    if [[ ${DEMO_PAUSE:-0} == 1 ]]; then
        read -r -p "${DIM}press Enter to run…${RESET}"
    fi
}

ok()   { echo "${GREEN}✓ $1${RESET}"; }
fail() { echo "${RED}✗ $1${RESET}"; exit 1; }
reset_steps() { step_num=0; }

# ------------------------------------------------------------------------
# Subcommands
# ------------------------------------------------------------------------

cmd_setup() {
    reset_steps
    echo "${BOLD}Setup — certificates and Python virtual environment${RESET}"

    step "Generate vulnerable server certificate" \
         "bash vulnerable_server/certs/generate.sh"
    bash vulnerable_server/certs/generate.sh

    step "Generate secure server certificate" \
         "bash secure_server/certs/generate.sh"
    bash secure_server/certs/generate.sh

    step "Create Python venv and install dependencies" \
         "python3 -m venv .venv && pip install -r attacker_scripts/requirements.txt pytest"
    [[ -d .venv ]] || python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet -r attacker_scripts/requirements.txt pytest

    ok "Setup complete"
}

cmd_attack() {
    reset_steps
    echo "${BOLD}Attack flow — vulnerable server (port 4443)${RESET}"

    step "Build and start the vulnerable container" \
         "docker compose up -d --build vulnerable"
    docker compose up -d --build vulnerable
    sleep 2

    step "Sanity-check TLS 1.2 + RSA key-exchange handshake" \
         "openssl s_client -connect localhost:4443 -tls1_2 -cipher AES128-SHA </dev/null"
    out=$(openssl s_client -connect localhost:4443 -tls1_2 \
              -cipher AES128-SHA </dev/null 2>/dev/null \
              | grep -E "Cipher|Server Temp Key|Protocol" || true)
    echo "$out"
    if grep -q "Cipher.*AES128-SHA" <<<"$out" && ! grep -q "Server Temp Key" <<<"$out"; then
        ok "RSA-KEX in use (no Server Temp Key → no forward secrecy)"
    else
        fail "expected RSA-KEX without PFS — server may not be the vulnerable image"
    fi

    step "Verify the patched OpenSSL is leaking the padding-validity bit" \
         "python -m attacker_scripts.probe"
    .venv/bin/python -m attacker_scripts.probe

    step "Capture a target ciphertext from a real TLS handshake" \
         "python -m attacker_scripts.capture --out captures/handshake.json"
    .venv/bin/python -m attacker_scripts.capture --out captures/handshake.json

    step "Run Bleichenbacher's attack (typically 2–5 minutes)" \
         "python -u -m attacker_scripts.run captures/handshake.json"
    .venv/bin/python -u -m attacker_scripts.run captures/handshake.json

    ok "Attack flow complete — recovered PreMasterSecret matches captured plaintext"
}

cmd_defense() {
    reset_steps
    echo "${BOLD}Defense flow — hardened server (port 8443)${RESET}"

    step "Build and start the secure container" \
         "docker compose up -d --build secure"
    docker compose up -d --build secure
    sleep 2

    step "RSA-KEX cipher must be REFUSED" \
         "openssl s_client -connect localhost:8443 -tls1_2 -cipher AES128-SHA </dev/null"
    out=$(openssl s_client -connect localhost:8443 -tls1_2 \
              -cipher AES128-SHA </dev/null 2>&1 || true)
    if grep -qE "handshake failure|no shared cipher|alert handshake|sslv3 alert" <<<"$out"; then
        ok "server refused TLS_RSA_WITH_AES_128_CBC_SHA (handshake_failure)"
    else
        fail "RSA-KEX cipher unexpectedly accepted by hardened server"
    fi

    step "ECDHE TLS 1.2 must SUCCEED with forward secrecy" \
         "openssl s_client -connect localhost:8443 -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 </dev/null"
    out=$(openssl s_client -connect localhost:8443 -tls1_2 \
              -cipher ECDHE-RSA-AES128-GCM-SHA256 </dev/null 2>/dev/null \
              | grep -E "Cipher|Server Temp Key|Protocol" | head -3 || true)
    echo "$out"
    if grep -q "Server Temp Key.*ECDH" <<<"$out"; then
        ok "ECDHE handshake completed with forward-secret key agreement"
    else
        fail "expected ECDH temp key in successful handshake"
    fi

    step "TLS 1.3 must SUCCEED" \
         "openssl s_client -connect localhost:8443 -tls1_3 </dev/null"
    out=$(openssl s_client -connect localhost:8443 -tls1_3 </dev/null 2>/dev/null \
              | grep -E "Cipher|Protocol" | head -3 || true)
    echo "$out"
    if grep -q "Protocol.*TLSv1.3" <<<"$out"; then
        ok "TLS 1.3 handshake completed"
    else
        fail "expected TLS 1.3 negotiation"
    fi

    step "Attacker scripts must NOT establish an oracle here (expect exit 2)" \
         "python -m attacker_scripts.probe --port 8443"
    set +e
    .venv/bin/python -m attacker_scripts.probe --port 8443
    rc=$?
    set -e
    if [[ $rc -eq 2 ]]; then
        ok "probe exited with status 2 — no oracle surface against this server"
    else
        fail "expected probe to exit 2, got $rc"
    fi

    ok "Defense flow complete — attack has no foothold against the hardened server"
}

cmd_all() {
    cmd_setup
    cmd_attack
    cmd_defense
    echo
    echo "${BOLD}${GREEN}All checks passed.${RESET}"
}

cmd_help() {
    sed -n '2,13p' "$0"
}

# ------------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------------

case "${1:-all}" in
    setup)          cmd_setup ;;
    attack)         cmd_attack ;;
    defense)        cmd_defense ;;
    all)            cmd_all ;;
    help|-h|--help) cmd_help ;;
    *) echo "unknown subcommand: ${1:-}"; cmd_help; exit 1 ;;
esac
