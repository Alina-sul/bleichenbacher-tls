#!/usr/bin/env bash
# Generate a self-signed RSA-2048 certificate for the lab nginx instance.
#
# Re-running is safe: existing material is left in place. Delete server.key
# and server.crt by hand if you really want a fresh pair.
set -euo pipefail

cd "$(dirname "$0")"

if [[ -f server.key && -f server.crt ]]; then
    echo "server.key and server.crt already exist — leaving them alone."
    exit 0
fi

openssl req -x509 -newkey rsa:2048 \
    -keyout server.key \
    -out    server.crt \
    -days   365 \
    -nodes \
    -subj   '/CN=vulnerable-tls-lab'

chmod 600 server.key
echo "Generated server.key and server.crt (RSA-2048, valid 365 days)."
