# Hardened nginx image — the mitigation reference for this lab.
#
# Unlike the vulnerable image, this one needs no patching and no source
# build: a current OpenSSL release (3.x) is sufficient because the
# defence we want to demonstrate is simply *not offering* RSA-PKCS#1 v1.5
# key exchange at all. We disable the relevant cipher suites at the
# nginx config level and require TLS 1.2 with (EC)DHE forward secrecy or
# TLS 1.3, which removed RSA key transport entirely.

FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        nginx \
        ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/nginx/certs

COPY nginx.conf       /etc/nginx/nginx.conf
COPY certs/server.crt /etc/nginx/certs/server.crt
COPY certs/server.key /etc/nginx/certs/server.key

EXPOSE 8443

CMD ["nginx", "-g", "daemon off;"]
