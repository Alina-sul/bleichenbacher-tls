# Vulnerable nginx image for the Bleichenbacher lab.
#
# Why Debian Stretch?
#   The combination of nginx 1.10 and OpenSSL 1.1.0 that ships with Stretch
#   gives us predictable RSA-PKCS#1 v1.5 key-exchange behaviour without
#   needing to compile OpenSSL from source. Stretch is archived, so the apt
#   sources have to be rewritten to archive.debian.org for the install to
#   succeed.
FROM debian:stretch-slim

RUN sed -i \
        -e 's|deb.debian.org|archive.debian.org|g' \
        -e 's|security.debian.org|archive.debian.org|g' \
        -e '/stretch-updates/d' \
        /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends \
        nginx \
        openssl \
        ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/nginx/certs

COPY nginx.conf            /etc/nginx/nginx.conf
COPY certs/server.crt      /etc/nginx/certs/server.crt
COPY certs/server.key      /etc/nginx/certs/server.key

EXPOSE 4443

CMD ["nginx", "-g", "daemon off;"]
