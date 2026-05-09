# Multi-stage build for the deliberately vulnerable nginx server.
#
# Stage 1 (builder) compiles OpenSSL 1.0.1u from source after applying a
# patch that disables the RFC 5246 §7.4.7.1 countermeasure for
# Bleichenbacher's attack — the random-PreMasterSecret substitution that
# would otherwise hide PKCS#1 v1.5 padding-decryption failures from the
# client. The resulting libcrypto/libssl are then used to build nginx
# 1.16.1 from source. Stage 2 carries only the runtime artefacts.
#
# DO NOT deploy the resulting image outside this lab.

FROM debian:stretch-slim AS builder

# Stretch is archived; rewrite apt sources to archive.debian.org.
RUN sed -i \
        -e 's|deb.debian.org|archive.debian.org|g' \
        -e 's|security.debian.org|archive.debian.org|g' \
        -e '/stretch-updates/d' \
        /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends \
        build-essential \
        perl \
        ca-certificates \
        wget \
        libpcre3-dev \
        zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# OpenSSL 1.0.1u (released Sep 2016, the final 1.0.1 release).
# The official openssl.org tarball now redirects to GitHub releases, and
# Stretch's CA bundle is too old to validate the redirect target — so we
# fetch from the canonical GitHub release URL directly and verify the
# tarball against its published SHA-256 to make the cert-skip safe.
RUN wget -q --no-check-certificate \
        https://github.com/openssl/openssl/releases/download/OpenSSL_1_0_1u/openssl-1.0.1u.tar.gz \
 && echo "4312b4ca1215b6f2c97007503d80db80d5157f76f8f7d3febbe6b4c56ff26739  openssl-1.0.1u.tar.gz" \
        | sha256sum -c - \
 && tar xzf openssl-1.0.1u.tar.gz

COPY openssl-disable-bleichenbacher-mitigation.patch /build/

RUN cd openssl-1.0.1u \
 && patch -p1 < /build/openssl-disable-bleichenbacher-mitigation.patch \
 && ./config --prefix=/opt/openssl --openssldir=/opt/openssl shared no-asm \
 && make -j"$(nproc)" \
 && make install_sw

# nginx 1.16.1 — old enough to build cleanly against OpenSSL 1.0.1.
# Same cert-skip rationale as the OpenSSL fetch above; integrity is
# verified via the published SHA-256.
RUN wget -q --no-check-certificate https://nginx.org/download/nginx-1.16.1.tar.gz \
 && echo "f11c2a6dd1d3515736f0324857957db2de98be862461b5a542a3ac6188dbe32b  nginx-1.16.1.tar.gz" \
        | sha256sum -c - \
 && tar xzf nginx-1.16.1.tar.gz \
 && cd nginx-1.16.1 \
 && ./configure \
        --prefix=/opt/nginx \
        --with-openssl=/build/openssl-1.0.1u \
        --with-http_ssl_module \
        --without-http_gzip_module \
 && make -j"$(nproc)" \
 && make install

# ---------------------------------------------------------------------------
# Runtime stage: minimal image carrying only what nginx needs at runtime.
FROM debian:stretch-slim

RUN sed -i \
        -e 's|deb.debian.org|archive.debian.org|g' \
        -e 's|security.debian.org|archive.debian.org|g' \
        -e '/stretch-updates/d' \
        /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends \
        libpcre3 \
        zlib1g \
        ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/openssl /opt/openssl
COPY --from=builder /opt/nginx   /opt/nginx

# nginx config + cert material. server.key/server.crt must be generated on
# the host before `docker compose build` (see certs/generate.sh).
COPY nginx.conf       /opt/nginx/conf/nginx.conf
COPY certs/server.crt /opt/nginx/certs/server.crt
COPY certs/server.key /opt/nginx/certs/server.key

# nginx links against the patched libcrypto/libssl in /opt/openssl/lib.
ENV LD_LIBRARY_PATH=/opt/openssl/lib

EXPOSE 4443

CMD ["/opt/nginx/sbin/nginx", "-g", "daemon off;"]
