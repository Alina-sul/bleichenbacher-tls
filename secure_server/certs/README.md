# Certificates

The hardened nginx instance needs an RSA-2048 server certificate. The cert
is used for *signing* the (EC)DHE handshake, never for key transport, but
the file format is the same as the one used by the vulnerable image.

Key material is **not** committed; regenerate it locally before building:

```bash
bash generate.sh
```

This produces `server.key` and `server.crt` in this directory, with CN
`secure-tls-lab` and a 365-day validity window.
