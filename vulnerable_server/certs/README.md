# Lab certificates

The lab nginx instance needs an RSA-2048 server certificate. Key material is
**not** committed; regenerate it locally before building the image:

```bash
bash generate.sh
```

This produces `server.key` and `server.crt` in this directory, which the
Dockerfile then copies into the image at build time. The certificate has CN
`vulnerable-tls-lab` and is valid for 365 days. It is self-signed, so any
client speaking to the lab needs to disable certificate verification (e.g.
`openssl s_client -verify_return_error 0`) or trust this `.crt` explicitly.
