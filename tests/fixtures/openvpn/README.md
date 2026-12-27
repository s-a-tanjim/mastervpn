# Public OpenVPN material fixtures

Every private key in this directory is intentionally disclosed test data. Never use these credentials for a VPN or add the certificate authorities to a system trust store.

`generate.py` uses Python `cryptography` (generated with 46.0.5) to create the files. It uses deterministic Ed25519/EC keys and retains existing random RSA keys when rerun. Certificates are signed by a fixed test Ed25519 issuer; most are valid from 2020 through 2050. The normal import fixture's separate server CA expires in 2036. Import date tests use an explicit clock, except desktop tests which check permanently expired 2021 material.

Positive cases cover RSA 2048, Ed25519, and ECDSA P-256/P-384/P-521, with PKCS#8, RSA PKCS#1, and EC SEC1 encodings, plus an X.509 v1 client certificate (`v1.crt`, for `ed25519.key`) like those older SoftEther/VPN Gate servers issue. Negative cases cover RSA 1024, incorrect EKU/KU, malformed and duplicate extensions, an unsupported critical extension, expired dates, and future dates. `current.crl` and `expired.crl` are revocation lists of the same issuer; `v1.crl` is one without a version field. The duplicate-extension certificate has a stale signature after DER mutation; local import must reject its duplicate extensions independently of connection-time trust verification.

Regenerate with `python3 tests/fixtures/openvpn/generate.py`. Normal Rust tests consume the committed files and do not require Python, cryptography, OpenSSL commands, a network, or a trusted CA installation.
