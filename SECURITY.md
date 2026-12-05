# Security Policy

**Maintainer & Copyright Holder:** AMISEF (`amisef.studio@gmail.com`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Cryptographic Design & Threat Model

`pqc-tls-proxy` implements a **defense-in-depth hybrid post-quantum tunnel** designed to resist both classical cryptanalysis and "Harvest Now, Decrypt Later" (HNDL) quantum adversaries:

- **Hybrid Key Exchange:** `X25519` (classical ECDH) + `ML-KEM-768` (NIST FIPS 203). Breaking the session key requires breaking **both** classical ECDH and module-lattice KEM.
- **Hybrid Mutual Authentication:** `Ed25519` + `ML-DSA-65` (NIST FIPS 204) over the full handshake transcript hash, with optional peer fingerprint pinning (`--trust-server`, `--trust-client`).
- **Key Derivation:** `HKDF-SHA256` bound to client/server 32-byte nonces and the full handshake transcript hash, deriving separate directional keys and IV prefixes (`c2s` / `s2c`).
- **Transport Encryption:** `ChaCha20-Poly1305` AEAD with strictly monotonic 64-bit sequence numbers bound as AAD to prevent replay, reordering, and truncation attacks.
- **Memory Safety:** Written in safe Rust (`zeroize` on secret key material).

## Reporting a Vulnerability

If you discover a security vulnerability in `pqc-tls-proxy`, please **do not** open a public GitHub issue with exploit details.

Report privately to:
- **Contact:** AMISEF (`amisef.studio@gmail.com`)
- Include a clear description, reproduction steps or PoC, and affected version.

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
