# pqc-tls-proxy

A practical **Post-Quantum Hybrid Encrypted Reverse Proxy & Tunnel** written in Rust.

Designed for web services, microservices, and legacy TCP/HTTP applications that need immediate protection against **"Harvest Now, Decrypt Later" (HNDL)** quantum attacks without rewriting application code.

---

## Architecture

```text
[Local App / Browser] --(plain TCP/HTTP)--> [pqc-tls-proxy client]
                                                    |
                         Hybrid PQC Tunnel (X25519 + ML-KEM-768,
                         ML-DSA-65 + Ed25519, ChaCha20-Poly1305)
                                                    |
                                                    v
[Upstream Web/API]   <--(plain TCP/HTTP)-- [pqc-tls-proxy server]
```

### Cryptographic Suite

| Layer | Primitives | Standard |
| --- | --- | --- |
| Key Exchange | `X25519` + `ML-KEM-768` | RFC 7748 + NIST FIPS 203 |
| Authentication | `Ed25519` + `ML-DSA-65` | RFC 8032 + NIST FIPS 204 |
| Key Schedule | `HKDF-SHA256` (transcript-bound) | RFC 5869 |
| Record AEAD | `ChaCha20-Poly1305` (monotonic seq AAD) | RFC 8439 |

---

## Installation

```bash
git clone https://github.com/AMISEF/pqc-tls-proxy.git
cd pqc-tls-proxy
cargo build --release
```

## Quick Start

### 1. Generate Hybrid Identities (Server & Client)

```bash
cargo run --release -- keygen --out server.id.json
cargo run --release -- keygen --out client.id.json
```

Each command prints the identity fingerprint (e.g. `a1b2c3d4...`) for mutual pinning.

### 2. Start the PQC Server (in front of your web/API service on port 8080)

```bash
cargo run --release -- server \
  --listen 0.0.0.0:9443 \
  --upstream 127.0.0.1:8080 \
  --identity server.id.json \
  --trust-client <CLIENT_FINGERPRINT>
```

### 3. Start the PQC Client (local entry point on port 8443)

```bash
cargo run --release -- client \
  --listen 127.0.0.1:8443 \
  --remote <SERVER_IP>:9443 \
  --identity client.id.json \
  --trust-server <SERVER_FINGERPRINT>
```

Now any HTTP/TCP client connecting to `127.0.0.1:8443` is transparently protected end-to-end by hybrid post-quantum cryptography.

---

## Testing

```bash
cargo test
```

Includes an end-to-end integration test spinning up a local TCP echo service, PQC server, and PQC client with mutual fingerprint pinning, plus AEAD tamper-rejection tests.

---

## License & Copyright

MIT License — Copyright (c) 2026 **AMISEF**. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
