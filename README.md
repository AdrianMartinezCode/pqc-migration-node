# Post-Quantum Cryptography for everyday Node.js developers

Small side-by-side examples, **classical vs post-quantum**, for the crypto a typical backend
engineer touches: HTTPS, signed auth tokens (JWT), webhook/document signatures, and encrypting
data for a recipient.

There is no framework here. Each example is one runnable TypeScript file that prints a
comparison table and checks that it works. Everything uses **native `node:crypto`**
(Node ≥ 24.7 with OpenSSL 3.5). You don't need any third-party crypto library.

```bash
npm install
npm run all          # or run one: ex:kex | ex:sign | ex:jwt | ex:encrypt | ex:tls
npm run report       # re-run everything and rewrite EXECUTION.md
```

| # | Example | Classical | Post-quantum | Script |
|---|---------|-----------|--------------|--------|
| 01 | Key exchange | ECDH X25519 (as DHKEM, RFC 9180) | ML-KEM-512/768/1024, hybrid X25519+ML-KEM-768 | `npm run ex:kex` |
| 02 | Signatures (webhooks, releases, docs) | RSA-2048, ECDSA P-256, Ed25519 | ML-DSA-44/65/87, SLH-DSA-128s/f | `npm run ex:sign` |
| 03 | JWT auth tokens + migration | HS256, ES256, Ed25519 | ML-DSA-44/65/87 (JOSE `AKP` keys) | `npm run ex:jwt` |
| 04 | Encrypt-to-recipient (ECIES/HPKE style) | X25519 + HKDF + AES-256-GCM | ML-KEM-768 / hybrid + HKDF + AES-256-GCM | `npm run ex:encrypt` |
| 05 | HTTPS / TLS 1.3 | `X25519` group | `X25519MLKEM768` hybrid group | `npm run ex:tls` |

---

## Why bother now?

* **Shor's algorithm** breaks RSA, ECDH, ECDSA and EdDSA once a large fault-tolerant quantum
  computer exists. Resource estimates keep dropping. Gidney (2025) estimates RSA-2048 could be
  factored in under a week with **fewer than 1 million noisy qubits**. The 2019 estimate was
  20 million [[1]](#references).
* **Harvest now, decrypt later (HNDL).** Traffic and ciphertexts recorded today can be decrypted
  later. Anything that must stay confidential for 5–10+ years is already exposed if its *key
  exchange* is classical.
* **Deadlines are set.** NIST IR 8547 (final, Oct 2026) deprecates quantum-vulnerable public-key
  algorithms after **2030** and disallows them after **2035**. That includes RSA, ECDSA, EdDSA,
  ECDH and P-256/Ed25519 at every strength [[2]](#references).
* **The standards are final.** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) were
  published in Aug 2024 [[3]](#references). Browsers, Cloudflare, Apple OSes and OpenSSL 3.5
  already ship hybrid PQ TLS by default.

**What does *not* change.** Symmetric crypto and hashes are fine. Grover's algorithm gives at
most a quadratic speed-up, so AES-256, SHA-256/384, HMAC, HKDF, and password hashing (argon2,
scrypt, bcrypt) stay. NIST does not plan to replace AES [[2]](#references). Prefer 256-bit keys.
That means HS256 JWTs with a strong 256-bit secret are already OK.

## The algorithms, in one minute

| Need | Today | Replace with | Standard | Notes |
|------|-------|--------------|----------|-------|
| Key exchange / encryption to a public key | ECDH, X25519, RSA-OAEP | **ML-KEM-768**, usually as **hybrid X25519+ML-KEM-768** | FIPS 203 | Fast. Adds ~1.1 KB each way |
| General signatures | ECDSA, Ed25519, RSA | **ML-DSA-44/65** | FIPS 204 | Fast verify. Signatures are 2.4–3.3 KB |
| Long-lived / conservative signatures (firmware, root keys) | RSA, ECDSA | **SLH-DSA** | FIPS 205 | Hash-only assumptions. 8–17 KB signatures, slow signing |
| Symmetric | AES-128/256, SHA-2 | AES-256, SHA-256+ | — | No change needed |

**Hybrid** means running classical and PQ together and combining the secrets. The result stays
secure as long as *either* one holds. It is the deployment norm for key exchange
(`X25519MLKEM768` in TLS [[4]](#references), the X-Wing KEM [[5]](#references)), because
ML-KEM is still young compared to ECC.

## Sample results (Node 24.23, OpenSSL 3.5.9, one laptop core)

Your numbers will differ. Look at the *orders of magnitude*. The full, unedited output of every
example is in [EXECUTION.md](EXECUTION.md).

**Key exchange (01)**

| Algorithm | Public key | Ciphertext | Encaps | Decaps |
|-----------|-----------:|-----------:|-------:|-------:|
| X25519 (DHKEM) | 32 B | 32 B | 17k/s | 28k/s |
| ML-KEM-768 | 1,184 B | 1,088 B | 34k/s | 48k/s |
| Hybrid X25519+ML-KEM-768 | 1,216 B | 1,120 B | 13k/s | 20k/s |

**Signatures (02)**

| Algorithm | Public key | Signature | Sign | Verify |
|-----------|-----------:|----------:|-----:|-------:|
| ECDSA P-256 | 65 B | ~71 B | 50k/s | 21k/s |
| Ed25519 | 32 B | 64 B | 53k/s | 18k/s |
| RSA-2048 | 256 B | 256 B | 2.4k/s | 66k/s |
| ML-DSA-44 | 1,312 B | 2,420 B | 2.8k/s | 15k/s |
| ML-DSA-65 | 1,952 B | 3,309 B | 2.0k/s | 9.6k/s |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | 5/s | 4.2k/s |

**JWT size (03)**: ES256 = 342 B, ML-DSA-44 = 3.5 KB (fits in a 4 KB cookie), ML-DSA-65 =
4.7 KB (**doesn't fit**).

**TLS handshake bytes (05)**: X25519 = 352 B sent / 769 B received. `X25519MLKEM768` =
1,528 B / 1,844 B. Handshake time showed no measurable difference.

## Migration playbook (what to do on Monday)

1. **Inventory.** Grep for `createSign`, `generateKeyPair('rsa'|'ec')`, `jsonwebtoken`/`jose`
   `algorithms:`, `ecdhCurve`, `publicEncrypt`, `createECDH`, TLS settings in nginx/Envoy/ALB,
   and KMS key specs. Note how long each piece of data must stay confidential.
2. **Turn on hybrid PQ TLS first.** This is the HNDL risk, and it's mostly a config change.
   * Node: `ecdhCurve: 'X25519MLKEM768:X25519'` (servers and clients). Node 24 with OpenSSL 3.5
     already *prefers* it by default.
   * Check your CDN, load balancer and ingress. That's usually where TLS actually terminates.
   * Test middleboxes. The ClientHello grows by ~1.2 KB.
3. **Encrypted data at rest and messages.** Switch the KEM in your envelope/HPKE scheme to
   ML-KEM-768 or hybrid. AES-GCM stays.
4. **Make signatures algorithm-agile.** Use an alg registry, pin each `kid` to one `alg`, and
   publish multiple keys in your JWKS (see example 03). Then roll out ML-DSA verifiers, flip
   issuers, and retire the old keys after the max token lifetime.
5. **Long-lived trust anchors first:** code signing, firmware, document signing, internal CAs.
   Consider SLH-DSA or ML-DSA-87 there.
6. **Watch size limits.** Cookies (4 KB), header limits on proxies (often 8 KB), Node
   `--max-http-header-size` (16 KB), DB column sizes for stored signatures and public keys, and
   QR codes.

## Caveats

* `src/lib/kem.ts` (hybrid combiner) and `src/lib/jws.ts` (mini-JWT) are **educational**.
  * The hybrid combiner follows the X-Wing design (SHA3-256 over both secrets plus the
    classical ciphertext and public key), but it is not wire-compatible with X-Wing.
  * For production, use your TLS stack, an HPKE library with PQ suites, or a JOSE library once
    it ships ML-DSA.
* The browser/JS fallback when you can't use Node ≥ 24.7 is
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (audited pure JS:
  ML-KEM, ML-DSA, SLH-DSA).
* Node's Web Crypto (`crypto.subtle`) is also gaining ML-KEM/ML-DSA (`encapsulateBits`, …).
  These examples use the stable `node:crypto` API.
* The certificate in example 05 is still ECDSA. ML-DSA certificates are specified (RFC 9881)
  [[8]](#references), but browsers and public CAs don't accept them yet.
* The benchmarks are micro-benchmarks for rough comparison only.

## Layout

```
src/
  check-env.ts                 # verifies Node/OpenSSL support
  lib/kem.ts                   # uniform KEM interface: DHKEM-X25519, ML-KEM, hybrid
  lib/jws.ts                   # minimal JWS/JWT with alg registry + kid/alg pinning
  lib/util.ts                  # bench + table helpers
  examples/01-key-exchange.ts
  examples/02-signatures.ts
  examples/03-jwt.ts
  examples/04-hybrid-encryption.ts
  examples/05-tls.ts
```

## References

1. C. Gidney, *How to factor 2048 bit RSA integers with less than a million noisy qubits*,
   arXiv:2505.15917 (2025). https://arxiv.org/abs/2505.15917 · Earlier estimate: Gidney & Ekerå,
   arXiv:1905.09749 (2019). https://arxiv.org/abs/1905.09749
2. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, 2026).
   https://csrc.nist.gov/pubs/ir/8547/final
3. NIST, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024.
   https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards
4. IETF, *Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLS 1.3* (draft-ietf-tls-ecdhe-mlkem).
   https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
5. Connolly, Schwabe, Westerbaan, *X-Wing: general-purpose hybrid post-quantum KEM*
   (draft-connolly-cfrg-xwing-kem). https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
6. IETF, *ML-DSA for JOSE and COSE* (draft-ietf-cose-dilithium).
   https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ · Composite ML-DSA for JOSE/COSE:
   https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
7. RFC 9864, *Fully-Specified Algorithms for JOSE and COSE* (2025). https://www.rfc-editor.org/rfc/rfc9864.html
8. RFC 9881, *ML-DSA in Internet X.509 certificates* (2025). https://www.rfc-editor.org/info/rfc9881
9. RFC 9180, *Hybrid Public Key Encryption (HPKE)*. https://www.rfc-editor.org/rfc/rfc9180.html
10. Apple, *Prepare your network for quantum-secure encryption in TLS*. https://support.apple.com/en-gb/122756
11. Node.js docs, `crypto.encapsulate()` / `crypto.decapsulate()` (v24.7+). https://nodejs.org/api/crypto.html
