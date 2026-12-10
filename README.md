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
  exchange* is classical. Signatures aren't exposed this way, but anything verified for years
  (firmware, releases, CA roots, signed documents) needs forgery resistance for that long.
* **Deadlines are set.** NIST IR 8547 (final, Oct 2026) deprecates quantum-vulnerable public-key
  algorithms after **2030** and disallows them after **2035**. That includes RSA, ECDSA, EdDSA,
  ECDH and P-256/Ed25519 at every strength [[2]](#references). US federal high-value systems
  have earlier dates: PQ key establishment by end of 2030 and PQ signatures by end of 2031. The
  report also notes HNDL may justify moving key establishment sooner.
* **The standards are final.** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) were
  published in Aug 2024 [[3]](#references). The TLS hybrid is RFC 10024 [[4]](#references) and
  ML-DSA for JOSE/JWT is RFC 9964 [[6]](#references). Chrome, Firefox, Apple OSes 26, Cloudflare
  and OpenSSL 3.5 already ship hybrid PQ TLS by default.

**What does *not* change.** Symmetric crypto and hashes are fine. Grover's algorithm gives at
most a quadratic speed-up (and parallelises badly), so AES, SHA-256/384, HMAC, HKDF, and password
hashing (argon2, scrypt, bcrypt) stay. NIST IR 8547 (§4.1) rates AES-128/192/256 as PQ security
categories 1/3/5, so even AES-128 remains approved [[2]](#references). Choosing AES-256 is the
conservative option (it's what NSA's CNSA 2.0 requires). HS256 JWTs with a strong 256-bit secret
are already fine.

## The algorithms, in one minute

| Need | Today | Replace with | Standard | Notes |
|------|-------|--------------|----------|-------|
| Key exchange / encryption to a public key | ECDH, X25519, RSA-OAEP | **ML-KEM-768**, usually as **hybrid X25519+ML-KEM-768** | FIPS 203 | Fast. Adds ~1.1 KB each way |
| General signatures | ECDSA, Ed25519, RSA | **ML-DSA-44/65** | FIPS 204 | Fast verify. Signatures are 2.4–3.3 KB |
| Long-lived / conservative signatures (firmware, root keys) | RSA, ECDSA | **SLH-DSA** | FIPS 205 | Hash-only assumptions. 7.9–17 KB signatures at the 128-bit level (up to ~50 KB at 256-bit), slow signing |
| Symmetric | AES-128/256, SHA-2 | Keep them (AES-256 if you want margin) | — | No change needed |

**Hybrid** means running classical and PQ together and combining the secrets, so the result
stays secure if *either* one holds (given a sound combiner [[12]](#references)). It is the
deployment norm for key exchange (`X25519MLKEM768` in TLS [[4]](#references), the X-Wing KEM
[[5]](#references)), because ML-KEM is still young compared to ECC.

## Sample results (Node 24.23, OpenSSL 3.5.9, one laptop core)

Sizes are exact. Speeds are rounded from one run and vary between runs. Only the orders of
magnitude matter. The full, unedited output of every example, with exact per-run numbers, is in
[EXECUTION.md](EXECUTION.md).

**Key exchange (01).** Encaps includes parsing the peer's raw public key.

| Algorithm | Public key | Ciphertext | Encaps | Decaps |
|-----------|-----------:|-----------:|-------:|-------:|
| X25519 (DHKEM) | 32 B | 32 B | ~20k/s | ~30k/s |
| ML-KEM-768 | 1,184 B | 1,088 B | ~35k/s | ~50k/s |
| Hybrid X25519+ML-KEM-768 | 1,216 B | 1,120 B | ~11k/s | ~19k/s |

**Signatures (02).**

| Algorithm | Public key | Signature | Sign | Verify |
|-----------|-----------:|----------:|-----:|-------:|
| ECDSA P-256 | 65 B | 64 B raw (JWT) / ~71 B DER | ~50k/s | ~20k/s |
| Ed25519 | 32 B | 64 B | ~50k/s | ~18k/s |
| RSA-2048 | 294 B (SPKI DER; modulus 256 B) | 256 B | ~2.4k/s | ~64k/s |
| ML-DSA-44 | 1,312 B | 2,420 B | ~3k/s | ~14k/s |
| ML-DSA-65 | 1,952 B | 3,309 B | ~2k/s | ~9.5k/s |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | ~5/s | ~5k/s |

These speeds are for OpenSSL 3.5's implementation. Optimised ML-DSA does much better. Cloudflare
measured ML-DSA-44 signing at about 5× the cost of Ed25519 (RSA-2048: about 70×), and verifying
at about half the cost of Ed25519 [[13]](#references).

**JWT size (03).** With `typ: "at+jwt"`, ES256 = 346 B and ML-DSA-44 = 3.5 KB (fits in a 4 KB
cookie). ML-DSA-65 = 4.7 KB **doesn't fit**.

**TLS handshake (05).** The client sends 352 B with X25519, and 1,528 B with a hybrid key share
(1,586 B with Node's default, which sends both shares). The server's reply grows from ~770 B to
~1,845 B. Sending only the hybrid share to a classical-only server costs a HelloRetryRequest:
1,898 B and **one extra round trip**. Handshakes ran over loopback, so timing can't show
real-network packet or round-trip costs.

## Migration playbook (what to do on Monday)

1. **Inventory.** Grep for `createSign`, `generateKeyPair('rsa'|'ec')`, `jsonwebtoken`/`jose`
   `algorithms:`, `ecdhCurve`, `publicEncrypt`, `createECDH`, TLS settings in nginx/Envoy/ALB,
   and KMS key specs. Note how long each piece of data must stay confidential.
2. **Turn on hybrid PQ TLS first.** This is the HNDL risk, and it's mostly a config change.
   * Node clients: keep the default. Node ≥ 24.5 bundles OpenSSL 3.5, which sends both an
     `X25519MLKEM768` and an `X25519` key share. If you set it explicitly, use
     `'*X25519MLKEM768:*X25519'`. Without the `*`, only the first group gets a key share, and
     classical-only servers then force an extra round trip (HelloRetryRequest). Node builds
     linked to a system OpenSSL may differ.
   * Node servers: `ecdhCurve: 'X25519MLKEM768/X25519:P-256'`. The `/` makes the server ask for
     the hybrid even when a client leads with an X25519 share. With plain `:` it silently
     accepts the classical share. Use OpenSSL ≥ 3.5.6: CVE-2026-2673 could stop servers whose group
     list uses `DEFAULT` from negotiating the hybrid [[16]](#references).
   * Check your CDN, load balancer and ingress. That's usually where TLS actually terminates.
   * Test middleboxes. The ClientHello grows by ~1.2 KB. Cloudflare saw ~0.34% of connections
     to origins fail, mostly from large ClientHellos and broken HelloRetryRequest handling
     [[13]](#references).
3. **Encrypted data at rest and messages.** Switch the KEM in your envelope/HPKE scheme to
   ML-KEM-768 or hybrid. AES-GCM stays.
4. **Make signatures algorithm-agile.** Use an alg registry, pin each `kid` to one `alg`, and
   check that the key really has that type, and publish multiple keys in your JWKS (see example
   03). Then roll out ML-DSA verifiers, flip issuers, and retire the old keys after the max
   token lifetime. Keep validating `iss`, `aud`, `exp`, `nbf`, `typ` and `crit`
   (RFC 8725).
5. **Long-lived trust anchors first:** code signing, firmware, document signing, internal CAs.
   Consider SLH-DSA or ML-DSA-87 there.
6. **Watch size limits.**
   * Cookies: RFC 6265 only guarantees ~4 KB each.
   * Per-header-line limits in proxies: commonly 8 KB (nginx, Apache).
   * Node's total header limit, `--max-http-header-size`: 16 KB.
   * DB column sizes for stored signatures and public keys, and QR codes.

## Caveats

* `src/lib/kem.ts` (hybrid combiner) and `src/lib/jws.ts` (mini-JWT) are **educational**.
  * The hybrid combiner hashes both secrets, both ciphertexts and both public keys with
    SHA3-256. This is the conservative style from draft-irtf-cfrg-hybrid-kems
    [[12]](#references). It doesn't interoperate with X-Wing or anything else.
  * TLS's `X25519MLKEM768` just concatenates the two secrets into the TLS key schedule.
  * For production, use your TLS stack, an HPKE library with PQ suites, or a JOSE library with
    ML-DSA (RFC 9964).
* Example 04 hashes the KEM ciphertext into the HKDF `info`. FIPS 203 ML-KEM doesn't bind its
  shared secret to the ciphertext when an attacker controls the keys [[14]](#references).
* The browser/JS fallback when you can't use Node ≥ 24.7 is
  [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (audited pure JS:
  ML-KEM, ML-DSA, SLH-DSA).
* Node's Web Crypto (`crypto.subtle`) has also supported ML-KEM/ML-DSA since v24.7
  (`encapsulateBits`, …). These examples use the `node:crypto` API.
* The certificate in example 05 is still ECDSA. ML-DSA certificates are specified (RFC 9881)
  [[8]](#references), but browsers and public CAs don't accept them yet.
* The benchmarks are single-run micro-benchmarks with no error bars. Use them for rough
  comparison only.

## Layout

```
src/
  check-env.ts                 # verifies Node/OpenSSL support
  lib/kem.ts                   # uniform KEM interface: DHKEM-X25519, ML-KEM, hybrid
  lib/jws.ts                   # minimal JWS/JWT: alg registry, kid/alg/key-type pinning, claim checks
  lib/tls-inspect.ts           # proxy that parses ClientHellos (key shares, HelloRetryRequest)
  lib/util.ts                  # bench + table + preview helpers
scripts/generate-execution-log.sh  # npm run report -> EXECUTION.md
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
4. RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*
   (2026; was draft-ietf-tls-ecdhe-mlkem). https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
5. Connolly, Schwabe, Westerbaan, *X-Wing: general-purpose hybrid post-quantum KEM*
   (draft-connolly-cfrg-xwing-kem). https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
6. RFC 9964, *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and
   Encryption (COSE)* (2026; was draft-ietf-cose-dilithium). https://www.rfc-editor.org/info/rfc9964
   · Composite ML-DSA for JOSE/COSE (still a draft):
   https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
7. RFC 9864, *Fully-Specified Algorithms for JOSE and COSE* (2025). https://www.rfc-editor.org/rfc/rfc9864.html
8. RFC 9881, *ML-DSA in Internet X.509 certificates* (2025). https://www.rfc-editor.org/info/rfc9881
9. RFC 9180, *Hybrid Public Key Encryption (HPKE)*. https://www.rfc-editor.org/rfc/rfc9180.html
10. Apple, *Prepare your network for quantum-secure encryption in TLS*. https://support.apple.com/en-gb/122756
11. Node.js docs, `crypto.encapsulate()` / `crypto.decapsulate()` (v24.7+). https://nodejs.org/api/crypto.html
    · OpenSSL 3.5 `SSL_CTX_set1_groups_list(3)` (key-share `*` and tuple `/` syntax).
    https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
12. IRTF CFRG, *Hybrid PQ/T Key Encapsulation Mechanisms* (draft-irtf-cfrg-hybrid-kems).
    https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/
13. Cloudflare, *The state of the post-quantum Internet* (2024). https://blog.cloudflare.com/pq-2024/
    · https://tldr.fail/
14. C. Cremers, A. Dax, N. Medinger, *Keeping Up with the KEMs: Stronger Security Notions for KEMs
    and Automated Analysis of KEM-based Protocols*, ACM CCS 2024, https://eprint.iacr.org/2023/1933
    · S. Schmieg, *Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK*,
    https://eprint.iacr.org/2024/523
15. JWT best practices: RFC 8725 · RFC 7515 (JWS) · RFC 7519 (JWT) · RFC 9068 (`at+jwt` access tokens).
    https://www.rfc-editor.org/rfc/rfc8725
16. OpenSSL Security Advisory, 13 March 2026 (CVE-2026-2673).
    https://groups.google.com/a/openssl.org/g/openssl-announce/c/xA3bhNwBTL0
