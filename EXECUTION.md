# Execution log

Complete, unedited output of every example in this repo. Regenerate with `npm run report`.

- **Date:** 2026-12-10 08:53 UTC
- **Node.js:** v24.23.0
- **OpenSSL:** 3.5.9
- **Platform:** Linux 6.6.87.2-microsoft-standard-WSL2, Intel(R) Core(TM) Ultra 7 258V
- **Commit:** ae4f25d

How to read it:

- Keys, secrets and signatures are freshly generated on every run, so the hex/base64 values change each time.
- Values longer than 48 bytes are shortened to `first bytes…last bytes  (total size)`.
- Benchmarks are single-core micro-benchmarks and vary between runs. Sizes and ✔ checks don't.

## Contents

- [`npm run check-env`](#npm-run-check-env)
- [`npm run ex:kex`](#npm-run-exkex)
- [`npm run ex:sign`](#npm-run-exsign)
- [`npm run ex:jwt`](#npm-run-exjwt)
- [`npm run ex:encrypt`](#npm-run-exencrypt)
- [`npm run ex:tls`](#npm-run-extls)

## `npm run check-env`

Checks that this Node.js/OpenSSL build has every algorithm used below. Source: [src/check-env.ts](src/check-env.ts)

```text

=====================
  Environment check
=====================
Node.js v24.23.0  |  OpenSSL 3.5.9
algorithm         | status   
------------------|----------
x25519            | available
ed25519           | available
ec                | available
rsa               | available
ml-kem-512        | available
ml-kem-768        | available
ml-kem-1024       | available
ml-dsa-44         | available
ml-dsa-65         | available
ml-dsa-87         | available
slh-dsa-sha2-128s | available
slh-dsa-sha2-128f | available

All good: native ML-KEM / ML-DSA / SLH-DSA are available, no extra crypto deps needed.
```

Exit code: `0`

## `npm run ex:kex`

Key exchange: real public keys, ciphertexts and shared secrets for X25519, ML-KEM and hybrid. Source: [src/examples/01-key-exchange.ts](src/examples/01-key-exchange.ts)

```text

==========================================================
  01 — Key exchange: classical vs post-quantum vs hybrid
==========================================================

--- Same flow for every algorithm (KEM style) ---
  Alice: (pk, sk) = keygen()          -> publishes pk
  Bob:   (ss, ct) = encapsulate(pk)   -> sends ct, keeps ss
  Alice: ss'      = decapsulate(sk, ct)
  Both now share ss == ss' (32 bytes), feed it to HKDF -> AES-256-GCM keys.

--- Step-by-step: real inputs and outputs for each algorithm ---

  [DHKEM-X25519]
  1. Alice -> Bob   public key    : d1c884239182b7d5864682f3ec2da9a3020b48d7844432a4b88bfd456fd9f053  (32 B)
  2. Bob -> Alice   ciphertext    : e9753be6412e2e9c8233103b3dcf247dd725a2161985fe2700802b7190fc7805  (32 B)
     Bob keeps      shared secret : d533126c0b7fb7d4fa71ebca820a9d3a8f0d1655795eb1d9ccdfeecc886015ed  (32 B)
  3. Alice derives  shared secret : d533126c0b7fb7d4fa71ebca820a9d3a8f0d1655795eb1d9ccdfeecc886015ed  (32 B)
  4. HKDF ->        AES-256 key   : e4abaefd23ffab9f8bd89e723443704a42997b118b796af96cb1a93bd5882a39  (32 B)
  ✔ DHKEM-X25519: both sides derive the same secret
  ✔ DHKEM-X25519: a different private key gets a different (useless) secret

  [ML-KEM-512]
  1. Alice -> Bob   public key    : b6ebce4eb56e99b38169a88391567402b12d59353b20635b…67de2a050df594ab  (800 B)
  2. Bob -> Alice   ciphertext    : a556edf19c1ae0336f5e14e50a9d2265b451b45b4af0cccc…3c9c5c6a361ba885  (768 B)
     Bob keeps      shared secret : db6f4d938e85641914baa0a443cd0a6a0aaa3b1912cc063c0ac3598b613d74c1  (32 B)
  3. Alice derives  shared secret : db6f4d938e85641914baa0a443cd0a6a0aaa3b1912cc063c0ac3598b613d74c1  (32 B)
  4. HKDF ->        AES-256 key   : 98454eb3d9d1e3cbe153358821b56286b0891ef5f29aa62f22b9ad85c8552ba0  (32 B)
  ✔ ML-KEM-512: both sides derive the same secret
  ✔ ML-KEM-512: a different private key gets a different (useless) secret

  [ML-KEM-768]
  1. Alice -> Bob   public key    : 643c1c476804eb91c3112922d8280933cb5298d932201749…140302e6608d6035  (1,184 B)
  2. Bob -> Alice   ciphertext    : f7479f4bd4f1d0f32b8fc43bd0f97eb583cd1081097a0826…c77bec2e23e9708d  (1,088 B)
     Bob keeps      shared secret : e8431fb8343c62d0e0080ac903f6e23a526dd400d877d7285826f79c7a942589  (32 B)
  3. Alice derives  shared secret : e8431fb8343c62d0e0080ac903f6e23a526dd400d877d7285826f79c7a942589  (32 B)
  4. HKDF ->        AES-256 key   : 60be1f67f807b67f42596be70d9abd4db08f03e0d9ae6385dbaa08c75dadc715  (32 B)
  ✔ ML-KEM-768: both sides derive the same secret
  ✔ ML-KEM-768: a different private key gets a different (useless) secret

  [ML-KEM-1024]
  1. Alice -> Bob   public key    : ec5c1838a315efa367c3acc1188318dc99bb31cb08460374…e16fe3ddf837b50c  (1,568 B)
  2. Bob -> Alice   ciphertext    : e6da56cdfa9e226572424733050c7c4a25957d8891109514…2656906353c84dab  (1,568 B)
     Bob keeps      shared secret : 9088d36957880eff5a896bdf76accc8d7c6087d1bfd2c11023b6ff9909a35dfc  (32 B)
  3. Alice derives  shared secret : 9088d36957880eff5a896bdf76accc8d7c6087d1bfd2c11023b6ff9909a35dfc  (32 B)
  4. HKDF ->        AES-256 key   : b33540cb44cfb02f24e17942d9dcfc87ce69f2be9edde00ae296d6795c454cfb  (32 B)
  ✔ ML-KEM-1024: both sides derive the same secret
  ✔ ML-KEM-1024: a different private key gets a different (useless) secret

  [Hybrid-X25519+ML-KEM-768]
  1. Alice -> Bob   public key    : f9421e8a651286963427c12c6db3323de81a488b9d6256c9…efad1bc255952d66  (1,216 B)
  2. Bob -> Alice   ciphertext    : a5d5f44308e0775586f11b6741f4b5683531333f3c784725…d3fd6daeb0416341  (1,120 B)
     Bob keeps      shared secret : aa19800befd42adf0f43a41819d403a8a5b68224631d67ce2d3caf9142876c8a  (32 B)
  3. Alice derives  shared secret : aa19800befd42adf0f43a41819d403a8a5b68224631d67ce2d3caf9142876c8a  (32 B)
  4. HKDF ->        AES-256 key   : 5320e964bba040dd2aecfcc17efce4f17e73dcf553efdc9b37362cd239fee980  (32 B)
  ✔ Hybrid-X25519+ML-KEM-768: both sides derive the same secret
  ✔ Hybrid-X25519+ML-KEM-768: a different private key gets a different (useless) secret

  Note: only the public key and the ciphertext travel over the network. An eavesdropper who records
  them can't compute the shared secret — unless the algorithm is broken (X25519 by a future quantum
  computer). ML-KEM decapsulation with the wrong key returns a pseudo-random secret ("implicit
  rejection") instead of an error, so it leaks nothing.

--- Sizes and speed (what changes for your network & CPU) ---
algorithm                | quantum-safe | public key | ciphertext | keygen  | encaps  | decaps 
-------------------------|--------------|------------|------------|---------|---------|--------
DHKEM-X25519             | NO  (Shor)   | 32 B       | 32 B       | 48.1k/s | 19.3k/s | 35.8k/s
ML-KEM-512               | yes (cat. 1) | 800 B      | 768 B      | 48.4k/s | 50.7k/s | 61.7k/s
ML-KEM-768               | yes (cat. 3) | 1,184 B    | 1,088 B    | 32.2k/s | 34.9k/s | 46.5k/s
ML-KEM-1024              | yes (cat. 5) | 1,568 B    | 1,568 B    | 23.4k/s | 24.7k/s | 33.6k/s
Hybrid-X25519+ML-KEM-768 | yes (either) | 1,216 B    | 1,120 B    | 16.3k/s | 11.9k/s | 16.6k/s

Takeaways:
  • ML-KEM is FAST (often on par with or faster than X25519). CPU is not the problem.
  • The cost is SIZE: ~1.1 KB each way for ML-KEM-768 vs 32 B for X25519.
    That can push a TLS ClientHello past one TCP packet / MTU — see example 05.
  • Hybrid (X25519 + ML-KEM-768) is what Chrome, Firefox, Cloudflare, AWS, etc. deploy today:
    you keep classical security if ML-KEM ever gets a surprise break, and gain PQ security now.
  • Default choice: ML-KEM-768 (FIPS 203), usually in a hybrid. ML-KEM-1024 for CNSA 2.0 / high assurance.
```

Exit code: `0`

## `npm run ex:sign`

Signatures: real keys and signatures for one webhook payload, plus a tampered copy. Source: [src/examples/02-signatures.ts](src/examples/02-signatures.ts)

```text

==============================================
  02 — Signatures: classical vs post-quantum
==============================================

--- Inputs ---
  message (signed) : {"webhook":"order.paid","orderId":"A-1042","amount":99.9}
  tampered message : {"webhook":"order.paid","orderId":"A-1042","amount":9999}

--- Step-by-step: real inputs and outputs for each algorithm ---

  [RSA-2048 (RS256)]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 7 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 30820122300d06092a864886f70d01010105000382010f00…ee18d70203010001  (294 B)
  sign(message) -> signature  : 60da18e598dec6f9acb1e89bc9ae5c53cfbf9f79042b3325…7808bab2f240b119  (256 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ RSA-2048 (RS256): valid signature verifies, tampered message is rejected

  [ECDSA P-256 (ES256)]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 0460bff4d21d7abf8c4eac183b4bb6149170869c0d76bd3e…7768e17d7ade72d5  (65 B)
  sign(message) -> signature  : 3044022007af347f76ba6d1dd83b6e61ab20280d84934496…5acae52e09d5f3a0  (70 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ECDSA P-256 (ES256): valid signature verifies, tampered message is rejected

  [Ed25519 (EdDSA)]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 1 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 6ea1280a437d8c44ea6bbb7b2c16b6db304cf2eeb437cb5ea126897374e887c9  (32 B)
  sign(message) -> signature  : f3b6af7c86af5f2caf29aba67da28e70e0bd31d110ebb1c7…6fe02a19297faa07  (64 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ Ed25519 (EdDSA): valid signature verifies, tampered message is rejected

  [ML-DSA-44]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 28 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 9bcca138ff366df53a3f147fdccf3420acfc10e6d1d6985a…bd78b202244b1405  (1,312 B)
  sign(message) -> signature  : 81d5c71cef9e4b61f2be1c76d28da73ee9de1ba4666c433e…0000000012273b46  (2,420 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-44: valid signature verifies, tampered message is rejected

  [ML-DSA-65]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 42 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 76a0bb93d8be8ccb06a08c8e37305b7628afd91a7ba9ef87…762a7d5936464b30  (1,952 B)
  sign(message) -> signature  : 1bc1c01d2f4558d2f3fbe1973066441b1645c215396a406b…0000070c12181f24  (3,309 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-65: valid signature verifies, tampered message is rejected

  [ML-DSA-87]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 55 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 9eccf17b33dbf64fe4ae5b365dc1dde14b7525c5492183d2…4be168d88f33f524  (2,592 B)
  sign(message) -> signature  : d9a31af312cbac0c6255fd47752f01c2add71e65b2a9ec25…0f151d252c343a44  (4,627 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-87: valid signature verifies, tampered message is rejected

  [SLH-DSA-SHA2-128f]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : d16c7cad71364c29f4b23c4d566a5473fb661a45c3d1a974d9a83c5e23183b37  (32 B)
  sign(message) -> signature  : e2ba5977f62fd73144012040efa14e75f6b3290d5e919cca…7bfe6e4612f57b37  (17,088 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ SLH-DSA-SHA2-128f: valid signature verifies, tampered message is rejected

  [SLH-DSA-SHA2-128s]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 5956e97e01bc65331632ba7926d7af46be2d32330c89f285e67a00331d42be08  (32 B)
  sign(message) -> signature  : 421271bc7ad7cf60178a0ca2616a454e33e77864d9d8100e…0a7bd71e01d0cbe8  (7,856 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ SLH-DSA-SHA2-128s: valid signature verifies, tampered message is rejected

--- Sizes and speed (signing a ~60 byte webhook payload) ---
algorithm           | quantum-safe | public key | signature | sign    | verify 
--------------------|--------------|------------|-----------|---------|--------
RSA-2048 (RS256)    | NO           | 294 B      | 256 B     | 2.3k/s  | 63.3k/s
ECDSA P-256 (ES256) | NO           | 65 B       | 71 B      | 50.8k/s | 21.1k/s
Ed25519 (EdDSA)     | NO           | 32 B       | 64 B      | 53.4k/s | 18.0k/s
ML-DSA-44           | yes (cat. 2) | 1,312 B    | 2,420 B   | 3.1k/s  | 14.4k/s
ML-DSA-65           | yes (cat. 3) | 1,952 B    | 3,309 B   | 1.7k/s  | 9.5k/s 
ML-DSA-87           | yes (cat. 5) | 2,592 B    | 4,627 B   | 1.6k/s  | 6.1k/s 
SLH-DSA-SHA2-128f   | yes (cat. 1) | 32 B       | 17,088 B  | 108.4/s | 1.8k/s 
SLH-DSA-SHA2-128s   | yes (cat. 1) | 32 B       | 7,856 B   | 5.0/s   | 5.0k/s 

Takeaways:
  • ML-DSA speed is in RSA-2048 territory: signing is slower than ECDSA/Ed25519 (~thousands/s
    per core in OpenSSL 3.5), verification is fast. Fine for tokens/webhooks; budget for it on hot paths.
  • ML-DSA-65 signatures are ~3.3 KB (vs 64 B for Ed25519): ~50x bigger. Public keys ~1.9 KB.
    This matters for JWTs in headers/cookies, certificate chains, and per-message signing.
  • SLH-DSA: tiny keys (32 B) but 8–17 KB signatures and slow signing (esp. "s" variants).
    Use it for firmware / release signing where you sign rarely and want hash-only assumptions.
  • RSA public key shown as DER SPKI (Node has no raw RSA export); raw modulus is 256 B.
```

Exit code: `0`

## `npm run ex:jwt`

JWT: the tokens each algorithm issues, what the API gets back, and an ES256 -> ML-DSA migration. Source: [src/examples/03-jwt.ts](src/examples/03-jwt.ts)

```text

=======================================
  03 — JWT: classical vs post-quantum
=======================================

--- Token size per algorithm (same claims) ---
alg       | quantum-safe    | token length | fits 4 KB cookie?
----------|-----------------|--------------|------------------
HS256     | yes (symmetric) | 299 B        | yes              
ES256     | NO              | 342 B        | yes              
Ed25519   | NO              | 347 B        | yes              
ML-DSA-44 | yes             | 3,493 B      | yes              
ML-DSA-65 | yes             | 4,678 B      | NO (4734 B)      
ML-DSA-87 | yes             | 6,436 B      | NO (6492 B)      

--- Input: the claims every token below carries ---
  {"iss":"https://auth.example.com","sub":"user_8f14e45f","aud":"orders-api","scope":"orders:read orders:write","iat":1796892831,"exp":1796893731}

--- Step-by-step: what each issued token looks like, and what the API gets back ---

  [HS256]
  header (decoded)      : {"alg":"HS256","typ":"JWT","kid":"HS256-2026"}
  header (base64url)    : eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkhTMjU2LTIwMjYifQ
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : m6U5Ub-siTQBKQ6A-10e0IgaIOZqPw_4QQClr24e7Lk
  signature bytes       : 32 B
  full token            : eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkhTMjU2LTIwMjYifQ.eyJpc3M…e0IgaIOZqPw_4QQClr24e7Lk  (299 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

  [ES256]
  header (decoded)      : {"alg":"ES256","typ":"JWT","kid":"ES256-2026"}
  header (base64url)    : eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkVTMjU2LTIwMjYifQ
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : WrG-EPojz4vqHSj73v5JRpABP9T3Gj4gJKQyFkzn…ifBQqp8qLoWA  (86 chars)
  signature bytes       : 64 B
  full token            : eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkVTMjU2LTIwMjYifQ.eyJpc3M…e2TfJX4qV3XJifBQqp8qLoWA  (342 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

  [Ed25519]
  header (decoded)      : {"alg":"Ed25519","typ":"JWT","kid":"Ed25519-2026"}
  header (base64url)    : eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiSldUIiwia2lkIjoiRWQyNTUxOS0yMDI2In0
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : H-0AOZ7gX6_8Vh_jJWuFNN9X4LpYXfqEPIAfZlqf…VaqaSCRDeFAw  (86 chars)
  signature bytes       : 64 B
  full token            : eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiSldUIiwia2lkIjoiRWQyNTUxOS0yMDI2In0.ey…pROp3jnZ_fAGVaqaSCRDeFAw  (347 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

  [ML-DSA-44]
  header (decoded)      : {"alg":"ML-DSA-44","typ":"JWT","kid":"ML-DSA-44-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtNDQtMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : 16UTl33FnIfQUznIymXYS58MqaelGor04DrJaQqp…AAAAAAA0cLkE  (3,227 chars)
  signature bytes       : 2,420 B
  full token            : eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtNDQtMjAyNi…AAAAAAAAAAAAAAAAAAA0cLkE  (3,493 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

  [ML-DSA-65]
  header (decoded)      : {"alg":"ML-DSA-65","typ":"JWT","kid":"ML-DSA-65-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtNjUtMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : sxH5VkOdlStXF9vBc9mQMr_a4QLYFgFRNB2_u-Zb…AAAACBEYISct  (4,412 chars)
  signature bytes       : 3,309 B
  full token            : eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtNjUtMjAyNi…09YAAAAAAAAAAAAACBEYISct  (4,678 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

  [ML-DSA-87]
  header (decoded)      : {"alg":"ML-DSA-87","typ":"JWT","kid":"ML-DSA-87-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtODctMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTM3MzF9  (192 chars)
  signature (base64url) : uaK8YIw6LCvlTI_Oe2W6lZIjYXctEpSIBAVUhsKL…ADCg4VHiUrNQ  (6,170 chars)
  signature bytes       : 4,627 B
  full token            : eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtODctMjAyNi…AAAAAAAAAAAAADCg4VHiUrNQ  (6,436 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796893731

--- Complete ES256 token (classical, for reference) ---
  eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IkVTMjU2LTIwMjYifQ.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzhmMTRlNDVmIiwiYXVkIjoib3JkZXJzLWFwaSIsInNjb3BlIjoib3JkZXJzOnJlYWQgb3JkZXJzOndyaXRlIiwiaWF0IjoxNzk2ODkyODMxLCJleHAiOjE3OTY4OTM3MzF9.WrG-EPojz4vqHSj73v5JRpABP9T3Gj4gJKQyFkznW5k45F5gNhZToB9nbZtHRIe2TfJX4qV3XJifBQqp8qLoWA

--- Complete ML-DSA-44 token (post-quantum) — paste into jwt.io to see header/payload ---
  eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QiLCJraWQiOiJNTC1EU0EtNDQtMjAyNiJ9.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzhmMTRlNDVmIiwiYXVkIjoib3JkZXJzLWFwaSIsInNjb3BlIjoib3JkZXJzOnJlYWQgb3JkZXJzOndyaXRlIiwiaWF0IjoxNzk2ODkyODMxLCJleHAiOjE3OTY4OTM3MzF9.16UTl33FnIfQUznIymXYS58MqaelGor04DrJaQqp-p47CVCq7b-ELB4A-v0wEikeMMYkiqq-58UNq36wdYQKDYkcnAdFArGXZG7uEkwA5Q9zClR6PoIivhSN0NvsC2TJrcnQZ5d_9PHAFo1w8icqR3lXGUXUbem4kIUBRyoA4ldN83cg6SzgF3L9VT492uzRG9w2sb879EosG5eST5S3q8MN21ZwZKbZnyhBuGvG8zYltno1IcBbpoCA0eVZWroLewfVxr-xXV1GTLt9kpyBy74u95o4xlMQWzw0ooMJp2tIeerX01N98mGqIvQzcy-OD2htzEX5oHhLxvWDxhexDIo4icC8LRO3rl1oGCcbYX6nR_4hmxiEVymTii6L2ftWAJD0Avr4eZW9jJf5B0UK0WHnr2oj04FMPKUBIrbTNkd7RbVjU6sjLIJbtj4ybtj_SE9XaBmGj-Y9IbJ0f_v4Iq-ODpnKJZeuXUkYdE1w56ZV3FAMeJWSPHYk2mF4Et8zXzFKbCAud9XUSSx1BiOMc3pxSz3FxOJCX5xpir2EvKSVQXDCWqRxMarauN7UhXSCtNrFJAmjvK4ScouYT9wXZe3zfO_LSTqcaRfeg6YtAIOdnf2LLW2qHMuDso6SNTAbJFL9qA6s_NkgtDF7PFzIKgX7g4-Nm219S4RzhAork_2HhYAFR-sbm_0Iw6_yKUnBicW4I204zhsQ_eSopM1scTHiZR54wevr6gzkrmJqD_yL9I165UtldP93fxwIaQJkYZA5xW8gQrbCzByZCSLSyLL8sYGPNbkYJgpnp8FJy9Uj3JN9AJ9CDWn_obbokfR3fVuyQM-k6zbrMrUqJej3ImST26ANzSpcOXBsngzs87tM2RRAuCqPArddSQoTu08y5itqgpQhZOYzBHy3UDR4w2goC7GlETCewyif1YdHGwdNmD1ypu0VAAen1iGXBlmAy7z3kfQcQG7psV8TltDzF_OD4Eh0Wop8MZzhiuZmfzl_nNGiMzn6Do2ZxVWDGoqmW4Izy8R_lt3gJJcGIidVLaCuD0xvsWru5zSl_OrmqAH2sFN-BUXuD6SUU1qPSMgnNjhif8TpXpsKRVbXGOEwfSRd11k_sDNQYMLQnt4BqYRRmXjOMNMBNKo2Qx_WbdsF_-gxShXkSccdVmG0LskIjgKvkTM1dvoEIuqvjO6Z5EuzEHXHNyKxHkm3PcByWFbbleOSces2sCQXkPKn2bfMRTcnYZHAm3p6Ko_TdQ2NOStUr7Ou2ThXgZlGHumR6gPj_Y1IwRupoi_cdjX-6sLUP22i37QQ4gagn0rFhgMZVrdl7X-fZ2vwtQDCHQ8zfScKHIuPUpaAt0Ze1dCXPhvO1qyusUhLZmjL-zS-91j62yCC11YoBJhpdRyr0TMQNPXhmuKqdsN5AXXpS7Q0Myap4AG9oe_GQt_SH4gjJIFTkkQ5TAVD39x4W35DsYz15D6qwfntGSAoj9A6IRxZel2fHTO4XaKiDqTvVHAODbF9oHjD-nsyH7eyZ-vppos7lfCfqhR6qaLKPftk9lwQ2-IHCyWJhs-_RP9DGN-F5SYeFmOwPspr73-3nzHDkuNXcgG7kgGFegTUn6WDsHE_RfUmfoKD4SXgSsUSyLCKdvSrK5170yDzXhpxuK3Au_Gi10sWtkOM99JVa0kui5Y-x7OwPYfhpfBPg9iDWd8BBRRWafosv_fYohHcbtQU9ly8GjHIpXTn_vFHl7W30yfPV3elbdSZKfZPNO97EosxfpBWGqTS_-a26_5OoWJSWt9I6Su6_OhEmq7g96LLDAZtanuNnOdtNopb4Jbhz9BhyTrMysbsbIvkLQIP4HnhJFDrafx2i4FenPQkWOqdTQDGrWcO44UUFFacOGvyhg__N7mJFmv4aNX-toUrA7XppQTkVm1v57zOw02wwK97TK6QtT5IMp4c3gxql9xTtclBg0z8XH9zKgBCfNgxvimWTVRwEMdfQxzjo-yMc1bCvhJ0Gm5LKUjlHKLb14sGi_Sg-o5CdFbndPybQCEZe8pUpmBZoE0lcV7P4mIwO7ayt1hjN4RmrsH__ZkdxLh3nkqcsZP61_Jb5aFgT18Pth273fh6VAsuyyKBsGB11TwFF2jKoVlpA3reVaokcVATtpSJSC_6A3XTroOpv9OZzIuaEUrkIvcnb8bLBXnURG_ltJzvhNFunBJtemncWisUMXoT61XgPisqXH1nTR1w00tlx3PHEgO8-6B8wzJUWfzPOwPP1H4W30PHjBLkq6yc7vEZyMgqRuzc2x_XOI7ByluTzcemGCzQOdToIVxWZvOy63FDOOQLbbGd1Ynf9Rj-LMTMv8YcjuKQQfvGhARMIvjyZVeTbNpPY8Cs5RG6v9fJgqCwGN8d8Trqvtp5cXfXE446Mp-intuXUCgNypX06S3pb6uArkke7ItSuLxBMVyuSApZU8tJJnPy6WMJA6eKFD-K-aaeroCo64srlfWMfMrHwHZgi6wxsEWC4DP-ILY3I3TgqsqkjimwB2wF6KgStUcI7j0isjP2A7y83cUVO09xU98tdoijfxSMXGHCRfEJi_M5p-6Csa3lu2P1uQUAklkXHlC2RQl_bZjb1j7yP1ztbZpWHOFyAzABnXCZWMoALoVDVsyTbSKpeeR7w0bC9e1wkOB45o4gzr7BspwUVeFP3LUvseI_7T1bB-j00EflWf4FF8125K8smGsRS3JjdpO_Kr64B3iZuxIedHl1mwYZOG2guFy1zjkbxBCQ5hE7BsLakv0nEJ_Y-LyoBS6f6rFzmjcH1O9VIPfadYgi1rbr0wehsJpq9ebDTNJ1L_Jw2wpjvCGTVcEn5dLRlHlqQ_0kb__BA1GFF6unjqL2zBR8wB__DVTOdgB0-0IKOOUj7K9zDTYuHWXSSdGhQloeBU35soWq_g0jUqtLeb5yMrEZ24SAmiWv335mr6iXjRaDdkmsTFnmIum7F5Pn6az8OqtKve2pe4YIkFg0vvP5wcDKAu3kvo9N9Cr2iA5cZcL5cWwnQiU4Z4MPv9NZdgNRY7zBCbHwzBPU0vP-05XI-xaIy7VNm9gt4aLjr0--2cfD0vCz1fGrdnN6Z72oQdLyaDIXTe6SpSYPHFBkiJKprbO0vOz3HUtmdnuMl6Wnrbjn7O_8Ax0jND1KT3KNj5GytcbP5-77EjdKaX6BjpGVnJ60vNfZ2uLm8QAAAAAAAAAAAAAAAAAAAA0cLkE

--- JWKS entry for an ML-DSA key (draft-ietf-cose-dilithium: kty "AKP") ---
  {"kty":"AKP","alg":"ML-DSA-65","pub":"6TX_jgNPWw7FvscGhfjUnZ8-…(2603 chars)","kid":"ML-DSA-65-2026","use":"sig"}
  (vs ES256 JWK "x"+"y" ≈ 86 chars total)

--- Zero-downtime migration: ES256 -> ML-DSA-65 ---
  Step 1: publish BOTH keys in JWKS; APIs trust both. Issuer still signs ES256.
  ✔ API accepts existing ES256 tokens
  ✔ API already accepts ML-DSA-65 tokens
  Step 2: once every API runs the new code, issuer flips to ML-DSA-65.
  Step 3: after max token lifetime (exp) passes, drop the ES256 key from JWKS.
  ✔ old ES256 token rejected after cut-over (unknown kid "ES256-2026")

--- Algorithm pinning (defence against alg-confusion / downgrade) ---
  ✔ token claiming HS256 with the ML-DSA kid is rejected (alg mismatch: key pinned to ML-DSA-65, token says HS256)

Takeaways:
  • ML-DSA-44 is the pragmatic choice for tokens in cookies; ML-DSA-65 tokens (~4.6 KB) no longer
    fit a single 4 KB cookie — use the Authorization header, or opaque session ids + server lookup.
  • Pin each kid to one alg and keep a registry => adding a PQ alg is configuration, not a rewrite.
  • Short-lived tokens make signature migration easy: there's no "harvest now" risk for signatures,
    so this can follow your key-exchange (TLS) migration, but long-lived roots/keys should go first.
  • For belt-and-braces during the transition, IETF is standardising composite ML-DSA+ECDSA JOSE
    algorithms (draft-ietf-jose-pq-composite-sigs).
```

Exit code: `0`

## `npm run ex:encrypt`

Encrypt-to-recipient: plaintext -> stored envelope -> decrypted plaintext for each KEM. Source: [src/examples/04-hybrid-encryption.ts](src/examples/04-hybrid-encryption.ts)

```text

========================================================================================
  04 — Encrypt-to-recipient: X25519 vs ML-KEM-768 vs Hybrid (KEM + HKDF + AES-256-GCM)
========================================================================================

--- Inputs ---
  plaintext        : {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  AAD (not secret) : record:P-7781

--- DHKEM-X25519 ---
  seal(recipientPublicKey, plaintext, aad) produces:
    recipient public key : 5224eb67e0b6dcc89aa53c58efe2d7ed8341b57afec8641e515c968c0c523e4d  (32 B)
    kem ciphertext       : bc1f8d2923b812d5d533b9f15527255598bf1f5dbcfd0590121897c3daada650  (32 B)
    iv (nonce)           : 3857bfdc44641879fde19368  (12 B)
    AES-GCM ciphertext   : 63dd6606e9a4d0889e262a9cb0f30b916db78aafdf7f56a8…aded7b5a2936c080  (65 B)
    GCM tag              : 08113065f1ef450c524432d55ee4dbe5  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"DHKEM-X25519","kem_ct":"vB-NKSO4EtXVM7nxVSclVZi_H128_QWQEhiXw9qtplA","iv":"OFe_3ERkGHn94ZNo","ct":"Y91mBumk0IieJiqcsPMLkW23iq_ff1aos5rmJRHR3…9Nq1iDIbuFer9nQLre17Wik2wIA","tag":"CBEwZfHvRQxSRDLVXuTb5Q"}  (229 chars)
  open(recipientPrivateKey, envelope, aad) returns:
    {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  ✔ recipient decrypts the record
  ✔ tampered ciphertext is rejected (GCM tag)
  ✔ ciphertext moved to another DB row is rejected (AAD)
  ✔ a different private key cannot decrypt

--- ML-KEM-768 ---
  seal(recipientPublicKey, plaintext, aad) produces:
    recipient public key : c93a84bff4b5c8f9b94e17709ab36aba318f0cf62f97b51d…4bc4cd361c9a4e7e  (1,184 B)
    kem ciphertext       : 64a2a2c4cef447b16bc8ddd20c53e3268fbeb52708a24956…b37dde21378b538f  (1,088 B)
    iv (nonce)           : f69ede5d09cddadd0acb895e  (12 B)
    AES-GCM ciphertext   : 11cfb4cf35463a91e4abcc1e5301de18055741ae376bb9fe…22867140ce88154c  (65 B)
    GCM tag              : 8ddb7b7547ee749af79be5298ac3db1e  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"ML-KEM-768","kem_ct":"ZKKixM70R7FryN3SDFPjJo--tScIoklW-qzdTkTBCqDB1-uXJtMObvF2Hx0J7NaLx_zJ5FAFtnz_Aybglgm39ZjQG3xiG_C62WPONGkXzV55OhT7W83u3J…iTnkj_4rn_U2xwj0IoZxQM6IFUw","tag":"jdt7dUfudJr3m-UpisPbHg"}  (1,635 chars)
  open(recipientPrivateKey, envelope, aad) returns:
    {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  ✔ recipient decrypts the record
  ✔ tampered ciphertext is rejected (GCM tag)
  ✔ ciphertext moved to another DB row is rejected (AAD)
  ✔ a different private key cannot decrypt

--- Hybrid-X25519+ML-KEM-768 ---
  seal(recipientPublicKey, plaintext, aad) produces:
    recipient public key : c048cb7f861e1a0c1f4ff194a15b73088a3076b30d37b11e…ade25e9c82687a05  (1,216 B)
    kem ciphertext       : afee99b7486594d37c2cea3dda365f736d4a50bb9bc48d9f…3bcc0f85af42ef62  (1,120 B)
    iv (nonce)           : dab1dfd79bc8b6cacd6a5ccd  (12 B)
    AES-GCM ciphertext   : b824a6e91e318d1f2ed8261c06b374a757a96841599d3aa9…4feefcfde6e07988  (65 B)
    GCM tag              : 36bd8705c4cd7ea763b9a11a3d0e77c2  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"Hybrid-X25519+ML-KEM-768","kem_ct":"r-6Zt0hllNN8LOo92jZfc21KULubxI2fLa7ySoZT2ctpHHWa9EPLoE3AtMk6N0n9U4a-cJg0puM3-Ej8-mEIuX1-_hM4nFcSV3MNfFo9…Z4mYFgyeFleh_xosT-78_ebgeYg","tag":"Nr2HBcTNfqdjuaEaPQ53wg"}  (1,692 chars)
  open(recipientPrivateKey, envelope, aad) returns:
    {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  ✔ recipient decrypts the record
  ✔ tampered ciphertext is rejected (GCM tag)
  ✔ ciphertext moved to another DB row is rejected (AAD)
  ✔ a different private key cannot decrypt

--- Envelope overhead ---
suite                    | recipient pk | kem ct  | overhead / message | stored JSON | plaintext
-------------------------|--------------|---------|--------------------|-------------|----------
DHKEM-X25519             | 32 B         | 32 B    | 60 B               | 229 B       | 65 B     
ML-KEM-768               | 1,184 B      | 1,088 B | 1,116 B            | 1,635 B     | 65 B     
Hybrid-X25519+ML-KEM-768 | 1,216 B      | 1,120 B | 1,148 B            | 1,692 B     | 65 B     

Takeaways:
  • The symmetric half (HKDF + AES-256-GCM) is unchanged — only the KEM is swapped.
  • PQ overhead is ~1.1 KB per message/envelope. For big files it's noise; for millions of tiny
    DB fields, encrypt a per-table/per-tenant data key once (envelope encryption) instead.
  • In production use HPKE (RFC 9180) with a PQ/hybrid KEM (e.g. X-Wing or ML-KEM-768 suites
    from draft-ietf-hpke-pq) via a maintained library, rather than hand-rolling this.
```

Exit code: `0`

## `npm run ex:tls`

HTTPS: one real request per client, negotiated key exchange and handshake bytes. Source: [src/examples/05-tls.ts](src/examples/05-tls.ts)

```text

=============================================================
  05 — HTTPS: classical vs hybrid post-quantum key exchange
=============================================================
Server on https://localhost:46257  (ecdhCurve: "X25519MLKEM768:X25519:P-256")

--- Step-by-step: one HTTPS request per client ---

  [legacy client (X25519 only)]
  client offers groups : X25519
  negotiated           : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519
  server certificate   : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes      : client sent 352 B, received 767 B
  request (encrypted)  : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response             : HTTP/1.1 200 OK  body={"message":"hello from a PQ-ready server","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

  [PQ client (X25519MLKEM768 only)]
  client offers groups : X25519MLKEM768
  negotiated           : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate   : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes      : client sent 1,528 B, received 1,844 B
  request (encrypted)  : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response             : HTTP/1.1 200 OK  body={"message":"hello from a PQ-ready server","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

  [Node default groups]
  client offers groups : (Node/OpenSSL default list)
  negotiated           : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate   : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes      : client sent 1,586 B, received 1,844 B
  request (encrypted)  : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response             : HTTP/1.1 200 OK  body={"message":"hello from a PQ-ready server","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

--- Summary ---
client                          | negotiated group | quantum-safe kx | handshake bytes -> | handshake bytes <- | request time
--------------------------------|------------------|-----------------|--------------------|--------------------|-------------
legacy client (X25519 only)     | X25519           | NO              | 352 B              | 767 B              | 3.1 ms      
PQ client (X25519MLKEM768 only) | X25519MLKEM768   | yes             | 1,528 B            | 1,844 B            | 3.2 ms      
Node default groups             | X25519MLKEM768   | yes             | 1,586 B            | 1,844 B            | 2.7 ms      

--- Probing a server that does NOT support PQ (simulated) ---
  Client offers X25519MLKEM768:X25519 -> negotiated X25519 (graceful fallback)

Takeaways:
  • Turning on PQ TLS in Node: `ecdhCurve: 'X25519MLKEM768:X25519'` on servers and clients.
    Keep a classical group in the list so old peers still connect (negotiation picks the best common one).
  • Cost: ~1.1 KB more in the ClientHello and ~1 KB more in the ServerHello, ~no CPU difference.
    Some old middleboxes choke on ClientHellos > 1 packet — test your proxies / WAFs / LBs.
  • Most of your TLS likely terminates at a CDN/LB/ingress (Cloudflare, AWS ALB/CloudFront, nginx,
    Envoy). Check THEIR PQ support first; the Node-level setting matters for service-to-service
    TLS, outbound calls (fetch/https to 3rd parties), and self-terminated servers.
  • Check a public endpoint from the CLI (OpenSSL >= 3.5):
      openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null | grep -i 'group'
```

Exit code: `0`

