# Execution log

Complete, unedited output of every example in this repo. Regenerate with `npm run report`.

- **Date:** 2026-12-10 10:16 UTC
- **Node.js:** v24.23.0
- **OpenSSL:** 3.5.9
- **Platform:** Linux 6.6.87.2-microsoft-standard-WSL2, Intel(R) Core(TM) Ultra 7 258V
- **Commit:** 5755d2d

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
  1. Alice -> Bob   public key    : 769e1a125cb8bd95b761264793cce6a68c6fd5ed873ca7b2313bbaa18b4ff10c  (32 B)
  2. Bob -> Alice   ciphertext    : 05e04af294ab85bedd03f47aebb0c6297930e03087d0f552e81e9b111969c72e  (32 B)
     Bob keeps      shared secret : 01b310b339f8184b55e915aab8701367fcd4c2058c394e99578161be49762433  (32 B)
  3. Alice derives  shared secret : 01b310b339f8184b55e915aab8701367fcd4c2058c394e99578161be49762433  (32 B)
  4. HKDF ->        AES-256 key   : d79142fa9a7aad9a7fc7c8d3158e2db213081a483d0689305a247103a663d15c  (32 B)
  ✔ DHKEM-X25519: both sides derive the same secret
  ✔ DHKEM-X25519: a different private key gets a different (useless) secret

  [ML-KEM-512]
  1. Alice -> Bob   public key    : 89d0bc57f83311312e6c936560823bbb66a19fa3a80aa9b4…4f3718a084ec0066  (800 B)
  2. Bob -> Alice   ciphertext    : 9616a138823acb067d76a5559965f10ff3b40a7d92cc6e54…01448d1e566e428f  (768 B)
     Bob keeps      shared secret : 3a441be3c760d03a04b107f52a5e5ce0bd54837938aa825207cd99d6fe65d577  (32 B)
  3. Alice derives  shared secret : 3a441be3c760d03a04b107f52a5e5ce0bd54837938aa825207cd99d6fe65d577  (32 B)
  4. HKDF ->        AES-256 key   : a1a625219d50b6f171d39d9a70a313583a01c79e9397905277ca9d87369d0c9f  (32 B)
  ✔ ML-KEM-512: both sides derive the same secret
  ✔ ML-KEM-512: a different private key gets a different (useless) secret

  [ML-KEM-768]
  1. Alice -> Bob   public key    : 9b7a550670ac42065d417622e1486a13a69ab86257f7b704…bb9b9b187162970c  (1,184 B)
  2. Bob -> Alice   ciphertext    : 8bb0d6f4dc2276f871ac987e7939de211e93acf4198e631e…d886ad686ada7605  (1,088 B)
     Bob keeps      shared secret : 400f6c89bf50b8d58a8d9fe3630cbae39a0662c3265105cc012ac2d26ef4a393  (32 B)
  3. Alice derives  shared secret : 400f6c89bf50b8d58a8d9fe3630cbae39a0662c3265105cc012ac2d26ef4a393  (32 B)
  4. HKDF ->        AES-256 key   : d17012f5ffee4f330cda236ba0a6225248ccff10b1d3105790dbc8780d6c7b09  (32 B)
  ✔ ML-KEM-768: both sides derive the same secret
  ✔ ML-KEM-768: a different private key gets a different (useless) secret

  [ML-KEM-1024]
  1. Alice -> Bob   public key    : 14a41ee452ccbf0c0e49478c48f6415f22050ad4c0cc389d…cc41c40810b860b7  (1,568 B)
  2. Bob -> Alice   ciphertext    : a787e4a2a90300e991f0403f46a6f9f903c1ba19523b40d6…0c721c28250532d6  (1,568 B)
     Bob keeps      shared secret : ce27d3bd293e56edcbe2bcecc65f6eddcaca825233a68da3ac89c6fb237ef2a1  (32 B)
  3. Alice derives  shared secret : ce27d3bd293e56edcbe2bcecc65f6eddcaca825233a68da3ac89c6fb237ef2a1  (32 B)
  4. HKDF ->        AES-256 key   : 68db0292db35cc355040d8c66bd1860cc740482efaccf019780eeeaf562566af  (32 B)
  ✔ ML-KEM-1024: both sides derive the same secret
  ✔ ML-KEM-1024: a different private key gets a different (useless) secret

  [Hybrid-X25519+ML-KEM-768]
  1. Alice -> Bob   public key    : aea183c61a00f940bf33a4165aa4813ed0430b543c22aca9…b6df3c4d22d74678  (1,216 B)
  2. Bob -> Alice   ciphertext    : 84d820ab3371106c931fde66e3e3e591d0316d406034b479…fa0ca9f8880d8678  (1,120 B)
     Bob keeps      shared secret : c38b696a42ba8abb4a33cf59c03baa6037094854e5803b1482809f0ee36530d9  (32 B)
  3. Alice derives  shared secret : c38b696a42ba8abb4a33cf59c03baa6037094854e5803b1482809f0ee36530d9  (32 B)
  4. HKDF ->        AES-256 key   : f38469862309116e572df7360395b2de303dcfe9065ed1fa216eaf0b7b151c4b  (32 B)
  ✔ Hybrid-X25519+ML-KEM-768: both sides derive the same secret
  ✔ Hybrid-X25519+ML-KEM-768: a different private key gets a different (useless) secret

  Note: only the public key and the ciphertext travel over the network. An eavesdropper who records
  them can't compute the shared secret — unless the algorithm is broken (X25519 by a future quantum
  computer). ML-KEM decapsulation with the wrong key or a tampered ciphertext returns a
  pseudo-random secret instead of an error ("implicit rejection", FIPS 203 Alg. 18): there is no
  error oracle to probe, which is part of how ML-KEM achieves IND-CCA security. (It is not a
  guarantee against timing or other side channels — that depends on the implementation.)

--- Sizes and speed (what changes for your network & CPU) ---
  Timed per call: encaps = parse the raw public key + encapsulate (realistic for TLS, where the
  peer's key is new every connection); decaps = decapsulate with an already-loaded private key.
  One run, single core, OpenSSL 3.5.9: compare orders of magnitude, not exact numbers.

algorithm                | quantum-safe | public key | ciphertext | keygen  | encaps  | decaps 
-------------------------|--------------|------------|------------|---------|---------|--------
DHKEM-X25519             | NO  (Shor)   | 32 B       | 32 B       | 42.6k/s | 15.5k/s | 24.8k/s
ML-KEM-512               | yes (cat. 1) | 800 B      | 768 B      | 35.4k/s | 37.9k/s | 43.2k/s
ML-KEM-768               | yes (cat. 3) | 1,184 B    | 1,088 B    | 23.1k/s | 27.7k/s | 26.9k/s
ML-KEM-1024              | yes (cat. 5) | 1,568 B    | 1,568 B    | 15.6k/s | 16.1k/s | 25.8k/s
Hybrid-X25519+ML-KEM-768 | yes (either) | 1,216 B    | 1,120 B    | 14.0k/s | 8.0k/s  | 12.6k/s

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
  public key (raw or DER)     : 30820122300d06092a864886f70d01010105000382010f00…7c391d0203010001  (294 B)
  sign(message) -> signature  : 2808e6978c6596f992f9a60b64c97482499ef062c75e5807…094d12bf35e2f57b  (256 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ RSA-2048 (RS256): valid signature verifies, tampered message is rejected

  [ECDSA P-256 (ES256)]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 043dc590cdc943d7905cecbbaf61b8b74f6a68a8d06e91a2…34fdf8cfc77df6c5  (65 B)
  sign(message) -> signature  : 3045022100c6f352083da9470e348349dabe7733a835a2c6…63196eb69b075556  (71 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ECDSA P-256 (ES256): valid signature verifies, tampered message is rejected

  [Ed25519 (EdDSA)]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 1 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : b53329d1bb021161f2cc2dceb3ab80cbc053ff6cba741662c738d0137bca28c4  (32 B)
  sign(message) -> signature  : 7c35b1fecc90aa281a663c1833ac03e6fef8b2a799049611…625cf25211fb330f  (64 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ Ed25519 (EdDSA): valid signature verifies, tampered message is rejected

  [ML-DSA-44]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 28 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : 649a0dbcc38ac49e22c87b0d265e0ad77d1a7e2c19754c1b…57dbdaecfc8f8a72  (1,312 B)
  sign(message) -> signature  : 083eca8880cdc3445cad6d8fadc3f465610c899dd294d4a6…000000000d1e2f44  (2,420 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-44: valid signature verifies, tampered message is rejected

  [ML-DSA-65]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 42 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : d99414d93b9034f9047b4de5b5c9424303fe0d823dd45be7…d18a782f5544974e  (1,952 B)
  sign(message) -> signature  : e948fc6809adddd4f9d2993c3f37644cab6ab84f0cbe2fe4…0000070c15181e27  (3,309 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-65: valid signature verifies, tampered message is rejected

  [ML-DSA-87]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 55 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : e75993ed935759166f89856a598cf392454fad788acad88f…06b68a27d5df2a59  (2,592 B)
  sign(message) -> signature  : 3362344891d7567d37ddfb7ccfbd31ca326d0f33668c9632…070d141a21293035  (4,627 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ ML-DSA-87: valid signature verifies, tampered message is rejected

  [SLH-DSA-SHA2-128f]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : d3408c49dc6969a139bb3e001b0400b70c203f22b2a7768dcb758d6150a545e1  (32 B)
  sign(message) -> signature  : 41a279602faccf0bd0aa84ac606e449acc9782e07aa574fb…42d407e057a8b124  (17,088 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ SLH-DSA-SHA2-128f: valid signature verifies, tampered message is rejected

  [SLH-DSA-SHA2-128s]
  public key (PEM)            : -----BEGIN PUBLIC KEY----- … 2 base64 line(s) … -----END PUBLIC KEY-----
  public key (raw or DER)     : bf370aa55edee40c86b85c44fc08faa37ba6a5b164eb7259a84f23fc78332e8f  (32 B)
  sign(message) -> signature  : 64ca121b3b3994d2bb9acf6ff966c81b4fdde068d5f06f93…c98762878b40d88f  (7,856 B)
  verify(message, signature)  : true
  verify(tampered, signature) : false
  ✔ SLH-DSA-SHA2-128s: valid signature verifies, tampered message is rejected

--- Sizes and speed (signing a ~60 byte webhook payload) ---
algorithm           | quantum-safe | public key | signature | sign    | verify 
--------------------|--------------|------------|-----------|---------|--------
RSA-2048 (RS256)    | NO           | 294 B      | 256 B     | 1.5k/s  | 41.4k/s
ECDSA P-256 (ES256) | NO           | 65 B       | 72 B      | 27.2k/s | 13.5k/s
Ed25519 (EdDSA)     | NO           | 32 B       | 64 B      | 36.8k/s | 13.2k/s
ML-DSA-44           | yes (cat. 2) | 1,312 B    | 2,420 B   | 2.1k/s  | 11.2k/s
ML-DSA-65           | yes (cat. 3) | 1,952 B    | 3,309 B   | 1.2k/s  | 7.6k/s 
ML-DSA-87           | yes (cat. 5) | 2,592 B    | 4,627 B   | 1.2k/s  | 4.2k/s 
SLH-DSA-SHA2-128f   | yes (cat. 1) | 32 B       | 17,088 B  | 92.2/s  | 1.6k/s 
SLH-DSA-SHA2-128s   | yes (cat. 1) | 32 B       | 7,856 B   | 4.5/s   | 4.5k/s 

Takeaways:
  • Speed depends heavily on the implementation. In OpenSSL 3.5 (this table), ML-DSA signing is in
    RSA-2048 territory and well behind Ed25519. Optimised implementations do much better: Cloudflare
    measured ML-DSA-44 signing ~5x slower than Ed25519 (RSA-2048: ~70x) and verifying ~2x FASTER
    than Ed25519 (blog.cloudflare.com/pq-2024). Either way it's fine for tokens/webhooks.
  • ML-DSA-65 signatures are ~3.3 KB (vs 64 B for Ed25519): ~50x bigger. Public keys ~1.9 KB.
    This matters for JWTs in headers/cookies, certificate chains, and per-message signing.
  • SLH-DSA: tiny keys (32 B) but 7.9–17 KB signatures at the 128-bit level (up to ~50 KB for the
    256-bit sets) and slow signing (esp. "s" variants).
    Use it for firmware / release signing where you sign rarely and want hash-only assumptions.
  • Size notes: the RSA public key is shown as DER SPKI (294 B; Node has no raw RSA export, the
    modulus itself is 256 B). The ECDSA signature is DER-encoded (~70–72 B, varies); JWS/JWT ES256
    uses the fixed 64-byte r||s form instead.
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
HS256     | yes (symmetric) | 303 B        | yes              
ES256     | NO              | 346 B        | yes              
Ed25519   | NO              | 351 B        | yes              
ML-DSA-44 | yes             | 3,497 B      | yes              
ML-DSA-65 | yes             | 4,682 B      | NO (4738 B)      
ML-DSA-87 | yes             | 6,440 B      | NO (6496 B)      

--- Input: the claims every token below carries ---
  {"iss":"https://auth.example.com","sub":"user_8f14e45f","aud":"orders-api","scope":"orders:read orders:write","iat":1796897774,"exp":1796898674}

--- Step-by-step: what each issued token looks like, and what the API gets back ---

  [HS256]
  header (decoded)      : {"alg":"HS256","typ":"at+jwt","kid":"HS256-2026"}
  header (base64url)    : eyJhbGciOiJIUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6IkhTMjU2LTIwMjYifQ
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : ewAyR4o-k0Nd_z6sx9oM49oAQPmM7mO-wB1bhuuteBo
  signature bytes       : 32 B
  full token            : eyJhbGciOiJIUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6IkhTMjU2LTIwMjYifQ.eyJ…M49oAQPmM7mO-wB1bhuuteBo  (303 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

  [ES256]
  header (decoded)      : {"alg":"ES256","typ":"at+jwt","kid":"ES256-2026"}
  header (base64url)    : eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6IkVTMjU2LTIwMjYifQ
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : 5MuKeL2CqkadY-zvc0dAe39rfBgttp7tUjU6ZOB0…0uDTTQHepEsQ  (86 chars)
  signature bytes       : 64 B
  full token            : eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6IkVTMjU2LTIwMjYifQ.eyJ…FwoRpZA7upHm0uDTTQHepEsQ  (346 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

  [Ed25519]
  header (decoded)      : {"alg":"Ed25519","typ":"at+jwt","kid":"Ed25519-2026"}
  header (base64url)    : eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiYXQrand0Iiwia2lkIjoiRWQyNTUxOS0yMDI2In0
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : 6ar1hiDTIts7RwbwuwIEvw06_Nt5gNII6xhVl29D…yLjPyEbpgxCg  (86 chars)
  signature bytes       : 64 B
  full token            : eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiYXQrand0Iiwia2lkIjoiRWQyNTUxOS0yMDI2In…IDYEfb6JoWeDyLjPyEbpgxCg  (351 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

  [ML-DSA-44]
  header (decoded)      : {"alg":"ML-DSA-44","typ":"at+jwt","kid":"ML-DSA-44-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtNDQtMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : RvkkdGJcj1Ubk3CiX3ACWqwlc7QtknLflr4gJFdx…AAAAAAA4aLDo  (3,227 chars)
  signature bytes       : 2,420 B
  full token            : eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtNDQtMj…AAAAAAAAAAAAAAAAAAA4aLDo  (3,497 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

  [ML-DSA-65]
  header (decoded)      : {"alg":"ML-DSA-65","typ":"at+jwt","kid":"ML-DSA-65-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtNjUtMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : h_VW4-MiWlkyY04ZWz8m48e-t9yOq5cdODSCB9sb…AAAACQ4UGCMo  (4,412 chars)
  signature bytes       : 3,309 B
  full token            : eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtNjUtMj…AAAAAAAAAAAAAAAACQ4UGCMo  (4,682 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

  [ML-DSA-87]
  header (decoded)      : {"alg":"ML-DSA-87","typ":"at+jwt","kid":"ML-DSA-87-2026"}
  header (base64url)    : eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtODctMjAyNiJ9
  payload (base64url)   : eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5j…OTY4OTg2NzR9  (192 chars)
  signature (base64url) : RZalIQ4S-3RKvPFS0QqTWWhctLGujtxS0HxoWgfY…AJEhceKzU-SA  (6,170 chars)
  signature bytes       : 4,627 B
  full token            : eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtODctMj…OansrR4PcAAAAJEhceKzU-SA  (6,440 chars)
  verifyJwt() -> claims : sub=user_8f14e45f, scope="orders:read orders:write", exp=1796898674

--- Complete ES256 token (classical, for reference) ---
  eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6IkVTMjU2LTIwMjYifQ.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzhmMTRlNDVmIiwiYXVkIjoib3JkZXJzLWFwaSIsInNjb3BlIjoib3JkZXJzOnJlYWQgb3JkZXJzOndyaXRlIiwiaWF0IjoxNzk2ODk3Nzc0LCJleHAiOjE3OTY4OTg2NzR9.5MuKeL2CqkadY-zvc0dAe39rfBgttp7tUjU6ZOB05Tnudk4qVfFioSLT7DYVcYFwoRpZA7upHm0uDTTQHepEsQ

--- Complete ML-DSA-44 token (post-quantum) — paste into jwt.io to see header/payload ---
  eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJhdCtqd3QiLCJraWQiOiJNTC1EU0EtNDQtMjAyNiJ9.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzhmMTRlNDVmIiwiYXVkIjoib3JkZXJzLWFwaSIsInNjb3BlIjoib3JkZXJzOnJlYWQgb3JkZXJzOndyaXRlIiwiaWF0IjoxNzk2ODk3Nzc0LCJleHAiOjE3OTY4OTg2NzR9.RvkkdGJcj1Ubk3CiX3ACWqwlc7QtknLflr4gJFdx90c2DFhh8T2HhiPzIImBAjbNBqPkK5kTnMnZs8K44E9bZstb1p94q0Wpw6qWvHIFyU9gLYW8LhioO-vix0Dx1diDGBf9j62_VfTlqq4j4FUdyrufrCVlOZrXtQgCSuI9l7Fociy5tBe7ZHIU96MCjK-0HZYKRQ6oLhzQor4im2Ef4bWHgatpU2hYTSjfulIW4HS7CCnDdxA5K91vM3kqdusSa8RKvHo2jhNowU1V2N5tjkcGDJeaOdlCTXKMnylZtJAqFMLbGovflkmlTL_CAd6MSF7ea21JO8lIOS117uVOollaqnIlMpWpWvrdKU-fX-edGuFZJwCZdkNZyjqaRAncOUlTvZnfp9ITmfI1tkuXjvYDKgXRywMHZdwOm6Cqf4WWnaepED9P6EwlQSibSCq73tVn87bG8oR3glcAuNViIlDnCuRsz0TlrJlEF3l6l1EXjgYQ6uUmnPfot0YjW2LJgbDMqntBFYcpAeorDt9UXylYbwCHvY-OT3vqBCHOqLWmFMqU_KWZEbXMB-cVKhZTrP1I1dpx_a7GOcmDi36SONBTMd_xY0C6lBPT-wRjO7p9G-zui0lpA8zK2khzIVESaBu9UmtjpGzJcanDNaLVETYjlBaUorGMVb5IFKukPm04qBoyfuEtrqbOACnx_WxhEYrIycFBAmM4YQo3gtO7RxO65YPqCxVEbX9Tsljd71KyVciYMSFwxiAncQaB9uJeuj-lKZauGL_se7zwHQqRWY2LeeHWt8U07t-TQ8m6H--3-fMTjw-a7wuYCPEteCm39fbYA7e7gnA17vDgb1lI6z_JU0eh0y9s3MPYgmg8aaND5AI5K0EK6qOgir5GTnNxHTtBKpa_XICPnrqVVb9dQdgcKAZtG8RLB8gNVTw8byDDXfxne2GXRpzsHDiAmWWwcYIjLd_VIVkrVKcXH6dPGYr6-CPNhAXEnHx1GS52Waek2G1lTUG1MnkYnMujv6xaYyAYqRCbEtOj82ddFQQitUYYcZeBLdUY0ZIiV1BCwzQ4BNJIy8t9gUi6uzD2OONqBTVsJLxu1xRIMeyczdJBjhp9TNhPXEdaB_Nkq-ckeBkYWlJgl253M9KuIoA0bcN6CuiMWBpPaLqYL8P3uFnxBPxlCE8zDL6oPBT_oN-YoaJH8Q-tZHH8NSl4PMoyOwPuk9Zgdx1GIBIUd84kLdqMqtRlbLeknDJ63tpc2URSVZVFBrNOZW84lbhcAeCQJBqd_T8n5vnI_Q9KnX2yEaS9w9JpmAc_VJAwdp5O0OPs_fLI4DMrb61_TBhBbvbpvFC7X241o0j8SU7lAc-tDdps2TPkgjZS1ry5thaUw3yww2_Chi0LJcUzPQUqEIx6Km3__1-0aQyaaoxpBaIy1qrxYHPsOE7l2Lpu66IxYbIbT5G1gHVVGMkHJVUfIWsbqzc8Mm124wdvpUJsXUanaVMegQKLt2vGwLoGGBpnBirrf9yuOJEGKo4zWi618VXR6kVObNYcgpkz4u7mf_YlXWTdXqtSjFWIvHw7VeWNSooaLCkczE_jGEudmxLexPBq4Ms9iZzhaE5bFMct2gjMGr2zMKiICcTQFYyGRP9JkcZbNu2a53IIn-NFjKKssO9acxvPAM1Bq19UhJarsd0qdWxyOEyIru4xumz4R21ftd9ZgBQX_2ZA-49RuPHTa3Tv9TwTrTN9M71vDiPmuT5DtFsdIg41Qgn3oQT8pPwgQiFBAnY43PZ7a-uMpmYq5RwiKK1cqbC5LeioDGSXEhK0p_p2YmWMm2_jjQtmEEkxwyKlWM6erHasQKiTYEU6jsy4O1zNm78vBrqyjby9pqVDIYif0undHFI0UCKc38iIq_PkFOwoFESu1ICVHvkzLJjXrDMMtZbPzibhq2sMOwGcc0HqOuac5gaYpcePe0WjPEpR095_ZE60Rq9vy7n5kCC9KCHXx9QMIKs9nGUWP4d_BUjv_knsg6Lb1rVT9mHDKbJ23KoeZflK1YGCy1TQebi67l8vIYvJjaZ6yGYwmU61pAqFv47tWqrGuwX0z5pxVwbgjETUpZaDFYVYpqQUS5dFsMA27K1kILab4opbr3xtMtAlNE0YojsvgXJpTDgZtyb7FhjgP1OvWuC_krFLQoO3zZomcgBMcY_OYQWKG-ttselVxj9BLFGjpwx6WBgVBBS4KfS7c4AluXyRj8cmAPB4lcj2zJFBFicybRO7A5geyulO4pO5dXlSuQUSU5oYz0yEgwcbanZE9tobB8Gum4FUEjLu_G1cXr1izbeYOwOZCxgm3TNSDwCIUODi280vFTxaKhSS83ZSJptJsCRNKTid4jcdKOquIeEgZVp2Oj0QDtDigF-yCc-v2gN7qYH1g5nY9_CDR6PTqEwteGdfzim8IDnRlINhsRNAORRQyjKRjNefcXAbt9R21VIYch9oguSNgiNanpcPMbKdPwhZjia94amK7GSZN0z80y8Xwb7ZQYDAowTdbTJQFeq6Y8CGcHhx7s33sSCBwfnlYytdCdZ83Fa_WB9_01msiD8uS5Y2AQFHeSdTfKg3lCuNM_waxFeY4MuCyai5tlrGh_VXjKtjb08_s2fPX-ED25ig1dleOjs1Lv9Bft-wWl-kAJZUFUAa6890F1DHAdyRPwNG6DVJIx0IOyZn_UV8-UJzSY0tGa3kFo2WLIlf3iUlSFImzMez-VYGV2F7ynfD89MpeUM_9xyvvRvlDcgnPdIVqjhvo082CohcCTdKHwe0bmtZNcpIk0_brj2rBBF-HhhtD1DH1YB4Gh2YYelF8UlvqgKNExdCkua_FkB2uWpTrdTgsISHaTwpbnjWVQ9ZJSfzy_2kqqrYGSdvWNS_TferzZZs5vuUzdc_y6Tm7BmJGgT4uwQngA-Tm4Vi59KtAIzeXacc2cgboCCyM9k0E-dsIZoWL1Cbtst8lJ5OOA8U7rctTEQ6x32HGZ6z3PudEwyvm0D7c1So7oF6rHkZ4K_WmYlI8vfqiEt-ooEjOSYGDEhWaFEHA5Tjt9HmSLGDYm-WH97Yr0Z65GOMO3R7AZBx1ZFkd8k9cAs8H-ALZRHVIVd5d9U8ss0ABB44QFyGkpvG2uHp7gIbHzxAUGd6oK3K_gwPGjE5U1VWV3J5fYKDl-Xq8wESMj9DeoKSsLfB1O7_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4aLDo

--- JWKS entry for an ML-DSA key (RFC 9964: kty "AKP") ---
  {"kty":"AKP","alg":"ML-DSA-65","pub":"vVMBixcObpu5K76-dI9i_G9Y…(2603 chars)","kid":"ML-DSA-65-2026","use":"sig"}
  (vs ES256 JWK "x"+"y" ≈ 86 chars total)

--- Zero-downtime migration: ES256 -> ML-DSA-65 ---
  Step 1: publish BOTH keys in JWKS; APIs trust both. Issuer still signs ES256.
  ✔ API accepts existing ES256 tokens
  ✔ API already accepts ML-DSA-65 tokens
  Step 2: once every API runs the new code, issuer flips to ML-DSA-65.
  Step 3: after max token lifetime (exp) passes, drop the ES256 key from JWKS.
  ✔ rejected: old ES256 token after cut-over  ->  "unknown kid "ES256-2026""

--- The verifier rejects bad tokens (RFC 7515 / 7519 / 8725 checks) ---
  ✔ rejected: HS256 token signed with the ML-DSA public key (alg confusion)  ->  "alg mismatch: key pinned to ML-DSA-65, token says HS256"
  ✔ rejected: token for another API (aud)  ->  "token not meant for audience "orders-api""
  ✔ rejected: token from another issuer (iss)  ->  "wrong issuer "https://evil.example""
  ✔ rejected: expired token (exp in the past)  ->  "expired"
  ✔ rejected: token without exp  ->  "missing or non-numeric exp"
  ✔ rejected: token with string exp  ->  "missing or non-numeric exp"
  ✔ rejected: token not valid yet (nbf in the future)  ->  "not yet valid (nbf)"
  ✔ rejected: ID token used as access token (typ)  ->  "unexpected typ "JWT""
  ✔ rejected: unknown critical header (crit)  ->  "unsupported critical header (crit)"
  ✔ rejected: extra segment appended  ->  "malformed token"
  ✔ rejected: junk characters appended  ->  "malformed token"
  ✔ rejected: ML-DSA-44 key misconfigured as ML-DSA-65  ->  "key is ml-dsa-44, algorithm needs ml-dsa-65"
  ✔ and the genuine token still verifies

Takeaways:
  • ML-DSA-44 is the pragmatic choice for tokens in cookies; ML-DSA-65 tokens (~4.6 KB) no longer
    fit a single 4 KB cookie — use the Authorization header, or opaque session ids + server lookup.
  • Pin each kid to one alg, check the key really has that type, and keep a registry => adding a
    PQ alg is configuration, not a rewrite. Always validate iss, aud, exp, nbf, typ and crit.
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
    recipient public key : b7739f0f14dfaad9f3185caddc2b4ecd81ca48109fb7d6784abc0fde669c3f74  (32 B)
    kem ciphertext       : 61002927487de581c6ed81607eca761e95377d1e4b6ca7eeb717bb231023960b  (32 B)
    iv (nonce)           : 1c4e9f0af340a9d2b266ce9c  (12 B)
    AES-GCM ciphertext   : 5ba61eea17e5317248be59cc80f8bbe9000d1163864cfe0b…3be41bed43cefa6b  (65 B)
    GCM tag              : b2b41b2ca858fd5a92890a1da2d4e3b8  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"DHKEM-X25519","kem_ct":"YQApJ0h95YHG7YFgfsp2HpU3fR5LbKfutxe7IxAjlgs","iv":"HE6fCvNAqdKyZs6c","ct":"W6Ye6hflMXJIvlnMgPi76QANEWOGTP4LQZ9VhXjHH…SXgxIqYDMZTLvR9LO-Qb7UPO-ms","tag":"srQbLKhY_VqSiQodotTjuA"}  (229 chars)
  open(recipientPrivateKey, envelope, aad) returns:
    {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  ✔ recipient decrypts the record
  ✔ tampered ciphertext is rejected (GCM tag)
  ✔ ciphertext moved to another DB row is rejected (AAD)
  ✔ a different private key cannot decrypt

--- ML-KEM-768 ---
  seal(recipientPublicKey, plaintext, aad) produces:
    recipient public key : e1c291b677cd00f954f97a3c13ca92f389a7be4780375781…9a0dc918aaf45cef  (1,184 B)
    kem ciphertext       : 1abc653e9aed44d8a22c11e8005578d4230e9f4e7aa44274…bab4cac236a2500a  (1,088 B)
    iv (nonce)           : d8a79ee643ac37ed46ff02fe  (12 B)
    AES-GCM ciphertext   : b9d4096dc1310a7e165b98cd8f90ffb9cc34c1d4e11e3ce5…fd9bf1d43d46e89f  (65 B)
    GCM tag              : 762893f4805c5e055f0b1cc46e88295b  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"ML-KEM-768","kem_ct":"GrxlPprtRNiiLBHoAFV41CMOn056pEJ0oWgmXRFUie_ZQpPO-E5iNgOlAHj5OVjfYCqNBJ3X3Tf8cAuxoynof8uwyz37kTMAdcwVwotJlRvPLEoncLcC7L…7HnSVjGdAoeJ7GOn_Zvx1D1G6J8","tag":"diiT9IBcXgVfCxzEbogpWw"}  (1,635 chars)
  open(recipientPrivateKey, envelope, aad) returns:
    {"patientId":"P-7781","diagnosis":"redacted","ssn":"***-**-1234"}
  ✔ recipient decrypts the record
  ✔ tampered ciphertext is rejected (GCM tag)
  ✔ ciphertext moved to another DB row is rejected (AAD)
  ✔ a different private key cannot decrypt

--- Hybrid-X25519+ML-KEM-768 ---
  seal(recipientPublicKey, plaintext, aad) produces:
    recipient public key : c465b741ca73c2b878aa810dcd240a9248bfd8ba7b722989…13a287607841fc44  (1,216 B)
    kem ciphertext       : 157e9f7bb50693a93148625ab1759a0ffd1dcee59e931082…2692262c7023497f  (1,120 B)
    iv (nonce)           : 878ab84a1249f2d1eb6a5aab  (12 B)
    AES-GCM ciphertext   : e80392cb0bbf490663000a7d2057077dbb4cd1c951c1fb5b…0b2aab25a86389aa  (65 B)
    GCM tag              : a066576c26fe3f41c60ae1e7cec8a998  (16 B)
  stored envelope (JSON, base64url fields):
    {"suite":"Hybrid-X25519+ML-KEM-768","kem_ct":"FX6fe7UGk6kxSGJasXWaD_0dzuWekxCCac3tIAoQBYbPIuKbP5GjNwe_e0eLFR2aZedwajSx_kCnjdFt2IGP1H43zd8pUeWVyfPwb578…MRzk231SBNaua7SpCyqrJahjiao","tag":"oGZXbCb-P0HGCuHnzsipmA"}  (1,692 chars)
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
PQ-ready server, ecdhCurve: "X25519MLKEM768/X25519:P-256"

--- Step-by-step: one HTTPS request per client (PQ-ready server) ---

  [legacy client (X25519 only)]
  client ecdhCurve    : X25519
  key shares sent     : X25519(32 B)
  HelloRetryRequest   : no
  negotiated          : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519
  server certificate  : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes     : client sent 352 B, received 768 B
  request (encrypted) : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response            : HTTP/1.1 200 OK  body={"message":"hello over TLS","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

  [PQ client (X25519MLKEM768 only)]
  client ecdhCurve    : X25519MLKEM768
  key shares sent     : X25519MLKEM768(1216 B)
  HelloRetryRequest   : no
  negotiated          : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate  : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes     : client sent 1,528 B, received 1,845 B
  request (encrypted) : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response            : HTTP/1.1 200 OK  body={"message":"hello over TLS","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

  [PQ-capable, classical share first]
  client ecdhCurve    : X25519:X25519MLKEM768
  key shares sent     : X25519(32 B)  ->  X25519MLKEM768(1216 B)
  HelloRetryRequest   : YES (+1 RTT)
  negotiated          : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate  : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes     : client sent 1,898 B, received 1,937 B
  request (encrypted) : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response            : HTTP/1.1 200 OK  body={"message":"hello over TLS","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}
  ✔ server upgrades a PQ-capable client to the hybrid even when its first share is X25519

  [Node default groups]
  client ecdhCurve    : (Node/OpenSSL default list)
  key shares sent     : X25519MLKEM768(1216 B) + X25519(32 B)
  HelloRetryRequest   : no
  negotiated          : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate  : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes     : client sent 1,586 B, received 1,845 B
  request (encrypted) : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response            : HTTP/1.1 200 OK  body={"message":"hello over TLS","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

  [recommended explicit setting]
  client ecdhCurve    : *X25519MLKEM768:*X25519
  key shares sent     : X25519MLKEM768(1216 B) + X25519(32 B)
  HelloRetryRequest   : no
  negotiated          : TLSv1.3, TLS_AES_256_GCM_SHA384, key exchange = X25519MLKEM768
  server certificate  : CN=localhost | key: ec prime256v1 (classical)
  handshake bytes     : client sent 1,574 B, received 1,846 B
  request (encrypted) : GET / HTTP/1.1 \r\n Host: localhost \r\n Connection: close
  response            : HTTP/1.1 200 OK  body={"message":"hello over TLS","tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}

--- Summary (PQ-ready server) ---
client                            | negotiated group | quantum-safe kx | HRR          | handshake bytes -> | handshake bytes <-
----------------------------------|------------------|-----------------|--------------|--------------------|-------------------
legacy client (X25519 only)       | X25519           | NO              | no           | 352 B              | 768 B             
PQ client (X25519MLKEM768 only)   | X25519MLKEM768   | yes             | no           | 1,528 B            | 1,845 B           
PQ-capable, classical share first | X25519MLKEM768   | yes             | YES (+1 RTT) | 1,898 B            | 1,937 B           
Node default groups               | X25519MLKEM768   | yes             | no           | 1,586 B            | 1,845 B           
recommended explicit setting      | X25519MLKEM768   | yes             | no           | 1,574 B            | 1,846 B           

--- Same clients against a server that does NOT support PQ ---
  legacy server, ecdhCurve: "X25519:P-256"

client ecdhCurve        | key shares per ClientHello               | negotiated group | HRR          | handshake bytes ->
------------------------|------------------------------------------|------------------|--------------|-------------------
X25519MLKEM768:X25519   | X25519MLKEM768(1216 B)  ->  X25519(32 B) | X25519           | YES (+1 RTT) | 1,898 B           
(default)               | X25519MLKEM768(1216 B) + X25519(32 B)    | X25519           | no           | 1,586 B           
*X25519MLKEM768:*X25519 | X25519MLKEM768(1216 B) + X25519(32 B)    | X25519           | no           | 1,574 B           

Takeaways:
  • Clients: keep Node's default, or set `ecdhCurve: '*X25519MLKEM768:*X25519'`. Avoid
    'X25519MLKEM768:X25519' (no '*'): it sends only the hybrid share, so a classical-only server
    forces a HelloRetryRequest (one extra round trip), as the last table shows.
  • Servers: `ecdhCurve: 'X25519MLKEM768/X25519:P-256'` prefers the hybrid even when the client
    leads with X25519, and still serves classical-only clients.
  • Cost: the hybrid share adds ~1.2 KB to the ClientHello and ~1.1 KB to the server's reply.
    Timing on loopback can't show the cost of extra packets/round trips on a real network.
    Some servers/middleboxes break: Cloudflare saw ~0.34% of connections to origins fail, mostly from
    large ClientHellos and broken HelloRetryRequest handling (blog.cloudflare.com/pq-2024, tldr.fail).
  • Most of your TLS likely terminates at a CDN/LB/ingress (Cloudflare, AWS ALB/CloudFront, nginx,
    Envoy). Check THEIR PQ support first; the Node-level setting matters for service-to-service
    TLS, outbound calls (fetch/https to 3rd parties), and self-terminated servers.
  • Check a public endpoint from the CLI (OpenSSL >= 3.5):
      openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null | grep -i 'group'
```

Exit code: `0`

