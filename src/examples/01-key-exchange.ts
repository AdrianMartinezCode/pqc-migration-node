/**
 * 01 — Key exchange: ECDH (X25519) vs ML-KEM vs Hybrid
 *
 * Use case: two parties need a shared secret (TLS handshake, E2E messaging,
 * encrypting a payload for a service, ...).
 *
 * Threat: "Harvest now, decrypt later" (HNDL). An attacker records today's traffic
 * and decrypts it once a cryptographically relevant quantum computer exists. Shor's
 * algorithm breaks X25519/ECDH/RSA key exchange, so key establishment is the most
 * urgent thing to migrate (NIST IR 8547 deprecates it after 2030).
 */
import { hkdfSync, timingSafeEqual } from 'node:crypto';
import {
  HYBRID_X25519_MLKEM768,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  X25519_KEM,
  type Kem,
} from '../lib/kem.ts';
import { assert, bench, fmtBytes, fmtOps, kv, preview, section, table, title } from '../lib/util.ts';

title('01 — Key exchange: classical vs post-quantum vs hybrid');

section('Same flow for every algorithm (KEM style)');
console.log(`  Alice: (pk, sk) = keygen()          -> publishes pk
  Bob:   (ss, ct) = encapsulate(pk)   -> sends ct, keeps ss
  Alice: ss'      = decapsulate(sk, ct)
  Both now share ss == ss' (32 bytes), feed it to HKDF -> AES-256-GCM keys.`);

const kems: { kem: Kem; quantumSafe: string }[] = [
  { kem: X25519_KEM, quantumSafe: 'NO  (Shor)' },
  { kem: ML_KEM_512, quantumSafe: 'yes (cat. 1)' },
  { kem: ML_KEM_768, quantumSafe: 'yes (cat. 3)' },
  { kem: ML_KEM_1024, quantumSafe: 'yes (cat. 5)' },
  { kem: HYBRID_X25519_MLKEM768, quantumSafe: 'yes (either)' },
];

section('Step-by-step: real inputs and outputs for each algorithm');
for (const { kem } of kems) {
  console.log(`\n  [${kem.id}]`);
  // 1. Alice generates a key pair and publishes the public key.
  const alice = kem.generateKeyPair();
  // 2. Bob encapsulates: gets a fresh random shared secret + a ciphertext to send back.
  const bob = kem.encapsulate(alice.publicKey);
  // 3. Alice decapsulates the ciphertext with her private key.
  const aliceSecret = kem.decapsulate(alice.privateKey, bob.ciphertext);
  // 4. Both turn the shared secret into an actual AES-256 key with HKDF.
  const aesKey = Buffer.from(hkdfSync('sha256', aliceSecret, Buffer.alloc(0), 'demo session key', 32));
  kv([
    ['1. Alice -> Bob   public key', preview(alice.publicKey)],
    ['2. Bob -> Alice   ciphertext', preview(bob.ciphertext)],
    ['   Bob keeps      shared secret', preview(bob.sharedSecret)],
    ['3. Alice derives  shared secret', preview(aliceSecret)],
    ['4. HKDF ->        AES-256 key', preview(aesKey)],
  ]);
  assert(timingSafeEqual(aliceSecret, bob.sharedSecret), `${kem.id}: both sides derive the same secret`);
  const eve = kem.generateKeyPair();
  // No try/catch: decapsulating with the wrong key must not throw (implicit rejection, below).
  const eveSecret = kem.decapsulate(eve.privateKey, bob.ciphertext);
  assert(!eveSecret.equals(bob.sharedSecret), `${kem.id}: a different private key gets a different (useless) secret`);
}
console.log(`
  Note: only the public key and the ciphertext travel over the network. An eavesdropper who records
  them can't compute the shared secret — unless the algorithm is broken (X25519 by a future quantum
  computer). ML-KEM decapsulation with the wrong key or a tampered ciphertext returns a
  pseudo-random secret instead of an error ("implicit rejection", FIPS 203 Alg. 18): there is no
  error oracle to probe, which is part of how ML-KEM achieves IND-CCA security. (It is not a
  guarantee against timing or other side channels — that depends on the implementation.)`);

section('Sizes and speed (what changes for your network & CPU)');
console.log(`  Timed per call: encaps = parse the raw public key + encapsulate (realistic for TLS, where the
  peer's key is new every connection); decaps = decapsulate with an already-loaded private key.
  One run, single core, OpenSSL ${process.versions.openssl}: compare orders of magnitude, not exact numbers.\n`);
const rows = kems.map(({ kem, quantumSafe }) => {
  const kp = kem.generateKeyPair();
  const enc = kem.encapsulate(kp.publicKey);
  return {
    algorithm: kem.id,
    'quantum-safe': quantumSafe,
    'public key': fmtBytes(kp.publicKey.length),
    ciphertext: fmtBytes(enc.ciphertext.length),
    keygen: fmtOps(bench(() => kem.generateKeyPair())),
    encaps: fmtOps(bench(() => kem.encapsulate(kp.publicKey))),
    decaps: fmtOps(bench(() => kem.decapsulate(kp.privateKey, enc.ciphertext))),
  };
});
table(rows);

console.log(`
Takeaways:
  • ML-KEM is FAST (often on par with or faster than X25519). CPU is not the problem.
  • The cost is SIZE: ~1.1 KB each way for ML-KEM-768 vs 32 B for X25519.
    That can push a TLS ClientHello past one TCP packet / MTU — see example 05.
  • Hybrid (X25519 + ML-KEM-768) is what Chrome, Firefox, Cloudflare, AWS, etc. deploy today:
    you keep classical security if ML-KEM ever gets a surprise break, and gain PQ security now.
  • Default choice: ML-KEM-768 (FIPS 203), usually in a hybrid. ML-KEM-1024 for CNSA 2.0 / high assurance.`);
