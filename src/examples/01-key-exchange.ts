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
import { timingSafeEqual } from 'node:crypto';
import {
  HYBRID_X25519_MLKEM768,
  ML_KEM_1024,
  ML_KEM_512,
  ML_KEM_768,
  X25519_KEM,
  type Kem,
} from '../lib/kem.ts';
import { assert, bench, fmtBytes, fmtOps, section, table, title } from '../lib/util.ts';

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

section('Correctness');
for (const { kem } of kems) {
  const alice = kem.generateKeyPair();
  const bob = kem.encapsulate(alice.publicKey);
  const aliceSecret = kem.decapsulate(alice.privateKey, bob.ciphertext);
  assert(timingSafeEqual(aliceSecret, bob.sharedSecret), `${kem.id}: both sides derive the same secret`);
}

section('Sizes and speed (what changes for your network & CPU)');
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
