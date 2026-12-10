/**
 * 02 — Digital signatures: RSA / ECDSA / Ed25519 vs ML-DSA / SLH-DSA
 *
 * Use cases: signing auth tokens, webhooks, software releases, documents, certificates.
 *
 * Threat: Shor's algorithm forges RSA/ECDSA/EdDSA signatures. Unlike key exchange,
 * signatures are NOT vulnerable to "harvest now, decrypt later": a signature only needs
 * to resist forgery while it's being verified. BUT long-lived roots of trust (firmware,
 * code signing, CA roots, documents valid for decades) must migrate early.
 *
 *   ML-DSA  (FIPS 204, ex-Dilithium): lattice based, fast, general-purpose default.
 *   SLH-DSA (FIPS 205, ex-SPHINCS+): hash based, conservative security assumptions,
 *            huge/slow signatures — good for rarely-signed, long-lived artifacts.
 */
import { generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { assert, bench, fmtBytes, fmtOps, kv, preview, rawPublicKeySize, section, table, title } from '../lib/util.ts';

title('02 — Signatures: classical vs post-quantum');

interface Alg {
  name: string;
  quantumSafe: string;
  keygen: () => { publicKey: KeyObject; privateKey: KeyObject };
  /** digest for sign()/verify(); null = algorithm hashes internally (EdDSA, ML-DSA, SLH-DSA) */
  digest: string | null;
  budgetMs?: number;
}

const algs: Alg[] = [
  { name: 'RSA-2048 (RS256)', quantumSafe: 'NO', digest: 'sha256',
    keygen: () => generateKeyPairSync('rsa', { modulusLength: 2048 }) },
  { name: 'ECDSA P-256 (ES256)', quantumSafe: 'NO', digest: 'sha256',
    keygen: () => generateKeyPairSync('ec', { namedCurve: 'P-256' }) },
  { name: 'Ed25519 (EdDSA)', quantumSafe: 'NO', digest: null,
    keygen: () => generateKeyPairSync('ed25519') },
  { name: 'ML-DSA-44', quantumSafe: 'yes (cat. 2)', digest: null,
    keygen: () => generateKeyPairSync('ml-dsa-44') },
  { name: 'ML-DSA-65', quantumSafe: 'yes (cat. 3)', digest: null,
    keygen: () => generateKeyPairSync('ml-dsa-65') },
  { name: 'ML-DSA-87', quantumSafe: 'yes (cat. 5)', digest: null,
    keygen: () => generateKeyPairSync('ml-dsa-87') },
  { name: 'SLH-DSA-SHA2-128f', quantumSafe: 'yes (cat. 1)', digest: null, budgetMs: 400,
    keygen: () => generateKeyPairSync('slh-dsa-sha2-128f') },
  { name: 'SLH-DSA-SHA2-128s', quantumSafe: 'yes (cat. 1)', digest: null, budgetMs: 800,
    keygen: () => generateKeyPairSync('slh-dsa-sha2-128s') },
];

const message = Buffer.from(JSON.stringify({ webhook: 'order.paid', orderId: 'A-1042', amount: 99.9 }));

// An attacker changes the amount from 99.9 to 9999 in transit.
const tampered = Buffer.from(message.toString().replace('99.9', '9999'));

section('Inputs');
kv([
  ['message (signed)', message.toString()],
  ['tampered message', tampered.toString()],
]);

section('Step-by-step: real inputs and outputs for each algorithm');
for (const a of algs) {
  console.log(`\n  [${a.name}]`);
  const { publicKey, privateKey } = a.keygen();
  const sig = sign(a.digest, message, privateKey);
  const okValid = verify(a.digest, message, publicKey, sig);
  const okTampered = verify(a.digest, tampered, publicKey, sig);
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString().trim().split('\n');
  kv([
    ['public key (PEM)', `${pem[0]} … ${pem.length - 2} base64 line(s) … ${pem.at(-1)}`],
    ['public key (raw or DER)', preview(raw(publicKey))],
    ['sign(message) -> signature', preview(sig)],
    ['verify(message, signature)', String(okValid)],
    ['verify(tampered, signature)', String(okTampered)],
  ]);
  assert(okValid && !okTampered, `${a.name}: valid signature verifies, tampered message is rejected`);
}

function raw(key: KeyObject): Buffer {
  try {
    return key.export({ format: 'raw-public' } as never) as Buffer;
  } catch {
    return key.export({ type: 'spki', format: 'der' }); // RSA: no raw form in Node, show DER
  }
}

section('Sizes and speed (signing a ~60 byte webhook payload)');
const rows = algs.map((a) => {
  const { publicKey, privateKey } = a.keygen();
  const sig = sign(a.digest, message, privateKey);
  const budget = a.budgetMs ?? 300;
  return {
    algorithm: a.name,
    'quantum-safe': a.quantumSafe,
    'public key': fmtBytes(rawPublicKeySize(publicKey)),
    signature: fmtBytes(sig.length),
    sign: fmtOps(bench(() => sign(a.digest, message, privateKey), budget)),
    verify: fmtOps(bench(() => verify(a.digest, message, publicKey, sig), budget)),
  };
});
table(rows);

console.log(`
Takeaways:
  • ML-DSA speed is in RSA-2048 territory: signing is slower than ECDSA/Ed25519 (~thousands/s
    per core in OpenSSL 3.5), verification is fast. Fine for tokens/webhooks; budget for it on hot paths.
  • ML-DSA-65 signatures are ~3.3 KB (vs 64 B for Ed25519): ~50x bigger. Public keys ~1.9 KB.
    This matters for JWTs in headers/cookies, certificate chains, and per-message signing.
  • SLH-DSA: tiny keys (32 B) but 8–17 KB signatures and slow signing (esp. "s" variants).
    Use it for firmware / release signing where you sign rarely and want hash-only assumptions.
  • RSA public key shown as DER SPKI (Node has no raw RSA export); raw modulus is 256 B.`);
