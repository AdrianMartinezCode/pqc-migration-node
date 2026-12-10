/**
 * 04 — Encrypting data for a recipient (envelope / "sealed box" / ECIES-style)
 *
 * Use cases: encrypting a file or DB field for a service that holds the private key,
 * E2E-encrypted messages, encrypted backups, secrets sent to a KMS-less worker.
 *
 * Pattern (same as HPKE, RFC 9180):  KEM -> HKDF -> AEAD
 *   1. Sender encapsulates to the recipient's public key  -> sharedSecret + kemCiphertext
 *   2. HKDF-SHA256(sharedSecret, info = suite id || SHA-256(kemCiphertext)) -> 256-bit AES key
 *   3. AES-256-GCM(plaintext)                              -> ciphertext + tag
 *
 * Only step 1 changes for PQC. AES-GCM and SHA-256 stay: Grover's algorithm gives at best a
 * quadratic speed-up, and NIST IR 8547 (§4.1) counts AES-128/192/256 as security categories 1/3/5,
 * so existing AES remains approved. AES-256 is used here as the conservative choice (CNSA 2.0).
 * Data encrypted today with X25519 is exposed to "harvest now, decrypt later": migrate this first
 * for anything with a long confidentiality lifetime (health, finance, PII, secrets).
 */
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { HYBRID_X25519_MLKEM768, ML_KEM_768, X25519_KEM, type Kem } from '../lib/kem.ts';
import { assert, fmtBytes, kv, preview, previewStr, section, table, title } from '../lib/util.ts';

interface Sealed {
  suite: string;
  kemCiphertext: Buffer;
  iv: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
}

// Bind the derived key to the KEM ciphertext explicitly. FIPS 203 ML-KEM does NOT hash the
// ciphertext into its shared secret, and its binding properties only hold for honestly generated
// keys (Cremers–Dax–Medinger, "Keeping Up with the KEMs", ePrint 2023/1933; Schmieg, "Unbindable
// Kemmy Schmidt", ePrint 2024/523). Hashing it first also keeps `info` under Node's 1024-byte cap.
function deriveKey(kem: Kem, sharedSecret: Buffer, kemCiphertext: Buffer): Buffer {
  const info = Buffer.concat([
    Buffer.from(`${kem.id}/HKDF-SHA256/AES-256-GCM/`),
    createHash('sha256').update(kemCiphertext).digest(),
  ]);
  return Buffer.from(hkdfSync('sha256', sharedSecret, Buffer.alloc(0), info, 32));
}

function seal(kem: Kem, recipientPublicKey: Uint8Array, plaintext: Buffer, aad = Buffer.alloc(0)): Sealed {
  const { sharedSecret, ciphertext: kemCiphertext } = kem.encapsulate(recipientPublicKey);
  const key = deriveKey(kem, sharedSecret, kemCiphertext);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad); // suite id is already bound through the HKDF info
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { suite: kem.id, kemCiphertext, iv, ciphertext, tag: cipher.getAuthTag() };
}

function open(kem: Kem, recipientPrivateKey: unknown, sealed: Sealed, aad = Buffer.alloc(0)): Buffer {
  if (sealed.suite !== kem.id) throw new Error(`suite mismatch: ${sealed.suite}`);
  const sharedSecret = kem.decapsulate(recipientPrivateKey, sealed.kemCiphertext);
  const key = deriveKey(kem, sharedSecret, sealed.kemCiphertext);
  const decipher = createDecipheriv('aes-256-gcm', key, sealed.iv);
  decipher.setAAD(aad); // suite id is already bound through the HKDF info
  decipher.setAuthTag(sealed.tag);
  return Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
}

title('04 — Encrypt-to-recipient: X25519 vs ML-KEM-768 vs Hybrid (KEM + HKDF + AES-256-GCM)');

const plaintext = Buffer.from(JSON.stringify({ patientId: 'P-7781', diagnosis: 'redacted', ssn: '***-**-1234' }));
const aad = Buffer.from('record:P-7781'); // binds ciphertext to its DB row

section('Inputs');
kv([
  ['plaintext', plaintext.toString()],
  ['AAD (not secret)', aad.toString()],
]);

const rows = [];
for (const kem of [X25519_KEM, ML_KEM_768, HYBRID_X25519_MLKEM768]) {
  section(kem.id);
  const recipient = kem.generateKeyPair();
  const sealed = seal(kem, recipient.publicKey, plaintext, aad);
  const decrypted = open(kem, recipient.privateKey, sealed, aad);

  // What you would actually store in the DB / send over the wire:
  const envelope = {
    suite: sealed.suite,
    kem_ct: sealed.kemCiphertext.toString('base64url'),
    iv: sealed.iv.toString('base64url'),
    ct: sealed.ciphertext.toString('base64url'),
    tag: sealed.tag.toString('base64url'),
  };
  const stored = JSON.stringify(envelope);

  console.log('  seal(recipientPublicKey, plaintext, aad) produces:');
  kv([
    ['recipient public key', preview(recipient.publicKey)],
    ['kem ciphertext', preview(sealed.kemCiphertext)],
    ['iv (nonce)', preview(sealed.iv)],
    ['AES-GCM ciphertext', preview(sealed.ciphertext)],
    ['GCM tag', preview(sealed.tag)],
  ], '    ');
  console.log('  stored envelope (JSON, base64url fields):');
  console.log(`    ${previewStr(stored, 150, 60)}`);
  console.log('  open(recipientPrivateKey, envelope, aad) returns:');
  console.log(`    ${decrypted.toString()}`);

  assert(decrypted.equals(plaintext), 'recipient decrypts the record');

  const tampered = { ...sealed, ciphertext: Buffer.from(sealed.ciphertext) };
  tampered.ciphertext[0]! ^= 1;
  assert(throws(() => open(kem, recipient.privateKey, tampered, aad)), 'tampered ciphertext is rejected (GCM tag)');
  assert(
    throws(() => open(kem, recipient.privateKey, sealed, Buffer.from('record:OTHER'))),
    'ciphertext moved to another DB row is rejected (AAD)',
  );
  const other = kem.generateKeyPair();
  assert(throws(() => open(kem, other.privateKey, sealed, aad)), 'a different private key cannot decrypt');

  const overhead = sealed.kemCiphertext.length + sealed.iv.length + sealed.tag.length;
  rows.push({
    suite: kem.id,
    'recipient pk': fmtBytes(recipient.publicKey.length),
    'kem ct': fmtBytes(sealed.kemCiphertext.length),
    'overhead / message': fmtBytes(overhead),
    'stored JSON': fmtBytes(stored.length),
    plaintext: fmtBytes(plaintext.length),
  });
}

section('Envelope overhead');
table(rows);

console.log(`
Takeaways:
  • The symmetric half (HKDF + AES-256-GCM) is unchanged — only the KEM is swapped.
  • PQ overhead is ~1.1 KB per message/envelope. For big files it's noise; for millions of tiny
    DB fields, encrypt a per-table/per-tenant data key once (envelope encryption) instead.
  • In production use HPKE (RFC 9180) with a PQ/hybrid KEM (e.g. X-Wing or ML-KEM-768 suites
    from draft-ietf-hpke-pq) via a maintained library, rather than hand-rolling this.`);

function throws(fn: () => unknown): boolean {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}
