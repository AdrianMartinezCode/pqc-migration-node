/**
 * A uniform KEM (Key Encapsulation Mechanism) interface over node:crypto.
 *
 * Why a KEM interface? Post-quantum key establishment (ML-KEM, FIPS 203) is a KEM,
 * not a Diffie-Hellman function. The cleanest migration path is to model *classical*
 * key exchange as a KEM too (DHKEM, RFC 9180 / HPKE), so that swapping algorithms
 * is a config change instead of a protocol rewrite. Node >= 24.7 exposes both through
 * the same `crypto.encapsulate()` / `crypto.decapsulate()` API.
 */
import {
  createHash,
  decapsulate,
  encapsulate,
  generateKeyPairSync,
  type KeyObject,
} from 'node:crypto';

export interface KemKeyPair {
  publicKey: Uint8Array; // serialized, what you publish / send
  privateKey: unknown; // opaque, stays local
}

export interface Kem {
  /** Identifier, also bound into derived keys so a ciphertext can't be replayed under another KEM. */
  id: string;
  generateKeyPair(): KemKeyPair;
  encapsulate(publicKey: Uint8Array): { sharedSecret: Buffer; ciphertext: Buffer };
  decapsulate(privateKey: unknown, ciphertext: Uint8Array): Buffer;
}

type NodeKemType = 'x25519' | 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024';

/** Wraps a single node:crypto KEM (DHKEM(X25519) or ML-KEM-*). */
function nodeKem(id: string, type: NodeKemType): Kem {
  return {
    id,
    generateKeyPair() {
      const { publicKey, privateKey } = generateKeyPairSync(type as 'x25519');
      return { publicKey: publicKey.export({ format: 'raw-public' } as never) as Buffer, privateKey };
    },
    encapsulate(publicKey) {
      const key = { key: Buffer.from(publicKey), format: 'raw-public', asymmetricKeyType: type };
      const { sharedKey, ciphertext } = encapsulate(key as never);
      return { sharedSecret: sharedKey, ciphertext };
    },
    decapsulate(privateKey, ciphertext) {
      return decapsulate(privateKey as KeyObject, ciphertext);
    },
  };
}

/** Classical: DHKEM(X25519, HKDF-SHA256) from RFC 9180. Broken by Shor's algorithm. */
export const X25519_KEM = nodeKem('DHKEM-X25519', 'x25519');
/** Post-quantum: ML-KEM (FIPS 203). 768 is the recommended default (~AES-192 category 3). */
export const ML_KEM_512 = nodeKem('ML-KEM-512', 'ml-kem-512');
export const ML_KEM_768 = nodeKem('ML-KEM-768', 'ml-kem-768');
export const ML_KEM_1024 = nodeKem('ML-KEM-1024', 'ml-kem-1024');

/**
 * Hybrid KEM: X25519 + ML-KEM-768. The goal: stay secure if EITHER component holds.
 *
 * Combiner: SHA3-256(label || ss_PQ || ss_T || ct_PQ || ct_T || pk_PQ || pk_T), i.e. both shared
 * secrets plus BOTH full ciphertexts and BOTH public keys. This is the conservative, "universal"
 * style from draft-irtf-cfrg-hybrid-kems: because every input is hashed, the either-or guarantee
 * does not depend on extra properties of ML-KEM. (Leaner combiners such as X-Wing skip the ML-KEM
 * ciphertext/key and rely on ML-KEM's ciphertext-second-preimage resistance instead — see
 * draft-irtf-cfrg-hybrid-kems §6 and draft-connolly-cfrg-xwing-kem.) All fields are fixed-length,
 * so the concatenation is unambiguous.
 *
 * For comparison, TLS X25519MLKEM768 (RFC 10024) does no extra hashing: it simply concatenates
 * ss_MLKEM || ss_X25519 (64 B) and feeds that into the TLS 1.3 key schedule, which already binds
 * the whole handshake transcript (including both key shares).
 *
 * ⚠ Educational and not interoperable with X-Wing or any standard. In production use a vetted
 *   implementation (your TLS stack, an HPKE library with PQ suites, an X-Wing library).
 */
export const HYBRID_X25519_MLKEM768: Kem = (() => {
  const LABEL = Buffer.from('demo-hybrid-x25519-mlkem768-v2');
  const PQ_PK = 1184; // ML-KEM-768 encapsulation key size
  const PQ_CT = 1088; // ML-KEM-768 ciphertext size

  // pk = pk_PQ || pk_T and ct = ct_PQ || ct_T, so hashing them whole covers all four values.
  const combine = (ssPq: Buffer, ssX: Buffer, ct: Uint8Array, pk: Uint8Array) =>
    createHash('sha3-256').update(LABEL).update(ssPq).update(ssX).update(ct).update(pk).digest();

  return {
    id: 'Hybrid-X25519+ML-KEM-768',
    generateKeyPair() {
      const pq = ML_KEM_768.generateKeyPair();
      const x = X25519_KEM.generateKeyPair();
      const publicKey = Buffer.concat([pq.publicKey, x.publicKey]);
      return { publicKey, privateKey: { pq: pq.privateKey, x: x.privateKey, pk: publicKey } };
    },
    encapsulate(publicKey) {
      const pq = ML_KEM_768.encapsulate(publicKey.subarray(0, PQ_PK));
      const x = X25519_KEM.encapsulate(publicKey.subarray(PQ_PK));
      const ciphertext = Buffer.concat([pq.ciphertext, x.ciphertext]);
      return { sharedSecret: combine(pq.sharedSecret, x.sharedSecret, ciphertext, publicKey), ciphertext };
    },
    decapsulate(privateKey, ciphertext) {
      const sk = privateKey as { pq: unknown; x: unknown; pk: Uint8Array };
      const ssPq = ML_KEM_768.decapsulate(sk.pq, ciphertext.subarray(0, PQ_CT));
      const ssX = X25519_KEM.decapsulate(sk.x, ciphertext.subarray(PQ_CT));
      return combine(ssPq, ssX, ciphertext, sk.pk);
    },
  };
})();
