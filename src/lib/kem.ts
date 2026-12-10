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
 * Hybrid KEM: X25519 + ML-KEM-768. Secure as long as EITHER component is secure.
 *
 * The combiner follows the idea of X-Wing (draft-connolly-cfrg-xwing-kem) and the TLS
 * X25519MLKEM768 group (draft-ietf-tls-ecdhe-mlkem): hash both shared secrets together
 * with the classical ciphertext and public key, using SHA3-256.
 *
 * ⚠ Educational. It is NOT wire-compatible with X-Wing (X-Wing uses raw X25519, not DHKEM).
 *   In production prefer a vetted implementation (TLS stack, HPKE library, X-Wing lib).
 */
export const HYBRID_X25519_MLKEM768: Kem = (() => {
  const LABEL = Buffer.from('demo-hybrid-x25519-mlkem768-v1');
  const PQ_PK = 1184; // ML-KEM-768 encapsulation key size
  const PQ_CT = 1088; // ML-KEM-768 ciphertext size

  const combine = (ssPq: Buffer, ssX: Buffer, ctX: Uint8Array, pkX: Uint8Array) =>
    createHash('sha3-256').update(LABEL).update(ssPq).update(ssX).update(ctX).update(pkX).digest();

  return {
    id: 'Hybrid-X25519+ML-KEM-768',
    generateKeyPair() {
      const pq = ML_KEM_768.generateKeyPair();
      const x = X25519_KEM.generateKeyPair();
      return {
        publicKey: Buffer.concat([pq.publicKey, x.publicKey]),
        privateKey: { pq: pq.privateKey, x: x.privateKey, pkX: x.publicKey },
      };
    },
    encapsulate(publicKey) {
      const pkPq = publicKey.subarray(0, PQ_PK);
      const pkX = publicKey.subarray(PQ_PK);
      const pq = ML_KEM_768.encapsulate(pkPq);
      const x = X25519_KEM.encapsulate(pkX);
      return {
        sharedSecret: combine(pq.sharedSecret, x.sharedSecret, x.ciphertext, pkX),
        ciphertext: Buffer.concat([pq.ciphertext, x.ciphertext]),
      };
    },
    decapsulate(privateKey, ciphertext) {
      const sk = privateKey as { pq: unknown; x: unknown; pkX: Uint8Array };
      const ctPq = ciphertext.subarray(0, PQ_CT);
      const ctX = ciphertext.subarray(PQ_CT);
      const ssPq = ML_KEM_768.decapsulate(sk.pq, ctPq);
      const ssX = X25519_KEM.decapsulate(sk.x, ctX);
      return combine(ssPq, ssX, ctX, sk.pkX);
    },
  };
})();
