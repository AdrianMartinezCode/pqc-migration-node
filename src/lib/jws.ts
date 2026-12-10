/**
 * Minimal, dependency-free JWS/JWT (compact serialization) with an algorithm registry.
 *
 * The registry is the "crypto agility" pattern: issuers/verifiers look up algorithms by
 * name, and each verification key is pinned to ONE algorithm and checked to really be a key of
 * that type (RFC 8725 §3.1). Migrating ES256 -> ML-DSA becomes: register alg, publish the new key
 * in the JWKS, flip the issuer.
 *
 * Identifiers:
 *   • ML-DSA: "ML-DSA-44/65/87", JWK kty "AKP" — RFC 9964 (ML-DSA for JOSE and COSE).
 *   • Ed25519: fully-specified "Ed25519" (RFC 9864) instead of the polymorphic "EdDSA".
 *   • Access tokens use typ "at+jwt" (RFC 9068).
 *
 * Verification follows RFC 7515 / 7519 / 8725: exactly three base64url segments, `crit` rejected
 * (we implement no extensions), `typ`, `iss`, `aud`, `exp`, `nbf` all checked.
 *
 * ⚠ Educational: real apps should use a maintained JOSE library once it ships ML-DSA.
 */
import { createHmac, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto';
import { b64url, fromB64url } from './util.ts';

export type JwsAlg = 'HS256' | 'ES256' | 'Ed25519' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

interface AlgImpl {
  sign(data: Buffer, key: KeyObject | Buffer): Buffer;
  verify(data: Buffer, key: KeyObject | Buffer, sig: Buffer): boolean;
  /** Throws if `key` is not a valid key for this algorithm. */
  checkKey(key: KeyObject | Buffer): void;
}

const keyType = (expected: string, curve?: string) => (key: KeyObject | Buffer) => {
  if (Buffer.isBuffer(key)) throw new Error(`expected a ${expected} key object, got raw bytes`);
  const k = key as KeyObject;
  if (k.asymmetricKeyType !== expected) throw new Error(`key is ${k.asymmetricKeyType}, algorithm needs ${expected}`);
  if (curve && k.asymmetricKeyDetails?.namedCurve !== curve) throw new Error(`key curve must be ${curve}`);
};

const asym = (digest: string | null, checkKey: AlgImpl['checkKey'], dsaEncoding?: 'ieee-p1363'): AlgImpl => ({
  sign: (data, key) => sign(digest, data, dsaEncoding ? { key: key as KeyObject, dsaEncoding } : (key as KeyObject)),
  verify: (data, key, sig) =>
    verify(digest, data, dsaEncoding ? { key: key as KeyObject, dsaEncoding } : (key as KeyObject), sig),
  checkKey,
});

export const ALGORITHMS: Record<JwsAlg, AlgImpl> = {
  HS256: {
    sign: (data, key) => createHmac('sha256', key as Buffer).update(data).digest(),
    verify: (data, key, sig) => {
      const expected = createHmac('sha256', key as Buffer).update(data).digest();
      return expected.length === sig.length && timingSafeEqual(expected, sig);
    },
    checkKey: (key) => {
      // RFC 7518 §3.2: the key MUST be at least as long as the hash output (256 bits).
      if (!Buffer.isBuffer(key) || key.length < 32) throw new Error('HS256 needs a secret of at least 32 bytes');
    },
  },
  ES256: asym('sha256', keyType('ec', 'prime256v1'), 'ieee-p1363'), // JWS requires raw r||s, not DER
  Ed25519: asym(null, keyType('ed25519')),
  'ML-DSA-44': asym(null, keyType('ml-dsa-44')),
  'ML-DSA-65': asym(null, keyType('ml-dsa-65')),
  'ML-DSA-87': asym(null, keyType('ml-dsa-87')),
};

export function signJwt(
  payload: Record<string, unknown>,
  opts: { alg: JwsAlg; kid: string; key: KeyObject | Buffer; typ?: string },
): string {
  ALGORITHMS[opts.alg].checkKey(opts.key);
  const header = b64url(JSON.stringify({ alg: opts.alg, typ: opts.typ ?? 'at+jwt', kid: opts.kid }));
  const body = b64url(JSON.stringify(payload));
  const signingInput = Buffer.from(`${header}.${body}`);
  return `${header}.${body}.${b64url(ALGORITHMS[opts.alg].sign(signingInput, opts.key))}`;
}

/** A verification key pinned to exactly one algorithm. */
export interface TrustedKey {
  kid: string;
  alg: JwsAlg;
  key: KeyObject | Buffer;
}

export interface VerifyOptions {
  issuer: string;
  audience: string;
  /** Expected `typ` header. Default "at+jwt" (RFC 9068 access tokens). */
  typ?: string;
  /** Allowed clock skew in seconds for exp/nbf. Default 30. */
  clockToleranceSec?: number;
  /** For tests/demos. Default: now. */
  nowSec?: number;
}

const B64URL = /^[A-Za-z0-9_-]+$/;

export function verifyJwt(token: string, trusted: TrustedKey[], opts: VerifyOptions): Record<string, unknown> {
  // RFC 7515 §7.1: compact JWS = exactly three base64url segments. Reject anything else, so a
  // token has one canonical string form (matters for replay/deny lists keyed on the token).
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every((p) => B64URL.test(p))) throw new Error('malformed token');
  const [h, p, s] = parts as [string, string, string];

  const header = JSON.parse(fromB64url(h).toString()) as Record<string, unknown>;
  if ('crit' in header) throw new Error('unsupported critical header (crit)'); // RFC 7515 §4.1.11
  if (header.typ !== (opts.typ ?? 'at+jwt')) throw new Error(`unexpected typ "${String(header.typ)}"`); // RFC 8725 §3.11

  const tk = trusted.find((k) => k.kid === header.kid);
  if (!tk) throw new Error(`unknown kid "${String(header.kid)}"`);
  if (tk.alg !== header.alg) throw new Error(`alg mismatch: key pinned to ${tk.alg}, token says ${String(header.alg)}`);
  ALGORITHMS[tk.alg].checkKey(tk.key);
  if (!ALGORITHMS[tk.alg].verify(Buffer.from(`${h}.${p}`), tk.key, fromB64url(s))) {
    throw new Error('bad signature');
  }

  // Claims (RFC 7519 §4.1, RFC 8725 §3.8–3.9). Only reached after the signature is valid.
  const claims = JSON.parse(fromB64url(p).toString()) as Record<string, unknown>;
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockToleranceSec ?? 30;
  if (claims.iss !== opts.issuer) throw new Error(`wrong issuer "${String(claims.iss)}"`);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(opts.audience)) throw new Error(`token not meant for audience "${opts.audience}"`);
  if (typeof claims.exp !== 'number') throw new Error('missing or non-numeric exp');
  if (now - skew >= claims.exp) throw new Error('expired'); // invalid "on or after" exp
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number') throw new Error('non-numeric nbf');
    if (now + skew < claims.nbf) throw new Error('not yet valid (nbf)');
  }
  return claims;
}
