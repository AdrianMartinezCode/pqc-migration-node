/**
 * Minimal, dependency-free JWS/JWT (compact serialization) with an algorithm registry.
 *
 * The registry is the "crypto agility" pattern: issuers/verifiers look up algorithms by
 * name, and each verification key is pinned to ONE algorithm (prevents alg-confusion).
 * Migrating ES256 -> ML-DSA becomes: register alg, publish new key in JWKS, flip issuer.
 *
 * ML-DSA JOSE identifiers ("ML-DSA-44/65/87", kty "AKP") follow draft-ietf-cose-dilithium.
 * Ed25519 uses the fully-specified "Ed25519" alg (RFC 9864) instead of the polymorphic "EdDSA".
 *
 * ⚠ Educational: real apps should use a maintained library (e.g. `jose`) once it ships ML-DSA.
 */
import { createHmac, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto';
import { b64url, fromB64url } from './util.ts';

export type JwsAlg = 'HS256' | 'ES256' | 'Ed25519' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';

interface AlgImpl {
  sign(data: Buffer, key: KeyObject | Buffer): Buffer;
  verify(data: Buffer, key: KeyObject | Buffer, sig: Buffer): boolean;
}

const asym = (digest: string | null, dsaEncoding?: 'ieee-p1363'): AlgImpl => ({
  sign: (data, key) => sign(digest, data, dsaEncoding ? { key: key as KeyObject, dsaEncoding } : (key as KeyObject)),
  verify: (data, key, sig) =>
    verify(digest, data, dsaEncoding ? { key: key as KeyObject, dsaEncoding } : (key as KeyObject), sig),
});

export const ALGORITHMS: Record<JwsAlg, AlgImpl> = {
  HS256: {
    sign: (data, key) => createHmac('sha256', key as Buffer).update(data).digest(),
    verify: (data, key, sig) => {
      const expected = createHmac('sha256', key as Buffer).update(data).digest();
      return expected.length === sig.length && timingSafeEqual(expected, sig);
    },
  },
  ES256: asym('sha256', 'ieee-p1363'), // JWS requires raw r||s, not DER
  Ed25519: asym(null),
  'ML-DSA-44': asym(null),
  'ML-DSA-65': asym(null),
  'ML-DSA-87': asym(null),
};

export function signJwt(
  payload: Record<string, unknown>,
  opts: { alg: JwsAlg; kid: string; key: KeyObject | Buffer },
): string {
  const header = b64url(JSON.stringify({ alg: opts.alg, typ: 'JWT', kid: opts.kid }));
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

export function verifyJwt(token: string, trusted: TrustedKey[]): Record<string, unknown> {
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) throw new Error('malformed token');
  const header = JSON.parse(fromB64url(h).toString()) as { alg: JwsAlg; kid: string };
  const tk = trusted.find((k) => k.kid === header.kid);
  if (!tk) throw new Error(`unknown kid "${header.kid}"`);
  if (tk.alg !== header.alg) throw new Error(`alg mismatch: key pinned to ${tk.alg}, token says ${header.alg}`);
  if (!ALGORITHMS[tk.alg].verify(Buffer.from(`${h}.${p}`), tk.key, fromB64url(s))) {
    throw new Error('bad signature');
  }
  const payload = JSON.parse(fromB64url(p).toString()) as Record<string, unknown>;
  if (typeof payload.exp === 'number' && payload.exp < Date.now() / 1000) throw new Error('expired');
  return payload;
}
