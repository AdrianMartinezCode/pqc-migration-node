/**
 * 03 — Signed auth tokens (JWT): ES256 / Ed25519 vs ML-DSA, plus a zero-downtime migration
 *
 * Use case: an auth service issues access tokens, APIs verify them with a JWKS.
 *
 * What changes with PQC:
 *   • The token gets much bigger (ML-DSA signature ≈ 2.4–4.6 KB before base64url).
 *   • HTTP limits start to matter: cookies (~4 KB per cookie), proxies/LBs header limits
 *     (often 8 KB total), Node's own --max-http-header-size (16 KB default).
 *   • HS256 (HMAC) tokens are already quantum-resistant: Grover only halves the effective
 *     key strength, so a 256-bit secret still gives ~128-bit security. The problem is only
 *     *asymmetric* JWTs (RS256/ES256/EdDSA), which is what you use when many services verify.
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { signJwt, verifyJwt, type JwsAlg, type TrustedKey } from '../lib/jws.ts';
import { assert, fmtBytes, fromB64url, kv, previewStr, section, table, title } from '../lib/util.ts';

title('03 — JWT: classical vs post-quantum');

const now = Math.floor(Date.now() / 1000);
const claims = {
  iss: 'https://auth.example.com',
  sub: 'user_8f14e45f',
  aud: 'orders-api',
  scope: 'orders:read orders:write',
  iat: now,
  exp: now + 900,
};

const keys = {
  HS256: randomBytes(32),
  ES256: generateKeyPairSync('ec', { namedCurve: 'P-256' }),
  Ed25519: generateKeyPairSync('ed25519'),
  'ML-DSA-44': generateKeyPairSync('ml-dsa-44'),
  'ML-DSA-65': generateKeyPairSync('ml-dsa-65'),
  'ML-DSA-87': generateKeyPairSync('ml-dsa-87'),
};

const COOKIE_LIMIT = 4096;
const algs: { alg: JwsAlg; quantumSafe: string }[] = [
  { alg: 'HS256', quantumSafe: 'yes (symmetric)' },
  { alg: 'ES256', quantumSafe: 'NO' },
  { alg: 'Ed25519', quantumSafe: 'NO' },
  { alg: 'ML-DSA-44', quantumSafe: 'yes' },
  { alg: 'ML-DSA-65', quantumSafe: 'yes' },
  { alg: 'ML-DSA-87', quantumSafe: 'yes' },
];

const signingKey = (alg: JwsAlg) => {
  const k = keys[alg];
  return Buffer.isBuffer(k) ? k : k.privateKey;
};
const verifyKey = (alg: JwsAlg) => {
  const k = keys[alg];
  return Buffer.isBuffer(k) ? k : k.publicKey;
};

section('Token size per algorithm (same claims)');
const tokens = new Map<JwsAlg, string>();
table(
  algs.map(({ alg, quantumSafe }) => {
    const token = signJwt(claims, { alg, kid: `${alg}-2026`, key: signingKey(alg) });
    tokens.set(alg, token);
    const cookie = `access_token=${token}; HttpOnly; Secure; SameSite=Strict; Path=/`;
    return {
      alg,
      'quantum-safe': quantumSafe,
      'token length': fmtBytes(token.length),
      'fits 4 KB cookie?': cookie.length <= COOKIE_LIMIT ? 'yes' : `NO (${cookie.length} B)`,
    };
  }),
);

section('Input: the claims every token below carries');
console.log(`  ${JSON.stringify(claims)}`);

section('Step-by-step: what each issued token looks like, and what the API gets back');
for (const { alg } of algs) {
  const token = tokens.get(alg)!;
  const [h, p, s] = token.split('.') as [string, string, string];
  const verified = verifyJwt(token, [{ kid: `${alg}-2026`, alg, key: verifyKey(alg) }]);
  console.log(`\n  [${alg}]`);
  kv([
    ['header (decoded)', fromB64url(h).toString()],
    ['header (base64url)', h],
    ['payload (base64url)', previewStr(p, 40, 12)],
    ['signature (base64url)', previewStr(s, 40, 12)],
    ['signature bytes', fmtBytes(fromB64url(s).length)],
    ['full token', previewStr(token, 70, 24)],
    ['verifyJwt() -> claims', `sub=${verified.sub}, scope="${verified.scope}", exp=${verified.exp}`],
  ]);
}

section('Complete ES256 token (classical, for reference)');
console.log(`  ${tokens.get('ES256')}`);
section('Complete ML-DSA-44 token (post-quantum) — paste into jwt.io to see header/payload');
console.log(`  ${tokens.get('ML-DSA-44')}`);

section('JWKS entry for an ML-DSA key (draft-ietf-cose-dilithium: kty "AKP")');
const jwk = keys['ML-DSA-65'].publicKey.export({ format: 'jwk' }) as Record<string, string>;
console.log(`  ${JSON.stringify({ ...jwk, kid: 'ML-DSA-65-2026', use: 'sig', pub: `${jwk.pub!.slice(0, 24)}…(${jwk.pub!.length} chars)` })}`);
console.log(`  (vs ES256 JWK "x"+"y" ≈ 86 chars total)`);

section('Zero-downtime migration: ES256 -> ML-DSA-65');
const es256Key: TrustedKey = { kid: 'ES256-2026', alg: 'ES256', key: verifyKey('ES256') };
const mldsaKey: TrustedKey = { kid: 'ML-DSA-65-2026', alg: 'ML-DSA-65', key: verifyKey('ML-DSA-65') };

const oldToken = tokens.get('ES256')!;
const newToken = signJwt(claims, { alg: 'ML-DSA-65', kid: 'ML-DSA-65-2026', key: signingKey('ML-DSA-65') });

console.log('  Step 1: publish BOTH keys in JWKS; APIs trust both. Issuer still signs ES256.');
const transitionJwks = [es256Key, mldsaKey];
assert(verifyJwt(oldToken, transitionJwks).sub === claims.sub, 'API accepts existing ES256 tokens');
assert(verifyJwt(newToken, transitionJwks).sub === claims.sub, 'API already accepts ML-DSA-65 tokens');

console.log('  Step 2: once every API runs the new code, issuer flips to ML-DSA-65.');
console.log('  Step 3: after max token lifetime (exp) passes, drop the ES256 key from JWKS.');
const finalJwks = [mldsaKey];
try {
  verifyJwt(oldToken, finalJwks);
  assert(false, 'old ES256 token should be rejected');
} catch (e) {
  assert(true, `old ES256 token rejected after cut-over (${(e as Error).message})`);
}

section('Algorithm pinning (defence against alg-confusion / downgrade)');
const forged = signJwt(claims, { alg: 'HS256', kid: 'ML-DSA-65-2026', key: Buffer.from('guess') });
try {
  verifyJwt(forged, finalJwks);
  assert(false, 'forged token should be rejected');
} catch (e) {
  assert(true, `token claiming HS256 with the ML-DSA kid is rejected (${(e as Error).message})`);
}

console.log(`
Takeaways:
  • ML-DSA-44 is the pragmatic choice for tokens in cookies; ML-DSA-65 tokens (~4.6 KB) no longer
    fit a single 4 KB cookie — use the Authorization header, or opaque session ids + server lookup.
  • Pin each kid to one alg and keep a registry => adding a PQ alg is configuration, not a rewrite.
  • Short-lived tokens make signature migration easy: there's no "harvest now" risk for signatures,
    so this can follow your key-exchange (TLS) migration, but long-lived roots/keys should go first.
  • For belt-and-braces during the transition, IETF is standardising composite ML-DSA+ECDSA JOSE
    algorithms (draft-ietf-jose-pq-composite-sigs).`);
