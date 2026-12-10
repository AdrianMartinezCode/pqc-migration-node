/**
 * 03 — Signed auth tokens (JWT): ES256 / Ed25519 vs ML-DSA, plus a zero-downtime migration
 *
 * Use case: an auth service issues access tokens, APIs verify them with a JWKS.
 *
 * What changes with PQC:
 *   • The token gets much bigger (ML-DSA signature ≈ 2.4–4.6 KB before base64url).
 *   • HTTP limits start to matter: cookies (RFC 6265 only guarantees ~4 KB per cookie),
 *     per-header-line limits in proxies (commonly 8 KB: nginx, Apache), and Node's own total
 *     header limit (--max-http-header-size, 16 KB default).
 *   • HS256 (HMAC) tokens are already quantum-resistant: Grover only halves the effective
 *     key strength, so a 256-bit secret still gives ~128-bit security. The problem is only
 *     *asymmetric* JWTs (RS256/ES256/EdDSA), which is what you use when many services verify.
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { signJwt, verifyJwt, type JwsAlg, type TrustedKey, type VerifyOptions } from '../lib/jws.ts';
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

// What the orders API expects from every token.
const VERIFY: VerifyOptions = { issuer: 'https://auth.example.com', audience: 'orders-api' };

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
  const verified = verifyJwt(token, [{ kid: `${alg}-2026`, alg, key: verifyKey(alg) }], VERIFY);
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

section('JWKS entry for an ML-DSA key (RFC 9964: kty "AKP")');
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
assert(verifyJwt(oldToken, transitionJwks, VERIFY).sub === claims.sub, 'API accepts existing ES256 tokens');
assert(verifyJwt(newToken, transitionJwks, VERIFY).sub === claims.sub, 'API already accepts ML-DSA-65 tokens');

console.log('  Step 2: once every API runs the new code, issuer flips to ML-DSA-65.');
console.log('  Step 3: after max token lifetime (exp) passes, drop the ES256 key from JWKS.');
const finalJwks = [mldsaKey];
expectReject('old ES256 token after cut-over', () => verifyJwt(oldToken, finalJwks, VERIFY));

section('The verifier rejects bad tokens (RFC 7515 / 7519 / 8725 checks)');
const mlKid = 'ML-DSA-65-2026';
const mlSign = (payload: Record<string, unknown>, typ?: string) =>
  signJwt(payload, { alg: 'ML-DSA-65', kid: mlKid, key: signingKey('ML-DSA-65'), typ });
const good = mlSign(claims);
// Classic alg-confusion: HMAC "signed" with the PUBLIC key bytes, claiming the ML-DSA kid.
const publicBytes = keys['ML-DSA-65'].publicKey.export({ format: 'raw-public' } as never) as Buffer;
const confused = signJwt(claims, { alg: 'HS256', kid: mlKid, key: publicBytes });
// Hand-built header with an unknown critical extension.
const [, gp, gs] = good.split('.');
const critHeader = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'at+jwt', kid: mlKid, crit: ['urn:x'] })).toString('base64url');
const k44 = generateKeyPairSync('ml-dsa-44');

expectReject('HS256 token signed with the ML-DSA public key (alg confusion)', () => verifyJwt(confused, finalJwks, VERIFY));
expectReject('token for another API (aud)', () => verifyJwt(mlSign({ ...claims, aud: 'billing-api' }), finalJwks, VERIFY));
expectReject('token from another issuer (iss)', () => verifyJwt(mlSign({ ...claims, iss: 'https://evil.example' }), finalJwks, VERIFY));
expectReject('expired token (exp in the past)', () => verifyJwt(mlSign({ ...claims, exp: now - 3600 }), finalJwks, VERIFY));
expectReject('token without exp', () => verifyJwt(mlSign({ ...claims, exp: undefined }), finalJwks, VERIFY));
expectReject('token with string exp', () => verifyJwt(mlSign({ ...claims, exp: String(now + 900) }), finalJwks, VERIFY));
expectReject('token not valid yet (nbf in the future)', () => verifyJwt(mlSign({ ...claims, nbf: now + 3600 }), finalJwks, VERIFY));
expectReject('ID token used as access token (typ)', () => verifyJwt(mlSign(claims, 'JWT'), finalJwks, VERIFY));
expectReject('unknown critical header (crit)', () => verifyJwt(`${critHeader}.${gp}.${gs}`, finalJwks, VERIFY));
expectReject('extra segment appended', () => verifyJwt(`${good}.junk`, finalJwks, VERIFY));
expectReject('junk characters appended', () => verifyJwt(`${good}!!`, finalJwks, VERIFY));
// Config mistake: the JWKS entry says ML-DSA-65 but holds an ML-DSA-44 key. Without a key-type
// check, verify() would silently follow the key and accept weaker ML-DSA-44 signatures.
expectReject('ML-DSA-44 key misconfigured as ML-DSA-65', () =>
  verifyJwt(good, [{ kid: mlKid, alg: 'ML-DSA-65', key: k44.publicKey }], VERIFY),
);
assert(verifyJwt(good, finalJwks, VERIFY).sub === claims.sub, 'and the genuine token still verifies');

function expectReject(label: string, fn: () => unknown): void {
  try {
    fn();
  } catch (e) {
    assert(true, `rejected: ${label}  ->  "${(e as Error).message}"`);
    return;
  }
  assert(false, `should have been rejected: ${label}`);
}

console.log(`
Takeaways:
  • ML-DSA-44 is the pragmatic choice for tokens in cookies; ML-DSA-65 tokens (~4.6 KB) no longer
    fit a single 4 KB cookie — use the Authorization header, or opaque session ids + server lookup.
  • Pin each kid to one alg, check the key really has that type, and keep a registry => adding a
    PQ alg is configuration, not a rewrite. Always validate iss, aud, exp, nbf, typ and crit.
  • Short-lived tokens make signature migration easy: there's no "harvest now" risk for signatures,
    so this can follow your key-exchange (TLS) migration, but long-lived roots/keys should go first.
  • For belt-and-braces during the transition, IETF is standardising composite ML-DSA+ECDSA JOSE
    algorithms (draft-ietf-jose-pq-composite-sigs).`);
