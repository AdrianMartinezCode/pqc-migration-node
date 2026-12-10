/** Verifies the local Node.js runtime can run the post-quantum examples. */
import { generateKeyPairSync } from 'node:crypto';
import { title, table } from './lib/util.ts';

title('Environment check');
console.log(`Node.js ${process.version}  |  OpenSSL ${process.versions.openssl}`);

const algos = [
  'x25519', 'ed25519', 'ec', 'rsa',
  'ml-kem-512', 'ml-kem-768', 'ml-kem-1024',
  'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87',
  'slh-dsa-sha2-128s', 'slh-dsa-sha2-128f',
] as const;

const rows = algos.map((a) => {
  try {
    const opts = a === 'ec' ? { namedCurve: 'P-256' } : a === 'rsa' ? { modulusLength: 2048 } : {};
    generateKeyPairSync(a as 'ed25519', opts as never);
    return { algorithm: a, status: 'available' };
  } catch (e) {
    return { algorithm: a, status: `MISSING (${(e as Error).message})` };
  }
});
table(rows);

if (rows.some((r) => r.status !== 'available')) {
  console.error('\nSome algorithms are missing. You need Node >= 24.7 built against OpenSSL >= 3.5.');
  process.exit(1);
}
console.log('\nAll good: native ML-KEM / ML-DSA / SLH-DSA are available, no extra crypto deps needed.');
