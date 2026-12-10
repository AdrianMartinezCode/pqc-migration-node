import { performance } from 'node:perf_hooks';
import type { KeyObject } from 'node:crypto';

export const b64url = (buf: Uint8Array | string): string =>
  Buffer.from(buf).toString('base64url');

export const fromB64url = (s: string): Buffer => Buffer.from(s, 'base64url');

/** Raw public key size in bytes (what actually travels on the wire, without ASN.1/SPKI wrapping). */
export const rawPublicKeySize = (key: KeyObject): number => {
  try {
    return key.export({ format: 'raw-public' } as never).length;
  } catch {
    // RSA has no "raw" export in Node (EC and the PQ/EdDSA/X25519 keys do): fall back to DER SPKI.
    return key.export({ type: 'spki', format: 'der' }).length;
  }
};

export interface BenchResult {
  opsPerSec: number;
  meanMicros: number;
}

/**
 * Tiny micro-benchmark: runs `fn` repeatedly for ~`budgetMs` (at least `minIters` times).
 * Good enough to compare orders of magnitude; not a rigorous benchmark.
 */
export function bench(fn: () => unknown, budgetMs = 300, minIters = 3): BenchResult {
  for (let i = 0; i < 2; i++) fn(); // warm-up
  let iters = 0;
  const start = performance.now();
  let elapsed = 0;
  while (elapsed < budgetMs || iters < minIters) {
    fn();
    iters++;
    elapsed = performance.now() - start;
  }
  return { opsPerSec: (iters / elapsed) * 1000, meanMicros: (elapsed / iters) * 1000 };
}

export const fmtOps = (r: BenchResult): string =>
  r.opsPerSec >= 1000 ? `${(r.opsPerSec / 1000).toFixed(1)}k/s` : `${r.opsPerSec.toFixed(1)}/s`;

export const fmtBytes = (n: number): string => `${n.toLocaleString('en-US')} B`;

export function title(text: string): void {
  const line = '='.repeat(text.length + 4);
  console.log(`\n${line}\n  ${text}\n${line}`);
}

export function section(text: string): void {
  console.log(`\n--- ${text} ---`);
}

/** Print an aligned table without the index column console.table adds. */
export function table(rows: Record<string, string | number>[]): void {
  if (rows.length === 0) return;
  const cols = Object.keys(rows[0]!);
  const widths = cols.map((c) => Math.max(c.length, ...rows.map((r) => String(r[c] ?? '').length)));
  const fmt = (vals: string[]) => vals.map((v, i) => v.padEnd(widths[i]!)).join(' | ');
  console.log(fmt(cols));
  console.log(widths.map((w) => '-'.repeat(w)).join('-|-'));
  for (const r of rows) console.log(fmt(cols.map((c) => String(r[c] ?? ''))));
}

/**
 * Readable preview of binary data. Short values (<= 48 bytes) are printed in full;
 * longer ones show the first and last bytes plus the total length.
 */
export function preview(buf: Uint8Array, encoding: 'hex' | 'base64url' = 'hex'): string {
  const b = Buffer.from(buf);
  if (b.length <= 48) return `${b.toString(encoding)}  (${b.length} B)`;
  return `${b.subarray(0, 24).toString(encoding)}…${b.subarray(-8).toString(encoding)}  (${b.length.toLocaleString('en-US')} B)`;
}

/** Same idea for long strings (tokens, PEMs): keep head and tail. */
export function previewStr(s: string, head = 60, tail = 20): string {
  return s.length <= head + tail + 10 ? s : `${s.slice(0, head)}…${s.slice(-tail)}  (${s.length.toLocaleString('en-US')} chars)`;
}

/** Print aligned "label : value" lines, indented. */
export function kv(pairs: [string, string][], indent = '  '): void {
  const w = Math.max(...pairs.map(([k]) => k.length));
  for (const [k, v] of pairs) console.log(`${indent}${k.padEnd(w)} : ${v}`);
}

export function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
  console.log(`  ✔ ${msg}`);
}
