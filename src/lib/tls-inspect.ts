/**
 * A tiny TCP proxy that reads the plaintext TLS records a client sends, so the examples can show
 * what really goes over the wire: how many ClientHellos were sent (2 = HelloRetryRequest, i.e. one
 * extra round trip) and which key shares each ClientHello carried.
 *
 * Only the ClientHello is parsed (it is never encrypted). Assumes each ClientHello fits in one TLS
 * record, which holds for everything in this repo (< 2 KB).
 */
import net from 'node:net';
import type { AddressInfo } from 'node:net';

/** TLS supported-group codepoints (IANA registry) used in this repo. */
const GROUP_NAMES: Record<number, string> = {
  0x0017: 'P-256',
  0x0018: 'P-384',
  0x001d: 'X25519',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
};

export interface ClientHelloInfo {
  /** Key shares in this ClientHello, e.g. ["X25519MLKEM768(1216 B)", "X25519(32 B)"] */
  keyShares: string[];
  bytes: number;
}

export interface InspectingProxy {
  port: number;
  /** ClientHellos seen on the most recent connection. */
  lastClientHellos(): ClientHelloInfo[];
  close(): void;
}

export async function startInspectingProxy(targetPort: number): Promise<InspectingProxy> {
  let lastStream = Buffer.alloc(0);
  const server = net.createServer((client) => {
    const chunks: Buffer[] = [];
    const upstream = net.connect(targetPort, '127.0.0.1');
    client.on('data', (d) => {
      chunks.push(d);
      lastStream = Buffer.concat(chunks);
    });
    client.pipe(upstream).pipe(client);
    const destroy = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on('error', destroy);
    upstream.on('error', destroy);
    client.on('close', destroy);
    upstream.on('close', destroy);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return {
    port: (server.address() as AddressInfo).port,
    lastClientHellos: () => parseClientHellos(lastStream),
    close: () => server.close(),
  };
}

function parseClientHellos(stream: Buffer): ClientHelloInfo[] {
  const hellos: ClientHelloInfo[] = [];
  let off = 0;
  while (off + 5 <= stream.length) {
    const type = stream[off]!;
    const len = stream.readUInt16BE(off + 3);
    const body = stream.subarray(off + 5, off + 5 + len);
    if (type === 22 && body[0] === 1) hellos.push({ keyShares: keyShares(body), bytes: len + 5 });
    off += 5 + len;
  }
  return hellos;
}

function keyShares(hs: Buffer): string[] {
  // Handshake header (4) + legacy_version (2) + random (32)
  let p = 4 + 2 + 32;
  p += 1 + hs[p]!; // legacy_session_id
  p += 2 + hs.readUInt16BE(p); // cipher_suites
  p += 1 + hs[p]!; // legacy_compression_methods
  const extEnd = p + 2 + hs.readUInt16BE(p);
  p += 2;
  while (p + 4 <= extEnd) {
    const extType = hs.readUInt16BE(p);
    const extLen = hs.readUInt16BE(p + 2);
    if (extType === 0x0033) {
      // key_share: client_shares<..> = { group(2), key_exchange<2> }*
      const out: string[] = [];
      let q = p + 4 + 2;
      const end = p + 4 + extLen;
      while (q + 4 <= end) {
        const group = hs.readUInt16BE(q);
        const keyLen = hs.readUInt16BE(q + 2);
        out.push(`${GROUP_NAMES[group] ?? `0x${group.toString(16)}`}(${keyLen} B)`);
        q += 4 + keyLen;
      }
      return out;
    }
    p += 4 + extLen;
  }
  return [];
}
