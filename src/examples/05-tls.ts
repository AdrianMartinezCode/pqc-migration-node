/**
 * 05 — HTTPS / TLS 1.3: classical X25519 vs hybrid X25519MLKEM768
 *
 * This is the single highest-impact migration and, in Node >= 24.7 with OpenSSL 3.5,
 * it's mostly configuration: the `ecdhCurve` (TLS "supported groups") option.
 *
 *   X25519MLKEM768 = ML-KEM-768 + X25519 hybrid key exchange (RFC 10024, formerly
 *   draft-ietf-tls-ecdhe-mlkem; codepoint 0x11EC). On by default in Chrome, Firefox,
 *   Apple OSes 26 (iOS/macOS), Cloudflare, and OpenSSL 3.5.
 *
 * Two OpenSSL group-list details matter (see SSL_CTX_set1_groups_list(3), OpenSSL 3.5):
 *   • Client: without `*`, only the FIRST group gets a key share. If the server doesn't support
 *     it, the server answers with a HelloRetryRequest (HRR): one extra round trip, and some
 *     servers/middleboxes handle HRR badly. `*` marks every group that should get a key share.
 *   • Server: groups separated by `:` form one "tuple" in which a key share the client already
 *     sent wins over preference order. `/` starts a new, lower-priority tuple, so with
 *     `X25519MLKEM768/X25519:P-256` the server asks (via HRR) for the hybrid instead of silently
 *     settling for a classical X25519 share.
 *
 * Note: the certificate is still classical (ECDSA P-256 here). That's acceptable for now:
 * certificates protect against *active* attackers at handshake time, while the key exchange
 * protects recorded traffic from future decryption (harvest-now-decrypt-later). PQ certificates
 * (ML-DSA in X.509, RFC 9881) are not yet accepted by browsers / public CAs.
 */
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import { performance } from 'node:perf_hooks';
import { generate } from 'selfsigned';
import { startInspectingProxy, type InspectingProxy } from '../lib/tls-inspect.ts';
import { assert, fmtBytes, kv, section, table, title } from '../lib/util.ts';

title('05 — HTTPS: classical vs hybrid post-quantum key exchange');

const pems = await generate([{ name: 'commonName', value: 'localhost' }], {
  keyType: 'ec',
  algorithm: 'sha256',
  days: 1,
} as never);

async function startServer(ecdhCurve: string) {
  const server = https.createServer(
    { key: pems.private, cert: pems.cert, ecdhCurve, minVersion: 'TLSv1.3' },
    (req, res) => {
      const socket = req.socket as tls.TLSSocket;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ message: 'hello over TLS', tls: socket.getProtocol(), cipher: socket.getCipher().name }));
    },
  );
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  // Clients connect through the inspecting proxy so we can see their ClientHellos.
  const proxy = await startInspectingProxy((server.address() as AddressInfo).port);
  return { server, proxy };
}

interface Result {
  group: string;
  ms: number;
  helloSent: number;
  helloReceived: number;
  clientHellos: number;
  keyShares: string;
  protocol: string;
  cipher: string;
  cert: string;
  request: string;
  statusLine: string;
  body: string;
}

/**
 * Makes one HTTPS request over a raw TCP socket we own, so we can count the real bytes on the
 * wire during the TLS handshake (TLSSocket.bytesWritten would only count decrypted app data).
 */
async function request(proxy: InspectingProxy, ecdhCurve?: string): Promise<Result> {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const raw = net.connect(proxy.port, '127.0.0.1');
    const s = tls.connect({
      socket: raw,
      servername: 'localhost',
      ca: pems.cert, // trust our self-signed cert explicitly (no rejectUnauthorized:false)
      ecdhCurve,
    });
    const req = 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n';
    let hs = { sent: 0, received: 0, group: '?', protocol: '?', cipher: '?', cert: '?' };
    s.once('secureConnect', () => {
      const cert = s.getPeerX509Certificate();
      hs = {
        sent: raw.bytesWritten,
        received: raw.bytesRead,
        group: (s.getEphemeralKeyInfo() as { name?: string })?.name ?? '?',
        protocol: s.getProtocol() ?? '?',
        cipher: s.getCipher().name,
        cert: cert
          ? `${cert.subject.replace(/\n/g, ', ')} | key: ${cert.publicKey.asymmetricKeyType} ${cert.publicKey.asymmetricKeyDetails?.namedCurve ?? ''} (classical)`
          : '?',
      };
      s.write(req);
    });
    let response = '';
    s.on('data', (c) => (response += c));
    s.on('end', () => {
      const hellos = proxy.lastClientHellos();
      resolve({
        group: hs.group,
        ms: performance.now() - t0,
        helloSent: hs.sent,
        helloReceived: hs.received,
        clientHellos: hellos.length,
        keyShares: hellos.map((h) => h.keyShares.join(' + ')).join('  ->  '),
        protocol: hs.protocol,
        cipher: hs.cipher,
        cert: hs.cert,
        request: req.trim().replace(/\r\n/g, ' \\r\\n '),
        statusLine: response.split('\r\n')[0] ?? '',
        body: response.split('\r\n\r\n')[1] ?? '',
      });
    });
    s.on('error', reject);
  });
}

const hrrLabel = (r: Result) => (r.clientHellos > 1 ? 'YES (+1 RTT)' : 'no');

// ---------------------------------------------------------------------------------------------
// Server prefers hybrid PQ, still accepts classical clients (no outage for old clients).
const SERVER_GROUPS = 'X25519MLKEM768/X25519:P-256';
const pq = await startServer(SERVER_GROUPS);
console.log(`PQ-ready server, ecdhCurve: "${SERVER_GROUPS}"`);

const clients: { label: string; ecdhCurve?: string }[] = [
  { label: 'legacy client (X25519 only)', ecdhCurve: 'X25519' },
  { label: 'PQ client (X25519MLKEM768 only)', ecdhCurve: 'X25519MLKEM768' },
  { label: 'PQ-capable, classical share first', ecdhCurve: 'X25519:X25519MLKEM768' },
  { label: 'Node default groups', ecdhCurve: undefined },
  { label: 'recommended explicit setting', ecdhCurve: '*X25519MLKEM768:*X25519' },
];

section('Step-by-step: one HTTPS request per client (PQ-ready server)');
const rows = [];
for (const c of clients) {
  await request(pq.proxy, c.ecdhCurve); // warm-up
  const r = await request(pq.proxy, c.ecdhCurve);
  console.log(`\n  [${c.label}]`);
  kv([
    ['client ecdhCurve', c.ecdhCurve ?? '(Node/OpenSSL default list)'],
    ['key shares sent', r.keyShares],
    ['HelloRetryRequest', hrrLabel(r)],
    ['negotiated', `${r.protocol}, ${r.cipher}, key exchange = ${r.group}`],
    ['server certificate', r.cert],
    ['handshake bytes', `client sent ${fmtBytes(r.helloSent)}, received ${fmtBytes(r.helloReceived)}`],
    ['request (encrypted)', r.request],
    ['response', `${r.statusLine}  body=${r.body}`],
  ]);
  rows.push({
    client: c.label,
    'negotiated group': r.group,
    'quantum-safe kx': /MLKEM/i.test(r.group) ? 'yes' : 'NO',
    HRR: hrrLabel(r),
    'handshake bytes ->': fmtBytes(r.helloSent),
    'handshake bytes <-': fmtBytes(r.helloReceived),
  });
  if (c.ecdhCurve === 'X25519:X25519MLKEM768') {
    assert(/MLKEM/.test(r.group), 'server upgrades a PQ-capable client to the hybrid even when its first share is X25519');
  }
}
section('Summary (PQ-ready server)');
table(rows);
pq.proxy.close();
pq.server.close();

// ---------------------------------------------------------------------------------------------
section('Same clients against a server that does NOT support PQ');
const legacy = await startServer('X25519:P-256');
console.log('  legacy server, ecdhCurve: "X25519:P-256"\n');
const legacyRows = [];
for (const ecdhCurve of ['X25519MLKEM768:X25519', undefined, '*X25519MLKEM768:*X25519']) {
  const r = await request(legacy.proxy, ecdhCurve);
  legacyRows.push({
    'client ecdhCurve': ecdhCurve ?? '(default)',
    'key shares per ClientHello': r.keyShares,
    'negotiated group': r.group,
    HRR: hrrLabel(r),
    'handshake bytes ->': fmtBytes(r.helloSent),
  });
}
table(legacyRows);
legacy.proxy.close();
legacy.server.close();

console.log(`
Takeaways:
  • Clients: keep Node's default, or set \`ecdhCurve: '*X25519MLKEM768:*X25519'\`. Avoid
    'X25519MLKEM768:X25519' (no '*'): it sends only the hybrid share, so a classical-only server
    forces a HelloRetryRequest (one extra round trip), as the last table shows.
  • Servers: \`ecdhCurve: 'X25519MLKEM768/X25519:P-256'\` prefers the hybrid even when the client
    leads with X25519, and still serves classical-only clients.
  • Cost: the hybrid share adds ~1.2 KB to the ClientHello and ~1.1 KB to the server's reply.
    Timing on loopback can't show the cost of extra packets/round trips on a real network.
    Some servers/middleboxes break: Cloudflare saw ~0.34% of connections to origins fail, mostly from
    large ClientHellos and broken HelloRetryRequest handling (blog.cloudflare.com/pq-2024, tldr.fail).
  • Most of your TLS likely terminates at a CDN/LB/ingress (Cloudflare, AWS ALB/CloudFront, nginx,
    Envoy). Check THEIR PQ support first; the Node-level setting matters for service-to-service
    TLS, outbound calls (fetch/https to 3rd parties), and self-terminated servers.
  • Check a public endpoint from the CLI (OpenSSL >= 3.5):
      openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null | grep -i 'group'`);
