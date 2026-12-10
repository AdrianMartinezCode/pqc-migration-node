/**
 * 05 — HTTPS / TLS 1.3: classical X25519 vs hybrid X25519MLKEM768
 *
 * This is the single highest-impact migration and, in Node >= 24.7 with OpenSSL 3.5,
 * it's a one-line config change: the `ecdhCurve` (TLS "supported groups") option.
 *
 *   X25519MLKEM768 = ML-KEM-768 + X25519 hybrid key exchange (draft-ietf-tls-ecdhe-mlkem,
 *   codepoint 0x11EC). Already the default in Chrome, Firefox, Safari (iOS 26 / macOS 26),
 *   Cloudflare, and OpenSSL 3.5.
 *
 * Note: the certificate is still classical (ECDSA P-256 here). That's fine for now —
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
import { fmtBytes, kv, section, table, title } from '../lib/util.ts';

title('05 — HTTPS: classical vs hybrid post-quantum key exchange');

const pems = await generate([{ name: 'commonName', value: 'localhost' }], {
  keyType: 'ec',
  algorithm: 'sha256',
  days: 1,
} as never);

// Server: prefer hybrid PQ, still accept classical clients (no outage for old clients).
const SERVER_GROUPS = 'X25519MLKEM768:X25519:P-256';
const server = https.createServer(
  { key: pems.private, cert: pems.cert, ecdhCurve: SERVER_GROUPS, minVersion: 'TLSv1.3' },
  (req, res) => {
    const socket = req.socket as tls.TLSSocket;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ message: 'hello from a PQ-ready server', tls: socket.getProtocol(), cipher: socket.getCipher().name }));
  },
);
await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
const { port } = server.address() as AddressInfo;
console.log(`Server on https://localhost:${port}  (ecdhCurve: "${SERVER_GROUPS}")`);

const clients: { label: string; ecdhCurve?: string }[] = [
  { label: 'legacy client (X25519 only)', ecdhCurve: 'X25519' },
  { label: 'PQ client (X25519MLKEM768 only)', ecdhCurve: 'X25519MLKEM768' },
  { label: 'Node default groups', ecdhCurve: undefined },
];

/**
 * Makes one HTTPS request over a raw TCP socket we own, so we can count the real bytes on the
 * wire during the TLS handshake (TLSSocket.bytesWritten would only count decrypted app data).
 */
async function handshake(ecdhCurve?: string) {
  return new Promise<{
    group: string; ms: number; helloSent: number; helloReceived: number; body: string;
    protocol: string; cipher: string; cert: string; request: string; statusLine: string;
  }>(
    (resolve, reject) => {
      const t0 = performance.now();
      const raw = net.connect(port, '127.0.0.1');
      const s = tls.connect({
        socket: raw,
        servername: 'localhost',
        ca: pems.cert, // trust our self-signed cert explicitly (no rejectUnauthorized:false)
        ecdhCurve,
      });
      const request = 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n';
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
        s.write(request);
      });
      let response = '';
      s.on('data', (c) => (response += c));
      s.on('end', () =>
        resolve({
          group: hs.group,
          ms: performance.now() - t0,
          helloSent: hs.sent,
          helloReceived: hs.received,
          body: response.split('\r\n\r\n')[1] ?? '',
          protocol: hs.protocol,
          cipher: hs.cipher,
          cert: hs.cert,
          request: request.trim().replace(/\r\n/g, ' \\r\\n '),
          statusLine: response.split('\r\n')[0] ?? '',
        }),
      );
      s.on('error', reject);
    },
  );
}

section('Step-by-step: one HTTPS request per client');
const rows = [];
for (const c of clients) {
  await handshake(c.ecdhCurve); // warm-up
  const r = await handshake(c.ecdhCurve);
  console.log(`\n  [${c.label}]`);
  kv([
    ['client offers groups', c.ecdhCurve ?? '(Node/OpenSSL default list)'],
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
    'handshake bytes ->': fmtBytes(r.helloSent),
    'handshake bytes <-': fmtBytes(r.helloReceived),
    'request time': `${r.ms.toFixed(1)} ms`,
  });
}
section('Summary');
table(rows);

section('Probing a server that does NOT support PQ (simulated)');
const legacyServer = https.createServer(
  { key: pems.private, cert: pems.cert, ecdhCurve: 'X25519:P-256' },
  (_req, res) => res.end('ok'),
);
await new Promise<void>((r) => legacyServer.listen(0, '127.0.0.1', r));
const legacyPort = (legacyServer.address() as AddressInfo).port;
await new Promise<void>((resolve) => {
  const s = tls.connect(
    { host: '127.0.0.1', port: legacyPort, servername: 'localhost', ca: pems.cert, ecdhCurve: 'X25519MLKEM768:X25519' },
    () => {
      console.log(`  Client offers X25519MLKEM768:X25519 -> negotiated ${(s.getEphemeralKeyInfo() as { name: string }).name} (graceful fallback)`);
      s.end();
      resolve();
    },
  );
});
legacyServer.close();
server.close();

console.log(`
Takeaways:
  • Turning on PQ TLS in Node: \`ecdhCurve: 'X25519MLKEM768:X25519'\` on servers and clients.
    Keep a classical group in the list so old peers still connect (negotiation picks the best common one).
  • Cost: ~1.1 KB more in the ClientHello and ~1 KB more in the ServerHello, ~no CPU difference.
    Some old middleboxes choke on ClientHellos > 1 packet — test your proxies / WAFs / LBs.
  • Most of your TLS likely terminates at a CDN/LB/ingress (Cloudflare, AWS ALB/CloudFront, nginx,
    Envoy). Check THEIR PQ support first; the Node-level setting matters for service-to-service
    TLS, outbound calls (fetch/https to 3rd parties), and self-terminated servers.
  • Check a public endpoint from the CLI (OpenSSL >= 3.5):
      openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null | grep -i 'group'`);
