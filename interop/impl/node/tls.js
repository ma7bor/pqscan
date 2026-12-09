// Node.js side of the TLS interop matrix (node:tls, on Node's bundled OpenSSL).
//
// Usage: node tls.js {server,client} <alg> <port> <keydir>
// <alg> is "default", "group:<TLS group>" or "cert:mldsa65". Exits 3 when Node does not accept <alg>.
'use strict';
const tls = require('node:tls');
const fs = require('node:fs');
const path = require('node:path');

const [mode, alg, port, dir] = process.argv.slice(2);
const opts = { minVersion: 'TLSv1.3' };
let prefix = '';
if (alg.startsWith('group:')) {
  opts.ecdhCurve = alg.slice('group:'.length);
} else if (alg === 'cert:mldsa65') {
  prefix = 'mldsa-';
} else if (alg !== 'default') {
  unsupported(alg);
}

function unsupported(a) {
  console.error('unsupported: ' + a);
  process.exit(3);
}

if (mode === 'server') {
  opts.cert = fs.readFileSync(path.join(dir, prefix + 'server.pem'));
  opts.key = fs.readFileSync(path.join(dir, prefix + 'server.key'));
} else {
  opts.ca = fs.readFileSync(path.join(dir, prefix + 'ca.pem'));
}
try {
  tls.createSecureContext(opts);
} catch (e) {
  console.error(e.message);
  unsupported(alg);
}

if (mode === 'server') {
  const server = tls.createServer(opts, (sock) => sock.end());
  server.on('tlsClientError', (e) => console.error('handshake: ' + e.message));
  server.listen(Number(port), '127.0.0.1');
} else {
  const sock = tls.connect({ ...opts, host: '127.0.0.1', port: Number(port), servername: 'localhost' }, () => {
    sock.end();
    process.exit(0);
  });
  sock.on('error', (e) => {
    console.error(e.message);
    process.exit(1);
  });
}
