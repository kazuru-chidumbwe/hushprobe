// Node.js tls client driver. Arms: default (rejectUnauthorized true), permissive
// (rejectUnauthorized false; the caller reads socket.authorized and socket.authorizationError).
'use strict';
const tls = require('tls');
const fs = require('fs');

const [arm, port, name, cafile] = process.argv.slice(2);
if (!['default', 'permissive'].includes(arm)) { console.error('bad arm'); process.exit(2); }
const out = { arm, lib_version: 'node ' + process.version + ' openssl ' + process.versions.openssl,
  returned_error: false, error: '', handshake_done: false, status_signal: false, status: {}, app_ok: false, version: '' };
let printed = false;
function finish() { if (!printed) { printed = true; console.log(JSON.stringify(out)); } }

const sock = tls.connect({ host: '127.0.0.1', port: Number(port), servername: name, ca: [fs.readFileSync(cafile)],
  rejectUnauthorized: arm === 'default' });
sock.setTimeout(30000, () => { sock.destroy(); });
sock.on('secureConnect', () => {
  out.handshake_done = true;
  out.version = sock.getProtocol();
  out.status = { authorized: { value: sock.authorized, text: String(sock.authorizationError || '') } };
  out.status_signal = sock.authorized === false;
  sock.write('ping\n');
});
let buf = '';
sock.on('data', (d) => {
  buf += d.toString();
  if (buf.includes('\n')) { out.app_ok = buf.trim() === 'pong'; sock.end(); }
});
sock.on('error', (e) => {
  if (!out.handshake_done) { out.returned_error = true; out.error = (e.code || '') + ': ' + e.message; }
});
sock.on('close', finish);
