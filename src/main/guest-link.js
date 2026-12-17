'use strict';

const crypto = require('node:crypto');
const tls = require('node:tls');
const { isUnicastIPv4 } = require('./net-util');

const PREFIX = 'netwiz1-';
const TLS = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-PSK-CHACHA20-POLY1305' };
const TIMEOUT = 8000;
const MAX_MESSAGE = 1024 * 1024;
const isEndpoint = (ip) => ip === '127.0.0.1' || isUnicastIPv4(ip);

function readMessage(socket, timeout) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error('The NetWiz connection timed out.')), timeout);
    const chunks = [];
    let bytes = 0;
    socket.on('data', receive);
    socket.once('error', finish);
    socket.once('close', closed);

    function closed() { finish(new Error('The NetWiz connection closed.')); }
    function finish(error, result) {
      clearTimeout(timer);
      socket.off('data', receive);
      socket.off('error', finish);
      socket.off('close', closed);
      if (error) reject(error);
      else resolve(result);
    }
    function receive(chunk) {
      bytes += chunk.length;
      if (bytes > MAX_MESSAGE) return finish(new Error('The NetWiz message is too large.'));
      chunks.push(chunk);
      if (chunk[chunk.length - 1] !== 10) return;
      try { finish(null, JSON.parse(Buffer.concat(chunks, bytes).toString('utf8'))); }
      catch { finish(new Error('Received an invalid NetWiz message.')); }
    }
  });
}

function decode(code) {
  const text = typeof code === 'string' ? code.trim() : '';
  let entry = null;
  if (text.startsWith(PREFIX) && text.length <= 256 && /^[\w-]+$/.test(text)) {
    try { entry = JSON.parse(Buffer.from(text.slice(PREFIX.length), 'base64url').toString()); }
    catch { /* treat malformed text the same as an invalid code */ }
  }
  if (!isEndpoint(entry?.ip) || !Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535 ||
      typeof entry.key !== 'string' || !/^[0-9a-f]{64}$/.test(entry.key)) {
    throw new Error('Paste the current pairing code from NetWiz inside the VM.');
  }
  return { host: entry.ip, port: entry.port, psk: Buffer.from(entry.key, 'hex') };
}

async function listen(ip, handle) {
  if (!isEndpoint(ip)) throw new Error('Choose an IPv4 address on this PC.');
  const psk = crypto.randomBytes(32);
  const sockets = new Set();
  const server = tls.createServer({ ...TLS, handshakeTimeout: TIMEOUT,
    pskCallback: (_socket, identity) => identity === 'NetWiz' ? psk : null,
  }, async (socket) => {
    try {
      const { method, args } = await readMessage(socket, TIMEOUT);
      const data = await handle(method, args);
      socket.end(JSON.stringify({ ok: true, data }) + '\n');
    } catch (err) {
      socket.end(JSON.stringify({ ok: false, error: err.message }) + '\n');
    }
  });
  server.maxConnections = 16;
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.on('secureConnection', (socket) => socket.on('error', () => {}));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, ip, () => { server.off('error', reject); resolve(); });
  });
  server.unref();
  const code = PREFIX + Buffer.from(JSON.stringify({ ip, port: server.address().port, key: psk.toString('hex') })).toString('base64url');
  return { ip, code, close: () => { server.close(); for (const socket of sockets) socket.destroy(); } };
}

async function request(peer, method, args, timeout = TIMEOUT) {
  const { host, port, psk } = peer;
  // The authenticated PSK cipher is the only enabled suite and uses no certificates.
  const socket = tls.connect({ ...TLS, host, port, rejectUnauthorized: false,
    pskCallback: () => ({ psk, identity: 'NetWiz' }),
  }, () => socket.write(JSON.stringify({ method, args }) + '\n'));
  socket.on('error', () => {});
  try {
    const result = await readMessage(socket, timeout);
    if (!result?.ok) throw new Error(result?.error || 'The guest could not complete the request.');
    return result.data;
  } finally { socket.destroy(); }
}

module.exports = { listen, decode, request };
