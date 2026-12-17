'use strict';
// Active discovery done from Node with plain UDP/TCP sockets (no packet capture
// driver needed). Everything here is bound to one adapter address so we always
// know which wire an answer came from.

const dgram = require('node:dgram');
const net = require('node:net');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- NetBIOS name service -------------------------------------------------

/** "Node status" query. Doubles as the sweep packet: sending it makes Windows ARP. */
function nbnsQuery() {
  const buf = Buffer.alloc(50);
  buf.writeUInt16BE(0x4e57, 0); // transaction id
  buf.writeUInt16BE(1, 4); // one question
  buf[12] = 0x20;
  buf.write('CK' + 'A'.repeat(30), 13, 'ascii'); // encoded "*"
  buf[45] = 0;
  buf.writeUInt16BE(0x0021, 46); // NBSTAT
  buf.writeUInt16BE(0x0001, 48); // IN
  return buf;
}

function parseNbns(buf) {
  if (buf.length < 57 || buf.readUInt16BE(0) !== 0x4e57) return null;
  const count = buf[56];
  let name = null;
  let group = null;
  for (let i = 0; i < count; i++) {
    const off = 57 + i * 18;
    if (off + 18 > buf.length) break;
    const text = buf.toString('latin1', off, off + 15).replace(/[\0 ]+$/, '');
    const suffix = buf[off + 15];
    const isGroup = (buf.readUInt16BE(off + 16) & 0x8000) !== 0;
    if (suffix === 0x00 && !isGroup && !name) name = text;
    if (suffix === 0x00 && isGroup && !group) group = text;
  }
  return name ? { name, group } : null;
}

// ---- EtherNet/IP (Rockwell and friends) ------------------------------------

function eipListIdentity() {
  const buf = Buffer.alloc(24);
  buf.writeUInt16LE(0x0063, 0);
  buf.write('NetWiz', 12, 'ascii'); // sender context, echoed back
  return buf;
}

const EIP_VENDORS = { 1: 'Rockwell Automation', 40: 'WAGO', 47: 'Omron', 48: 'Turck', 90: 'HMS Networks', 108: 'Beckhoff', 283: 'Hilscher', 808: 'SICK', 1251: 'Siemens' };

function parseEip(buf) {
  if (buf.length < 63 || buf.readUInt16LE(0) !== 0x0063) return null;
  if (buf.readUInt16LE(24) < 1 || buf.readUInt16LE(26) !== 0x000c) return null;
  const claimedIp = [buf[36], buf[37], buf[38], buf[39]].join('.');
  const vendorId = buf.readUInt16LE(48);
  const nameLen = buf[62];
  if (63 + nameLen > buf.length) return null;
  return {
    claimedIp,
    vendorId,
    vendor: EIP_VENDORS[vendorId] || null,
    deviceType: buf.readUInt16LE(50),
    productCode: buf.readUInt16LE(52),
    revision: `${buf[54]}.${String(buf[55]).padStart(3, '0')}`,
    serial: buf.readUInt32LE(58).toString(16).toUpperCase().padStart(8, '0'),
    product: buf.toString('latin1', 63, 63 + nameLen).replace(/[^\x20-\x7e]/g, '').trim(),
  };
}

// ---- Beckhoff ADS broadcast search -----------------------------------------

function adsSearch(srcIp) {
  const buf = Buffer.alloc(24);
  buf.writeUInt32LE(0x71146603, 0);
  buf.writeUInt32LE(1, 8); // "who is there?"
  srcIp.split('.').forEach((o, i) => { buf[12 + i] = Number(o); });
  buf[16] = 1; buf[17] = 1; // AMS Net ID = <ip>.1.1
  buf.writeUInt16LE(10000, 18);
  return buf;
}

function parseAds(buf) {
  if (buf.length < 24 || buf.readUInt32LE(0) !== 0x71146603 || buf.readUInt32LE(8) !== 0x80000001) return null;
  const out = { netId: [...buf.subarray(12, 18)].join('.'), hostname: null, twincat: null };
  const tags = buf.readUInt32LE(20);
  let pos = 24;
  for (let i = 0; i < tags; i++) {
    if (pos + 4 > buf.length) return null;
    const id = buf.readUInt16LE(pos);
    const len = buf.readUInt16LE(pos + 2);
    if (pos + 4 + len > buf.length) return null;
    const data = buf.subarray(pos + 4, pos + 4 + len);
    if (id === 5) out.hostname = data.subarray(0, 255).toString('latin1').replace(/\0.*$/s, '').replace(/[^\x20-\x7e]/g, '') || null;
    if (id === 3 && data.length >= 4) out.twincat = `${data[0]}.${data[1]}.${data.readUInt16LE(2)}`;
    pos += 4 + len;
  }
  return out;
}

// ---- SSDP / mDNS ------------------------------------------------------------

const SSDP_SEARCH = Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n', 'ascii');

function parseSsdp(buf) {
  const text = buf.toString('latin1');
  if (!/^(HTTP\/1\.1 200|NOTIFY)/.test(text)) return null;
  const server = /^SERVER:[ \t]*([^\r\n]*)/im.exec(text)?.[1];
  const location = /^LOCATION:[ \t]*([^\s]*)/im.exec(text)?.[1];
  return {
    server: server?.replace(/[\x00-\x1f\x7f-\x9f]/g, '').trim().slice(0, 256) || null,
    location: location && location.length <= 2048 && !/[\x00-\x1f\x7f-\x9f]/.test(location) ? location : null,
  };
}

function mdnsQuery() {
  const head = Buffer.alloc(12);
  head.writeUInt16BE(1, 4);
  const labels = ['_services', '_dns-sd', '_udp', 'local'];
  const name = Buffer.concat([...labels.map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')])), Buffer.from([0])]);
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(12, 0); // PTR
  tail.writeUInt16BE(0x8001, 2); // IN, unicast reply wanted
  return Buffer.concat([head, name, tail]);
}

function readDnsName(buf, start, limit = buf.length) {
  const parts = [];
  let pos = start;
  let end = null;
  let expanded = 1;
  let jumps = 0;
  while (pos < limit) {
    const len = buf[pos];
    if (len === 0) return { name: parts.join('.'), next: end ?? pos + 1 };
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= limit || ++jumps > 32) break;
      const pointer = ((len & 0x3f) << 8) | buf[pos + 1];
      if (pointer >= pos) break;
      if (end === null) end = pos + 2;
      limit = pos;
      pos = pointer;
      continue;
    }
    expanded += len + 1;
    if (len > 63 || expanded > 255 || pos + 1 + len > limit) break;
    parts.push(buf.toString('utf8', pos + 1, pos + 1 + len));
    pos += 1 + len;
  }
  throw new Error('Invalid DNS name.');
}

/** Pull a ".local" host name out of an mDNS reply (from its A/AAAA/SRV records). */
function parseMdns(buf) {
  try {
    if (buf.length < 12 || !(buf[2] & 0x80)) return null;
    const counts = [buf.readUInt16BE(4), buf.readUInt16BE(6), buf.readUInt16BE(8), buf.readUInt16BE(10)];
    let pos = 12;
    for (let i = 0; i < counts[0]; i++) {
      pos = readDnsName(buf, pos).next + 4;
      if (pos > buf.length) return null;
    }
    let host = null;
    const services = new Set();
    for (let i = 0; i < counts[1] + counts[2] + counts[3]; i++) {
      const rr = readDnsName(buf, pos);
      pos = rr.next;
      if (pos + 10 > buf.length) return null;
      const type = buf.readUInt16BE(pos);
      const len = buf.readUInt16BE(pos + 8);
      const data = pos + 10;
      if (data + len > buf.length || (type === 1 && len !== 4) || (type === 28 && len !== 16)) return null;
      if ((type === 1 || type === 28) && /\.local$/i.test(rr.name)) host = host || rr.name.replace(/\.local$/i, '');
      if (type === 33 && len > 6) host = host || readDnsName(buf, data + 6, data + len).name.replace(/\.local$/i, '');
      if (type === 12) {
        const target = readDnsName(buf, data, data + len).name;
        const m = /(_[a-z0-9-]+)\._(tcp|udp)\.local$/i.exec(target);
        if (m) services.add(m[1].slice(1));
      }
      pos = data + len;
    }
    return { host, services: [...services].slice(0, 8) };
  } catch { return null; }
}

// ---- Probe one adapter address ----------------------------------------------

/**
 * From one local address: broadcast the discovery questions, NetBIOS-poke every
 * host in `hosts` (which also forces an ARP for each), and collect what answers.
 * Returns [{ ip, proto, info }].
 */
function probeAdapter({ srcIp, broadcasts, hosts, waitMs = 1600, signal, onHit = () => {} }) {
  return new Promise((resolve) => {
    const found = [];
    const seen = new Set();
    const sock = dgram.createSocket({ type: 'udp4' });
    let closed = false;
    let timer;
    const done = () => {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      try { sock.close(); } catch { /* already closed */ }
      resolve(found);
    };
    const add = (ip, proto, info) => {
      if (!info || seen.size >= 4096 || seen.has(`${ip}|${proto}`)) return;
      seen.add(`${ip}|${proto}`);
      const hit = { ip, proto, info };
      found.push(hit);
      onHit(hit);
    };
    if (signal?.aborted) { done(); return; }
    signal?.addEventListener('abort', done, { once: true });
    sock.on('error', done);
    sock.on('message', (msg, rinfo) => {
      if (rinfo.address === srcIp) return;
      if (rinfo.port === 137) add(rinfo.address, 'nbns', parseNbns(msg));
      else if (rinfo.port === 44818) add(rinfo.address, 'eip', parseEip(msg));
      else if (rinfo.port === 1900) add(rinfo.address, 'ssdp', parseSsdp(msg));
      else if (rinfo.port === 5353) add(rinfo.address, 'mdns', parseMdns(msg));
      else add(rinfo.address, 'ads', parseAds(msg));
    });
    sock.bind(0, srcIp, async () => {
      try {
        sock.setBroadcast(true);
        try { sock.setMulticastInterface(srcIp); sock.setMulticastTTL(1); } catch { /* multicast is optional */ }
        const send = (buf, port, addr) => { if (!closed) sock.send(buf, port, addr, () => {}); };
        const eip = eipListIdentity();
        const ads = adsSearch(srcIp);
        for (const bc of new Set(['255.255.255.255', ...broadcasts])) {
          send(eip, 44818, bc);
          send(ads, 48899, bc);
        }
        send(SSDP_SEARCH, 1900, '239.255.255.250');
        send(mdnsQuery(), 5353, '224.0.0.251');

        const poke = nbnsQuery();
        for (let i = 0; i < hosts.length && !closed; i += 48) {
          if (signal?.aborted) break;
          for (const h of hosts.slice(i, i + 48)) if (h !== srcIp) send(poke, 137, h);
          await sleep(30);
        }
        if (!closed) timer = setTimeout(done, waitMs);
      } catch { done(); }
    });
  });
}

// ---- TCP ---------------------------------------------------------------------

const PORT_NAMES = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 80: 'Web (HTTP)', 102: 'Siemens S7', 443: 'Web (HTTPS)', 445: 'Windows file sharing',
  502: 'Modbus TCP', 1883: 'MQTT', 3389: 'Remote Desktop', 4840: 'OPC UA', 5900: 'VNC', 8080: 'Web (8080)',
  9600: 'Omron FINS', 11740: 'CODESYS', 44818: 'EtherNet/IP', 48898: 'Beckhoff ADS',
};
const COMMON_PORTS = Object.keys(PORT_NAMES).map(Number);

/** One TCP connect attempt: "open", "closed" (host answered with a reset), or "silent". */
function tcpCheck(ip, port, timeoutMs = 800, localAddress) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let settled = false;
    const finish = (state) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ port, state, name: PORT_NAMES[port] || null });
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish('open'));
    sock.once('timeout', () => finish('silent'));
    sock.once('error', (err) => finish(err.code === 'ECONNREFUSED' ? 'closed' : 'silent'));
    sock.connect({ port, host: ip, localAddress: localAddress || undefined });
  });
}

async function tcpScan(ip, ports = COMMON_PORTS, timeoutMs = 800, localAddress) {
  return Promise.all(ports.map((p) => tcpCheck(ip, p, timeoutMs, localAddress)));
}

function exchangeTcp(ip, port, localAddress, request, lengthOf) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let data = Buffer.alloc(0);
    let settled = false;
    const deadline = setTimeout(() => finish(null), 1800);
    function finish(result) {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      socket.destroy();
      resolve(result);
    }
    socket.once('error', () => finish(null));
    socket.once('close', () => finish(null));
    socket.on('data', (chunk) => {
      if (chunk.length + data.length > 8192) { finish(null); return; }
      data = Buffer.concat([data, chunk]);
      const size = lengthOf(data);
      if (size > 8192) finish(null);
      else if (size && data.length >= size) finish(data.subarray(0, size));
    });
    socket.connect({ host: ip, port, localAddress }, () => socket.write(request));
  });
}

function parseModbusIdentity(packet) {
  if (!packet || packet.length < 9 || packet.readUInt16BE(0) !== 1 || packet.readUInt16BE(2) !== 0) return null;
  if (packet[7] === 0xab) return { exception: packet[8] };
  if (packet.length < 14 || packet[7] !== 0x2b || packet[8] !== 0x0e) return null;
  const values = new Map();
  for (let index = 0, offset = 14; index < packet[13]; index += 1) {
    if (offset + 2 > packet.length || offset + 2 + packet[offset + 1] > packet.length) return null;
    const id = packet[offset];
    const end = offset + 2 + packet[offset + 1];
    values.set(id, packet.subarray(offset + 2, end).toString('utf8').replace(/[\u0000-\u001f\u007f]/g, '').trim());
    offset = end;
  }
  return { vendor: values.get(0), model: values.get(5) || values.get(4) || values.get(1), revision: values.get(2) };
}

function queryIdentityUdp(ip, source, port, request, parse) {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => finish(null), 1800);
    function finish(value) {
      clearTimeout(timer);
      try { socket.close(); } catch { /* already closed */ }
      resolve(value);
    }
    socket.once('error', () => finish(null));
    socket.on('message', (packet, sender) => {
      if (sender.address !== ip) return;
      const info = parse(packet);
      if (info) finish(info);
    });
    socket.bind(0, source, () => socket.send(request, port, ip, (err) => { if (err) finish(null); }));
  });
}

async function verifyProtocol(ip, protocol, localAddress, unit = 1) {
  if (protocol === 'ads') return queryIdentityUdp(ip, localAddress, 48899, adsSearch(localAddress), parseAds);
  if (protocol === 'nbns') return queryIdentityUdp(ip, localAddress, 137, nbnsQuery(), parseNbns);
  if (protocol === 'mdns') return queryIdentityUdp(ip, localAddress, 5353, mdnsQuery(), parseMdns);
  if (protocol === 'eip') {
    const packet = await exchangeTcp(ip, 44818, localAddress, eipListIdentity(), (data) => data.length >= 4 ? 24 + data.readUInt16LE(2) : 0);
    return packet && parseEip(packet);
  }
  const request = Buffer.from([0, 1, 0, 0, 0, 5, unit, 0x2b, 0x0e, 1, 0]);
  const packet = await exchangeTcp(ip, 502, localAddress, request, (data) => data.length >= 6 ? 6 + data.readUInt16BE(4) : 0);
  return parseModbusIdentity(packet);
}

module.exports = {
  probeAdapter, tcpScan, tcpCheck, verifyProtocol, COMMON_PORTS, PORT_NAMES,
  // exported for tests
  parseNbns, parseEip, parseAds, parseSsdp, parseMdns, parseModbusIdentity, nbnsQuery, eipListIdentity, adsSearch, mdnsQuery,
};
