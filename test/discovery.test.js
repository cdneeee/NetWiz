'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const d = require('../src/main/discovery');

test('NetBIOS node-status reply yields the computer name and workgroup', () => {
  const q = d.nbnsQuery();
  assert.equal(q.length, 50);
  const names = [['CX-5140', 0x00, 0x0400], ['WORKGROUP', 0x00, 0x8400], ['CX-5140', 0x20, 0x0400]];
  const buf = Buffer.alloc(57 + names.length * 18 + 6);
  q.copy(buf, 0, 0, 2); // same transaction id
  buf[56] = names.length;
  names.forEach(([name, suffix, flags], i) => {
    const off = 57 + i * 18;
    buf.write(name.padEnd(15, ' '), off, 'latin1');
    buf[off + 15] = suffix;
    buf.writeUInt16BE(flags, off + 16);
  });
  assert.deepEqual(d.parseNbns(buf), { name: 'CX-5140', group: 'WORKGROUP' });
  assert.equal(d.parseNbns(Buffer.alloc(10)), null);
});

test('EtherNet/IP ListIdentity reply is decoded', () => {
  const name = '1756-EN2T/D';
  const buf = Buffer.alloc(63 + name.length + 1);
  buf.writeUInt16LE(0x0063, 0);
  buf.writeUInt16LE(1, 24); // one item
  buf.writeUInt16LE(0x000c, 26); // identity item
  buf.set([192, 168, 1, 10], 36);
  buf.writeUInt16LE(1, 48); // vendor: Rockwell
  buf.writeUInt16LE(12, 50);
  buf.writeUInt16LE(166, 52);
  buf[54] = 11; buf[55] = 2;
  buf.writeUInt32LE(0x00c0ffee, 58);
  buf[62] = name.length;
  buf.write(name, 63, 'latin1');
  const out = d.parseEip(buf);
  assert.equal(out.product, '1756-EN2T/D');
  assert.equal(out.vendor, 'Rockwell Automation');
  assert.equal(out.revision, '11.002');
  assert.equal(out.serial, '00C0FFEE');
  assert.equal(out.claimedIp, '192.168.1.10');
});

test('EtherNet/IP parser refuses truncated or hostile lengths', () => {
  const buf = Buffer.alloc(64);
  buf.writeUInt16LE(0x0063, 0);
  buf.writeUInt16LE(1, 24);
  buf.writeUInt16LE(0x000c, 26);
  buf[62] = 200; // claims a 200-byte name in a 64-byte packet
  assert.equal(d.parseEip(buf), null);
  assert.equal(d.parseEip(Buffer.alloc(5)), null);
});

test('Beckhoff ADS search: request shape and reply decoding', () => {
  const req = d.adsSearch('192.168.2.106');
  assert.equal(req.length, 24);
  assert.equal(req.readUInt32LE(0), 0x71146603);
  assert.deepEqual([...req.subarray(12, 18)], [192, 168, 2, 106, 1, 1]);

  const host = Buffer.from('CX-1A2B3C\0', 'latin1');
  const reply = Buffer.alloc(24 + 4 + host.length + 4 + 4);
  reply.writeUInt32LE(0x71146603, 0);
  reply.writeUInt32LE(0x80000001, 8);
  reply.set([5, 26, 43, 60, 1, 1], 12);
  reply.writeUInt32LE(2, 20);
  let pos = 24;
  reply.writeUInt16LE(5, pos); reply.writeUInt16LE(host.length, pos + 2); host.copy(reply, pos + 4); pos += 4 + host.length;
  reply.writeUInt16LE(3, pos); reply.writeUInt16LE(4, pos + 2); reply.set([3, 1], pos + 4); reply.writeUInt16LE(4026, pos + 6);
  assert.deepEqual(d.parseAds(reply), { netId: '5.26.43.60.1.1', hostname: 'CX-1A2B3C', twincat: '3.1.4026' });
  assert.equal(d.parseAds(reply.subarray(0, -1)), null);
  assert.equal(d.parseAds(Buffer.from('not ads at all, just noise.')), null);
});

test('SSDP reply gives the server string', () => {
  const msg = Buffer.from('HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.2.1:5000/desc.xml\r\nSERVER: Linux/5.4 UPnP/1.0 Router/1.0\r\n\r\n');
  assert.deepEqual(d.parseSsdp(msg), { server: 'Linux/5.4 UPnP/1.0 Router/1.0', location: 'http://192.168.2.1:5000/desc.xml' });
  assert.equal(d.parseSsdp(Buffer.from('GET / HTTP/1.1\r\n\r\n')), null);
  assert.deepEqual(d.parseSsdp(Buffer.from('HTTP/1.1 200 OK\r\nSERVER:\r\nLOCATION: http://device/\r\n')), {
    server: null, location: 'http://device/',
  });
  const long = d.parseSsdp(Buffer.from('HTTP/1.1 200 OK\r\nSERVER: ' + 'A'.repeat(300) + '\r\nLOCATION: http://device/' + 'p'.repeat(2048) + '\r\n'));
  assert.equal(long.server.length, 256);
  assert.equal(long.location, null);
});

test('TCP device identification closes at its total deadline even with a partial reply', async (t) => {
  const net = require('node:net');
  const { EventEmitter } = require('node:events');
  const socket = new EventEmitter();
  socket.connect = (_options, ready) => ready();
  socket.write = () => {};
  socket.destroy = t.mock.fn();
  t.mock.method(net, 'Socket', function () { return socket; });
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const check = d.verifyProtocol('192.0.2.1', 'eip', '192.0.2.2');
  t.mock.timers.tick(1200);
  socket.emit('data', Buffer.from([0x63, 0]));
  t.mock.timers.tick(600);
  assert.equal(await check, null);
  assert.equal(socket.destroy.mock.callCount(), 1);
});

test('mDNS reply: host name from an A record, and a compression loop cannot hang it', () => {
  const label = (s) => Buffer.concat([Buffer.from([s.length]), Buffer.from(s)]);
  const name = Buffer.concat([label('printer'), label('local'), Buffer.from([0])]);
  const head = Buffer.alloc(12);
  head.writeUInt16BE(0x8400, 2);
  head.writeUInt16BE(1, 6); // one answer
  const rr = Buffer.alloc(10 + 4);
  rr.writeUInt16BE(1, 0); // A
  rr.writeUInt16BE(1, 2);
  rr.writeUInt16BE(4, 8);
  rr.set([192, 168, 2, 9], 10);
  assert.equal(d.parseMdns(Buffer.concat([head, name, rr])).host, 'printer');

  const loop = Buffer.concat([head, Buffer.from([0xc0, 12]), rr]); // name points at itself
  assert.equal(d.parseMdns(loop), null);
  assert.equal(d.parseMdns(Buffer.concat([head, name, rr.subarray(0, -1)])), null);
  assert.equal(d.parseMdns(d.mdnsQuery()), null);
});
