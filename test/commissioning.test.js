'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const link = require('../src/main/link-protocols');
const { parseModbusIdentity } = require('../src/main/discovery');
const { parsePlan, comparePlan, comparisonCsv } = require('../src/main/assets');
const { analyze, command } = require('../src/main/guest-report');
const model = require('../src/main/model');

test('two MACs on one subnet keep separate identities when they claim the same IP', () => {
  const memory = new Map();
  const sighting = { segmentId: 'if:5', ifIndex: 5, ip: '203.0.113.42', verified: true, source: 'arp' };
  model.noteDevice(memory, { ...sighting, mac: '00:11:22:33:44:55' });
  model.noteDevice(memory, { ...sighting, mac: '00:11:22:33:44:56' });
  assert.equal(memory.size, 2);
  assert.equal(model.noteDevice(memory, { ...sighting, source: 'ads', info: { hostname: 'ambiguous' } }), null);
  assert.ok([...memory.values()].every((device) => device.ips[0] === sighting.ip && !device.names.ads));
});

test('PROFINET discovery keeps station, IP and product identity from a reply', () => {
  const fields = Buffer.from('0102000e0000cb00712affffff00cb007101020200080000706c632d3031020300060000002a0301', 'hex');
  const header = Buffer.from('0011223344540011223344558892feff05010000000400000000', 'hex');
  header.writeUInt16BE(fields.length, 24);
  const frame = Buffer.concat([header, fields]);
  const found = link.readFrame(frame);
  assert.equal(found.mac, '00:11:22:33:44:55');
  assert.equal(found.info.station, 'plc-01');
  assert.equal(found.ip, '203.0.113.42');
  assert.equal(found.info.deviceId, 0x0301);
  assert.equal(link.readFrame(frame.subarray(0, -1)), null);
  assert.equal(link.identifyFrame(found.mac, 4).readUInt16BE(14), 0xfefe);
});

test('network inventory bounds device history and discards old ownership records with the address', () => {
  const memory = new Map();
  for (let i = 0; i < 4100; i++) {
    const mac = '02:00:00:00:' + (i >> 8).toString(16).padStart(2, '0') + ':' + (i & 255).toString(16).padStart(2, '0');
    model.noteDevice(memory, { segmentId: 'lan', mac, source: 'arp' });
  }
  assert.ok(memory.size <= 4096);
  let device;
  for (let i = 1; i <= 80; i++) {
    device = model.noteDevice(memory, { segmentId: 'lan', mac: '02:00:00:00:FF:FF', ip: '192.0.2.' + i, verified: true, claim: true });
  }
  assert.equal(device.ips.length, 64);
  for (const history of [device.claims, device.ipSeen, device.ipVerified]) {
    assert.deepEqual(Object.keys(history).sort(), [...device.ips].sort());
  }
});

test('commissioning pairs the reply with the observed requester and transaction', () => {
  const frame = Buffer.alloc(42 + 300);
  Buffer.from('001122334455', 'hex').copy(frame, 6);
  frame.writeUInt16BE(0x0800, 12);
  frame[14] = 0x45;
  frame[23] = 17;
  frame.writeUInt16BE(frame.length - 14, 16);
  frame.writeUInt16BE(68, 34);
  frame.writeUInt16BE(67, 36);
  frame.writeUInt16BE(frame.length - 34, 38);
  Buffer.from([1, 1, 6]).copy(frame, 42);
  frame.writeUInt32BE(0x12345678, 46);
  Buffer.from('001122334455', 'hex').copy(frame, 70);
  frame.write('boot-file', 42 + 108, 'ascii');
  Buffer.from('63825363350101ff', 'hex').copy(frame, 278);
  const { request } = link.readFrame(frame);
  const response = link.bootReply(request, { mac: '00:22:33:44:55:66', ip: '203.0.113.42', sourceIp: '203.0.113.9', prefix: 24 });
  assert.equal(response.subarray(0, 6).toString('hex'), '001122334455');
  assert.equal(response.readUInt32BE(46), 0x12345678);
  assert.equal(response[42], 2);
  assert.equal(response.subarray(42 + 44, 42 + 236).every((byte) => byte === 0), true);
  assert.deepEqual([...response.subarray(58, 62)], [203, 0, 113, 42]);
  assert.equal(response[290], 2);
  assert.equal(response.readUInt16BE(297), 0x3304);
  assert.equal(response.readUInt32BE(299), 3600);
  assert.equal(link.readFrame(frame.subarray(0, -1)).request, undefined);
  frame[283] = 0;
  assert.equal(link.readFrame(frame).request, undefined);
});

test('normal IPv4 traffic can identify the local sender from its headers alone', () => {
  const frame = Buffer.from('0011223344540011223344550800450000140000000040060000cb00712acb007109', 'hex');
  const observation = link.readFrame(frame);
  assert.deepEqual(observation, { mac: '00:11:22:33:44:55', ip: '203.0.113.42', source: 'ipv4' });
  assert.equal(link.readFrame(frame.subarray(0, 33)), null);
});

test('LLDP identifies a sender before it has an observed IPv4 address', () => {
  const frame = Buffer.concat([
    Buffer.from('0180c200000e00112233445588cc02070400112233445504040570303106020078', 'hex'),
    Buffer.from([10, 10]), Buffer.from('Lab switch'),
    Buffer.from('100c0501cb00712a0200000001000000', 'hex'),
  ]);
  assert.deepEqual(link.readFrame(frame), { mac: '00:11:22:33:44:55', ip: null, source: 'lldp',
    info: { name: 'Lab switch', managementIp: '203.0.113.42' } });
  assert.equal(link.readFrame(frame.subarray(0, -1)), null);
});

test('Modbus identification differentiates device data and an exception reply', () => {
  const packet = Buffer.from('00010000000f012b0e0101000001000444656d6f', 'hex');
  assert.equal(parseModbusIdentity(packet)?.vendor, 'Demo');
  assert.deepEqual(parseModbusIdentity(Buffer.from('00010000000301ab01', 'hex')), { exception: 1 });
  assert.equal(parseModbusIdentity(packet.subarray(0, -1)), null);
});

test('IP plan comparison flags a replaced device without losing the expected identity', () => {
  const rows = parsePlan('ip,label,serial\r\n203.0.113.42,"Line 2, PLC",00000042\r\n');
  const device = { ips: ['203.0.113.42'], names: {}, identity: { eip: { serial: '00000084' } }, lastSeen: 1000 };
  const { rows: [result] } = comparePlan({ rows }, [device], 1100);
  assert.equal(result.status, 'replacement');
  assert.equal(result.expected.label, 'Line 2, PLC');
  assert.deepEqual(result.changes, ['serial']);
  const exported = comparisonCsv({ name: 'Line A', rows: [result], extra: [] });
  assert.match(exported, /"Line 2, PLC","203.0.113.42","replacement"/);
  assert.match(comparisonCsv({ name: '=Line A', rows: [result], extra: [] }), /"'=Line A"/);
});

test('guest report distinguishes success, refusal, timeout, and a local policy denial', () => {
  const ip = '203.0.113.42';
  const report = { target: ip, port: 44818, source: '203.0.113.17', route: '203.0.113.0/24' };
  const result = (status) => analyze(JSON.stringify({ ...report, status }), ip, report.port);
  assert.equal(result('Connected').level, 'ok');
  assert.match(result('ConnectionRefused').next, /listening/);
  assert.match(result('TimedOut').next, /selected adapter/);
  assert.match(result('AccessDenied').next, /outbound firewall/);
  assert.throws(() => analyze(JSON.stringify(report), '203.0.113.43', report.port), /different address/);
  assert.match(command(ip, report.port, 'linux'), /socket.create_connection/);
  const vm = { nics: [{ index: 0, ips: ['203.0.113.17'], segmentId: 'wrong' }, { index: 1, ips: [], segmentId: 'expected' }] };
  assert.match(analyze(JSON.stringify({ ...report, status: 'TimedOut' }), ip, report.port, vm, 'expected').title, /adapter 1 instead of adapter 2/);
  assert.equal(analyze(JSON.stringify({ ...report, status: 'Connected' }), ip, report.port, vm, 'expected').level, 'ok');
});
