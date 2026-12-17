'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PsWorker, AdminWorker } = require('../src/main/ps');
const core = require('../src/main/core');
const model = require('../src/main/model');
const vmware = require('../src/main/vmware');
const doctor = require('../src/main/doctor');
const discovery = require('../src/main/discovery');

const eth = '{00000000-0000-0000-0000-000000000016}';
const wifi = '{00000000-0000-0000-0000-000000000015}';
const firstMac = '00:11:22:33:44:50';
const secondMac = '00:11:22:33:44:51';
const plcIp = '192.168.5.242';

function arpFrame(mac, ip, target = '192.168.5.10', operation = 1) {
  const frame = Buffer.alloc(42, 0);
  frame.fill(255, 0, 6);
  const bytes = Buffer.from(mac.replace(/:/g, ''), 'hex');
  bytes.copy(frame, 6);
  frame.writeUInt16BE(0x0806, 12);
  Buffer.from('000108000604', 'hex').copy(frame, 14);
  frame.writeUInt16BE(operation, 20);
  bytes.copy(frame, 22);
  Buffer.from(ip.split('.').map(Number)).copy(frame, 28);
  Buffer.from(target.split('.').map(Number)).copy(frame, 38);
  return frame.toString('base64');
}

function tcpHandshake(from, to, reply = false, ack = 13) {
  const frame = Buffer.alloc(54);
  Buffer.from(to.mac.replace(/:/g, ''), 'hex').copy(frame, 0);
  Buffer.from(from.mac.replace(/:/g, ''), 'hex').copy(frame, 6);
  frame.writeUInt16BE(0x0800, 12);
  frame[14] = 0x45;
  frame[23] = 6;
  Buffer.from(from.ip.split('.').map(Number)).copy(frame, 26);
  Buffer.from(to.ip.split('.').map(Number)).copy(frame, 30);
  frame.writeUInt16BE(from.port, 34);
  frame.writeUInt16BE(to.port, 36);
  frame.writeUInt32BE(12, 38);
  frame.writeUInt32BE(reply ? ack : 0, 42);
  frame[46] = 0x50;
  frame[47] = reply ? 0x12 : 0x02;
  return frame.toString('base64');
}

function bootFrame(mac, type, clientIp = '0.0.0.0', requested = null) {
  const frame = Buffer.alloc(342);
  const bytes = Buffer.from(mac.replace(/:/g, ''), 'hex');
  const source = Buffer.from(clientIp.split('.').map(Number));
  bytes.copy(frame, 6);
  frame.writeUInt16BE(0x0800, 12);
  frame[14] = 0x45;
  frame[23] = 17;
  frame.writeUInt16BE(frame.length - 14, 16);
  source.copy(frame, 26);
  frame.writeUInt16BE(68, 34);
  frame.writeUInt16BE(67, 36);
  frame.writeUInt16BE(frame.length - 34, 38);
  Buffer.from([1, 1, 6]).copy(frame, 42);
  source.copy(frame, 54);
  bytes.copy(frame, 70);
  if (type) {
    const options = [99, 130, 83, 99, 53, 1, type];
    if (requested) options.push(50, 4, ...requested.split('.').map(Number));
    Buffer.from([...options, 255]).copy(frame, 278);
  }
  return frame.toString('base64');
}

test('commissioning offers and acknowledges the selected no-expiry DHCP lease', { timeout: 5000 }, async (t) => {
  let emitWire;
  const replies = [];
  let status = 'Up';
  const offerSent = Promise.withResolvers();
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command, args) {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status, hardware: true, mac: '00:11:22:33:44:16',
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred', origin: 'Manual' }] }], vmware: {}, routes: [] };
    if (command === 'listen') emitWire = this.onEvent;
    if (command === 'send') {
      replies.push(Buffer.from(args.frame, 'base64'));
      offerSent.resolve();
    }
    return [];
  });
  const app = core.create({ live: true });
  t.after(() => app.dispose());
  await app.refresh();
  const input = { ifIndex: 16, mac: firstMac, ip: plcIp, prefix: 24, isolated: true, noExpiry: true };
  emitWire({ event: 'frame', index: 16, bytes: bootFrame(firstMac, 0) });
  await assert.rejects(app.commission(input), /Choose a DHCP requester/);
  assert.equal(replies.length, 0);

  emitWire({ event: 'frame', index: 16, bytes: bootFrame(firstMac, 1) });
  const assignment = app.commission(input);
  await Promise.race([offerSent.promise, assignment]);
  await new Promise(setImmediate);
  emitWire({ event: 'frame', index: 16, bytes: bootFrame(firstMac, 3, '0.0.0.0', plcIp) });
  assert.deepEqual(await assignment, { ip: plcIp, mac: firstMac, type: 'DHCP' });
  assert.deepEqual(replies.map((reply) => reply[290]), [2, 5]);
  assert.ok(replies.every((reply) => reply.readUInt16BE(297) === 0x3304 && reply.readUInt32BE(299) === 0xffffffff));

  emitWire({ event: 'frame', index: 16, bytes: bootFrame(firstMac, 1) });
  const interrupted = assert.rejects(app.commission(input), /link changed/);
  while (replies.length === 2) await new Promise(setImmediate);
  status = 'Disconnected';
  await app.refresh();
  await interrupted;
  assert.equal(replies.length, 3);
});

test('reconnect waits for evidence on that link and proxy replies do not report a conflict', async (t) => {
  let fast = 'Up';
  let snapshotStatus = 'Up';
  let emitWire;
  const address = (ip, prefix) => ({ ip, prefix, v6: false, state: 'Preferred', origin: 'Dhcp' });
  const raw = (ifIndex, guid, name, ip, status) => ({
    ifIndex, guid, name, desc: name, status, hardware: true, media: name,
    addresses: [address(ip, 24)], dhcp: true,
  });
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command) {
    switch (command) {
      case 'snapshot': return { adapters: [
        raw(16, eth, 'Ethernet', '192.168.5.10', snapshotStatus),
        raw(15, wifi, 'Wi-Fi', '192.168.2.133', 'Up'),
      ], vmware: {}, routes: [] };
      case 'neighbors': return [{ ifIndex: 16, mac: firstMac, ip: plcIp, state: 'Reachable' }];
      case 'links': emitWire = this.onEvent; return [{ guid: eth, status: fast }, { guid: wifi, status: 'Up' }];
      default: return null;
    }
  });
  const events = [];
  const app = core.create({ live: true, onUpdate: (event) => events.push(event) });
  t.after(() => app.dispose());
  const mapWhen = async (testState) => {
    for (let i = 0; i < 80; i += 1) {
      const index = events.findIndex((event) => event.kind === 'map' && testState(event.state));
      if (index >= 0) return events.splice(0, index + 1).at(-1).state;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.fail('Expected a current map update');
  };
  const ethernet = (state) => state.adapters.find((adapter) => adapter.ifIndex === 16);
  const initial = await app.refresh();
  assert.equal(initial.devices.find((d) => d.mac === firstMac).present, true);
  assert.ok(emitWire);

  emitWire({ event: 'frame', index: 16, bytes: bootFrame(firstMac, 3, plcIp) });
  assert.equal((await app.refresh(false)).bootRequests.length, 0);
  emitWire({ event: 'frame', index: 16, bytes: bootFrame(secondMac, 3) });
  const requested = await mapWhen((state) => state.bootRequests.some((r) => r.mac === secondMac));
  assert.equal(requested.devices.find((d) => d.mac === secondMac).ip, null);
  assert.equal(requested.bootRequests[0].type, 'DHCP');
  assert.equal(requested.bootRequests[0].canOffer, false);
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, '192.168.5.80') });
  const addressed = await mapWhen((state) => state.devices.some((d) => d.mac === secondMac && d.ip === '192.168.5.80'));
  assert.equal(addressed.bootRequests.length, 0);
  emitWire({ event: 'frame', index: 16, bytes: bootFrame(secondMac, 0) });
  const bootp = await mapWhen((state) => state.bootRequests.some((r) => r.type === 'BOOTP'));
  assert.equal(bootp.bootRequests[0].canOffer, true);

  // The slow Windows snapshot still says Up. Only the fast link read sees the change.
  fast = 'Down';
  emitWire({ event: 'topology' });
  const down = await mapWhen((state) => !ethernet(state).up);
  assert.equal(down.devices.find((d) => d.mac === firstMac).present, false);
  assert.equal(ethernet(down).ipv4.length, 0);
  assert.equal(down.bootRequests.length, 0);
  const offline = await app.check({ ip: plcIp, segmentId: 'if:16' });
  assert.match(offline.pc.summary, /lost its link/);

  fast = 'Up';
  emitWire({ event: 'topology' });
  const up = await mapWhen((state) => ethernet(state).up);
  assert.equal(up.devices.find((d) => d.mac === firstMac).present, false);
  assert.equal(up.bootRequests.length, 0);
  const fromCache = await app.refresh();
  assert.equal(fromCache.devices.find((d) => d.mac === firstMac).present, false);
  snapshotStatus = 'Up';

  // Both a proxy reply and a controller's own address advertisement are observed.
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, plcIp, '192.168.5.10', 2) });
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(firstMac, plcIp) });
  const direct = await mapWhen((state) => state.devices.some((d) => d.mac === firstMac && d.claimedIps.includes(plcIp)));
  assert.equal(direct.devices.find((d) => d.mac === firstMac).present, true);
  assert.equal(direct.issues.some((issue) => issue.owners), false);

  emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, plcIp) });
  const conflict = await mapWhen((state) => state.issues.some((issue) => issue.owners?.length === 2));
  const issue = conflict.issues.find((entry) => entry.owners?.length === 2);
  assert.deepEqual(new Set(issue.owners.map((owner) => owner.mac)), new Set([firstMac, secondMac]));
  assert.match(issue.next, /intended owner/);
});

test('a subnet already assigned to Wi-Fi gets an Ethernet-specific explanation and next step', () => {
  const notice = model.subnetNotice({ up: true, ifIndex: 16 }, { foreign: true, cidr: '192.168.2.0/24', presentCount: 2 }, [
    { ifIndex: 16, name: 'Ethernet', up: true, ipv4: [{ ip: '169.254.78.252', prefix: 16, linkLocal: true }] },
    { ifIndex: 15, name: 'Wi-Fi', up: true, ipv4: [{ ip: '192.168.2.133', prefix: 24 }] },
  ]);
  assert.equal(notice.canJoin, false);
  assert.equal(notice.elsewhere, 'Wi-Fi');
  assert.match(notice.summary, /Ethernet.*169\.254\.78\.252/);
  assert.match(notice.next, /Wi-Fi.*DHCP lease/);
  const join = model.subnetNotice({ up: true, ifIndex: 16 }, { foreign: true, cidr: '192.168.5.0/24', presentCount: 1 }, [
    { ifIndex: 16, name: 'Ethernet', up: true, ipv4: [] },
  ]);
  assert.equal(join.canJoin, true);
  assert.equal(join.next, null);
  assert.equal(model.subnetNotice({ up: false, ifIndex: 16 }, { foreign: true, cidr: '192.168.2.0/24', presentCount: 2 }, []), null);
});

test('quiet devices stay visible until two on-link presence checks miss and return when heard again', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: Date.now() });
  let emitWire;
  let first = true;
  let answering = true;
  const probes = [];
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command, args) {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: {}, routes: [] };
    if (command === 'links') { emitWire = this.onEvent; return [{ guid: eth, status: 'Up' }]; }
    if (command === 'neighbors') {
      if (!first) return [];
      first = false;
      return [{ ifIndex: 16, ip: plcIp, mac: firstMac, state: 'Reachable' }];
    }
    if (command === 'arp') {
      probes.push(args.items);
      return answering ? [{ ifIndex: 16, ip: plcIp, mac: firstMac }] : [];
    }
    return null;
  });
  const app = core.create({ live: true });
  t.after(() => app.dispose());
  const find = async () => (await app.refresh(false)).devices.find((d) => d.ip === plcIp);
  assert.equal((await find()).present, true);

  const tick = async (ms) => { t.mock.timers.tick(ms); await Promise.resolve(); return find(); };
  const stillQuiet = await tick(119999);
  assert.equal(stillQuiet.recentlySeen, false);
  assert.equal(stillQuiet.present, true);
  assert.equal(probes.length, 0);
  const renewed = await tick(1);
  assert.equal(renewed.recentlySeen, true);
  assert.deepEqual(probes, [[{ ifIndex: 16, ip: plcIp }]]);

  answering = false;
  const quiet = await tick(120000);
  assert.equal(quiet.recentlySeen, false);
  assert.equal(quiet.present, true);
  assert.equal((await tick(12000)).present, false);
  assert.equal(probes.length, 3);
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(firstMac, plcIp) });
  assert.equal((await find()).present, true);

  await app.setMonitorOnly({ ifIndex: 16, enabled: true });
  const observedOnly = await tick(120000);
  assert.equal(observedOnly.recentlySeen, false);
  assert.equal(observedOnly.present, true);
  assert.equal(probes.length, 3);

  const plc = { ip: plcIp, mac: firstMac, port: 50001 };
  const remote = { ip: '1.1.1.1', mac: secondMac, port: 443 };
  app.setPlcMark({ deviceId: observedOnly.id, mark: true });
  const frame = (bytes) => emitWire({ event: 'frame', index: 16, bytes });
  frame(tcpHandshake(remote, plc, true));
  assert.equal((await find()).internet, null);
  frame(tcpHandshake(plc, remote));
  frame(tcpHandshake(remote, plc, true, 42));
  assert.equal((await find()).internet, null);
  frame(tcpHandshake(plc, remote));
  frame(tcpHandshake(remote, plc, true));
  assert.equal((await find()).internet.source, plcIp);
});

test('identify queries one device on its own adapter and preserves the selected MAC binding', async (t) => {
  const localIp = '192.168.5.10';
  const probes = [];
  const queries = [];
  let responder = firstMac;
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command, args) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: localIp, prefix: 24, state: 'Preferred' }] }], vmware: {}, routes: [] };
    if (command === 'neighbors') return [{ ifIndex: 16, ip: plcIp, mac: firstMac, state: 'Reachable' },
      { ifIndex: 16, ip: '192.168.5.11', mac: secondMac, state: 'Reachable' }];
    probes.push([command, args]);
    if (command === 'route') return { ifIndex: 16, source: localIp, nextHop: '0.0.0.0' };
    if (command === 'arp') return [{ ifIndex: 16, ip: plcIp, mac: responder }];
    assert.fail(`Unexpected request ${command}`);
  });
  t.mock.method(discovery, 'verifyProtocol', async (ip, protocol, source) => {
    queries.push([ip, protocol, source]);
    return protocol === 'eip' ? { deviceType: 0x0e, vendor: 'Example Automation', product: 'Example PLC', serial: 'DEMO' } : null;
  });
  const app = core.create();
  t.after(() => app.dispose());
  const st = await app.refresh();
  const device = st.devices.find((d) => d.ip === plcIp);
  const request = { id: device.id, ip: plcIp };
  const result = await app.identify(request);
  assert.match(result.message, /Example PLC/);
  assert.equal(result.state.devices.find((d) => d.id === device.id).isPlc, true);
  assert.deepEqual(probes, [['route', { ip: plcIp, ifIndex: 16 }], ['arp', { items: [{ ifIndex: 16, ip: plcIp }], threads: 1 }]]);
  assert.deepEqual(queries, ['nbns', 'mdns', 'ads', 'eip', 'modbus'].map((protocol) => [plcIp, protocol, localIp]));

  responder = secondMac;
  await assert.rejects(app.identify(request), /selected device did not answer/);
  assert.equal(queries.length, 5);
  await app.setMonitorOnly({ ifIndex: 16, enabled: true });
  await assert.rejects(app.identify(request), /Monitor only/);
  assert.equal(probes.length, 4);
});

test('a bridged VM keeps its last IPv4 and can show its device path without a matching host address', async (t) => {
  const vmx = 'C:\\VMs\\Guest.vmx';
  const vmIp = '192.168.5.16';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netwiz-guest-'));
  const dataFile = path.join(dir, 'settings.json');
  fs.writeFileSync(dataFile, JSON.stringify({ monitorOnly: [eth] }));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  let emitWire;
  let neighbors = [{ ifIndex: 16, ip: vmIp, mac: firstMac, state: 'Reachable' }];
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Guest', exists: true, running: true,
    nics: [{ index: 2, vmnet: 2, mac: firstMac, startConnected: true }] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command) {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Machine cable', status: 'Up', hardware: true,
      addresses: [{ ip: '169.254.78.252', prefix: 16, state: 'Preferred', origin: 'WellKnown' }] }],
    vmware: { bridge: [{ guid: eth, vmnet: 2 }] }, routes: [] };
    if (command === 'neighbors') return neighbors;
    if (command === 'links') { emitWire = this.onEvent; return [{ guid: eth, status: 'Up' }]; }
    assert.ok(['listen', 'route'].includes(command), `Unexpected worker call ${command}`);
    return null;
  });
  let app = core.create({ dataFile });
  t.after(() => app.dispose());
  const nic = (state) => state.vms[0].nics[0];
  assert.deepEqual(nic(await app.refresh()).ips, [vmIp]);
  neighbors = [{ ifIndex: 16, ip: vmIp, mac: firstMac, state: 'Stale' },
    { ifIndex: 16, ip: 'fe80::4', mac: firstMac, v6: true, state: 'Reachable' }];
  t.mock.timers.tick(91000);
  const aged = await app.refresh();
  assert.equal(aged.devices.find((d) => d.mac === firstMac).present, true);
  assert.deepEqual(nic(aged).ips, []);
  assert.deepEqual(nic(aged).lastIps, [vmIp]);
  app.dispose();

  neighbors = [];
  app = core.create({ dataFile, live: true });
  const reopened = await app.refresh();
  assert.deepEqual(nic(reopened).ips, []);
  assert.deepEqual(nic(reopened).lastIps, [vmIp]);
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, plcIp) });
  const historical = await app.check({ ip: plcIp, segmentId: 'if:16' });
  assert.match(historical.pc.summary, /Monitor only/);
  assert.match(historical.vms[0].summary, /Last observed guest IPv4 192\.168\.5\.16/);
  assert.deepEqual(historical.vms[0].fixes, []);

  const ipv4 = Buffer.alloc(34);
  Buffer.from(firstMac.replace(/:/g, ''), 'hex').copy(ipv4, 6);
  ipv4.writeUInt16BE(0x0800, 12);
  ipv4[14] = 0x45;
  Buffer.from(vmIp.split('.').map(Number)).copy(ipv4, 26);
  emitWire({ event: 'frame', index: 16, bytes: ipv4.toString('base64') });
  const direct = await app.check({ ip: plcIp, segmentId: 'if:16' });
  assert.deepEqual(nic(direct.state).ips, [vmIp]);
  assert.equal(direct.vms[0].statusLabel, 'Direct path found');

  const args = { ip: plcIp, port: 48898, vmx, segmentId: 'if:16' };
  const report = { target: plcIp, port: args.port, source: '192.168.5.27', status: 'Connected' };
  assert.equal(app.guestDiagnostic({ ...args, report: JSON.stringify({ ...report, mac: secondMac }) }).state, undefined);
  const verified = app.guestDiagnostic({ ...args, report: JSON.stringify({ ...report, mac: firstMac.replace(/:/g, '-') }) });
  assert.match(verified.detail, /Recorded for Adapter 3/);
  assert.ok(nic(verified.state).ips.includes(report.source));

  const { command } = app.checkGuestInternet({ vmx, os: 'windows' });
  const [, token] = /\$token = '([a-f0-9]+)'/.exec(command);
  const internet = { test: 'netwiz-internet', token, checks: [[0, `200 ${report.source}`]], macs: [firstMac] };
  assert.throws(() => app.checkGuestInternet({ vmx, report: JSON.stringify({ ...internet, macs: [secondMac] }) }), /different VM/);
  assert.throws(() => app.checkGuestInternet({ vmx, report: JSON.stringify({ ...internet, token: 'old' }) }), /current VM test/);
  const checked = app.checkGuestInternet({ vmx, report: JSON.stringify(internet) });
  assert.equal(checked.vms[0].internet.label, 'Internet working');
  assert.match(checked.vms[0].internet.summary, /using adapter 3/);
  assert.equal((await app.refresh(false)).vms[0].internet.source, report.source);

  const linux = app.checkGuestInternet({ vmx, os: 'linux' });
  const [, newToken] = /python3 - '([a-f0-9]+)'/.exec(linux.command);
  const failed = app.checkGuestInternet({ vmx, report: JSON.stringify({ ...internet, token: newToken, checks: [[6, '000'], [6, '000']] }) });
  assert.equal(failed.vms[0].internet.label, 'Internet check failed');
  assert.match(failed.vms[0].internet.next, /Check DNS/);

  const changeNic = t.mock.method(vmware, 'setRunningNic', async () => {});
  const action = { type: 'setNicConnected', vmx, nic: 2, live: true };
  assert.equal((await app.apply({ ...action, connected: false })).ok, true);
  const disconnected = await app.refresh(false);
  assert.equal(nic(disconnected).runtimeConnected, false);
  assert.equal(nic(disconnected).state, 'dead');
  assert.equal(disconnected.vms[0].internet, undefined);
  await app.apply({ ...action, connected: true });
  assert.equal(nic(await app.refresh(false)).runtimeConnected, true);
  assert.deepEqual(changeNic.mock.calls.map((call) => call.arguments.slice(1)), [[vmx, 2, false], [vmx, 2, true]]);
});

test('background identification retries late EtherNet/IP on the observed adapter with overlapping link-local subnets', async (t) => {
  const deviceIp = '169.254.60.230';
  const otherIp = '169.254.90.80';
  const sources = new Map([[41, '169.254.60.12'], [77, '169.254.90.11']]);
  const raw = (ifIndex, guid, name, ip) => ({ ifIndex, guid, name, status: 'Up', hardware: true,
    addresses: [{ ip, prefix: 16, state: 'Preferred', origin: 'WellKnown' }] });
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  const routes = [];
  t.mock.method(PsWorker.prototype, 'call', async (command, { ip, ifIndex } = {}) => {
    if (command === 'snapshot') return { adapters: [raw(41, eth, 'Machine cable', sources.get(41)), raw(77, wifi, 'USB Ethernet', sources.get(77))], vmware: {}, routes: [] };
    if (command === 'neighbors') return [{ ifIndex: 41, mac: firstMac, ip: deviceIp, state: 'Reachable' },
      { ifIndex: 77, mac: secondMac, ip: otherIp, state: 'Reachable' }];
    if (command === 'route') {
      routes.push([ip, ifIndex]);
      const selected = ifIndex ?? 77;
      return { ifIndex: selected, source: sources.get(selected), nextHop: '0.0.0.0' };
    }
    return [];
  });
  const calls = [];
  let eipAttempts = 0;
  t.mock.method(discovery, 'verifyProtocol', async (ip, protocol, source) => {
    calls.push([ip, protocol, source]);
    if (ip === deviceIp && protocol === 'eip' && ++eipAttempts >= 2) return { deviceType: 0x0e, vendor: 'Example Automation', product: 'Example PLC' };
    return protocol === 'modbus' ? { vendor: 'Example', model: 'Meter' } : null;
  });
  let latest;
  const app = core.create({ live: true, onUpdate: (event) => { if (event.kind === 'map') latest = event.state; } });
  t.after(() => app.dispose());
  await app.setMonitorOnly({ ifIndex: 77, enabled: true });
  async function waitForModel(predicate) {
    for (let i = 0; i < 225 && !predicate(); i++) await new Promise((resolve) => setTimeout(resolve, 20));
    assert.ok(predicate());
  }
  await waitForModel(() => latest?.devices.some((d) => d.mac === firstMac && d.isPlc));
  assert.deepEqual(routes, [[deviceIp, 41], [deviceIp, 41]]);
  assert.deepEqual(calls, ['ads', 'eip', 'modbus', 'ads', 'eip'].map((protocol) => [deviceIp, protocol, sources.get(41)]));
  assert.equal(latest.devices.find((d) => d.mac === firstMac).label, 'Example PLC');
  await app.setMonitorOnly({ ifIndex: 77, enabled: false });
  await waitForModel(() => latest?.devices.some((d) => d.mac === secondMac && d.hardware.model === 'Meter'));
  assert.equal(latest.devices.find((d) => d.mac === secondMac).isPlc, false);
  assert.deepEqual(calls.filter(([ip]) => ip === otherIp), ['ads', 'eip', 'modbus'].map((protocol) => [otherIp, protocol, sources.get(77)]));
  assert.equal(calls.filter(([ip]) => ip === deviceIp).length, 5);
  const manual = await app.verifyService({ ip: deviceIp, segmentId: 'if:41', mac: firstMac, protocol: 'eip' });
  assert.equal(manual.ok, true);
  assert.deepEqual(routes.at(-1), [deviceIp, 41]);
});

test('a fast ADS answer classifies a device while its other identity queries are pending', async (t) => {
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Lab', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: {}, routes: [] };
    if (command === 'neighbors') return [{ ifIndex: 16, ip: plcIp, mac: firstMac, state: 'Reachable' }];
    if (command === 'route') return { ifIndex: 16, source: '192.168.5.10', nextHop: '0.0.0.0' };
    return [];
  });
  const otherProtocols = Promise.withResolvers();
  t.after(() => otherProtocols.resolve(null));
  t.mock.method(discovery, 'verifyProtocol', (_ip, protocol) => protocol === 'ads'
    ? Promise.resolve({ hostname: 'Fast PLC', twincat: '3.1.4026' }) : otherProtocols.promise);
  let observed;
  const app = core.create({ live: true, onUpdate: (event) => { if (event.kind === 'map') observed = event.state.devices[0]; } });
  t.after(() => app.dispose());
  await app.refresh();
  for (let i = 0; i < 50 && !observed?.isPlc; i++) await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(observed?.label, 'Fast PLC');
  assert.equal(observed?.plcEvidence, 'ads');
});

test('VM address planning uses the target wire and every observed guest address', async (t) => {
  const vmx = 'C:\\VMs\\Adapter choices.vmx';
  const targetIp = '169.254.21.70';
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Adapter choices', exists: true, running: true, guestOS: 'windows11-64',
    nics: [{ index: 0, vmnet: 8, mac: '00:11:22:33:44:66', startConnected: true }, { index: 2, vmnet: 2, mac: firstMac, startConnected: true }] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  let neighbors = [{ ifIndex: 16, ip: '192.168.5.16', mac: firstMac, state: 'Reachable' }, { ifIndex: 16, ip: targetIp, mac: secondMac, state: 'Reachable' }];
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Lab wire', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: { bridge: [{ guid: eth, vmnet: 2 }] }, routes: [] };
    if (command === 'neighbors') return neighbors;
    return [];
  });
  const app = core.create();
  t.after(() => app.dispose());
  const initial = await app.refresh();
  const found = initial.devices.find((d) => d.ip === targetIp);
  assert.equal(found.isPlc, false);
  const args = { vmx, nicIndex: 0, deviceId: found.id };
  const plan = await app.planGuestAddress(args);
  assert.deepEqual([plan.nicIndex, plan.mac, plan.ip, plan.prefix], [2, firstMac, '169.254.21.250', 24]);
  assert.match(plan.command, /add address.*store=active/);
  const smaller = await app.planGuestAddress({ ...args, address: '169.254.21.75', prefix: '255.255.255.240' });
  assert.deepEqual([smaller.ip, smaller.prefix], ['169.254.21.75', 28]);
  await assert.rejects(app.planGuestAddress({ ...args, address: targetIp }), /unused address/);
  neighbors = [neighbors[0], { ifIndex: 16, ip: '169.254.21.249', mac: firstMac, state: 'Reachable' }, neighbors[1]];
  await app.refresh();
  assert.equal((await app.planGuestAddress(args)).already, true);
});

test('the VM card can use the address the helper found and a fresh guest inventory replaces stale observations', async (t) => {
  const vmx = 'C:\\VMs\\Beckhoff.vmx';
  const vmciCid = 41264222;
  const target = '192.168.0.1';
  const seen = '169.254.145.250';
  const assigned = '192.168.0.249';
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({
    vmx, vmciCid, name: 'Beckhoff', exists: true, running: true,
    nics: [{ index: 2, vmnet: 2, mac: firstMac, startConnected: true }],
  }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up',
      hardware: true, addresses: [{ ip: '169.254.78.252', prefix: 16, state: 'Preferred' }] }],
    vmware: { bridge: [{ guid: eth, vmnet: 2 }] }, routes: [] };
    if (command === 'neighbors') return [
      { ifIndex: 16, ip: seen, mac: firstMac, state: 'Reachable' },
      { ifIndex: 16, ip: target, mac: secondMac, state: 'Reachable' },
    ];
    return [];
  });
  const app = core.create();
  t.after(() => app.dispose());
  const initial = await app.refresh();
  const args = { vmx, nicIndex: 2, deviceId: initial.devices.find((device) => device.ip === target).id };
  const proposal = (await app.planVmConnection(args)).address;
  assert.equal(proposal.ip, '192.168.0.250');
  const confirmed = app.noteGuestAddress(proposal, { ip: assigned, prefix: 24, already: true, targetReplied: true });
  assert.deepEqual(confirmed.vms[0].nics[0].ips, [seen, assigned]);
  assert.deepEqual(confirmed.vms[0].nics[0].observedIps, [seen]);
  assert.deepEqual((await app.planVmConnection(args)).address.currentAddress, { ip: assigned, prefix: 24 });
  const rows = [{ mac: firstMac, addresses: [
    { ip: assigned, prefix: 24 }, { ip: '192.168.5.16', prefix: 24 }, { ip: 'fe80::10', prefix: 64 },
  ] }];
  assert.equal(app.noteGuestAddresses(vmx, vmciCid + 1, rows), confirmed);
  const reported = app.noteGuestAddresses(vmx, vmciCid, rows);
  assert.deepEqual(reported.vms[0].nics[0].ips, [assigned, '192.168.5.16']);
  assert.deepEqual(reported.vms[0].nics[0].addresses, rows[0].addresses);
  assert.deepEqual(reported.vms[0].nics[0].observedIps, [seen]);
  assert.equal(app.noteGuestAddresses(vmx, vmciCid, rows), reported);
  const cleared = app.noteGuestAddresses(vmx, vmciCid, [{ mac: firstMac, addresses: [] }]);
  assert.deepEqual(cleared.vms[0].nics[0].ips, []);
  assert.equal((await app.planVmConnection(args)).address.already, undefined);
});

test('a PC and bridged VM on different subnets can plan a temporary address in either direction', async (t) => {
  const vmx = 'C:\\VMs\\Guest.vmx';
  const guestIp = '192.168.0.249';
  const hostIp = '169.254.78.252';
  const hostMac = '00:11:22:33:44:61';
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Guest', exists: true, running: true, guestOS: 'windows11-64',
    nics: [{ index: 2, vmnet: 2, mac: firstMac, startConnected: true }] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true, mac: hostMac,
      addresses: [{ ip: hostIp, prefix: 16, state: 'Preferred', origin: 'WellKnown' }] }], vmware: { bridge: [{ guid: eth, vmnet: 2 }] }, routes: [] };
    if (command === 'neighbors') return [{ ifIndex: 16, ip: guestIp, mac: firstMac, state: 'Reachable' },
      { ifIndex: 16, ip: '192.168.0.250', mac: secondMac, state: 'Reachable' }];
    return [];
  });
  const app = core.create();
  t.after(() => app.dispose());
  await app.refresh();

  const hostArgs = { adapterGuid: eth, vmx, nicIndex: 2, guestIp };
  assert.deepEqual(await app.planHostAddressForVm(hostArgs), { ip: '192.168.0.248', prefix: 24 });
  const guestArgs = { hostAdapterGuid: eth, vmx, nicIndex: 2 };
  const planned = await app.planGuestAddress(guestArgs);
  assert.deepEqual([planned.ip, planned.prefix, planned.target, planned.targetMac, planned.mac],
    ['169.254.78.250', 16, hostIp, hostMac, firstMac]);
  assert.match(planned.command, /169\.254\.78\.250 255\.255\.0\.0 store=active/);
  await assert.rejects(app.planGuestAddress({ ...guestArgs, nicIndex: 0 }), /same network/);
  await app.setMonitorOnly({ ifIndex: 16, enabled: true });
  await assert.rejects(app.planHostAddressForVm(hostArgs), /active changes/);
});

test('the VM connection workflow follows a copied VM from bridge setup to a verified subnet plan', async (t) => {
  const vmx = 'C:\\VMs\\Imported Guest.vmx';
  let bridged = false;
  let running = true;
  let attached = false;
  let connected = false;
  const otherMac = '00:11:22:33:44:66';
  t.mock.method(vmware, 'readInventory', async () => running ? [] : [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set(running ? [vmx] : []));
  t.mock.method(vmware, 'loadVm', async (entry, powered) => {
    assert.equal(entry.vmx, vmx);
    assert.equal(powered.has(vmx.toLowerCase()), running);
    return { vmx, name: 'Imported Guest', exists: true, running, locked: false, guestOS: 'windows11-64', vmciCid: 41264222,
      nics: [
        { index: 0, vmnet: 8, mac: otherMac, startConnected: true },
        ...(attached ? [{ index: 1, vmnet: 2, mac: firstMac, startConnected: connected }] : []),
      ] };
  });
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  let neighbors = [{ ifIndex: 16, ip: plcIp, mac: secondMac, state: 'Reachable' }];
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: '169.254.5.20', prefix: 16, state: 'Preferred' }] }],
      routes: [], vmware: { installPath: 'C:\\VMware', bridge: bridged ? [{ guid: eth, vmnet: 2 }] : [] } };
    if (command === 'neighbors') return neighbors;
    return [];
  });
  t.mock.method(vmware, 'editVmx', async (_path, edit) => {
    const text = edit('ethernet0.present = "TRUE"\nethernet0.connectionType = "nat"\n');
    assert.match(text, /ethernet1.vnet = "VMnet2"/);
    assert.match(text, /ethernet0.connectionType = "nat"/);
    attached = connected = true;
    return { changed: true, backup: 'fixture.bak' };
  });
  const app = core.create();
  t.after(() => app.dispose());
  const state = await app.refresh();
  assert.ok(state.vms.some((vm) => vm.vmx === vmx && vm.running));
  const args = { vmx, nicIndex: 0, deviceId: state.devices.find((device) => device.ip === plcIp).id, refresh: true };
  assert.equal((await app.planVmConnection(args)).step, 'bridge');
  bridged = true;
  const live = await app.planVmConnection(args);
  assert.deepEqual([live.step, live.vmnet, live.action], ['adapter', 2, null]);
  running = false;
  const offline = await app.planVmConnection(args);
  assert.deepEqual([offline.step, offline.vmnet, offline.action.type], ['adapter', 2, 'addNic']);
  await assert.rejects(app.prepareVmConnection({ ...args, step: 'adapter', vmnet: 0 }), /path changed/);
  assert.equal((await app.prepareVmConnection({ ...args, step: 'adapter', vmnet: 2 })).ok, true);
  assert.equal((await app.planVmConnection(args)).step, 'boot');
  running = true;
  connected = false;
  const disconnected = await app.planVmConnection(args);
  assert.equal(disconnected.step, 'reconnect');
  assert.equal(disconnected.action.nic, 1);
  connected = true;
  const address = await app.planVmConnection(args);
  assert.deepEqual([address.step, address.address.nicIndex, address.address.vmnet, address.address.target], ['address', 1, 2, plcIp]);
  neighbors = [...neighbors, { ifIndex: 16, ip: '192.168.5.250', mac: firstMac, state: 'Reachable' }];
  const ready = await app.planVmConnection(args);
  assert.equal(ready.address.already, true);
});

test('shared sightings display off-subnet devices and a guest address is applied through the local helper', async (t) => {
  const guestMac = '00:11:22:33:44:60';
  const target = '169.254.12.40';
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  const addresses = [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }];
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Machine port', status: 'Up', hardware: true,
      mac: guestMac, addresses }], vmware: {}, routes: [] };
    if (command === 'arp') return [{ ifIndex: 16, mac: firstMac, ip: target }];
    return [];
  });
  const admin = t.mock.method(AdminWorker.prototype, 'call', async (_operation, args) => {
    addresses.push({ ip: args.Ip, prefix: args.Prefix, state: 'Preferred', origin: 'Manual', store: 'ActiveStore' });
    return { ok: true };
  });
  const app = core.create();
  t.after(() => app.dispose());
  await app.refresh();
  app.receiveHostSightings([{ adapterMac: guestMac, rows: [{ mac: firstMac, ip: target, label: 'Host found PLC', isPlc: true, request: 'DHCP' }] }]);
  const { devices, segments } = await app.refresh(false);
  assert.deepEqual(devices.map((d) => [d.ip, d.isPlc, d.present, d.seenFromHost, d.hostRequest]), [[target, true, false, true, 'DHCP']]);
  assert.ok(segments[0].subnets.some((zone) => zone.cidr === '169.254.12.0/24' && zone.notice?.canJoin));
  const result = await app.applyGuestAddress({ mac: guestMac, ip: '169.254.12.249', prefix: 24, target, targetMac: firstMac });
  assert.equal(result.adapter, 'Machine port');
  assert.equal(result.targetReplied, true);
  assert.deepEqual(admin.mock.calls.map(({ arguments: [op, args] }) => [op, args]),
    [['addIp', { IfIndex: 16, Ip: '169.254.12.249', Prefix: 24, AdapterGuid: eth }]]);
  app.receiveHostSightings([]);
  const verified = (await app.refresh(false)).devices[0];
  assert.equal(verified.present, true);
  assert.equal(verified.seenFromHost, undefined);
});

test('temporary address changes and undo dispatch through the current admin helper', async (t) => {
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => command === 'snapshot' ? {
    adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred', origin: 'Dhcp' }] }], vmware: {}, routes: [],
  } : []);
  const calls = [];
  t.mock.method(AdminWorker.prototype, 'call', async (op, args) => { calls.push([op, args]); return { ok: true }; });
  const app = core.create();
  t.after(() => app.dispose());
  const added = await app.apply({ type: 'addIp', ifIndex: 16, ip: '192.168.5.250', prefix: 24 });
  assert.equal(added.ok, true);
  assert.equal((await app.undo({ id: added.change.id })).ok, true);
  assert.deepEqual(calls, [['addIp', { IfIndex: 16, Ip: '192.168.5.250', Prefix: 24 }],
    ['removeIp', { IfIndex: 16, Ip: '192.168.5.250' }]]);
  const action = { type: 'setPathBlocked', adapterGuid: eth, enabled: true, scope: 'internet' };
  const blocked = await app.apply(action);
  const adapter = (await app.refresh(false)).adapters[0];
  assert.deepEqual(adapter.blockedPaths, ['internet']);
  assert.equal(adapter.ipv4[0].ip, '192.168.5.10');
  assert.equal(blocked.change.undo.enabled, false);
  const peer = await app.apply({ ...action, scope: 'peer', ip: plcIp });
  assert.deepEqual((await app.refresh(false)).adapters[0].blockedPaths, ['internet', plcIp]);
  assert.equal((await app.undo({ id: blocked.change.id })).ok, true);
  assert.deepEqual((await app.refresh(false)).adapters[0].blockedPaths, [plcIp]);
  assert.equal(peer.ok, true);
  const off = await app.apply({ type: 'setAdapterEnabled', adapterGuid: eth, enabled: false });
  assert.equal((await app.undo({ id: off.change.id })).ok, true);
  assert.deepEqual(calls.slice(2).map(([op, args]) => [op, args.Enabled]), [
    ['setPathBlocked', true], ['setPathBlocked', true], ['setPathBlocked', false], ['setAdapterEnabled', false], ['setAdapterEnabled', true],
  ]);
});

test('IP settings can configure a Windows-only adapter and undo by its stable identity', async (t) => {
  let ifIndex = 55;
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => command === 'snapshot' ? {
    adapters: [{ ifIndex, guid: eth, name: 'Lab virtual switch', desc: 'Hyper-V Virtual Ethernet Adapter',
      status: 'Disconnected', ipv4Enabled: true }], vmware: {}, routes: [],
  } : []);
  const before = { dhcp: true };
  const after = { dhcp: false };
  const calls = [];
  t.mock.method(AdminWorker.prototype, 'call', async (op, args) => {
    calls.push([op, args]);
    return { ok: true, changed: true, before, after };
  });
  const app = core.create();
  t.after(() => app.dispose());
  const state = await app.refresh();
  assert.equal(state.adapters.length, 0);
  assert.equal(state.ipAdapters[0].guid, eth);
  const action = { type: 'configureIpv4', mode: 'static', ifIndex, adapterGuid: eth, ip: '192.0.2.10', prefix: '255.255.255.0', gateway: '192.0.2.1' };
  await assert.rejects(app.apply({ ...action, adapterGuid: wifi }), /adapter is unavailable or has changed/);
  await assert.rejects(app.apply({ ...action, ip: '192.0.2.255' }), /host address/);
  const applied = await app.apply(action);
  assert.equal(applied.ok, true);
  assert.deepEqual(calls[0], ['configureIpv4', { IfIndex: 55, AdapterGuid: eth, Mode: 'static', Ip: '192.0.2.10', Prefix: 24, Gateway: '192.0.2.1' }]);
  ifIndex = 81;
  await app.refresh();
  assert.equal((await app.undo({ id: applied.change.id })).ok, true);
  assert.deepEqual(calls[1], ['restoreIpv4', { IfIndex: 81, AdapterGuid: eth, Configuration: before, ExpectedConfiguration: after }]);
  await app.apply({ type: 'configureIpv4', mode: 'dhcp', ifIndex, adapterGuid: eth });
  assert.deepEqual(calls[2], ['configureIpv4', { IfIndex: 81, AdapterGuid: eth, Mode: 'dhcp' }]);
});

test('PLC labels use the reported PLC profile or a persistent MAC-based override', async (t) => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'netwiz-plc-'));
  const dataFile = path.join(folder, 'settings.json');
  t.after(() => { fs.rmSync(dataFile, { force: true }); fs.rmdirSync(folder); });
  let deviceIp = '192.168.5.242';
  let otherIp = '192.168.5.243';
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred', origin: 'Dhcp' }] }], vmware: {}, routes: [] };
    if (command === 'neighbors') return [
      { ifIndex: 16, mac: firstMac, ip: deviceIp, state: 'Reachable' },
      { ifIndex: 16, mac: secondMac, ip: otherIp, state: 'Reachable' },
    ];
    if (command === 'route') return { ifIndex: 16, source: '192.168.5.10', nextHop: '0.0.0.0' };
    return [];
  });
  t.mock.method(discovery, 'probeAdapter', async ({ onHit }) => {
    onHit({ ip: deviceIp, proto: 'eip', info: { vendor: 'Example Automation', deviceType: 0x0e } });
    onHit({ ip: otherIp, proto: 'eip', info: { vendor: 'Example Automation', deviceType: 0x0c } });
  });
  const byMac = (st, mac) => st.devices.find((device) => device.mac === mac);
  const first = core.create({ dataFile });
  t.after(() => first.dispose());
  assert.equal(byMac(await first.refresh(), firstMac).isPlc, false);
  const { state } = await first.scan({ ifIndex: 16 });
  assert.equal(byMac(state, firstMac).isPlc, true);
  assert.equal(byMac(state, secondMac).isPlc, false);
  const autoId = byMac(state, firstMac).id;
  const manualId = byMac(state, secondMac).id;
  assert.equal(byMac(first.setPlcMark({ deviceId: autoId, mark: false }), firstMac).isPlc, false);
  assert.equal(byMac(first.setPlcMark({ deviceId: manualId, mark: true }), secondMac).isPlc, true);

  // Keep the original settings and exchange IPs as if both DHCP leases changed.
  [deviceIp, otherIp] = [otherIp, deviceIp];
  const reopened = core.create({ dataFile });
  t.after(() => reopened.dispose());
  const fresh = await reopened.refresh();
  assert.equal(byMac(fresh, secondMac).ip, plcIp);
  assert.equal(byMac(fresh, secondMac).isPlc, true);
  assert.equal(byMac(fresh, firstMac).isPlc, false);
  await reopened.scan({ ifIndex: 16 });
  assert.equal(byMac(reopened.setPlcMark({ deviceId: autoId, mark: null }), firstMac).isPlc, true);
  assert.equal(byMac(reopened.setPlcMark({ deviceId: manualId, mark: null }), secondMac).isPlc, false);

  t.mock.method(discovery, 'verifyProtocol', async (_ip, protocol) => protocol === 'ads'
    ? { netId: '5.73.23.141.1.1', hostname: 'IotBox_R2', twincat: '3.1.4026' } : { vendor: 'Example Automation' });
  const row = { ip: otherIp, mac: secondMac, segmentId: 'if:16' };
  const modbus = await reopened.verifyService({ ...row, protocol: 'modbus' });
  assert.equal(byMac(modbus.state, secondMac).isPlc, false);
  const mismatched = await reopened.verifyService({ ...row, mac: firstMac, protocol: 'ads' });
  assert.equal(byMac(mismatched.state, secondMac).isPlc, false);
  const verified = await reopened.verifyService({ ...row, protocol: 'ads' });
  assert.equal(byMac(verified.state, secondMac).plcEvidence, 'ads');
  assert.equal(byMac(verified.state, secondMac).isPlc, true);
  assert.equal(byMac(verified.state, secondMac).label, 'IotBox_R2');
  assert.match(verified.labelStatus, /PLC label applied/);
  const afterVerification = core.create({ dataFile });
  t.after(() => afterVerification.dispose());
  const remembered = byMac(await afterVerification.refresh(), secondMac);
  assert.equal(remembered.isPlc, true);
  assert.equal(remembered.label, 'IotBox_R2');
  afterVerification.setPlcMark({ deviceId: manualId, mark: false });
  const overridden = await afterVerification.verifyService({ ...row, protocol: 'ads' });
  assert.equal(byMac(overridden.state, secondMac).isPlc, false);
  assert.match(overridden.labelStatus, /Other device/);
});

test('device checks attribute reachability to the selected Windows route', () => {
  const wired = { ifIndex: 16, name: 'Ethernet', kind: 'ethernet', up: true, ipv4: [{ ip: '169.254.78.252', prefix: 16 }] };
  const wireless = { ifIndex: 15, name: 'Wi-Fi', kind: 'wifi', up: true, ipv4: [{ ip: '192.168.2.133', prefix: 24 }] };
  const st = { adapters: [wired, wireless], devices: [] };
  const facts = { onLink: [], arp: [{ adapter: wired, mac: firstMac }], open: [], route: { ifIndex: 15 }, routeAdapter: wireless, answers: false };
  const result = doctor.reach('192.168.2.3', facts, st);
  assert.match(result.summary, /Ethernet saw the device.*Wi-Fi.*DHCP/);
  assert.deepEqual(result.fixes, []);
  assert.match(doctor.reach('192.168.2.3', { ...facts, answers: true, ping: { ok: true, ms: 3 } }, st).summary, /Reachable on Wi-Fi/);
});

test('PLCs and running VM adapters stay current while they answer, drop when they stop, and come back by themselves', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: Date.now() });
  const vmx = 'C:\VMs\Station.vmx';
  const vmIp = '192.168.5.16';
  const answering = new Map([[vmIp, firstMac], [plcIp, secondMac]]);
  const probed = [];
  let first = true;
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Station', exists: true, running: true,
    nics: [{ index: 0, vmnet: 2, mac: firstMac, startConnected: true }] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async (command, args) => {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: { bridge: [{ guid: eth, vmnet: 2 }] }, routes: [] };
    if (command === 'links') return [{ guid: eth, status: 'Up' }];
    if (command === 'neighbors') {
      if (!first) return [];
      first = false;
      return [{ ifIndex: 16, ip: vmIp, mac: firstMac, state: 'Reachable' }, { ifIndex: 16, ip: plcIp, mac: secondMac, state: 'Reachable' }];
    }
    if (command === 'arp') {
      probed.push(...args.items.map((item) => item.ip));
      return args.items.filter((item) => answering.has(item.ip)).map((item) => ({ ifIndex: 16, ip: item.ip, mac: answering.get(item.ip) }));
    }
    return null;
  });
  const app = core.create({ live: true });
  t.after(() => app.dispose());
  const initial = await app.refresh();
  app.setPlcMark({ deviceId: initial.devices.find((d) => d.mac === secondMac).id, mark: true });
  const tick = async (ms) => {
    t.mock.timers.tick(ms);
    for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
    return app.refresh(false);
  };
  const nic = (state) => state.vms[0].nics[0];
  const plc = (state) => state.devices.find((d) => d.mac === secondMac);

  // Five minutes of answering: the guest address and the PLC never lapse to last seen.
  for (let elapsed = 0; elapsed < 300000; elapsed += 15000) {
    const state = await tick(15000);
    assert.deepEqual(nic(state).ips, [vmIp], `VM address current at ${elapsed + 15000} ms`);
    assert.equal(plc(state).recentlySeen, true, `PLC current at ${elapsed + 15000} ms`);
  }
  assert.equal(probed.filter((ip) => ip === vmIp).length, 10, 'checked every 30 s');

  // They stop answering: one miss is not enough, the second one is.
  answering.clear();
  const once = await tick(30000);
  assert.deepEqual(nic(once).ips, [vmIp]);
  assert.equal(plc(once).present, true);
  const twice = await tick(12000);
  assert.deepEqual(nic(twice).ips, []);
  assert.deepEqual(nic(twice).lastIps, [vmIp]);
  assert.equal(plc(twice).present, false);

  // Looked for again every minute, without a scan.
  answering.set(vmIp, firstMac).set(plcIp, secondMac);
  assert.deepEqual(nic(await tick(59000)).ips, []);
  const back = await tick(1000);
  assert.deepEqual(nic(back).ips, [vmIp]);
  assert.equal(plc(back).present, true);
});

test('automatic discovery sweeps each connected adapter once per link and address, and a Scan goes first', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netwiz-discovery-'));
  const dataFile = path.join(dir, 'settings.json');
  fs.writeFileSync(dataFile, JSON.stringify({ monitorOnly: [wifi] }));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let ethernetIp = '192.168.5.10';
  const sweeps = [];
  const raw = (ifIndex, guid, name, ip) => ({ ifIndex, guid, name, desc: name, status: 'Up', hardware: true, media: name, dhcp: true,
    addresses: [{ ip, prefix: 24, v6: false, state: 'Preferred', origin: 'Dhcp' }] });
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(discovery, 'probeAdapter', async () => []);
  t.mock.method(PsWorker.prototype, 'call', async (command, args) => {
    if (command === 'snapshot') return { adapters: [raw(16, eth, 'Ethernet', ethernetIp), raw(15, wifi, 'Wi-Fi', '192.168.2.133')], vmware: {}, routes: [] };
    if (command === 'arp') {
      sweeps.push(...args.items);
      return args.items.some((item) => item.ip === plcIp) ? [{ ifIndex: 16, ip: plcIp, mac: firstMac }] : [];
    }
    return command === 'neighbors' ? [] : null;
  });
  const events = [];
  const app = core.create({ dataFile, autoDiscover: true, onUpdate: (event) => events.push(event) });
  t.after(() => app.dispose());
  const settle = async () => { for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve)); };

  await app.refresh();
  assert.equal(sweeps.length, 0, 'waits for the first map to settle');
  t.mock.timers.tick(2000);
  await settle();
  assert.equal(sweeps.length, 253, 'every address in the Ethernet subnet but this PC’s own');
  assert.ok(sweeps.every((item) => item.ifIndex === 16), 'Monitor only Wi-Fi is left out');
  assert.deepEqual(events.filter((event) => event.kind === 'discovery').map((event) => event.active), [true, false]);
  const found = await app.refresh(false);
  assert.equal(found.devices.find((d) => d.ip === plcIp).present, true);
  assert.ok(found.lastScan);

  await app.refresh();
  t.mock.timers.tick(2000);
  await settle();
  assert.equal(sweeps.length, 253, 'same link and address: not swept again');

  ethernetIp = '192.168.6.10';
  await app.refresh();
  await app.scan({ ifIndex: 16 });
  assert.equal(sweeps.length, 506, 'the Scan ran first');
  t.mock.timers.tick(2000);
  await settle();
  assert.equal(sweeps.length, 506, 'and counted as this address’s discovery');
});

test('a PLC outside this PC’s subnet is kept current with ARP probes once it has answered one', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: Date.now() });
  const foreignIp = '192.168.0.5';
  const ownMac = '00:AA:BB:CC:DD:01';
  let emitWire;
  let answering = true;
  const probes = [];
  t.mock.method(vmware, 'readInventory', async () => []);
  t.mock.method(vmware, 'listRunning', async () => new Set());
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command, args) {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid: eth, name: 'Ethernet', status: 'Up', hardware: true, mac: ownMac,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: {}, routes: [] };
    if (command === 'links') { emitWire = this.onEvent; return [{ guid: eth, status: 'Up' }]; }
    if (command === 'send') {
      const frame = Buffer.from(args.frame, 'base64');
      const target = [...frame.subarray(38, 42)].join('.');
      assert.equal([...frame.subarray(28, 32)].join('.'), '0.0.0.0', 'asked as a probe');
      probes.push(target);
      if (answering && target === foreignIp) emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, foreignIp, '192.168.5.10', 2) });
      return null;
    }
    if (command === 'arp') assert.fail('an address outside the subnet is not asked the ordinary way');
    return command === 'neighbors' ? [] : null;
  });
  const app = core.create({ live: true });
  t.after(() => app.dispose());
  await app.refresh();
  emitWire({ event: 'frame', index: 16, bytes: arpFrame(secondMac, foreignIp, '192.168.0.1') });
  const heard = (await app.refresh(false)).devices.find((d) => d.mac === secondMac);
  app.setPlcMark({ deviceId: heard.id, mark: true });
  const tick = async (ms) => {
    t.mock.timers.tick(ms);
    for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
    return (await app.refresh(false)).devices.find((d) => d.mac === secondMac);
  };

  for (let elapsed = 0; elapsed < 300000; elapsed += 15000) {
    assert.equal((await tick(15000)).recentlySeen, true, `current at ${elapsed + 15000} ms`);
  }
  assert.ok(probes.length >= 9, `probed about every 30 s (${probes.length})`);

  answering = false;
  await tick(30000);
  assert.equal((await tick(1500)).present, true, 'one silent probe is not enough');
  await tick(12000);
  assert.equal((await tick(1500)).present, false);
  answering = true;
  assert.equal((await tick(60000)).present, true, 'found again by the next probe');
});

for (const [link, guid, kind] of [['Ethernet', eth, 'its own MAC'], ['Wi-Fi', wifi, 'this PC’s MAC, as VMware rewrites it on Wi-Fi']]) test(`a running VM adapter’s address from an earlier session is polled at launch on ${link} and current once the guest answers with ${kind}`, async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: Date.now() });
  const vmx = 'C:\VMs\Station.vmx';
  const savedIp = '192.168.0.16';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'netwiz-remembered-'));
  const dataFile = path.join(dir, 'settings.json');
  fs.writeFileSync(dataFile, JSON.stringify({ vmAddresses: { [JSON.stringify([path.normalize(vmx).toLowerCase(), 2, `${guid}|${firstMac}`])]: [savedIp] } }));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const ownMac = '00:AA:BB:CC:DD:01';
  let emitWire;
  const probes = [];
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Station', exists: true, running: true,
    nics: [{ index: 0, vmnet: 2, mac: firstMac, startConnected: true }] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => null);
  t.mock.method(PsWorker.prototype, 'call', async function (command, args) {
    if (command === 'snapshot') return { adapters: [{ ifIndex: 16, guid, name: link, desc: link, status: 'Up', hardware: true, mac: ownMac,
      addresses: [{ ip: '192.168.5.10', prefix: 24, state: 'Preferred' }] }], vmware: { bridge: [{ guid, vmnet: 2 }] }, routes: [] };
    if (command === 'links') { emitWire = this.onEvent; return [{ guid, status: 'Up' }]; }
    if (command === 'send') {
      const target = [...Buffer.from(args.frame, 'base64').subarray(38, 42)].join('.');
      probes.push(target);
      if (target === savedIp) emitWire({ event: 'frame', index: 16, bytes: arpFrame(link === 'Wi-Fi' ? ownMac : firstMac, savedIp, '0.0.0.0', 2) });
      return null;
    }
    return command === 'neighbors' ? [] : null;
  });
  const app = core.create({ dataFile, live: true });
  t.after(() => app.dispose());
  const nic = (state) => state.vms[0].nics[0];
  const launched = await app.refresh();
  assert.deepEqual(nic(launched).ips, []);
  assert.deepEqual(nic(launched).lastIps, [savedIp], 'shown as last seen until the guest answers');
  t.mock.timers.tick(1000);
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(probes, [savedIp]);
  assert.deepEqual(nic(await app.refresh(false)).ips, [savedIp]);
});

test('VM internet is seen from this PC: answered handshakes on bridges, VMware NAT connections, unanswered tries, and no path on host-only', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: Date.now() });
  const vmx = 'C:\VMs\Station.vmx';
  const own = { eth: '00:AA:BB:CC:DD:01', wifi: '00:AA:BB:CC:DD:02' };
  const onEthernet = { ip: '192.168.5.16', mac: firstMac };
  const onWifi = { ip: '192.168.2.40', mac: secondMac };
  const remote = { ip: '1.1.1.1', mac: '00:11:22:33:44:99', port: 443 };
  const vmnet8 = '{00000000-0000-0000-0000-000000000022}';
  const vmnet1 = '{00000000-0000-0000-0000-000000000009}';
  let natRows = [];
  let emitWire;
  t.mock.method(vmware, 'readInventory', async () => [{ vmx }]);
  t.mock.method(vmware, 'listRunning', async () => new Set([vmx]));
  t.mock.method(vmware, 'loadVm', async () => ({ vmx, name: 'Station', exists: true, running: true, nics: [
    { index: 0, vmnet: 2, mac: onEthernet.mac, startConnected: true },
    { index: 1, vmnet: 3, mac: onWifi.mac, startConnected: true },
    { index: 2, vmnet: 8, mac: '00:11:22:33:44:52', startConnected: true },
    { index: 3, vmnet: 1, mac: '00:11:22:33:44:53', startConnected: true },
  ] }));
  t.mock.method(vmware, 'readLeases', async () => new Map());
  t.mock.method(vmware, 'readNatGateway', async () => '192.168.147.2');
  const adapter = (ifIndex, guid, name, desc, mac, ip) => ({ ifIndex, guid, name, desc, status: 'Up', hardware: !desc.startsWith('VMware'), mac,
    addresses: [{ ip, prefix: 24, state: 'Preferred' }] });
  t.mock.method(PsWorker.prototype, 'call', async function (command) {
    if (command === 'snapshot') return { adapters: [
      adapter(16, eth, 'Ethernet', 'Ethernet', own.eth, '192.168.5.10'),
      adapter(15, wifi, 'Wi-Fi', 'Wi-Fi', own.wifi, '192.168.2.133'),
      adapter(22, vmnet8, 'VMnet8', 'VMware Virtual Ethernet Adapter for VMnet8', '00:50:56:C0:00:08', '192.168.147.1'),
      adapter(9, vmnet1, 'VMnet1', 'VMware Virtual Ethernet Adapter for VMnet1', '00:50:56:C0:00:01', '192.168.153.1'),
    ], vmware: { bridge: [{ guid: eth, vmnet: 2 }, { guid: wifi, vmnet: 3 }], vmnets: [
      { number: 8, useNat: true, useDhcp: true, subnet: '192.168.147.0', mask: '255.255.255.0' },
      { number: 1, useNat: false, useDhcp: true, subnet: '192.168.153.0', mask: '255.255.255.0' },
    ] }, routes: [] };
    if (command === 'links') { emitWire = this.onEvent; return [eth, wifi, vmnet8, vmnet1].map((guid) => ({ guid, status: 'Up' })); }
    if (command === 'neighbors') return [{ ifIndex: 16, ...onEthernet, state: 'Reachable' }, { ifIndex: 15, ...onWifi, state: 'Reachable' }];
    if (command === 'natConnections') return natRows;
    return null;
  });
  const app = core.create({ live: true });
  t.after(() => app.dispose());
  const nics = async () => (await app.refresh(false)).vms[0].nics;
  const handshake = (index, from, port, answered = true) => {
    emitWire({ event: 'frame', index, bytes: tcpHandshake({ ...from, port }, remote) });
    if (answered) emitWire({ event: 'frame', index, bytes: tcpHandshake(remote, { ...from, port }, true) });
  };
  const tick = async (ms) => { t.mock.timers.tick(ms); for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve)); };

  const start = await nics();
  assert.deepEqual(start.map((nic) => nic.internet), [null, null, null, null]);
  assert.equal(start[3].internetPath, 'none', 'host-only has no route out');

  // Bridged on Ethernet: the guest's own MAC. On Wi-Fi: this PC's MAC, as VMware rewrites it.
  handshake(16, onEthernet, 50001);
  handshake(15, { ip: onWifi.ip, mac: own.wifi }, 50002);
  handshake(15, { ip: '192.168.2.133', mac: own.wifi }, 50003); // this PC's own traffic proves nothing about the VM
  const bridged = await nics();
  assert.deepEqual([bridged[0].internet?.source, bridged[0].internet?.via], [onEthernet.ip, 'traffic']);
  assert.deepEqual([bridged[1].internet?.source, bridged[1].internet?.via], [onWifi.ip, 'traffic']);

  // Tries without an answer: three, and none answered since.
  for (const port of [50010, 50011, 50012]) handshake(16, onEthernet, port, false);
  await tick(20000);
  const failing = await nics();
  assert.equal(failing[0].internet, null);
  assert.ok(failing[0].internetFailing);
  assert.ok(failing[1].internet, 'another adapter is unaffected');

  // VMware NAT: an established connection of vmnat.exe, with one running NAT guest.
  natRows = [{ remote: '93.184.216.34', port: 443 }];
  await tick(20000);
  const nat = await nics();
  assert.equal(nat[2].internet?.via, 'nat');

  handshake(16, onEthernet, 50020);
  const recovered = await nics();
  assert.equal(recovered[0].internet?.via, 'traffic');
  assert.equal(recovered[0].internetFailing, null);
});
