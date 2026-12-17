'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const model = require('../src/main/model');
const doctor = require('../src/main/doctor');

const ETH = '{ETH-GUID}';
const WIFI = '{WIFI-GUID}';

/** A laptop: Ethernet on a machine switch, Wi-Fi optional, VMware with NAT + host-only. */
function snapshot({ wifiUp = false, wifiIp = '192.168.2.133', bridge = [{ guid: WIFI, vmnet: 0 }, { guid: ETH, vmnet: 2 }], services = 'Running' } = {}) {
  const addr = (ip, prefix, origin = 'Dhcp') => ({ ip, prefix, v6: false, origin, state: 'Preferred', skipAsSource: false, store: 'ActiveStore' });
  return {
    hostname: 'TESTPC',
    elevated: false,
    adapters: [
      { ifIndex: 16, name: 'Ethernet', desc: 'Realtek PCIe GbE', guid: ETH, mac: '38-FF-59-2F-98-44', status: 'Up', media: '802.3', virtual: false, hardware: true, linkSpeed: '1 Gbps', dhcp: true, metric: 25, addresses: [addr('192.168.2.106', 24)], dns: ['192.168.2.51'], profile: 'Private' },
      { ifIndex: 15, name: 'Wi-Fi', desc: 'MediaTek Wi-Fi 7', guid: WIFI, mac: '50-2E-66-CC-D7-7D', status: wifiUp ? 'Up' : 'Disconnected', media: 'Native 802.11', virtual: false, hardware: true, linkSpeed: '573 Mbps', dhcp: true, metric: 35, addresses: [{ ...addr(wifiIp, 24), state: wifiUp ? 'Preferred' : 'Deprecated' }], dns: [], profile: null },
      { ifIndex: 22, name: 'VMware Network Adapter VMnet8', desc: 'VMware Virtual Ethernet Adapter for VMnet8', guid: '{V8}', mac: '00-50-56-C0-00-08', status: 'Up', media: '802.3', virtual: true, hardware: false, linkSpeed: '100 Mbps', dhcp: true, metric: 35, addresses: [addr('192.168.147.1', 24)], dns: [], profile: null },
      { ifIndex: 9, name: 'VMware Network Adapter VMnet1', desc: 'VMware Virtual Ethernet Adapter for VMnet1', guid: '{V1}', mac: '00-50-56-C0-00-01', status: 'Up', media: '802.3', virtual: true, hardware: false, linkSpeed: '100 Mbps', dhcp: true, metric: 35, addresses: [addr('192.168.153.1', 24)], dns: [], profile: null },
      { ifIndex: 13, name: 'Bluetooth Network Connection', desc: 'Bluetooth Device (Personal Area Network)', guid: '{BT}', mac: '50-2E-66-CC-D7-7E', status: 'Disconnected', media: 'BlueTooth', virtual: true, hardware: false, linkSpeed: '3 Mbps', dhcp: true, metric: 65, addresses: [], dns: [], profile: null },
    ],
    routes: [
      { dest: '0.0.0.0/0', nextHop: '192.168.2.1', ifIndex: 16, metric: 0, store: 'ActiveStore' },
      ...(wifiUp ? [{ dest: '0.0.0.0/0', nextHop: '192.168.2.1', ifIndex: 15, metric: 0, store: 'ActiveStore' }] : []),
    ],
    neighbors: [],
    vmware: {
      installPath: 'C:\\VMware\\',
      vmnets: [
        { number: 0, subnet: '', mask: '', useAdapter: false, useDhcp: false, useNat: false },
        { number: 1, subnet: '192.168.153.0', mask: '', useAdapter: true, useDhcp: true, useNat: false },
        { number: 2, subnet: '192.168.5.0', mask: '255.255.255.0', useAdapter: false, useDhcp: false, useNat: false },
        { number: 8, subnet: '192.168.147.0', mask: '', useAdapter: true, useDhcp: true, useNat: true },
      ],
      bridge,
      services: [{ name: 'VMAuthdService', status: 'Running' }, { name: 'VMnetDHCP', status: services }, { name: 'VMware NAT Service', status: services }],
    },
  };
}

const nic = (index, connectionType, vmnet, mac) => ({ index, label: `ethernet${index}`, connectionType, vmnet, vnet: null, mac, virtualDev: 'e1000e', startConnected: true });
const VM = (nics, extra = {}) => ({ vmx: 'E:\\VM\\Test.vmx', name: 'Test VM', exists: true, running: true, locked: true, suspended: false, encrypted: false, guestOS: 'windows11-64', nics, ...extra });

/** Assemble the model the same way core.js does, from canned facts. */
function build(snap, vmsRaw = [], sightings = []) {
  const memory = new Map();
  const adaptersAll = model.buildAdapters(snap);
  const { segments, vmnetHome } = model.buildSegments(adaptersAll, snap, vmsRaw, '192.168.147.2');
  for (const s of sightings) {
    const a = adaptersAll.find((x) => x.ifIndex === s.ifIndex);
    model.noteDevice(memory, { segmentId: a.segmentId, ifIndex: a.ifIndex, ip: s.ip, mac: s.mac, verified: true, source: 'arp' });
  }
  const devices = model.finishDevices(memory, adaptersAll, segments, vmsRaw, '192.168.147.2');
  const vms = model.finishVms(vmsRaw, vmnetHome, segments, devices, new Map());
  const adapters = adaptersAll.filter((a) => a.shown);
  return {
    host: { hostname: snap.hostname, elevated: false }, adapters, vms, devices,
    segments: segments.map((s) => ({ ...s, subnets: model.subnetsOf(s, adapters, devices) })),
    vmware: { installed: true, installPath: 'C:\\VMware\\', services: snap.vmware.services, natGateway: '192.168.147.2' },
  };
}

const adapter = (st, name) => st.adapters.find((a) => a.name === name);

test('Windows internet evidence stays on its adapter and is cleared during reconnect', () => {
  const snap = snapshot({ wifiUp: true });
  const wifi = snap.adapters.find((entry) => entry.guid === WIFI);
  wifi.ipv4Connectivity = 'Internet';
  wifi.ipv6Connectivity = 'LocalNetwork';
  const live = build(snap);
  assert.equal(adapter(live, 'Wi-Fi').ipv4Connectivity, 'Internet');
  assert.equal(adapter(live, 'Wi-Fi').ipv6Connectivity, 'LocalNetwork');
  assert.equal(adapter(live, 'Ethernet').ipv4Connectivity, null);
  wifi.pending = true;
  assert.equal(adapter(build(snap), 'Wi-Fi').ipv4Connectivity, null);
  wifi.pending = false;
  wifi.status = 'Disconnected';
  assert.equal(adapter(build(snap), 'Wi-Fi').ipv4Connectivity, null);
});

function facts(st, ip, { arpOn = [], mac = '00:1D:9C:AA:BB:CC', ping = false, open = [], routeVia = 'Ethernet', gateway = null } = {}) {
  const up = st.adapters.filter((a) => a.up && a.ipv4.length);
  return {
    ip, own: null,
    onLink: up.filter((a) => a.ipv4.some((x) => x.cidr === `${ip.split('.').slice(0, 3).join('.')}.0/24`)),
    arp: arpOn.map((n) => ({ adapter: adapter(st, n), mac })),
    ping: ping ? { ok: true, ms: 2 } : { ok: false },
    open: open.map((port) => ({ port, state: 'open', name: null })),
    route: { ifIndex: adapter(st, routeVia).ifIndex, nextHop: gateway || '0.0.0.0' },
    routeAdapter: adapter(st, routeVia),
    viaGateway: gateway,
    answers: ping || open.length > 0,
  };
}

test('model: bridged VMnets join their adapter\'s wire; unused VMnet slots are not segments', () => {
  const st = build(snapshot(), [VM([nic(0, 'nat', 8), nic(1, 'bridged', 0), nic(2, 'custom', 2)])]);
  assert.deepEqual(st.segments.map((s) => `${s.id}:${s.kind}`), ['if:16:physical', 'if:15:physical', 'vmnet:1:hostonly', 'vmnet:8:nat']);
  assert.deepEqual(adapter(st, 'Ethernet').bridgedVmnets, [2]);
  assert.equal(adapter(st, 'Wi-Fi').ipv4.length, 0, 'a disconnected adapter\'s leftover DHCP address is not usable');
  assert.ok(!st.adapters.some((a) => a.kind === 'bluetooth'));
  const [n0, n1, n2] = st.vms[0].nics;
  assert.equal(n0.via, 'nat');
  assert.equal(n1.state, 'dead');
  assert.match(n1.why, /Wi-Fi, which is disconnected/);
  assert.equal(n2.segmentId, 'if:16');
  assert.equal(n2.state, 'ok');
});

test('model: a NIC on a VMnet that exists nowhere gets a "leads nowhere" segment', () => {
  const st = build(snapshot({ bridge: [] }), [VM([nic(0, 'custom', 5)])]);
  const seg = st.segments.find((s) => s.id === 'vmnet:5');
  assert.equal(seg.kind, 'dead');
  assert.equal(st.vms[0].nics[0].state, 'dead');
});

test('model: a device outside the adapter\'s subnets is flagged foreign and gets its own zone', () => {
  const st = build(snapshot(), [], [{ ifIndex: 16, ip: '192.168.1.10', mac: '00:1D:9C:AA:BB:CC' }, { ifIndex: 16, ip: '192.168.2.1', mac: '94:FF:3C:F6:55:9F' }]);
  const plc = st.devices.find((d) => d.ip === '192.168.1.10');
  assert.equal(plc.foreign, true);
  assert.equal(plc.subnet, '192.168.1.0/24');
  assert.equal(st.devices.find((d) => d.ip === '192.168.2.1').role, 'gateway');
  assert.deepEqual(st.segments[0].subnets.map((z) => [z.cidr, z.foreign]), [['192.168.2.0/24', false], ['192.168.1.0/24', true]]);
});

test('model: this PC seen through another of its own adapters is not listed as a device', () => {
  const st = build(snapshot({ wifiUp: true }), [], [{ ifIndex: 16, ip: '192.168.2.133', mac: '50:2E:66:CC:D7:7D' }]);
  assert.equal(st.devices.length, 0);
});

test('reach: device answers on the wire from another subnet -> offer to join that subnet', () => {
  const st = build(snapshot(), [], [{ ifIndex: 16, ip: '192.168.1.10', mac: '00:1D:9C:AA:BB:CC' }]);
  const r = doctor.reach('192.168.1.10', facts(st, '192.168.1.10', { arpOn: ['Ethernet'], gateway: '192.168.2.1' }), st);
  assert.equal(r.verdict, 'fail');
  assert.equal(r.summary, 'This device is on a different subnet.');
  assert.deepEqual(r.steps, []);
  const fix = r.fixes[0];
  assert.equal(fix.detail, undefined);
  assert.equal(fix.action.type, 'addIp');
  assert.equal(fix.action.ifIndex, 16);
  assert.equal(fix.action.prefix, 24);
  assert.match(fix.action.ip, /^192\.168\.1\.\d+$/);
  assert.notEqual(fix.action.ip, '192.168.1.10', 'never suggest the device\'s own address');
  assert.equal(fix.kind, 'join');
});

test('reach: same subnet on two adapters and Windows picks the wrong one -> per-address route', () => {
  const st = build(snapshot({ wifiUp: true }));
  const r = doctor.reach('192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], routeVia: 'Wi-Fi' }), st);
  assert.equal(r.verdict, 'fail');
  assert.match(r.summary, /on Ethernet, but Windows sends its traffic out of Wi-Fi/);
  assert.deepEqual(r.fixes[0].action, { type: 'addRoute', ifIndex: 16, ip: '192.168.2.50' });
});

test('reach: answers ARP and ping in our subnet -> working, no fixes', () => {
  const st = build(snapshot());
  const r = doctor.reach('192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], ping: true, open: [44818] }), st);
  assert.equal(r.verdict, 'ok');
  assert.equal(r.fixes.length, 0);
});

test('reach: present at Ethernet level but silent -> warn, and no config change is suggested', () => {
  const st = build(snapshot());
  const r = doctor.reach('192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'] }), st);
  assert.equal(r.verdict, 'warn');
  assert.equal(r.fixes.length, 0);
});

test('reach: in our subnet but nothing answers -> search the wire', () => {
  const st = build(snapshot());
  const r = doctor.reach('192.168.2.77', facts(st, '192.168.2.77'), st);
  assert.equal(r.verdict, 'fail');
  assert.equal(r.fixes[0].kind, 'navigate');
  assert.equal(r.fixes[0].view, 'find');
});

test('reach: unknown subnet, no answer anywhere -> join offered per connected wire, never on a VMware adapter', () => {
  const st = build(snapshot());
  const r = doctor.reach('10.20.30.40', facts(st, '10.20.30.40', { gateway: '192.168.2.1' }), st);
  assert.equal(r.verdict, 'fail');
  const joins = r.fixes.filter((f) => f.action && f.action.type === 'addIp');
  assert.deepEqual(joins.map((f) => f.action.ifIndex), [16]);
});

test('reach: routed device that answers is fine even though it is not on a local wire', () => {
  const st = build(snapshot());
  const r = doctor.reach('10.20.30.40', facts(st, '10.20.30.40', { ping: true, gateway: '192.168.2.1' }), st);
  assert.equal(r.verdict, 'ok');
  assert.match(r.summary, /through the gateway 192\.168\.2\.1/);
});

test('vmReach: dead bridged NIC + device on Ethernet -> move that NIC to the VMnet bridged to Ethernet', () => {
  const vm = VM([nic(0, 'nat', 8, '00:0c:29:00:00:01'), nic(1, 'bridged', 0, '00:0c:29:00:00:02')], { running: false, locked: false });
  const st = build(snapshot(), [vm], [{ ifIndex: 16, ip: '192.168.1.10', mac: '00:1D:9C:AA:BB:CC' }]);
  const r = doctor.vmReach(st.vms[0], '192.168.1.10', facts(st, '192.168.1.10', { arpOn: ['Ethernet'], gateway: '192.168.2.1' }), st);
  assert.equal(r.verdict, 'fail');
  const move = r.fixes.find((f) => f.action && f.action.type === 'setNic');
  assert.deepEqual(move.action, { type: 'setNic', vmx: vm.vmx, nic: 1, vmnet: 2 });
  assert.ok(!move.blocked);
  assert.ok(r.fixes.some((f) => f.action && f.action.type === 'addNic' && f.action.vmnet === 2));
});

test('vmReach: fixes that edit the VM are blocked, with the reason, while the VM is open', () => {
  const vm = VM([nic(0, 'nat', 8), nic(1, 'bridged', 0)]); // running + locked
  const st = build(snapshot(), [vm]);
  const r = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'] }), st);
  const edits = r.fixes.filter((f) => f.action && /Nic$/.test(f.action.type));
  assert.ok(edits.length > 0);
  for (const f of edits) assert.match(f.blocked, /Power the VM off/);
});

test('vmReach: no VMnet bridged onto the device\'s adapter -> only VMware\'s own editor can add one', () => {
  const vm = VM([nic(0, 'nat', 8)], { running: false, locked: false });
  const st = build(snapshot({ bridge: [] }), [vm]);
  const r = doctor.vmReach(st.vms[0], '192.168.1.10', facts(st, '192.168.1.10', { arpOn: ['Ethernet'], gateway: '192.168.2.1' }), st);
  assert.deepEqual(r.fixes.map((f) => f.action && f.action.type), ['openVmnetEditor']);
  assert.match(r.fixes[0].detail, /Realtek PCIe GbE/);
});

test('vmReach: right wire, guest address in the wrong subnet -> guest command, not a host change', () => {
  const vm = VM([nic(0, 'custom', 2, '00:0c:29:00:00:03')]);
  const st = build(snapshot(), [vm], [{ ifIndex: 16, ip: '192.168.2.200', mac: '00:0C:29:00:00:03' }, { ifIndex: 16, ip: '192.168.1.10', mac: '00:1D:9C:AA:BB:CC' }]);
  assert.deepEqual(st.vms[0].nics[0].ips, ['192.168.2.200'], 'guest address learned from the host\'s ARP view');
  const r = doctor.vmReach(st.vms[0], '192.168.1.10', facts(st, '192.168.1.10', { arpOn: ['Ethernet'], gateway: '192.168.2.1' }), st);
  assert.equal(r.verdict, 'fail');
  const fix = r.fixes[0];
  assert.equal(fix.kind, 'copy');
  assert.match(fix.text, /MacAddress -eq '00-0C-29-00-00-03'/);
  assert.match(fix.text, /add address "\$n" 192\.168\.1\.\d+ 255\.255\.255\.0/);
});

test('vmReach: right wire and right subnet -> working', () => {
  const vm = VM([nic(0, 'custom', 2, '00:0c:29:00:00:03')]);
  const st = build(snapshot(), [vm], [{ ifIndex: 16, ip: '192.168.2.200', mac: '00:0C:29:00:00:03' }]);
  const r = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], ping: true }), st);
  assert.equal(r.verdict, 'ok');
});

test('vmReach: NAT only -> works with a caveat about callbacks and discovery', () => {
  const vm = VM([nic(0, 'nat', 8)]);
  const st = build(snapshot({ bridge: [] }), [vm]);
  const r = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], ping: true }), st);
  assert.equal(r.verdict, 'warn');
  assert.match(r.summary, /only through NAT/);
});

test('vmReach: a device address inside VMware\'s NAT range is called out', () => {
  const vm = VM([nic(0, 'nat', 8)]);
  const st = build(snapshot(), [vm]);
  const path = doctor.nicPath(st.vms[0].nics[0], '192.168.147.50', adapter(st, 'Ethernet'), '192.168.147.0/24', 24, true, st);
  assert.equal(path.kind, 'nat-overlap');
});

const hostOnline = { level: 'ok', title: 'Internet and DNS are working on this PC', next: '' };

test('vmInternet: stopped NAT service -> restart offered', () => {
  const vm = VM([nic(0, 'nat', 8)]);
  const st = build(snapshot({ services: 'Stopped' }), [vm]);
  const r = doctor.vmInternet(st.vms[0], hostOnline, st);
  assert.equal(r.verdict, 'fail');
  assert.equal(r.fixes[0].action.type, 'restartVmwareNet');
});

test('vmInternet: no adapter leads out -> offer NAT, reusing a dead adapter first', () => {
  const vm = VM([nic(0, 'hostonly', 1), nic(1, 'bridged', 0)], { running: false, locked: false });
  const st = build(snapshot(), [vm]);
  const r = doctor.vmInternet(st.vms[0], null, st);
  assert.equal(r.verdict, 'fail');
  assert.deepEqual(r.fixes[0].action, { type: 'setNic', vmx: vm.vmx, nic: 1, vmnet: 8, connectionType: 'nat' });
  assert.equal(r.fixes[1].action.type, 'addNic');
});

test('vmInternet: a host IPv4 route problem is reported with its next step', () => {
  const vm = VM([nic(0, 'nat', 8)]);
  const st = build(snapshot(), [vm]);
  const host = { level: 'fail', title: 'Windows has no usable internet route', next: 'Check the default gateway and VPN routes.' };
  const r = doctor.vmInternet(st.vms[0], host, st);
  assert.equal(r.verdict, 'fail');
  assert.equal(r.summary, host.title);
  assert.equal(r.next, host.next);
});

test('vmInternet: NAT plus a machine network preserves both adapter roles', () => {
  const vm = VM([nic(0, 'nat', 8, '00:0c:29:00:00:01'), nic(1, 'custom', 2, '00:0c:29:00:00:02')]);
  // Ethernet here is a machine network: no default gateway.
  const snap = snapshot();
  snap.routes = [];
  const st = build(snap, [vm], [{ ifIndex: 22, ip: '192.168.147.129', mac: '00:0C:29:00:00:01' }]);
  const r = doctor.vmInternet(st.vms[0], hostOnline, st);
  assert.equal(r.verdict, 'ok');
  assert.ok(r.steps.some((s) => /no default gateway on Ethernet/.test(s.detail)));
  assert.ok(r.steps.some((s) => /192\.168\.147\.129 on the NAT network/.test(s.title)));
});

test('vmInternet: a running VM with an unobserved NAT IPv4 address gets no warning or fix', () => {
  const vm = VM([nic(0, 'nat', 8), nic(1, 'bridged', 0), nic(2, 'custom', 2, '00:0c:29:00:00:03')]);
  const st = build(snapshot({ wifiUp: true }), [vm], [{ ifIndex: 16, ip: '192.168.5.16', mac: '00:0c:29:00:00:03' }]);
  const r = doctor.vmInternet(st.vms[0], hostOnline, st);
  assert.equal(r.verdict, 'ok');
  assert.equal(r.statusLabel, 'NAT ready');
  assert.equal(doctor.vmInternet(st.vms[0], null, st).statusLabel, 'NAT configured');
  assert.match(r.summary, /Adapter 1 is configured/);
  assert.ok(r.steps.some((s) => s.status === 'info' && /yet to observe/.test(s.detail)));
  assert.deepEqual(r.fixes, []);
});

test('vmInternet: a bridged guest may have its own route when the host has no gateway on that network', () => {
  const snap = snapshot();
  snap.routes = [];
  const st = build(snap, [VM([nic(2, 'custom', 2)])]);
  const r = doctor.vmInternet(st.vms[0], null, st);
  assert.equal(r.verdict, 'ok');
  assert.equal(r.statusLabel, 'Bridge configured');
  assert.match(r.summary, /Adapter 3 is bridged/);
  assert.deepEqual(r.fixes, []);
});

test('vmReach: the VM can have a direct path while the host lacks an address in that subnet', () => {
  const vm = VM([nic(0, 'nat', 8), nic(2, 'custom', 2, '00:0c:29:00:00:03')]);
  const st = build(snapshot(), [vm], [{ ifIndex: 16, ip: '192.168.5.16', mac: '00:0c:29:00:00:03' }]);
  const f = facts(st, '192.168.5.242', { arpOn: ['Ethernet'] });
  assert.equal(doctor.reach('192.168.5.242', f, st).verdict, 'fail');
  const guest = doctor.vmReach(st.vms[0], '192.168.5.242', f, st);
  assert.equal(guest.verdict, 'ok');
  assert.equal(guest.statusLabel, 'Direct path found');
  assert.match(guest.summary, /Adapter 3.*Ethernet.*192\.168\.5\.0\/24/);
  assert.equal(guest.steps.some((step) => step.title.startsWith('This PC')), false);
});

test('vmReach: powered-off VM already plugged into the device\'s network -> fine, nothing to do', () => {
  const vm = VM([nic(0, 'custom', 2, '00:0c:29:00:00:03')], { running: false, locked: false });
  const st = build(snapshot(), [vm]);
  const r = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], ping: true }), st);
  assert.equal(r.verdict, 'ok');
  assert.equal(r.fixes.length, 0);
  assert.match(r.summary, /only be checked while the VM runs/);
});

test('vmReach: running VM on the right network with an unknown or historical guest IP', () => {
  const vm = VM([nic(0, 'custom', 2, '00:0c:29:00:00:03')]);
  const st = build(snapshot(), [vm]);
  const r = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'], ping: true }), st);
  assert.equal(r.verdict, 'warn');
  assert.equal(r.statusLabel, 'Guest address unverified');
  assert.match(r.summary, /Diagnose inside a VM/);
  assert.equal(r.fixes.length, 0);
  st.vms[0].nics[0].lastIps = ['192.168.2.80'];
  const last = doctor.vmReach(st.vms[0], '192.168.2.50', facts(st, '192.168.2.50', { arpOn: ['Ethernet'] }), st);
  assert.equal(last.verdict, 'warn');
  assert.match(last.summary, /Last observed guest IPv4 192\.168\.2\.80/);
  assert.equal(last.fixes.length, 0);
});
