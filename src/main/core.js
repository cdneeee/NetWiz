'use strict';
// The application core: owns the PowerShell workers and the device memory, builds
// the model, runs scans, and applies changes. Has no Electron dependency so the
// whole thing can be driven from scripts/cli.js.

const fs = require('node:fs');
const https = require('node:https');
const { isIPv6 } = require('node:net');
const path = require('node:path');
const dns = require('node:dns').promises;
const crypto = require('node:crypto');
const { PsWorker, AdminWorker } = require('./ps');
const vmware = require('./vmware');
const vmxEdit = require('./vmx');
const disc = require('./discovery');
const model = require('./model');
const nu = require('./net-util');
const doctor = require('./doctor');
const link = require('./link-protocols');
const assets = require('./assets');
const guest = require('./guest-report');
const guestInternet = require('./guest-internet');

const { arr } = model;
const BOOT_REQUEST_TTL = 120000;
const IDENTITY_PROTOCOLS = ['ads', 'eip', 'modbus'];
const IDENTITY_CONCURRENCY = 4;
const IDENTITY_RETRY_DELAYS = [2000, 7500, 15000];
const PRESENCE_IDLE_MS = 120000;
const PRESENCE_RETRY_MS = 12000;
// PLCs and running VMs' adapters are drawn on the diagrams, so their state must stay
// current: they are checked well inside the 90 s an address counts as current, and
// one that stopped answering is looked for again every minute.
const DIAGRAM_CHECK_MS = 30000;
const DIAGRAM_ABSENT_RETRY_MS = 60000;
const PROBE_WAIT_MS = 1500;
// Internet seen from outside: a handshake answered within 15 s proves it for 5 minutes;
// three attempts without an answer in 2 minutes, and none answered since, say it is not working.
const INTERNET_ANSWER_MS = 15000;
const INTERNET_FRESH_MS = 300000;
const INTERNET_FAILING_MISSES = 3;
const INTERNET_FAILING_WINDOW_MS = 120000;
const INTERNET_CHECK_MS = 20000;
const DISCOVERY_DELAY_MS = 300;
const HOST_SIGHTINGS_TTL = 45000;
const CIP_PLC_PROFILE = 0x0e;
const pathBlockKey = (guid) => String(guid || '').replace(/[{}-]/g, '').toLowerCase();
const NON_PUBLIC = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3'].map(nu.parseCidr);

// /24s that factory-default and commissioning addresses commonly live in.
const OTHER_SUBNETS = [
  '192.168.0', '192.168.1', '192.168.2', '192.168.3', '192.168.4', '192.168.5', '192.168.10', '192.168.11',
  '192.168.20', '192.168.50', '192.168.82', '192.168.88', '192.168.100', '192.168.125', '192.168.127',
  '192.168.178', '192.168.250', '192.168.254', '10.0.0', '10.0.1', '10.1.1', '10.10.0', '10.10.10',
  '172.16.0', '172.16.1', '172.31.1',
];

function loadStore(file) {
  const empty = { pins: [], changes: [], monitorOnly: [], plans: [], watchHistory: {}, plcMarks: {}, verifiedAds: [], adsNames: {}, vmAddresses: {},
    updatePreferences: { app: true, helper: true } };
  if (!file) return empty;
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    const plcMarks = Object.fromEntries(Object.entries(saved.plcMarks || {}).filter(([mac, mark]) => nu.isDeviceMac(mac) && typeof mark === 'boolean')
      .map(([mac, mark]) => [nu.normMac(mac), mark]));
    const verifiedAds = arr(saved.verifiedAds).filter(nu.isDeviceMac).slice(-2048).map(nu.normMac);
    const adsNames = Object.fromEntries(Object.entries(saved.adsNames || {}).filter(([mac, name]) => nu.isDeviceMac(mac) && typeof name === 'string')
      .slice(-2048).map(([mac, name]) => [nu.normMac(mac), name.slice(0, 120)]));
    const vmAddresses = Object.fromEntries(Object.entries(saved.vmAddresses || {}).flatMap(([key, value]) => {
      const ips = Array.isArray(value) ? value.filter(nu.isUnicastIPv4) : [];
      return ips.length ? [[key, ips]] : [];
    }).slice(-512));
    const updatePreferences = { app: saved.updatePreferences?.app !== false, helper: saved.updatePreferences?.helper !== false };
    return { ...empty, pins: arr(saved.pins), changes: arr(saved.changes), monitorOnly: arr(saved.monitorOnly), plans: arr(saved.plans),
      watchHistory: saved.watchHistory || {}, plcMarks, verifiedAds, adsNames, vmAddresses, updatePreferences };
  } catch (err) {
    return err.code === 'ENOENT' ? empty : { ...empty, updatePreferences: { app: false, helper: false } };
  }
}

function create({ log = () => {}, dataFile = null, openPath = null, onUpdate = () => {}, live = false, autoDiscover = false } = {}) {
  const worker = new PsWorker('worker'); // quick questions
  const scanner = new PsWorker('scanner'); // slow ARP sweeps, so they never block the UI's refresh
  const sweeper = new PsWorker('scan');
  const admin = new AdminWorker({ onStatus: () => { if (!disposed) pushMap(); } });
  const wire = live ? new PsWorker('wire', { script: 'wire.ps1', onEvent: wireEvent }) : null;
  const listening = new Map();
  const sightings = new Map();
  const bootRequests = new Map();
  const identityAttempts = new Map();
  const identityInFlight = new Set();
  const manualIdentifications = new Map();
  const vmInternetChecks = new Map();
  const guestAddresses = new Map();
  const runningNicLinks = new Map();
  const hostInternetChecks = new Map();
  let pathRules = new Set();
  let pathRuleRevision = 0;
  let readingPathRules = false;
  const internetRequests = new Map(); // a TCP handshake awaiting its answer -> { ts, session, owner, expectedAck }
  const internetEvidence = new Map(); // PLC device id or VM adapter key -> { ok, misses }
  let internetPoll = null;
  let readingNat = false;
  const wireUnavailable = new Set(); // VMware adapters live monitoring could not open
  const commissions = new Map();
  const known = new Set();
  let wireWarning = null;
  const memory = new Map();
  const bridgedSources = new Map();
  const linkStates = new Map();
  const linkSessions = new Map();
  const neighborStates = new Map();
  let hostSightings = [];
  let hostSightingsAt = 0;
  let linkPoll = null;
  let presenceTimer = null;
  let presenceDueAt = null;
  let checkingPresence = false;
  let linkReading = false;
  let linkReadAt = 0;
  let linkRefresh = null;
  let bootExpiry = null;
  let identityTimer = null;
  let identityWakeAt = 0;
  const discovered = new Map(); // adapter guid -> the link session and addresses last swept
  let discovery = null; // the automatic sweep in progress: { controller, done }
  let discoveryTimer = null;
  let manualScans = 0;
  const probeWaiters = new Map(); // `${ifIndex}|${ip}` -> { device, settle } for an ARP probe awaiting its answer
  let disposed = false;
  const store = loadStore(dataFile);
  let last = null;
  let topology = null;
  let revision = 0;
  let refreshing = null;
  let queued = null;
  let lastScan = null;
  let mapTimer = null;
  let watching = null;
  const checks = new Map();
  const watchSchedule = new Map();

  function saveStore() {
    if (!dataFile) return true;
    const temporary = dataFile + '.tmp';
    try {
      fs.mkdirSync(path.dirname(dataFile), { recursive: true });
      fs.writeFileSync(temporary, JSON.stringify({ ...store, changes: store.changes.slice(-100) }, null, 2));
      fs.renameSync(temporary, dataFile);
      return true;
    } catch (err) { log(`Could not save settings: ${err.message}`); return false; }
  }

  // ---- model ---------------------------------------------------------------

  function rememberBridgedAddresses(vms, adapters) {
    const bySegment = new Map(adapters.map((adapter) => [adapter.segmentId, adapter]));
    let changed = false;
    let remembered = false;
    bridgedSources.clear();
    for (const vm of vms) for (const nic of vm.nics) {
      const adapter = bySegment.get(nic.segmentId);
      if (nic.via !== 'bridged' || !adapter?.guid || !nic.mac) continue;
      const identity = `${adapter.guid}|${nic.mac}`;
      const key = JSON.stringify([path.normalize(vm.vmx).toLowerCase(), nic.vmnet, identity]);
      const saved = store.vmAddresses[key] || [];
      if (nic.ips.length && nic.ips.join(',') !== saved.join(',')) {
        delete store.vmAddresses[key];
        store.vmAddresses[key] = nic.ips;
        changed = true;
      }
      if (!nic.ips.length && saved.length) nic.lastIps = saved;
      if (vm.running && nic.state === 'ok') bridgedSources.set(identity, nic.ips.length ? nic.ips : nic.lastIps);
      // An address learned in an earlier session is where to look first: presence checks
      // poll it like any other, and it counts as current only once the guest answers.
      if (vm.running && nic.state === 'ok' && !nic.ips.length && saved.length && !memory.has(model.deviceKey(nic.segmentId, nic.mac))) {
        for (const ip of saved) model.noteDevice(memory, { segmentId: nic.segmentId, ifIndex: adapter.ifIndex, ip, mac: nic.mac, source: 'remembered' });
        remembered = true;
      }
    }
    if (changed) {
      const keys = Object.keys(store.vmAddresses);
      for (const key of keys.slice(0, Math.max(0, keys.length - 512))) delete store.vmAddresses[key];
      saveStore();
    }
    if (remembered) pushMap();
  }

  function noteNeighbors(neighbors, adapters) {
    const byIf = new Map(adapters.map((a) => [a.ifIndex, a]));
    const samples = new Map(adapters.filter((a) => a.up && a.shown).map((a) => [
      a.guid, { session: linkSessions.get(a.guid) || 0, entries: new Map() },
    ]));
    for (const n of arr(neighbors)) {
      const a = byIf.get(n.ifIndex);
      if (!a || !a.up || !a.shown) continue;
      const ip = String(n.ip).replace(/%.*$/, '');
      if (!n.v6) {
        if (!nu.isUnicastIPv4(ip)) continue;
        if (a.ipv4.some((x) => nu.broadcastOf(x.ip, x.prefix) === ip)) continue;
      }
      const sample = samples.get(a.guid);
      const previous = neighborStates.get(a.guid);
      const key = ip + '|' + n.mac;
      const before = previous?.entries.get(key);
      // The first cache read after reconnect establishes a baseline. Old Reachable entries
      // can persist in Windows across a cable swap, so keep them in history until refreshed.
      const verified = n.state === 'Reachable' && (!sample.session ||
        (previous?.session === sample.session && (!before || before.state !== 'Reachable' || before.verified)));
      sample.entries.set(key, { state: n.state, verified });
      model.noteDevice(memory, { segmentId: a.segmentId, ifIndex: a.ifIndex, ip, mac: n.mac, v6: n.v6, verified, source: n.v6 ? 'ipv6' : 'arp' });
      const mac = nu.normMac(n.mac);
      if (mac) known.add(`${a.guid}|${mac}`);
    }
    for (const [guid, sample] of samples) neighborStates.set(guid, sample);
  }

  /** Network issues and the devices or adapters they affect. */
  function findIssues(adapters, segments, devices, vmw) {
    const issues = [];
    for (const a of adapters) {
      if (!a.up) continue;
      for (const ip of a.duplicates) issues.push({
        level: 'fail', title: `Windows detected an address conflict for ${ip}`,
        text: `This PC · ${a.name}`,
        next: 'Check the IP plan or DHCP lease for that address. Give this PC or the other device a different address once you know which one should keep it.',
        segmentIds: [a.segmentId],
      });
    }
    const up = adapters.filter((a) => a.up && a.kind !== 'vmnet');
    const claims = new Map();
    for (const device of devices) {
      if (!device.mac || !device.present) continue;
      for (const ip of device.claimedIps) {
        const key = `${device.segmentId}|${ip}`;
        const entry = claims.get(key) || { segmentId: device.segmentId, ip, owners: [] };
        entry.owners.push({ name: device.assetLabel || device.label, mac: device.mac, ip, segmentId: device.segmentId });
        claims.set(key, entry);
      }
    }
    for (const { segmentId, ip, owners } of claims.values()) {
      if (owners.length < 2) continue;
      const segment = segments.find((s) => s.id === segmentId);
      issues.push({
        level: 'fail', title: `Possible IP conflict for ${ip}`,
        text: `${owners.length} devices recently advertised this address on ${segment?.label || 'the same network'}.`,
        owners, next: 'Check the IP plan or DHCP lease to identify the intended owner. Change the other device’s address in its own settings.',
      });
    }
    for (let i = 0; i < up.length; i++) {
      for (let j = i + 1; j < up.length; j++) {
        const clash = up[i].ipv4.find((x) => up[j].ipv4.some((y) => nu.subnetsOverlap(x.ip, x.prefix, y.ip, y.prefix)));
        if (clash) issues.push({ level: 'warn', title: `${up[i].name} and ${up[j].name} share a subnet`,
          text: `Both have addresses in ${clash.cidr}. Windows selects an interface for each destination.`,
          next: 'Use the intended adapter for this subnet. For a dedicated machine connection, check the route to the device before changing either adapter.',
          segmentIds: [up[i].segmentId, up[j].segmentId] });
      }
    }
    for (const s of segments) {
      for (const zone of s.subnets) {
        if (!zone.notice || !zone.presentCount || zone.notice.elsewhere) continue;
        issues.push({
          level: 'warn', title: `No ${zone.cidr} address on ${s.label}`,
          text: zone.notice.summary, next: zone.notice.next,
          action: { kind: 'subnet', segmentId: s.id, cidr: zone.cidr },
        });
      }
    }
    if (vmw.installed) {
      const stopped = vmw.services.filter((s) => ['VMware NAT Service', 'VMnetDHCP'].includes(s.name) && s.status === 'Stopped');
      for (const service of stopped) {
        const nat = service.name === 'VMware NAT Service';
        issues.push({
          level: nat ? 'fail' : 'warn', title: `${nat ? 'VMware NAT' : 'VMware DHCP'} service is stopped`,
          text: nat ? 'VM adapters that use VMware NAT need this service for internet access.' : 'VM adapters that use VMware DHCP may be unable to obtain an address.',
          segmentIds: segments.filter((s) => s.kind === 'nat' || (!nat && s.kind === 'hostonly')).map((s) => s.id),
          action: { kind: 'apply', label: 'Restart VMware network services', apply: { type: 'restartVmwareNet' } },
        });
      }
    }
    return issues;
  }

  async function readTopology() {
    const sampledAt = Date.now();
    const snapshotReady = worker.call('snapshot', { withoutNeighbors: true }, 30000);
    const vmsReady = Promise.all([
      vmware.readInventory(),
      snapshotReady.then((snapshot) => vmware.listRunning(snapshot.vmware?.installPath)),
    ]).then(([inventory, running]) => {
      const key = (vmx) => path.normalize(vmx).toLowerCase();
      const entries = new Map(inventory.map((entry) => [key(entry.vmx), entry]));
      const runningKeys = new Set();
      for (const vmx of running) {
        const id = key(vmx);
        runningKeys.add(id);
        if (!entries.has(id)) entries.set(id, { vmx });
      }
      return Promise.all([...entries.values()].map((entry) => vmware.loadVm(entry, runningKeys)));
    });
    // The running VM query and VM file reads can overlap the Windows neighbor query.
    const [snapshot, vmsRaw, leases, natGateway] = await Promise.all([
      snapshotReady,
      vmsReady,
      vmware.readLeases(),
      vmware.readNatGateway(),
    ]);
    return { snapshot, vmsRaw, leases, natGateway, sampledAt, ts: Date.now() };
  }

  function buildState(neighbors) {
    const { snapshot, vmsRaw, leases, natGateway } = topology;
    const installPath = snapshot.vmware?.installPath || null;
    const currentLinks = linkReadAt && (Date.now() - linkReadAt < 4000 || topology.sampledAt <= linkReadAt);
    const effective = !currentLinks ? snapshot : {
      ...snapshot, adapters: arr(snapshot.adapters).map((raw) => {
        const live = linkStates.get(raw.guid);
        if (!live) return raw;
        const status = live.up ? 'Up' : raw.status === 'Disabled' ? 'Disabled' : 'Disconnected';
        const pending = live.up && live.changedAt > topology.sampledAt;
        if (status === raw.status && !pending) return raw;
        return { ...raw, status, pending, addresses: pending ? [] : raw.addresses };
      }),
    };
    const adaptersAll = model.buildAdapters(effective);
    if (last) recordLinkChanges(last.adapters, adaptersAll.filter((adapter) => adapter.shown));
    const { segments, vmnetHome } = model.buildSegments(adaptersAll, snapshot, vmsRaw.filter((v) => v.exists), natGateway);
    if (neighbors) noteNeighbors(neighbors, adaptersAll);
    const rows = store.plans.flatMap((plan) => plan.rows);
    const serials = Map.groupBy(rows.filter((row) => row.serial), (row) => row.serial.toLowerCase());
    const macs = new Map(rows.filter((row) => row.mac).map((row) => [row.mac, row]));
    const verifiedAds = new Set(store.verifiedAds);
    const devices = model.finishDevices(memory, adaptersAll, segments, vmsRaw, natGateway, linkSessions).map((d) => {
      const identity = assets.identityOf(d);
      const serialMatches = identity.serial ? (serials.get(identity.serial.toLowerCase()) || []).filter((row) =>
        !row.manufacturer || row.manufacturer.toLowerCase() === identity.manufacturer?.toLowerCase()) : [];
      const asset = macs.get(d.mac) || (serialMatches.length === 1 ? serialMatches[0] : null);
      const plcMark = store.plcMarks[d.mac] ?? null;
      // ODVA's EtherNet/IP device profile for a programmable logic controller.
      const plcEvidence = d.identity.eip?.deviceType === CIP_PLC_PROFILE ? 'eip'
        : d.mac && (verifiedAds.has(d.mac) || d.identity.ads?.twincat) ? 'ads' : null;
      const observed = memory.get(d.id)?.internet;
      const adapter = observed && adaptersAll.find((a) => a.ifIndex === d.ifIndex);
      const internet = d.present && observed?.source === d.ip && observed.session === (linkSessions.get(adapter?.guid) || 0) ? observed : null;
      const cachedName = !identity.name && verifiedAds.has(d.mac) ? store.adsNames[d.mac] : null;
      return { ...d, label: cachedName || d.label, hardware: cachedName ? { ...identity, name: cachedName } : identity,
        assetLabel: asset?.label || null, plcMark, plcEvidence, isPlc: plcMark ?? Boolean(plcEvidence), internet };
    });
    for (const vm of vmsRaw) if (!vm.running) runningNicLinks.delete(vm.vmx);
    const vms = model.finishVms(vmsRaw, vmnetHome, segments, devices, leases, runningNicLinks);
    rememberBridgedAddresses(vms, adaptersAll);
    for (const [vmx, report] of guestAddresses) {
      if (Date.now() - report.ts > HOST_SIGHTINGS_TTL ||
          !vms.some((vm) => vm.vmx === vmx && vm.running && vm.vmciCid === report.cid)) guestAddresses.delete(vmx);
    }
    for (const vm of vms) {
      const check = vmInternetChecks.get(vm.vmx);
      if (!vm.running) vmInternetChecks.delete(vm.vmx);
      else if (check?.result) vm.internet = check.result;
      for (const nic of vm.nics) {
        const report = guestAddresses.get(vm.vmx)?.adapters.get(nic.mac);
        if (report) {
          nic.observedIps = nic.ips;
          const known = new Map(nic.ips.map((ip) => [ip, { ip, prefix: null }]));
          if (report.complete) {
            const assigned = new Set(report.addresses.map(({ ip }) => ip));
            for (const ip of known.keys()) if (!assigned.has(ip)) known.delete(ip);
          }
          for (const address of report.addresses) known.set(address.ip, address);
          nic.addresses = [...known.values()];
          if (nic.state === 'ok') nic.ips = nic.addresses.filter((address) => nu.isUnicastIPv4(address.ip)).map((address) => address.ip);
        }
        Object.assign(nic, adapterInternet(vm, nic, adaptersAll));
      }
    }
    const windowsAdapters = adaptersAll.map((a) => {
      const check = hostInternetChecks.get(a.guid);
      const pathPrefix = pathBlockKey(a.guid) + '|';
      const blockedPaths = [...pathRules].filter((key) => key.startsWith(pathPrefix)).map((key) => key.slice(pathPrefix.length));
      const internet = a.up && !blockedPaths.includes('internet') && check?.session === (linkSessions.get(a.guid) || 0) && check.gateways === a.gateways.join(',') &&
        a.ipv4.some((addr) => addr.ip === check.source) ? check : null;
      return { ...a, internet, blockedPaths, monitorOnly: store.monitorOnly.includes(a.guid) };
    });
    const adapters = windowsAdapters.filter((a) => a.shown);
    const displayDevices = mergeHostSightings(adapters, devices);
    const visibleSegments = segments.map((s) => ({ ...s, subnets: model.subnetsOf(s, adapters, displayDevices).map((zone) => ({
      ...zone, notice: model.subnetNotice(s, zone, adapters),
    })) }));
    const vmw = { installed: Boolean(installPath), installPath, services: arr(snapshot.vmware?.services), natGateway };
    last = {
      ts: Date.now(),
      revision: ++revision,
      host: { hostname: snapshot.hostname, elevated: Boolean(snapshot.elevated), adminSession: admin.active },
      adapters,
      ipAdapters: windowsAdapters.filter((a) => a.ipv4Enabled && a.guid),
      segments: visibleSegments,
      vms,
      devices: displayDevices,
      vmware: vmw,
      issues: findIssues(adapters, visibleSegments, devices, vmw),
      pins: store.pins,
      changes: store.changes.slice(-40).reverse(),
      lastScan,
      wireWarning,
      bootRequests: pendingRequests(adapters),
      plans: store.plans.map(({ id, name, rows }) => ({ id, name, size: rows.length })),
    };
    scheduleIdentityChecks();
    schedulePresenceCheck();
    scheduleDiscovery();
    return last;
  }

  async function syncPathRules() {
    if (!live || disposed || readingPathRules) return;
    readingPathRules = true;
    const before = pathRuleRevision;
    try {
      const keys = await worker.call('pathRules', {}, 7000);
      if (disposed || before !== pathRuleRevision || !Array.isArray(keys)) return;
      const seen = new Set(keys.flatMap((key) => {
        const parts = /^NetWizPath-([0-9a-f]{32})-(internet|[\d.]+)-(inbound|outbound)$/i.exec(String(key));
        return parts ? [`${parts[1].toLowerCase()}|${parts[2].toLowerCase()}`] : [];
      }));
      if (seen.size !== pathRules.size || [...seen].some((key) => !pathRules.has(key))) {
        pathRules = seen;
        pushMap();
      }
    } catch (err) { if (!disposed) log(`Connection rules: ${err.message}`); }
    finally { readingPathRules = false; }
  }

  async function doRefresh(full) {
    if (full || !topology || Date.now() - topology.ts > 60000) {
      const before = topology;
      const reading = readTopology();
      // The worker serializes the queries. VMware file reads and vmrun overlap the neighbor query.
      const neighbors = worker.call('neighbors', {}, 45000);
      const [updated, entries] = await Promise.all([reading, neighbors]);
      topology = updated;
      if (before) {
        const localRoutes = (state) => JSON.stringify([state.adapters.map((a) => [a.ifIndex, a.status, a.addresses]), state.routes]);
        if (localRoutes(before.snapshot) !== localRoutes(updated.snapshot)) {
          watchSchedule.clear();
          identityAttempts.clear();
        }
      }
      const state = buildState(entries);
      syncPathRules();
      if (wire && !disposed) {
        syncWire(state.adapters);
        if (!linkPoll) {
          linkPoll = setInterval(sampleLinks, 800);
          linkPoll.unref?.();
          sampleLinks();
        }
        if (!internetPoll) {
          internetPoll = setInterval(() => { expireInternetRequests(); checkNatConnections(); }, INTERNET_CHECK_MS);
          internetPoll.unref?.();
        }
      }
      return state;
    }
    return buildState(await worker.call('neighbors', {}, 12000));
  }

  function recordLinkChanges(before, after) {
    const live = new Map(after.map((adapter) => [adapter.guid, adapter]));
    let changed = false;
    for (const adapter of before) {
      const next = live.get(adapter.guid);
      if (!adapter.guid || adapter.up === Boolean(next?.up)) continue;
      const now = Date.now();
      linkSessions.set(adapter.guid, now);
      for (const [key, entry] of bootRequests) if (entry.guid === adapter.guid) bootRequests.delete(key);
      for (const [key, job] of commissions) {
        if (job.guid === adapter.guid) {
          commissions.delete(key);
          job.reject(new Error('Commissioning stopped because the Ethernet link changed.'));
        }
      }
      watchSchedule.clear();
      const text = adapter.name + (next?.up ? ' link restored' : ' link disconnected');
      const segmentId = adapter.segmentId;
      if (adapter.kind === 'ethernet' || adapter.kind === 'wifi') onUpdate({ kind: 'link', message: text + '.', up: Boolean(next?.up), ifIndex: adapter.ifIndex });
      for (const pin of store.pins) {
        const samples = store.watchHistory[pin.id] || [];
        const recent = samples.at(-1);
        if (pin.segmentId !== segmentId && recent?.adapter !== adapter.name) continue;
        samples.push({ ts: now, ip: recent?.ip || pin.ip, adapter: adapter.name, level: 'warn', text, ms: null, event: true });
        store.watchHistory[pin.id] = samples.slice(-500);
        changed = true;
        onUpdate({ kind: 'watch', result: { id: pin.id, ip: recent?.ip || pin.ip, level: 'warn', text, ms: null, vms: [] } });
      }
    }
    if (changed) saveStore();
  }

  async function sampleLinks() {
    if (linkReading || disposed || !topology) return;
    linkReading = true;
    try {
      const rows = await wire.call('links', {}, 3500);
      if (disposed) return;
      const statuses = new Map(arr(rows).map(({ guid, status }) => [guid, status]));
      const now = Date.now();
      linkReadAt = now;
      let changed = false;
      for (const raw of arr(topology.snapshot.adapters)) {
        if (!raw.guid || !statuses.has(raw.guid)) continue;
        const up = statuses.get(raw.guid) === 'Up';
        const previous = linkStates.get(raw.guid);
        if (up === (previous?.up ?? raw.status === 'Up')) {
          if (!previous) linkStates.set(raw.guid, { up, changedAt: 0 });
          continue;
        }
        linkStates.set(raw.guid, { up, changedAt: now });
        changed = true;
      }
      if (!changed) return;
      const state = buildState();
      syncWire(state.adapters);
      onUpdate({ kind: 'map', state });
      clearTimeout(linkRefresh);
      linkRefresh = setTimeout(() => {
        if (!disposed) refresh().then((updated) => { if (!disposed) onUpdate({ kind: 'map', state: updated }); }).catch((err) => log(err.message));
      }, 160);
    } catch { /* full Windows snapshots remain available if the fast link query fails */ }
    finally { linkReading = false; }
  }

  function pendingRequests(adapters) {
    const now = Date.now();
    return [...bootRequests.values()].filter((entry) => now - entry.ts < BOOT_REQUEST_TTL &&
      adapters.some((a) => a.up && a.guid === entry.guid && a.ifIndex === entry.ifIndex))
      .map(({ ts, ifIndex, segmentId, request }) => ({
        ts, ifIndex, segmentId, mac: request.mac, hostname: request.hostname,
        type: request.type ? 'DHCP' : 'BOOTP', canOffer: request.type !== 3,
      }));
  }

  function expireBootRequests() {
    bootExpiry = null;
    const now = Date.now();
    let next = Infinity;
    let changed = false;
    for (const [key, entry] of bootRequests) {
      const deadline = entry.ts + BOOT_REQUEST_TTL;
      if (deadline <= now) { bootRequests.delete(key); changed = true; }
      else next = Math.min(next, deadline);
    }
    if (changed) pushMap();
    if (Number.isFinite(next)) bootExpiry = setTimeout(expireBootRequests, next - now).unref();
  }

  /* Internet seen from outside the device: a PLC's or a VM adapter's own TCP handshake with
     a public address, captured on the wire. For a VM it is its bridged adapter's traffic,
     or a NAT adapter's on VMnet8. VMware gives a guest's frames this PC's MAC on a Wi-Fi
     bridge, so there the guest is known by its address. */
  const vmAdapterKey = (vmx, index) => JSON.stringify([vmx, index]);
  const evidenceFor = (key) => {
    if (!internetEvidence.has(key)) internetEvidence.set(key, { ok: null, misses: [] });
    return internetEvidence.get(key);
  };

  function internetOwner(adapter, ip, mac) {
    const id = model.deviceKey(adapter.segmentId, mac);
    const plc = last.devices.find((entry) => entry.id === id && entry.isPlc && entry.present && entry.ip === ip);
    if (plc) return { key: id, subnet: plc.subnet, plc: true };
    if (adapter.ipv4.some((addr) => addr.ip === ip)) return null; // this PC's own traffic
    for (const vm of last.vms) {
      if (!vm.running) continue;
      const nic = vm.nics.find((entry) => entry.state === 'ok' && entry.segmentId === adapter.segmentId &&
        (entry.mac === mac || (adapter.kind === 'wifi' && mac === adapter.mac && entry.ips.includes(ip))));
      if (nic) return { key: vmAdapterKey(vm.vmx, nic.index), subnet: null, plc: false };
    }
    return null;
  }

  function internetWorks(owner, ip, ts, session, via) {
    const evidence = evidenceFor(owner.key);
    const news = !evidence.ok || evidence.misses.length || ts - evidence.ok.ts >= 30000;
    evidence.ok = { ts, source: ip, session, via };
    evidence.misses = [];
    if (owner.plc) {
      const record = memory.get(owner.key);
      if (record && (news || !record.internet)) record.internet = { level: 'ok', source: ip, ts, session };
    }
    if (news) pushMap();
  }

  /** Handshakes left unanswered count as misses; enough of them and the internet is not working. */
  function expireInternetRequests(now = Date.now()) {
    let changed = false;
    for (const [key, request] of internetRequests) {
      if (now - request.ts <= INTERNET_ANSWER_MS) continue;
      internetRequests.delete(key);
      const evidence = evidenceFor(request.owner.key);
      evidence.misses = [...evidence.misses.filter((ts) => now - ts < INTERNET_FAILING_WINDOW_MS), request.ts];
      if (evidence.misses.length === INTERNET_FAILING_MISSES) {
        if (request.owner.plc && memory.get(request.owner.key)) memory.get(request.owner.key).internet = null;
        changed = true;
      }
    }
    if (changed) pushMap();
  }

  function observeInternet(adapter, hit) {
    const tcp = hit.handshake;
    if (!tcp) return;
    const ip = tcp.reply ? tcp.toIp : hit.ip;
    const mac = tcp.reply ? tcp.toMac : hit.mac;
    const publicAddress = tcp.reply ? hit.ip : tcp.toIp;
    if (NON_PUBLIC.some(({ network, prefix }) => nu.inSubnet(publicAddress, network, prefix)) ||
        adapter.ipv4.some((addr) => nu.inSubnet(publicAddress, addr.ip, addr.prefix))) return;
    const owner = internetOwner(adapter, ip, mac);
    const network = nu.parseCidr(owner?.subnet);
    if (!owner || (network && nu.inSubnet(publicAddress, network.network, network.prefix)) || addressConflict(last, ip, adapter.segmentId)) return;
    const sourcePort = tcp.reply ? tcp.toPort : tcp.fromPort;
    const targetPort = tcp.reply ? tcp.fromPort : tcp.toPort;
    const gateway = tcp.reply ? hit.mac : tcp.toMac;
    const key = `${owner.key}|${ip}|${sourcePort}|${gateway}|${publicAddress}|${targetPort}`;
    const ts = Date.now();
    const session = linkSessions.get(adapter.guid) || 0;
    expireInternetRequests(ts);
    if (!tcp.reply) {
      internetRequests.set(key, { ts, session, owner, expectedAck: (tcp.sequence + 1) >>> 0 });
      if (internetRequests.size > 512) internetRequests.delete(internetRequests.keys().next().value);
      return;
    }
    const request = internetRequests.get(key);
    internetRequests.delete(key);
    if (!request || ts - request.ts > INTERNET_ANSWER_MS || request.session !== session || request.expectedAck !== tcp.acknowledgement) return;
    internetWorks(owner, ip, ts, session, 'traffic');
  }

  /* VMware NAT opens a NAT guest's connections from this PC, as vmnat.exe. An established
     one to a public address proves that guest's internet, when only one running VM uses NAT;
     with several, only their own handshakes on VMnet8 say which. */
  async function checkNatConnections() {
    const guests = last.vms.filter((vm) => vm.running).flatMap((vm) => vm.nics.filter((nic) => nic.via === 'nat' && nic.state === 'ok').map((nic) => [vm, nic]));
    if (guests.length !== 1 || readingNat) return;
    readingNat = true;
    try {
      const rows = arr(await worker.call('natConnections', {}, 8000));
      if (disposed) return;
      const remote = rows.find((row) => nu.isUnicastIPv4(row.remote) && !NON_PUBLIC.some(({ network, prefix }) => nu.inSubnet(row.remote, network, prefix)));
      const [vm, nic] = guests[0];
      const adapter = last.adapters.find((a) => a.segmentId === nic.segmentId);
      if (remote && last.vms.find((entry) => entry.vmx === vm.vmx)?.running) {
        internetWorks({ key: vmAdapterKey(vm.vmx, nic.index), plc: false }, nic.ips[0] || null, Date.now(), linkSessions.get(adapter?.guid) || 0, 'nat');
      }
    } catch (err) { if (!disposed) log(`VMware NAT connections: ${err.message}`); }
    finally { readingNat = false; }
  }

  /** What is known about one VM adapter's internet, for the map. */
  function adapterInternet(vm, nic, adapters, now = Date.now()) {
    const adapter = adapters.find((a) => a.segmentId === nic.segmentId);
    const live = vm.running && nic.state === 'ok';
    const evidence = internetEvidence.get(vmAdapterKey(vm.vmx, nic.index));
    const ok = live && evidence?.ok && evidence.ok.session === (linkSessions.get(adapter?.guid) || 0) && now - evidence.ok.ts < INTERNET_FRESH_MS ? evidence.ok : null;
    const guestTest = vm.internet?.level === 'ok' && vm.internet.nicIndex === nic.index ? vm.internet.ts || 0 : 0;
    const lastMiss = evidence?.misses.at(-1) || 0;
    const failing = live && evidence?.misses.length >= INTERNET_FAILING_MISSES && now - lastMiss < INTERNET_FAILING_WINDOW_MS && lastMiss > guestTest;
    // A host-only network has no route out, unless Windows shares a connection into it (192.168.137.1).
    const sharedIn = adapter?.ipv4.some((addr) => addr.ip === '192.168.137.1');
    return {
      internet: ok && !failing ? { level: 'ok', source: ok.source, ts: ok.ts, via: ok.via } : null,
      internetFailing: failing ? lastMiss : null,
      internetPath: nic.via === 'hostonly' && !sharedIn ? 'none' : null,
    };
  }

  function wireEvent(event) {
    if (event.event === 'topology') { sampleLinks(); onUpdate({ kind: 'topology' }); return; }
    if (event.event === 'lost') {
      listening.delete(event.index);
      wire.call('stop', { index: event.index }).catch(() => {});
      wireWarning = 'Live monitoring lost an adapter. Refresh its connection to reconnect.';
      pushMap();
      return;
    }
    const adapter = last?.adapters.find((a) => a.ifIndex === event.index && a.up);
    if (!adapter || typeof event.bytes !== 'string') return;
    const hit = link.readFrame(Buffer.from(event.bytes, 'base64'));
    if (hit) observeInternet(adapter, hit);
    // VMware rewrites a guest's MAC to this PC's on a Wi-Fi bridge, so a probed VM answers with our own.
    const probed = hit?.source === 'arp' ? probeWaiters.get(`${adapter.ifIndex}|${hit.ip}`) : null;
    if (probed && hit.mac === adapter.mac && adapter.kind === 'wifi' && probed.device.role === 'vm' && !adapter.ipv4.some((x) => x.ip === hit.ip)) {
      model.noteDevice(memory, { segmentId: adapter.segmentId, ifIndex: adapter.ifIndex, ip: hit.ip, mac: probed.device.mac, verified: true, source: 'arp' });
      probed.settle();
      pushMap();
      return;
    }
    if (!hit || hit.mac === adapter.mac || last.adapters.some((a) => a.mac === hit.mac)) return;
    const identity = `${adapter.guid}|${hit.mac}`;
    const prior = memory.get(model.deviceKey(adapter.segmentId, hit.mac));
    // A learned MAC and IPv4 pair can be tracked across subnets without treating routed IPs as new neighbors.
    const bridgedSource = bridgedSources.get(identity)?.includes(hit.ip);
    const knownAddressSource = bridgedSource || prior?.ips.includes(hit.ip) || bootRequests.has(identity);
    if (hit.source === 'ipv4' && !knownAddressSource && !adapter.ipv4.some((entry) => nu.inSubnet(hit.ip, entry.ip, entry.prefix))) return;
    const now = Date.now();
    if (hit.request && adapter.kind !== 'vmnet') {
      if (hit.ip === '0.0.0.0' && hit.request.clientIp === '0.0.0.0' && [0, 1, 3].includes(hit.request.type)) {
        bootRequests.delete(identity);
        bootRequests.set(identity, { ts: now, ifIndex: adapter.ifIndex, guid: adapter.guid, segmentId: adapter.segmentId, request: hit.request });
        if (bootRequests.size > 200) bootRequests.delete(bootRequests.keys().next().value);
        if (!bootExpiry) bootExpiry = setTimeout(expireBootRequests, BOOT_REQUEST_TTL).unref();
      }
      if (hit.ip === '0.0.0.0' && hit.request.clientIp === '0.0.0.0') {
        respondToBoot(identity, adapter, hit.request).catch((err) => onUpdate({ kind: 'device', message: err.message }));
      }
    }
    const ip = hit.source === 'ipv4' && !knownAddressSource ? null : hit.v6 || nu.isUnicastIPv4(hit.ip) ? hit.ip : null;
    const claim = Boolean(ip && (hit.claim || hit.source === 'profinet'));
    if ((claim || hit.source === 'ipv4' || hit.request?.clientIp === hit.ip) &&
        nu.isUnicastIPv4(hit.ip) && !nu.isLinkLocal(hit.ip) && bootRequests.delete(identity)) pushMap();
    const key = `${identity}|${linkSessions.get(adapter.guid) || 0}|${ip || ''}|${hit.source}|${claim}`;
    if (now - (sightings.get(key) || 0) < 15000 && !hit.request) return;
    sightings.set(key, now);
    if (sightings.size > 4000) sightings.delete(sightings.keys().next().value);
    if (claim && adapter.ipv4.some((entry) => entry.ip === ip)) {
      onUpdate({ kind: 'device', message: `${hit.mac} is advertising this PC’s address ${ip} on ${adapter.name}.` });
    }
    const newAddress = ip && !hit.v6 && prior?.ips.length && !prior.ips.includes(ip);
    model.noteDevice(memory, { segmentId: adapter.segmentId, ifIndex: adapter.ifIndex, ...hit, ip, claim, verified: true });
    if (hit.source === 'arp' && ip) probeWaiters.get(`${adapter.ifIndex}|${ip}`)?.settle();
    if (!known.has(identity)) {
      known.add(identity);
      if (known.size > 12000) known.delete(known.values().next().value);
      onUpdate({ kind: 'device', change: 'new', ifIndex: adapter.ifIndex, mac: hit.mac, ip, message: `New device on ${adapter.name}${ip ? ` · ${ip}` : ` · ${hit.mac}`}` });
    } else if (newAddress) {
      onUpdate({ kind: 'device', change: 'address', ifIndex: adapter.ifIndex, mac: hit.mac, ip, message: `New address on ${adapter.name} · ${ip}` });
    }
    pushMap();
  }

  function syncWire(adapters) {
    // VMware's own adapters are watched too (NAT guests' traffic); they may not open, quietly.
    const wanted = new Map(adapters.filter((a) => a.up && a.guid && (['ethernet', 'wifi'].includes(a.kind) || (a.kind === 'vmnet' && !wireUnavailable.has(a.guid))))
      .map((a) => [a.ifIndex, a]));
    for (const [index, guid] of listening) {
      if (wanted.get(index)?.guid === guid) continue;
      listening.delete(index);
      wire.call('stop', { index }).catch(() => {});
    }
    for (const [index, adapter] of wanted) {
      if (listening.has(index)) continue;
      listening.set(index, adapter.guid);
      wire.call('listen', { index, guid: adapter.guid }, 12000).then(() => {
        if (wireWarning && adapter.kind !== 'vmnet') { wireWarning = null; pushMap(); }
      }).catch((err) => {
        listening.delete(index);
        if (adapter.kind === 'vmnet') { wireUnavailable.add(adapter.guid); log(`Live monitoring on ${adapter.name}: ${err.message}`); return; }
        wireWarning = err.message;
        pushMap();
      });
    }
  }

  function commissionKey(adapter, mac) { return `${adapter.guid}|${mac}`; }

  async function respondToBoot(key, adapter, request) {
    const job = commissions.get(key);
    if (!job || job.busy || Date.now() > job.until || store.monitorOnly.includes(adapter.guid)) return;
    if (!adapter.up || adapter.gateways.length || listening.get(adapter.ifIndex) !== job.guid ||
        adapter.ifIndex !== job.ifIndex || !adapter.ipv4.some((a) => a.ip === job.sourceIp)) {
      commissions.delete(key);
      job.reject(new Error('Commissioning stopped because the Ethernet configuration changed.'));
      return;
    }
    if (![0, 1, 3].includes(request.type) || (request.type !== 0) !== job.dhcp) return;
    if (request.type === 3 && (job.xid !== request.xid || request.requested !== job.ip || (request.server && request.server !== job.sourceIp))) return;
    job.busy = true;
    try {
      const frame = link.bootReply(request, { ...job, mac: adapter.mac });
      await wire.call('send', { index: adapter.ifIndex, frame: frame.toString('base64') });
      if (commissions.get(key) !== job) return;
      if (request.type === 1) {
        job.xid = request.xid;
        onUpdate({ kind: 'device', message: `Offered ${job.ip} to ${request.mac}. Waiting for the device to request it.` });
      } else {
        commissions.delete(key);
        job.resolve({ ip: job.ip, mac: request.mac, type: request.type ? 'DHCP' : 'BOOTP' });
      }
    } catch (err) {
      if (commissions.get(key) === job) commissions.delete(key);
      job.reject(err);
    } finally { job.busy = false; }
  }

  async function commission({ ifIndex, mac, ip, prefix, isolated, noExpiry = false }) {
    if (typeof noExpiry !== 'boolean') throw new Error('Choose a valid DHCP lease duration.');
    if (!wire || isolated !== true || !nu.isDeviceMac(mac) || !nu.isUnicastIPv4(ip) || !Number.isInteger(prefix) || prefix < 8 || prefix > 30) {
      throw new Error('Select a BOOTP/DHCP requester on an isolated Ethernet link and enter a valid IP and prefix.');
    }
    const st = await current(30000);
    const adapter = knownAdapter(st, ifIndex);
    if (!adapter.up || adapter.kind !== 'ethernet' || adapter.monitorOnly || !adapter.mac || adapter.gateways.length) {
      throw new Error('Choose an active Ethernet commissioning adapter with no default gateway and Monitor only turned off.');
    }
    const source = adapter.ipv4.find((a) => nu.inSubnet(ip, a.ip, prefix) && nu.inSubnet(ip, a.ip, a.prefix));
    if (!source || listening.get(ifIndex) !== adapter.guid) throw new Error('Enable live monitoring and put the selected PC adapter in the new address’s subnet first.');
    if (ip === nu.cidrOf(ip, prefix).split('/')[0] || ip === nu.broadcastOf(ip, prefix) || st.adapters.some((a) => a.ipv4.some((x) => x.ip === ip))) {
      throw new Error('Choose an unused host address.');
    }
    const key = commissionKey(adapter, nu.normMac(mac));
    const seen = bootRequests.get(key);
    if (!seen || Date.now() - seen.ts >= BOOT_REQUEST_TTL || seen.request.type === 3 || commissions.has(key)) {
      throw new Error('Wait for a fresh BOOTP request or DHCP discovery from this device before assigning its address.');
    }
    if (noExpiry && seen.request.type !== 1) throw new Error('Choose a DHCP requester for a lease with no expiration.');
    const occupied = await scanner.call('arp', { items: [{ ifIndex, ip }], threads: 1 }, 7000);
    if (arr(occupied).some((hit) => nu.normMac(hit.mac) !== nu.normMac(mac))) throw new Error('Another device already answers for that address.');
    const latest = await refresh();
    const liveAdapter = latest.adapters.find((a) => a.guid === adapter.guid && a.ifIndex === ifIndex && a.up);
    const fresh = bootRequests.get(key);
    if (disposed || !liveAdapter || liveAdapter.gateways.length || !liveAdapter.ipv4.some((a) => a.ip === source.ip && a.prefix === source.prefix) ||
        !fresh || Date.now() - fresh.ts >= BOOT_REQUEST_TTL || fresh.request.xid !== seen.request.xid || fresh.request.type !== seen.request.type ||
        (linkSessions.get(adapter.guid) || 0) > seen.ts || listening.get(ifIndex) !== adapter.guid ||
        [...commissions.values()].some((job) => job.guid === adapter.guid && job.ip === ip)) {
      throw new Error('The commissioning link, requester, or address changed. Check the device and try again.');
    }
    if (store.monitorOnly.includes(adapter.guid) || commissions.has(key)) throw new Error('This adapter or device is busy.');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        commissions.delete(key);
        reject(new Error('The device did not finish requesting the address. Power it up on the isolated link and try again.'));
      }, 25000);
      const job = {
        guid: adapter.guid, ifIndex, ip, prefix, dhcp: seen.request.type === 1, noExpiry, sourceIp: source.ip,
        until: Date.now() + 25000, xid: null, busy: false,
        resolve: (result) => { clearTimeout(timer); resolve(result); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      };
      commissions.set(key, job);
      respondToBoot(key, liveAdapter, fresh.request).catch(job.reject);
    });
  }

  function pushMap() {
    if (!topology || mapTimer) return;
    mapTimer = setTimeout(() => {
      mapTimer = null;
      if (topology) onUpdate({ kind: 'map', state: buildState() });
    }, 50);
  }

  /** Never hands back a snapshot that was started before the caller asked. */
  function refresh(full = true) {
    if (!refreshing) {
      refreshing = doRefresh(full).finally(() => { refreshing = null; });
      return refreshing;
    }
    if (!full) return refreshing;
    if (!queued) queued = refreshing.catch(() => {}).then(() => { queued = null; return refresh(); });
    return queued;
  }

  const current = async (maxAgeMs = 4000) => (last && topology && Date.now() - topology.ts < maxAgeMs ? last : refresh());

  // ---- discovery -----------------------------------------------------------

  async function sweep(items, adapters, signal, advance) {
    const byIf = new Map(adapters.map((adapter) => [adapter.ifIndex, adapter]));
    const batchSize = 128;
    for (let offset = 0; offset < items.length && !signal?.aborted; offset += batchSize) {
      const batch = items.slice(offset, offset + batchSize).filter((item) => !store.monitorOnly.includes(byIf.get(item.ifIndex)?.guid));
      if (!batch.length) continue;
      const stop = () => sweeper.stop();
      signal?.addEventListener('abort', stop, { once: true });
      let hits;
      const startedAt = Date.now();
      try { hits = await sweeper.call('arp', { items: batch, threads: batch.length }, 15000); }
      catch (err) { if (signal?.aborted) return; throw err; }
      finally { signal?.removeEventListener('abort', stop); }
      for (const hit of arr(hits)) {
        const a = byIf.get(hit.ifIndex);
        if (a && linkCurrent(a, startedAt)) model.noteDevice(memory, { segmentId: a.segmentId, ifIndex: a.ifIndex, ip: hit.ip, mac: hit.mac, verified: true, source: 'arp' });
      }
      if (arr(hits).length) pushMap();
      advance(batch.length);
    }
  }

  function linkCurrent(adapter, startedAt) {
    return Boolean(last?.adapters.find((a) => a.guid === adapter.guid && a.up) && (linkSessions.get(adapter.guid) || 0) <= startedAt);
  }

  const addressesOnLink = (adapter, ips) => ips.every((ip) => adapter.ipv4.some((local) => nu.inSubnet(ip, local.ip, local.prefix)));

  /** On a diagram: a PLC, or an adapter of a running VM. */
  function onDiagram(device) {
    return device.isPlc || (device.role === 'vm' && Boolean(last.vms.find((vm) => vm.vmx === device.vm?.vmx)?.running));
  }

  function presenceTargets() {
    const adapters = new Map(last.adapters.filter((a) => a.up && !a.monitorOnly).map((a) => [a.ifIndex, a]));
    const targets = [];
    for (const device of last.devices) {
      const adapter = adapters.get(device.ifIndex);
      const diagram = onDiagram(device);
      if (!adapter || device.seenFromHost || !device.mac || !(device.present || diagram) || !device.ips.length ||
          device.ips.some((ip) => addressConflict(last, ip, device.segmentId))) continue;
      // Outside this PC's subnets only an ARP probe gets an answer, sent through live monitoring.
      const probe = !addressesOnLink(adapter, device.ips);
      if (probe && !(diagram && wire && adapter.mac && listening.has(adapter.ifIndex))) continue;
      const record = memory.get(device.id);
      if (!record || record.lastSeen !== device.lastSeen) continue;
      const checked = record.lastPresenceCheck || 0;
      // Until a device has answered a probe once, a silent probe proves nothing, so it is only tried each minute.
      const dueAt = !device.present || (probe && !record.probeAnswers) ? Math.max(checked + DIAGRAM_ABSENT_RETRY_MS, (record.lastSeen || 0) + DIAGRAM_CHECK_MS)
        : Math.max(record.lastSeen + (diagram ? DIAGRAM_CHECK_MS : PRESENCE_IDLE_MS), checked + PRESENCE_RETRY_MS);
      targets.push({ device, adapter, record, dueAt, probe });
    }
    return targets;
  }

  /** Send an ARP probe and wait until its answer is captured, or a moment has passed. */
  function probeAddress(adapter, device, ip) {
    return new Promise((resolve) => {
      const key = `${adapter.ifIndex}|${ip}`;
      const waiter = { device, settle: () => {
        clearTimeout(timer);
        if (probeWaiters.get(key) === waiter) probeWaiters.delete(key);
        resolve();
      } };
      const settle = waiter.settle;
      const timer = setTimeout(settle, PROBE_WAIT_MS);
      probeWaiters.set(key, waiter);
      wire.call('send', { index: adapter.ifIndex, frame: link.arpProbeFrame(adapter.mac, ip).toString('base64') }, 5000).catch(settle);
    });
  }

  function schedulePresenceCheck() {
    if (!live || disposed || checkingPresence) return;
    const dueAt = presenceTargets().reduce((next, target) => Math.min(next, target.dueAt), Infinity);
    if (presenceTimer && presenceDueAt === dueAt) return;
    clearTimeout(presenceTimer);
    presenceTimer = null;
    presenceDueAt = dueAt;
    if (Number.isFinite(dueAt)) presenceTimer = setTimeout(checkPresence, Math.max(0, dueAt - Date.now())).unref();
  }

  async function checkPresence() {
    presenceTimer = null;
    if (disposed) return;
    const startedAt = Date.now();
    const batch = presenceTargets().filter((target) => target.dueAt <= startedAt).sort((a, b) => a.dueAt - b.dueAt).slice(0, 12);
    if (!batch.length) { schedulePresenceCheck(); return; }
    const asked = batch.filter((target) => !target.probe);
    const items = asked.flatMap(({ device }) => device.ips.map((ip) => ({ ifIndex: device.ifIndex, ip })));
    const seenBefore = new Map(batch.map(({ record }) => [record, record.lastSeen]));
    checkingPresence = true;
    for (const { record } of batch) record.lastPresenceCheck = startedAt;
    try {
      const [replies] = await Promise.all([
        items.length ? scanner.call('arp', { items, threads: 12 }, 12000) : [],
        ...batch.filter((target) => target.probe).flatMap(({ device, adapter }) => device.ips.map((ip) => probeAddress(adapter, device, ip))),
      ]);
      const hits = arr(replies);
      if (disposed) return;
      let changed = false;
      for (const { device, adapter, record, probe } of batch) {
        const currentAdapter = last.adapters.find((a) => a.guid === adapter.guid);
        if (!linkCurrent(adapter, startedAt) || !currentAdapter || currentAdapter.ifIndex !== adapter.ifIndex || currentAdapter.monitorOnly ||
            (!probe && !addressesOnLink(currentAdapter, device.ips)) || (!probe && record.lastSeen !== device.lastSeen)) continue;
        // A probe's answer arrives through live monitoring, which records the sighting itself.
        const answer = probe ? record.lastSeen !== seenBefore.get(record)
          : hits.find((h) => h.ifIndex === device.ifIndex && device.ips.includes(h.ip) && nu.normMac(h.mac) === device.mac);
        if (answer) {
          if (probe) record.probeAnswers = (record.probeAnswers || 0) + 1;
          else model.noteDevice(memory, { ...answer, segmentId: device.segmentId, verified: true, source: 'arp' });
          changed = true;
        } else if (!probe || record.probeAnswers) {
          record.presenceMisses = (record.presenceMisses || 0) + 1;
          if (record.presenceMisses === 2) changed = true;
        }
      }
      if (changed) pushMap();
    } catch (err) {
      if (!disposed) log(`Device presence: ${err.message}`);
    } finally {
      checkingPresence = false;
      schedulePresenceCheck();
    }
  }

  /* Automatic discovery: the sweep Scan does, run by itself on each adapter that came up
     or changed address since it was last swept, at launch included. Monitor only
     adapters are left out, and a Scan from the user stops it and goes first. */
  const discoveryKey = (adapter) => `${linkSessions.get(adapter.guid) || 0}|${adapter.ipv4.map((x) => `${x.ip}/${x.prefix}`).join(',')}`;
  const awaitingDiscovery = () => last.adapters.filter((a) => a.up && a.guid && !a.monitorOnly && !a.pending && discovered.get(a.guid) !== discoveryKey(a));

  function scheduleDiscovery() {
    if (!autoDiscover || disposed || discovery || discoveryTimer || manualScans || !awaitingDiscovery().length) return;
    discoveryTimer = setTimeout(runDiscovery, DISCOVERY_DELAY_MS);
    discoveryTimer.unref?.();
  }

  function runDiscovery() {
    discoveryTimer = null;
    if (disposed || discovery || manualScans) return;
    const adapters = awaitingDiscovery();
    if (!adapters.length) return;
    const controller = new AbortController();
    onUpdate({ kind: 'discovery', active: true, names: adapters.map(doctor.wireName) });
    const done = (async () => {
      for (const adapter of adapters) {
        if (controller.signal.aborted) return;
        const key = discoveryKey(adapter);
        try { await sweepNetworks({ ifIndex: adapter.ifIndex, signal: controller.signal }); }
        catch (err) { log(`Discovery on ${adapter.name}: ${err.message}`); }
        // A failed sweep is not retried until the adapter changes, so it cannot loop.
        if (!controller.signal.aborted) discovered.set(adapter.guid, key);
      }
    })().finally(() => {
      discovery = null;
      if (disposed) return;
      onUpdate({ kind: 'discovery', active: false });
      pushMap();
      scheduleDiscovery();
    });
    discovery = { controller, done };
  }

  /** The user's Scan: stops an automatic sweep first, then runs on its own. */
  async function scan(options = {}) {
    manualScans += 1;
    try {
      clearTimeout(discoveryTimer);
      discoveryTimer = null;
      if (discovery) {
        discovery.controller.abort();
        await discovery.done.catch(() => {});
      }
      return await sweepNetworks(options);
    } finally {
      manualScans -= 1;
      scheduleDiscovery();
    }
  }

  /** Scan only the connected adapters and address ranges selected for this run. */
  async function sweepNetworks({ deep = false, ifIndex, cidr, onProgress = () => {}, signal } = {}) {
    const st = await current(15000);
    const before = new Set(st.devices.map((d) => d.id));
    const range = cidr ? nu.parseCidr(cidr) : null;
    if (cidr && (!range || range.prefix < 22 || !Number.isInteger(ifIndex) || !nu.isUnicastIPv4(range.ip))) {
      throw new Error('Choose an adapter and enter an IPv4 range from /22 to /32.');
    }
    const targets = st.adapters.filter((a) => a.up && !a.monitorOnly && (ifIndex === undefined || a.ifIndex === ifIndex));
    if (!targets.length) throw new Error('There are no connected adapters with active scanning enabled in that scope.');
    const plans = targets.map((a) => {
      const ranges = range ? [range] : a.ipv4;
      const extra = !range && deep && ['ethernet', 'wifi'].includes(a.kind)
        ? OTHER_SUBNETS.map((base) => ({ ip: `${base}.1`, prefix: 24 })) : [];
      const own = new Set(a.ipv4.map((x) => x.ip));
      const ips = new Set([...ranges, ...extra].flatMap((x) => nu.hostsOf(x.ip, x.prefix).hosts));
      return { adapter: a, items: [...ips].filter((ip) => !own.has(ip)).map((ip) => ({ ifIndex: a.ifIndex, ip })) };
    });
    const total = plans.reduce((sum, plan) => sum + plan.items.length, 0);
    let done = 0;
    let message = 'Starting scan…';
    const advance = (count = 0) => { done += count; onProgress({ message, done, total }); };
    advance();
    for (const { adapter, items } of plans) {
      if (signal?.aborted) break;
      if (!linkCurrent(adapter, st.ts)) continue;
      message = `Scanning ${doctor.wireName(adapter)}`;
      advance();
      const subnets = new Map(adapter.ipv4.map((address) => [address.cidr, address]));
      const names = range ? [] : [...subnets.values()].map((x) => disc.probeAdapter({
        srcIp: x.ip, broadcasts: [nu.broadcastOf(x.ip, x.prefix)], hosts: nu.hostsOf(x.ip, x.prefix).hosts, signal,
        onHit: (hit) => {
          if (!linkCurrent(adapter, st.ts)) return;
          const row = model.noteDevice(memory, { segmentId: adapter.segmentId, ifIndex: adapter.ifIndex, ip: hit.ip, verified: true, source: hit.proto, info: hit.info });
          if (row && hit.proto === 'ads' && hit.info.twincat) rememberAds(row.mac, hit.info.hostname);
          pushMap();
        },
      }));
      const identify = !range && wire && adapter.kind === 'ethernet' && adapter.mac && listening.has(adapter.ifIndex) && !store.monitorOnly.includes(adapter.guid)
        ? wire.call('send', { index: adapter.ifIndex, frame: link.identifyFrame(adapter.mac, crypto.randomInt(0x100000000)).toString('base64') }).catch((err) => log(err.message)) : null;
      await Promise.all([sweep(items, [adapter], signal, advance), identify, ...names]);
    }
    if (!range && !signal?.aborted) {
      const ips = targets.filter((a) => !store.monitorOnly.includes(a.guid)).map((a) => `ff02::1%${a.ifIndex}`);
      if (ips.length) worker.call('pingMany', { ips, timeout: 900 }, 15000).then(() => refresh(false))
        .then((state) => onUpdate({ kind: 'map', state })).catch(() => {});
    }
    lastScan = Date.now();
    if (!range && !signal?.aborted) for (const adapter of targets) if (linkCurrent(adapter, st.ts)) discovered.set(adapter.guid, discoveryKey(adapter));
    const state = buildState();
    return { state, scanned: targets.map(doctor.wireName), found: state.devices.filter((d) => !before.has(d.id)).length, stopped: Boolean(signal?.aborted) };
  }

  // ---- checking ------------------------------------------------------------

  /** Everything we can learn from this PC about one address, gathered in parallel. */
  async function probeTarget(ip, st, { ports = disc.COMMON_PORTS, segmentId, onStep = () => {} } = {}) {
    const protectedAdapter = (adapter) => store.monitorOnly.includes(adapter?.guid);
    const selected = st.adapters.find((a) => a.segmentId === segmentId);
    if (selected && !selected.up) return { ip, offlineAdapter: selected };
    if (selected?.blockedPaths.includes(ip)) return { ip, blockedAdapter: selected };
    const startedAt = Date.now();
    const up = st.adapters.filter((a) => a.up && a.ipv4.length && !protectedAdapter(a) && (!segmentId || a.segmentId === segmentId));
    const own = up.find((a) => a.ipv4.some((x) => x.ip === ip)) || null;
    const onLink = up.filter((a) => a.ipv4.some((x) => nu.inSubnet(ip, x.ip, x.prefix)));
    const route = await worker.call('route', { ip }, 10000).catch(() => null);
    const routeAdapter = st.adapters.find((a) => a.ifIndex === route?.ifIndex) || null;
    const protectedRoute = protectedAdapter(routeAdapter) || (!routeAdapter && st.adapters.some(protectedAdapter));
    if (protectedAdapter(selected) || (!selected && protectedRoute)) {
      return { ip, monitorOnly: selected || routeAdapter || st.adapters.find(protectedAdapter) };
    }
    const out = routeAdapter && routeAdapter.name;
    if (out) onStep(`Windows selected ${out}.`);
    const source = !routeAdapter || protectedRoute || (selected && selected !== routeAdapter) ? null : route?.source;
    const canConnect = !protectedRoute && (!selected || selected === routeAdapter || !routeAdapter);
    const active = up.filter((a) => !protectedAdapter(a));
    const hitsReady = own || !active.length ? [] : scanner.call('arp', {
      items: active.map((a) => ({ ifIndex: a.ifIndex, ip })), threads: active.length,
    }, 8000).then(arr).catch(() => []);
    const [hits, ping, scanned] = await Promise.all([
      Promise.resolve(hitsReady).then((result) => {
        if (result.length && !own) onStep(`The device answered on ${up.find((a) => a.ifIndex === result[0].ifIndex)?.name || 'the network'}.`);
        return result;
      }),
      canConnect ? worker.call('pingMany', { ips: [ip], timeout: 850 }, 5000).then((r) => arr(r)[0] || null).catch(() => null) : null,
      canConnect ? disc.tcpScan(ip, ports, 900, source).then((result) => {
        const service = result.find((p) => p.state === 'open');
        if (service) onStep(`${service.name || 'A TCP service'} answered.`);
        return result;
      }) : [],
    ]);
    if (selected && !linkCurrent(selected, startedAt)) return { ip, offlineAdapter: selected };
    const arp = hits.map((h) => ({ adapter: st.adapters.find((a) => a.ifIndex === h.ifIndex), mac: nu.normMac(h.mac) }))
      .filter((h) => h.adapter && linkCurrent(h.adapter, startedAt));
    for (const h of arp) {
      model.noteDevice(memory, { segmentId: h.adapter.segmentId, ifIndex: h.adapter.ifIndex, ip, mac: h.mac, verified: true, source: 'arp' });
    }
    const open = scanned.filter((p) => p.state === 'open');
    const closed = scanned.filter((p) => p.state === 'closed');
    return {
      ip, own, onLink, arp, ping, open,
      route: route && route.ifIndex ? route : null,
      routeAdapter,
      viaGateway: route && nu.isIPv4(route.nextHop) && route.nextHop !== '0.0.0.0' ? route.nextHop : null,
      answers: Boolean(ping && ping.ok) || open.length > 0 || closed.length > 0,
    };
  }

  /** Can this address be reached: from this PC, and from each VM? With the fix for each. */
  function check({ ip, segmentId } = {}) {
    if (!nu.isUnicastIPv4(ip)) throw new Error('Type a device address, like 192.168.1.10.');
    const key = `${segmentId || ''}|${ip}`;
    if (checks.has(key)) return checks.get(key);
    const run = (async () => {
      const st = await current(60000);
      const conflict = addressConflict(st, ip, segmentId);
      if (conflict) {
        return { ip, state: st, vms: [], services: [], pc: {
          verdict: 'warn',
          summary: `More than one device recently advertised ${ip}. Identify which device should keep this address before checking reachability.`,
          next: conflict.next,
          steps: conflict.owners.map((owner) => ({ status: 'warn', title: owner.name + ' · ' + owner.mac })),
          fixes: [],
        } };
      }
      const facts = await probeTarget(ip, st, { segmentId, onStep: (message) => onUpdate({ kind: 'check', ip, segmentId, message }) });
      const after = buildState();
      const observed = after.devices.filter((d) => d.recentIps.includes(ip) && (!segmentId || d.segmentId === segmentId));
      const observedSegments = new Set(observed.map((d) => d.segmentId));
      const observedAdapter = observedSegments.size === 1 ? after.adapters.find((a) => a.segmentId === observed[0].segmentId) : null;
      const result = {
        ip,
        pc: doctor.reach(ip, facts, after),
        vms: facts.offlineAdapter || (facts.monitorOnly && !observedAdapter) ? [] : after.vms.filter((v) => v.exists).sort((a, b) => Number(b.running) - Number(a.running))
          .map((vm) => ({ vmx: vm.vmx, name: vm.name, running: vm.running,
            ...doctor.vmReach(vm, ip, { ...facts, observedAdapter }, after) })),
        services: arr(facts.open).map((p) => ({ port: p.port, name: p.name })),
        state: after,
      };
      return result;
    })().finally(() => checks.delete(key));
    checks.set(key, run);
    return run;
  }

  function addressConflict(st, ip, segmentId) {
    return st.issues.find((issue) => issue.owners?.some((owner) => owner.ip === ip && (!segmentId || owner.segmentId === segmentId)));
  }

  function scheduleIdentityChecks(delay = 40) {
    if (!live || disposed || identityInFlight.size >= IDENTITY_CONCURRENCY) return;
    const wakeAt = Date.now() + delay;
    if (identityTimer && identityWakeAt <= wakeAt) return;
    clearTimeout(identityTimer);
    identityWakeAt = wakeAt;
    identityTimer = setTimeout(runIdentityChecks, delay).unref();
  }

  function runIdentityChecks() {
    identityTimer = null;
    const now = Date.now();
    let next = Infinity;
    const ready = [];
    const adapters = new Map(last.adapters.filter((a) => a.up && !a.monitorOnly).map((a) => [a.ifIndex, a]));
    for (const device of last.devices) {
      const adapter = adapters.get(device.ifIndex);
      if (!adapter || !device.recentlySeen || !device.mac || device.role !== 'device' || !nu.isUnicastIPv4(device.ip) ||
          !adapter.ipv4.some((local) => nu.inSubnet(device.ip, local.ip, local.prefix))) continue;
      const key = `${device.id}|${device.ip}|${linkSessions.get(adapter.guid) || 0}`;
      if (identityInFlight.has(key) || manualIdentifications.has(device.id) || addressConflict(last, device.ip, device.segmentId)) continue;
      const attempt = identityAttempts.get(key) || { count: 0, nextAt: now, protocols: IDENTITY_PROTOCOLS };
      if (!attempt.protocols.length) continue;
      if (attempt.nextAt > now) { next = Math.min(next, attempt.nextAt); continue; }
      ready.push({ device, adapter, key, attempt, requesting: bootRequests.has(commissionKey(adapter, device.mac)) });
    }
    ready.sort((a, b) => Number(b.requesting) - Number(a.requesting) || a.attempt.count - b.attempt.count || b.device.firstSeen - a.device.firstSeen);
    for (const job of ready.slice(0, IDENTITY_CONCURRENCY - identityInFlight.size)) runIdentityAttempt(job);
    if (Number.isFinite(next)) scheduleIdentityChecks(next - now);
  }

  async function runIdentityAttempt({ device, adapter, key, attempt }) {
    identityInFlight.add(key);
    identityAttempts.set(key, attempt);
    if (identityAttempts.size > 12000) identityAttempts.delete(identityAttempts.keys().next().value);
    try {
      attempt.protocols = await identifyDevice(device, adapter, attempt.protocols);
    } catch (err) {
      log(`Device identification: ${err.message}`);
    } finally {
      const retryDelay = IDENTITY_RETRY_DELAYS[attempt.count++];
      if (retryDelay === undefined) attempt.protocols = [];
      else attempt.nextAt = Date.now() + retryDelay;
      identityInFlight.delete(key);
      scheduleIdentityChecks();
    }
  }

  async function identifyDevice(device, adapter, protocols) {
    const { ip, mac, segmentId } = device;
    const startedAt = Date.now();
    const route = await worker.call('route', { ip, ifIndex: adapter.ifIndex }, 7000);
    if (disposed || !linkCurrent(adapter, startedAt) || store.monitorOnly.includes(adapter.guid) ||
        route?.ifIndex !== adapter.ifIndex || route.nextHop !== '0.0.0.0' || !nu.isUnicastIPv4(route.source)) return protocols;
    const peers = last.devices.filter((d) => d.segmentId === segmentId && d.ips.includes(ip));
    if (peers.length !== 1 || peers[0].id !== device.id || peers[0].ip !== ip || !peers[0].present) return protocols;
    const { replies, identities } = await queryIdentities(ip, protocols, route.source, (protocol, info) => {
      if (disposed || store.monitorOnly.includes(adapter.guid)) return;
      applyIdentityReplies({ ip, mac, adapter, startedAt, replies: [[protocol, info]] });
      pushMap();
    });
    const identifiedPlc = identities.some(([protocol, info]) =>
      (protocol === 'eip' && info.deviceType === CIP_PLC_PROFILE) || (protocol === 'ads' && info.twincat));
    return identifiedPlc ? [] : protocols.filter((_, index) => replies[index].status === 'rejected' || !replies[index].value);
  }

  async function queryIdentities(ip, protocols, source, onIdentity) {
    const replies = await Promise.allSettled(protocols.map(async (protocol) => {
      const info = await disc.verifyProtocol(ip, protocol, source);
      if (info && info.exception === undefined) onIdentity?.(protocol, info);
      return info;
    }));
    const identities = replies.flatMap((reply, index) => reply.status === 'fulfilled' && reply.value && reply.value.exception === undefined
      ? [[protocols[index], reply.value]] : []);
    return { replies, identities };
  }

  function identify({ id, ip }) {
    if (manualIdentifications.has(id)) return manualIdentifications.get(id);
    const run = identifyOne(id, ip).finally(() => manualIdentifications.delete(id));
    manualIdentifications.set(id, run);
    return run;
  }

  async function identifyOne(id, ip) {
    const st = await current(30000);
    const device = st.devices.find((d) => d.id === id && d.ip === ip);
    if (!device) throw new Error('The device address changed. Right-click its current entry to identify it.');
    if (!nu.isUnicastIPv4(ip)) throw new Error('This device needs an IPv4 address before NetWiz can query it.');
    const adapter = st.adapters.find((a) => a.segmentId === device.segmentId && a.up);
    if (!adapter) throw new Error('Reconnect the adapter that saw this device.');
    if (adapter.monitorOnly) throw new Error(`Turn off Monitor only on ${adapter.name} to query this device.`);
    if (adapter.blockedPaths.includes(ip)) throw new Error(`Reconnect this device on ${adapter.name} before identifying it.`);
    if (st.devices.filter((d) => d.segmentId === device.segmentId && d.ips.includes(ip)).length !== 1) {
      throw new Error(`More than one device is listed at ${ip}. Resolve the address conflict before identifying it.`);
    }
    const startedAt = Date.now();
    const route = await worker.call('route', { ip, ifIndex: adapter.ifIndex }, 7000);
    if (route?.ifIndex !== adapter.ifIndex || route.nextHop !== '0.0.0.0' || !nu.isUnicastIPv4(route.source) ||
        !adapter.ipv4.some((local) => local.ip === route.source && nu.inSubnet(ip, local.ip, local.prefix))) {
      throw new Error(`${adapter.name} needs an IPv4 address on the device’s subnet to identify ${ip}.`);
    }
    const reachable = () => !disposed && linkCurrent(adapter, startedAt) && !store.monitorOnly.includes(adapter.guid);
    if (!reachable()) throw new Error('The adapter connection changed. Try identifying the device again.');
    if (device.mac) {
      const hits = arr(await scanner.call('arp', { items: [{ ifIndex: adapter.ifIndex, ip }], threads: 1 }, 7000));
      const match = hits.some((h) => h.ifIndex === adapter.ifIndex && h.ip === ip && nu.normMac(h.mac) === device.mac);
      if (!match) throw new Error(`The selected device did not answer for ${ip} on ${adapter.name}. Check its connection and IP address.`);
      if (!reachable()) throw new Error('The adapter connection changed. Try identifying the device again.');
      model.noteDevice(memory, { ip, mac: device.mac, segmentId: device.segmentId, ifIndex: adapter.ifIndex, verified: true, source: 'arp' });
    }
    const { identities } = await queryIdentities(ip, ['nbns', 'mdns', ...IDENTITY_PROTOCOLS], route.source);
    if (!reachable()) throw new Error('The adapter connection changed. Try identifying the device again.');
    const state = identities.length ? applyIdentityReplies({ ip, mac: device.mac, adapter, startedAt, replies: identities }).state : buildState();
    if (!identities.length) return { state, message: `${ip} returned no identification details.` };
    const updated = state.devices.find((d) => d.id === id);
    const name = [updated?.hardware.name, updated?.hardware.model, updated?.hardware.manufacturer].filter(Boolean).join(' · ');
    return { state, message: name ? `Identified ${ip} · ${name}` : `${ip} replied. See Device details.` };
  }

  async function verifyService({ ip, mac, segmentId, protocol, unit = 1 }) {
    if (!nu.isUnicastIPv4(ip) || !IDENTITY_PROTOCOLS.includes(protocol) || !Number.isInteger(unit) || unit < 1 || unit > 255) {
      throw new Error('Select a supported service on a device with a valid IPv4 address.');
    }
    const st = await current(30000);
    const selected = st.adapters.find((a) => a.segmentId === segmentId);
    const route = await worker.call('route', { ip, ifIndex: selected?.ifIndex }, 7000);
    const adapter = st.adapters.find((a) => a.ifIndex === route?.ifIndex);
    if (!adapter?.up || adapter.monitorOnly || (segmentId && adapter.segmentId !== segmentId) || !nu.isUnicastIPv4(route.source)) {
      throw new Error('The Windows route does not use an active adapter on the selected device’s network. Check the route first.');
    }
    if (adapter.blockedPaths.includes(ip)) throw new Error(`Reconnect this device on ${adapter.name} before verifying its service.`);
    if (addressConflict(st, ip, adapter.segmentId)) throw new Error('Resolve the IP conflict before verifying this service.');
    const startedAt = Date.now();
    const result = await disc.verifyProtocol(ip, protocol, route.source, unit);
    if (!result) return { ok: false, message: 'No protocol reply. Check that the device supports this request and that the service is enabled.' };
    if (result.exception !== undefined) return { ok: true, message: 'Modbus replied. This device did not provide identification.', identity: null };
    const saved = nu.isUnicastIPv4(route.nextHop) ? {} : applyIdentityReplies({ ip, mac, adapter, startedAt, replies: [[protocol, result]] });
    const adsConfirmed = protocol === 'ads' && result.twincat;
    return { ok: true, message: adsConfirmed ? 'TwinCAT ADS replied.' : 'The device answered the protocol request.', identity: result,
      state: saved.state, labelStatus: saved.labelStatus || (adsConfirmed ? 'A unique MAC address on the selected network is needed to save a PLC label.' : null) };
  }

  function rememberAds(mac, hostname) {
    if (!mac) return true;
    const known = store.verifiedAds.includes(mac);
    const name = hostname?.slice(0, 120);
    const before = store.adsNames;
    if (known && (!name || before[mac] === name)) return true;
    const previousMacs = store.verifiedAds;
    if (!known) store.verifiedAds = [...previousMacs.slice(-2047), mac];
    if (name) store.adsNames = Object.fromEntries([...Object.entries(before).filter(([key]) => key !== mac), [mac, name]].slice(-2048));
    if (saveStore()) return true;
    store.verifiedAds = previousMacs;
    store.adsNames = before;
    return false;
  }

  function applyIdentityReplies({ ip, mac, adapter, startedAt, replies }) {
    const latest = buildState();
    const matches = latest.devices.filter((d) => d.segmentId === adapter.segmentId && d.ips.includes(ip));
    const device = matches[0];
    const sameDevice = matches.length < 2 && (!mac || nu.normMac(mac) === device?.mac);
    const canAttach = sameDevice && linkCurrent(adapter, startedAt);
    const adsConfirmed = replies.find(([protocol, result]) => protocol === 'ads' && result.twincat)?.[1];
    let labelStatus = null;
    if (canAttach) {
      for (const [protocol, result] of replies) model.noteDevice(memory, { segmentId: adapter.segmentId, ifIndex: adapter.ifIndex, ip, mac: device?.mac, verified: true, source: protocol, info: result });
      if (adsConfirmed && device?.mac) labelStatus = !rememberAds(device.mac, adsConfirmed.hostname) ? 'Could not save the automatic PLC label.'
        : store.plcMarks[device.mac] === false ? 'Your manual Other device setting applies.' : 'PLC label applied based on verified TwinCAT ADS.';
    }
    return { labelStatus, state: canAttach ? buildState() : latest };
  }

  async function hostCheck({ ifIndex } = {}) {
    const st = await current(45000);
    const selected = ifIndex === undefined ? null : knownAdapter(st, ifIndex);
    const startedAt = Date.now();
    const route = await worker.call('route', { ip: '1.1.1.1', ifIndex }, 6000).catch(() => null);
    const adapter = st.adapters.find((a) => a.ifIndex === route?.ifIndex);
    const proxy = await worker.call('proxy', {}, 6000).catch(() => ({}));
    const steps = [];
    const result = (level, title, next) => {
      const outcome = { level, title, next, steps };
      if (adapter && (!selected || selected.guid === adapter.guid) && !adapter.monitorOnly && nu.isUnicastIPv4(route?.source) && linkCurrent(adapter, startedAt)) {
        hostInternetChecks.set(adapter.guid, { level, title, source: route.source, ts: Date.now(), session: linkSessions.get(adapter.guid) || 0, gateways: adapter.gateways.join(',') });
        pushMap();
      } else if (selected && hostInternetChecks.delete(selected.guid)) {
        pushMap();
      }
      return outcome;
    };
    const connected = selected ? (selected.up ? [selected] : []) : st.adapters.filter((a) => a.up && a.kind !== 'vmnet');
    if ((selected || adapter)?.blockedPaths.includes('internet')) return { level: 'warn', title: 'PC internet disconnected on this adapter', next: 'On that network, press the link button on This PC, then Internet, and choose Reconnect.', steps };
    if (!connected.length) return result('fail', 'No active network connection', 'Connect a cable or join Wi-Fi.');
    if (!connected.some((a) => a.ipv4.some((ip) => !ip.linkLocal))) {
      return result('fail', 'No usable IPv4 address', 'Check DHCP or set the address expected on this network.');
    }
    if (!adapter || (selected && selected.guid !== adapter.guid) || !nu.isUnicastIPv4(route.source)) return result('fail', 'Windows has no usable internet route on this adapter', 'Check the default gateway and VPN routes.');
    steps.push(`Windows selected ${adapter.name} with source ${route.source}${nu.isUnicastIPv4(route.nextHop) ? ` via ${route.nextHop}` : ''}.`);
    steps.push(adapter.dhcp ? 'DHCP is enabled on this adapter.' : 'This adapter is using static address settings.');
    if (adapter.monitorOnly) return result('warn', `${adapter.name} is in Monitor only mode`, 'Select an adapter with active checks enabled to run the internet test.');
    const resolver = new dns.Resolver({ timeout: 1500, tries: 1 });
    resolver.setLocalAddress(route.source);
    if (adapter.dns?.length) resolver.setServers(adapter.dns);
    const hostname = 'www.microsoft.com';
    const [direct, names] = await Promise.all([
      disc.tcpCheck('1.1.1.1', 443, 2000, route.source),
      adapter.dns?.length ? resolver.resolve4(hostname).catch(() => []) : [],
    ]);
    steps.push(direct.state === 'open' ? 'Direct TCP to the internet worked.' : 'The direct TCP test received no connection.');
    steps.push(names.length ? `${hostname} resolved via ${adapter.dns.join(', ')}.` : 'The selected adapter’s DNS did not resolve the test name.');
    if (proxy.manual || proxy.automatic) steps.push('Windows has proxy settings configured. This check uses a direct connection.');
    if (!names.length) return result('warn', 'DNS resolution failed', 'Check DNS on the selected adapter and whether the VPN supplies a different resolver.');
    const httpsRoute = await worker.call('route', { ip: names[0], ifIndex }, 6000).catch(() => null);
    if (httpsRoute?.ifIndex !== adapter.ifIndex) return result('warn', 'The resolved address uses a different route', 'Review split VPN routing and test from the intended connection.');
    const web = await new Promise((resolve) => {
      const request = https.request({ host: names[0], servername: hostname, path: '/', method: 'HEAD', localAddress: route.source, headers: { Host: hostname } }, (response) => {
        response.resume(); resolve(response.statusCode);
      });
      request.setTimeout(2500, () => request.destroy());
      request.once('error', () => resolve(null));
      request.end();
    });
    if (!web) return result('warn', 'DNS works, but the HTTPS check failed', 'Check the system proxy, VPN, and web access policy.');
    steps.push(`HTTPS returned HTTP ${web}.`);
    return result('ok', 'Internet and DNS are working on this PC', '');
  }

  function guestDiagnostic({ ip, port, report, os, vmx, segmentId }) {
    if (!nu.isUnicastIPv4(ip) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Choose a valid address and TCP port.');
    if (report === undefined) return { command: guest.command(ip, port, os) };
    const vm = last?.vms.find((entry) => entry.vmx === vmx);
    const { observation, ...result } = guest.analyze(report, ip, port, vm, segmentId);
    const adapter = observation && last.adapters.find((a) => a.up && a.segmentId === observation.segmentId);
    if (adapter) {
      model.noteDevice(memory, { ...observation, ifIndex: adapter.ifIndex, verified: true, source: 'guest-report' });
      pushMap();
      return { ...result, detail: `${result.detail} Recorded for Adapter ${observation.index + 1}.`, state: buildState() };
    }
    return result;
  }

  function mergeHostSightings(adapters, devices) {
    if (!hostSightings.length || Date.now() - hostSightingsAt > HOST_SIGHTINGS_TTL) return devices;
    const merged = new Map(devices.map((device) => [device.id, device]));
    const localMacs = new Set(adapters.map((adapter) => adapter.mac));
    const localIps = new Set(adapters.flatMap((adapter) => adapter.ipv4.map(({ ip }) => ip)));
    for (const { adapterMac, rows } of hostSightings) {
      const adapter = adapters.find((a) => a.up && a.mac === adapterMac);
      if (!adapter) continue;
      for (const row of rows) {
        const { mac, ip, ip6, label, vendor, isPlc, request } = row;
        if (localMacs.has(mac) || (ip && localIps.has(ip))) continue;
        const id = model.deviceKey(adapter.segmentId, mac);
        const local = merged.get(id);
        const plcMark = store.plcMarks[mac] ?? null;
        if (local?.role === 'vm') continue;
        if (local?.present && (!ip || local.ip)) {
          if (local.ip === ip && isPlc && plcMark !== false && !local.isPlc) {
            merged.set(id, { ...local, isPlc: true, plcEvidence: 'host', label: label || local.label });
          }
          continue;
        }
        const localSubnet = ip && adapter.ipv4.find((a) => nu.inSubnet(ip, a.ip, a.prefix));
        merged.set(id, { id, mac, ip, ip6, label, vendor, plcMark, isPlc: plcMark ?? isPlc, plcEvidence: isPlc ? 'host' : null,
          ifIndex: adapter.ifIndex, segmentId: adapter.segmentId, ips: ip ? [ip] : [], recentIps: [], claimedIps: [],
          foreign: Boolean(ip && !localSubnet), subnet: localSubnet?.cidr || (ip ? nu.cidrOf(ip, 24) : null),
          role: 'device', names: {}, identity: {}, sources: ['host'], present: false, recentlySeen: false,
          lastSeen: hostSightingsAt, seenFromHost: true, hostRequest: request });
      }
    }
    return [...merged.values()];
  }

  function receiveHostSightings(links) {
    const clean = (value) => typeof value === 'string' ? value.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 120) : '';
    hostSightings = arr(links).slice(0, 16).flatMap((link) => {
      const adapterMac = nu.normMac(link?.adapterMac);
      if (!nu.isDeviceMac(adapterMac)) return [];
      const rows = arr(link.rows).slice(0, 1024).flatMap((row) => {
        const mac = nu.normMac(row?.mac);
        if (!nu.isDeviceMac(mac)) return [];
        const ip = nu.isUnicastIPv4(row.ip) ? row.ip : null;
        const ip6 = typeof row.ip6 === 'string' && isIPv6(row.ip6) ? row.ip6 : null;
        const request = ['DHCP', 'BOOTP'].includes(row.request) ? row.request : null;
        return [{ mac, ip, ip6, label: clean(row.label) || ip || ip6 || mac, vendor: clean(row.vendor), isPlc: row.isPlc === true, request }];
      });
      return [{ adapterMac, rows }];
    });
    hostSightingsAt = Date.now();
    pushMap();
    return true;
  }

  function vmOnHostAdapter(st, vm, nicIndex, adapterGuid) {
    const adapter = st.adapters.find((a) => a.guid === adapterGuid && a.up && !a.pending);
    const nic = vm?.running && adapter && vm.nics.find((entry) => entry.index === nicIndex && entry.segmentId === adapter.segmentId && entry.state === 'ok');
    if (!nic) throw new Error('Connect the VM adapter and this PC to the same network first.');
    if (adapter.blockedPaths?.includes(nic.ips[0])) throw new Error('Reconnect the existing VM link first.');
    return { adapter, nic };
  }

  async function planHostAddressForVm({ vmx, nicIndex, adapterGuid, guestIp }) {
    const st = await current(10000);
    const vm = st.vms.find((entry) => entry.vmx === vmx && entry.exists);
    const { adapter, nic } = vmOnHostAdapter(st, vm, nicIndex, adapterGuid);
    if (!adapter.guid || !adapter.ipv4Enabled || adapter.monitorOnly) throw new Error('Enable IPv4 and active changes on this PC’s adapter first.');
    if (!nu.isUnicastIPv4(guestIp) || !nic.ips.includes(guestIp)) throw new Error('Wait for an IPv4 address to be observed on the VM adapter.');
    if (addressConflict(st, guestIp, adapter.segmentId)) throw new Error('Resolve the VM address conflict before joining its subnet.');
    if (adapter.ipv4.some(({ ip, prefix }) => nic.ips.some((guest) => nu.inSubnet(guest, ip, prefix)))) {
      throw new Error('This PC already has an address in the VM’s subnet.');
    }
    const segment = st.segments.find((entry) => entry.id === adapter.segmentId);
    const configured = nu.parseCidr(segment?.registrySubnet);
    const prefix = configured && nu.inSubnet(guestIp, configured.network, configured.prefix) ? configured.prefix : nu.isLinkLocal(guestIp) ? 16 : 24;
    const ip = doctor.suggestAddress(st, guestIp, nu.isLinkLocal(guestIp) ? Math.max(24, prefix) : prefix);
    if (!ip) throw new Error('Choose an unused address in the VM’s subnet.');
    return { ip, prefix };
  }

  function vmConnectionTarget(st, { hostAdapterGuid, deviceId, targetVmx, targetNicIndex }) {
    const host = hostAdapterGuid && st.adapters.find((a) => a.guid === hostAdapterGuid);
    const hostAddress = host && (host.ipv4.find((entry) => !entry.linkLocal) || host.ipv4[0]);
    const peer = targetVmx && st.vms.find((entry) => entry.vmx === targetVmx && entry.running);
    const peerNic = peer && peer.nics.find((nic) => nic.index === targetNicIndex && nic.state === 'ok');
    const target = hostAdapterGuid ? (hostAddress && { ip: hostAddress.ip, mac: host.mac, segmentId: host.segmentId, subnet: hostAddress.cidr, label: 'This PC' })
      : targetVmx ? (peerNic && { ip: peerNic.ips[0], mac: peerNic.mac, segmentId: peerNic.segmentId, label: peer.name })
        : st.devices.find((d) => d.id === deviceId && (d.present || d.seenFromHost) && d.role !== 'vm');
    if (!target?.ip) throw new Error('The selected device needs an observed IPv4 address.');
    if (host?.duplicates.includes(target.ip) || addressConflict(st, target.ip, target.segmentId)) throw new Error('Resolve the device’s IP conflict before joining its subnet.');
    return { target, host, segment: st.segments.find((s) => s.id === target.segmentId) };
  }

  function vmAddressPlan(st, vm, destination, { nicIndex, address, prefix: overridePrefix }) {
    if (!vm?.running) throw new Error('Start the VM before adding an address inside it.');
    const { target, host, segment } = destination;
    const nics = vm.nics.filter((nic) => segment?.up && nic.segmentId === segment.id && nic.state === 'ok' && nic.mac);
    if (!nics.length) throw new Error('Connect a VM adapter to the device’s network before adding an address.');
    const advertised = target.identity?.profinet?.ip === target.ip ? target.identity.profinet.prefix : null;
    const prefix = overridePrefix === undefined ? advertised ?? nu.parseCidr(target.subnet)?.prefix ?? 24 : readIpPrefix(overridePrefix);
    if (!Number.isInteger(prefix) || prefix < 8 || prefix > 30) throw new Error('Enter the device’s subnet prefix or mask between /8 and /30.');
    const match = nics.flatMap((nic) => nic.ips.map((ip) => ({ nic, ip, prefix: nic.addresses?.find((entry) => entry.ip === ip)?.prefix ?? null })))
      .find((entry) => nu.inSubnet(entry.ip, target.ip, prefix) &&
        (entry.prefix === null || nu.inSubnet(entry.ip, target.ip, entry.prefix)));
    const nic = match?.nic || nics.find((entry) => entry.index === nicIndex) || nics[0];
    if (host && nic.ips.some((ip) => host.blockedPaths?.includes(ip))) throw new Error('This PC is blocking the connection to the VM. Reconnect that link first.');
    const plan = { vmx: vm.vmx, name: vm.name, target: target.ip, targetMac: target.mac, nicIndex: nic.index, segmentId: segment.id,
      mac: nic.mac, vmnet: nic.vmnet, via: nic.via, prefix,
      addresses: nic.addresses || nic.ips.map((ip) => ({ ip, prefix: null })) };
    if (match) return { ...plan, already: true, currentAddress: { ip: match.ip, prefix: match.prefix } };
    const ip = address === undefined ? doctor.suggestAddress(st, target.ip, nu.isLinkLocal(target.ip) ? Math.max(24, prefix) : prefix) : address;
    if (!nu.isUnicastIPv4(ip) || ip === target.ip || !nu.inSubnet(ip, target.ip, prefix) || ip === nu.cidrOf(ip, prefix).split('/')[0] || ip === nu.broadcastOf(ip, prefix)) {
      throw new Error('Choose an unused address in the device’s subnet.');
    }
    if (st.adapters.some((a) => a.ipv4.some((entry) => entry.ip === ip)) ||
        st.devices.some((d) => d.segmentId === target.segmentId && d.ips.includes(ip)) ||
        st.vms.some((entry) => entry.running && entry.nics.some((n) => n.segmentId === target.segmentId && n.ips.includes(ip)))) {
      throw new Error(`${ip} is already in use on this network.`);
    }
    return { ...plan, ip, command: doctor.guestCommand(vm, nic, ip, prefix) };
  }

  async function planGuestAddress(args) {
    const st = await current(10000);
    const vm = st.vms.find((entry) => entry.vmx === args.vmx && entry.exists);
    if (!vm?.running) throw new Error('Start the VM before adding an address inside it.');
    const selected = args.hostAdapterGuid ? vmOnHostAdapter(st, vm, args.nicIndex, args.hostAdapterGuid).nic : null;
    return vmAddressPlan(st, selected ? { ...vm, nics: [selected] } : vm, vmConnectionTarget(st, args), args);
  }

  async function planVmConnection(args) {
    const st = await (args.refresh ? refresh() : current(3000));
    const vm = st.vms.find((entry) => entry.vmx === args.vmx && entry.exists);
    if (!vm) throw new Error('Open the VM in VMware Workstation first.');
    if (vm.vmx === args.targetVmx) throw new Error('Choose another VM or device.');
    const destination = vmConnectionTarget(st, args);
    const { target, segment } = destination;
    const base = { ip: target.ip, targetMac: target.mac, network: segment?.label, running: vm.running,
      guest: { running: vm.running, guestOS: vm.guestOS, encrypted: vm.encrypted, vmciCid: vm.vmciCid } };
    if (!segment?.up) return { ...base, step: 'network-down' };
    const vmnets = segment.vmnets.filter((number) => st.segments.filter((s) => s.vmnets.includes(number)).length === 1);
    const sameWire = vm.nics.filter((nic) => nic.segmentId === segment.id && vmnets.includes(nic.vmnet));
    if (vm.running && sameWire.some((nic) => nic.state === 'ok' && nic.mac)) {
      return { ...base, step: 'address', address: vmAddressPlan(st, { ...vm, nics: sameWire }, destination, args) };
    }
    const vmnet = vmnets[0];
    if (vmnet === undefined) return { ...base, step: 'bridge' };
    const nic = sameWire.find((n) => n.index === args.nicIndex) || sameWire[0];
    if (nic && (nic.runtimeConnected === false || (nic.runtimeConnected !== true && !nic.startConnected))) {
      const action = vm.encrypted || (!vm.running && !vm.editable) ? null
        : { type: 'setNicConnected', vmx: vm.vmx, nic: nic.index, connected: true, live: vm.running };
      return { ...base, step: 'reconnect', vmnet, nicIndex: nic.index, action };
    }
    if (nic && !vm.running) return { ...base, step: 'boot', vmnet, nicIndex: nic.index };
    if (nic?.state === 'ok' && !nic.mac) return { ...base, step: 'adapter-wait', vmnet };
    const action = vm.editable && !vm.encrypted && vm.nics.length < 10 ? { type: 'addNic', vmx: vm.vmx, vmnet,
      connectionType: segment.kind === 'nat' ? 'nat' : segment.kind === 'hostonly' ? 'hostonly' : undefined } : null;
    return { ...base, step: 'adapter', vmnet, nicIndex: nic?.index, action };
  }

  async function prepareVmConnection(args) {
    const plan = await planVmConnection({ ...args, refresh: true });
    if (!plan.action || plan.step !== args.step || plan.vmnet !== args.vmnet ||
        (plan.nicIndex ?? null) !== (args.plannedNicIndex ?? null)) throw new Error('The VMware path changed. Check the connection again.');
    return apply(plan.action);
  }

  async function testLocalGuestDevice({ target, targetMac, mac }) {
    if (!nu.isUnicastIPv4(target) || (mac && !nu.isDeviceMac(mac))) throw new Error('Choose a device with an IPv4 address.');
    const st = await current(3000);
    if (st.ipAdapters.some((a) => a.ipv4.some((entry) => entry.ip === target))) return { reachable: false, conflict: true };
    if (mac) {
      const adapter = st.ipAdapters.find((a) => a.up && a.mac === nu.normMac(mac));
      const source = adapter?.ipv4.find((entry) => nu.inSubnet(target, entry.ip, entry.prefix));
      if (!source || adapter.monitorOnly) return { reachable: false };
      const rows = arr(await scanner.call('arp', { items: [{ ifIndex: adapter.ifIndex, ip: target }], threads: 1 }, 3000).catch(() => []));
      return { reachable: rows.some((row) => row.ip === target && nu.isDeviceMac(row.mac) && (!targetMac || nu.normMac(row.mac) === nu.normMac(targetMac))),
        direct: true, source: source.ip, prefix: source.prefix, adapter: adapter.name };
    }
    const route = await worker.call('route', { ip: target }, 5000).catch(() => null);
    if (!route?.source || st.adapters.some((a) => a.ifIndex === route.ifIndex && a.monitorOnly)) return { reachable: false };
    const [ping] = arr(await worker.call('pingMany', { ips: [target], timeout: 800 }, 3000).catch(() => []));
    return { reachable: Boolean(ping?.ok), direct: false, source: route.source };
  }

  async function applyGuestAddress({ mac, ip, prefix, target, targetMac }) {
    if (!nu.isDeviceMac(mac) || !nu.isUnicastIPv4(ip) || !nu.isUnicastIPv4(target) || ip === target ||
        !Number.isInteger(prefix) || prefix < 8 || prefix > 30 || !nu.inSubnet(ip, target, prefix)) {
      throw new Error('Choose an address in the device’s subnet.');
    }
    const st = await current(5000);
    const adapter = st.ipAdapters.find((a) => a.up && a.mac === nu.normMac(mac));
    if (!adapter) throw new Error('The selected adapter is unavailable inside the VM.');
    const existing = adapter.ipv4.find((entry) => nu.inSubnet(target, entry.ip, entry.prefix) && nu.inSubnet(entry.ip, target, prefix));
    if (existing) return { ip: existing.ip, prefix: existing.prefix, adapter: adapter.name, already: true };
    const result = await apply({ type: 'addIp', ifIndex: adapter.ifIndex, adapterGuid: adapter.guid, ip, prefix });
    if (!result.ok) throw new Error(result.cancelled ? 'The Windows prompt was cancelled inside the VM.' : result.error);
    const updated = await refresh();
    const currentAdapter = updated.adapters.find((a) => a.guid === adapter.guid && a.up && !a.monitorOnly);
    if (!currentAdapter?.ipv4.some((entry) => entry.ip === ip && entry.prefix === prefix)) {
      throw new Error('Windows did not confirm the temporary address inside the VM. Check the VM adapter before retrying.');
    }
    const hit = arr(await scanner.call('arp', { items: [{ ifIndex: currentAdapter.ifIndex, ip: target }], threads: 1 }, 2500).catch(() => []))
      .find((row) => row.ifIndex === currentAdapter.ifIndex && row.ip === target && nu.isDeviceMac(row.mac) && (!targetMac || nu.normMac(row.mac) === nu.normMac(targetMac)));
    const targetReplied = Boolean(hit && linkCurrent(currentAdapter, updated.ts));
    if (targetReplied) model.noteDevice(memory, { ...hit, segmentId: currentAdapter.segmentId, verified: true, source: 'arp' });
    onUpdate({ kind: 'map', state: buildState() });
    return { ip, prefix, adapter: adapter.name, already: Boolean(result.note), targetReplied };
  }

  function readGuestAddress(address) {
    const ip = address?.ip;
    const v6 = typeof ip === 'string' && isIPv6(ip);
    if (!v6 && !nu.isUnicastIPv4(ip)) return null;
    const prefix = Number.isInteger(address.prefix) && address.prefix >= 0 && address.prefix <= (v6 ? 128 : 32)
      ? address.prefix : null;
    return { ip, prefix };
  }

  function saveGuestAddresses(vm, adapters) {
    const previous = guestAddresses.get(vm.vmx);
    guestAddresses.set(vm.vmx, { cid: vm.vmciCid, ts: Date.now(), adapters });
    if (previous && previous.cid === vm.vmciCid && JSON.stringify([...previous.adapters]) === JSON.stringify([...adapters])) return last;
    const state = buildState();
    onUpdate({ kind: 'map', state });
    return state;
  }

  function noteGuestAddresses(vmx, cid, rows) {
    if (!Array.isArray(rows)) return last;
    const vm = last?.vms.find((entry) => entry.vmx === vmx && entry.running && entry.vmciCid === cid);
    if (!vm) return last;
    const adapters = new Map();
    for (const row of rows) {
      const mac = nu.normMac(row?.mac);
      if (!mac || !Array.isArray(row.addresses) || !vm.nics.some((nic) => nic.mac === mac)) continue;
      const seen = new Set();
      const addresses = row.addresses.map(readGuestAddress).filter((address) => {
        if (!address || seen.has(address.ip)) return false;
        seen.add(address.ip);
        return true;
      });
      adapters.set(mac, { complete: true, addresses });
    }
    return adapters.size ? saveGuestAddresses(vm, adapters) : last;
  }

  function noteGuestAddress(plan, result) {
    const vm = last?.vms.find((entry) => entry.vmx === plan.vmx && entry.running);
    const address = readGuestAddress(result);
    if (!address || !nu.isUnicastIPv4(address.ip) || !nu.inSubnet(address.ip, plan.target, plan.prefix) ||
        !vm?.nics.some((nic) => nic.mac === plan.mac && nic.segmentId === plan.segmentId && nic.state === 'ok')) return last;
    const report = guestAddresses.get(vm.vmx);
    const adapters = new Map(report && report.cid === vm.vmciCid && Date.now() - report.ts <= HOST_SIGHTINGS_TTL ? report.adapters : undefined);
    const previous = adapters.get(plan.mac);
    const addresses = new Map((previous?.addresses || []).map((entry) => [entry.ip, entry]));
    if (address.prefix !== null || !addresses.has(address.ip)) addresses.set(address.ip, address);
    adapters.set(plan.mac, { complete: previous?.complete === true, addresses: [...addresses.values()] });
    return saveGuestAddresses(vm, adapters);
  }

  async function localGuestAddresses() {
    await current(5000);
    return { adapters: arr(topology?.snapshot.adapters).filter((adapter) => nu.isDeviceMac(adapter.mac)).map((adapter) => ({
      mac: adapter.mac, addresses: arr(adapter.addresses).filter(({ state }) => state === 'Preferred' || state === 'Deprecated')
        .map(({ ip, prefix }) => ({ ip, prefix })),
    })) };
  }

  async function testLocalGuestInternet(token) {
    const st = await current(5000);
    if (st.adapters.some((adapter) => adapter.monitorOnly)) {
      const route = await worker.call('route', { ip: '1.1.1.1' }, 6000);
      if (!route?.ifIndex || st.adapters.some((adapter) => adapter.ifIndex === route.ifIndex && adapter.monitorOnly)) {
        throw new Error('Turn off Monitor only on the VM’s Internet adapter to run the test.');
      }
    }
    return guestInternet.run(token);
  }

  function checkGuestInternet({ vmx, os, report }) {
    const vm = last?.vms.find((entry) => entry.vmx === vmx && entry.running);
    if (!vm) throw new Error('Start the VM before testing its internet connection.');
    const check = vmInternetChecks.get(vmx);
    if (report === undefined) {
      const token = crypto.randomBytes(12).toString('hex');
      vmInternetChecks.set(vmx, { ...check, token, expires: Date.now() + 600000 });
      return { command: guestInternet.command(token, os), token };
    }
    if (!check?.token || check.expires < Date.now()) throw new Error('Copy and run a fresh VM internet test.');
    check.result = { ...guestInternet.analyze(report, check.token, vm), ts: Date.now() };
    check.token = null;
    const nic = vm.nics.find((entry) => entry.index === check.result.nicIndex && entry.mac && entry.state === 'ok');
    if (nic) check.result.segmentId = nic.segmentId;
    const adapter = nic && last.adapters.find((entry) => entry.segmentId === nic.segmentId && entry.up);
    if (adapter && nu.isUnicastIPv4(check.result.source)) {
      model.noteDevice(memory, { ip: check.result.source, mac: nic.mac, segmentId: nic.segmentId, ifIndex: adapter.ifIndex, verified: true, source: 'guest-report' });
    }
    return buildState();
  }

  function importPlan({ name, csv }) {
    const label = String(name || '').trim().slice(0, 80);
    if (!label) throw new Error('Enter a name for this IP plan.');
    const rows = assets.parsePlan(csv);
    const existing = store.plans.find((plan) => plan.name.toLowerCase() === label.toLowerCase());
    const plan = { id: existing?.id || crypto.randomBytes(6).toString('hex'), name: label, rows };
    store.plans = [...store.plans.filter((item) => item.id !== plan.id), plan].slice(-20);
    saveStore();
    pushMap();
    return plan.id;
  }

  async function comparePlan({ id, ifIndex }) {
    const plan = store.plans.find((entry) => entry.id === id);
    if (!plan) throw new Error('Choose a saved IP plan.');
    const st = await current(60000);
    const segmentId = ifIndex === undefined ? null : knownAdapter(st, ifIndex).segmentId;
    return assets.comparePlan(plan, segmentId ? st.devices.filter((device) => device.segmentId === segmentId) : st.devices);
  }

  /** Check the host and VMware settings that can affect guest internet access. */
  async function checkVm({ vmx }) {
    const st = await refresh();
    const vm = st.vms.find((v) => v.vmx === vmx);
    if (!vm) throw new Error('Unknown VM.');
    const host = vm.running && vm.nics.some((n) => n.via === 'nat' && n.state === 'ok') ? await hostCheck() : null;
    return { ...doctor.vmInternet(vm, host, st), state: st };
  }

  /** Re-check every watched device. Cheap enough to run every few seconds. */
  async function checkPins() {
    if (watching) return watching;
    watching = collectPins().finally(() => { watching = null; });
    return watching;
  }

  async function collectPins() {
    if (!store.pins.length) return [];
    const st = await current(60000);
    const results = [];
    let historyChanged = false;
    const collect = async (pin) => {
      let ip = pin.ip || null;
      const dev = st.devices.find((d) => pin.mac ? d.mac === pin.mac && d.ip : d.ips.includes(ip));
      if (dev) ip = dev.ip;
      const segmentId = dev?.segmentId || pin.segmentId;
      const adapter = st.adapters.find((entry) => entry.segmentId === segmentId);
      const conflict = ip && addressConflict(st, ip, segmentId);
      if (conflict) return { id: pin.id, ip, level: 'warn', text: conflict.title, adapter: adapter?.name, ms: null, vms: [] };
      if (adapter?.monitorOnly) {
        const sawTraffic = Boolean(dev?.present);
        return { id: pin.id, ip, level: sawTraffic ? 'ok' : 'warn', text: sawTraffic ? 'Traffic seen on ' + adapter.name : 'Waiting for traffic on ' + adapter.name, adapter: adapter.name, ms: null, vms: [] };
      }
      if (!ip) return { id: pin.id, ip: null, level: 'warn', text: 'Waiting for a device address', vms: [] };
      const key = `${segmentId || ''}|${ip}`;
      if (checks.has(key)) {
        const latest = await checks.get(key);
        return { id: pin.id, ip, level: latest.pc.verdict, text: latest.pc.summary, ms: null, vms: [] };
      }
      const facts = await probeTarget(ip, st, { segmentId, ports: [80, 443, 102, 502, 44818, 48898] });
      const verdict = doctor.reach(ip, facts, st);
      return {
        id: pin.id, ip,
        level: verdict.verdict,
        ms: facts.ping && facts.ping.ok ? facts.ping.ms : null,
        text: verdict.summary,
        adapter: facts.routeAdapter?.name || facts.monitorOnly?.name || facts.offlineAdapter?.name || st.adapters.find((a) => a.segmentId === segmentId)?.name || null,
        vms: facts.monitorOnly || facts.offlineAdapter ? [] : st.vms.filter((v) => v.exists && v.running).map((vm) => {
          const r = doctor.vmReach(vm, ip, facts, st);
          return { vmx: vm.vmx, name: vm.name, level: r.verdict, text: r.summary };
        }),
      };
    };
    const pins = store.pins.filter((pin) => Date.now() >= (watchSchedule.get(pin.id)?.next || 0));
    for (let from = 0; from < pins.length; from += 3) {
      const batch = await Promise.all(pins.slice(from, from + 3).map(collect));
      for (const result of batch) {
        if (!store.pins.some((pin) => pin.id === result.id)) continue;
        const now = Date.now();
        const samples = store.watchHistory[result.id] ||= [];
        const previous = samples.at(-1);
        const changed = !previous || previous.level !== result.level || previous.ip !== result.ip || previous.adapter !== result.adapter;
        const steady = !changed && result.level === 'ok' ? (watchSchedule.get(result.id)?.steady || 0) + 1 : 0;
        watchSchedule.set(result.id, { steady, next: now + (steady >= 2 ? 24000 : 8000) });
        if (changed || now - previous.ts >= 30000) {
          const { ip, adapter, level, text, ms } = result;
          samples.push({ ts: now, ip, adapter, level, text, ms: ms ?? null });
          if (samples.length > 500) samples.splice(0, samples.length - 500);
          historyChanged = true;
        }
        results.push(result);
        onUpdate({ kind: 'watch', result });
      }
    }
    if (historyChanged) saveStore();
    return results;
  }

  // ---- changes -------------------------------------------------------------

  function record(type, summary, undo) {
    const entry = { id: crypto.randomBytes(6).toString('hex'), ts: Date.now(), type, summary, undo: undo || null, undone: false };
    store.changes.push(entry);
    watchSchedule.clear();
    saveStore();
    return entry;
  }

  function recordVmx(type, summary, vmx, { backup, backupHash, editedHash }) {
    return record(type, summary, { type: 'restoreVmx', vmx, backup, backupHash, editedHash });
  }

  function knownAdapter(st, ifIndex) {
    const a = st.adapters.find((x) => x.ifIndex === ifIndex);
    if (!Number.isInteger(ifIndex) || !a) throw new Error('Unknown network adapter.');
    return a;
  }

  function ipAdapter(st, { ifIndex, adapterGuid }) {
    const adapter = st.ipAdapters.find((a) => a.ifIndex === ifIndex);
    if (!adapter || (adapterGuid && adapter.guid !== adapterGuid)) throw new Error('The Windows adapter is unavailable or has changed. Reopen IP settings.');
    return adapter;
  }

  function checkHostAddress(st, adapter, ip, prefix) {
    if (!nu.isUnicastIPv4(ip)) throw new Error('Enter a valid IPv4 address.');
    if (prefix < 31 && (nu.ipToInt(ip) === nu.networkInt(ip, prefix) || ip === nu.broadcastOf(ip, prefix))) {
      throw new Error('Enter a host address in this subnet.');
    }
    if (st.devices.some((d) => d.segmentId === adapter.segmentId && d.ips.includes(ip))) {
      throw new Error(`${ip} is already used by a device on ${adapter.name}.`);
    }
  }

  function readIpPrefix(value) {
    if (typeof value === 'string' && value.includes('.')) return nu.maskToPrefix(value);
    return Number(typeof value === 'string' ? value.replace(/^\//, '') : value);
  }

  function knownVm(st, vmxPath) {
    const vm = st.vms.find((v) => v.vmx === vmxPath);
    if (!vm) throw new Error('Unknown VM.');
    if (!vm.editable) throw new Error(vm.editBlock);
    return vm;
  }

  function nicTarget(action) {
    const vmnet = Number(action.vmnet);
    if (!Number.isInteger(vmnet) || vmnet < 0 || vmnet > 19) throw new Error('VMnet must be 0 to 19.');
    if (vmnet === 0) return { connectionType: 'bridged' };
    if (vmnet === 8 && action.connectionType === 'nat') return { connectionType: 'nat' };
    if (vmnet === 1 && action.connectionType === 'hostonly') return { connectionType: 'hostonly' };
    return { connectionType: 'custom', vmnet };
  }
  const whereOf = (t) => (t.connectionType === 'custom' ? `VMnet${t.vmnet}` : t.connectionType === 'bridged' ? 'VMnet0' : t.connectionType === 'nat' ? 'NAT' : 'host-only');

  /** Apply one change. Every input is re-validated here against the live model. */
  async function apply(action) {
    const st = await current(15000);
    if (disposed) throw new Error('NetWiz is closing.');
    const elevated = { alreadyElevated: st.host.elevated };
    switch (action.type) {
      case 'setPathBlocked':
      case 'setAdapterEnabled': {
        const match = (a) => a.guid && a.guid === action.adapterGuid;
        const adapter = st.adapters.find(match) || (action.type === 'setAdapterEnabled' ? model.buildAdapters(topology.snapshot).find(match) : null);
        if (!adapter || typeof action.enabled !== 'boolean') throw new Error('Select a Windows adapter and a connection action.');
        const args = { IfIndex: adapter.ifIndex, AdapterGuid: adapter.guid, Enabled: action.enabled };
        const blocking = action.type === 'setPathBlocked';
        if (blocking) {
          if (action.scope !== 'internet' && (action.scope !== 'peer' || !nu.isUnicastIPv4(action.ip))) throw new Error('Select the internet link or a valid peer IPv4 address.');
          Object.assign(args, { Scope: action.scope, Ip: action.scope === 'peer' ? action.ip : '' });
        }
        const res = await admin.call(action.type, args, elevated);
        if (!res.ok) return res;
        hostInternetChecks.delete(adapter.guid);
        watchSchedule.clear();
        if (blocking) {
          const target = action.scope === 'internet' ? 'internet' : action.ip;
          const key = `${pathBlockKey(adapter.guid)}|${target}`;
          pathRuleRevision++;
          if (action.enabled) pathRules.add(key);
          else pathRules.delete(key);
          pushMap();
          return { ok: true, change: record(action.type, `${action.enabled ? 'Disconnected' : 'Reconnected'} this PC ${action.enabled ? 'from' : 'to'} ${target} on ${adapter.name}`, { ...action, enabled: !action.enabled }) };
        }
        return { ok: true, change: record(action.type, `${action.enabled ? 'Enabled' : 'Disabled'} ${adapter.name}`, { ...action, enabled: !action.enabled }) };
      }
      case 'addIp': {
        const a = ipAdapter(st, action);
        if (a.monitorOnly) throw new Error('Enable active changes on this adapter before adding an address.');
        const prefix = readIpPrefix(action.prefix);
        if (!Number.isInteger(prefix) || prefix < 8 || prefix > 30) throw new Error('The subnet size must be between /8 and /30.');
        checkHostAddress(st, a, action.ip, prefix);
        const res = await admin.call('addIp', { IfIndex: a.ifIndex, Ip: action.ip, Prefix: prefix,
          ...(action.adapterGuid ? { AdapterGuid: a.guid } : {}) }, elevated);
        if (!res.ok || res.note) return res;
        return { ok: true, change: record('addIp', `Added ${action.ip}/${prefix} to ${a.name}`, { type: 'removeIp', ifIndex: a.ifIndex, adapterGuid: action.adapterGuid, ip: action.ip }) };
      }
      case 'removeIp': {
        const a = ipAdapter(st, action);
        if (!nu.isIPv4(action.ip)) throw new Error('Invalid IPv4 address.');
        const addr = a.configuredIpv4.find((x) => x.ip === action.ip);
        const res = await admin.call('removeIp', { IfIndex: a.ifIndex, Ip: action.ip,
          ...(action.adapterGuid ? { AdapterGuid: a.guid } : {}) }, elevated);
        if (!res.ok || res.note) return res;
        return { ok: true, change: record('removeIp', `Removed ${action.ip} from ${a.name}`, addr ? { type: 'addIp', ifIndex: a.ifIndex, adapterGuid: action.adapterGuid, ip: action.ip, prefix: addr.prefix } : null) };
      }
      case 'configureIpv4': {
        if (!action.adapterGuid) throw new Error('Select a Windows adapter.');
        const adapter = ipAdapter(st, action);
        if (adapter.monitorOnly) throw new Error('Turn off Monitor only on this adapter before changing its IPv4 settings.');
        if (action.mode !== 'dhcp' && action.mode !== 'static') throw new Error('Choose static IPv4 or DHCP.');
        const args = { IfIndex: adapter.ifIndex, AdapterGuid: adapter.guid, Mode: action.mode };
        if (action.mode === 'static') {
          const { ip, gateway } = action;
          const prefix = readIpPrefix(action.prefix);
          if (!nu.isValidPrefix(prefix)) throw new Error('Enter a subnet prefix from 1 to 32 or an IPv4 subnet mask.');
          checkHostAddress(st, adapter, ip, prefix);
          if (gateway && (!nu.isUnicastIPv4(gateway) || gateway === ip)) throw new Error('Enter a valid default gateway or leave it blank.');
          Object.assign(args, { Ip: ip, Prefix: prefix, Gateway: gateway || '' });
        }
        const res = await admin.call('configureIpv4', args, elevated);
        if (!res.ok) return res;
        if (!res.changed) return { ok: true, note: `${adapter.name} already uses these IPv4 settings.` };
        const summary = action.mode === 'dhcp' ? `Enabled DHCP on ${adapter.name}` : `Set ${adapter.name} to ${action.ip}/${action.prefix}`;
        return { ok: true, change: record('configureIpv4', summary,
          { type: 'restoreIpv4', adapterGuid: adapter.guid, configuration: res.before, expectedConfiguration: res.after }) };
      }
      case 'addRoute':
      case 'removeRoute': {
        const a = knownAdapter(st, action.ifIndex);
        if (a.monitorOnly && action.type === 'addRoute') throw new Error('Enable active changes on this adapter before adding a route.');
        if (!nu.isUnicastIPv4(action.ip)) throw new Error('Invalid IPv4 address.');
        const res = await admin.call(action.type, { IfIndex: a.ifIndex, Ip: action.ip }, elevated);
        if (!res.ok) return res;
        const adding = action.type === 'addRoute';
        return { ok: true, change: record(action.type, adding ? `Sent traffic for ${action.ip} out of ${doctor.wireName(a)}` : `Removed the route for ${action.ip} on ${doctor.wireName(a)}`, { type: adding ? 'removeRoute' : 'addRoute', ifIndex: a.ifIndex, ip: action.ip }) };
      }
      case 'restartVmwareNet': {
        const res = await admin.call('restartVmwareNet', {}, elevated);
        if (!res.ok) return res;
        return { ok: true, change: record('restartVmwareNet', 'Restarted the VMware NAT and DHCP services', null) };
      }
      case 'setNic': {
        const vm = knownVm(st, action.vmx);
        const nic = vm.nics.find((n) => n.index === action.nic);
        if (!nic) throw new Error('That VM has no such network adapter.');
        const target = nicTarget(action);
        const res = await vmware.editVmx(vm.vmx, (text) => vmxEdit.setNicNetwork(text, nic.index, target));
        if (!res.changed) return { ok: true, note: 'Already set that way.' };
        vmInternetChecks.delete(vm.vmx);
        return { ok: true, change: recordVmx('setNic', `${vm.name}: adapter ${nic.index + 1} moved to ${whereOf(target)}`, vm.vmx, res) };
      }
      case 'setNicConnected': {
        if (action.live === true) {
          const vm = st.vms.find((entry) => entry.vmx === action.vmx && entry.running);
          const nic = vm?.nics.find((entry) => entry.index === action.nic);
          if (!nic || !vm) throw new Error('That VM adapter is not running.');
          if (vm.encrypted) throw new Error('Change Connected for this adapter in VMware Workstation. The running VM is encrypted.');
          if (typeof action.connected !== 'boolean') throw new Error('Choose whether to connect the adapter.');
          await vmware.setRunningNic(st.vmware.installPath, vm.vmx, nic.index, action.connected);
          if (!runningNicLinks.has(vm.vmx)) runningNicLinks.set(vm.vmx, new Map());
          runningNicLinks.get(vm.vmx).set(nic.index, action.connected);
          vmInternetChecks.delete(vm.vmx);
          pushMap();
          return { ok: true, change: record('setNicConnected', `${vm.name}: adapter ${nic.index + 1} ${action.connected ? 'connected' : 'disconnected'}`, null) };
        }
        const vm = knownVm(st, action.vmx);
        const nic = vm.nics.find((n) => n.index === action.nic);
        if (!nic) throw new Error('That VM has no such network adapter.');
        const res = await vmware.editVmx(vm.vmx, (text) => vmxEdit.setNicConnected(text, nic.index, action.connected));
        if (!res.changed) return { ok: true, note: 'Already set that way.' };
        const mode = action.connected ? 'connects' : 'stays disconnected';
        return { ok: true, change: recordVmx('setNicConnected', `${vm.name}: adapter ${nic.index + 1} ${mode} at power-on`, vm.vmx, res) };
      }
      case 'addNic': {
        const vm = knownVm(st, action.vmx);
        const target = nicTarget(action);
        let index = null;
        const res = await vmware.editVmx(vm.vmx, (text) => { const r = vmxEdit.addNic(text, target); index = r.index; return r.text; });
        return { ok: true, change: recordVmx('addNic', `${vm.name}: added adapter ${index + 1} on ${whereOf(target)}`, vm.vmx, res) };
      }
      case 'openVmnetEditor': {
        if (!st.vmware.installPath || !openPath) throw new Error('VMware Workstation was not found.');
        const err = await openPath(path.join(st.vmware.installPath, 'vmnetcfg.exe'));
        return err ? { ok: false, error: err } : { ok: true };
      }
      default:
        throw new Error(`Unknown action "${action.type}".`);
    }
  }

  async function undo({ id }) {
    const entry = store.changes.find((c) => c.id === id);
    if (!entry || !entry.undo || entry.undone) throw new Error('That change cannot be undone.');
    let res;
    if (entry.undo.type === 'restoreVmx') {
      const vm = knownVm(await current(15000), entry.undo.vmx);
      if (disposed) throw new Error('NetWiz is closing.');
      await vmware.restoreVmx(vm.vmx, entry.undo);
      res = { ok: true, change: record('restoreVmx', `${vm.name}: put the network adapters back as they were`, null) };
    } else if (entry.undo.type === 'restoreIpv4') res = await restoreAdapterIp(entry.undo);
    else res = await apply(entry.undo);
    if (res.ok) { entry.undone = true; saveStore(); }
    return res;
  }

  async function restoreAdapterIp(entry) {
    const st = await current(15000);
    const adapter = st.ipAdapters.find((a) => a.guid === entry.adapterGuid);
    if (!adapter || disposed) throw new Error('The Windows adapter is unavailable.');
    const res = await admin.call('restoreIpv4', { IfIndex: adapter.ifIndex, AdapterGuid: adapter.guid,
      Configuration: entry.configuration, ExpectedConfiguration: entry.expectedConfiguration }, { alreadyElevated: st.host.elevated });
    if (res.ok) watchSchedule.clear();
    return res;
  }

  // ---- watched devices -------------------------------------------------------

  function addPin({ ip, mac, segmentId }) {
    const pin = { id: crypto.randomBytes(5).toString('hex'), ip: null, mac: null, segmentId: last?.segments.some((s) => s.id === segmentId) ? segmentId : null };
    if (mac && nu.normMac(mac)) pin.mac = nu.normMac(mac);
    if (ip && nu.isUnicastIPv4(ip)) pin.ip = ip;
    if (!pin.ip && !pin.mac) throw new Error('Nothing to watch: no address.');
    const dup = store.pins.find((p) => (pin.mac && p.mac === pin.mac) || (!pin.mac && !p.mac && p.ip === pin.ip));
    if (dup) return dup;
    store.pins.push(pin);
    saveStore();
    return pin;
  }

  function removePin({ id }) {
    store.pins = store.pins.filter((p) => p.id !== id);
    delete store.watchHistory[id];
    watchSchedule.delete(id);
    saveStore();
  }

  function watchHistory({ id }) {
    return { samples: store.watchHistory[id] || [], changes: store.changes.slice(-100).map(({ ts, summary }) => ({ ts, summary })) };
  }

  function setPlcMark({ deviceId, mark }) {
    if (mark !== null && typeof mark !== 'boolean') throw new Error('Choose a valid device type.');
    const device = last?.devices.find((d) => d.id === deviceId);
    if (!device?.mac) throw new Error('NetWiz needs the device’s hardware address to save its PLC label.');
    const previous = store.plcMarks;
    store.plcMarks = { ...previous };
    if (mark === null) delete store.plcMarks[device.mac];
    else store.plcMarks[device.mac] = mark;
    if (!saveStore()) {
      store.plcMarks = previous;
      throw new Error('Could not save the device type.');
    }
    return buildState();
  }

  async function setMonitorOnly({ ifIndex, enabled }) {
    const adapter = knownAdapter(await current(30000), ifIndex);
    if (!adapter.guid) throw new Error('Windows did not provide an identity for this adapter.');
    store.monitorOnly = store.monitorOnly.filter((id) => id !== adapter.guid);
    if (enabled) {
      store.monitorOnly.push(adapter.guid);
      for (const [key, job] of commissions) {
        if (key.startsWith(adapter.guid + '|')) {
          job.reject(new Error('Commissioning ended when Monitor only was enabled.'));
          commissions.delete(key);
        }
      }
    }
    watchSchedule.clear();
    saveStore();
    return buildState();
  }

  const updatePreferences = () => ({ ...store.updatePreferences });

  function setUpdatePreference({ component, enabled }) {
    if (!['app', 'helper'].includes(component) || typeof enabled !== 'boolean') throw new Error('Choose a valid update preference.');
    const previous = store.updatePreferences[component];
    if (previous === enabled) return updatePreferences();
    store.updatePreferences[component] = enabled;
    if (saveStore()) return updatePreferences();
    store.updatePreferences[component] = previous;
    throw new Error('Could not save update preferences.');
  }

  function dispose() {
    disposed = true;
    clearTimeout(mapTimer);
    clearTimeout(linkRefresh);
    clearTimeout(bootExpiry);
    clearTimeout(identityTimer);
    clearInterval(linkPoll);
    clearInterval(internetPoll);
    clearTimeout(presenceTimer);
    clearTimeout(discoveryTimer);
    discovery?.controller.abort();
    for (const job of commissions.values()) job.reject(new Error('NetWiz closed.'));
    commissions.clear();
    admin.stop(); worker.stop(); scanner.stop(); sweeper.stop(); wire?.stop();
  }

  return { refresh, scan, check, checkVm, checkPins, watchHistory, setPlcMark, setMonitorOnly, updatePreferences, setUpdatePreference,
    identify, verifyService, hostCheck, guestDiagnostic, checkGuestInternet,
    planHostAddressForVm, planGuestAddress, planVmConnection, prepareVmConnection, testLocalGuestDevice, applyGuestAddress, noteGuestAddress, noteGuestAddresses,
    localGuestAddresses, receiveHostSightings, testLocalGuestInternet, importPlan, comparePlan, commission, apply, undo, addPin, removePin, dispose };
}

module.exports = { create, OTHER_SUBNETS };
