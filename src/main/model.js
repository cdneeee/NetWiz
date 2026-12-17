'use strict';
// Turns raw facts (PowerShell snapshot, VMware files, discovery hits) into the one
// model the UI draws: adapters, segments (wires), VMs with their NICs, and devices.
// Pure: no I/O here, so the whole thing is unit-testable with canned input.

const nu = require('./net-util');
const { vendorOf } = require('./oui');

const IP_FRESH_MS = 5 * 60 * 1000;
const RECENT_MS = 90 * 1000;

const arr = (v) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]);

function classifyAdapter(a) {
  const text = `${a.media || ''} ${a.desc || ''}`;
  const vm = /VMware Virtual Ethernet Adapter for VMnet(\d+)/i.exec(a.desc || '');
  if (vm) return { kind: 'vmnet', vmnet: Number(vm[1]) };
  if (/bluetooth/i.test(text)) return { kind: 'bluetooth', vmnet: null };
  if (/Hyper-V Virtual/i.test(a.desc || '')) return { kind: 'internal', vmnet: null }; // WSL and Hyper-V switches
  if (/802\.11|wireless|wi-?fi/i.test(text)) return { kind: 'wifi', vmnet: null };
  if (a.hardware) return { kind: 'ethernet', vmnet: null };
  return { kind: 'virtual', vmnet: null }; // VPN taps, Hyper-V switches…
}

function buildAdapters(snapshot) {
  const bridgeByGuid = new Map();
  for (const b of arr(snapshot.vmware?.bridge)) {
    if (!bridgeByGuid.has(b.guid)) bridgeByGuid.set(b.guid, []);
    bridgeByGuid.get(b.guid).push(b.vmnet);
  }
  const routes = arr(snapshot.routes);
  const adapters = [];
  for (const raw of arr(snapshot.adapters)) {
    const cls = classifyAdapter(raw);
    const up = raw.status === 'Up';
    const addresses = arr(raw.addresses);
    const addressDetails = (x) => ({ ip: x.ip, prefix: x.prefix, cidr: nu.cidrOf(x.ip, x.prefix), manual: x.origin === 'Manual',
      linkLocal: nu.isLinkLocal(x.ip), persistent: x.store === 'PersistentStore', temporary: x.origin === 'Manual' && x.store === 'ActiveStore' });
    // A disconnected adapter keeps its last DHCP address as "Deprecated"; it is not usable.
    const ipv4 = addresses
      .filter((x) => !x.v6 && nu.isIPv4(x.ip) && up && x.state === 'Preferred')
      .map(addressDetails);
    const configuredIpv4 = addresses.filter((x) => !x.v6 && nu.isIPv4(x.ip) && x.origin === 'Manual').map(addressDetails);
    const duplicates = addresses.filter((x) => !x.v6 && x.state === 'Duplicate').map((x) => x.ip);
    const gateways = [...new Set(routes.filter((r) => r.ifIndex === raw.ifIndex && r.dest === '0.0.0.0/0' && nu.isIPv4(r.nextHop) && r.nextHop !== '0.0.0.0').map((r) => r.nextHop))];
    const shown = cls.kind === 'ethernet' || cls.kind === 'wifi' || cls.kind === 'vmnet' || (cls.kind === 'virtual' && up && ipv4.length > 0);
    adapters.push({
      ifIndex: raw.ifIndex,
      name: raw.name,
      desc: raw.desc,
      guid: raw.guid,
      mac: nu.normMac(raw.mac),
      kind: cls.kind,
      vmnet: cls.vmnet,
      status: raw.status,
      up,
      pending: Boolean(raw.pending),
      linkSpeed: up ? raw.linkSpeed : null,
      dhcp: Boolean(raw.dhcp),
      ipv4Enabled: raw.ipv4Enabled ?? true,
      metric: raw.metric,
      profile: raw.profile || null,
      ipv4Connectivity: up && !raw.pending ? raw.ipv4Connectivity || null : null,
      ipv6Connectivity: up && !raw.pending ? raw.ipv6Connectivity || null : null,
      ipv4,
      configuredIpv4,
      duplicates,
      gateways: up ? gateways : [],
      configuredGateways: gateways,
      dns: up ? arr(raw.dns) : [],
      bridgedVmnets: (bridgeByGuid.get(raw.guid) || []).sort((a, b) => a - b),
      shown,
      segmentId: cls.kind === 'vmnet' ? `vmnet:${cls.vmnet}` : `if:${raw.ifIndex}`,
    });
  }
  const order = { ethernet: 0, wifi: 1, virtual: 2, vmnet: 3, bluetooth: 4 };
  adapters.sort((a, b) => ((order[a.kind] ?? 9) - (order[b.kind] ?? 9)) || (Number(b.up) - Number(a.up)) || a.name.localeCompare(b.name));
  return adapters;
}

/**
 * Segments are the wires: one per physical adapter (plus any VMnets bridged onto
 * it, which share its wire) and one per VMware-only virtual network.
 */
function buildSegments(adapters, snapshot, vms, natGateway) {
  const segments = [];
  const vmnetHome = new Map(); // vmnet number -> segment id

  for (const a of adapters) {
    if (!a.shown || a.kind === 'vmnet') continue;
    segments.push({ id: a.segmentId, kind: a.kind === 'virtual' ? 'virtual' : 'physical', label: a.name, sub: a.desc, ifIndex: a.ifIndex, up: a.up, vmnets: a.bridgedVmnets, natGateway: null, registrySubnet: null });
  }
  // A VMnet bridged to several adapters ("automatic") lands on the first one that is up.
  const bridged = new Map();
  for (const a of adapters) for (const n of a.bridgedVmnets) { if (!bridged.has(n)) bridged.set(n, []); bridged.get(n).push(a); }
  for (const [n, list] of bridged) {
    const pick = list.find((a) => a.up && a.shown) || list.find((a) => a.shown) || list[0];
    vmnetHome.set(n, pick.segmentId);
  }

  for (const v of arr(snapshot.vmware?.vmnets)) {
    if (bridged.has(v.number)) continue;
    const hostAdapter = adapters.find((a) => a.kind === 'vmnet' && a.vmnet === v.number) || null;
    if (!v.useNat && !v.useDhcp && !v.useAdapter && !hostAdapter) continue; // an unused slot
    const prefix = nu.maskToPrefix(v.mask) ?? 24;
    const id = `vmnet:${v.number}`;
    segments.push({
      id,
      kind: v.useNat ? 'nat' : hostAdapter ? 'hostonly' : 'isolated',
      label: `VMnet${v.number}`,
      sub: v.useNat ? 'NAT: shares the host\'s connection' : hostAdapter ? 'Host-only: VMs and this PC, nothing else' : 'Isolated: VMs only',
      ifIndex: hostAdapter ? hostAdapter.ifIndex : null,
      up: true,
      vmnets: [v.number],
      natGateway: v.useNat ? natGateway : null,
      registrySubnet: nu.isIPv4(v.subnet) ? nu.cidrOf(v.subnet, prefix) : null,
    });
    vmnetHome.set(v.number, id);
  }

  // NICs plugged into a VMnet that leads nowhere still need a place on the map.
  for (const vm of vms) {
    for (const nic of vm.nics) {
      if (nic.vmnet === null || vmnetHome.has(nic.vmnet)) continue;
      const id = `vmnet:${nic.vmnet}`;
      segments.push({
        id, kind: 'dead', label: `VMnet${nic.vmnet}`,
        sub: nic.vmnet === 0 ? 'Bridged network with no physical adapter assigned' : 'Not configured: connects to nothing',
        ifIndex: null, up: false, vmnets: [nic.vmnet], natGateway: null, registrySubnet: null,
      });
      vmnetHome.set(nic.vmnet, id);
    }
  }
  return { segments, vmnetHome };
}

function deviceKey(segmentId, mac, ip) {
  return mac ? `${segmentId}|${mac}` : `${segmentId}|ip:${ip}`;
}

/**
 * Fold one sighting into the device memory. `memory` is a Map kept across refreshes
 * so a device found by a scan does not vanish when Windows ages out its ARP entry.
 */
function noteDevice(memory, { segmentId, ifIndex, ip, mac, v6 = false, verified = false, source, info, claim = false }) {
  const normMac = nu.normMac(mac);
  if (normMac && !nu.isDeviceMac(normMac)) return null;
  let dev = null;
  if (normMac) dev = memory.get(deviceKey(segmentId, normMac));
  if (!dev && ip && !v6 && normMac) dev = memory.get(deviceKey(segmentId, null, ip));
  if (!dev && ip && !v6 && !normMac) {
    const candidates = [...memory.values()].filter((d) => d.segmentId === segmentId && d.ips.includes(ip) && (!normMac || !d.mac || d.mac === normMac));
    if (candidates.length === 1) dev = candidates[0];
    if (!normMac && candidates.length > 1) return null;
  }
  if (!dev) {
    if (!normMac && !ip) return null;
    // Keep recently observed devices when a busy link churns through identities.
    if (memory.size >= 4096) {
      const oldest = [...memory.values()].sort((a, b) => (a.lastSeen || a.firstSeen) - (b.lastSeen || b.firstSeen));
      for (const entry of oldest.slice(0, 128)) memory.delete(entry.id);
    }
    dev = { id: deviceKey(segmentId, normMac, ip), segmentId, ifIndex, mac: normMac, ips: [], ipSeen: {}, ipVerified: {}, claims: {}, ip6: null, names: {}, identity: {}, sources: [], ports: null, firstSeen: Date.now(), lastSeen: null };
    memory.set(dev.id, dev);
  } else if (normMac && !dev.mac) {
    // We first knew it by address only; now that the MAC is known, re-key it.
    memory.delete(dev.id);
    dev.mac = normMac;
    dev.id = deviceKey(segmentId, normMac);
    memory.set(dev.id, dev);
  }
  dev.ifIndex = ifIndex ?? dev.ifIndex;
  if (ip && v6) dev.ip6 = ip;
  else if (ip) {
    if (!dev.ips.includes(ip)) {
      if (dev.ips.length >= 64) {
        const oldest = dev.ips.reduce((a, b) => dev.ipSeen[a] <= dev.ipSeen[b] ? a : b);
        dev.ips.splice(dev.ips.indexOf(oldest), 1);
        delete dev.ipSeen[oldest];
        delete dev.ipVerified[oldest];
        delete dev.claims[oldest];
      }
      dev.ips.push(ip);
    }
    if (verified || !dev.ipSeen[ip]) dev.ipSeen[ip] = Date.now();
    if (verified) dev.ipVerified[ip] = dev.ipSeen[ip];
    if (claim && normMac) dev.claims[ip] = Date.now();
  }
  if (source && !dev.sources.includes(source)) dev.sources.push(source);
  if (verified) {
    dev.lastSeen = Date.now();
    dev.presenceMisses = 0;
  }
  if (info) {
    if (source === 'nbns') { dev.names.netbios = info.name; if (info.group) dev.names.workgroup = info.group; }
    if (source === 'mdns') { if (info.host) dev.names.mdns = info.host; if (info.services?.length) dev.identity.mdnsServices = info.services; }
    if (source === 'eip') dev.identity.eip = info;
    if (source === 'ads') { dev.identity.ads = info; if (info.hostname) dev.names.ads = info.hostname; }
    if (source === 'profinet') { dev.identity.profinet = info; if (info.station) dev.names.profinet = info.station; }
    if (source === 'modbus') dev.identity.modbus = info;
    if (source === 'bootp' && info.hostname) dev.names.bootp = info.hostname;
    if (source === 'ssdp' && info.server) dev.identity.ssdp = info.server;
    if (source === 'lldp') { dev.identity.lldp = info; if (info.name) dev.names.lldp = info.name; }
  }
  return dev;
}

/** Decide where each known device sits and what to call it. */
function finishDevices(memory, adapters, segments, vms, natGateway, linkSessions = new Map(), now = Date.now()) {
  const byIf = new Map(adapters.map((a) => [a.ifIndex, a]));
  const segById = new Map(segments.map((s) => [s.id, s]));
  const ownMacs = new Set(adapters.map((a) => a.mac).filter(Boolean));
  const ownIps = new Set(adapters.flatMap((a) => a.ipv4.map((x) => x.ip)));
  const nicByMac = new Map();
  for (const vm of vms) for (const nic of vm.nics) if (nic.mac) nicByMac.set(nu.normMac(nic.mac), { vm, nic });
  const freshSince = (adapter) => Math.max(now - RECENT_MS, linkSessions.get(adapter?.guid) || 0);
  const confirmedOwners = new Map();
  for (const dev of memory.values()) {
    const adapter = byIf.get(dev.ifIndex);
    if (!adapter?.up || !dev.mac) continue;
    for (const [ip, seen] of Object.entries(dev.claims || {})) {
      if (seen >= freshSince(adapter)) {
        const key = dev.segmentId + '|' + ip;
        if (!confirmedOwners.has(key)) confirmedOwners.set(key, new Set());
        confirmedOwners.get(key).add(dev.mac);
      }
    }
  }

  const out = [];
  for (const dev of memory.values()) {
    if (dev.mac && ownMacs.has(dev.mac)) continue; // this PC, seen through another of its adapters
    if (!segById.has(dev.segmentId)) continue; // its adapter is gone or hidden
    const adapter = byIf.get(dev.ifIndex);
    const subnets = adapter ? adapter.ipv4 : [];
    // A device that changed address (DHCP, re-commissioning) should not keep its old one forever.
    const candidates = dev.ips.filter((ip) => {
      if (ownIps.has(ip)) return false;
      const owners = confirmedOwners.get(dev.segmentId + '|' + ip);
      return !owners || !dev.mac || owners.has(dev.mac);
    });
    const newest = Math.max(0, ...candidates.map((ip) => dev.ipSeen[ip] || 0));
    const ips = candidates.filter((ip) => newest - (dev.ipSeen[ip] || 0) < IP_FRESH_MS).sort((a, b) => nu.ipToInt(a) - nu.ipToInt(b));
    if (!ips.length && !dev.ip6 && !dev.mac) continue;
    if (!ips.length && dev.ips.length) continue; // only ever seen with our own address

    const claimed = ips.filter((ip) => (dev.claims?.[ip] || 0) >= freshSince(adapter));
    const primary = claimed.find((ip) => dev.ipSeen[ip] === newest) || claimed[0] || ips.find((ip) => dev.ipSeen[ip] === newest) || ips[0] || null;
    const home = primary ? subnets.find((s) => nu.inSubnet(primary, s.ip, s.prefix)) : null;
    const foreign = Boolean(primary) && !home;
    const subnet = primary ? (home ? home.cidr : nu.cidrOf(primary, 24)) : null;

    const vmNic = dev.mac ? nicByMac.get(dev.mac) : null;
    let role = 'device';
    let roleLabel = null;
    if (vmNic) { role = 'vm'; roleLabel = `${vmNic.vm.name} (adapter ${vmNic.nic.index + 1})`; }
    else if (dev.mac && dev.mac.startsWith('00:50:56') && dev.segmentId.startsWith('vmnet:')) {
      role = 'infra';
      roleLabel = primary && primary === natGateway ? 'VMware NAT gateway' : primary && primary.endsWith('.254') ? 'VMware DHCP server' : 'VMware service';
    } else if (primary && adapter && adapter.gateways.includes(primary)) { role = 'gateway'; roleLabel = 'Default gateway'; }

    const eip = dev.identity.eip;
    const pn = dev.identity.profinet;
    const mb = dev.identity.modbus;
    const vendor = eip?.vendor || mb?.vendor || (dev.mac ? vendorOf(dev.mac) : null);
    const label = roleLabel || pn?.station || dev.names.ads || eip?.product || pn?.model || mb?.model || dev.names.lldp ||
      dev.names.netbios || dev.names.mdns || dev.names.bootp || vendor || primary || dev.ip6 || dev.mac;
    const present = Boolean(adapter?.up && dev.lastSeen && dev.lastSeen >= (linkSessions.get(adapter.guid) || 0) && (dev.presenceMisses || 0) < 2);
    out.push({
      id: dev.id, segmentId: dev.segmentId, ifIndex: dev.ifIndex, mac: dev.mac, vendor,
      ips, ip: primary, ip6: dev.ip6, subnet, foreign,
      recentIps: adapter?.up ? ips.filter((ip) => (dev.ipVerified[ip] || 0) >= freshSince(adapter)) : [],
      names: dev.names, identity: dev.identity, sources: dev.sources, ports: dev.ports,
      role, label,
      vm: vmNic ? { vmx: vmNic.vm.vmx, nic: vmNic.nic.index } : null,
      lastSeen: dev.lastSeen, firstSeen: dev.firstSeen,
      present,
      recentlySeen: present && dev.lastSeen >= freshSince(adapter),
      claimedIps: adapter?.up ? claimed : [],
    });
  }
  out.sort((a, b) => (a.ip && b.ip ? nu.ipToInt(a.ip) - nu.ipToInt(b.ip) : a.ip ? -1 : b.ip ? 1 : (a.mac || '').localeCompare(b.mac || '')));
  return out;
}

/** Subnet zones per segment: the host's own subnets, then foreign ones seen on the wire. */
function subnetsOf(segment, adapters, devices) {
  const zones = new Map();
  const adapter = adapters.find((a) => a.ifIndex === segment.ifIndex);
  if (adapter) for (const x of adapter.ipv4) zones.set(x.cidr, { cidr: x.cidr, foreign: false, hostIps: [...(zones.get(x.cidr)?.hostIps || []), x.ip], presentCount: 0 });
  if (!zones.size && segment.registrySubnet) zones.set(segment.registrySubnet, { cidr: segment.registrySubnet, foreign: false, hostIps: [], presentCount: 0 });
  for (const d of devices) {
    if (d.segmentId !== segment.id || !d.subnet || d.role === 'vm') continue;
    if (!zones.has(d.subnet)) zones.set(d.subnet, { cidr: d.subnet, foreign: d.foreign, hostIps: [], presentCount: 0 });
    if (d.present || d.seenFromHost) zones.get(d.subnet).presentCount += 1;
  }
  return [...zones.values()];
}

function subnetNotice(segment, zone, adapters) {
  if (!segment.up || !zone.foreign || !zone.presentCount) return null;
  const adapter = adapters.find((a) => a.ifIndex === segment.ifIndex);
  const range = nu.parseCidr(zone.cidr);
  if (!adapter || !range) return null;
  const other = adapters.find((a) => a.up && a.ifIndex !== adapter.ifIndex &&
    a.ipv4.some((ip) => !ip.linkLocal && ip.prefix <= range.prefix && nu.inSubnet(range.network, ip.ip, ip.prefix)));
  const linkLocal = adapter.ipv4.length && adapter.ipv4.every((ip) => ip.linkLocal);
  const summary = adapter.pending ? `${adapter.name} just reconnected. Checking its IP address.`
    : linkLocal ? `${adapter.name} has a self-assigned address (${adapter.ipv4[0].ip}).`
    : `${adapter.name} has no IPv4 address in ${zone.cidr}.`;
  if (other) return {
    summary, elsewhere: other.name, canJoin: false,
    next: `${other.name} already has an address in ${zone.cidr}. If this is the same LAN, use ${other.name} or check the switch port and DHCP lease on ${adapter.name}.`,
  };
  const next = adapter.pending ? 'Wait for Windows to finish reading the adapter’s address.'
    : adapter.monitorOnly ? 'To use a temporary address on a dedicated machine cable, enable active changes on this adapter first.'
    : null;
  return { summary, next, canJoin: !adapter.monitorOnly && !adapter.pending, elsewhere: null };
}

/** Attach each VM NIC to its segment and to the guest addresses the host has seen for it. */
function finishVms(vms, vmnetHome, segments, devices, leases, runningNicLinks = new Map()) {
  const segById = new Map(segments.map((s) => [s.id, s]));
  return vms.map((vm) => ({
    ...vm,
    // Workstation rewrites the .vmx from memory while it has the VM open.
    editable: vm.exists && !vm.running && !vm.locked && !vm.suspended,
    editBlock: !vm.exists ? 'The .vmx file is missing (drive not connected?).'
      : vm.running ? 'Power the VM off first.'
        : vm.locked ? 'Close this VM\'s tab in VMware Workstation first (it has the config file open).'
          : vm.suspended ? 'The VM is suspended; power it off fully first.' : null,
    nics: vm.nics.map((nic) => {
      const runtimeConnected = vm.running ? runningNicLinks.get(vm.vmx)?.get(nic.index) : undefined;
      const segmentId = nic.vmnet === null ? null : vmnetHome.get(nic.vmnet) || null;
      const seg = segmentId ? segById.get(segmentId) : null;
      const mac = nu.normMac(nic.mac);
      const ips = new Set();
      const lastIps = new Set();
      for (const d of devices) {
        if (!mac || d.mac !== mac || d.segmentId !== segmentId) continue;
        // Current means answered lately and not missed since; anything else is last seen.
        if (d.present) d.recentIps.forEach((ip) => ips.add(ip));
        d.ips.forEach((ip) => lastIps.add(ip));
      }
      const lease = mac ? leases.get(mac) : null;
      if (lease && seg && (seg.kind === 'nat' || seg.kind === 'hostonly')) {
        ips.add(lease.ip);
        lastIps.add(lease.ip);
      }
      let state = 'ok';
      let why = null;
      if (!seg) { state = 'dead'; why = 'Connected to a private LAN segment (VMs only).'; }
      else if (seg.kind === 'dead') { state = 'dead'; why = `${seg.label} is not connected to anything.`; }
      else if (!seg.up) { state = 'dead'; why = `Bridged to ${seg.label}, which is ${seg.kind === 'physical' ? 'disconnected' : 'down'}.`; }
      else if (runtimeConnected === false) { state = 'dead'; why = 'Disconnected in the running VM.'; }
      else if (runtimeConnected === undefined && !nic.startConnected) { state = 'dead'; why = 'Set to stay disconnected at power-on.'; }
      const via = !seg ? 'lan-segment' : seg.kind === 'physical' || seg.kind === 'virtual' ? 'bridged' : seg.kind;
      const currentIps = vm.running && state === 'ok' ? [...ips] : [];
      return { ...nic, mac, segmentId, via, state, why, runtimeConnected, ips: currentIps, lastIps: currentIps.length ? [] : [...lastIps] };
    }),
  }));
}

module.exports = { arr, classifyAdapter, buildAdapters, buildSegments, noteDevice, finishDevices, finishVms, subnetsOf, subnetNotice, deviceKey };
