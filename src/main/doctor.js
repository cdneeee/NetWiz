'use strict';
// Turns probe facts into a verdict, the reasoning behind it, and the fixes on offer.
// Pure functions: given the same facts and model they always say the same thing.

const nu = require('./net-util');

const isPhysical = (a) => a.kind === 'ethernet' || a.kind === 'wifi';
/** What the user calls an adapter: "Ethernet", or "VMnet8" rather than "VMware Network Adapter VMnet8". */
const wireName = (a) => (a.kind === 'vmnet' ? `VMnet${a.vmnet}` : a.name);
const names = (list) => list.map(wireName).join(' and ');
const portList = (open) => open.map((p) => p.name || `port ${p.port}`).join(', ');

/** The ARP answer that best says which wire the device is on (a real adapter wins). */
function bestHit(facts) {
  const arp = facts.arp || [];
  return arp.find((h) => isPhysical(h.adapter)) || arp[0] || null;
}

/** A free-looking address for this PC (or a guest) in the target's subnet. */
function suggestAddress(st, ip, prefix, extraUsed = []) {
  const used = [ip, ...extraUsed, ...st.devices.flatMap((d) => d.ips), ...st.adapters.flatMap((a) => a.ipv4.map((x) => x.ip)), ...st.vms.flatMap((v) => v.nics.flatMap((n) => n.ips))];
  return nu.suggestHostIp(ip, prefix, used);
}

function joinFix(st, adapter, ip, primary) {
  const prefix = 24;
  const address = suggestAddress(st, ip, prefix);
  return {
    kind: 'join', primary, needsAdmin: !st.host.elevated,
    label: `Join ${nu.cidrOf(ip, prefix)} on ${adapter.name}`,
    action: { type: 'addIp', ifIndex: adapter.ifIndex, ip: address, prefix },
  };
}

function reach(ip, f, st) {
  const title = `Reaching ${ip} from this PC`;
  const steps = [];
  const fixes = [];
  if (f.offlineAdapter) return { title, verdict: 'fail', summary: `${wireName(f.offlineAdapter)} lost its link. Reconnect and check again.`, steps, fixes };
  if (f.blockedAdapter) return { title, verdict: 'fail', summary: `Disconnected on ${wireName(f.blockedAdapter)}.`, next: 'Select the link on This PC, then this device → Reconnect.', steps, fixes };
  if (f.monitorOnly) return { title, verdict: 'warn', summary: `Turn off Monitor only on ${wireName(f.monitorOnly)} to test this address.`, steps, fixes };
  if (f.own) {
    return { title, verdict: 'ok', summary: `This PC uses ${ip} on ${f.own.name}.`, steps, fixes };
  }

  const up = st.adapters.filter((a) => a.up && a.ipv4.length);
  const hit = bestHit(f);
  const routedElsewhere = hit && f.routeAdapter && f.routeAdapter.ifIndex !== hit.adapter.ifIndex;
  const otherHasAddress = routedElsewhere && f.routeAdapter.ipv4.some((a) => nu.inSubnet(ip, a.ip, a.prefix));
  const differentSubnet = hit && !hit.adapter.ipv4.some((x) => nu.inSubnet(ip, x.ip, x.prefix));
  if (differentSubnet && !f.answers && !otherHasAddress) {
    return { title, verdict: 'fail', summary: 'This device is on a different subnet.', steps,
      fixes: [joinFix(st, hit.adapter, ip, true)], wire: hit.adapter.ifIndex };
  }
  const dev = hit ? st.devices.find((d) => d.mac === hit.mac && d.segmentId === hit.adapter.segmentId) : null;
  const who = hit ? `${hit.mac}${dev && dev.vendor ? `, made by ${dev.vendor.replace(/[.,\s]+$/, '')}` : ''}` : null;
  const routeText = f.viaGateway && f.routeAdapter ? `hands it to the gateway ${f.viaGateway} through ${wireName(f.routeAdapter)}` : f.routeAdapter ? `sends it straight out of ${wireName(f.routeAdapter)}` : 'has no route for it';

  if (f.onLink.length) {
    steps.push({ status: 'ok', title: `This PC has an address in the same subnet, on ${names(f.onLink)}`, detail: f.onLink.map((a) => `${wireName(a)}: ${a.ipv4.filter((x) => nu.inSubnet(ip, x.ip, x.prefix)).map((x) => `${x.ip}/${x.prefix}`).join(', ')}`).join('; ') });
  } else if (otherHasAddress) {
    steps.push({ status: 'warn', title: `Windows uses ${wireName(f.routeAdapter)} for this address`, detail: `${wireName(hit.adapter)} can see the device on its link. ${wireName(f.routeAdapter)} already has a local address in the device’s subnet.` });
  } else {
    steps.push({ status: 'warn', title: 'No adapter of this PC has an address in that subnet', detail: `${up.map((a) => `${wireName(a)}: ${a.ipv4.map((x) => x.cidr).join(', ')}`).join('; ') || 'No connected adapters.'} So Windows ${routeText}.` });
  }

  if (hit) {
    steps.push({ status: 'ok', title: `ARP reply on ${wireName(hit.adapter)}`, detail: who });
  } else {
    steps.push({ status: f.onLink.length ? 'fail' : 'info', title: `No ARP reply for ${ip}`, detail: f.onLink.length ? names(f.onLink) : 'Devices outside this subnet may ignore ARP requests.' });
  }

  if (f.answers) {
    steps.push({ status: 'ok', title: f.ping && f.ping.ok ? `Ping answered in ${f.ping.ms} ms` : 'It accepts connections (ping itself is ignored)', detail: f.open.length ? `Services found: ${portList(f.open)}.` : 'None of the well-known service ports are open.' });
  } else {
    steps.push({ status: 'fail', title: 'No reply to ping or to the common service ports', detail: '' });
  }

  const done = (verdict, summary) => ({ title, verdict, summary, steps, fixes, wire: hit ? hit.adapter.ifIndex : null });

  if (hit) {
    if (f.answers) {
      return done('ok', `Reachable on ${wireName(f.routeAdapter || hit.adapter)}${f.ping && f.ping.ok ? ` (${f.ping.ms} ms)` : ''}${f.open.length ? `: ${portList(f.open)}` : ''}.`);
    }
    if (differentSubnet) {
      return done('warn',
        `${wireName(hit.adapter)} saw the device. Windows routes to its subnet through ${wireName(f.routeAdapter)}. If ${wireName(hit.adapter)} should join that LAN, check its link and DHCP lease first.`);
    }
    if (f.route && f.route.ifIndex !== hit.adapter.ifIndex && f.routeAdapter) {
      fixes.push({
        kind: 'apply', primary: true, needsAdmin: !st.host.elevated,
        label: `Send traffic for ${ip} out of ${wireName(hit.adapter)}`,
        detail: 'Routes only this address until restart.',
        action: { type: 'addRoute', ifIndex: hit.adapter.ifIndex, ip },
      });
      return done('fail', `The device is on ${wireName(hit.adapter)}, but Windows sends its traffic out of ${wireName(f.routeAdapter)}.`);
    }
    return done('warn', 'ARP replied, but ping and service checks failed. Check the firewall or a possible IP conflict.');
  }

  if (f.answers) {
    return done('ok', `Reachable${f.viaGateway ? ` through the gateway ${f.viaGateway}` : ''}${f.ping && f.ping.ok ? ` (${f.ping.ms} ms)` : ''}.`);
  }

  if (f.onLink.length) {
    for (const a of f.onLink.filter(isPhysical)) {
      fixes.push({ kind: 'navigate', primary: fixes.length === 0, label: `Scan other subnets on ${a.name}`, view: 'find', ifIndex: a.ifIndex });
    }
    return done('fail', `No response on ${names(f.onLink)}. Check power, cable and IP address.`);
  }

  const wires = up.filter(isPhysical);
  wires.forEach((a, i) => fixes.push(joinFix(st, a, ip, i === 0)));
  wires.forEach((a) => fixes.push({ kind: 'navigate', label: `Scan other subnets on ${a.name}`, view: 'find', ifIndex: a.ifIndex }));
  return done('fail', `${ip} is outside this PC’s subnets.${f.viaGateway ? ` No reply via ${f.viaGateway}.` : ''}`);
}

/** How one NIC of a VM relates to the wire the target sits on. */
function nicPath(nic, ip, wire, cidr, prefix, hostOk, st) {
  const seg = st.segments.find((s) => s.id === nic.segmentId);
  const where = seg ? seg.label : 'a private LAN segment';
  if (nic.state === 'dead') return { nic, kind: 'dead', status: 'fail', where, text: nic.why };
  if (wire && seg && seg.id === wire.segmentId) {
    const match = nic.ips.find((g) => nu.inSubnet(g, ip, prefix));
    if (match) return { nic, kind: 'direct', status: 'ok', where, address: match, text: `Same wire as the device, and the guest has ${match} in its subnet.` };
    if (nic.ips.length) return { nic, kind: 'direct-wrong-ip', status: 'fail', where, text: `Same wire as the device, but the guest's address here is ${nic.ips.join(', ')}, which is outside ${cidr}.` };
    const lastIps = nic.lastIps || [];
    return { nic, kind: 'direct-unknown-ip', status: 'warn', where, text: lastIps.length
      ? `Same wire as the device. Last observed guest IPv4 ${lastIps.join(', ')}. The current address is unverified.`
      : `Same wire as the device. The guest IPv4 address is unverified.` };
  }
  if (nic.via === 'bridged') return { nic, kind: 'other-wire', status: 'fail', where, text: wire ? `Bridged to ${where}; the device is on ${wireName(wire)}.` : `Bridged to ${where}; the device has not been seen there.` };
  if (nic.via === 'nat') {
    if (seg && seg.registrySubnet) {
      const net = nu.parseCidr(seg.registrySubnet);
      if (net && nu.inSubnet(ip, net.network, net.prefix)) return { nic, kind: 'nat-overlap', status: 'fail', where, text: `The device's address falls inside VMware's own NAT range (${seg.registrySubnet}), so the VM looks for it on the virtual network and never reaches the real one.` };
    }
    if (hostOk) return { nic, kind: 'nat', status: 'ok', where, text: 'NAT: the VM borrows this PC\'s connection, and this PC reaches the device. Works for connections the VM opens. The device cannot open a connection back, and broadcast discovery does not cross NAT.' };
    return { nic, kind: 'nat-blocked', status: 'fail', where, text: 'This NAT path depends on the Windows route. The check from this PC found a connection issue.' };
  }
  if (nic.via === 'hostonly') return { nic, kind: 'hostonly', status: 'fail', where, text: 'Host-only network: reaches this PC and nothing beyond it.' };
  return { nic, kind: 'isolated', status: 'fail', where, text: 'A VM-only network with no link to the device.' };
}

function guestCommand(vm, nic, address, prefix) {
  const mask = nu.prefixToMask(prefix);
  if ((vm.guestOS || '').toLowerCase().startsWith('win')) {
    const find = nic.mac ? `(Get-NetAdapter | Where-Object MacAddress -eq '${nic.mac.replace(/:/g, '-')}').Name` : `'<adapter name>'`;
    return [`$n = ${find}`, 'if (-not $n) { throw "The VM adapter was not found." }',
      'netsh interface ipv4 set interface "$n" dhcpstaticipcoexistence=enabled store=active',
      `if ($LASTEXITCODE -eq 0) { netsh interface ipv4 add address "$n" ${address} ${mask} store=active }`].join('\n');
  }
  const dev = nic.mac ? `$(ip -br link | awk 'tolower($3)=="${nic.mac.toLowerCase()}"{print $1}')` : '<interface>';
  return `sudo ip addr add ${address}/${prefix} dev ${dev}`;
}

function vmReach(vm, ip, f, st) {
  const title = `Reaching ${ip} from ${vm.name}`;
  const steps = [];
  const fixes = [];
  if (!vm.exists) return { title, verdict: 'fail', summary: `${vm.name}: its files are not available (is the drive connected?).`, steps, fixes };

  const host = reach(ip, f, st);
  const hostOk = !f.monitorOnly && host.verdict !== 'fail';
  const hit = bestHit(f);
  const wire = hit?.adapter || f.observedAdapter || (f.onLink?.length === 1 ? f.onLink[0] : null);
  const prefix = (wire && wire.ipv4.find((x) => nu.inSubnet(ip, x.ip, x.prefix)) || {}).prefix || 24;
  const cidr = nu.cidrOf(ip, prefix);

  steps.push(wire
    ? { status: 'info', title: `The device is on ${wireName(wire)}`, detail: wire.bridgedVmnets.length ? `VMware networks bridged onto that adapter: ${wire.bridgedVmnets.map((n) => `VMnet${n}`).join(', ')}.` : wire.kind === 'vmnet' ? 'That is a VMware virtual network.' : 'No VMware network is bridged onto that adapter.' }
    : { status: 'warn', title: 'NetWiz could not tell which wire the device is on', detail: 'It did not answer on any connected adapter.' });

  const paths = vm.nics.map((nic) => nicPath(nic, ip, wire, cidr, prefix, hostOk, st));
  if (!paths.length) steps.push({ status: 'fail', title: 'This VM has no network adapters', detail: '' });
  for (const p of paths) steps.push({ status: p.status, title: `Adapter ${p.nic.index + 1} → ${p.where}`, detail: p.text });
  if (!vm.running) steps.push({ status: 'info', title: 'The VM is not running', detail: 'This is a check of its configuration. Guest addresses can only be seen while it runs.' });

  const direct = paths.find((p) => p.kind === 'direct');
  const almost = paths.find((p) => p.kind === 'direct-unknown-ip') || paths.find((p) => p.kind === 'direct-wrong-ip');
  const nat = paths.find((p) => p.kind === 'nat');
  const plugged = !vm.running && !direct && almost && almost.kind === 'direct-unknown-ip';

  if (almost?.kind === 'direct-wrong-ip' && !direct) {
    const address = suggestAddress(st, ip, prefix, [suggestAddress(st, ip, prefix)]);
    fixes.push({
      kind: 'copy', primary: true,
      label: `Give the guest's adapter ${almost.nic.index + 1} an address in ${cidr}`,
      detail: `Run in the VM’s administrator ${String(vm.guestOS || '').toLowerCase().startsWith('win') ? 'PowerShell' : 'terminal'} to add ${address} without replacing existing addresses.`,
      text: guestCommand(vm, almost.nic, address, prefix),
    });
  }
  if (!direct && !almost) {
    if (!wire) {
      fixes.push({ kind: 'navigate', primary: true, label: 'Sort out this PC\'s connection to the device first', detail: 'Once this PC can see the device, NetWiz knows which wire the VM must be on.', view: 'reach', ip });
    } else {
      const vmnet = wire.kind === 'vmnet' ? wire.vmnet : wire.bridgedVmnets[0];
      const target = wire.kind === 'vmnet' ? `VMnet${vmnet}` : `VMnet${vmnet}, which is bridged to ${wire.name}`;
      if (vmnet === undefined) {
        fixes.push({
          kind: 'apply', primary: true, label: 'Open VMware\'s Virtual Network Editor',
          detail: `Bridge an unused VMnet to ${wire.name}. Choose Change Settings → Add Network → Bridged → “${wire.desc}” → OK.`,
          action: { type: 'openVmnetEditor' },
        });
      } else {
        const spare = vm.nics.find((n) => n.state === 'dead');
        if (spare) fixes.push({ kind: 'apply', primary: true, blocked: vm.editBlock, label: `Move adapter ${spare.index + 1} to ${target}`, detail: [spare.why, 'NetWiz backs up the .vmx first.'].filter(Boolean).join(' '), action: { type: 'setNic', vmx: vm.vmx, nic: spare.index, vmnet } });
        fixes.push({ kind: 'apply', primary: !spare, blocked: vm.editBlock, label: `Add an adapter on ${target}`, detail: 'NetWiz backs up the .vmx first.', action: { type: 'addNic', vmx: vm.vmx, vmnet } });
      }
    }
  }

  const done = (verdict, summary, statusLabel) => ({ title, verdict, summary, statusLabel, steps, fixes, checksLabel: 'Adapter details' });
  if (direct) return done('ok', `Adapter ${direct.nic.index + 1} · ${direct.where} · ${direct.address} in ${cidr}`, 'Direct path found');
  if (plugged) return done('ok', `Adapter ${almost.nic.index + 1} is plugged into the same network as the device. Its address inside the VM can only be checked while the VM runs.`, 'Configured');
  if (almost?.kind === 'direct-wrong-ip') return done('fail', `Adapter ${almost.nic.index + 1} on ${almost.where} needs an address in ${cidr}.`);
  if (almost) {
    const lastIps = almost.nic.lastIps || [];
    const address = lastIps.length ? ` Last observed guest IPv4 ${lastIps.join(', ')}.` : '';
    return done('warn', `Adapter ${almost.nic.index + 1} on ${almost.where}.${address} Choose Diagnose inside a VM.`, 'Guest address unverified');
  }
  if (nat) return done('warn', `Adapter ${nat.nic.index + 1} can reach ${ip} only through NAT. Use a bridge for discovery or incoming connections.`);
  if (!hostOk && !wire) return done('fail', `NetWiz could not identify a network path from ${vm.name} to ${ip}.`);
  return done('fail', `${vm.name} has no adapter that leads to ${wire ? wireName(wire) : 'the device'}.`);
}

function vmInternet(vm, host, st) {
  const title = `Internet in ${vm.name}`;
  const steps = [];
  const fixes = [];
  const add = (status, title, detail = '') => steps.push({ status, title, detail });
  if (!vm.exists) return { title, verdict: 'fail', statusLabel: 'VM unavailable', summary: 'The VM’s settings file is unavailable. Check that its drive is connected.', steps, fixes };

  const adapterOf = (nic) => { const seg = st.segments.find((s) => s.id === nic.segmentId); return seg ? st.adapters.find((a) => a.ifIndex === seg.ifIndex) : null; };
  const live = vm.nics.filter((n) => n.state === 'ok');
  const natNics = live.filter((n) => n.via === 'nat');
  const bridged = live.filter((n) => n.via === 'bridged');
  const services = st.vmware.services.filter((s) => s.name === 'VMware NAT Service' || s.name === 'VMnetDHCP');
  const natReady = natNics.length > 0 && host?.level === 'ok' && services.filter((s) => s.status === 'Running').length === 2;
  const adapterNames = (nics) => `${nics.length === 1 ? 'Adapter' : 'Adapters'} ${nics.map((n) => n.index + 1).join(' and ')}`;

  for (const nic of vm.nics.filter((n) => n.state === 'dead')) add('info', `Adapter ${nic.index + 1}`, nic.why);

  if (!natNics.length && !bridged.length) {
    add('fail', 'No active NAT or bridged adapter is configured', vm.nics.length ? 'If this VM needs internet, connect an adapter to NAT or to a network with internet access.' : 'Add a network adapter if the VM needs internet.');
    const spare = vm.nics.find((n) => n.state === 'dead');
    if (spare) fixes.push({ kind: 'apply', primary: true, blocked: vm.editBlock, label: `Move adapter ${spare.index + 1} to NAT`, detail: 'NAT shares this PC\'s internet connection with the VM. The .vmx is backed up first.', action: { type: 'setNic', vmx: vm.vmx, nic: spare.index, vmnet: 8, connectionType: 'nat' } });
    fixes.push({ kind: 'apply', primary: !spare, blocked: vm.editBlock, label: 'Add a NAT network adapter', detail: 'NAT shares this PC\'s internet connection with the VM. The .vmx is backed up first.', action: { type: 'addNic', vmx: vm.vmx, vmnet: 8, connectionType: 'nat' } });
  }

  if (natNics.length) {
    const stopped = services.filter((s) => s.status === 'Stopped');
    if (stopped.length) {
      const natStopped = stopped.some((s) => s.name === 'VMware NAT Service');
      add(bridged.length ? 'info' : natStopped ? 'fail' : 'warn', natStopped ? 'The VMware NAT service is stopped' : 'The VMware DHCP service is stopped',
        natStopped ? 'Adapters using VMware NAT need this service to reach the internet.' : 'A NAT adapter that relies on DHCP may be unable to obtain an address.');
      if (!bridged.length && (natStopped || host?.level !== 'fail')) fixes.push({ kind: 'apply', primary: true, needsAdmin: !st.host.elevated, label: 'Restart the VMware NAT and DHCP services', detail: 'Running VMs on NAT lose their connection for a few seconds.', action: { type: 'restartVmwareNet' } });
    } else if (services.filter((s) => s.status === 'Running').length === 2) {
      add('ok', 'VMware’s NAT and DHCP services are running');
    }
    for (const nic of natNics) {
      if (!vm.running) continue;
      if (nic.ips.length) add('info', `Adapter ${nic.index + 1} has ${nic.ips.join(', ')} on the NAT network`);
      else add('info', `Adapter ${nic.index + 1} is configured for NAT`, 'NetWiz has yet to observe its guest IPv4 address.');
    }
  }

  for (const nic of bridged) {
    const adapter = adapterOf(nic);
    if (!adapter) continue;
    add('info', `Adapter ${nic.index + 1} is bridged to ${wireName(adapter)}`, adapter.gateways.length
      ? 'This PC has a default gateway on this network. The VM chooses its own route.'
      : `This PC has no default gateway on ${wireName(adapter)}. If this is a machine-only network, leave the default gateway blank on this adapter inside the VM.`);
  }
  if (host) add(host.level === 'ok' ? 'ok' : bridged.length ? 'info' : host.level, host.title, host.next);
  const issue = steps.find((s) => s.status === 'fail') || steps.find((s) => s.status === 'warn');
  const configured = natNics.length ? `${adapterNames(natNics)} ${natNics.length === 1 ? 'is' : 'are'} configured to share this PC’s internet through VMware NAT.`
    : `${adapterNames(bridged)} ${bridged.length === 1 ? 'is' : 'are'} bridged onto the network directly.`;
  return {
    title, verdict: issue?.status || 'ok',
    statusLabel: issue ? 'Issue found' : !vm.running ? 'Configuration only' : natReady ? 'NAT ready' : natNics.length ? 'NAT configured' : 'Bridge configured',
    summary: issue?.title || configured, next: issue?.detail, steps, fixes,
  };
}

module.exports = { reach, vmReach, vmInternet, nicPath, guestCommand, suggestAddress, wireName };
