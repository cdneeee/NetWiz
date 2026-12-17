'use strict';

const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { isDeviceMac, normMac } = require('./net-util');
const { supported } = require('./guest-helpers');

function dedicated(vm, state) {
  if (vm.nics.length >= 10) return { message: 'This VM has reached VMware’s limit of ten network adapters.' };
  const networks = (state.segments || []).filter((segment) => segment.kind === 'nat' && segment.up);
  const vmnet = (networks.find((segment) => segment.vmnets.includes(8)) || networks[0])?.vmnets[0];
  if (!Number.isInteger(vmnet)) return { workstation: true,
    message: 'Open VMware Workstation’s Virtual Network Editor and enable a NAT network for this host.' };
  const network = vmnet === 8 ? 'NAT' : `Custom (VMnet${vmnet})`;
  if (!vm.editable || vm.encrypted) return { workstation: true,
    message: `To add a dedicated internet adapter in VMware Workstation, choose VM → Settings → Add → Network Adapter → ${network}. Enable Connect at power on.` };
  return { label: 'Add dedicated NAT adapter', action: { type: 'addNic', vmx: vm.vmx, vmnet, connectionType: vmnet === 8 ? 'nat' : 'custom' },
    message: `Add a dedicated adapter on VMnet${vmnet} that shares this PC’s internet.` };
}

async function inspect(vm, state, helpers, hostCheck) {
  if (!vm.exists) throw new Error('The selected VM is unavailable.');
  const nat = vm.nics.filter((nic) => nic.via === 'nat' || (nic.via === 'dead' && nic.connectionType === 'nat'));
  if (!nat.length) return dedicated(vm, state);
  const active = nat.filter((nic) => nic.state === 'ok');
  if (!active.length) {
    const nic = nat.find((n) => n.runtimeConnected === false || !n.startConnected);
    if (!nic) return { workstation: true, message: 'The VMware NAT network is down. Check VMnet8 in the Virtual Network Editor.' };
    if (vm.encrypted || (!vm.running && !vm.editable)) return { workstation: true,
      message: `In VMware Settings, select adapter ${nic.index + 1} and enable Connected or Connect at power on.` };
    return { message: `NAT adapter ${nic.index + 1} is disconnected.`, label: 'Connect NAT adapter',
      action: { type: 'setNicConnected', vmx: vm.vmx, nic: nic.index, connected: true, live: vm.running } };
  }
  if (!vm.running) return { workstation: true, message: 'Start the VM to check its internet connection.' };
  const upstream = await hostCheck();
  if (upstream.level === 'fail') return { message: `This PC cannot supply internet over NAT. ${upstream.title}. ${upstream.next || ''}`.trim() };
  const services = state.vmware.services;
  if (services.some((s) => ['VMware NAT Service', 'VMnetDHCP'].includes(s.name) && s.status === 'Stopped')) {
    return { message: 'Restarting VMware NAT and DHCP briefly interrupts NAT for running VMs.',
      label: 'Restart VMware network services', action: { type: 'restartVmwareNet' } };
  }
  if (!supported(vm)) return { message: 'Check the default route and DNS inside this guest. Use the manual internet test below.' };
  if (!(await helpers.status(vm)).installed) return { setup: true, message: 'Install the Windows guest helper to diagnose and repair this VM’s NAT connection.' };

  const args = { macs: vm.nics.map((n) => n.mac), targets: active.map((n) => n.mac).filter(isDeviceMac) };
  if (!args.targets.length) return { message: 'VMware has not reported a MAC address for the NAT adapter yet.' };
  let report;
  try { report = await helpers.request(vm, 'inspectNat', args, 15000); }
  catch (err) {
    if (/unknown netwiz guest request/i.test(err.message)) return { setup: true,
      message: 'Download the updated guest helper, copy it into this VM and run it. Then select Test VM Internet to check the driver.' };
    throw err;
  }
  if (!Array.isArray(report?.plans)) throw new Error('The helper returned an incomplete adapter report.');
  const rows = report.plans.filter((p) => active.some((n) => isDeviceMac(n.mac) && normMac(n.mac) === normMac(p?.mac)));
  // Prefer repairing an existing DHCP configuration over changing a driver.
  const row = ['addressed', 'renewLease', 'restoreDriver', 'driver', 'missing', 'configured']
    .map((kind) => rows.find((p) => p.kind === kind)).find(Boolean);
  if (!row) throw new Error('The guest could not identify the selected NAT adapter.');
  const nic = active.find((n) => normMac(n.mac) === normMac(row.mac));
  const name = `NAT adapter ${nic.index + 1}`;
  const failure = `Windows reports Code ${row.code} on ${name} with ${row.name} (${row.service || 'unknown driver'}).`;
  if (row.kind === 'renewLease') return { message: `${name} uses DHCP and is missing an IPv4 address or default gateway.`,
    label: 'Renew NAT lease', guest: { ...args, expected: row } };
  if (row.kind === 'restoreDriver') return {
    message: `${failure} Replace this adapter’s driver with ${row.replacement} (${row.provider}, ${row.version}), already in use on matching hardware in this VM. This changes any real-time assignment on this adapter.`,
    label: `Replace driver on adapter ${nic.index + 1}`, guest: { ...args, expected: row },
    alternative: dedicated(vm, state),
  };
  if (row.kind === 'driver' || row.kind === 'missing') return {
    message: row.kind === 'driver' ? failure : `Windows could not match ${name} to a present Ethernet controller.`, alternative: dedicated(vm, state),
  };
  return { message: upstream.level === 'warn' ? `${upstream.title}. ${upstream.next || ''}`.trim()
    : `${name} has no identified driver or DHCP repair. Check the guest’s route, DNS and proxy settings.` };
}

function workflow({ current, helpers, apply, verify, hostCheck }) {
  const working = new Set();
  const offers = new Map();
  async function read(vmx) {
    const { vm, state } = await current(vmx);
    const plan = await inspect(vm, state, helpers, hostCheck);
    const identity = [vm.vmciCid, vm.nics.map((n) => [n.index, n.mac, n.connectionType, n.vmnet]), plan.action, plan.guest];
    return { vm, plan, identity };
  }
  return {
    async plan({ vmx }) {
      const { plan, identity } = await read(vmx);
      const { guest, action, ...display } = plan;
      const token = guest || action ? randomUUID() : null;
      for (const [key, offer] of offers) if (offer.expires <= Date.now()) offers.delete(key);
      if (token) offers.set(vmx, { token, identity: structuredClone(identity), expires: Date.now() + 120000 });
      else offers.delete(vmx);
      return { ...display, token };
    },
    async repair({ vmx, token }) {
      if (working.has(vmx)) throw new Error('A VM internet repair is already running.');
      working.add(vmx);
      try {
        const offer = offers.get(vmx);
        if (!offer || offer.token !== token || offer.expires <= Date.now()) throw new Error('The repair offer changed or expired. Check again.');
        offers.delete(vmx);
        const next = await read(vmx);
        if (!isDeepStrictEqual(next.identity, offer.identity)) throw new Error('The network configuration changed. Check again before applying a repair.');
        let result;
        if (next.plan.guest) {
          result = await helpers.request(next.vm, 'repairNat', next.plan.guest, 90000);
        } else {
          const applied = await apply(next.plan.action);
          if (!applied.ok) throw new Error(applied.cancelled ? 'Repair cancelled.' : applied.error);
          result = { message: applied.change?.summary || applied.note || 'VMware network settings updated.' };
        }
        if (!next.vm.running || result.reboot) return result;
        try { return { ...result, state: await verify(next.vm) }; }
        catch (err) { return { ...result, message: `Repair applied. Guest verification: ${err.message}` }; }
      } finally { working.delete(vmx); }
    },
  };
}

module.exports = { workflow };
