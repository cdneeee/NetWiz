'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { promisify } = require('node:util');
const { execFile } = require('node:child_process');
const { POWERSHELL } = require('../src/main/ps');
const { workflow } = require('../src/main/vm-internet-connection');
const { guestPayload } = require('../src/main/guest-payload');

function fixture() {
  const vm = { vmx: 'fixture.vmx', exists: true, running: true, encrypted: true, vmciCid: 17,
    nics: [{ index: 0, mac: '00:0C:29:00:00:20', via: 'nat', state: 'ok' },
      { index: 1, mac: '00:0C:29:00:00:2A', via: 'bridged', state: 'ok' }] };
  const row = { mac: '000C29000020', kind: 'restoreDriver', service: 'TCI8254X', code: 10, name: 'TwinCAT',
    instance: 'PCI\\fixture', provider: 'Intel', replacement: 'Intel Ethernet', version: '1.2.3.4', inf: 'netdriver.inf' };
  const calls = [];
  const helpers = { status: async () => ({ installed: true }), request: async (guest, method, args) => {
    calls.push({ guest, method, args });
    return method === 'inspectNat' ? { plans: [row] } : { reboot: false };
  } };
  const state = { vmware: { services: [] }, segments: [{ kind: 'nat', up: true, vmnets: [8] }] };
  const api = workflow({ current: async () => ({ vm, state }), helpers,
    verify: async () => ({ verified: true }),
    hostCheck: async () => ({ level: 'ok' }),
    apply: async (action) => { calls.push(action); return { ok: true }; } });
  return { api, vm, row, calls, helpers, state };
}

test('connect diagnoses the failed NAT controller, then applies only its reviewed repair', async () => {
  const { api, vm, calls, row } = fixture();
  const plan = await api.plan(vm);
  assert.match(plan.message, /Code 10.*TCI8254X/);
  assert.equal(plan.alternative.workstation, true);
  assert.deepEqual(calls.map((c) => c.method), ['inspectNat']);
  assert.deepEqual(calls[0].args.targets, [vm.nics[0].mac]);
  assert.deepEqual(await api.repair({ vmx: vm.vmx, token: plan.token }), { reboot: false, state: { verified: true } });
  assert.deepEqual(calls[2].args.expected, row);
  await assert.rejects(api.repair({ vmx: vm.vmx, token: plan.token }), /expired/);
  const second = await api.plan(vm);
  row.inf = 'different.inf';
  await assert.rejects(api.repair({ vmx: vm.vmx, token: second.token }), /changed/);
  assert.equal(calls.filter((c) => c.method === 'repairNat').length, 1);
});

test('a bridge-only VM keeps its existing adapters when a dedicated NAT adapter is added', async () => {
  const { api, vm, calls } = fixture();
  vm.nics.shift();
  assert.equal((await api.plan(vm)).workstation, true);
  Object.assign(vm, { editable: true, running: false, encrypted: false });
  const plan = await api.plan(vm);
  await api.repair({ vmx: vm.vmx, token: plan.token });
  assert.deepEqual(calls, [{ type: 'addNic', vmx: vm.vmx, vmnet: 8, connectionType: 'nat' }]);
  vm.nics.push({ index: 2, via: 'nat', state: 'ok' });
  await assert.rejects(api.repair({ vmx: vm.vmx, token: plan.token }), /changed/);
});

test('an older helper offers an update before attempting a driver repair', async () => {
  const { api, vm, helpers } = fixture();
  helpers.request = async () => { throw new Error('Unknown NetWiz guest request.'); };
  const plan = await api.plan(vm);
  assert.equal(plan.setup, true);
  assert.equal(plan.token, null);
});

test('a custom NAT network can be added while a repurposed VMware network stays bridged', async () => {
  const { api, vm, state, calls } = fixture();
  Object.assign(vm, { editable: true, running: false, encrypted: false });
  Object.assign(vm.nics[0], { via: 'bridged', connectionType: 'nat' });
  state.segments[0].vmnets = [4];
  const plan = await api.plan(vm);
  assert.match(plan.message, /VMnet4/);
  await api.repair({ vmx: vm.vmx, token: plan.token });
  assert.deepEqual(calls, [{ type: 'addNic', vmx: vm.vmx, vmnet: 4, connectionType: 'custom' }]);
  state.segments = [];
  assert.equal((await api.plan(vm)).token, null);
});

test('the Windows helper distinguishes a Code 10 NAT controller, ambiguous hardware and a missing DHCP gateway',
  { skip: process.platform !== 'win32' }, async () => {
    await promisify(execFile)(POWERSHELL, ['-NoProfile', '-NonInteractive', '-File',
      path.join(__dirname, 'fixtures/guest-nat.ps1'), path.resolve(__dirname, '../src/main/guest-nat.ps1')], { windowsHide: true });
    const files = await guestPayload();
    assert.match(files['GuestSocket.cs'], /class GuestNetworkDriver/);
    assert.doesNotMatch(files['guest-helper.ps1'], /Join-Path \$PSScriptRoot 'guest-nat.ps1'/);
    assert.match(files['guest-helper.ps1'], /function Repair-NatAdapter/);
});
