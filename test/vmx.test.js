'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const vmware = require('../src/main/vmware');
const vmx = require('../src/main/vmx');

// Shaped like a real Workstation file: CRLF, keys out of order, an implicit-bridged NIC.
const SAMPLE = [
  '.encoding = "windows-1252"',
  'config.version = "8"',
  'displayName = "Win11 - Test"',
  'guestOS = "windows11-64"',
  'ethernet0.addressType = "generated"',
  'ethernet0.virtualDev = "e1000e"',
  'ethernet0.present = "TRUE"',
  'ethernet0.generatedAddress = "00:0c:29:33:d7:20"',
  'ethernet1.addressType = "generated"',
  'ethernet1.virtualDev = "e1000e"',
  'ethernet1.present = "TRUE"',
  'ethernet1.generatedAddress = "00:0c:29:33:d7:2a"',
  'ethernet0.connectionType = "nat"',
  'ethernet2.present = "TRUE"',
  'ethernet2.connectionType = "custom"',
  'ethernet2.vnet = "VMnet2"',
  'ethernet2.displayName = "VMnet2"',
  'ethernet2.generatedAddress = "00:0c:29:33:d7:34"',
  'encryption.keySafe = "vmware:key/list/(opaque)"',
  '',
].join('\r\n');

test('describeVm reads NICs and the networks they plug into', () => {
  const vm = vmx.describeVm(SAMPLE);
  assert.equal(vm.displayName, 'Win11 - Test');
  assert.equal(vm.guestOS, 'windows11-64');
  assert.equal(vm.encrypted, true);
  assert.equal(vm.suspended, false);
  assert.deepEqual(vm.nics.map((n) => [n.index, n.connectionType, n.vmnet]), [[0, 'nat', 8], [1, 'bridged', 0], [2, 'custom', 2]]);
  assert.equal(vm.nics[0].mac, '00:0C:29:33:D7:20');
});

test('a NIC with no connectionType is bridged (VMnet0)', () => {
  assert.deepEqual(vmx.nicNetwork(undefined, undefined), { type: 'bridged', vmnet: 0 });
  assert.deepEqual(vmx.nicNetwork('hostonly'), { type: 'hostonly', vmnet: 1 });
  assert.deepEqual(vmx.nicNetwork('custom', 'VMnet11'), { type: 'custom', vmnet: 11 });
  assert.equal(vmx.nicNetwork('pvn').vmnet, null);
});

test('VM power-on connection changes preserve the adapter and the rest of the file', () => {
  const disabled = vmx.setNicConnected(SAMPLE, 2, false);
  assert.equal(disabled, SAMPLE + 'ethernet2.startConnected = "FALSE"\r\n');
  assert.equal(vmx.describeVm(disabled).nics[2].startConnected, false);
  assert.equal(vmx.setNicConnected(disabled, 2, false), disabled);
  const enabled = vmx.setNicConnected(disabled, 2, true);
  assert.equal(vmx.describeVm(enabled).nics[2].startConnected, true);
  assert.equal(vmx.describeVm(enabled).nics[2].vmnet, 2);
});

test('setNicNetwork moves a NIC and leaves everything else byte-identical', () => {
  const out = vmx.setNicNetwork(SAMPLE, 1, { connectionType: 'custom', vmnet: 2 });
  const vm = vmx.describeVm(out);
  assert.deepEqual(vm.nics.map((n) => [n.index, n.connectionType, n.vmnet]), [[0, 'nat', 8], [1, 'custom', 2], [2, 'custom', 2]]);
  assert.equal(vm.nics[1].mac, '00:0C:29:33:D7:2A', 'the guest must keep seeing the same adapter');
  assert.ok(out.includes('\r\n') && !/[^\r]\n/.test(out), 'line endings preserved');
  const untouched = SAMPLE.split('\r\n').filter((l) => l && !l.startsWith('ethernet1.'));
  for (const line of untouched) assert.ok(out.includes(line), `kept: ${line}`);
});

test('setNicNetwork to NAT drops the stale vnet keys', () => {
  const out = vmx.setNicNetwork(SAMPLE, 2, { connectionType: 'nat' });
  assert.ok(!/ethernet2\.vnet/.test(out));
  assert.ok(!/ethernet2\.displayName/.test(out));
  assert.equal(vmx.describeVm(out).nics[2].vmnet, 8);
});

test('setNicNetwork is idempotent and rejects bad input', () => {
  const once = vmx.setNicNetwork(SAMPLE, 2, { connectionType: 'custom', vmnet: 2 });
  assert.equal(vmx.setNicNetwork(once, 2, { connectionType: 'custom', vmnet: 2 }), once);
  assert.throws(() => vmx.setNicNetwork(SAMPLE, 7, { connectionType: 'nat' }), /not present/);
  assert.throws(() => vmx.setNicNetwork(SAMPLE, 0, { connectionType: 'custom', vmnet: 99 }), /VMnet number/);
  assert.throws(() => vmx.setNicNetwork(SAMPLE, 0, { connectionType: 'nat" \r\nevil = "1' }), /Unsupported/);
});

test('addNic uses the first free slot and copies the device model', () => {
  const { text, index } = vmx.addNic(SAMPLE, { connectionType: 'custom', vmnet: 3 });
  assert.equal(index, 3);
  const nic = vmx.describeVm(text).nics[3];
  assert.equal(nic.vmnet, 3);
  assert.equal(nic.virtualDev, 'e1000e');
  assert.equal(nic.mac, null, 'VMware assigns the MAC on first power-on');
  assert.ok(text.includes('ethernet3.addressType = "generated"'));
});

test('addNic reuses a slot whose NIC was removed, clearing its leftovers', () => {
  const removed = SAMPLE.replace('ethernet1.present = "TRUE"', 'ethernet1.present = "FALSE"');
  const { text, index } = vmx.addNic(removed, { connectionType: 'nat' });
  assert.equal(index, 1);
  assert.ok(!text.includes('00:0c:29:33:d7:2a'), 'old MAC must not be inherited');
  assert.equal(vmx.describeVm(text).nics.find((n) => n.index === 1).connectionType, 'nat');
});

test('VM undo restores exact original bytes, and preserves later changes and distinct backups', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-vmx-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'fixture.vmx');
  const original = SAMPLE + '# caf\xe9\r\n';
  await fs.writeFile(file, original, 'latin1');
  const first = await vmware.editVmx(file, (s) => s + '# first\r\n');
  const second = await vmware.editVmx(file, (s) => s + '# second\r\n');
  assert.notEqual(first.backup, second.backup);
  await assert.rejects(vmware.restoreVmx(file, first), /changed since/);
  await vmware.restoreVmx(file, second);
  await vmware.restoreVmx(file, first);
  assert.equal(await fs.readFile(file, 'latin1'), original);
  const third = await vmware.editVmx(file, (s) => s + '# third\r\n');
  await fs.appendFile(third.backup, '# edited in another program');
  await assert.rejects(vmware.restoreVmx(file, third), /checksum/);
  assert.equal(await fs.readFile(file, 'latin1'), original + '# third\r\n');
  await assert.rejects(vmware.restoreVmx(file, { backup: first.backup }), /older backup/);
});

test('VM edits refuse a multiply linked configuration', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-vmx-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'fixture.vmx');
  await fs.writeFile(file, SAMPLE);
  await fs.link(file, path.join(dir, 'copy.vmx'));
  await assert.rejects(vmware.editVmx(file, () => ''), /unlinked/);
  assert.equal(await fs.readFile(file, 'utf8'), SAMPLE);
});
