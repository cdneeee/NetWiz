'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const setup = require('../src/main/guest-setup');
const helpers = require('../src/main/guest-helpers');
const { POWERSHELL, PsWorker } = require('../src/main/ps');
const { describeVm } = require('../src/main/vmx');

const vm = { vmx: 'E:\\Copied VM\\Workbench.vmx', exists: true, guestOS: 'windows11-64', running: false, vmciCid: 4026 };
const fakePin = 'a'.repeat(64);

function testStorage() {
  const key = crypto.randomBytes(32);
  return {
    async isAsyncEncryptionAvailable() { return true; },
    async encryptStringAsync(value) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const data = Buffer.concat([cipher.update(value), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), data]);
    },
    async decryptStringAsync(value) {
      const cipher = crypto.createDecipheriv('aes-256-gcm', key, value.subarray(0, 12));
      cipher.setAuthTag(value.subarray(12, 28));
      return { result: Buffer.concat([cipher.update(value.subarray(28)), cipher.final()]).toString() };
    },
  };
}

test('the download is a Windows Installer package that contains its guest setup files', { skip: process.platform !== 'win32' }, async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-msi-test-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const enrollment = { id: 'c'.repeat(32), key: 'e'.repeat(64), port: 41264222, format: 'msi' };
  const binary = await setup.buildInstaller(enrollment);
  assert.equal(binary.subarray(0, 8).toString('hex'), 'd0cf11e0a1b11ae1');
  const file = path.join(directory, 'NetWiz Guest Helper.msi');
  await fs.writeFile(file, binary);
  const inspect = [
    "$ErrorActionPreference = 'Stop'",
    '$installer = New-Object -ComObject WindowsInstaller.Installer',
    '$db = $installer.OpenDatabase($env:NETWIZ_TEST_MSI, 0)',
    'foreach ($sql in @(',
    "  'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductName''',",
    "  'SELECT `Cabinet` FROM `Media`',",
    "  'SELECT `Target` FROM `CustomAction` WHERE `Action` = ''InstallGuestHelper'''",
    ')) {',
    '  $view = $db.OpenView($sql)',
    '  $view.Execute()',
    '  $data = $view.Fetch()',
    '  $data.StringData(1)',
    '  $view.Close()',
    '}',
  ].join('\n');
  const { stdout } = await promisify(execFile)(POWERSHELL,
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(inspect, 'utf16le').toString('base64')],
    { windowsHide: true, env: { ...process.env, NETWIZ_TEST_MSI: file } });
  const rows = stdout.trim().split(/\r?\n/);
  assert.deepEqual(rows.slice(0, 2), ['NetWiz Guest Helper', '#guest.cab']);
  assert.match(rows[2], /-File "\[#NetWizInstall\]" -PackageFile "\[#NetWizPackage\]"/);
});

test('the copied installer pairs automatically after both a host restart and a changed VM context ID', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-helper-test-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const storage = testStorage();
  const enrollmentStore = path.join(directory, 'pairings');
  const output = path.join(directory, 'NetWiz Guest Helper.msi');
  let enrollment;
  const builds = t.mock.method(setup, 'buildInstaller', async (pending) => {
    enrollment = pending;
    return Buffer.from('test guest helper package');
  });
  const pairing = { pin: fakePin, secret: 'b'.repeat(64) };
  const client = t.mock.method(PsWorker.prototype, 'call', async (operation, request) => {
    assert.equal(request.cid, 5253);
    assert.equal(request.port, enrollment.port);
    if (operation === 'enroll') {
      assert.equal(request.key, enrollment.key);
      return pairing;
    }
    assert.equal(operation, 'request');
    assert.equal(request.pin, pairing.pin);
    assert.equal(request.message.secret, pairing.secret);
    return request.message.method === 'hello' ? { version: 1 } : { ip: request.message.args.ip };
  });

  const first = helpers.create(enrollmentStore, storage);
  await first.saveInstaller(vm, output);
  assert.equal(await fs.readFile(output, 'utf8'), 'test guest helper package');
  assert.deepEqual(await first.status(vm, true), { installed: false, waiting: true, ready: false });
  await first.saveInstaller(vm, path.join(directory, 'Second copy.msi'));
  assert.deepEqual(builds.mock.calls[0].arguments, builds.mock.calls[1].arguments);
  assert.equal(client.mock.callCount(), 0);

  const active = { ...vm, vmx: vm.vmx.toUpperCase(), running: true, vmciCid: 5253 };
  const restarted = helpers.create(enrollmentStore, storage);
  assert.deepEqual(await restarted.status(active, true), { installed: true, waiting: false, ready: true });
  assert.equal(client.mock.calls.filter(({ arguments: args }) => args[0] === 'enroll').length, 1);
  const stored = await fs.readFile(path.join(enrollmentStore, (await fs.readdir(enrollmentStore))[0]));
  assert.ok(!stored.includes(pairing.secret));
  const saved = JSON.parse((await storage.decryptStringAsync(stored)).result);
  assert.equal(saved.pending, null);

  const paired = helpers.create(enrollmentStore, storage);
  assert.equal((await paired.status(active, true)).ready, true);
  assert.deepEqual(await paired.request(active, 'temporaryIp', { ip: '192.168.5.250' }), { ip: '192.168.5.250' });
  const callsBeforeOptOut = client.mock.callCount();
  let automatic = true;
  const queued = paired.request(active, 'installUpdate', {}, 8000, () => automatic);
  automatic = false;
  assert.equal(await queued, undefined);
  assert.equal(client.mock.callCount(), callsBeforeOptOut);
  assert.equal(client.mock.calls.filter(({ arguments: args }) => args[0] === 'enroll').length, 1);
  assert.deepEqual(await paired.status({ ...active, vmx: 'E:\\Another copy\\Workbench.vmx' }, true),
    { installed: false, waiting: false, ready: false });
});

test('a second installer keeps the paired helper ready until the replacement actually answers', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-helper-replacement-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const store = path.join(dir, 'pairings');
  const storage = testStorage();
  let downloaded, runningHelper;
  t.mock.method(setup, 'buildInstaller', async (ticket) => {
    downloaded = ticket;
    return Buffer.from('fixture');
  });
  const worker = t.mock.method(PsWorker.prototype, 'call', async (method, args) => {
    if (!runningHelper || args.port !== runningHelper.port) throw new Error('Helper offline');
    if (method === 'enroll') {
      assert.equal(args.key, runningHelper.key);
      return { pin: fakePin, secret: 'c'.repeat(64) };
    }
    assert.equal(args.message.method, 'hello');
    return { version: 1 };
  });
  const active = { ...vm, running: true };
  const first = helpers.create(store, storage);
  const file = path.join(dir, 'helper.msi');
  await first.saveInstaller(active, file);
  runningHelper = downloaded;
  assert.equal((await first.status(active, true)).ready, true);
  await first.saveInstaller(active, file);
  const restarted = helpers.create(store, storage);
  worker.mock.resetCalls();
  assert.deepEqual(await restarted.status(active, true), { installed: true, waiting: false, ready: true });
  assert.deepEqual(worker.mock.calls.map((call) => call.arguments[0]), ['request']);
  assert.deepEqual(await restarted.status(vm, true), { installed: true, waiting: false, ready: false });
  runningHelper = null;
  assert.deepEqual(await restarted.status(active, true), { installed: true, waiting: false, ready: false });
  runningHelper = downloaded;
  // A new host process also clears the in-memory retry delay for the earlier offline attempt.
  const next = helpers.create(store, storage);
  assert.deepEqual(await next.status(active, true), { installed: true, waiting: false, ready: true });
  assert.equal(worker.mock.calls.at(-1).arguments[1].port, downloaded.port);
});

test('a failed save rolls back the pending enrollment', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-helper-failed-save-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  t.mock.method(setup, 'buildInstaller', async () => Buffer.from('test package'));
  const first = helpers.create(path.join(directory, 'pairings'), testStorage());
  await assert.rejects(first.saveInstaller(vm, path.join(directory, 'missing', 'helper.msi')), { code: 'ENOENT' });
  assert.deepEqual(await first.status(vm), { installed: false, waiting: false, ready: false });
});

test('background heartbeats expire, recover, and stay with the running VM that replied', async (t) => {
  let now = 100000;
  t.mock.method(performance, 'now', () => now);
  const store = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-heartbeat-'));
  t.after(() => fs.rm(store, { recursive: true, force: true }));
  const storage = testStorage();
  const key = crypto.createHash('sha256').update(path.win32.normalize(vm.vmx).toLowerCase()).digest('hex');
  // This host already trusts the helper. There is no installer or download record.
  const pairing = { pin: fakePin, port: 123456, secret: 'd'.repeat(64) };
  await fs.writeFile(path.join(store, key), await storage.encryptStringAsync(JSON.stringify(pairing)));
  const host = helpers.create(store, storage);
  t.after(() => host.stopUnused([]));
  let reply = Promise.withResolvers();
  const worker = t.mock.method(PsWorker.prototype, 'call', async (method, args) => {
    assert.equal(method, 'request');
    assert.equal(args.message.method, 'hello');
    assert.equal(args.pin, pairing.pin);
    assert.equal(args.message.secret, pairing.secret);
    return reply.promise;
  });
  const active = { ...vm, running: true };
  const ready = async (guest = active) => (await host.status(guest)).ready;
  const first = host.heartbeat(active);
  assert.equal(host.heartbeat(active), first);
  assert.equal(await ready(), false);
  reply.resolve({ version: 1 });
  await first;
  assert.equal(await ready(), true);
  now += 4999;
  await host.heartbeat(active);
  assert.equal(worker.mock.callCount(), 1);
  now += 1;
  reply = Promise.withResolvers();
  reply.resolve({ version: 99 });
  await host.heartbeat(active);
  assert.equal(worker.mock.callCount(), 2);
  assert.equal(await ready(), true);
  now += 5000;
  reply = Promise.withResolvers();
  const slow = host.heartbeat(active);
  now += 5000;
  assert.equal(await ready(), false);
  reply.resolve({ version: 1 });
  await slow;
  assert.equal(await ready(), true);

  const resumed = { ...active, vmciCid: 5253 };
  assert.equal(await ready(resumed), false);
  now += 5000;
  reply = Promise.withResolvers();
  const old = host.heartbeat(active);
  await new Promise((resolve) => setImmediate(resolve));
  host.stopUnused([resumed]);
  reply.resolve({ version: 1 });
  await old;
  assert.equal(await ready(resumed), false);
  await host.heartbeat(resumed);
  assert.equal(await ready(resumed), true);
  host.stopUnused([]);
  assert.equal(await ready(resumed), false);
});

test('the current VMware socket context comes from each VM configuration', () => {
  assert.equal(describeVm('vmci0.present = "TRUE"\nvmci0.id = "31264934"').vmciCid, 31264934);
  assert.equal(describeVm('vmci0.id = "-23914"').vmciCid, -23914 >>> 0);
  assert.equal(describeVm('vmci0.present = "FALSE"\nvmci0.id = "31264934"').vmciCid, null);
  assert.equal(describeVm('vmci0.id = "-1"').vmciCid, null);
});
