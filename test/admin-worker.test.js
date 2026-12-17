'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const { execFile, spawn } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const readline = require('node:readline');
const { AdminWorker, runElevated, POWERSHELL, scriptPath } = require('../src/main/ps');

const pipePath = (name) => `\\\\.\\pipe\\${name}`;
// A cold Windows runner may need more than 10 seconds to start PowerShell and compile the interop code.
const windows = { skip: process.platform !== 'win32', timeout: 30000 };

test('the IPv4 helper configures addresses, rolls back duplicates, and removes temporary aliases with empty stores', windows, async () => {
  const { stdout } = await promisify(execFile)(POWERSHELL, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
    path.join(__dirname, 'fixtures', 'ipv4-settings.ps1'), '-Helper', scriptPath('elevated.ps1')], { windowsHide: true });
  assert.match(stdout, /IPv4 configuration checks passed/);
  assert.match(stdout, /Connection policy checks passed/);
});

test('legacy admin calls still dispatch through the admin helper', async (t) => {
  const call = t.mock.method(AdminWorker.prototype, 'call', async () => ({ ok: true }));
  const stop = t.mock.method(AdminWorker.prototype, 'stop');
  const options = { alreadyElevated: false };
  assert.deepEqual(await runElevated('selfTest', {}, options), { ok: true });
  assert.deepEqual(call.mock.calls[0].arguments, ['selfTest', {}, options]);
  assert.equal(stop.mock.callCount(), 1);
});

test('an admin session reuses one launch for concurrent requests and can reopen after closing', windows, async (t) => {
  let launches = 0;
  const sockets = [];
  const worker = new AdminWorker({ timeoutMs: 3000, launch(name, token) {
    launches += 1;
    const child = new EventEmitter();
    if (launches === 1) {
      setImmediate(() => child.emit('exit', 1223));
      return child;
    }
    const socket = net.connect(pipePath(name), () => socket.write(JSON.stringify({ token, elevated: true }) + '\n'));
    sockets.push(socket);
    readline.createInterface({ input: socket }).on('line', (line) => {
      const request = JSON.parse(line);
      socket.write(JSON.stringify({ id: request.id, result: { ok: true, op: request.op } }) + '\n');
    });
    return child;
  } });
  t.after(() => { worker.stop(); sockets.forEach((socket) => socket.destroy()); });
  assert.equal((await worker.call('selfTest')).cancelled, true);
  const results = await Promise.all([worker.call('selfTest'), worker.call('secondTest')]);
  assert.deepEqual(results, [{ ok: true, op: 'selfTest' }, { ok: true, op: 'secondTest' }]);
  assert.equal(launches, 2);
  assert.equal(worker.active, true);
  worker.stop();
  assert.equal(worker.active, false);
  assert.equal((await worker.call('selfTest')).ok, true);
  assert.equal(launches, 3);
});

test('PowerShell session authenticates its parent, handles multiple requests and exits on disconnect', windows, async (t) => {
  const name = 'netwiz-' + crypto.randomBytes(12).toString('hex');
  const token = crypto.randomBytes(32).toString('hex');
  const server = net.createServer();
  t.after(() => server.close());
  server.listen(pipePath(name));
  await once(server, 'listening');
  const startHelper = (parentId) => spawn(POWERSHELL,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath('elevated.ps1'),
      '-Pipe', name, '-ParentId', String(parentId), '-Token', token], { windowsHide: true, stdio: 'ignore' });
  const wrongConnection = once(server, 'connection');
  const wrongParent = startHelper(0);
  t.after(() => wrongParent.kill());
  const wrongExit = once(wrongParent, 'exit');
  const [wrongSocket] = await Promise.race([wrongConnection, wrongExit.then(([code]) => { throw new Error(`PowerShell exited early (${code})`); })]);
  t.after(() => wrongSocket.destroy());
  let unsolicitedBytes = 0;
  wrongSocket.on('data', (bytes) => { unsolicitedBytes += bytes.length; });
  await once(wrongSocket, 'close');
  assert.notEqual((await wrongExit)[0], 0);
  assert.equal(unsolicitedBytes, 0);

  const connection = once(server, 'connection');
  const child = startHelper(process.pid);
  t.after(() => child.kill());
  const exit = once(child, 'exit');
  const [socket] = await Promise.race([connection, exit.then(([code]) => { throw new Error(`PowerShell exited early (${code})`); })]);
  t.after(() => socket.destroy());
  const lines = readline.createInterface({ input: socket })[Symbol.asyncIterator]();
  const response = async () => JSON.parse((await lines.next()).value);
  const hello = await response();
  assert.equal(hello.token, token);
  assert.equal(typeof hello.elevated, 'boolean');
  async function request(id, op) {
    socket.write(JSON.stringify({ id, op, args: {} }) + '\n');
    const reply = await response();
    assert.equal(reply.id, id);
    return reply.result;
  }
  assert.equal((await request(1, 'selfTest')).elevated, hello.elevated);
  assert.equal((await request(2, 'unknown')).ok, false);
  assert.equal((await request(3, 'selfTest')).ok, true);
  socket.end();
  assert.equal((await exit)[0], 0);
});
