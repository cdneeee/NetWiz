'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const link = require('../src/main/guest-link');

test('the guest link authenticates both ends and returns operation results', async (t) => {
  const received = [];
  const share = await link.listen('127.0.0.1', (method, args) => {
    received.push([method, args]);
    if (method === 'hello') return { macs: ['02:11:22:33:44:55'] };
    throw new Error('Unknown guest request.');
  });
  t.after(() => share.close());
  const peer = link.decode(share.code);
  await assert.rejects(link.request({ ...peer, psk: Buffer.alloc(32) }, 'hello'));
  assert.deepEqual(received, []);
  assert.deepEqual(await link.request(peer, 'hello'), { macs: ['02:11:22:33:44:55'] });
  await assert.rejects(link.request(peer, 'unknown', { test: true }), /Unknown guest request/);
  assert.deepEqual(received, [['hello', undefined], ['unknown', { test: true }]]);
  assert.throws(() => link.decode('netwiz1-bad-code'), /current pairing code/);
});

test('the guest link negotiates in the Electron runtime', { skip: process.platform !== 'win32' }, async () => {
  const program = `
    const assert = require('node:assert/strict');
    const link = require(process.argv[1]);
    (async () => {
      const share = await link.listen('127.0.0.1', () => 'paired');
      try { assert.equal(await link.request(link.decode(share.code), 'hello'), 'paired'); }
      finally { share.close(); }
    })().catch(error => { console.error(error); process.exitCode = 1; });
  `;
  await promisify(execFile)(require('electron'), ['-e', program, require.resolve('../src/main/guest-link')], {
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' }, windowsHide: true, timeout: 10000,
  });
});
