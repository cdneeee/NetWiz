'use strict';

const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

test('the Windows UI follows live device addresses, failed retries and update availability', { skip: process.platform !== 'win32' }, async (t) => {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-ui-'));
  t.after(() => fs.rm(profile, { recursive: true, force: true, maxRetries: 3 }));
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  await promisify(execFile)(require('electron'), [path.join(__dirname, 'fixtures', 'renderer.js'), profile],
    { env, windowsHide: true, timeout: 30000 });
});
