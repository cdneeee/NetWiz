'use strict';

const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { guestPayload } = require('./guest-payload');
const { POWERSHELL } = require('./ps');
const { version } = require('./guest-version.json');

const HELPER_FOLDER = 'NetWiz Guest Helper';
const exec = promisify(execFile);

async function buildInstaller(enrollment, release) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-installer-'));
  try {
    const files = await guestPayload();
    for (const name of ['start-guest-helper.ps1', 'guest-update.ps1']) files[name] = await fs.readFile(path.join(__dirname, name), 'utf8');
    // electron-builder places the license beside app.asar in resources.
    const root = path.resolve(__dirname, '..', '..');
    const license = path.basename(root) === 'app.asar' ? path.join(path.dirname(root), 'LICENSE.txt') : path.join(root, 'LICENSE');
    files['LICENSE.txt'] = await fs.readFile(license, 'utf8');

    // Copy the scripts out of Electron's archive for Windows Installer.
    await Promise.all([
      ...['build-guest-installer.ps1', 'install-guest-helper.ps1'].map(async (name) =>
        fs.writeFile(path.join(directory, name), await fs.readFile(path.join(__dirname, name)))),
      fs.writeFile(path.join(directory, 'package.json'), JSON.stringify({ ...enrollment, release: version, updateKey: release?.trust, files })),
    ]);
    const componentId = crypto.createHash('sha256').update('NetWiz component:' + enrollment.id).digest('hex').slice(0, 32);
    await exec(POWERSHELL, [
      '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned',
      '-File', path.join(directory, 'build-guest-installer.ps1'), '-Id', enrollment.id, '-ComponentId', componentId,
    ], { cwd: directory, windowsHide: true, timeout: 30000 });
    return await fs.readFile(path.join(directory, 'NetWiz Guest Helper.msi'));
  } catch (err) {
    throw new Error('NetWiz could not build the guest helper installer.', { cause: err });
  } finally {
    await fs.rm(directory, { recursive: true, force: true }).catch(() => {});
  }
}

module.exports = { buildInstaller, HELPER_FOLDER };
