'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { windowsTest } = require('./guest-internet');
const { GUEST_FILES } = require('./release');

// Installed launchers accept a fixed set of signed file names. Use the same
// payload for a fresh MSI and for updates delivered to those launchers.
async function guestPayload() {
  const read = (name) => fs.readFile(path.join(__dirname, name), 'utf8');
  const files = Object.fromEntries(await Promise.all(GUEST_FILES.map(async (name) => [
    name, name === 'guest-internet.ps1' ? ['param([string]$token)', ...windowsTest()].join('\n') : await read(name),
  ])));
  const [nat, driver] = await Promise.all([read('guest-nat.ps1'), read('GuestNetworkDriver.cs')]);
  const include = ". (Join-Path $PSScriptRoot 'guest-nat.ps1')";
  if (!files['guest-helper.ps1'].includes(include)) throw new Error('Missing guest network repair entry point.');
  files['guest-helper.ps1'] = files['guest-helper.ps1'].replace(include, () => nat);
  files['GuestSocket.cs'] += '\n' + driver;
  return files;
}

module.exports = { guestPayload };
