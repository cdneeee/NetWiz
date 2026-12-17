'use strict';

// Exercise the shipped archive without launching discovery or installing the MSI.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { app } = require('electron');

const root = path.resolve(__dirname, '..', '..');
const dist = path.resolve(root, process.env.NETWIZ_DIST_DIR || 'dist');
const resources = path.join(dist, 'win-unpacked', 'resources');
const archive = path.join(resources, 'app.asar');
const profile = path.join(dist, 'test-profile');
fs.mkdirSync(profile, { recursive: true });
app.setPath('userData', profile);
app.disableHardwareAcceleration();

app.whenReady().then(async () => {
  const version = require(path.join(root, 'package.json')).version;
  assert.equal(require(path.join(archive, 'package.json')).version, version);
  const release = require(path.join(archive, 'src/main/release.js'));
  const config = release.load(resources, version);
  assert.equal(config.owner + '/' + config.repo, process.env.NETWIZ_UPDATE_REPOSITORY);
  assert.equal(config.private, process.env.NETWIZ_UPDATE_PRIVATE === '1');
  assert.deepEqual(config.trust, release.rsaPublicKey(fs.readFileSync(path.join(root, 'release-signing-public.pem'))));
  const setup = require(path.join(archive, 'src/main/guest-setup.js'));
  const binary = await setup.buildInstaller({ id: 'c'.repeat(32), key: 'e'.repeat(64), port: 41264222, format: 'msi' }, config);
  assert.equal(binary.subarray(0, 8).toString('hex'), 'd0cf11e0a1b11ae1');
  console.log('Packaged update configuration and guest MSI verified.');
  app.exit(0);
}).catch((err) => {
  console.error(err);
  app.exit(1);
});
