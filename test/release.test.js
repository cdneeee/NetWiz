'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { POWERSHELL, scriptPath } = require('../src/main/ps');
const core = require('../src/main/core');
const release = require('../src/main/release');
const { matchesInstaller, signedIndex } = require('../src/main/app-updater');
const { latest } = require('../src/main/guest-updater');

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const trust = release.rsaPublicKey(privateKey);
const version = '0.2.0';
const file = `NetWiz-Setup-${version}.exe`;
const sha512 = crypto.createHash('sha512').update('verified installer fixture').digest('base64');
const index = { kind: release.APP_RELEASE, version, file, size: 26, sha512 };
const feed = { version, files: [{ url: file, size: index.size, sha512 }] };
const signed = release.sign(index, privateKey);

test('Windows verifies the protected installer copy and rejects changed bytes, replay and a helper signature', { skip: process.platform !== 'win32' }, async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-verifier-test-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const bytes = Buffer.from('verified installer fixture');
  const request = {
    config: { trust, version: '0.1.0' }, signed,
    helper: release.sign({ ...index, kind: release.GUEST_RELEASE }, privateKey),
  };
  await fs.writeFile(path.join(directory, file), bytes);
  await fs.writeFile(path.join(directory, 'fixture.json'), JSON.stringify(request));
  const run = promisify(execFile);
  await run(POWERSHELL, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
    path.join(__dirname, 'fixtures', 'installer-verification.ps1'), scriptPath('install-app-update.ps1'), directory], { windowsHide: true });
});

test('app updates bind the version, filename, size and checksum to the pinned release key', () => {
  const verified = release.verify(signed, trust, release.APP_RELEASE);
  assert.ok(matchesInstaller(feed, verified));
  assert.ok(!matchesInstaller({ ...feed, version: '0.3.0' }, verified));
  assert.ok(!matchesInstaller({ ...feed, packages: { x64: { path: 'other.7z' } } }, verified));
  assert.ok(!matchesInstaller({ ...feed, files: [{ ...feed.files[0], sha512: 'modified' }] }, verified));
  assert.ok(!matchesInstaller({ ...feed, files: [{ ...feed.files[0], url: 'other.exe' }] }, verified));
  assert.throws(() => release.verify({ ...signed, payload: Buffer.from(JSON.stringify({ ...index, size: 1 })).toString('base64') },
    trust, release.APP_RELEASE), /signature/);
  assert.throws(() => release.verify(signed, trust, release.GUEST_RELEASE), /metadata/);
  assert.equal(release.newer('0.10.0', '0.2.0'), true);
  assert.equal(release.newer('0.2.0', '0.10.0'), false);
  assert.equal(release.newer('0.2.0', '0.2.0'), false);
  assert.equal(release.newer('0.3.0-beta.1', '0.2.0'), false);
});

test('a private release uses the user token only for GitHub API requests', async () => {
  const requests = [];
  const fakeFetch = async (url, options) => {
    requests.push({ url: String(url), headers: options.headers });
    if (requests.length === 1) return Response.json({ assets: [{ name: release.UPDATE_INDEX, id: 20 }] });
    if (requests.length === 2) return Response.redirect('https://release-assets.githubusercontent.com/test-asset');
    return Response.json(signed);
  };
  const envelope = await signedIndex(fakeFetch, { owner: 'example', repo: 'NetWiz', private: true, trust }, version, 'test-token');
  const verified = release.verify(envelope, trust, release.APP_RELEASE);
  assert.ok(matchesInstaller(feed, verified));
  assert.deepEqual(requests.map(({ url }) => url), [
    'https://api.github.com/repos/example/NetWiz/releases/tags/v0.2.0',
    'https://api.github.com/repos/example/NetWiz/releases/assets/20',
    'https://release-assets.githubusercontent.com/test-asset',
  ]);
  assert.equal(requests[0].headers.Authorization, 'Bearer test-token');
  assert.equal(requests[1].headers.Authorization, 'Bearer test-token');
  assert.equal(requests[2].headers, undefined);
});

test('the helper feed picks its own highest published version, independently of the app', async () => {
  const repo = { owner: 'example', repo: 'NetWiz', version: '7.5.0', trust };
  const files = Object.fromEntries(release.GUEST_FILES.map((name) => [name, 'fixture']));
  const bundle = release.sign({ kind: release.GUEST_RELEASE, version: '0.10.0', files }, privateKey);
  const helper = (tag_name, draft = false) => ({ tag_name, draft, prerelease: true, assets: [{ name: release.GUEST_INDEX, id: 21 }] });
  const fetch = async (url) => {
    if (url.endsWith('page=1')) return Response.json([helper('v7.5.1'), helper('helper-v0.8.0'), helper('helper-v0.50.0', true)],
      { headers: { Link: '<https://api.github.com/>; rel="next"' } });
    if (url.endsWith('page=2')) return Response.json([helper('helper-v0.10.0')]);
    assert.match(url, /helper-v0\.10\.0\/netwiz-guest-update\.json$/);
    return Response.json(bundle);
  };
  assert.deepEqual(await latest(fetch, repo, undefined, '0.1.0'), { version: '0.10.0', envelope: bundle });
  assert.equal(await latest(fetch, repo, undefined, '0.10.0'), null);
});

test('a signed helper asset has to match the helper release tag', async () => {
  const repo = { owner: 'example', repo: 'NetWiz', trust };
  const files = Object.fromEntries(release.GUEST_FILES.map((name) => [name, 'fixture']));
  const bundle = release.sign({ kind: release.GUEST_RELEASE, version: '0.2.0', files }, privateKey);
  const fetch = async (url) => url.endsWith('page=1')
    ? Response.json([{ tag_name: 'helper-v0.3.0', assets: [{ name: release.GUEST_INDEX }] }])
    : Response.json(bundle);
  await assert.rejects(latest(fetch, repo, undefined, '0.1.0'), /tag/);
});

test('either automatic update preference can be disabled and survives restarting NetWiz', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-update-preferences-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const dataFile = path.join(directory, 'netwiz.json');
  await fs.writeFile(dataFile, JSON.stringify({ pins: [] }));
  const first = core.create({ dataFile });
  t.after(() => first.dispose());
  assert.deepEqual(first.updatePreferences(), { app: true, helper: true });
  assert.deepEqual(first.setUpdatePreference({ component: 'app', enabled: false }), { app: false, helper: true });
  const reopened = core.create({ dataFile });
  t.after(() => reopened.dispose());
  assert.deepEqual(reopened.updatePreferences(), { app: false, helper: true });
  assert.deepEqual(reopened.setUpdatePreference({ component: 'helper', enabled: false }), { app: false, helper: false });
  assert.deepEqual(reopened.setUpdatePreference({ component: 'app', enabled: true }), { app: true, helper: false });
  assert.throws(() => reopened.setUpdatePreference({ component: 'app', enabled: 'false' }), /preference/);
});
