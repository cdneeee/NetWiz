'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { gzipSync } = require('node:zlib');
const { publisherSigning } = require('../scripts/publisher-signing');
const { verifyRelease } = require('../scripts/verify-release');
const { version } = require('../package.json');
const { version: guestVersion } = require('../src/main/guest-version.json');
const { guestPayload } = require('../src/main/guest-payload');
const release = require('../src/main/release');

test('a configured Windows signer must sign or fail the build', () => {
  assert.deepEqual(publisherSigning({}), {});
  const thumbprint = 'ab'.repeat(20);
  const local = publisherSigning({ NETWIZ_WINDOWS_CERT_SHA1: thumbprint });
  assert.equal(local.forceCodeSigning, true);
  assert.equal(local.win.signtoolOptions.certificateSha1, thumbprint);
  assert.throws(() => publisherSigning({ NETWIZ_WINDOWS_CERT_SHA1: 'bad' }), /thumbprint/);
  assert.throws(() => publisherSigning({ NETWIZ_WINDOWS_SIGNING: 'unknown' }), /Unsupported/);
  const settings = { NETWIZ_WINDOWS_SIGNING: 'azure', NETWIZ_SIGNING_ACCOUNT: 'example',
    NETWIZ_SIGNING_PROFILE: 'public', NETWIZ_SIGNING_PUBLISHER: 'Example' };
  assert.throws(() => publisherSigning(settings), /endpoint/);
  const cloud = publisherSigning({ ...settings, NETWIZ_SIGNING_ENDPOINT: 'https://eus.codesigning.azure.net/' });
  assert.equal(cloud.forceCodeSigning, true);
  assert.equal(cloud.win.azureSignOptions.certificateProfileName, 'public');
});

test('release checks bind signed desktop and guest assets to the files being published', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-assets-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const write = (name, bytes) => fs.writeFile(path.join(directory, name), bytes);
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const trust = release.rsaPublicKey(privateKey);
  const verify = (tag) => verifyRelease(tag, directory, trust);
  const sign = (data) => JSON.stringify(release.sign(data, privateKey));
  const files = await guestPayload();
  const guest = { kind: release.GUEST_RELEASE, version: guestVersion, files };
  await write(release.GUEST_INDEX, sign(guest));
  await verify(release.GUEST_TAG + guestVersion);
  files['guest-helper.ps1'] += '# changed';
  await write(release.GUEST_INDEX, sign(guest));
  await assert.rejects(verify(release.GUEST_TAG + guestVersion), /differs from source/);

  const bytes = Buffer.from('test installer');
  const file = 'NetWiz-Setup-' + version + '.exe';
  const size = bytes.length;
  const sha512 = crypto.createHash('sha512').update(bytes).digest('base64');
  await write(file, bytes);
  await write(file + '.blockmap', gzipSync(JSON.stringify({ files: [{ sizes: [size], offset: 0, checksums: ['fixture'] }] })));
  await write(release.UPDATE_INDEX, sign({ kind: release.APP_RELEASE, version, file, size, sha512 }));
  const feed = ['version: ' + version, 'files:', '  - url: ' + file, '    sha512: ' + sha512, '    size: ' + size,
    'path: ' + file, 'sha512: ' + sha512, "releaseDate: '2026-01-01T00:00:00.000Z'"].join('\n');
  await write('latest.yml', feed);
  assert.equal(await verify('v' + version), crypto.createHash('sha256').update(bytes).digest('hex'));
  await write('latest.yml', feed.replace(file, 'unexpected.exe'));
  await assert.rejects(verify('v' + version), /latest.yml/);
  await write('latest.yml', feed);
  await write(file, 'wrong');
  await assert.rejects(verify('v' + version));
});
