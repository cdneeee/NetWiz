'use strict';

// Run on the signing runner or against downloaded release files without npm install.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const zlib = require('node:zlib');
const release = require('../src/main/release');
const { guestPayload } = require('../src/main/guest-payload');
const { version } = require('../package.json');
const { version: guestVersion } = require('../src/main/guest-version.json');

async function verifyRelease(tag, directory, trust) {
  const read = (name) => fs.readFile(path.join(directory, name));
  const verify = async (name, kind) => release.verify(JSON.parse(await read(name)), trust, kind);
  if (tag === release.GUEST_TAG + guestVersion) {
    const data = await verify(release.GUEST_INDEX, release.GUEST_RELEASE);
    assert.equal(data.version, guestVersion);
    const source = await guestPayload();
    assert.deepEqual(Object.keys(data.files).sort(), Object.keys(source).sort());
    for (const [name, contents] of Object.entries(source)) {
      assert.equal(data.files[name].replaceAll('\r\n', '\n'), contents.replaceAll('\r\n', '\n'), name + ' differs from source');
    }
    return;
  }

  assert.equal(tag, 'v' + version, 'Tag must match the checked-out desktop or guest version');
  const signed = await verify(release.UPDATE_INDEX, release.APP_RELEASE);
  const file = 'NetWiz-Setup-' + version + '.exe';
  const bytes = await read(file);
  const sha512 = crypto.createHash('sha512').update(bytes).digest('base64');
  assert.deepEqual(signed, { kind: release.APP_RELEASE, version, file, size: bytes.length, sha512 });
  const feed = (await read('latest.yml')).toString().trim().split(/\r?\n/);
  // electron-builder emits a single NSIS installer and a legacy path for the same file.
  assert.deepEqual(feed.slice(0, 7), [
    'version: ' + version, 'files:', '  - url: ' + file, '    sha512: ' + sha512,
    '    size: ' + bytes.length, 'path: ' + file, 'sha512: ' + sha512,
  ], 'latest.yml does not describe the signed installer');
  assert.equal(feed.length, 8);
  assert.match(feed[7], /^releaseDate: ['"]?[\dT:.Z-]+['"]?$/);
  const map = JSON.parse(zlib.gunzipSync(await read(file + '.blockmap'), { maxOutputLength: 8 * 1024 * 1024 }));
  assert.equal(map.files.length, 1);
  const [entry] = map.files;
  assert.equal(entry.offset, 0);
  assert.equal(entry.sizes.length, entry.checksums.length);
  assert.equal(entry.sizes.reduce((a, b) => a + b, 0), bytes.length, 'Invalid block map size');
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

async function main() {
  const key = await fs.readFile(path.join(__dirname, '..', 'release-signing-public.pem'));
  const [tag, directory = 'dist'] = process.argv.slice(2);
  const hash = await verifyRelease(tag, directory, release.rsaPublicKey(key));
  console.log('Verified', tag, hash ? 'installer SHA-256 ' + hash : 'guest payload');
}

if (require.main === module) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
module.exports = { verifyRelease };
