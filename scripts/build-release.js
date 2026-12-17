'use strict';

const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { version } = require('../package.json');
const { version: guestVersion } = require('../src/main/guest-version.json');
const release = require('../src/main/release');
const { publisherSigning } = require('./publisher-signing');

const root = path.join(__dirname, '..');
const dist = path.resolve(root, process.env.NETWIZ_DIST_DIR || 'dist');

async function signingKey() {
  const input = process.env.NETWIZ_UPDATE_SIGNING_KEY;
  const file = process.env.NETWIZ_UPDATE_SIGNING_KEY_FILE;
  delete process.env.NETWIZ_UPDATE_SIGNING_KEY;
  delete process.env.NETWIZ_UPDATE_SIGNING_KEY_FILE;
  if (!input && !file) throw new Error('Set NETWIZ_UPDATE_SIGNING_KEY or NETWIZ_UPDATE_SIGNING_KEY_FILE to build a signed release.');
  const key = crypto.createPrivateKey(input || await fs.readFile(file));
  if (key.asymmetricKeyType !== 'rsa') throw new Error('Use an RSA release signing key.');
  const verifier = crypto.createPublicKey(await fs.readFile(path.join(root, 'release-signing-public.pem')));
  if (!crypto.createPublicKey(key).equals(verifier)) throw new Error('The signing key does not match release-signing-public.pem.');
  return key;
}

async function buildGuestRelease() {
  const { guestPayload } = require('../src/main/guest-payload');
  const tag = release.GUEST_TAG + guestVersion;
  if (!release.VERSION.test(guestVersion) || (process.env.NETWIZ_RELEASE_TAG && process.env.NETWIZ_RELEASE_TAG !== tag)) {
    throw new Error('The helper release tag must match src/main/guest-version.json.');
  }
  const key = await signingKey();
  const trust = release.rsaPublicKey(key);
  const files = await guestPayload();
  const bundle = release.sign({ kind: release.GUEST_RELEASE, version: guestVersion, files }, key);
  release.verify(bundle, trust, release.GUEST_RELEASE);
  await fs.mkdir(dist, { recursive: true });
  const asset = path.join(dist, release.GUEST_INDEX);
  await fs.writeFile(asset, JSON.stringify(bundle));
  console.log(`Built ${asset} for ${tag}`);
}

async function main() {
  if (process.argv.includes('--helper')) return buildGuestRelease();
  const prepare = process.argv.includes('--package-release');
  const signBuilt = process.argv.includes('--sign-built');
  const signed = prepare || signBuilt || process.argv.includes('--release');
  const folderOnly = process.argv.includes('--dir');
  const repository = process.env.NETWIZ_UPDATE_REPOSITORY;
  const repo = release.repository(repository);
  if (signed && (!repo || !release.VERSION.test(version))) {
    throw new Error('A signed release needs a stable package version and NETWIZ_UPDATE_REPOSITORY in owner/name form.');
  }
  if (signed && folderOnly) throw new Error('A signed release needs a Windows installer.');
  if (signed && process.env.NETWIZ_RELEASE_TAG && process.env.NETWIZ_RELEASE_TAG !== `v${version}`) {
    throw new Error('The release tag must match package.json.');
  }

  if (signed && !prepare) {
    const key = await signingKey();
    if (!signBuilt) execFileSync(process.execPath, [__filename, '--package-release'], { stdio: 'inherit' });
    const file = `NetWiz-Setup-${version}.exe`;
    const [bytes] = await Promise.all([
      fs.readFile(path.join(dist, file)),
      fs.access(path.join(dist, `${file}.blockmap`)),
      fs.access(path.join(dist, 'latest.yml')),
    ]);
    const sha512 = crypto.createHash('sha512').update(bytes).digest('base64');
    await fs.writeFile(path.join(dist, release.UPDATE_INDEX), JSON.stringify(release.sign({ kind: release.APP_RELEASE, version, file, size: bytes.length, sha512 }, key)));
    console.log(`Built GitHub release assets for v${version} in ${dist}`);
    return;
  }
  delete process.env.NETWIZ_UPDATE_SIGNING_KEY;
  delete process.env.NETWIZ_UPDATE_SIGNING_KEY_FILE;
  const { Arch, Platform, build } = require('electron-builder');
  const directory = prepare ? await fs.mkdtemp(path.join(os.tmpdir(), 'netwiz-release-')) : null;
  const metadata = path.join(dist, release.UPDATE_INDEX);
  try {
    const privateFeed = process.env.NETWIZ_UPDATE_PRIVATE === '1';
    if (prepare) {
      const publicKey = await fs.readFile(path.join(root, 'release-signing-public.pem'));
      const config = { repository, version, private: privateFeed, trust: release.rsaPublicKey(publicKey) };
      await fs.writeFile(path.join(directory, 'config.json'), JSON.stringify(config));
      await fs.rm(metadata, { force: true });
    }
    await build({
      projectDir: root,
      publish: 'never',
      targets: Platform.WINDOWS.createTarget(folderOnly ? 'dir' : 'nsis', Arch.x64),
      config: {
        appId: 'com.netwiz.desktop',
        productName: 'NetWiz',
        artifactName: 'NetWiz-Setup-${version}.${ext}',
        directories: { output: dist },
        ...publisherSigning(process.env),
        files: ['src/**/*', 'data/oui.txt', 'package.json', 'LICENSE'],
        asarUnpack: ['src/main/*.ps1', 'src/main/*.cs'],
        extraResources: [
          { from: 'LICENSE', to: 'LICENSE.txt' },
          ...(signed ? [{ from: directory, to: release.RELEASE_FILES }] : []),
        ],
        electronFuses: { runAsNode: false, enableNodeOptionsEnvironmentVariable: false, enableNodeCliInspectArguments: false,
          enableEmbeddedAsarIntegrityValidation: true, onlyLoadAppFromAsar: true, grantFileProtocolExtraPrivileges: false },
        nsis: { oneClick: false, perMachine: true, allowToChangeInstallationDirectory: false },
        publish: signed ? { provider: 'github', ...repo, private: privateFeed } : null,
      },
    });
  } finally {
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  }
}

main().catch((err) => { console.error(err.message); process.exitCode = 1; });
