'use strict';

const releaseInfo = require('./release');
const github = require('./github-releases');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { POWERSHELL, scriptPath } = require('./ps');

const CHECK_INTERVAL = 15 * 60 * 1000;

async function signedIndex(fetch, release, version, token, signal = AbortSignal.timeout(15000)) {
  return github.asset(fetch, release, `v${version}`, releaseInfo.UPDATE_INDEX, { token, signal, limit: 16 * 1024 });
}

function installOnExit(update) {
  const data = Buffer.from(JSON.stringify(update)).toString('base64');
  const script = scriptPath('install-app-update.ps1');
  const command = 'Start-Process -FilePath ([IO.Path]::Combine($PSHOME, "powershell.exe")) -Verb RunAs -WindowStyle Hidden ' +
    '-ArgumentList (\'-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "\' + $env:NETWIZ_VERIFIER + \'" -Request \' + $env:NETWIZ_PACKAGE)';
  const child = spawn(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', command], {
    detached: true, stdio: 'ignore', windowsHide: true, cwd: path.dirname(POWERSHELL),
    env: { ...process.env, NETWIZ_VERIFIER: script, NETWIZ_PACKAGE: data },
  });
  child.on('error', () => {});
  child.unref();
}

function matchesInstaller(info, signed) {
  const file = info.files?.[0];
  return signed.version === info.version && signed.file === `NetWiz-Setup-${info.version}.exe` &&
    info.files?.length === 1 && !info.packages && file?.url === signed.file &&
    typeof signed.sha512 === 'string' && /^[A-Za-z0-9+/]{86}==$/.test(signed.sha512) && file.sha512 === signed.sha512 &&
    Number.isSafeInteger(signed.size) && signed.size > 0 && file.size === signed.size;
}

function start(release, { enabled = true, log = console.log, notify = () => {}, report = () => {} } = {}) {
  const { autoUpdater } = require('electron-updater');
  const { fetch, token } = github.connection(release);
  if (release.private && !token) {
    log('Private GitHub releases require a read-only NETWIZ_UPDATE_TOKEN for this user.');
    return;
  }

  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = false;
  autoUpdater.allowPrerelease = false;
  autoUpdater.allowDowngrade = false;
  autoUpdater.disableWebInstaller = true;
  autoUpdater.logger = null;
  autoUpdater.on('error', () => {});
  autoUpdater.setFeedURL({ provider: 'github', owner: release.owner, repo: release.repo, private: release.private, token });

  let checking;
  let ready;
  require('electron').app.once('quit', (_event, exitCode) => {
    if (enabled && ready && exitCode === 0) installOnExit(ready);
  });
  async function check() {
    if (!enabled || checking || ready) return;
    checking = new AbortController();
    const { signal } = checking;
    let download;
    signal.addEventListener('abort', () => download?.cancel(), { once: true });
    try {
      report('checking');
      const result = await autoUpdater.checkForUpdates();
      const info = result?.updateInfo;
      if (signal.aborted) return;
      if (!info) throw new Error('No update information.');
      if (!result.isUpdateAvailable || !releaseInfo.newer(info.version, release.version)) {
        report('checked');
        return;
      }
      const envelope = await signedIndex(fetch, release, info.version, token, AbortSignal.any([signal, AbortSignal.timeout(15000)]));
      const signed = releaseInfo.verify(envelope, release.trust, releaseInfo.APP_RELEASE, 8192);
      if (signal.aborted) return;
      if (!matchesInstaller(info, signed)) throw new Error('The installer does not match the signed release metadata.');
      download = result.cancellationToken;
      report('downloading');
      const [file] = await autoUpdater.downloadUpdate(download);
      if (signal.aborted) return;
      if (!path.isAbsolute(file) || path.basename(file) !== signed.file) throw new Error('Invalid update cache path.');
      ready = { file, envelope };
      report('ready', info.version);
      if (enabled) notify(`NetWiz ${info.version} ready to install on exit.`);
    } catch (err) {
      // Updater errors can contain authenticated request details.
      if (!signal.aborted) {
        report('error');
        log(`NetWiz update check did not complete${typeof err?.code === 'string' && /^ERR_[A-Z0-9_]+$/.test(err.code) ? ` (${err.code})` : ''}.`);
      }
    } finally {
      checking = null;
      if (enabled && signal.aborted && !ready) check();
    }
  }

  setTimeout(check, 3000).unref();
  setInterval(check, CHECK_INTERVAL).unref();
  return {
    setEnabled(next) {
      if (enabled === next) return;
      enabled = next;
      if (enabled) check();
      else checking?.abort();
    },
  };
}

module.exports = { start, matchesInstaller, signedIndex };
