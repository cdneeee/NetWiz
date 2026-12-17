'use strict';

const fs = require('node:fs/promises');
const github = require('./github-releases');
const releaseInfo = require('./release');

const MAX_BUNDLE = 540 * 1024;
const CHECK_INTERVAL = 15 * 60 * 1000;

function verifiedBundle(envelope, release) {
  const { version, files } = releaseInfo.verify(envelope, release.trust, releaseInfo.GUEST_RELEASE);
  if (!releaseInfo.GUEST_FILES.every((name) => typeof files?.[name] === 'string' && files[name])) {
    throw new Error('The guest update is incomplete.');
  }
  return { version, envelope };
}

async function latest(fetch, release, token, current = '0.0.0', signal = AbortSignal.timeout(15000)) {
  const { GUEST_INDEX, GUEST_TAG, newer } = releaseInfo;
  let selected;
  for (let page = 1; ; page++) {
    const response = await fetch(`${github.api(release)}?per_page=50&page=${page}`, { headers: github.headers(token), signal });
    const releases = await github.readJson(response, 4 * 1024 * 1024);
    for (const row of releases) {
      const tag = row.tag_name;
      if (row.draft || typeof tag !== 'string' || !tag.startsWith(GUEST_TAG)) continue;
      const version = tag.slice(GUEST_TAG.length);
      const asset = row.assets?.find((entry) => entry.name === GUEST_INDEX);
      if (asset && newer(version, selected?.version || current)) selected = { version, tag, assetId: asset.id };
    }
    if (!response.headers.get('link')?.includes('rel="next"')) break;
  }
  if (!selected) return null;
  const envelope = await github.asset(fetch, release, selected.tag, GUEST_INDEX,
    { token, assetId: selected.assetId, signal, limit: MAX_BUNDLE });
  const update = verifiedBundle(envelope, release);
  if (update.version !== selected.version) throw new Error('The guest update does not match its GitHub tag.');
  return update;
}

function start(release, cachePath, { enabled = true, log = console.log, report = () => {} } = {}) {
  const { fetch, token } = github.connection(release);
  let available;
  let checking;
  let cacheLoaded = false;

  async function check() {
    if (!enabled || checking) return;
    checking = new AbortController();
    const { signal } = checking;
    try {
      if (!cacheLoaded) {
        cacheLoaded = true;
        available = await fs.readFile(cachePath, 'utf8').then((json) => verifiedBundle(JSON.parse(json), release)).catch(() => null);
      }
      if (signal.aborted || (release.private && !token)) return;
      report('checking');
      const update = await latest(fetch, release, token, available?.version, AbortSignal.any([signal, AbortSignal.timeout(15000)]));
      if (signal.aborted) return;
      if (update) {
        available = update;
        await fs.writeFile(`${cachePath}.new`, JSON.stringify(update.envelope));
        await fs.rename(`${cachePath}.new`, cachePath);
      }
      if (!signal.aborted) report('checked');
    } catch {
      if (!signal.aborted) {
        report('error');
        log('NetWiz guest helper update check did not complete.');
      }
    } finally {
      checking = null;
      if (enabled && signal.aborted) check();
    }
  }

  setTimeout(check, 3000).unref();
  setInterval(check, CHECK_INTERVAL).unref();
  return {
    current: () => enabled ? available : null,
    setEnabled(next) {
      if (enabled === next) return;
      enabled = next;
      if (enabled) check();
      else checking?.abort();
    },
  };
}

module.exports = { start, latest };
