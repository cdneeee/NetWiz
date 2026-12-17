'use strict';

const api = ({ owner, repo }) => `https://api.github.com/repos/${owner}/${repo}/releases`;
const headers = (token) => ({ 'User-Agent': 'NetWiz', ...(token ? { Authorization: `Bearer ${token}` } : {}) });

async function readJson(response, limit) {
  if (!response.ok) throw new Error(`GitHub returned HTTP ${response.status}.`);
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return JSON.parse(Buffer.concat(chunks).toString('utf8'));
      length += value.byteLength;
      if (length > limit) throw new Error('GitHub release metadata is too large.');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function asset(fetch, release, tag, name, { token, assetId, signal, limit }) {
  if (!release.private) {
    const { owner, repo } = release;
    return readJson(await fetch(`https://github.com/${owner}/${repo}/releases/download/${tag}/${name}`, { signal }), limit);
  }

  const auth = headers(token);
  const base = api(release);
  if (assetId === undefined) {
    const data = await readJson(await fetch(`${base}/tags/${tag}`, { headers: auth, signal }), 1024 * 1024);
    assetId = data.assets?.find((entry) => entry.name === name)?.id;
  }
  if (!Number.isSafeInteger(assetId) || assetId <= 0) throw new Error('GitHub release has no signed NetWiz update metadata.');
  let response = await fetch(`${base}/assets/${assetId}`, { headers: { ...auth, Accept: 'application/octet-stream' }, signal, redirect: 'manual' });
  if (response.status === 302) {
    const redirect = new URL(response.headers.get('location'));
    if (redirect.protocol !== 'https:' || !redirect.hostname.endsWith('.githubusercontent.com')) throw new Error('Invalid GitHub release asset location.');
    response = await fetch(redirect, { signal, redirect: 'error' });
  }
  return readJson(response, limit);
}

function connection(release) {
  // Node fetch exposes private asset redirects so the retry carries no token.
  if (release.private) return { fetch: globalThis.fetch, token: process.env.NETWIZ_UPDATE_TOKEN?.trim() };
  const { net } = require('electron');
  return { fetch: net.fetch.bind(net) };
}

module.exports = { api, headers, readJson, asset, connection };
