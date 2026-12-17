'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const APP_RELEASE = 'netwiz-app-v1';
const GUEST_RELEASE = 'netwiz-guest-v1';
const GUEST_FILES = ['guest-helper.ps1', 'temporary-ip.ps1', 'guest-internet.ps1', 'GuestSocket.cs', 'NetWizArp.cs'];
const RELEASE_FILES = 'netwiz-release';
const UPDATE_INDEX = 'netwiz-update.json';
const GUEST_INDEX = 'netwiz-guest-update.json';
const GUEST_TAG = 'helper-v';
const VERSION = /^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$/;
const REPOSITORY = /^([a-z0-9][a-z0-9-]*)\/([a-z0-9_.-]+)$/i;

function repository(value) {
  const [, owner, repo] = REPOSITORY.exec(value || '') || [];
  return owner && repo !== '.' && repo !== '..' ? { owner, repo } : null;
}

function newer(version, current) {
  if (typeof version !== 'string' || typeof current !== 'string' || !VERSION.test(version) || !VERSION.test(current)) return false;
  const before = current.split('.').map(Number);
  for (const [i, part] of version.split('.').map(Number).entries()) {
    if (part !== before[i]) return part > before[i];
  }
  return false;
}

function rsaPublicKey(key) {
  const { n, e } = crypto.createPublicKey(key).export({ format: 'jwk' });
  if (!n || !e || Buffer.from(n, 'base64url').length < 256) throw new Error('Provide an RSA release signing key of at least 2048 bits.');
  return { modulus: Buffer.from(n, 'base64url').toString('base64'), exponent: Buffer.from(e, 'base64url').toString('base64') };
}

function sign(payload, key) {
  const bytes = Buffer.from(JSON.stringify(payload));
  return { payload: bytes.toString('base64'), signature: crypto.sign('sha256', bytes, key).toString('base64') };
}

function verificationKey(trust) {
  const modulus = Buffer.from(trust.modulus, 'base64');
  if (modulus.length < 256) throw new Error('Invalid NetWiz release signing key.');
  return crypto.createPublicKey({ format: 'jwk', key: {
    kty: 'RSA', n: modulus.toString('base64url'), e: Buffer.from(trust.exponent, 'base64').toString('base64url'),
  } });
}

function verify(envelope, trust, kind, maxLength = 512 * 1024) {
  const { payload, signature } = envelope || {};
  if (typeof payload !== 'string' || payload.length > maxLength || typeof signature !== 'string' || signature.length > 4096) {
    throw new Error('Invalid NetWiz release metadata.');
  }
  const bytes = Buffer.from(payload, 'base64');
  if (!crypto.verify('sha256', bytes, verificationKey(trust), Buffer.from(signature, 'base64'))) throw new Error('NetWiz release signature is invalid.');
  const data = JSON.parse(bytes.toString('utf8'));
  if (data?.kind !== kind || !VERSION.test(data.version)) throw new Error('Invalid NetWiz release metadata.');
  return data;
}

function load(resources, version) {
  const folder = path.join(resources, RELEASE_FILES);
  const config = JSON.parse(fs.readFileSync(path.join(folder, 'config.json'), 'utf8'));
  const repo = repository(config.repository);
  if (!repo) throw new Error('Invalid NetWiz release repository.');
  verificationKey(config.trust);
  return { ...repo, private: config.private === true, trust: config.trust, version };
}

module.exports = { APP_RELEASE, GUEST_RELEASE, GUEST_FILES, RELEASE_FILES, UPDATE_INDEX, GUEST_INDEX, GUEST_TAG, VERSION,
  repository, newer, rsaPublicKey, sign, verify, load };
