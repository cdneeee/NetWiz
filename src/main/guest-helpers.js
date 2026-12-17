'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { PsWorker } = require('./ps');
const setup = require('./guest-setup');
const { version } = require('./guest-version.json');
const HEARTBEAT_INTERVAL = 5000;
const HEARTBEAT_MAX_AGE = 15000;

// An imported VM gets its own pairing. A cloned guest or a recycled VMware
// context ID cannot impersonate a different guest without its pinned identity.
function vmKey(vmx) {
  return crypto.createHash('sha256').update(path.win32.normalize(vmx).toLowerCase()).digest('hex');
}

const validPort = (value) => Number.isInteger(value) && value >= 1024 && value < 0xffffffff;
const validSecret = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const validPairing = (value) => value && validPort(value.port) && validSecret(value.pin) && validSecret(value.secret);
const validEnrollment = (value) => value?.format === 'msi' && validPort(value.port) && validSecret(value.key) && /^[a-f0-9]{32}$/.test(value.id);

function supported(vm) {
  return vm.exists && (!vm.guestOS || /^(win|other(?:-|$))/i.test(vm.guestOS));
}

function create(directory, safeStorage, release) {
  const records = new Map();
  const workers = new Map();
  const saving = new Set();
  const enrollments = new Map();
  const heartbeats = new Map();

  function callWorker(vmx, method, args, timeout, sendIf) {
    const key = vmKey(vmx);
    if (!workers.has(key)) {
      workers.set(key, { process: new PsWorker('VMware guest helper', { script: 'guest-socket-worker.ps1' }), tail: Promise.resolve() });
    }
    const client = workers.get(key);
    const result = client.tail.then(() => {
      if (workers.get(key) !== client) throw new Error('The VM is no longer running.');
      if (sendIf && !sendIf()) return;
      return client.process.call(method, args, timeout);
    });
    client.tail = result.catch(() => {});
    return result;
  }

  function record(vmx) {
    const key = vmKey(vmx);
    if (!records.has(key)) {
      records.set(key, fs.readFile(path.join(directory, key)).then(async (encrypted) => {
        const { result } = await safeStorage.decryptStringAsync(encrypted);
        const value = JSON.parse(result);
        return {
          pairing: validPairing(value?.pairing) ? value.pairing : validPairing(value) ? value : null,
          pending: validEnrollment(value?.pending) ? value.pending : null,
        };
      }).catch(() => ({ pairing: null, pending: null })));
    }
    return records.get(key);
  }

  async function writeRecord(key, value) {
    const file = path.join(directory, key);
    const staging = file + '.new';
    const encrypted = await safeStorage.encryptStringAsync(JSON.stringify(value));
    await fs.mkdir(directory, { recursive: true });
    try {
      await fs.writeFile(staging, encrypted);
      await fs.rename(staging, file);
      records.set(key, Promise.resolve(value));
    } finally { await fs.rm(staging, { force: true }).catch(() => {}); }
  }

  async function discover(vm) {
    const entry = await record(vm.vmx);
    const key = vmKey(vm.vmx);
    if (!entry.pending || !vm.running || !vm.vmciCid || saving.has(key)) return entry;
    const last = enrollments.get(key);
    if (last?.cid === vm.vmciCid && last.task) return last.task;
    if (last?.cid === vm.vmciCid && last.retryAt > Date.now()) return entry;
    const attempt = { cid: vm.vmciCid };
    const { port, key: installerKey } = entry.pending;
    enrollments.set(key, attempt);
    attempt.task = callWorker(vm.vmx, 'enroll', { cid: vm.vmciCid, port, key: installerKey, timeout: 2000 }, 8500)
      .then(async (data) => {
        const pairing = { port, pin: data?.pin, secret: data?.secret };
        if (enrollments.get(key) !== attempt || !validPairing(pairing) || pairing.secret === installerKey) return entry;
        const next = { pairing, pending: null };
        await writeRecord(key, next);
        return next;
      }).catch(() => entry).finally(() => {
        attempt.task = null;
        attempt.retryAt = Date.now() + 2500;
      });
    return attempt.task;
  }

  async function request(vm, method, args, timeout = 4500, sendIf) {
    if (!vm.running || !vm.vmciCid) throw new Error('Start the VM with VMware vSockets enabled first.');
    const pairing = (await record(vm.vmx)).pairing || (await discover(vm)).pairing;
    if (!pairing) throw new Error('Download the guest helper, then copy it into this VM and run it.');
    const message = { secret: pairing.secret, method, args };
    if (method === 'checkDevice' && args) {
      // Earlier helpers read these fields directly from the request.
      const { target, targetMac, mac } = args;
      Object.assign(message, { target, targetMac, mac });
    }
    return callWorker(vm.vmx, 'request', {
      cid: vm.vmciCid, port: pairing.port, pin: pairing.pin, timeout, message,
    }, timeout + 6000, sendIf);
  }

  async function checkHeartbeat(vm, pulse, current) {
    const saved = await record(vm.vmx);
    if (!current()) return;
    const hello = () => request(vm, 'hello', undefined, 1800, current).then((reply) => reply?.version === 1).catch(() => false);
    let answered = saved.pairing && await hello();
    if (!answered && saved.pending && current()) {
      const { pairing } = await discover(vm);
      if (pairing && pairing !== saved.pairing && current()) answered = await hello();
    }
    if (answered && current()) pulse.lastReply = performance.now();
  }

  function heartbeat(vm) {
    const key = vmKey(vm.vmx);
    if (!vm.running || !vm.vmciCid) {
      heartbeats.delete(key);
      return;
    }
    let pulse = heartbeats.get(key);
    if (pulse?.cid !== vm.vmciCid) {
      pulse = { cid: vm.vmciCid, lastReply: null, nextCheck: 0, task: null };
      heartbeats.set(key, pulse);
    }
    const now = performance.now();
    if (pulse.task || now < pulse.nextCheck) return pulse.task;
    pulse.nextCheck = now + HEARTBEAT_INTERVAL;
    pulse.task = checkHeartbeat(vm, pulse, () => heartbeats.get(key) === pulse)
      .finally(() => { pulse.task = null; });
    return pulse.task;
  }

  async function status(vm, probe = false) {
    if (probe) await heartbeat(vm);
    const { pairing, pending } = await record(vm.vmx);
    const pulse = heartbeats.get(vmKey(vm.vmx));
    const ready = Boolean(vm.running && pairing && pulse && pulse.cid === vm.vmciCid &&
      pulse.lastReply !== null && performance.now() - pulse.lastReply < HEARTBEAT_MAX_AGE);
    return { installed: Boolean(pairing), waiting: !pairing && Boolean(pending), ready };
  }

  async function saveInstaller(vm, file) {
    if (!supported(vm)) throw new Error('The guest helper requires a Windows VM.');
    const key = vmKey(vm.vmx);
    if (saving.has(key)) throw new Error('NetWiz is already saving the installer for this VM.');
    saving.add(key);
    try {
      if (!await safeStorage.isAsyncEncryptionAvailable()) throw new Error('Windows credential storage is unavailable.');
      await enrollments.get(key)?.task;
      const entry = await record(vm.vmx);
      const buildId = crypto.createHash('sha256').update(JSON.stringify([version, release?.trust])).digest('hex');
      const reuse = entry.pending && entry.pending.buildId === buildId;
      const pending = reuse ? entry.pending : {
        format: 'msi',
        id: crypto.randomBytes(16).toString('hex'),
        port: crypto.randomInt(0x10000000, 0x7fffffff),
        key: crypto.randomBytes(32).toString('hex'),
        buildId,
      };
      const installer = await setup.buildInstaller(pending, release);
      if (!reuse) await writeRecord(key, { ...entry, pending });
      try { await fs.writeFile(file, installer); }
      catch (err) {
        if (!reuse) await writeRecord(key, entry).catch(() => {});
        throw err;
      }
      enrollments.delete(key);
    } finally {
      saving.delete(key);
    }
  }

  function stopUnused(running) {
    const active = new Map(running.map((vm) => [vmKey(vm.vmx), vm.vmciCid]));
    for (const [key, pulse] of heartbeats) {
      if (active.get(key) !== pulse.cid) heartbeats.delete(key);
    }
    for (const [key, attempt] of enrollments) {
      if (active.get(key) !== attempt.cid) enrollments.delete(key);
    }
    for (const [key, client] of workers) {
      if (active.has(key) || saving.has(key)) continue;
      client.process.stop();
      workers.delete(key);
      enrollments.delete(key);
    }
  }

  return { saveInstaller, heartbeat, status, request, stopUnused };
}

module.exports = { create, supported };
