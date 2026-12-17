'use strict';
// Reads VMware Workstation state from its files and CLI. The only thing this file
// ever writes is a .vmx it has been asked to edit (after making a backup next to it).

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const { randomUUID, createHash } = require('node:crypto');
const { execFile } = require('node:child_process');
const vmx = require('./vmx');
const { normMac, isIPv4 } = require('./net-util');

const PROGRAM_DATA = path.join(process.env.ProgramData || 'C:\\ProgramData', 'VMware');
const vmxCache = new Map();
const changing = new Set();
const maxVmxBytes = 16 * 1024 * 1024;

async function readConfig(handle) {
  const stat = await handle.stat();
  if (!stat.isFile() || stat.size > maxVmxBytes) throw new Error('The VM configuration exceeds the supported size or is not a regular file.');
  const bytes = Buffer.alloc(stat.size);
  let offset = 0;
  while (offset < bytes.length) {
    const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
    if (!bytesRead) throw new Error('The VM configuration changed while NetWiz was reading it.');
    offset += bytesRead;
  }
  if ((await handle.stat()).size !== bytes.length) throw new Error('The VM configuration changed while NetWiz was reading it.');
  return bytes;
}

const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');

function run(file, args, timeoutMs = 15000) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ ok: !err, code: err ? err.code : 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

/** VM list from Workstation's library file: [{ vmx, libraryName }]. */
async function readInventory() {
  const file = path.join(process.env.APPDATA || '', 'VMware', 'inventory.vmls');
  let text;
  try { text = await fsp.readFile(file, 'utf8'); } catch { return []; }
  const entries = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = /^vmlist(\d+)\.(config|DisplayName)\s*=\s*"(.*)"\s*$/.exec(line);
    if (!m) continue;
    const entry = entries.get(m[1]) || {};
    entry[m[2]] = m[3];
    entries.set(m[1], entry);
  }
  const out = [];
  for (const entry of entries.values()) {
    if (!entry.config || !/\.vmx$/i.test(entry.config)) continue; // folders and empty slots
    out.push({ vmx: path.normalize(entry.config), libraryName: entry.DisplayName || null });
  }
  return out;
}

/** Paths of VMs that are powered on right now. */
async function listRunning(installPath) {
  if (!installPath) return new Set();
  const res = await run(path.join(installPath, 'vmrun.exe'), ['-T', 'ws', 'list']);
  const set = new Set();
  if (!res.ok) return set;
  for (const line of res.stdout.split(/\r?\n/).slice(1)) {
    const p = line.trim();
    if (/\.vmx$/i.test(p)) set.add(path.normalize(p));
  }
  return set;
}

async function setRunningNic(installPath, vmxPath, index, connected) {
  if (!installPath) throw new Error('VMware Workstation was not found.');
  const verb = connected ? 'connectNamedDevice' : 'disconnectNamedDevice';
  const response = await run(path.join(installPath, 'vmrun.exe'), ['-T', 'ws', verb, vmxPath, `Ethernet${index}`], 9000);
  if (!response.ok) throw new Error(response.stderr.trim() || response.stdout.trim() || 'VMware could not change the adapter connection.');
}

/** Everything NetWiz shows about one VM. Never throws: a missing file is a state. */
async function loadVm(entry, running) {
  // The library stores the bare path as a name until the VM has been opened once.
  const libraryName = entry.libraryName && !/\.vmx$/i.test(entry.libraryName) ? entry.libraryName : null;
  const base = { vmx: entry.vmx, name: libraryName || path.basename(entry.vmx, '.vmx'), exists: false, running: false, locked: false, suspended: false, encrypted: false, guestOS: null, nics: [] };
  let info;
  try {
    const stat = await fsp.stat(entry.vmx);
    const stamp = `${stat.ino}|${stat.size}|${stat.mtimeMs}|${stat.ctimeMs}`;
    const cached = vmxCache.get(entry.vmx);
    if (cached?.stamp === stamp) info = cached.info;
    else {
      const handle = await fsp.open(entry.vmx, 'r');
      try { info = vmx.describeVm((await readConfig(handle)).toString('latin1')); }
      finally { await handle.close(); }
      vmxCache.set(entry.vmx, { stamp, info });
      if (vmxCache.size > 256) vmxCache.delete(vmxCache.keys().next().value);
    }
  } catch { vmxCache.delete(entry.vmx); return base; }
  const isRunning = running.has(path.normalize(entry.vmx).toLowerCase());
  // Workstation holds <name>.vmx.lck while the VM is powered on OR merely open in a tab.
  const locked = await fsp.stat(entry.vmx + '.lck').then(() => true, () => false);
  return {
    ...base,
    name: info.displayName || libraryName || base.name,
    exists: true,
    running: isRunning,
    locked,
    suspended: info.suspended,
    encrypted: info.encrypted,
    guestOS: info.guestOS,
    vmciCid: info.vmciCid,
    nics: info.nics,
  };
}

/** DHCP leases handed out by VMware's DHCP service: Map<MAC, { ip, hostname }>. */
async function readLeases() {
  const leases = new Map();
  for (const name of ['vmnetdhcp.leases~', 'vmnetdhcp.leases']) { // the live file wins
    let text;
    try { text = await fsp.readFile(path.join(PROGRAM_DATA, name), 'latin1'); } catch { continue; }
    const re = /lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{([^}]*)\}/g;
    let m;
    while ((m = re.exec(text))) {
      const mac = normMac((/hardware\s+ethernet\s+([0-9a-fA-F:]+)/.exec(m[2]) || [])[1]);
      if (!mac || !isIPv4(m[1])) continue;
      const hostname = (/client-hostname\s+"([^"]*)"/.exec(m[2]) || [])[1] || null;
      leases.set(mac, { ip: m[1], hostname });
    }
  }
  return leases;
}

/** NAT gateway address VMware's NAT service answers on (the guests' default gateway). */
async function readNatGateway() {
  try {
    const text = await fsp.readFile(path.join(PROGRAM_DATA, 'vmnetnat.conf'), 'latin1');
    const m = /^\s*ip\s*=\s*(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?/m.exec(text);
    return m && isIPv4(m[1]) ? m[1] : null;
  } catch { return null; }
}

function stamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

async function verifyRegularPath(file, handle) {
  const name = await fsp.lstat(file, { bigint: true });
  const opened = await handle.stat({ bigint: true });
  if (!name.isFile() || opened.nlink !== 1n || name.ino !== opened.ino || name.dev !== opened.dev) {
    throw new Error('NetWiz can only change or restore a regular, unlinked VM configuration.');
  }
}

async function withEditableVmx(vmxPath, change) {
  const key = path.resolve(vmxPath).toLowerCase();
  if (changing.has(key)) throw new Error('A change to this VM is already in progress.');
  if (fs.existsSync(vmxPath + '.lck')) {
    throw new Error('This VM is open in VMware Workstation. Power it off and close its tab, then try again.');
  }
  changing.add(key);
  try {
    const handle = await fsp.open(vmxPath, 'r+');
    try {
      await verifyRegularPath(vmxPath, handle);
      return await change(handle, await readConfig(handle));
    } finally { await handle.close(); }
  } finally { changing.delete(key); }
}

async function writeConfig(handle, bytes) {
  // All reads use positional I/O, leaving this handle's write position at zero.
  await handle.writeFile(bytes);
  await handle.truncate(bytes.length);
  await handle.sync();
}

async function editVmx(vmxPath, edit) {
  return withEditableVmx(vmxPath, async (handle, before) => {
    const after = Buffer.from(edit(before.toString('latin1')), 'latin1');
    if (before.equals(after)) return { backup: null, changed: false };
    const backup = `${vmxPath}.netwiz-${stamp()}-${randomUUID()}.bak`;
    await fsp.writeFile(backup, before, { flag: 'wx', mode: 0o600, flush: true });
    await writeConfig(handle, after);
    return { backup, backupHash: digest(before), editedHash: digest(after), changed: true };
  });
}

async function restoreVmx(vmxPath, { backup, backupHash, editedHash }) {
  if (!backupHash || !editedHash) throw new Error('This older backup has no saved checksum. Review the .bak file beside the VM before restoring it manually.');
  if (path.dirname(backup) !== path.dirname(vmxPath) || !backup.startsWith(vmxPath + '.netwiz-') || !backup.endsWith('.bak')) {
    throw new Error('That backup does not belong to this VM.');
  }
  return withEditableVmx(vmxPath, async (handle, current) => {
    if (digest(current) !== editedHash) throw new Error('The VM configuration has changed since this edit. Undo the most recent change first.');
    const saved = await fsp.open(backup, 'r');
    try {
      await verifyRegularPath(backup, saved);
      const original = await readConfig(saved);
      if (digest(original) !== backupHash) throw new Error('The VM backup no longer matches the recorded checksum.');
      await writeConfig(handle, original);
    } finally { await saved.close(); }
  });
}

module.exports = { readInventory, listRunning, setRunningNic, loadVm, readLeases, readNatGateway, editVmx, restoreVmx };
