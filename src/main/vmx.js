'use strict';
// Parsing and editing of VMware .vmx text. Pure string functions: the caller does
// the file I/O (as latin1, so bytes we do not touch survive unchanged whatever the
// file's declared encoding is).

const LINE_RE = /^\s*([A-Za-z0-9_.:-]+)\s*=\s*"(.*)"\s*$/;

/** Parse .vmx text into a plain key -> value map (keys lower-cased). */
function parseVmx(text) {
  const map = {};
  for (const line of text.split(/\r?\n/)) {
    if (line.trimStart().startsWith('#')) continue;
    const m = LINE_RE.exec(line);
    if (m) map[m[1].toLowerCase()] = m[2];
  }
  return map;
}

function isTrue(v) {
  return typeof v === 'string' && v.trim().toUpperCase() === 'TRUE';
}

/**
 * Which VMnet does a NIC plug into? VMware's rules:
 *   no connectionType or "bridged" -> VMnet0, "nat" -> VMnet8, "hostonly" -> VMnet1,
 *   "custom" -> whatever ethernetN.vnet says, "pvn" -> a private LAN segment.
 */
function nicNetwork(connectionType, vnet) {
  const type = (connectionType || 'bridged').toLowerCase();
  if (type === 'bridged') return { type, vmnet: 0 };
  if (type === 'nat') return { type, vmnet: 8 };
  if (type === 'hostonly') return { type, vmnet: 1 };
  if (type === 'custom') {
    const m = /^vmnet(\d+)$/i.exec((vnet || '').trim());
    return { type, vmnet: m ? Number(m[1]) : null };
  }
  return { type, vmnet: null }; // pvn / monitor_dev / unknown
}

/** Extract the VM summary NetWiz needs from parsed .vmx text. */
function describeVm(text) {
  const map = parseVmx(text);
  const nicIndexes = new Set();
  for (const key of Object.keys(map)) {
    const m = /^ethernet(\d+)\./.exec(key);
    if (m) nicIndexes.add(Number(m[1]));
  }
  const nics = [];
  for (const n of [...nicIndexes].sort((a, b) => a - b)) {
    const get = (k) => map[`ethernet${n}.${k}`];
    if (!isTrue(get('present'))) continue;
    const net = nicNetwork(get('connectiontype'), get('vnet'));
    const addressType = (get('addresstype') || 'generated').toLowerCase();
    const mac = addressType === 'static' ? get('address') : (get('generatedaddress') || get('address'));
    nics.push({
      index: n,
      label: `ethernet${n}`,
      connectionType: net.type,
      vmnet: net.vmnet,
      vnet: get('vnet') || null,
      mac: mac ? mac.toUpperCase().replace(/-/g, ':') : null,
      virtualDev: get('virtualdev') || 'e1000',
      startConnected: get('startconnected') === undefined ? true : isTrue(get('startconnected')),
    });
  }
  const rawCid = /^-?\d+$/.test(map['vmci0.id'] || '') ? Number(map['vmci0.id']) : NaN;
  const cid = rawCid >>> 0;
  return {
    displayName: map['displayname'] || null,
    guestOS: map['guestos'] || null,
    vmciCid: map['vmci0.present']?.toUpperCase() !== 'FALSE' &&
      rawCid >= -0x80000000 && rawCid < 0xffffffff && cid > 2 && cid < 0xffffffff ? cid : null,
    encrypted: Boolean(map['encryption.keysafe']),
    suspended: Boolean(map['checkpoint.vmstate']),
    nics,
  };
}

function eolOf(text) {
  return text.includes('\r\n') ? '\r\n' : '\n';
}

/** Remove every line that sets one of `keys` (case-insensitive exact key match). */
function dropKeys(lines, keys) {
  const wanted = new Set(keys.map((k) => k.toLowerCase()));
  return lines.filter((line) => {
    const m = LINE_RE.exec(line);
    return !(m && wanted.has(m[1].toLowerCase()));
  });
}

function validateTarget(target) {
  const type = String(target.connectionType || '').toLowerCase();
  if (!['bridged', 'nat', 'hostonly', 'custom'].includes(type)) {
    throw new Error(`Unsupported connection type "${target.connectionType}"`);
  }
  if (type === 'custom') {
    if (!Number.isInteger(target.vmnet) || target.vmnet < 0 || target.vmnet > 19) {
      throw new Error('A custom connection needs a VMnet number between 0 and 19');
    }
  }
  return type;
}

/**
 * Point an existing NIC at a different network. Only the connection keys are
 * rewritten; MAC, PCI slot and device type stay as they are so the guest keeps
 * seeing the same adapter.
 */
function setNicNetwork(text, index, target) {
  const type = validateTarget(target);
  const map = parseVmx(text);
  if (!isTrue(map[`ethernet${index}.present`])) {
    throw new Error(`ethernet${index} is not present in this VM`);
  }
  const eol = eolOf(text);
  const p = `ethernet${index}.`;
  let lines = text.split(/\r?\n/);
  lines = dropKeys(lines, [`${p}connectionType`, `${p}vnet`, `${p}displayName`, `${p}pvnID`]);
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  lines.push(`${p}connectionType = "${type}"`);
  if (type === 'custom') {
    lines.push(`${p}vnet = "VMnet${target.vmnet}"`);
    lines.push(`${p}displayName = "VMnet${target.vmnet}"`);
  }
  return lines.join(eol) + eol;
}

function setNicConnected(text, index, connected) {
  if (typeof connected !== 'boolean') throw new Error('Choose whether to connect the adapter at power-on.');
  const nic = describeVm(text).nics.find((entry) => entry.index === index);
  if (!nic) throw new Error(`Adapter ${index + 1} is missing from the VM.`);
  if (nic.startConnected === connected) return text;
  const eol = eolOf(text);
  const key = `ethernet${index}.startConnected`;
  const lines = dropKeys(text.split(/\r?\n/), [key]);
  while (lines.length && lines.at(-1).trim() === '') lines.pop();
  lines.push(`${key} = "${connected ? 'TRUE' : 'FALSE'}"`);
  return lines.join(eol) + eol;
}

/**
 * Add a NIC in the first free ethernetN slot. VMware assigns the MAC and PCI slot
 * itself on next power-on because we only declare addressType "generated".
 * The device model is copied from the VM's existing NICs so the guest already has
 * a driver for it.
 */
function addNic(text, target) {
  const type = validateTarget(target);
  const map = parseVmx(text);
  const vm = describeVm(text);
  let index = 0;
  while (map[`ethernet${index}.present`] !== undefined && isTrue(map[`ethernet${index}.present`])) index++;
  if (index > 9) throw new Error('This VM already has 10 network adapters');
  const virtualDev = vm.nics.length ? vm.nics[0].virtualDev : 'e1000e';
  if (!/^[a-z0-9]+$/i.test(virtualDev)) throw new Error('Unexpected virtual device type in .vmx');

  const eol = eolOf(text);
  const p = `ethernet${index}.`;
  let lines = text.split(/\r?\n/);
  // A previously removed NIC can leave stale keys (present = "FALSE", old MAC…).
  lines = lines.filter((line) => {
    const m = LINE_RE.exec(line);
    return !(m && m[1].toLowerCase().startsWith(p));
  });
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  lines.push(`${p}present = "TRUE"`);
  lines.push(`${p}virtualDev = "${virtualDev}"`);
  lines.push(`${p}addressType = "generated"`);
  lines.push(`${p}connectionType = "${type}"`);
  if (type === 'custom') {
    lines.push(`${p}vnet = "VMnet${target.vmnet}"`);
    lines.push(`${p}displayName = "VMnet${target.vmnet}"`);
  }
  return { text: lines.join(eol) + eol, index };
}

module.exports = { parseVmx, describeVm, nicNetwork, setNicNetwork, setNicConnected, addNic };
