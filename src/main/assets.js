'use strict';

const { isUnicastIPv4, normMac } = require('./net-util');

function csvRows(text) {
  const rows = [];
  let row = [];
  let value = '';
  let quoted = false;
  for (let i = 0; i <= text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c === undefined) throw new Error('The CSV ends inside a quoted field.');
      if (c === '"' && text[i + 1] === '"') { value += '"'; i += 1; }
      else if (c === '"') quoted = false;
      else value += c;
    } else if (c === '"' && !value.length) quoted = true;
    else if (c === ',' || c === '\n' || c === undefined) {
      row.push(value.trim());
      value = '';
      if (c !== ',') {
        if (row.some(Boolean)) rows.push(row);
        row = [];
      }
    } else if (c !== '\r') value += c;
  }
  return rows;
}

function parsePlan(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 256 * 1024) throw new Error('Use an IP plan CSV smaller than 256 KB.');
  const [header, ...rows] = csvRows(text.replace(/^\uFEFF/, ''));
  const keys = header?.map((c) => c.toLowerCase().replace(/[^a-z0-9]/g, '')) || [];
  const ip = keys.indexOf('ip');
  if (ip < 0 || !rows.length || rows.length > 1000) throw new Error('Include an IP column and 1–1,000 devices.');
  const seen = new Set();
  return rows.map((row, index) => {
    const get = (...names) => row[names.map((name) => keys.indexOf(name)).find((at) => at >= 0)]?.slice(0, 160) || '';
    const address = row[ip];
    if (!isUnicastIPv4(address) || seen.has(address)) throw new Error(`Row ${index + 2} needs a valid, unique IP.`);
    seen.add(address);
    const mac = get('mac');
    if (mac && !normMac(mac)) throw new Error(`Row ${index + 2} has an invalid MAC address.`);
    return { ip: address, label: get('label', 'asset'), name: get('name', 'station'), manufacturer: get('manufacturer', 'vendor'), model: get('model', 'catalog'), serial: get('serial', 'sn', 'serialnumber'), mac: normMac(mac) };
  });
}

function identityOf(device) {
  const { eip, ads, profinet, modbus } = device.identity;
  return {
    manufacturer: eip?.vendor || modbus?.vendor || null,
    name: profinet?.station || ads?.hostname || device.names.netbios || device.names.mdns || device.names.bootp || null,
    model: eip?.product || profinet?.model || modbus?.model || null,
    catalog: eip?.productCode ?? profinet?.deviceId ?? null,
    serial: eip?.serial && !/^0+$/.test(eip.serial) ? eip.serial : modbus?.serial || null,
    firmware: eip?.revision || modbus?.revision || null,
  };
}

function comparePlan(plan, devices, now = Date.now()) {
  const byIp = new Map();
  for (const device of devices) {
    if (device.present === false || !device.lastSeen || now - device.lastSeen > 180000) continue;
    for (const ip of device.ips) {
      const entries = byIp.get(ip) || [];
      entries.push(device);
      byIp.set(ip, entries);
    }
  }
  const same = (expected, reported) => expected.toLocaleLowerCase() === String(reported).toLocaleLowerCase();
  const rows = plan.rows.map((expected) => {
    const observed = byIp.get(expected.ip) || [];
    if (observed.length > 1 && new Set(observed.map((device) => device.segmentId)).size > 1) {
      return { expected, status: 'ambiguous', observed, changes: [] };
    }
    if (observed.length > 1) return { expected, status: 'conflict', observed, changes: [] };
    const actual = observed[0];
    if (!actual) return { expected, status: 'missing', observed, changes: [] };
    const identity = { ...identityOf(actual), mac: actual.mac };
    const fields = ['serial', 'mac', 'model', 'name', 'manufacturer'];
    const changes = fields.filter((field) => expected[field] && identity[field] && !same(expected[field], identity[field]));
    const unknown = fields.filter((field) => expected[field] && !identity[field]);
    const status = changes.includes('serial') || changes.includes('mac') ? 'replacement' : changes.length ? 'differs' : unknown.length ? 'unverified' : 'matches';
    return { expected, status, observed, changes, unknown };
  });
  const expectedIps = new Set(plan.rows.map((r) => r.ip));
  const extra = [...byIp].filter(([ip]) => !expectedIps.has(ip)).flatMap(([, list]) => list).filter((device, i, list) => list.indexOf(device) === i);
  return { ...plan, rows, extra };
}

function comparisonCsv(comparison) {
  const quote = (value) => {
    let text = String(value ?? '');
    if (/^[\s]*[=+\-@]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  };
  const at = new Date().toISOString();
  const rows = [['Comparison time', 'Plan', 'Asset label', 'IP', 'Result', 'Expected manufacturer', 'Expected model', 'Expected name', 'Expected serial', 'Expected MAC', 'Observed manufacturer', 'Observed model', 'Observed name', 'Observed serial', 'Observed MAC']];
  for (const { expected, status, observed } of comparison.rows) {
    for (const device of observed.length ? observed : [null]) {
      const actual = device ? identityOf(device) : {};
      rows.push([at, comparison.name, expected.label, expected.ip, status, expected.manufacturer, expected.model,
        expected.name, expected.serial, expected.mac, actual.manufacturer, actual.model, actual.name, actual.serial, device?.mac]);
    }
  }
  for (const device of comparison.extra) {
    const actual = identityOf(device);
    rows.push([at, comparison.name, device.assetLabel, device.ip, 'outside plan', null, null, null, null, null,
      actual.manufacturer, actual.model, actual.name, actual.serial, device.mac]);
  }
  return rows.map((row) => row.map(quote).join(',')).join('\r\n') + '\r\n';
}

module.exports = { parsePlan, identityOf, comparePlan, comparisonCsv };
