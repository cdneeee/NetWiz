'use strict';
// MAC prefix -> vendor name, from data/oui.txt (rebuilt by `npm run update-oui`).
const fs = require('node:fs');
const path = require('node:path');
const { normMac, isLocalMac } = require('./net-util');

let table = null;

function load() {
  table = new Map();
  try {
    const file = path.join(__dirname, '..', '..', 'data', 'oui.txt');
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const tab = line.indexOf('\t');
      if (tab === 6) table.set(line.slice(0, 6), line.slice(7).trim());
    }
  } catch {
    // No table: lookups simply return null and the UI shows the bare MAC.
  }
}

/** Vendor for a MAC, or null. Randomised / locally administered MACs have none. */
function vendorOf(mac) {
  const m = normMac(mac);
  if (!m || isLocalMac(m)) return null;
  if (!table) load();
  return table.get(m.replace(/:/g, '').slice(0, 6)) || null;
}

module.exports = { vendorOf };
