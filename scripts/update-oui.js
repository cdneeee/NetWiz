'use strict';
// Rebuilds data/oui.txt (MAC prefix -> vendor) from the IEEE public registry.
// Run with: npm run update-oui
const fs = require('node:fs');
const path = require('node:path');

const SOURCE = 'https://standards-oui.ieee.org/oui/oui.csv';
const OUT = path.join(__dirname, '..', 'data', 'oui.txt');

/** Minimal CSV line splitter that understands double-quoted fields. */
function splitCsv(line) {
  const out = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

async function main() {
  const res = await fetch(SOURCE, { headers: { 'User-Agent': 'oui-updater' } });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${SOURCE}`);
  const csv = await res.text();
  const rows = new Map();
  for (const line of csv.split(/\r?\n/).slice(1)) {
    if (!line) continue;
    const [registry, assignment, org] = splitCsv(line);
    if (registry !== 'MA-L' || !/^[0-9A-F]{6}$/i.test(assignment || '')) continue;
    const name = (org || '').replace(/\s+/g, ' ').trim();
    if (name) rows.set(assignment.toUpperCase(), name);
  }
  if (rows.size < 10000) throw new Error(`Only ${rows.size} entries parsed; refusing to overwrite the vendor table.`);
  const body = [...rows].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}\t${v}`).join('\n') + '\n';
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, body);
  console.log(`Wrote ${rows.size} vendors to ${OUT} (${(body.length / 1024).toFixed(0)} KB)`);
}

main().catch((err) => { console.error('update-oui failed:', err.message); process.exit(1); });
