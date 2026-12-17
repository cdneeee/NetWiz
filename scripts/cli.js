'use strict';
// Developer harness: exercise the backend without the Electron window.
//   node scripts/cli.js state              the model the UI draws
//   node scripts/cli.js scan [deep]        find devices (deep = also other subnets)
//   node scripts/cli.js check <ip>         can it be reached, from this PC and each VM
//   node scripts/cli.js vm <path.vmx>      does this VM have a way to the internet
//   node scripts/cli.js worker <cmd> [json]   raw PowerShell worker call
const { PsWorker } = require('../src/main/ps');

async function main() {
  const [, , what, ...rest] = process.argv;
  const t0 = Date.now();
  let out;
  if (what === 'worker') {
    const w = new PsWorker('cli');
    try { out = await w.call(rest[0], rest[1] ? JSON.parse(rest[1]) : {}, 60000); } finally { w.stop(); }
  } else {
    const app = require('../src/main/core').create({ log: (m) => console.error('[log]', m) });
    const onProgress = (p) => console.error('[progress]', p.message, p.total ? `${p.done}/${p.total}` : '');
    try {
      if (what === 'state') out = await app.refresh();
      else if (what === 'scan') out = await app.scan({ deep: rest[0] === 'deep', onProgress });
      else if (what === 'check') out = await app.check({ ip: rest[0] });
      else if (what === 'vm') out = await app.checkVm({ vmx: rest[0] });
      else throw new Error('usage: cli.js state | scan [deep] | check <ip> | vm <path.vmx> | worker <cmd> [json]');
    } finally { app.dispose(); }
  }
  console.log(JSON.stringify(out, null, 2));
  console.error(`(${Date.now() - t0} ms)`);
}

main().catch((err) => { console.error('ERROR:', err.message); process.exit(1); });
