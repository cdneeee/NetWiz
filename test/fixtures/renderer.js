'use strict';

// Exercise the real page and preload without opening adapters or changing host settings.
const { app, BrowserWindow, ipcMain } = require('electron');
const assert = require('node:assert/strict');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const src = path.join(__dirname, '..', '..', 'src');
app.setPath('userData', process.argv[2]);
app.disableHardwareAcceleration();

const mac = '00:11:22:33:44:55';
const first = '192.168.5.10';
const second = '192.168.5.22';
const device = { id: 'eth|' + mac, segmentId: 'eth', ifIndex: 1, mac, ip: first, ips: [first], label: first,
  present: true, names: {}, identity: {}, subnet: '192.168.5.0/24' };
const state = {
  revision: 1, host: {}, issues: [], pins: [], changes: [], devices: [device], vms: [], wireWarning: 'Capture unavailable',
  adapters: [{ name: 'Ethernet', ifIndex: 1, segmentId: 'eth', up: true, monitorOnly: true, ipv4: [], gateways: [] }],
  segments: [{ id: 'eth', label: 'Ethernet', kind: 'physical', ifIndex: 1, up: true, vmnets: [], subnets: [{ cidr: device.subnet }] }],
};
const checks = [];
const firstReply = Promise.withResolvers();
const preferences = { app: true, helper: true, feed: 'local', version: '0.1.0', checks: {} };
const unexpected = [];
ipcMain.handle('nw:call', async (_, method, args) => {
  switch (method) {
    case 'startupAddresses': return { ok: true, data: [] };
    case 'refresh': return { ok: true, data: state };
    case 'updatePreferences': return { ok: true, data: preferences };
    case 'setUpdatePreference':
      preferences[args.component] = args.enabled;
      return { ok: true, data: preferences };
    case 'check':
      checks.push(args.ip);
      if (checks.length === 1) await firstReply.promise;
      if (checks.length === 3) return { ok: false, error: 'Check interrupted' };
      return { ok: true, data: { state, ip: args.ip, vms: [], services: [],
        pc: { verdict: 'ok', summary: 'Checked ' + args.ip, fixes: [], steps: [] } } };
    default:
      unexpected.push(method);
      return { ok: false, error: method };
  }
});

app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false, width: 1060, height: 680, webPreferences: {
    sandbox: true, contextIsolation: true, backgroundThrottling: false, preload: path.join(src, 'main', 'preload.js'),
  } });
  const page = win.webContents;
  const run = (code) => page.executeJavaScript(code);
  const waitFor = async (code) => {
    const end = Date.now() + 4000;
    while (!await run(code)) {
      if (Date.now() > end) assert.fail('Timed out waiting for ' + code);
      await delay(20);
    }
  };
  await win.loadFile(path.join(src, 'renderer', 'index.html'));
  await waitFor('!!document.querySelector(".tile")');
  assert.equal(await run('document.querySelector(".tile").innerText.trim()'), first);
  assert.equal(await run('document.querySelector("#wireWarning").title'), state.wireWarning);
  await run('document.querySelector(".tile").click()');
  await waitFor('NetWiz.state.modal.running');
  Object.assign(device, { ip: second, ips: [second], label: second });
  state.revision++;
  page.send('nw:update', { kind: 'device', message: 'IP changed', change: 'address', mac, ifIndex: 1, ip: second });
  page.send('nw:update', { kind: 'map', state });
  await waitFor('NetWiz.state.modal.ip === "' + second + '"');
  firstReply.resolve();
  await waitFor('!NetWiz.state.modal.running');
  assert.deepEqual(checks, [first, second]);
  assert.equal(await run('document.querySelector(".diagnosis-summary").innerText'), 'Checked ' + second);
  await run('document.querySelector("[data-focus=recheck]").click()');
  await waitFor('document.querySelector("#detailBody").innerText.includes("Check interrupted")');
  assert.equal(await run('document.querySelectorAll(".diagnosis-progress, .diagnosis-summary").length'), 0);
  await run('NetWiz.closeModal(); document.querySelector("#openUpdates").click()');
  await waitFor('document.querySelector("#detailBody").innerText.includes("signed release")');
  assert.equal(await run('document.querySelectorAll(".update-preference").length'), 0);
  preferences.feed = 'configured';
  await run('NetWiz.closeModal(); document.querySelector("#openUpdates").click()');
  await waitFor('!!document.querySelector("#update-app")');
  page.send('nw:update', { kind: 'update-status', checks: { app: { phase: 'ready', version: '0.2.0' }, helper: { phase: 'error' } } });
  await waitFor('document.querySelector("#update-app-status").innerText.includes("0.2.0")');
  assert.equal(await run('document.querySelector("#update-helper-status").innerText'), 'Check failed');
  await run('document.querySelector("#update-app").click()');
  await waitFor('!document.querySelector("#update-app").disabled');
  assert.equal(preferences.app, false);
  assert.equal(preferences.helper, true);
  assert.equal(await run('document.querySelector("#update-app-status").innerText'), '');
  assert.deepEqual(unexpected, []);
  app.exit(0);
}).catch((err) => {
  console.error(err);
  app.exit(1);
});
