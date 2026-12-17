'use strict';
const { app, BrowserWindow, dialog, ipcMain, shell, Menu, nativeTheme, safeStorage } = require('electron');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const core = require('./core');
const { comparisonCsv } = require('./assets');
const { isUnicastIPv4, normMac } = require('./net-util');
const guestLink = require('./guest-link');
const guestHelpers = require('./guest-helpers');
const vmInternetConnection = require('./vm-internet-connection');
const { HELPER_FOLDER } = require('./guest-setup');
const releaseInfo = require('./release');
const appUpdater = require('./app-updater');
const guestUpdater = require('./guest-updater');

let win = null;
const uiFile = path.join(__dirname, '..', 'renderer', 'index.html');
const uiUrl = pathToFileURL(uiFile).href;
let engine = null;
let scanAbort = null;
let sharing = null;
let sharingStart = null;
let latestState = null;
const guestPeers = new Map();
const helperSightings = new Map();
let helpers;
let internetConnection;
let appUpdates;
let guestUpdates;
let updateFeed = 'local';
const updateChecks = {};
let importedSightings = 0;
let readingSightings = false;
let resolveReady;
/** Resolves with the main window once it has loaded (used by scripts/shot.js). */
const ready = new Promise((r) => { resolveReady = r; });

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

function reportUpdate(component, phase, version) {
  // Only send the check result to the page, never the feed, token or raw errors.
  updateChecks[component] = { phase, version, ts: Date.now() };
  send('nw:update', { kind: 'update-status', checks: updateChecks });
}

function syncGuestSightings(state = latestState) {
  if (!state || (latestState && state.revision < latestState.revision)) return;
  latestState = state;
  const running = state.vms.filter((vm) => vm.running);
  const paths = new Set(running.map((vm) => vm.vmx));
  for (const vmx of guestPeers.keys()) if (!paths.has(vmx)) guestPeers.delete(vmx);
  for (const vmx of helperSightings.keys()) if (!paths.has(vmx)) helperSightings.delete(vmx);
  helpers.stopUnused(running);
  for (const vm of running) {
    if (vm.vmciCid) helpers.heartbeat(vm)?.catch(() => {});
    const manual = guestPeers.get(vm.vmx);
    if (!manual && !vm.vmciCid) continue;
    const peer = manual || helperSightings.get(vm.vmx) || {};
    if (!manual) helperSightings.set(vm.vmx, peer);
    if (peer.sending || (peer.retryAt || 0) > Date.now()) continue;
    const haveLink = vm.nics.filter((nic) => nic.mac && nic.state === 'ok' && state.segments.some((seg) => seg.id === nic.segmentId && seg.up));
    const requests = new Map(state.bootRequests.map((entry) => [`${entry.segmentId}|${entry.mac}`, entry.type]));
    const links = haveLink.map((nic) => ({ adapterMac: nic.mac, rows: state.devices
      .filter((d) => d.segmentId === nic.segmentId && d.mac && d.mac !== nic.mac && d.present && !d.seenFromHost && d.role !== 'vm')
      .slice(0, 512).map((d) => ({ mac: d.mac, ip: d.ip, ip6: d.ip6, label: (d.assetLabel || d.label).slice(0, 120),
        vendor: d.vendor?.slice(0, 120), isPlc: d.isPlc, request: requests.get(d.id) })) }));
    const signature = JSON.stringify(links);
    if (signature === peer.signature && Date.now() - peer.sentAt < 15000) continue;
    peer.sending = true;
    const transmit = async () => {
      const helper = await helpers.status(vm);
      let report;
      if (manual) report = await guestLink.request(peer.endpoint, 'sightings', links);
      else if (helper.ready) report = await helpers.request(vm, 'sightings', links);
      else { peer.retryAt = Date.now() + (helper.installed || helper.waiting ? 2500 : 15000); return; }
      peer.sentAt = Date.now();
      peer.signature = signature;
      if (report?.adapters) engine.noteGuestAddresses(vm.vmx, vm.vmciCid, report.adapters);
      const update = !manual && guestUpdates?.current();
      const offered = update && peer.updateVersion === update.version && peer.updateAfter > Date.now();
      if (update && !offered && releaseInfo.newer(update.version, report?.helperRelease)) {
        peer.updateVersion = update.version;
        peer.updateAfter = Date.now() + 5 * 60 * 1000;
        await helpers.request(vm, 'installUpdate', update.envelope, 8000, () => guestUpdates?.current() === update).catch(() => {});
      }
    };
    transmit().catch(() => {
      peer.retryAt = Date.now() + 4000;
    }).finally(() => { peer.sending = false; });
  }
}

async function readInstalledSightings() {
  if (sharing || readingSightings || !process.env.ProgramFiles) return;
  readingSightings = true;
  const file = path.join(process.env.ProgramW6432 || process.env.ProgramFiles, HELPER_FOLDER, 'host-sightings.json');
  try {
    const stat = await fs.stat(file);
    if (Date.now() - stat.mtimeMs > 30000 || stat.size > 1024 * 1024) throw new Error('Old guest sightings');
    if (stat.mtimeMs !== importedSightings) {
      const links = JSON.parse(await fs.readFile(file, 'utf8'));
      if (!sharing) {
        engine.receiveHostSightings(links);
        importedSightings = stat.mtimeMs;
      }
    }
  } catch {
    if (importedSightings && !sharing) engine.receiveHostSightings([]);
    importedSightings = 0;
  } finally { readingSightings = false; }
}

async function vmFromState(vmx, full = false) {
  const state = await engine.refresh(full);
  const vm = state.vms.find((entry) => entry.vmx === vmx);
  if (!vm) throw new Error('The selected VM is no longer in VMware Workstation.');
  return { state, vm };
}

async function requestGuest(vmx, method, args, timeout) {
  const manual = guestPeers.get(vmx);
  if (manual) return guestLink.request(manual.endpoint, method, args, timeout);
  const { vm } = await vmFromState(vmx);
  return helpers.request(vm, method, args, timeout);
}

async function testGuestInternet(vmx) {
  const { token } = engine.checkGuestInternet({ vmx });
  const report = await requestGuest(vmx, 'internet', { token }, 15000);
  return engine.checkGuestInternet({ vmx, report });
}

async function handleHostRequest(method, args) {
  switch (method) {
    case 'hello': return { macs: (await engine.refresh(false)).adapters.map((adapter) => adapter.mac).filter(Boolean) };
    case 'addresses': return engine.localGuestAddresses();
    case 'sightings':
      engine.receiveHostSightings(args);
      return engine.localGuestAddresses();
    case 'temporaryIp': return engine.applyGuestAddress(args || {});
    case 'checkDevice': return engine.testLocalGuestDevice(args || {});
    case 'internet': {
      if (typeof args?.token !== 'string' || !/^[0-9a-f]{24}$/.test(args.token)) throw new Error('Start a new VM Internet test.');
      return engine.testLocalGuestInternet(args.token);
    }
    default: throw new Error('Unknown NetWiz guest request.');
  }
}

// Methods the renderer may call. Anything not listed here is rejected.
const handlers = {
  startupAddresses: () => Object.entries(os.networkInterfaces()).flatMap(([name, interfaces]) => {
    const addresses = (interfaces || []).filter((entry) => !entry.internal && entry.family === 'IPv4').map((entry) => entry.address);
    return addresses.length ? [{ name, addresses }] : [];
  }),
  refresh: async ({ lightweight }) => {
    const state = await engine.refresh(!lightweight);
    syncGuestSightings(state);
    return state;
  },
  scan: async (args) => {
    if (scanAbort) throw new Error('A scan is already running.');
    scanAbort = new AbortController();
    try {
      return await engine.scan({
        deep: Boolean(args.deep), ifIndex: Number.isInteger(args.ifIndex) ? args.ifIndex : undefined, cidr: args.cidr,
        signal: scanAbort.signal, onProgress: (p) => send('nw:progress', p),
      });
    } finally { scanAbort = null; }
  },
  stopScan: () => { if (scanAbort) scanAbort.abort(); },
  check: (args) => engine.check(args),
  checkVm: (args) => engine.checkVm(args),
  checkPins: () => engine.checkPins(),
  watchHistory: (args) => engine.watchHistory(args),
  updatePreferences: () => ({ ...engine.updatePreferences(), version: app.getVersion(), feed: updateFeed, checks: updateChecks }),
  setUpdatePreference: (args) => {
    const previous = engine.updatePreferences();
    const preferences = engine.setUpdatePreference(args);
    appUpdates?.setEnabled(preferences.app);
    guestUpdates?.setEnabled(preferences.helper);
    if (preferences.helper && !previous.helper) {
      for (const peer of helperSightings.values()) peer.updateAfter = 0;
    }
    return preferences;
  },
  setPlcMark: (args) => engine.setPlcMark(args),
  setMonitorOnly: (args) => {
    if (scanAbort) throw new Error('Stop the current scan before changing an adapter’s monitoring mode.');
    return engine.setMonitorOnly(args);
  },
  hostCheck: (args) => engine.hostCheck(args),
  deviceMenu: () => new Promise((resolve) => {
    let identify = false;
    const menu = Menu.buildFromTemplate([{ label: 'Identify', click: () => { identify = true; } }]);
    menu.popup({ window: win, callback: () => setImmediate(() => resolve(identify)) });
  }),
  vmHelperMenu: ({ vmx }) => {
    const vm = latestState?.vms.find((entry) => entry.vmx === vmx);
    if (!vm?.exists || !win || win.isDestroyed()) return false;
    return new Promise((resolve) => {
      let choice = false;
      const items = [{ label: 'Connect VM to Internet', click: () => { choice = 'internet'; } }];
      if (guestHelpers.supported(vm)) items.push({ label: 'Download guest helper', click: () => { choice = 'download'; } });
      Menu.buildFromTemplate(items).popup({ window: win, callback: () => setImmediate(() => resolve(choice)) });
    });
  },
  identify: (args) => engine.identify(args),
  verifyService: (args) => engine.verifyService(args),
  guestDiagnostic: (args) => engine.guestDiagnostic(args),
  checkGuestInternet: (args) => engine.checkGuestInternet(args),
  guestSharing: () => sharing ? { ip: sharing.ip, code: sharing.code } : null,
  shareWithHost: async ({ ip }) => {
    if (sharing || sharingStart) throw new Error('Stop the current sharing session first.');
    const start = async () => {
      const state = await engine.refresh(false);
      if (!isUnicastIPv4(ip) || !state.adapters.some((a) => a.up && a.ipv4.some((entry) => entry.ip === ip))) {
        throw new Error('Choose an active address inside the VM.');
      }
      sharing = await guestLink.listen(ip, handleHostRequest);
      return { ip, code: sharing.code };
    };
    sharingStart = start();
    try { return await sharingStart; } finally { sharingStart = null; }
  },
  stopGuestSharing: async () => {
    if (sharingStart) await sharingStart.catch(() => {});
    sharing?.close();
    sharing = null;
    importedSightings = 0;
    engine.receiveHostSightings([]);
    return true;
  },
  guestPairing: async ({ vmx }) => {
    if (guestPeers.has(vmx)) return true;
    const { vm } = await vmFromState(vmx);
    return (await helpers.status(vm)).installed;
  },
  manualGuestPairing: ({ vmx }) => guestPeers.has(vmx),
  guestHelperStatus: async ({ vmx }) => {
    const vm = latestState?.vms.find((entry) => entry.vmx === vmx) || (await vmFromState(vmx)).vm;
    return { ...await helpers.status(vm), manual: guestPeers.has(vmx) };
  },
  downloadGuestHelper: async ({ vmx }) => {
    const { state, vm } = await vmFromState(vmx);
    if (!guestHelpers.supported(vm)) throw new Error('Choose a Windows VM.');
    const name = vm.name.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').slice(0, 60);
    const selected = await dialog.showSaveDialog(win, {
      title: 'Download guest helper',
      defaultPath: path.join(app.getPath('downloads'), `NetWiz Guest Helper - ${name}.msi`),
      filters: [{ name: 'Windows Installer package', extensions: ['msi'] }],
    });
    if (selected.canceled || !selected.filePath) return false;
    const file = /\.msi$/i.test(selected.filePath) ? selected.filePath : selected.filePath + '.msi';
    await helpers.saveInstaller(vm, file);
    helperSightings.delete(vmx);
    syncGuestSightings(latestState || state);
    shell.showItemInFolder(file);
    return true;
  },
  pairGuest: async ({ vmx, code }) => {
    const state = await engine.refresh(false);
    const vm = state.vms.find((entry) => entry.vmx === vmx && entry.running);
    if (!vm) throw new Error('The selected VM must be running.');
    const endpoint = guestLink.decode(code);
    const remote = await guestLink.request(endpoint, 'hello');
    const macs = new Set(Array.isArray(remote?.macs) ? remote.macs.map(normMac).filter(Boolean) : []);
    if (!vm.nics.some((nic) => macs.has(normMac(nic.mac)))) throw new Error(`This code belongs to another PC. Copy the code inside ${vm.name}.`);
    guestPeers.set(vmx, { endpoint });
    syncGuestSightings(state);
    return true;
  },
  unpairGuest: ({ vmx }) => guestPeers.delete(vmx),
  planHostAddressForVm: (args) => engine.planHostAddressForVm(args),
  planGuestAddress: (args) => engine.planGuestAddress(args),
  planVmConnection: async (args) => {
    const vm = args.refresh && latestState?.vms.find((entry) => entry.vmx === args.vmx && entry.running);
    if (vm && (guestPeers.has(vm.vmx) || (vm.vmciCid && (await helpers.status(vm)).installed))) {
      const report = await requestGuest(vm.vmx, 'addresses', undefined, 2500).catch(() => null);
      if (report?.adapters) engine.noteGuestAddresses(vm.vmx, vm.vmciCid, report.adapters);
    }
    return engine.planVmConnection(args);
  },
  prepareVmConnection: (args) => engine.prepareVmConnection(args),
  openVmInWorkstation: async ({ vmx }) => {
    const { vm } = await vmFromState(vmx);
    if (!vm.exists || !/\.vmx$/i.test(vm.vmx)) throw new Error('VMware’s configuration file is unavailable.');
    const error = await shell.openPath(vm.vmx);
    if (error) throw new Error(error);
  },
  testVmConnection: async (args) => {
    const plan = await engine.planVmConnection(args);
    const address = args.route ? null : plan.address;
    const result = await requestGuest(args.vmx, 'checkDevice', { target: plan.ip, targetMac: plan.targetMac, mac: address?.mac }, 7000);
    if (address && result?.direct && result.source) {
      return { ...result, state: engine.noteGuestAddress(address, { ip: result.source, prefix: result.prefix }) };
    }
    return result;
  },
  applyGuestTemporaryIp: async (args) => {
    const plan = args.expectedVmAdapter
      ? (await engine.planVmConnection({ ...args, refresh: true })).address : await engine.planGuestAddress(args);
    if (!plan || (args.expectedVmAdapter && !plan.already && plan.mac !== args.expectedVmAdapter)) {
      throw new Error('The VM adapter changed. Check the connection again.');
    }
    if (plan.already) return { alreadyOnSubnet: true, ...plan.currentAddress };
    const result = await requestGuest(args.vmx, 'temporaryIp', { mac: plan.mac, ip: plan.ip, prefix: plan.prefix, target: plan.target, targetMac: plan.targetMac }, 150000);
    return { ...result, state: engine.noteGuestAddress(plan, result) };
  },
  testPairedGuestInternet: ({ vmx }) => testGuestInternet(vmx),
  planVmInternet: (args) => internetConnection.plan(args),
  repairVmInternet: (args) => internetConnection.repair(args),
  importPlan: (args) => engine.importPlan(args),
  comparePlan: (args) => engine.comparePlan(args),
  saveComparison: async (args) => {
    const comparison = await engine.comparePlan(args);
    const name = comparison.name.replace(/[^a-z0-9-]+/gi, '-').replace(/^-+|-+$/g, '') || 'netwiz';
    const result = await dialog.showSaveDialog(win, {
      title: 'Save IP plan comparison', defaultPath: name + '-comparison.csv', filters: [{ name: 'CSV file', extensions: ['csv'] }],
    });
    if (result.canceled || !result.filePath) return false;
    await fs.writeFile(result.filePath, comparisonCsv(comparison), 'utf8');
    return true;
  },
  commission: (args) => engine.commission(args),
  apply: (args) => engine.apply(args),
  undo: (args) => engine.undo(args),
  addPin: (args) => engine.addPin(args),
  removePin: (args) => engine.removePin(args),
  openDevice: async ({ ip, https }) => {
    // Only ever opens a plain device address, never an arbitrary URL from the page.
    if (!isUnicastIPv4(ip)) throw new Error('Invalid address');
    await shell.openExternal(`${https ? 'https' : 'http'}://${ip}/`);
  },
};

function createWindow() {
  win = new BrowserWindow({
    width: 1360,
    height: 880,
    minWidth: 1060,
    minHeight: 680,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#15171a' : '#ffffff',
    show: false,
    title: 'NetWiz',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
    },
  });
  win.once('ready-to-show', () => win.show());
  // The UI is a local file: it must never navigate away or open child windows.
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.on('will-frame-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.once('did-finish-load', () => resolveReady(win));
  win.loadFile(uiFile);
  win.on('closed', () => { win = null; });
}

/** Tell the UI when a cable is plugged, Wi-Fi joins, or an address changes. */
function watchInterfaces() {
  const signature = () => JSON.stringify(Object.entries(os.networkInterfaces()).map(([name, list]) => [name, (list || []).map((x) => x.cidr)]));
  let before = signature();
  setInterval(() => {
    const now = signature();
    if (now !== before) { before = now; send('nw:netchange', {}); }
  }, 2000).unref();
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });

  app.whenReady().then(() => {
    Menu.setApplicationMenu(null);
    const log = (message) => console.log('[netwiz]', message);
    let release;
    if (app.isPackaged) {
      try { release = releaseInfo.load(process.resourcesPath, app.getVersion()); }
      catch (err) {
        if (err.code !== 'ENOENT') {
          updateFeed = 'invalid';
          log('The packaged NetWiz release metadata is invalid.');
        }
      }
    }
    helpers = guestHelpers.create(path.join(app.getPath('userData'), 'guest-helpers'), safeStorage, release);
    engine = core.create({
      dataFile: path.join(app.getPath('userData'), 'netwiz.json'),
      log,
      openPath: (file) => shell.openPath(file),
      live: true,
      autoDiscover: true,
      onUpdate: (event) => {
        if (event.kind === 'topology') send('nw:netchange', {});
        else {
          if (event.kind === 'map') syncGuestSightings(event.state);
          send('nw:update', event);
        }
      },
    });

    ipcMain.handle('nw:call', async (event, method, args) => {
      if (!win || win.isDestroyed() || event.sender !== win.webContents ||
          !event.senderFrame || event.senderFrame !== win.webContents.mainFrame || event.senderFrame.url !== uiUrl) {
        throw new Error('Rejected');
      }
      const fn = Object.prototype.hasOwnProperty.call(handlers, method) ? handlers[method] : null;
      if (!fn) throw new Error(`Unknown method ${method}`);
      try {
        return { ok: true, data: await fn(args && typeof args === 'object' ? args : {}) };
      } catch (err) {
        return { ok: false, error: err && err.message ? err.message : String(err) };
      }
    });

    internetConnection = vmInternetConnection.workflow({
      current: (vmx) => vmFromState(vmx, true), helpers, apply: (action) => engine.apply(action),
      verify: (vm) => testGuestInternet(vm.vmx),
      hostCheck: () => engine.hostCheck(),
    });
    createWindow();
    if (release) {
      updateFeed = release.private && !process.env.NETWIZ_UPDATE_TOKEN?.trim() ? 'token-required' : 'configured';
      const preferences = engine.updatePreferences();
      appUpdates = appUpdater.start(release, { enabled: preferences.app, log,
        report: (phase, version) => reportUpdate('app', phase, version),
        notify: (message) => send('nw:update', { kind: 'app-update', message }) });
      guestUpdates = guestUpdater.start(release, path.join(app.getPath('userData'), 'guest-update.json'), {
        enabled: preferences.helper, log, report: (phase) => reportUpdate('helper', phase),
      });
    }
    watchInterfaces();
    setInterval(() => { syncGuestSightings(); readInstalledSightings(); }, 1500).unref();
    // The renderer pauses map refreshes while minimized. Keep the running VM list current.
    setInterval(() => {
      if (!win?.isMinimized() || scanAbort) return;
      engine.refresh(false).then((state) => {
        if (!win) return;
        syncGuestSightings(state);
        send('nw:update', { kind: 'map', state });
      }).catch(() => {});
    }, 60000).unref();
  });

  app.on('window-all-closed', () => {
    sharing?.close();
    guestPeers.clear();
    helpers?.stopUnused([]);
    if (engine) engine.dispose();
    app.quit();
  });
}

module.exports = { ready };
