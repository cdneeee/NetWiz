'use strict';
/* NetWiz renderer: one screen. A map of the networks this PC is on: each a band with
   its cable, what is plugged into it, and the devices in each subnet; problems as
   badges that carry their fix; and one dialog that answers "can it be reached?".
   Every string from the network reaches the page as a text node (see h()), never as HTML. */

(function () {
  const api = window.netwiz;
  const $ = (id) => document.getElementById(id);
  const { listen, reconcile, pending } = window.LiveView;
  const board = window.TopologyBoard;

  /** Build an element. Children may be nodes, strings, nested arrays, or null. */
  function h(tag, attrs, ...kids) {
    const [name, ...classes] = tag.split('.');
    const node = document.createElement(name || 'div');
    if (classes.length) node.className = classes.join(' ');
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className += (node.className && value ? ' ' : '') + value;
      else if (key.startsWith('on')) listen(node, key.slice(2), value);
      else if (key === 'pc') node.style.setProperty('--pc', value);
      else if (key === 'disabled' || key === 'selected') node[key] = Boolean(value);
      else node.setAttribute(key, value === true ? '' : value);
    }
    fill(node, kids, true);
    return node;
  }

  /** Replace (or append to) a node's children, flattening arrays and skipping blanks. */
  function fill(node, kids, append) {
    const list = [kids].flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false && k !== '')
      .map((k) => (k.nodeType ? k : document.createTextNode(String(k))));
    if (append) node.append(...list); else node.replaceChildren(...list);
    return node;
  }

  const state = {
    st: null,
    deviceIssues: new Map(),
    addressRequests: new Map(),
    query: '',
    collapsed: new Set(),
    openGroups: new Set(),
    pins: new Map(), // pin id -> latest check
    scanning: false,
    deep: false,
    progress: null,
    modal: null, // { type: 'device' | 'vm' | 'history', ... }
    results: new Map(),
    recentDevices: new Map(),
    deviceOrder: new Map(),
    vmOrder: new Map(),
    topologyPairs: new Map(),
    discovering: null, // adapter names while NetWiz looks for devices by itself
    stopping: false, // Stop was pressed and the scan is finishing its batch
    openMenu: null, // the network whose menu is open
    list: false,
  };

  // ---------------------------------------------------------------- helpers

  async function call(method, args) {
    const res = await api.call(method, args);
    if (!res.ok) throw new Error(res.error);
    return res.data;
  }

  /** The answer to something the user just did. An error stays until it is dismissed. */
  let flashTimer = 0;
  function flash(text, kind) {
    const toast = $('toast');
    clearTimeout(flashTimer);
    $('toastText').textContent = text || '';
    toast.classList.toggle('error', kind === 'error');
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toast.hidden = !text;
    if (text && kind !== 'error') flashTimer = setTimeout(() => { toast.hidden = true; }, 6000);
  }

  /** Something that happened by itself (a device appeared, a link came up): a line in the status bar. */
  let noteTimer = 0;
  function note(text) {
    $('activity').textContent = text;
    $('activity').title = text;
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => { $('activity').textContent = $('activity').title = ''; }, 8000);
  }

  const ICONS = {
    close: 'M18 6 6 18M6 6l12 12',
    more: 'M5 12h.01M12 12h.01M19 12h.01',
    link: 'M9 15l6-6m-3.5-3.5 1-1a4.24 4.24 0 0 1 6 6l-1 1m-5 5-1 1a4.24 4.24 0 0 1-6-6l1-1',
    internet: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM3 12h18m-9 9c2.3-2.6 3.5-5.6 3.5-9S14.3 5.6 12 3c-2.3 2.6-3.5 5.6-3.5 9s1.2 6.4 3.5 9Z',
    warn: 'M12 4 2.8 20h18.4L12 4Zm0 6v4.5m0 3v.1',
    watch: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Zm9.5 2.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z',
    monitor: 'M4 4h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1ZM12 16v4m-4 0h8',
  };
  function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const stroke = document.createElementNS(svg.namespaceURI, 'path');
    svg.setAttribute('class', 'icon ' + name);
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    stroke.setAttribute('d', ICONS[name]);
    svg.append(stroke);
    return svg;
  }

  const alive = (d) => d.present ?? Boolean(d.lastSeen);
  const seenOnMap = (d) => alive(d) || d.seenFromHost;
  const isIp = (s) => /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(s);
  const shortName = (label) => String(label).replace(/^VMware Network Adapter /, '');
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  // A network's colour goes by its place in the list. Looked up by id: the segment in hand may be from an older snapshot.
  const NETWORK_COLORS = 5;
  const pcOf = (seg) => `var(--proj-${Math.max(0, state.st.segments.findIndex((s) => s.id === seg.id)) % NETWORK_COLORS})`;
  const adapterOf = (seg) => state.st.adapters.find((a) => a.ifIndex === seg.ifIndex) || null;
  const pinOf = (row) => state.st.pins.find((p) => (row.mac && p.mac === row.mac) || (!p.mac && row.ip && p.ip === row.ip)) || null;

  function ago(ts) {
    const s = Math.round((Date.now() - ts) / 1000);
    if (s < 45) return 'just now';
    if (s < 5400) return `${Math.max(1, Math.round(s / 60))} min ago`;
    return `${Math.round(s / 3600)} h ago`;
  }

  function kindOf(seg) {
    if (seg.kind === 'nat') return 'VMware NAT';
    if (seg.kind === 'hostonly') return 'Host-only';
    if (seg.kind === 'isolated') return 'VMs only';
    if (seg.kind === 'dead') return 'Unconfigured';
    return seg.sub || '';
  }

  /** The few kinds worth a mark: a PLC and the gateway. Everything else goes by its name. */
  function deviceMark(d) {
    if (d?.isPlc) return h('span.mark.plc', {}, 'PLC');
    return d?.role === 'gateway' && (d.assetLabel || d.label) !== 'Default gateway' ? h('span.mark', { title: 'Gateway' }, 'GW') : null;
  }

  // -------------------------------------------------------------- data flow

  function setState(st) {
    if (state.st && st.revision && state.st.revision > st.revision) return;
    const modal = state.modal;
    const previousIssues = modal?.type === 'device' ? issuesForDevice(modal) : null;
    const previousRequest = requestSignature(modal);
    const previousVm = modal?.type === 'vm' ? state.st?.vms.find((vm) => vm.vmx === modal.vmx) : null;
    state.st = st;
    for (const device of st.devices) {
      if (!state.deviceOrder.has(device.id)) state.deviceOrder.set(device.id, state.deviceOrder.size);
    }
    for (const vm of st.vms) for (const nic of vm.nics) {
      const id = vmNicKey(vm, nic);
      if (!state.vmOrder.has(id)) state.vmOrder.set(id, state.vmOrder.size);
    }
    const segments = new Map(st.adapters.map((a) => [a.ifIndex, a.segmentId]));
    state.addressRequests = new Map((st.bootRequests || []).map((request) =>
      [`${request.segmentId || segments.get(request.ifIndex)}|${request.mac}`, request]));
    state.deviceIssues = new Map();
    for (const issue of st.issues) for (const owner of issue.owners || []) {
      const id = `${owner.segmentId}|${owner.mac}`;
      if (!state.deviceIssues.has(id)) state.deviceIssues.set(id, []);
      state.deviceIssues.get(id).push(issue);
    }
    scheduleRender();
    const requestChanged = previousRequest !== requestSignature(modal);
    if (modal?.type === 'device') {
      const issues = issuesForDevice(modal);
      const gainedIp = !modal.ip && modal.mac && st.devices.find((d) => d.mac === modal.mac && d.segmentId === modal.segmentId)?.ip;
      const conflictCleared = hasAddressConflict(previousIssues, modal.ip) && !hasAddressConflict(issues, modal.ip);
      if (!modal.running && (gainedIp || conflictCleared)) {
        if (gainedIp) modal.ip = gainedIp;
        modal.result = null;
        runModalCheck();
      } else if (requestChanged || JSON.stringify(previousIssues) !== JSON.stringify(issues)) renderModal();
    } else if (modal?.type === 'vm' && (requestChanged ||
      JSON.stringify(previousVm) !== JSON.stringify(st.vms.find((vm) => vm.vmx === modal.vmx)))) renderModal();
    else if (modal?.type === 'commission' || modal?.type === 'ip-settings') modal.update();
  }

  async function showStartupAddresses() {
    try {
      const adapters = await call('startupAddresses');
      if (state.st || !adapters.length) return;
      fill($('startupAddresses'), adapters.map(({ name, addresses }) => h('div', {},
        h('dt', {}, name), h('dd', {}, addresses.join(', ')))));
      $('startupHost').hidden = false;
    } catch { /* The map still loads if the quick address read fails. */ }
  }

  function setStartupStatus(loading, error = '') {
    $('startupIndicator').hidden = !loading;
    $('startupRetry').hidden = loading;
    $('startupStatus').textContent = loading ? 'Loading network map…' : 'Couldn’t load the network map.';
    $('startupError').textContent = error;
    $('startupError').hidden = !error;
  }

  let refreshRun = null;
  let refreshAgain = false;
  let refreshFull = false;
  /** Reload the model. A call made while one is in flight triggers one more run after it. */
  function refresh(lightweight = false) {
    refreshFull ||= !lightweight;
    if (refreshRun) { refreshAgain ||= !lightweight; return refreshRun; }
    refreshRun = (async () => {
      do {
        refreshAgain = false;
        const quick = !refreshFull;
        refreshFull = false;
        if (!state.st) setStartupStatus(true);
        try {
          setState(await call('refresh', { lightweight: quick }));
        } catch (err) {
          if (state.st) flash(err.message, 'error');
          else setStartupStatus(false, err.message);
        }
      } while (refreshAgain);
    })().finally(() => { refreshRun = null; });
    return refreshRun;
  }

  async function scan(scope = {}) {
    if (state.scanning) return;
    if (typeof scope === 'boolean') scope = { deep: scope };
    state.scanning = true;
    state.progress = { message: 'Scanning' };
    renderChrome();
    try {
      const res = await call('scan', { deep: state.deep, ...scope });
      setState(res.state);
      if (res.stopped) note('Scan stopped');
      else if (res.found) note(plural(res.found, 'new device'));
    } catch (err) { flash(err.message, 'error'); }
    state.scanning = false;
    state.stopping = false;
    state.progress = null;
    renderChrome();
    checkPins();
  }

  /** Apply a change, then do the follow-up the user used to do by hand. */
  async function applyAction(action, button, feedback) {
    const modal = state.modal;
    const diagnostic = modal && ['device', 'vm'].includes(modal.type);
    const report = (message, level) => {
      if (feedback && state.modal === modal) {
        feedback.hidden = false;
        feedback.dataset.level = level;
        feedback.textContent = message;
      } else flash(message, level === 'fail' ? 'error' : undefined);
    };
    if (button) { pending.add(button); button.disabled = true; }
    if (diagnostic) { modal.operation = { text: 'Applying change…', level: 'warn' }; renderModal(); }
    try {
      const res = await call('apply', action);
      if (!res.ok) {
        const message = res.cancelled ? 'Cancelled at the Windows prompt.' : res.error;
        if (diagnostic) modal.operation = { text: message, level: res.cancelled ? 'warn' : 'fail' };
        else report(message, res.cancelled ? 'warn' : 'fail');
        return false;
      }
      if (action.type === 'openVmnetEditor') return true;
      report(res.change?.summary || res.note || 'Done.', 'ok');
      const recheck = diagnostic && (modal.type === 'device' || action.type === 'restartVmwareNet');
      if (diagnostic) {
        if (modal.type === 'vm') modal.result = null;
        modal.operation = recheck ? { text: 'Change applied. Rechecking…', level: 'warn' } : { text: 'Change applied.', level: 'ok' };
        renderModal();
      }
      await refresh();
      if (action.type === 'addIp' && res.change && state.st.adapters.some((a) => a.ifIndex === action.ifIndex && a.up && !a.monitorOnly)) {
        scan({ ifIndex: action.ifIndex, deep: false });
      }
      if (recheck && state.modal === modal) await runModalCheck(true);
      checkPins();
      return true;
    } catch (err) {
      if (diagnostic) modal.operation = { text: err.message, level: 'fail' };
      else report(err.message, 'fail');
      return false;
    } finally {
      if (diagnostic && state.modal === modal) renderModal();
      if (button) { pending.delete(button); button.disabled = false; }
    }
  }

  function joinZone(segmentId, cidr) {
    const seg = state.st.segments.find((s) => s.id === segmentId);
    const adapter = seg && adapterOf(seg);
    if (!adapter) return;
    const [net, prefix] = cidr.split('/');
    const base = net.split('.').slice(0, 3).join('.');
    const used = new Set(state.st.devices.flatMap((d) => d.ips));
    let host = 250;
    while (host > 1 && used.has(`${base}.${host}`)) host -= 1;
    showIpSettings(adapter, { ip: `${base}.${host}`, prefix: Number(prefix) });
  }

  let checkingPins = false;
  async function checkPins() {
    if (checkingPins || !state.st || !state.st.pins.length || state.scanning) return;
    checkingPins = true;
    try {
      for (const r of await call('checkPins')) {
        const before = state.pins.get(r.id);
        if (before && before.level !== 'ok' && r.level === 'ok') note(`${r.ip} is reachable now.`);
        state.pins.set(r.id, r);
      }
      renderMap();
    } catch { /* the next round reports it */ } finally { checkingPins = false; }
  }

  async function togglePin(row) {
    const pin = pinOf(row);
    try {
      if (pin) { await call('removePin', { id: pin.id }); state.pins.delete(pin.id); }
      else await call('addPin', { mac: row.mac, ip: row.ip, segmentId: row.segmentId });
      await refresh(true);
      checkPins();
    } catch (err) { flash(err.message, 'error'); }
  }

  // -------------------------------------------------------------------- map

  const matches = (text) => !state.query.trim() || text.toLowerCase().includes(state.query.trim().toLowerCase());
  const deviceText = (d) => [d.isPlc ? 'PLC' : '', d.assetLabel, d.label, d.ips.join(' '), d.mac, d.vendor, ...Object.values(d.names), ...Object.values(d.hardware || {})].join(' ');
  const recentDevice = (d) => state.recentDevices.get(d.ifIndex + '|' + d.mac)?.change;
  const plcBadge = () => h('span.badge.plc-badge', {}, 'PLC');
  const requestFor = (device) => device?.mac ? state.addressRequests.get(`${device.segmentId}|${device.mac}`) : null;
  const requestLabel = (request) => request ? h('span.device-request', {}, `${request.type} request`) : null;
  const hostSight = (device) => device.seenFromHost ? h('span.device-request', {}, device.hostRequest ? `${device.hostRequest} seen by host` : 'Seen by host') : null;
  const eventTag = (d) => {
    const recently = recentDevice(d);
    return recently === 'new' ? h('span.device-event', {}, 'New') : recently === 'address' ? h('span.device-event', {}, 'IP changed') : null;
  };
  const freshInternet = (check) => check?.level === 'ok' && Date.now() - check.ts < 300000;
  function pcInternet(adapter) {
    if (!adapter?.up || adapter.pending || adapter.blockedPaths?.includes('internet')) return null;
    if (freshInternet(adapter.internet)) return { source: adapter.internet.source, label: 'Internet verified on this adapter' };
    if (adapter.ipv4Connectivity === 'Internet') {
      const addresses = adapter.ipv4.filter((address) => !address.linkLocal);
      return { source: addresses.length === 1 ? addresses[0].ip : null, label: 'Windows reports IPv4 internet on this adapter' };
    }
    return adapter.ipv6Connectivity === 'Internet' ? { source: null, label: 'Windows reports IPv6 internet on this adapter' } : null;
  }
  /** Seen from this PC (the adapter's own traffic or VMware NAT), or a test inside the guest. */
  function vmInternetHere(vm, nic) {
    if (!vm.running || nic.state !== 'ok' || nic.internetFailing) return false;
    if (freshInternet(nic.internet)) return true;
    if (!freshInternet(vm.internet)) return false;
    const { nicIndex, segmentId, source } = vm.internet;
    if (nicIndex == null) return nic.ips.includes(source);
    return nicIndex === nic.index && (!segmentId || segmentId === nic.segmentId) &&
      (!nic.ips.length || nic.ips.includes(source) || source?.includes(':'));
  }
  /* The dot after an address means one thing wherever it appears: this PC reaches it
     right now (filled) or that is not verified (a ring). Internet access is the globe. */
  const reachDot = (passed, label) => h('span.reach', { class: passed ? 'on' : '', role: 'img', 'aria-label': label, title: label });
  const deviceReach = (d) => {
    const reached = alive(d) && !d.foreign && !state.deviceIssues.has(d.id);
    return reachDot(reached, reached ? 'This PC reaches it' : 'Not verified from this PC');
  };
  const vmReach = (reached) => reachDot(reached, reached ? 'Answering, reachable from this PC' : 'Answering, in a different subnet from this PC');

  function onSubnet(ip, cidr) {
    if (!cidr || !isIp(ip)) return false;
    const [network, prefix] = cidr.split('/');
    if (!isIp(network)) return false;
    const number = (address) => address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0);
    const block = 2 ** (32 - Number(prefix));
    return Math.floor(number(ip) / block) === Math.floor(number(network) / block);
  }

  function canCommission(request) {
    return request?.canOffer !== false && request && state.st.adapters.some((a) =>
      a.ifIndex === request.ifIndex && a.kind === 'ethernet' && a.up && !a.monitorOnly && !a.gateways.length);
  }

  function requestSignature(modal) {
    const nic = modal?.type === 'vm' && state.st?.vms.find((v) => v.vmx === modal.vmx)?.nics.find((n) => n.index === modal.nicIndex);
    const request = requestFor(nic || modal);
    return request ? `${request.type}|${Boolean(canCommission(request))}` : '';
  }

  async function deviceMenu(event, device) {
    event.preventDefault();
    event.currentTarget.focus({ preventScroll: true });
    try {
      if (!await call('deviceMenu')) return;
      flash(`Identifying ${device.ip || device.label}…`);
      const result = await call('identify', { id: device.id, ip: device.ip });
      setState(result.state);
      flash(result.message);
    } catch (err) { flash(err.message, 'error'); }
  }

  /* One line: the name, then the address at full strength, then whether this PC reaches
     it. The maker is in the tooltip and in the dialog. */
  function deviceTile(d, list = state.list) {
    const watched = Boolean(pinOf({ mac: d.mac, ip: d.ip }));
    const ipv6Only = !d.ip && Boolean(d.ip6);
    const name = d.assetLabel || d.label;
    const unnamed = name === (d.ip || d.ip6);
    const conflict = state.deviceIssues.has(d.id);
    const request = requestFor(d);
    const address = d.ip || d.ip6 || (request ? '' : list ? '—' : 'no IPv4');
    // A conflict takes the dot's place: which of the two devices answers is not something to call reachable.
    const status = conflict ? list ? h('span.device-conflict', {}, 'IP conflict') : h('span.device-conflict', { role: 'img', title: 'IP conflict', 'aria-label': 'IP conflict' }, icon('warn'))
      : d.ip ? deviceReach(d) : null;
    const attrs = { 'data-live-key': d.id, 'data-focus': 'device-' + d.id, 'data-port': JSON.stringify([d.segmentId, d.id]), 'data-connection-kind': 'device',
      'aria-haspopup': 'menu', oncontextmenu: (event) => deviceMenu(event, d), onclick: (event) => {
        if (board.armed(event.currentTarget)) board.activate(event, requestTopologyConnection);
        else openDevice({ ip: d.ip, mac: d.mac, name, segmentId: d.segmentId });
      } };
    if (list) return h('button.device-list-row', attrs,
      h('span', {}, deviceMark(d), h('strong', {}, unnamed ? d.mac || (ipv6Only ? 'IPv6 device' : '—') : name), eventTag(d),
        d.assetLabel && d.label !== name && d.label !== address ? h('small', {}, d.label) : null),
      h('span', {}, address ? h('span.mono', { class: conflict ? 'conflict' : '' }, address) : null, requestLabel(request), status),
      h('span', {}, d.vendor && d.vendor !== name ? d.vendor : null),
      h('span', {}, hostSight(d) || (d.lastSeen ? ago(d.lastSeen) : 'Unverified')));
    return h('button.tile', {
      ...attrs,
      class: `${alive(d) ? 'on' : ''}${conflict ? ' alert' : ''}`,
      title: [name, d.vendor && d.vendor !== name ? d.vendor : null, conflict ? 'IP conflict' : null,
        d.recentlySeen ? null : d.lastSeen ? 'last seen ' + ago(d.lastSeen) : 'awaiting confirmation', watched ? 'watching' : null].filter(Boolean).join(' · '),
    }, deviceMark(d), h('span.label', { class: unnamed ? 'mono' + (conflict ? ' conflict' : '') : '' }, name),
      eventTag(d), watched ? icon('watch') : null,
      address && !unnamed ? h('span.n', { class: conflict ? 'conflict' : '' }, address) : null, requestLabel(request), hostSight(d), status);
  }

  function deviceList(devices) {
    return state.list && devices.length
      ? h('div.device-list', { 'data-live-key': 'device-list' }, h('div.device-list-row.device-list-head', { 'aria-hidden': 'true' },
        h('span', {}, 'Device'), h('span', {}, 'IP address'), h('span', {}, 'Vendor'), h('span', {}, 'Last seen')), devices.map((d) => deviceTile(d)))
      : null;
  }

  function deviceGroup(devices) {
    return state.list ? deviceList(devices) : h('div.tiles', { 'data-live-key': 'device-tiles' }, devices.map((d) => deviceTile(d)));
  }

  function mapDisclosure(key, title, build) {
    const open = state.openGroups.has(key) || Boolean(state.query.trim());
    return h('details.map-disclosure', { 'data-live-key': key, open, ontoggle: (event) => {
      const details = event.currentTarget;
      if (!details.isConnected) return;
      const body = details.lastElementChild;
      if (details.open && !body.hasChildNodes()) fill(body, build());
      if (state.query.trim()) return;
      if (details.open) state.openGroups.add(key);
      else state.openGroups.delete(key);
    } }, h('summary', { 'data-focus': key }, title), h('div.map-disclosure-body', {}, open ? build() : null));
  }

  /** One of this PC's own addresses on a network. A hand-added one can be taken away again. */
  function hostAddress(adapter, addr) {
    const kind = addr.temporary ? 'temporary' : addr.manual ? 'static' : addr.linkLocal ? 'local only' : adapter.dhcp ? 'DHCP' : null;
    return h('span.host-address', { 'data-live-key': addr.ip }, h('span.mono', {}, addr.ip), kind,
      addr.temporary ? h('button.icon-btn', { type: 'button', title: `Remove ${addr.ip} from ${adapter.name}`, 'aria-label': `Remove ${addr.ip} from ${adapter.name}`,
        onclick: (e) => applyAction({ type: 'removeIp', ifIndex: adapter.ifIndex, adapterGuid: adapter.guid, ip: addr.ip }, e.currentTarget) }, icon('close')) : null);
  }

  /** What this PC sees of one VM adapter's internet, in words. */
  function adapterInternetText(nic) {
    if (nic.internet) return `Internet verified ${ago(nic.internet.ts)}${nic.internet.via === 'nat' ? ' via NAT' : ''}`;
    if (nic.internetFailing) return 'No internet reply';
    if (nic.internetPath === 'none') return 'Host-only network, no internet route';
    return null;
  }

  const vmAddresses = (nic) => nic.addresses || nic.ips.map((ip) => ({ ip, prefix: null }));
  const addressText = (address) => Number.isInteger(address.prefix) ? address.ip + '/' + address.prefix : address.ip;
  const vmAddressList = (addresses) => addresses.length ? h('div.vm-address-list', {},
    addresses.map((address) => h('span.mono', {}, addressText(address)))) : null;

  function vmNicFacts(vm, nic) {
    const dead = nic.state === 'dead';
    const verified = vmInternetHere(vm, nic);
    const addresses = vmAddresses(nic);
    const internetSource = verified && (nic.internet?.source || (freshInternet(vm.internet) && vm.internet.source));
    const internetIp = !nic.addresses || addresses.some(({ ip }) => ip === internetSource) ? internetSource : null;
    const ipv4 = addresses.filter(({ ip }) => isIp(ip));
    const shown = [...new Set([internetIp, ...(ipv4.length ? ipv4 : addresses).map(({ ip }) => ip)].filter(Boolean))];
    const adapter = state.st.adapters.find((entry) => entry.segmentId === nic.segmentId);
    const assigned = vm.running ? shown.map((ip) => ({
      ip, observed: (nic.observedIps || nic.ips).includes(ip),
      local: adapter?.ipv4.some(({ cidr }) => onSubnet(ip, cidr)),
    })) : [];
    const detail = [dead ? nic.why : vm.running ? null : 'Powered off', addresses.length
      ? `Guest IPs ${addresses.map(addressText).join(', ')}` : vm.running && !dead ? 'Not answering right now' : null, vm.running && !dead ? adapterInternetText(nic) : null]
      .filter(Boolean).join('\n');
    return { dead, assigned, title: vm.name + '\n' + detail,
      quiet: dead ? 'not connected' : vm.running ? 'not answering' : vm.suspended ? 'suspended' : 'powered off' };
  }

  const vmAddressStatus = (address) => h('span.ip-status.vm-ip', {}, h('span.mono', {}, address.ip),
    address.observed ? vmReach(address.local) : reachDot(false, 'Assigned inside the VM'));

  function vmTile(vm, nic) {
    const { dead, assigned, title, quiet } = nic ? vmNicFacts(vm, nic) : { assigned: [], title: vm.name, quiet: 'No mapped adapter' };
    const addresses = assigned.map(vmAddressStatus);
    return h('button.tile.vm', {
      'data-live-key': `${vm.vmx}|${nic?.index ?? 'vm'}`,
      'data-focus': `vm-${vm.vmx}|${nic?.index ?? 'vm'}`,
      class: `${vm.running && !dead ? 'on' : ''}${dead ? ' dead' : ''}${addresses.length > 1 ? ' vm-tile-expanded' : ''}`,
      title,
      onclick: () => openVm(vm.vmx, nic?.index),
      oncontextmenu: vm.exists ? (event) => openVmHelperMenu(event, vm, nic?.index) : null,
    }, h('span.mark', {}, 'VM'), h('span.label', {}, vm.name, nic ? h('span.meta', {}, ` · adapter ${nic.index + 1}`) : null), requestLabel(requestFor(nic)),
      addresses.length > 1 ? h('span.vm-tile-addresses', {}, addresses) : addresses[0] || h('span.n.quiet', {}, quiet));
  }

  function topologyLink(from, to, seg, adapter) {
    const pc = from.kind === 'pc' || to.kind === 'pc';
    const internet = from.kind === 'internet' || to.kind === 'internet';
    const peer = from.kind === 'pc' || from.kind === 'internet' ? to : from;
    const vm = [from, to].find((node) => node.kind === 'vm');
    const plc = [from, to].find((node) => node.kind === 'plc');
    const valid = (node) => node.kind === 'pc' || node.kind === 'internet' || (node.kind === 'vm' ? node.nic.state === 'ok'
      : !node.device.seenFromHost && !state.deviceIssues.has(node.device.id));
    const addresses = (node) => node.kind === 'vm' ? node.nic.ips : isIp(node.ip) ? [node.ip] : [];
    const fromIps = addresses(from);
    const toIps = addresses(to);
    const remote = pc ? internet ? 'internet' : peer.ip : null;
    const blocked = remote && adapter?.blockedPaths?.includes(remote);
    let connected = false;
    if (seg.up && !blocked && valid(from) && valid(to)) {
      if (internet) connected = pc ? Boolean(pcInternet(adapter)) : Boolean(peer.online);
      else if (pc) connected = addresses(peer).some((ip) => adapter?.ipv4.some(({ cidr }) => onSubnet(ip, cidr)));
      else if (fromIps.length && toIps.length) {
        const targetSubnet = deviceSubnet((plc || (from.device ? from : to)).device);
        connected = fromIps.some((a) => toIps.some((b) => {
          const subnet = targetSubnet || adapter?.ipv4.find(({ cidr }) => onSubnet(a, cidr))?.cidr || a.split('.').slice(0, 3).join('.') + '.0/24';
          const secondSubnet = from.device && deviceSubnet(to.device);
          return onSubnet(a, subnet) && onSubnet(b, subnet) && (!secondSubnet || onSubnet(a, secondSubnet));
        }));
      }
    }
    // Both addresses known, on the same cable, but not in one subnet: they cannot talk yet.
    const otherSubnet = seg.up && !blocked && !connected && !internet && valid(from) && valid(to) &&
      (pc ? addresses(peer).length > 0 && adapter?.ipv4.length > 0 : fromIps.length > 0 && toIps.length > 0);
    const failing = internet && seg.up && vm?.nic.state === 'ok' && Boolean(vm.nic.internetFailing);
    const unknown = seg.up && !blocked && !connected && !otherSubnet && from.nic?.state !== 'dead' && to.nic?.state !== 'dead' &&
      ((internet && !failing && vm?.nic.internetPath !== 'none' && (!pc || adapter?.pending || adapter?.gateways.length || adapter?.ipv6Connectivity === 'Internet')) ||
        (!internet && ((vm && vm.nic.state === 'ok' && (!from.ip || !to.ip)) || (plc && (state.deviceIssues.has(plc.device.id) || !plc.ip)))));
    return { connected, blocked, unknown, otherSubnet, failing, pc, internet, peer, vm, plc, remote };
  }

  function windowsPathAction(adapter, remote, enabled) {
    return { type: 'setPathBlocked', adapterGuid: adapter.guid, enabled, scope: remote === 'internet' ? 'internet' : 'peer',
      ...(remote === 'internet' ? {} : { ip: remote }) };
  }

  /** Something that cuts a connection: say what it does, and ask before doing it. */
  function confirmTopologyChange(title, detail, label, action, afterChange) {
    const output = h('p.change-result.workflow-feedback', { role: 'status', hidden: true });
    const confirm = h('button.btn.primary.danger', { onclick: async (event) => {
      const control = event.currentTarget;
      if (await applyAction(action, control, output) && control.isConnected) {
        closeModal();
        afterChange?.();
      }
    } }, label);
    toolModal('tool', title, h('div.workflow', {}, h('p', {}, detail), output,
      h('div.actions', {}, h('button.btn', { onclick: () => closeModal() }, 'Cancel'), confirm)));
  }

  function toggleAdapter(adapter, button) {
    const action = { type: 'setAdapterEnabled', adapterGuid: adapter.guid, enabled: adapter.status === 'Disabled' };
    if (action.enabled) applyAction(action, button);
    else confirmTopologyChange(`Disconnect all on ${adapter.name}`, 'This turns off the Windows adapter and interrupts traffic using it. Reconnect the adapter here or from History.', 'Disconnect all', action, () => {
      state.openGroups.add('disconnected');
      renderMap();
    });
  }

  async function changeWindowsLink(adapter, remote, blocked, button) {
    if (await applyAction(windowsPathAction(adapter, remote, blocked), button)) {
      state.results.clear();
      if (!blocked && remote === 'internet') updateInternetDots();
      closePopover();
    }
  }

  function disconnectTopologyLink(link, from, to, adapter) {
    if (link.pc && adapter?.guid && link.remote) {
      const detail = link.internet ? `This blocks this PC’s Internet traffic through ${adapter.name}. Local connections can stay active.`
        : `This blocks traffic between this PC and ${link.peer.name} (${link.remote}) through ${adapter.name}.`;
      confirmTopologyChange(link.internet ? `Disconnect this PC from the Internet` : `Disconnect ${link.peer.name} from this PC`,
        detail, 'Disconnect', windowsPathAction(adapter, link.remote, true), () => state.results.clear());
      return;
    }
    const vm = link.vm;
    if (vm?.vm.running && !vm.vm.encrypted) {
      confirmTopologyChange(`Disconnect ${vm.name}`, `This disconnects adapter ${vm.nic.index + 1} and stops all traffic through that VM adapter.`,
        'Disconnect adapter', { type: 'setNicConnected', vmx: vm.vm.vmx, nic: vm.nic.index, connected: false, live: true });
      return;
    }
    toolModal('tool', `Disconnect ${from.name} ↔ ${to.name}`, h('p', {}, vm
      ? `Open VMware Workstation and clear Connected on adapter ${vm.nic.index + 1}.` : 'Use the PLC engineering tool or managed switch to disconnect this link.'));
  }

  function linkIndication(link, seg) {
    if (link.failing) return 'No reply from the Internet';
    return link.blocked ? 'Blocked' : link.connected ? link.internet ? 'Online' : 'On the same subnet'
      : link.otherSubnet ? 'In different subnets' : link.unknown ? 'Not verified'
        : link.internet && seg.up && (link.pc || link.vm?.nic.internetPath === 'none') ? 'No route seen' : 'Not connected';
  }

  /** What can be done about the connection between two devices, opened next to the second one. */
  function manageTopologyLink(link, from, to, seg, adapter, anchor) {
    const { pc, internet, vm, plc, peer } = link;
    // Most choices lead to a dialog, so the popover makes way for it; a change made in place keeps it open until it is done.
    const go = (label, action, danger) => h('button.btn', { class: danger ? 'danger' : '', onclick: () => { closePopover(); action(); } }, label);
    const stay = (label, action) => h('button.btn', { onclick: (event) => action(event.currentTarget) }, label);
    const deviceRow = (node) => ({ ip: node.ip, mac: node.device?.mac, name: node.name, segmentId: seg.id });
    const device = [from, to].find((node) => node.device);
    const request = requestFor(device?.device);
    const actions = [];
    if (pc && vm?.vm.running && adapter?.guid && seg.up && !adapter.pending && vm.nic.state === 'ok' && !link.blocked && !link.connected) {
      if (isIp(vm.ip) && adapter.ipv4Enabled !== false && !adapter.monitorOnly) {
        actions.push(go('Add temporary IP to this PC', () => showHostTemporaryIpForVm(adapter, vm)));
      }
    }
    if (pc && !internet && peer.ip) actions.push(go('Check connection', () => openDevice(deviceRow(peer))));
    if (pc && internet && adapter) actions.push(go('Check this adapter', () => showHost(adapter)));
    if (link.blocked && adapter?.guid) actions.push(stay('Reconnect', (button) => changeWindowsLink(adapter, link.remote, false, button)));
    if (vm?.vm.running) {
      const destination = vm === from ? to : from;
      if (!internet && destination.device && isIp(destination.ip) && !state.deviceIssues.has(destination.device.id)) {
        actions.push(go('Connect to VM', () => showVmConnection(vm.vm, vm.nic.index, { deviceId: destination.device.id }, destination.name)));
      } else if (pc && adapter?.guid && adapter.ipv4.length && !link.blocked) {
        actions.push(go('Connect to VM', () => showVmConnection(vm.vm, vm.nic.index, { hostAdapterGuid: adapter.guid }, 'This PC')));
      }
      if (!internet && isIp(destination.ip)) actions.push(go('Test from the VM', () => showGuest(destination.ip, destination.device, [vm.vm])));
      if (internet) actions.push(go('Connect VM to Internet', () => showVmInternetTest(vm.vm, vm.nic.index, true)));
      if (vm.nic.runtimeConnected === false && !vm.vm.encrypted) {
        actions.push(stay('Reconnect VM adapter', async (button) => {
          if (await applyAction({ type: 'setNicConnected', vmx: vm.vm.vmx, nic: vm.nic.index, connected: true, live: true }, button)) closePopover();
        }));
      }
    }
    if (pc && adapter?.guid && adapter.ipv4Enabled !== false) actions.push(go('IP settings', () => showIpSettings(adapter)));
    if (pc && plc) {
      const zone = seg.subnets.find((entry) => entry.cidr === plc.device.subnet);
      if (zone?.notice?.canJoin) actions.push(go('Add temporary IP', () => joinZone(seg.id, zone.cidr)));
    }
    if (vm) actions.push(go('VM adapter settings', () => openVm(vm.vm.vmx, vm.nic.index)));
    if (device) actions.push(go(device.kind === 'plc' ? 'PLC details' : 'Device details', () => openDevice(deviceRow(device))));
    if (canCommission(request)) actions.push(go('Commission this device', () => showCommission(request)));
    if (link.connected) actions.push(go('Disconnect', () => disconnectTopologyLink(link, from, to, adapter), true));
    const via = link.connected || (link.unknown && internet && vm && seg.kind === 'nat') ? ' ' + networkPath(seg, link) : '';
    const instructions = !pc && !vm && plc ? 'Configure this link in the PLC engineering tool or on the managed switch.'
      : vm?.vm.encrypted && vm.nic.state === 'dead' ? 'Use Connected in VMware Workstation to reconnect this adapter.'
        : internet && vm && seg.kind === 'nat' ? 'This VM uses VMware NAT for this path. Its Internet test runs inside the guest.' : null;
    const alternate = internet && vm ? guestInternetOnAnotherAdapter(vm) : null;
    showPopover(anchor, `${graphLabel(from)} ↔ ${graphLabel(to)}`, [h('p', {}, linkIndication(link, seg) + via + '.'),
      alternate ? h('p', {}, alternateInternetLabel(alternate.vm, alternate.segment) + '.') : null,
      instructions ? h('p', {}, instructions) : null, actions.length ? h('div.popover-actions', {}, actions) : null]);
  }

  const vmNicKey = (vm, nic) => JSON.stringify([vm.vmx, nic.index]);
  const graphLabel = (node) => node.kind === 'vm' && node.multiple ? node.name + ' (adapter ' + (node.nic.index + 1) + ')' : node.name;
  const pairKey = (from, to) => JSON.stringify([from.id, to.id].sort());
  const portKey = (seg, node) => node.kind === 'internet' ? 'internet' : JSON.stringify([seg.id, node.id]);
  const internetNode = { id: 'internet', kind: 'internet', name: 'Internet' };
  const networkPath = (seg, link) => seg.kind === 'nat' && link.vm ? 'via VMware NAT'
    : link.plc && link.internet ? 'observed on ' + shortName(seg.label) : 'via ' + shortName(seg.label);
  const alternateInternetLabel = (vm, seg) => `Internet via adapter ${vm.nic.index + 1} (${seg.kind === 'nat' ? 'VMware NAT' : shortName(seg.label)})`;
  const deviceSubnet = (device) => {
    const advertised = device?.identity?.profinet;
    return advertised && advertised.ip === device.ip && Number.isInteger(advertised.prefix) ? `${device.ip}/${advertised.prefix}` : device?.subnet;
  };

  function topologyEndpoint(port) {
    if (port === internetNode.id) return { node: internetNode };
    const st = state.st;
    const [segmentId, id] = JSON.parse(port);
    const seg = st.segments.find((entry) => entry.id === segmentId);
    if (!seg) return {};
    const adapter = adapterOf(seg);
    const nics = st.vms.filter((vm) => vm.exists).flatMap((vm) => vm.nics.filter((nic) => nic.segmentId === seg.id).map((nic) => [vm, nic]));
    const { pc, guests } = topologyNodes(adapter, nics, []);
    const device = st.devices.find((d) => d.id === id && d.segmentId === seg.id && d.role !== 'vm' && seenOnMap(d));
    return { seg, adapter, node: (id === pc.id && adapter ? pc : guests.find((guest) => guest.id === id)) || (device && topologyDevice(device)) };
  }

  function requestTopologyConnection(origin, destination, trigger) {
    const first = topologyEndpoint(origin);
    const second = topologyEndpoint(destination);
    let from = first.node;
    let to = second.node;
    if (!from || !to) return;
    const guest = [from, to].find((node) => node.kind === 'vm');
    if (guest && [from, to].includes(internetNode)) return showVmInternetTest(guest.vm, guest.nic.index, true);
    const otherGuest = from === guest ? to : from;
    if (guest?.vm.running && otherGuest.kind === 'vm') {
      if (otherGuest.vm.vmx === guest.vm.vmx) return;
      return showVmConnection(guest.vm, guest.nic.index, { targetVmx: otherGuest.vm.vmx, targetNicIndex: otherGuest.nic.index }, otherGuest.name);
    }
    const target = first.node.device ? first : second.node.device ? second : null;
    const { seg, adapter } = guest && target ? target : first.seg ? first : second;
    if (guest && target) {
      const matching = guest.vm.nics.filter((nic) => nic.state === 'ok' && nic.segmentId === seg.id);
      const nic = matching.find((entry) => entry.ips.some((ip) => onSubnet(ip, deviceSubnet(target.node.device)))) ||
        matching.find((entry) => entry === guest.nic) || matching[0];
      if (!nic && guest.nic.segmentId !== seg.id) {
        if (guest.vm.running && isIp(target.node.ip) && !state.deviceIssues.has(target.node.device.id)) {
          return showVmConnection(guest.vm, guest.nic.index, { deviceId: target.node.device.id }, target.node.name);
        }
        showPopover(trigger, `${guest.name} ↔ ${target.node.name}`, [h('p', {}, `Connect a VM adapter to ${shortName(seg.label)} to reach this device.`),
          h('button.btn', { onclick: () => { closePopover(); openVm(guest.vm.vmx, guest.nic.index); } }, 'VM adapter settings')]);
        return;
      }
      from = target.node;
      to = nic ? { ...guest, id: vmNicKey(guest.vm, nic), nic, ip: nic.ips[0] } : guest;
    } else if (from.kind === 'internet' || (from.kind === 'pc' && to.kind !== 'internet')) [from, to] = [to, from];
    const host = [first, second].find((entry) => entry.node.kind === 'pc');
    if (guest?.vm.running && host?.adapter?.ipv4.length && guest.nic.segmentId !== host.seg.id) {
      return showVmConnection(guest.vm, guest.nic.index, { hostAdapterGuid: host.adapter.guid }, 'This PC');
    }
    if (!state.topologyPairs.has(seg.id)) state.topologyPairs.set(seg.id, new Map());
    const pairs = state.topologyPairs.get(seg.id);
    const id = pairKey(from, to);
    if (!pairs.has(id)) pairs.set(id, [from.id, to.id]);
    render();
    const link = topologyLink(from, to, seg, adapter);
    if (guest?.vm.running && target && isIp(target.node.ip) && !link.connected && !state.deviceIssues.has(target.node.device.id)) {
      return showVmConnection(guest.vm, to.nic.index, { deviceId: target.node.device.id }, target.node.name);
    }
    manageTopologyLink(link, from, to, seg, adapter, trigger);
  }

  /** Start a connection from this device: drag it to another, or click it and then the other. */
  function topologyPort(node) {
    const label = 'Connect from ' + graphLabel(node);
    return h('button.icon-btn.topology-port', { type: 'button', title: label + ': drag to another device, or click and then click the other device', 'aria-label': label,
      onfocus: board.schedule, onblur: board.schedule,
      onpointerdown: board.start, onpointermove: board.move,
      onpointerup: (event) => board.finish(event, requestTopologyConnection), onpointercancel: board.stopGesture,
      onclick: (event) => board.activate(event, requestTopologyConnection, true),
    }, icon('link'));
  }

  /* The board uses each card's verified peers to draw its connections. */
  function nodeCard(node, port, reach, { mark, name, sub, title, open, menu, status, net }) {
    const peers = [...(reach.get(port) || [])];
    const lines = [sub].flat(Infinity).filter(Boolean);
    return h('article.topology-device', { 'data-live-key': node.id, 'data-kind': node.kind },
      h('div.topology-node', { class: node.kind + '-node', 'data-port': port, 'data-peers': JSON.stringify(peers), 'data-connection-kind': node.device ? 'device' : node.kind,
        'data-internet-via-other-network': net?.viaOtherNetwork, title,
        onclick: (event) => {
          if (event.target.closest('.icon-btn') || board.didDrag(event.currentTarget)) return;
          if (board.armed(event.currentTarget)) board.activate(event, requestTopologyConnection);
          else open();
        },
        oncontextmenu: menu, onpointerenter: board.hover, onpointerleave: board.hover,
        onpointerdown: node.kind === 'vm' ? (event) => { if (!event.target.closest('.icon-btn')) board.start(event); } : null,
        onpointermove: node.kind === 'vm' ? board.move : null,
        onpointerup: node.kind === 'vm' ? (event) => board.finish(event, requestTopologyConnection) : null,
        onpointercancel: node.kind === 'vm' ? board.stopGesture : null },
      mark,
      h('div.node-main', {},
        h('button.node-name', { type: 'button', 'data-focus': 'node-' + port, onfocus: board.schedule, onblur: board.schedule }, name),
        lines.length ? h('div.node-sub', {}, lines) : null),
      h('div.node-actions', {}, status,
        net ? h('span.net-mark', { class: net.state, role: 'img', title: net.label, 'aria-label': net.label }, icon('internet')) : null,
        topologyPort(node))));
  }

  /** What each device on a diagram can talk to right now, from the connections that work. */
  function reachOf(links) {
    const reach = new Map();
    const add = (a, b) => { if (!reach.has(a)) reach.set(a, new Set()); reach.get(a).add(b); };
    for (const entry of links) {
      if (!topologyLink(entry.from, entry.to, entry.seg, entry.adapter).connected) continue;
      add(entry.origin, entry.target);
      add(entry.target, entry.origin);
    }
    return reach;
  }

  /** The board holds the cards; topology-board.js draws the cable over them. */
  function topologyBoard(content) {
    const preview = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    preview.setAttribute('class', 'topology-preview');
    preview.setAttribute('data-live-key', 'topology-preview');
    preview.setAttribute('data-live-static', '');
    preview.setAttribute('aria-hidden', 'true');
    return h('div.topology-board', { 'data-live-key': 'board' }, content, preview);
  }

  function topologyDevice(device) {
    return { id: device.id, kind: device.isPlc ? 'plc' : 'device', name: device.assetLabel || device.label, device,
      ip: device.ip, online: freshInternet(device.internet) };
  }

  function topologyNodes(adapter, nics, devices) {
    const pc = { id: 'pc', kind: 'pc', name: 'This PC', ip: adapter?.ipv4[0]?.ip, online: Boolean(pcInternet(adapter)) };
    const running = nics.filter(([vm]) => vm.running);
    const guestNames = Map.groupBy(running, ([vm]) => vm.name);
    const guests = running.map(([vm, nic]) => ({
      id: vmNicKey(vm, nic), kind: 'vm', name: vm.name, vm, nic, ip: nic.ips[0], online: vmInternetHere(vm, nic),
      multiple: guestNames.get(vm.name).length > 1,
    })).sort((a, b) => state.vmOrder.get(a.id) - state.vmOrder.get(b.id));
    const plcs = devices.filter((device) => device.isPlc).map(topologyDevice);
    return { pc, guests, plcs };
  }

  function guestInternetOnAnotherAdapter(node) {
    if (node.kind !== 'vm' || node.online) return null;
    const nic = node.vm.nics.find((entry) => entry !== node.nic && vmInternetHere(node.vm, entry));
    const segment = nic && state.st.segments.find((entry) => entry.id === nic.segmentId && entry.up);
    return segment ? { segment, vm: { ...node, id: vmNicKey(node.vm, nic), nic, ip: nic.ips[0], online: true } } : null;
  }

  /** The nodes of one network and the connections between them, each once. */
  function topologyModel(seg, adapter, nics, devices) {
    const { pc, guests, plcs } = topologyNodes(adapter, nics, devices);
    const internet = internetNode;
    const peers = new Map([...(adapter ? [pc] : []), ...guests, ...plcs].map((node) => [node.id, node]));
    const extras = new Map();
    for (const [source, target] of state.topologyPairs.get(seg.id)?.values() || []) {
      if (!peers.has(source) || (target !== internet.id && !peers.has(target))) continue;
      if (!extras.has(source)) extras.set(source, []);
      extras.get(source).push(target === internet.id ? internet : peers.get(target));
    }

    const canRoute = seg.kind === 'physical' && adapter?.up;
    const pcInternetRoute = adapter && (pc.online || adapter.gateways.length || adapter.blockedPaths?.includes('internet') || canRoute || extras.get(pc.id)?.includes(internet));
    const internetPossible = (node) => node.online || (node.kind === 'vm' && (seg.kind === 'nat' || pcInternetRoute)) ||
      (node.kind === 'plc' && isIp(node.device.identity?.profinet?.gateway) && node.device.identity.profinet.gateway !== '0.0.0.0');
    const autoGuests = (plc) => guests.filter((vm) => vm.nic.state === 'ok' && vm.nic.ips.some((ip) => onSubnet(ip, deviceSubnet(plc.device))) && onSubnet(plc.ip, deviceSubnet(plc.device)));
    // origin and target are the cards the two ends are shown on. A VM whose Internet runs
    // through its adapter on another network still counts as reaching it from this card.
    const links = [];
    const seen = new Set();
    function link(from, to, linkSeg = seg, origin = portKey(seg, from), vmWide = false) {
      const target = portKey(linkSeg, to);
      const key = JSON.stringify([origin, target]);
      if (seen.has(key)) return;
      seen.add(key);
      links.push({ key, from, to, seg: linkSeg, adapter: adapterOf(linkSeg), origin, target, vmWide });
    }
    if (adapter && pcInternetRoute) link(pc, internet);
    for (const node of [...guests, ...plcs]) {
      if (adapter) link(node, pc);
      const alternate = guestInternetOnAnotherAdapter(node);
      if (alternate) link(alternate.vm, internet, alternate.segment, portKey(seg, node));
      else if (node.kind === 'vm' && !node.online && freshInternet(node.vm.internet) &&
          !node.vm.nics.some((nic) => nic.index === node.vm.internet.nicIndex && (nic.internetFailing || nic.state !== 'ok'))) {
        link({ ...node, online: true }, internet, seg, portKey(seg, node), true);
      }
      else if (internetPossible(node)) link(node, internet);
      if (node.kind === 'plc') for (const guest of autoGuests(node)) link(node, guest);
      for (const peer of extras.get(node.id) || []) link(node, peer);
    }
    const hasDevices = guests.length > 0 || plcs.length > 0;
    return { pc, guests, plcs, links, hasDevices, pcInternetRoute };
  }

  /* The Internet sits above the cable; this PC, the running VM adapters and the PLCs hang from it. */
  function adapterTopology(seg, adapter, nics, devices) {
    const { pc, guests, plcs, links, hasDevices, pcInternetRoute } = topologyModel(seg, adapter, nics, devices);
    const reach = reachOf(links);
    const online = pcInternet(adapter);
    const internetLinks = new Map(links.filter((entry) => entry.target === internetNode.id).map((entry) => [entry.origin, entry]));
    const verifiedHere = [...internetLinks.values()].some((entry) => !entry.vmWide && entry.seg.id === seg.id && reach.get(entry.origin)?.has(internetNode.id));
    const top = pcInternetRoute || hasDevices ? h('div.topology-top', { 'data-live-key': 'top' }, nodeCard(internetNode, internetNode.id, reach, {
      mark: icon('internet'), name: 'Internet',
      title: adapter ? `Check this PC’s internet on ${adapter.name}` : 'Check this PC’s internet',
      sub: [verifiedHere || adapter?.blockedPaths?.includes('internet') ? null : 'Unverified',
        adapter?.blockedPaths?.includes('internet') ? h('span.device-conflict', {}, 'disconnected from this PC') : null],
      status: adapter ? reachDot(Boolean(online), online ? online.label : 'This PC’s internet is not verified on this adapter') : null,
      open: () => showHost(adapter),
    })) : null;
    const internetOf = (port, node) => {
      const entry = internetLinks.get(port);
      const connected = entry && reach.get(port)?.has(internetNode.id);
      const alternate = connected && entry.vmWide ? 'Internet verified for this VM'
        : connected && entry.from.id !== node.id ? alternateInternetLabel(entry.from, entry.seg) : null;
      const viaOtherNetwork = connected && (entry.vmWide || entry.seg.id !== seg.id);
      if (node.kind === 'vm' && node.nic.internetFailing) {
        return { state: 'failing', label: ['No reply to Internet attempts on this adapter', alternate].filter(Boolean).join('. '), alternate, viaOtherNetwork };
      }
      if (connected) {
        const label = online?.label && node.kind === 'pc' ? online.label
          : node.kind === 'vm' ? 'Internet verified on this VM adapter' : 'Internet verified for this device';
        return { state: 'on', label: alternate || label, alternate, viaOtherNetwork };
      }
      if (!entry || !topologyLink(entry.from, entry.to, entry.seg, entry.adapter).unknown) return null;
      return { state: 'unverified', label: node.kind === 'pc' ? 'Internet not verified on this adapter. Click Internet to check it.'
        : node.kind === 'vm' ? 'Internet unverified on this VM adapter. Use its link button, then choose Internet to test from inside the VM.'
          : 'Internet not verified for this device.' };
    };
    const settable = adapter?.guid && adapter.ipv4Enabled !== false;
    const host = adapter ? nodeCard(pc, portKey(seg, pc), reach, {
      net: internetOf(portKey(seg, pc), pc),
      mark: icon('monitor'), name: 'This PC',
      title: settable ? `IP settings for ${adapter.name}` : null,
      sub: adapter.ipv4.length ? adapter.ipv4.map((address) => hostAddress(adapter, address)) : 'No IPv4 address',
      open: () => { if (settable) showIpSettings(adapter); },
    }) : null;
    const deviceCard = (node) => {
      const port = portKey(seg, node);
      const cut = adapter && topologyLink(node, pc, seg, adapter).blocked ? h('span.device-conflict', {}, 'disconnected from this PC') : null;
      if (node.kind === 'vm') {
        const facts = vmNicFacts(node.vm, node.nic);
        const net = internetOf(port, node);
        return nodeCard(node, port, reach, {
          net, mark: h('span.mark', {}, 'VM'), name: [node.name, node.vm.nics.length > 1 ? h('span.meta', {}, ` · adapter ${node.nic.index + 1}`) : null],
          title: facts.title + '\nDrag to a device or the Internet to manage the connection.',
          sub: [facts.assigned.length ? facts.assigned.map(vmAddressStatus) : facts.quiet,
            net?.alternate ? h('span', {}, net.alternate) : null, requestLabel(requestFor(node.nic)), cut],
          open: () => openVm(node.vm.vmx, node.nic.index),
          menu: node.vm.exists ? (event) => openVmHelperMenu(event, node.vm, node.nic.index) : null,
        });
      }
      const d = node.device;
      const conflict = state.deviceIssues.has(d.id);
      const request = requestFor(d);
      const address = d.ip || d.ip6;
      return nodeCard(node, port, reach, {
        net: internetOf(port, node), mark: deviceMark(d), name: node.name === address ? d.mac || 'Controller' : node.name, menu: (event) => deviceMenu(event, d),
        title: [node.name, d.vendor && d.vendor !== node.name ? d.vendor : null].filter(Boolean).join(' · '),
        sub: [address ? h('span.ip-status', {}, h('span.mono', { class: conflict ? 'conflict' : '' }, address),
          conflict ? h('span.device-conflict', {}, 'IP conflict') : d.ip ? deviceReach(d) : null) : request ? null : 'no IPv4',
        requestLabel(request), hostSight(d), eventTag(d), cut, pinOf(d) ? 'watching' : null],
        open: () => openDevice({ ip: d.ip, mac: d.mac, name: node.name, segmentId: seg.id }),
      });
    };
    if (!top && !host && !hasDevices) return null;
    return h('section.adapter-topology', { 'data-live-key': 'topology-' + seg.id, 'aria-label': shortName(seg.label) + ' connections' },
      topologyBoard([top, h('div.topology-row', { 'data-live-key': 'row' }, host, guests.map(deviceCard), plcs.map(deviceCard))]));
  }

  function closeMenus(except) {
    if (!except) state.openMenu = null;
    for (const menu of document.querySelectorAll('details.menu[open]')) if (menu !== except) menu.open = false;
  }

  /** A network's less frequent actions, behind one button on its band. */
  function networkMenu(seg, adapter) {
    if (!adapter) return null;
    const item = (label, action, attrs = {}) => h('button.btn', { type: 'button', ...attrs, onclick: (event) => { closeMenus(); action(event.currentTarget); } }, label);
    const power = adapter.guid && (adapter.up || adapter.status === 'Disabled');
    const items = [
      adapter.guid && adapter.ipv4Enabled !== false ? item('IP settings', () => showIpSettings(adapter), { 'data-focus': 'ip-settings-' + seg.id }) : null,
      // Stays open while it switches, so the new state can be seen.
      h('button.btn', { type: 'button', role: 'switch', 'aria-checked': String(Boolean(adapter.monitorOnly)), 'data-focus': 'monitor-' + seg.id,
        title: 'Listen on this adapter without sending discovery probes or checks',
        onclick: async () => {
          try {
            const next = await call('setMonitorOnly', { ifIndex: adapter.ifIndex, enabled: !adapter.monitorOnly });
            state.results.clear();
            setState(next);
          } catch (err) { flash(err.message, 'error'); }
        } }, 'Monitor only', h('span.switch')),
      power ? h('hr') : null,
      power ? adapter.status === 'Disabled' ? item('Reconnect adapter', (button) => toggleAdapter(adapter, button), { 'data-focus': 'toggle-all-' + seg.id })
        : item('Disconnect all', (button) => toggleAdapter(adapter, button), { class: 'danger', 'data-focus': 'toggle-all-' + seg.id }) : null,
    ];
    return h('details.menu', { open: state.openMenu === seg.id, ontoggle: (event) => {
      if (event.currentTarget.open) { state.openMenu = seg.id; closeMenus(event.currentTarget); }
      else if (state.openMenu === seg.id) state.openMenu = null;
    } }, h('summary.btn.small.ghost.icon-only', { 'data-focus': 'menu-' + seg.id, title: `More for ${shortName(seg.label)}`, 'aria-label': `More for ${shortName(seg.label)}` }, icon('more')),
    h('div.menu-items', {}, items));
  }

  function network(seg, devices, nics, issues) {
    const adapter = adapterOf(seg);
    const collapsed = state.collapsed.has(seg.id);
    if (state.query.trim() && !devices.length && !nics.length) return null;
    const present = devices.filter((d) => seg.up && seenOnMap(d));
    const previous = devices.filter((d) => !seg.up || !seenOnMap(d));
    const plcs = present.filter((d) => d.isPlc);
    const previousPlcs = previous.filter((d) => d.isPlc);
    const previousDevices = previous.filter((d) => !d.isPlc);
    const connectedVms = nics.filter(([vm, nic]) => seg.up && vm.running && nic.state === 'ok');
    const otherVms = nics.filter(([vm]) => !vm.running);
    const bySubnet = Map.groupBy(present.filter((d) => !d.isPlc), (d) => d.subnet);

    const zones = seg.subnets.map((zone) => {
      const here = bySubnet.get(zone.cidr) || [];
      if (!here.length) return null;
      return h('div.zone', { 'data-live-key': zone.cidr },
        h('div.zone-head', { id: 'subnet-' + seg.id + '-' + zone.cidr, tabindex: '-1' },
          h('span.gnum', {}, zone.cidr),
          here.length !== present.length ? h('span.note', {}, plural(here.length, 'device')) : null),
        zone.notice ? h('div.subnet-notice', {}, icon('warn'), h('strong', {}, zone.notice.summary),
          zone.notice.next ? h('span.next', {}, zone.notice.next) : null,
          zone.notice.canJoin ? h('button.btn.small', { onclick: () => joinZone(seg.id, zone.cidr) }, 'Add temporary IP') : null) : null,
        deviceGroup(here));
    });
    const unknown = bySubnet.get(null) || [];
    if (unknown.length) {
      zones.push(h('div.zone', { 'data-live-key': 'no-ipv4' }, h('div.zone-head', {}, h('span.ztitle', {}, 'No IPv4 address')),
        deviceGroup(unknown)));
    }
    if (previousDevices.length) zones.push(mapDisclosure('previous-' + seg.id, 'Previously seen devices (' + previousDevices.length + ')', () => deviceGroup(previousDevices)));
    const shown = zones.filter(Boolean);
    const physical = seg.kind === 'physical';
    const localOnly = adapter?.ipv4.length > 0 && adapter.ipv4.every((address) => address.linkLocal);
    const waitingForDhcp = adapter?.dhcp && adapter.ipv4.length === 0;
    const linkText = !seg.up ? adapter?.status === 'Disabled' ? 'Adapter off' : 'Disconnected' : adapter?.pending ? 'Checking IP'
      : localOnly ? 'Link-local IP' : waitingForDhcp ? 'Waiting for DHCP' : 'Link up';
    const linkTone = !seg.up ? '' : waitingForDhcp || localOnly || adapter?.pending ? 'st-testing' : 'st-open';
    // On a physical network the adapter's model is in the name's tooltip; what matters day to day is where VMs plug in.
    const about = physical ? seg.vmnets.length ? 'Bridged · ' + seg.vmnets.map((n) => `VMnet${n}`).join(', ') : '' : kindOf(seg);
    const counts = [present.length ? plural(present.length, 'device') : null, connectedVms.length ? plural(connectedVms.length, 'VM adapter') : null].filter(Boolean).join(' · ');
    return h('section.net', { 'data-live-key': seg.id, class: `${collapsed ? 'collapsed' : ''}${seg.up ? '' : ' down'}`, pc: pcOf(seg) },
      h('header.net-head', {},
        h('button.net-disclosure', { id: 'network-' + seg.id, 'aria-expanded': String(!collapsed), 'data-focus': 'band-' + seg.id, onclick: () => { if (collapsed) state.collapsed.delete(seg.id); else state.collapsed.add(seg.id); renderMap(); } },
          h('span.chev'),
          h('span.net-name', { title: physical && seg.sub ? seg.label + ' · ' + seg.sub : seg.label }, shortName(seg.label)),
          physical ? h('span.badge', { class: linkTone }, linkText) : null,
          adapter?.monitorOnly ? h('span.badge', { title: 'Listening only: no discovery probes or checks are sent on this adapter' }, 'Monitor only') : null,
          about ? h('span.net-note', { title: physical ? about : seg.sub }, about) : null,
          counts ? h('span.net-count', {}, counts) : null),
        // What is wrong here is the one filled colour on the band.
        issues.length ? h('button.badge.issue', { class: issues.some((issue) => issue.level === 'fail') ? 'st-hold' : 'st-testing',
          'data-focus': 'issues-' + seg.id, title: `Connection issues on ${seg.label}`, onclick: () => showAdapterIssues(seg.id) },
        issues.length === 1 ? issues[0].title : plural(issues.length, 'connection issue')) : null,
        networkMenu(seg, adapter)),
      h('div.net-body', {},
        adapterTopology(seg, adapter, nics, plcs),
        otherVms.length ? mapDisclosure('vm-history-' + seg.id, 'Other VM adapters (' + otherVms.length + ')', () => h('div.tiles', {}, otherVms.map(([vm, nic]) => vmTile(vm, nic)))) : null,
        previousPlcs.length ? mapDisclosure('plc-history-' + seg.id, 'Previously seen PLCs (' + previousPlcs.length + ')', () => h('div.tiles', {}, previousPlcs.map((d) => deviceTile(d, false)))) : null,
        physical && seg.up && !adapter?.pending && waitingForDhcp && !seg.subnets.some((zone) => zone.notice)
          ? h('p.link-note', {}, 'Check the switch port or DHCP server, or set a static IP.') : null,
        shown.length ? h('section.external-devices', { 'data-live-key': 'external-devices', 'aria-label': 'Other devices' }, shown) : null));
  }

  function watching() {
    const st = state.st;
    const tone = (level) => (level === 'ok' ? 'st-open' : level === 'warn' ? 'st-testing' : 'st-hold');
    const verdict = (level) => (level === 'ok' ? '' : level === 'warn' ? ': partly' : ': no answer');
    const tiles = st.pins.map((pin) => {
      const d = st.devices.find((x) => pin.mac ? x.mac === pin.mac : x.ips.includes(pin.ip));
      const r = state.pins.get(pin.id);
      const name = d ? d.assetLabel || d.label : pin.ip || pin.mac;
      const ip = (d && d.ip) || (r && r.ip) || pin.ip;
      if (!matches(d ? deviceText(d) : `${name} ${ip || ''} ${pin.mac || ''}`)) return null;
      const conflict = Boolean(d && state.deviceIssues.has(d.id));
      const request = requestFor(d);
      const address = ip || (request ? '' : 'not seen yet');
      return { plc: Boolean(d?.isPlc), tile: h('button.tile.on', { 'data-live-key': pin.id, class: r?.level === 'fail' ? 'alert' : '', title: name + '\n' + (r ? r.text : 'Checking…'), 'data-focus': 'pin-' + pin.id,
        'aria-haspopup': d ? 'menu' : null, oncontextmenu: d ? (event) => deviceMenu(event, d) : null,
        onclick: () => openDevice({ ip, mac: pin.mac, name, segmentId: d?.segmentId || pin.segmentId }) },
      deviceMark(d), h('span.label', { class: name === address ? 'mono' : '' }, name),
      address && address !== name ? h('span.n', { class: conflict ? 'conflict' : '' }, address) : null, requestLabel(request),
      conflict ? h('span.device-conflict', { role: 'img', title: 'IP conflict', 'aria-label': 'IP conflict' }, icon('warn')) : d?.ip ? deviceReach(d) : null,
      h('span.badges', {},
        r ? h('span.badge', { class: tone(r.level), title: r.text }, r.level === 'ok' ? `This PC${r.ms !== null ? ` · ${r.ms} ms` : ''}` : 'This PC' + verdict(r.level)) : h('span.badge', {}, 'Checking…'),
        r ? r.vms.map((v) => h('span.badge', { class: tone(v.level), title: v.text }, v.name + verdict(v.level))) : null)) };
    }).filter(Boolean);
    if (!tiles.length) return null;
    return h('section.net', { 'data-live-key': 'watch' },
      h('header.net-head', { title: 'Re-checked every few seconds and after every change, from this PC and each running VM' },
        h('span.net-name', {}, 'Watching'), h('span.net-count', {}, plural(tiles.length, 'device'))),
      h('div.net-body', {}, h('div.tiles.wide', { 'aria-label': 'Watched devices' },
        [...tiles.filter((entry) => entry.plc), ...tiles.filter((entry) => !entry.plc)].map((entry) => entry.tile))));
  }

  const mapNodes = new Map();
  function renderMap() {
    const st = state.st;
    const q = state.query.trim();
    const map = $('map');
    const focused = map.contains(document.activeElement) ? document.activeElement.dataset.focus : null;
    const devices = Map.groupBy(st.devices.filter((d) => d.role !== 'vm' && matches(deviceText(d)))
      .sort((a, b) => state.deviceOrder.get(a.id) - state.deviceOrder.get(b.id)), (d) => d.segmentId);
    const visibleVms = st.vms.filter((vm) => vm.exists && matches(vm.name));
    const nics = Map.groupBy(visibleVms.flatMap((vm) => vm.nics.map((nic) => [vm, nic])), ([, nic]) => nic.segmentId);
    const keep = new Set();
    const blocks = [];
    function add(key, signature, build) {
      keep.add(key);
      let entry = mapNodes.get(key);
      if (!entry || entry.signature !== signature) {
        entry = { signature, node: build() };
        mapNodes.set(key, entry);
      }
      if (entry.node) blocks.push(entry.node);
    }
    if (st.pins.length) add('watch', JSON.stringify([q, st.pins, [...state.pins], st.devices.filter((d) => st.pins.some((pin) => pin.mac ? pin.mac === d.mac : d.ips.includes(pin.ip))).map((d) => [d.id, d.ip, d.assetLabel, d.label, d.isPlc, d.role, freshInternet(d.internet), d.foreign, d.present, state.deviceIssues.has(d.id), requestFor(d)?.type])]), watching);
    const disconnected = [];
    for (const [index, seg] of st.segments.entries()) {
      const rows = devices.get(seg.id) || [];
      const pairs = nics.get(seg.id) || [];
      const issues = st.issues.filter((issue) => issue.segmentIds?.includes(seg.id));
      if (q && !rows.length && !pairs.length) continue;
      const signature = JSON.stringify([q, index, state.list, state.collapsed.has(seg.id), seg, adapterOf(seg), issues,
        Boolean(pcInternet(adapterOf(seg))), [...state.topologyPairs.get(seg.id)?.values() || []],
        rows.map((d) => [d.id, d.assetLabel, d.label, d.vendor, d.ip, d.ip6, d.subnet, d.foreign, d.isPlc, d.role, freshInternet(d.internet), d.identity?.profinet,
          state.deviceIssues.has(d.id), alive(d), d.recentlySeen, d.seenFromHost, d.hostRequest, state.list ? ago(d.lastSeen || st.ts) : null, Boolean(pinOf(d)), recentDevice(d), requestFor(d)?.type]),
        pairs.map(([v, n]) => [v.vmx, v.name, v.running, v.suspended, v.encrypted, v.vmciCid, v.guestOS, v.internet, v.nics, v.nics.map((nic) => vmInternetHere(v, nic)), requestFor(n)?.type])]);
      if (seg.up) add(seg.id, signature, () => network(seg, rows, pairs, issues));
      else disconnected.push({ signature, name: seg.kind === 'physical' ? seg.label : null, render: () => network(seg, rows, pairs, issues) });
    }
    if (disconnected.length) {
      const labels = disconnected.map((item) => item.name).filter(Boolean);
      add('disconnected', JSON.stringify([q, state.openGroups.has('disconnected'), ...disconnected.map((item) => item.signature)]), () =>
        mapDisclosure('disconnected', ['Disconnected networks (' + disconnected.length + ')',
          labels.length ? h('span.disclosure-names', {}, labels.join(' · ')) : null], () => disconnected.map((item) => item.render())));
    }
    const knownSegments = new Set(st.segments.map((seg) => seg.id));
    const unmapped = visibleVms.filter((vm) => vm.running && !vm.nics.some((nic) => knownSegments.has(nic.segmentId)));
    if (unmapped.length) add('unmapped-vms', JSON.stringify(unmapped), () => h('section.net', { 'data-live-key': 'unmapped-vms' },
      h('header.net-head', {}, h('span.net-name', {}, 'VMs without a mapped adapter')),
      h('div.net-body', {}, h('div.tiles', {}, unmapped.map((vm) => vmTile(vm))))));
    for (const key of mapNodes.keys()) if (!keep.has(key)) mapNodes.delete(key);
    for (const id of state.topologyPairs.keys()) if (!knownSegments.has(id)) state.topologyPairs.delete(id);
    if (!blocks.length) {
      blocks.push(h('div.empty', {},
        h('h3', {}, q ? 'No matches' : 'No network adapters found'),
        isIp(q) ? h('button.btn.primary', { onclick: () => openDevice({ ip: q, name: q }) }, `Check ${q}`)
          : q ? null : h('p', {}, 'Connect Ethernet or Wi-Fi.')));
    }
    for (const block of reconcile(map, blocks)) {
      const entry = mapNodes.get(block.dataset.liveKey);
      if (entry) entry.node = block;
    }
    board.schedule();
    if (focused && !map.contains(document.activeElement)) {
      map.querySelector('[data-focus="' + CSS.escape(focused) + '"]')?.focus({ preventScroll: true });
    }
  }

  // ------------------------------------------------- top bar and status bar

  function renderChrome() {
    const st = state.st;
    // While a scan runs the same button stops it, and a line along the bar shows how far it is.
    const scanButton = $('scan');
    scanButton.disabled = !st;
    scanButton.toggleAttribute('data-scanning', state.scanning);
    scanButton.classList.toggle('primary', !state.scanning);
    scanButton.title = state.scanning ? 'Stop after the current batch' : 'Find the devices on every connected network';
    $('scanLabel').textContent = state.scanning ? 'Stop' : 'Scan';
    $('openHistory').disabled = !st;
    for (const [id, list] of [['viewMap', false], ['viewList', true]]) {
      $(id).disabled = !st;
      $(id).setAttribute('aria-pressed', String(state.list === list));
    }
    $('toolsMenu').hidden = !st;
    const p = state.progress;
    const bar = $('progressBar');
    bar.hidden = !state.scanning;
    if (p?.total) { bar.max = p.total; bar.value = p.done; }
    else bar.removeAttribute('value');
    if (!st) return;

    const up = st.adapters.filter((a) => a.up && a.kind !== 'vmnet');
    $('conn').hidden = false;
    $('conn').classList.toggle('offline', up.length === 0);
    $('connText').title = $('connText').textContent = up.length ? up.map((a) => `${a.name} ${a.ipv4[0] ? a.ipv4[0].ip : 'no address'}`).join(' · ') : 'No network connected';
    const devices = st.devices.filter((d) => d.role !== 'vm');
    const present = devices.filter(seenOnMap).length;
    $('countText').textContent = plural(present, 'device') + (devices.length > present ? ` · ${devices.length - present} previously seen` : '');
    $('scanText').title = $('scanText').textContent = state.scanning
      ? state.stopping ? 'Stopping…' : p?.total ? `${p.message} (${p.done} of ${p.total})` : (p?.message || 'Scanning') + '…'
      : state.discovering ? `Scanning ${state.discovering.join(', ')}…`
        : st.lastScan ? `Scanned ${ago(st.lastScan)}` : '';
    if ($('wireWarning').title !== (st.wireWarning || '')) {
      $('wireWarning').title = st.wireWarning || '';
      $('wireWarning').textContent = st.wireWarning ? 'Live monitoring limited' : '';
    }
    $('adminText').textContent = st.host.elevated ? 'Administrator' : st.host.adminSession ? 'Admin session active' : '';
  }

  function render() {
    if (!state.st) return;
    renderChrome();
    renderMap();
  }

  let renderFrame = 0;
  function scheduleRender() {
    if (renderFrame) return;
    renderFrame = requestAnimationFrame(() => { renderFrame = 0; render(); });
  }

  // ----------------------------------------------------------------- dialog

  function closeModal() {
    state.modal = null;
    $('detailModal').hidden = true;
    const originKey = modalOrigin?.dataset.focus;
    const origin = modalOrigin?.isConnected ? modalOrigin
      : originKey ? document.querySelector(`[data-focus="${CSS.escape(originKey)}"]`) : null;
    origin?.focus({ preventScroll: true });
    modalOrigin = null;
    displayedModal = null;
    board.schedule();
  }

  let displayedModal = null;
  let modalOrigin = null;
  function showModal(title, nav, body) {
    const wrapper = $('detailModal');
    const content = $('detailBody');
    closePopover();
    const same = displayedModal === state.modal && !wrapper.hidden;
    if (wrapper.hidden) modalOrigin = document.activeElement;
    const active = same && wrapper.contains(document.activeElement) ? document.activeElement.dataset.focus : null;
    if (active) state.modal.focusKey = active;
    const focus = same ? state.modal.focusKey : null;
    const open = same ? [...content.querySelectorAll('details[open][data-section]')].map((el) => el.dataset.section) : [];
    const scroll = same ? content.scrollTop : 0;
    fill($('detailTitle'), title);
    fill($('detailNav'), [nav, h('button.icon-btn', { id: 'closeDetail', type: 'button', 'data-focus': 'close', title: 'Close (Esc)', 'aria-label': 'Close', onclick: () => closeModal() }, icon('close'))]);
    fill(content, body);
    wrapper.hidden = false;
    displayedModal = state.modal;
    for (const id of open) {
      const details = content.querySelector('[data-section="' + CSS.escape(id) + '"]');
      if (details) details.open = true;
    }
    content.scrollTop = scroll;
    if (focus) {
      const target = wrapper.querySelector('[data-focus="' + CSS.escape(focus) + '"]');
      if (target && !target.disabled) target.focus({ preventScroll: true });
    }
    else if (!same) $('closeDetail').focus({ preventScroll: true });
  }

  let popoverAnchor = null;
  function closePopover() {
    const popover = $('popover');
    if (popover.hidden) return false;
    const inside = popover.contains(document.activeElement);
    popover.hidden = true;
    fill(popover, []);
    if (inside && popoverAnchor?.isConnected) popoverAnchor.focus({ preventScroll: true });
    popoverAnchor = null;
    return true;
  }

  /** A small panel next to what it is about. Escape, a click elsewhere or a scroll puts it away. */
  function showPopover(anchor, title, content) {
    const popover = $('popover');
    fill(popover, [h('h2', {}, title), content]);
    popover.setAttribute('aria-label', title);
    popover.hidden = false;
    popoverAnchor = anchor?.isConnected ? anchor : null;
    const at = popoverAnchor?.getBoundingClientRect();
    const width = popover.offsetWidth;
    const height = popover.offsetHeight;
    const left = at ? Math.min(Math.max(8, at.left), innerWidth - width - 8) : (innerWidth - width) / 2;
    const below = at ? at.bottom + 8 : (innerHeight - height) / 2;
    const top = at && below + height > innerHeight - 8 ? Math.max(8, at.top - height - 8) : below;
    // Set through the CSSOM: the page's CSP refuses style attributes.
    popover.style.left = Math.round(left) + 'px';
    popover.style.top = Math.round(top) + 'px';
    popover.querySelector('button')?.focus({ preventScroll: true });
  }

  const VERDICT = { ok: ['ok', 'Working'], warn: ['warn', 'Check needed'], fail: ['danger', 'Blocked'] };

  function fixButton(fix, key) {
    if (fix.kind === 'navigate') {
      return fix.view === 'find' ? h('button.btn.small.primary', {
        'data-focus': key, onclick: () => showScan(fix.ifIndex, true),
      }, fix.label) : null;
    }
    if (fix.kind === 'copy') {
      return h('button.btn.small', { 'data-focus': key, class: fix.primary ? 'primary' : '', onclick: async () => {
        const modal = state.modal;
        try {
          await navigator.clipboard.writeText(fix.text);
          if (state.modal !== modal) return;
          modal.operation = { text: 'Command copied. Run it inside the VM, then check again.', level: 'warn' };
          renderModal();
        } catch (err) { flash(err.message, 'error'); }
      } }, 'Copy fix command');
    }
    return h('button.btn.small', {
      'data-focus': key, class: fix.primary ? 'primary' : '',
      disabled: Boolean(fix.blocked || state.modal?.operation?.text === 'Applying change…'),
      onclick: (e) => {
        if (fix.kind === 'join') {
          const adapter = state.st.adapters.find((a) => a.ifIndex === fix.action.ifIndex);
          if (adapter) showIpSettings(adapter, fix.action);
        } else applyAction(fix.action, e.currentTarget);
      },
    }, fix.kind === 'join' ? 'Add temporary IP to this PC' : fix.action.type === 'openVmnetEditor' ? 'Open VMware network editor' : fix.label);
  }

  function verdictRow(who, result, key = who) {
    if (!result) return h('li.diagnosis-row', {}, h('h3', {}, who), h('p.diagnosis-progress', { id: 'diagnosisProgress', role: 'status' }, state.modal.message || 'Checking…'));
    const [tone, word] = VERDICT[result.verdict];
    const fixes = result.fixes.filter((f) => f.kind !== 'navigate' || f.view === 'find');
    const first = fixes.find((f) => f.primary) || fixes[0];
    return h('li.diagnosis-row', {},
      h('div.diagnosis-heading', {}, h('h3', {}, who), h('span.diagnosis-state', { class: result.statusLabel && tone === 'ok' ? 'muted' : tone }, result.statusLabel || word)),
      h('p.diagnosis-summary', { role: key === 'vm' ? 'status' : null }, result.summary),
      result.next ? h('p.sub', {}, result.next) : null,
      first ? h('div.diagnosis-action', {},
        first.blocked ? h('strong.h-note', {}, first.blocked) : null,
        fixButton(first, 'fix-' + key), first.detail ? h('p', {}, first.detail) : null) : null,
      result.steps.length ? h('details.h-full-change', { 'data-section': 'evidence-' + key },
        h('summary', {}, result.checksLabel || 'All checks'),
        h('ol', {}, result.steps.map((s) => h('li', { class: s.status }, s.title, s.detail ? h('span', {}, s.detail) : null)))) : null,
      fixes.length > 1 ? h('details.h-full-change', { 'data-section': 'fixes-' + key },
        h('summary', {}, 'Other fixes'),
        fixes.filter((f) => f !== first).map((f, i) => h('div.diagnosis-action', {},
          f.blocked ? h('strong.h-note', {}, f.blocked) : null, fixButton(f, key + '-fix-' + i), f.detail ? h('p', {}, f.detail) : null))) : null);
  }

  const fieldOf = (label, value, mono) => (value ? h('div.field', {}, h('label', {}, label), h('div.value', { class: mono ? 'mono' : '' }, value)) : null);
  const operation = (m) => m.operation ? h('p.change-result', { role: 'status', 'data-level': m.operation.level }, m.operation.text) : null;

  function issuesForDevice({ mac, segmentId, ip }) {
    if (mac && segmentId) return state.deviceIssues.get(`${segmentId}|${mac}`) || [];
    return state.st?.issues.filter((issue) => issue.owners?.some((owner) =>
      (!segmentId || owner.segmentId === segmentId) && (mac ? owner.mac === mac : owner.ip === ip))) || [];
  }

  const hasAddressConflict = (issues, ip) => issues.some((issue) => issue.owners.some((owner) => owner.ip === ip));

  function issueDetails(issue) {
    return h('section.local-issue', { 'data-level': issue.level },
      h('h3', {}, icon('warn'), issue.title), h('p', {}, issue.text),
      issue.owners ? h('ul.issue-devices', { 'aria-label': 'Devices advertising this address' },
        issue.owners.map((owner) => h('li', {}, h('button.btn.small', {
          onclick: () => openDevice(owner),
        }, owner.name, h('span.mono', {}, owner.mac))))) : null,
      issue.next ? h('p.issue-next', {}, issue.next) : null);
  }

  function showAdapterIssues(segmentId) {
    const segment = state.st.segments.find((s) => s.id === segmentId);
    const issues = state.st.issues.filter((issue) => issue.segmentIds?.includes(segmentId));
    if (!issues.length || !segment) { closeModal(); return; }
    const fix = issues.find((issue) => issue.action?.kind === 'apply')?.action;
    toolModal('adapter-issues', `${segment.label} connection issues`, [issues.map(issueDetails),
      fix ? h('div.actions', {}, h('button.btn.primary', { onclick: async (event) => {
        const modal = state.modal;
        if (await applyAction(fix.apply, event.currentTarget) && state.modal === modal) showAdapterIssues(segmentId);
      } }, fix.label)) : null]);
  }

  function plcClassification(device, modal) {
    const selected = device.plcMark === true ? 'plc' : device.plcMark === false ? 'other' : 'auto';
    const automatic = device.plcEvidence === 'ads' ? 'Automatic (TwinCAT ADS)' : device.isPlc && selected === 'auto' ? 'Automatic (PLC detected)' : 'Automatic';
    return h('div.device-classification', {}, h('label', { for: 'deviceType' }, 'Device type'),
      h('select', { id: 'deviceType', 'data-focus': 'device-type', disabled: modal.markingPlc, onchange: async (event) => {
        const control = event.currentTarget;
        const choice = control.value;
        modal.focusKey = 'device-type';
        modal.markingPlc = control.disabled = true;
        try {
          setState(await call('setPlcMark', { deviceId: device.id, mark: choice === 'auto' ? null : choice === 'plc' }));
        } catch (err) { flash(err.message, 'error'); }
        finally {
          modal.markingPlc = control.disabled = false;
          if (state.modal === modal) renderModal();
        }
      } },
        h('option', { value: 'auto', selected: selected === 'auto' }, automatic),
        h('option', { value: 'plc', selected: selected === 'plc' }, 'PLC'),
        h('option', { value: 'other', selected: selected === 'other' }, 'Other device')));
  }

  function addressRequestStatus(request) {
    const adapter = state.st.adapters.find((a) => a.ifIndex === request.ifIndex);
    return h('section.settings-section', {}, h('h3', {}, `${request.type} address request observed`),
      adapter ? h('p.sub', {}, `Seen on ${adapter.name}.`) : null,
      canCommission(request) ? h('button.btn.small', { 'data-focus': 'commission-request', onclick: () => showCommission(request) }, 'Commission this device') : null);
  }

  function renderDevice() {
    const m = state.modal;
    const st = state.st;
    const exact = st.devices.filter((d) => !m.segmentId || d.segmentId === m.segmentId);
    const matchesAddress = m.mac ? [] : exact.filter((x) => m.ip && x.ips.includes(m.ip));
    const d = m.mac ? exact.find((x) => x.mac === m.mac) : matchesAddress.length === 1 ? matchesAddress[0] : null;
    const ip = m.ip || d?.ip;
    const row = { ip, mac: d?.mac || m.mac, segmentId: d?.segmentId || m.segmentId };
    const pin = pinOf(row);
    const issues = issuesForDevice(d?.mac ? row : m);
    const conflict = hasAddressConflict(issues, ip);
    const r = m.result;
    const hw = d?.hardware || {};
    const eip = d?.identity.eip;
    const ads = d?.identity.ads;
    const pn = d?.identity.profinet;
    const seg = st.segments.find((s) => s.id === d?.segmentId);
    const web = r?.services.find((s) => s.port === 80 || s.port === 443 || s.port === 8080);
    const vms = r?.vms.filter((vm) => vm.running || vm.verdict === 'fail') || [];
    const paths = [{ name: 'This PC', key: 'pc', result: r?.pc, live: true }, ...vms.map((vm) => ({ name: vm.name, key: vm.vmx, result: vm, live: vm.running }))];
    // What is wrong comes first and is never folded away. A VM that is not running cannot
    // reach anything, so those rows are the ones kept out of the way.
    const severity = { fail: 0, warn: 1, ok: 2 };
    const live = paths.filter((path) => path.live).sort((a, b) => (severity[a.result?.verdict] ?? 3) - (severity[b.result?.verdict] ?? 3));
    const stopped = paths.filter((path) => !path.live);
    const renderPath = (path) => verdictRow(path.name, path.result, path.key);
    const request = requestFor(row);
    const name = d?.assetLabel || d?.label || m.name || ip;
    const testable = ip && !conflict;

    showModal(
      [h('span.d-name', {}, name), d?.isPlc ? plcBadge() : null, ip && ip !== name ? h('span.d-ip', {}, ip) : null],
      testable ? h('button.btn.small', { 'data-focus': 'recheck', 'aria-disabled': String(m.running), onclick: () => runModalCheck() }, 'Check again') : null,
      [
        operation(m),
        issues.map(issueDetails),
        request ? addressRequestStatus(request) : null,
        conflict || (ip && !m.running && !r) ? null : ip ? h('section.settings-section', { 'aria-label': 'Diagnosis' },
          m.running && r ? h('p.diagnosis-progress', { id: 'diagnosisProgress', role: 'status' }, m.message || 'Rechecking…') : null,
          h('ul.verdicts', {}, live.map(renderPath)),
          stopped.length ? h('details.device-details.stopped-paths', { 'data-section': 'stopped-paths' },
            h('summary', { 'data-focus': 'stopped-paths' }, `Stopped VMs (${stopped.length})`),
            h('ul.verdicts', {}, stopped.map(renderPath))) : null)
          : request ? null : h('section.settings-section', {}, h('h3', {}, 'IPv4 address unknown')),
        h('section.settings-section', {}, h('div.detail-actions', {},
          testable ? h('button.btn.small', { onclick: () => showService(row, d) }, 'Verify PLC service') : null,
          testable && vms.some((vm) => vm.running) ? h('button.btn.small', { onclick: () => showGuest(ip, d, vms.filter((vm) => vm.running)) }, 'Diagnose inside a VM') : null,
          ip || row.mac ? h('button.btn.small', { 'data-focus': 'watch', 'aria-pressed': String(Boolean(pin)),
            title: pin ? 'Stop re-checking this device' : 'Re-check this device every few seconds and keep its history',
            onclick: () => togglePin(row).then(renderModal) }, pin ? 'Watching' : 'Watch') : null,
          pin ? h('button.btn.small', { onclick: () => showWatch(pin, name) }, 'Watch graph') : null)),
        h('details.device-details', { 'data-section': 'device-information' }, h('summary', {}, 'Device details'),
          d?.mac && d.role !== 'vm' ? plcClassification(d, m) : null,
          h('div.detail-grid', {},
            fieldOf('Asset label', d?.assetLabel),
            fieldOf('Address', d?.ips.join(', ') || ip, true),
            fieldOf('IPv6 address', d?.ip6, true),
            fieldOf('Hardware address', row.mac, true),
            fieldOf('Manufacturer', hw.manufacturer || eip?.vendor),
            !hw.manufacturer && !eip?.vendor ? fieldOf('MAC vendor', d?.vendor) : null,
            fieldOf('Device name', hw.name),
            fieldOf('Model', hw.model || eip?.product),
            fieldOf('Product code', hw.catalog === null || hw.catalog === undefined ? null : String(hw.catalog)),
            fieldOf('Serial number', d?.hardware ? hw.serial : eip?.serial, true),
            fieldOf('Firmware', hw.firmware || eip?.revision),
            fieldOf('Network', seg?.label),
            fieldOf('Seen by', d?.seenFromHost ? 'NetWiz on the host' : null),
            fieldOf('LLDP name', d?.identity.lldp?.name),
            fieldOf('LLDP description', d?.identity.lldp?.description),
            fieldOf('Advertised management IP', d?.identity.lldp?.managementIp, true),
            fieldOf('PROFINET station', pn?.station),
            fieldOf('Beckhoff ADS', ads ? [ads.hostname, ads.netId, ads.twincat].filter(Boolean).join(' · ') : null),
            fieldOf('Services found', r?.services.map((s) => (s.name || 'TCP') + ' ' + s.port).join(', '))),
          web && !conflict ? h('button.btn.small', { onclick: () => call('openDevice', { ip, https: web.port === 443 }).catch((err) => flash(err.message, 'error')) }, 'Open its web page') : null),
      ]);
  }


  function toolModal(type, title, content, nav = null) {
    const modal = { type };
    state.modal = modal;
    if ($('toolsMenu').contains(document.activeElement)) $('toolsMenu').querySelector('summary').focus();
    $('toolsMenu').open = false;
    showModal(h('h2', {}, title), nav, content);
    return modal;
  }

  function showIpSettings(adapter, suggestion) {
    const adapters = () => state.st.ipAdapters || state.st.adapters;
    const selected = () => adapters().find((entry) => entry.guid === picker.value);
    const picker = h('select', { id: 'ipSettingsAdapter', required: true });
    const current = h('dl.result-fields.ip-current', {});
    const modes = {
      temporary: { label: 'Add temporary IP', detail: 'Expires on restart. Keeps existing addresses and DHCP settings.' },
      static: { label: 'Set static IP', detail: 'Replaces IPv4 addresses and gateway until changed. Keeps DNS settings. Undo in History.' },
      dhcp: { label: 'Use DHCP', detail: 'Replaces current addresses and gateway with DHCP settings. Undo in History.' },
    };
    const mode = h('select', { id: 'ipSettingsMode' }, Object.entries(modes).map(([value, option]) => h('option', { value }, option.label)));
    const ip = h('input', { id: 'ipSettingsAddress', placeholder: '192.168.5.250', spellcheck: 'false', required: true });
    const prefix = h('input', { id: 'ipSettingsPrefix', placeholder: '24 or 255.255.255.0', spellcheck: 'false', required: true });
    const gateway = h('input', { id: 'ipSettingsGateway', spellcheck: 'false', placeholder: '192.168.5.1' });
    const addressFields = h('div.workflow-pair', {},
      h('div.field', {}, h('label', { for: ip.id }, 'IPv4 address'), ip),
      h('div.field', {}, h('label', { for: prefix.id }, 'Subnet prefix or mask'), prefix));
    const gatewayField = h('div.field', {}, h('label', { for: gateway.id }, 'Default gateway (optional)'), gateway);
    const help = h('p.ip-help');
    const feedback = h('p.change-result.workflow-feedback', { role: 'status', hidden: true });
    const save = h('button.btn.primary', { type: 'submit' });
    let adapterSignature;
    let busy = false;

    function update() {
      const options = adapters();
      const signature = JSON.stringify(options.map(({ guid, name, up }) => [guid, name, up]));
      if (signature !== adapterSignature) {
        const value = adapterSignature === undefined ? adapter?.guid || options[0]?.guid : picker.value;
        fill(picker, [h('option', { value: '' }, 'Choose a Windows adapter'), options.map((entry) =>
          h('option', { value: entry.guid, selected: entry.guid === value }, `${entry.name}${entry.up ? '' : ' (disconnected)'}`))]);
        adapterSignature = signature;
      }
      const entry = selected();
      const temp = mode.value === 'temporary';
      const useDhcp = mode.value === 'dhcp';
      const addresses = new Map([...(entry?.configuredIpv4 || []), ...(entry?.ipv4 || [])].map((address) =>
        [`${address.ip}/${address.prefix}`, address.temporary ? ' (temporary)' : '']));
      fill(current, entry ? [
        h('div', {}, h('dt', {}, 'IPv4 mode'), h('dd', {}, entry.dhcp ? 'Automatic (DHCP)' : 'Manual')),
        h('div', {}, h('dt', {}, 'Current addresses'), h('dd.mono', {}, [...addresses].map(([cidr, suffix]) => cidr + suffix).join(', ') || 'None')),
        h('div', {}, h('dt', {}, 'Default gateway'), h('dd.mono', {}, (entry.configuredGateways || entry.gateways || []).join(', ') || 'None')),
      ] : []);
      current.hidden = !entry;
      picker.disabled = mode.disabled = busy;
      addressFields.hidden = useDhcp;
      ip.disabled = prefix.disabled = busy || useDhcp;
      gatewayField.hidden = temp || useDhcp;
      gateway.disabled = busy || gatewayField.hidden;
      save.disabled = busy || !entry || Boolean(entry.monitorOnly);
      save.textContent = modes[mode.value].label;
      help.textContent = entry?.monitorOnly ? 'Turn off Monitor only to change IP settings.' : modes[mode.value].detail;
    }

    function startEditing() {
      const entry = selected();
      const address = mode.value === 'static' ? entry?.configuredIpv4?.find((x) => x.persistent) || entry?.ipv4.find((x) => !x.linkLocal && !x.temporary)
        : entry?.guid === adapter?.guid ? suggestion : null;
      ip.value = address?.ip || '';
      prefix.value = address?.prefix ?? '';
      gateway.value = (entry?.configuredGateways || entry?.gateways)?.[0] || '';
      feedback.hidden = true;
      update();
    }

    picker.onchange = mode.onchange = startEditing;
    const modal = toolModal('ip-settings', 'IP settings', h('form.workflow.ip-settings', { onsubmit: async (event) => {
      event.preventDefault();
      const entry = selected();
      if (!entry || busy || entry.monitorOnly) return;
      const action = { type: mode.value === 'temporary' ? 'addIp' : 'configureIpv4', ifIndex: entry.ifIndex, adapterGuid: entry.guid,
        mode: mode.value, ip: ip.value.trim(), prefix: prefix.value.trim(), gateway: gateway.value.trim() };
      busy = true;
      update();
      feedback.dataset.level = '';
      feedback.textContent = 'Applying IPv4 settings…';
      feedback.hidden = false;
      try { await applyAction(action, save, feedback); }
      finally { busy = false; if (state.modal === modal) update(); }
    } },
    h('div.field', {}, h('label', { for: picker.id }, 'Windows adapter'), picker),
    current,
    h('div.field', {}, h('label', { for: mode.id }, 'Change'), mode),
    addressFields, gatewayField, help, feedback,
    h('div.actions', {}, save)));
    modal.update = update;
    update();
    startEditing();
  }

  function showScan(ifIndex, deep = false) {
    if (state.scanning) return;
    const adapters = state.st.adapters.filter((a) => a.up && !a.monitorOnly);
    const target = h('select', { id: 'scanAdapter' },
      h('option', { value: '' }, 'All scannable adapters'),
      adapters.map((a) => h('option', { value: a.ifIndex, selected: a.ifIndex === ifIndex }, a.name)));
    const range = h('input', { id: 'scanRange', placeholder: '192.168.1.0/24', spellcheck: 'false' });
    const extended = h('input', { type: 'checkbox', id: 'scanOther' });
    extended.checked = deep || state.deep;
    const message = h('p.workflow-feedback', { role: 'status', hidden: true });
    range.oninput = () => {
      extended.disabled = Boolean(range.value.trim());
      if (!extended.disabled) message.hidden = true;
    };
    target.onchange = () => { message.hidden = true; };
    const form = h('form.workflow.compact-tool', { onsubmit: (event) => {
      event.preventDefault();
      if (range.value.trim() && !target.value) {
        message.textContent = 'Choose one adapter for a custom range.';
        message.hidden = false;
        target.focus();
        return;
      }
      state.deep = extended.checked;
      try { localStorage.setItem('netwiz.deep', extended.checked ? '1' : '0'); } catch { /* use the session value */ }
      closeModal();
      scan({ ifIndex: target.value ? Number(target.value) : undefined, cidr: range.value.trim() || undefined, deep: extended.checked });
    } },
      h('div.field', {}, h('label', { for: 'scanAdapter' }, 'Adapter'), target),
      h('div.field', {}, h('label', { for: 'scanRange' }, 'IP range (optional)'), range),
      h('label.workflow-toggle', {}, extended, 'Include common device subnets'),
      message,
      h('div.actions', {}, h('button.btn.primary', { type: 'submit', disabled: !adapters.length }, 'Start scan')));
    toolModal('tool', 'Scan networks', adapters.length ? form : h('p.compact-tool', {}, 'Connect an adapter or turn off Monitor only.'));
  }

  function showHost(adapter) {
    const output = h('div.workflow', { role: 'status' }, 'Checking internet and DNS…');
    const modal = toolModal('tool', adapter ? `This PC’s internet on ${adapter.name}` : 'This PC’s internet connection', output);
    call('hostCheck', { ifIndex: adapter?.ifIndex }).then((result) => {
      if (state.modal !== modal) return;
      fill(output, [h('h3', {}, result.title), result.next ? h('p.change-result', { 'data-level': result.level }, result.next) : null,
        h('ul.diagnosis-evidence', {}, result.steps.map((step) => h('li', {}, step)))]);
    }).catch((err) => { if (state.modal === modal) output.textContent = err.message; });
  }

  let checkingInternet = false;
  async function updateInternetDots() {
    if (checkingInternet || !state.st || document.hidden) return;
    checkingInternet = true;
    try {
      const candidates = state.st.adapters.filter((a) => a.up && !a.monitorOnly && !a.blockedPaths?.includes('internet') && a.gateways.length &&
        a.ipv4.some((x) => !x.linkLocal) && Date.now() - (a.internet?.ts || 0) >= 180000);
      for (const adapter of candidates) await call('hostCheck', { ifIndex: adapter.ifIndex }).catch(() => {});
    } finally { checkingInternet = false; }
  }

  function showService(row, device) {
    const protocol = h('select', { id: 'plcProtocol' },
      h('option', { value: 'eip' }, 'EtherNet/IP'),
      h('option', { value: 'ads', selected: Boolean(device?.identity.ads) }, 'Beckhoff ADS'),
      h('option', { value: 'modbus', selected: Boolean(device?.identity.modbus) }, 'Modbus TCP'));
    const unit = h('input', { type: 'number', min: 1, max: 255, value: 1, id: 'modbusUnit', required: true });
    const unitField = h('div.field', { hidden: protocol.value !== 'modbus' }, h('label', { for: 'modbusUnit' }, 'Modbus unit ID'), unit);
    protocol.onchange = () => { unitField.hidden = protocol.value !== 'modbus'; };
    const output = h('div.workflow-feedback', { role: 'status' });
    const verify = h('button.btn.primary', { type: 'submit' }, 'Verify service');
    toolModal('tool', 'Verify PLC service on ' + row.ip, h('form.workflow', { onsubmit: async (e) => {
      e.preventDefault();
      verify.disabled = true;
      output.textContent = 'Waiting for the device…';
      try {
        const result = await call('verifyService', { ...row, protocol: protocol.value, unit: Number(unit.value) });
        if (result.state) setState(result.state);
        fill(output, [h('strong', {}, result.message), result.labelStatus ? h('p.service-label', {}, result.labelStatus) : null, result.identity ? h('dl.result-fields', {},
          Object.entries(result.identity).filter(([key, value]) => value !== null && value !== undefined && !['claimedIp', 'deviceType'].includes(key))
            .map(([key, value]) => h('div', {}, h('dt', {}, ({ vendor: 'Manufacturer', product: 'Model', productCode: 'Product code', revision: 'Firmware', serial: 'Serial number', netId: 'AMS Net ID', hostname: 'Hostname', twincat: 'TwinCAT version' })[key] || key), h('dd', {}, value)))) : null]);
      } catch (err) { output.textContent = err.message; }
      finally { verify.disabled = false; }
    } }, h('div.field', {}, h('label', { for: 'plcProtocol' }, 'Protocol'), protocol), unitField, output, h('div.actions', {}, verify)));
  }

  function showGuest(ip, device, vms) {
    const port = h('input', { type: 'number', min: 1, max: 65535, id: 'guestPort',
      value: device?.identity.eip ? 44818 : device?.identity.ads ? 48898 : device?.identity.modbus ? 502 : 443 });
    const target = h('select', { id: 'guestTarget' }, vms.map((vm) => h('option', { value: vm.vmx }, vm.name)));
    const system = h('select', { id: 'guestSystem' }, h('option', { value: 'windows' }, 'Windows'), h('option', { value: 'linux' }, 'Linux'));
    const pickSystem = () => {
      const guestOS = state.st.vms.find((vm) => vm.vmx === target.value)?.guestOS || '';
      system.value = /ubuntu|debian|fedora|linux|rhel|centos|suse|oracle|mint/i.test(guestOS) ? 'linux' : 'windows';
    };
    target.onchange = pickSystem;
    pickSystem();
    const report = h('textarea', { id: 'guestReport', rows: 3, spellcheck: 'false' });
    const output = h('div.workflow-feedback', { role: 'status' });
    const command = h('pre.guest-command', { hidden: true });
    toolModal('tool', 'Diagnose ' + ip + ' from a VM', h('div.workflow', {},
      h('div.workflow-pair', {},
        h('div.field', {}, h('label', { for: 'guestTarget' }, 'Virtual machine'), target),
        h('div.field', {}, h('label', { for: 'guestSystem' }, 'Guest operating system'), system),
        h('div.field', {}, h('label', { for: 'guestPort' }, 'TCP service port'), port)),
      h('button.btn', { onclick: async () => {
        try {
          const result = await call('guestDiagnostic', { ip, port: Number(port.value), os: system.value });
          command.textContent = result.command;
          command.hidden = false;
          await navigator.clipboard.writeText(result.command);
          output.textContent = 'Copied. Run in ' + (system.value === 'linux' ? 'a Linux terminal with Python 3' : 'PowerShell') + ' inside ' + target.selectedOptions[0].textContent + ', then paste the JSON line below.';
        } catch (err) { output.textContent = err.message; }
      } }, 'Copy diagnostic command'),
      command,
      h('div.field', {}, h('label', { for: 'guestReport' }, 'Report from the VM'), report),
      h('button.btn.primary', { onclick: async () => {
        try {
          const result = await call('guestDiagnostic', { ip, port: Number(port.value), report: report.value, vmx: target.value, segmentId: device?.segmentId });
          if (result.state) setState(result.state);
          fill(output, [h('h3', {}, result.title), h('p', {}, result.detail),
            h('p.change-result', { 'data-level': result.level }, result.next)]);
        } catch (err) { output.textContent = err.message; }
      } }, 'Explain result'),
      output));
  }

  function showGuestSharing() {
    const endpoint = h('select', { id: 'guestShareAddress' }, state.st.adapters.filter((a) => a.up).flatMap((a) =>
      a.ipv4.map(({ ip }) => h('option', { value: ip }, `${a.name} · ${ip}`))));
    const code = h('input', { id: 'guestShareCode', readonly: true });
    const output = h('p.workflow-feedback', { role: 'status' });
    const copy = h('button.btn', { onclick: async () => {
      try { await navigator.clipboard.writeText(code.value); output.textContent = 'Pairing code copied.'; }
      catch (err) { output.textContent = err.message; }
    } }, 'Copy pairing code');
    const codeField = h('div.field', { hidden: true }, h('label', { for: 'guestShareCode' }, 'Pairing code'), code);
    let shared = null;
    const toggle = h('button.btn.primary', { onclick: async () => {
      toggle.disabled = true;
      try {
        if (shared) { await call('stopGuestSharing'); update(null); }
        else update(await call('shareWithHost', { ip: endpoint.value }));
      } catch (err) { output.textContent = err.message; }
      finally { toggle.disabled = !endpoint.value && !shared; }
    } });
    const update = (session) => {
      shared = session;
      if (session) endpoint.value = session.ip;
      endpoint.disabled = Boolean(session);
      code.value = session?.code || '';
      codeField.hidden = copy.hidden = !session;
      toggle.textContent = session ? 'Stop sharing' : 'Start sharing';
      toggle.disabled = !endpoint.value && !session;
      output.textContent = session ? 'On the host, open Connect VM to Internet → Manual setup → Pair guest.'
        : endpoint.value ? '' : 'No active VM address.';
    };
    toolModal('tool', 'Pair with host', h('div.workflow.compact-tool', {},
      h('div.field', {}, h('label', { for: 'guestShareAddress' }, 'VM address reachable from the host'), endpoint),
      h('p.sub', {}, 'The host can share device sightings, request temporary IPs and test internet access.'),
      codeField, h('div.actions', {}, toggle, copy), output));
    update(null);
    call('guestSharing').then((session) => { if (output.isConnected) update(session); })
      .catch((err) => { if (output.isConnected) output.textContent = err.message; });
  }

  function showGuestPairing(vm, done = () => openVm(vm.vmx)) {
    const input = h('input', { id: 'guestPairCode', type: 'password', autocomplete: 'off', required: true });
    const output = h('p.workflow-feedback', { role: 'status' });
    const pair = h('button.btn.primary', { type: 'submit' }, 'Pair');
    const unpair = h('button.btn', { type: 'button', hidden: true, onclick: async () => {
      try { await call('unpairGuest', { vmx: vm.vmx }); if (output.isConnected) done(); }
      catch (err) { output.textContent = err.message; }
    } }, 'Unpair');
    toolModal('tool', `Pair ${vm.name}`, h('form.workflow.compact-tool', { onsubmit: async (event) => {
      event.preventDefault();
      if (pair.disabled) return;
      pair.disabled = true;
      output.textContent = 'Connecting to NetWiz in the VM…';
      try { await call('pairGuest', { vmx: vm.vmx, code: input.value }); if (output.isConnected) done(); }
      catch (err) { output.textContent = `${err.message} Check the code and the VM address selected for sharing.`; }
      finally { pair.disabled = false; }
    } }, h('p', {}, 'In the VM, choose Tools → Pair with host → Start sharing.'),
    h('div.field', {}, h('label', { for: 'guestPairCode' }, 'Pairing code'), input), h('div.actions', {}, pair, unpair), output));
    call('manualGuestPairing', { vmx: vm.vmx }).then((paired) => { unpair.hidden = !paired; }).catch(() => {});
  }

  const windowsGuest = (vm) => !vm.guestOS || /^(win|other(?:-|$))/i.test(vm.guestOS);
  const canDownloadGuestHelper = (vm) => vm.exists && windowsGuest(vm);

  async function downloadGuestHelper(vm, button) {
    if (button?.disabled) return false;
    if (button) {
      button.disabled = true;
      button.textContent = 'Saving installer…';
    }
    try {
      const saved = await call('downloadGuestHelper', { vmx: vm.vmx });
      if (saved) flash('Installer saved. Copy it into the VM and run it.');
      return saved;
    } catch (err) {
      flash(err.message, 'error');
      return false;
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = 'Download guest helper';
      }
    }
  }

  function guestHelperDownloadButton(vm, saved, attrs = {}) {
    return h('button.btn', { type: 'button', ...attrs, onclick: async (event) => {
      if (await downloadGuestHelper(vm, event.currentTarget)) saved?.();
    } }, 'Download guest helper');
  }

  async function openVmHelperMenu(event, vm, nicIndex) {
    event.preventDefault();
    try {
      const choice = await call('vmHelperMenu', { vmx: vm.vmx });
      if (choice === 'internet') return showVmInternetTest(vm, nicIndex, true);
      if (choice === 'download' && await downloadGuestHelper(vm) &&
          state.modal?.type === 'vm' && state.modal.vmx === vm.vmx) openVm(vm.vmx, nicIndex);
    } catch (err) { flash(err.message, 'error'); }
  }

  function waitForGuestHelper(vm, modal, ready) {
    if (modal.waitingForHelper) return;
    modal.waitingForHelper = true;
    const check = async () => {
      if (state.modal !== modal) return;
      const helper = await call('guestHelperStatus', { vmx: vm.vmx }).catch(() => null);
      if (state.modal !== modal) return;
      if (helper?.ready || helper?.manual) {
        modal.waitingForHelper = false;
        ready();
      } else setTimeout(check, 2500);
    };
    setTimeout(check, 1200);
  }

  function showHostTemporaryIpForVm(adapter, vm) {
    const output = h('p.workflow-feedback', { role: 'status' }, 'Finding an address in the VM’s subnet…');
    const modal = toolModal('tool', 'Add temporary IP to this PC', output);
    call('planHostAddressForVm', { adapterGuid: adapter.guid, vmx: vm.vm.vmx, nicIndex: vm.nic.index, guestIp: vm.ip })
      .then((plan) => { if (state.modal === modal) showIpSettings(adapter, plan); })
      .catch((err) => { if (output.isConnected) output.textContent = err.message; });
  }

  function showVmConnectionPicker(vm, nicIndex) {
    const st = state.st;
    const destinations = [
      { name: 'Internet', internet: true },
      ...st.adapters.filter((a) => a.up && a.guid && a.ipv4.length).map((adapter) =>
        ({ name: 'This PC on ' + adapter.name, target: { hostAdapterGuid: adapter.guid } })),
      ...st.devices.filter((d) => (d.present || d.seenFromHost) && d.role !== 'vm' && isIp(d.ip)).map((d) =>
        ({ name: [...new Set([d.assetLabel || d.label, d.ip])].join(' · '), target: { deviceId: d.id } })),
      ...st.vms.filter((peer) => peer.running && peer.vmx !== vm.vmx).flatMap((peer) =>
        peer.nics.filter((nic) => nic.state === 'ok' && nic.ips[0]).map((nic) =>
          ({ name: peer.name + ' · ' + nic.ips[0], target: { targetVmx: peer.vmx, targetNicIndex: nic.index } }))),
    ];
    const select = h('select', { id: 'vmConnectTarget' }, h('option', { value: '' }, 'Choose a destination'),
      destinations.map(({ name }, index) => h('option', { value: index }, name)));
    const next = h('button.btn.primary', { disabled: true, onclick: () => {
      const choice = destinations[Number(select.value)];
      if (!choice) return;
      if (choice.internet) showVmInternetTest(vm, nicIndex, true);
      else showVmConnection(vm, nicIndex, choice.target, choice.name);
    } }, 'Continue');
    select.addEventListener('change', () => { next.disabled = !select.value; });
    toolModal('tool', 'Connect ' + vm.name, h('div.workflow.compact-tool', {},
      h('div.field', {}, h('label', { for: 'vmConnectTarget' }, 'Destination'), select), next));
  }

  function showVmConnection(vm, nicIndex, target, name) {
    const args = { vmx: vm.vmx, nicIndex, ...target };
    const output = h('p.workflow-feedback.change-result', { role: 'status' }, 'Checking the network path…');
    const body = h('div.workflow', {}, output);
    const modal = toolModal('tool', 'Connect ' + vm.name + ' to ' + name, body);
    const reopen = () => showVmConnection(vm, nicIndex, target, name);
    let working = false;
    let waiting = false;
    let signature = '';
    let tested = '';

    function report(message, level = 'ok') {
      output.textContent = message;
      output.dataset.level = level;
    }

    function confirmedPath(result) {
      const reply = result.direct ? 'The device answered ARP from the VM.' : 'The target IP replied over the VM’s current route.';
      return result.source ? reply + ' The VM used ' + result.source + '.' : reply;
    }

    function action(label, callback, primary = false) {
      return h('button.btn', { class: primary ? 'primary' : '', onclick: async (event) => {
        if (working) return;
        const button = event.currentTarget;
        button.disabled = true;
        working = true;
        try { await callback(); }
        catch (err) { report(err.message, 'fail'); }
        finally {
          working = false;
          button.disabled = false;
        }
      } }, label);
    }

    function watchWorkstation() {
      if (waiting) return;
      waiting = true;
      const check = async () => {
        if (state.modal !== modal) return;
        if (!working && !document.hidden) {
          const step = await load(true, true);
          if (step === 'address') { waiting = false; return; }
        }
        setTimeout(check, 3500);
      };
      setTimeout(check, 3500);
    }

    async function load(force = false, quiet = false) {
      try {
        const plan = await call('planVmConnection', { ...args, refresh: force });
        if (state.modal !== modal) return;
        const paired = plan.running && await call('guestPairing', { vmx: vm.vmx });
        if (state.modal !== modal) return;
        const key = JSON.stringify([plan, paired]);
        if (quiet && (signature === key || working)) return plan.step;
        signature = key;
        report('');
        draw(plan, paired);
        const scope = plan.address ? plan.address.mac : 'route';
        if (tested !== scope && paired && (plan.step !== 'address' || plan.address.already)) {
          tested = scope;
          call('testVmConnection', { ...args, route: plan.step !== 'address' }).then((result) => {
            if (result.state) setState(result.state);
            if (state.modal === modal && signature === key && !working && !output.textContent && result.reachable) {
              report(confirmedPath(result));
            }
          }).catch(() => {});
        }
        return plan.step;
      } catch (err) {
        if (!quiet && state.modal === modal) {
          report(err.message, 'fail');
          if (!signature) fill(body, [output, action('Check again', () => load(true))]);
        }
      }
    }

    function draw(plan, paired) {
      const activeVm = { ...vm, ...plan.guest };
      const checkAgain = action('Check again', async () => { report('Checking the network path…'); await load(true); });
      const test = (route = false) => action(route ? 'Test current route' : 'Verify from VM', async () => {
        report('Checking from inside the VM…');
        const result = await call('testVmConnection', { ...args, route });
        if (result.state) setState(result.state);
        if (result.conflict) report('The target address is already assigned inside the VM.', 'warn');
        else if (result.reachable) report(confirmedPath(result));
        else report(result.direct ? 'No matching ARP reply came back from the target.' : 'The current route did not return a reply.', 'warn');
      }, !route);
      const download = !paired && canDownloadGuestHelper(activeVm) ? guestHelperDownloadButton(activeVm, () => {
        report('Copy the installer into the VM and run it.', 'warn');
        waitForGuestHelper(activeVm, modal, () => load());
      }, { class: 'primary' }) : null;
      const pair = !paired && !download && plan.running ? h('button.btn', { onclick: () => showGuestPairing(activeVm, reopen) }, 'Pair guest') : null;
      const openWorkstation = () => action('Open in VMware Workstation', async () => {
        await call('openVmInWorkstation', { vmx: vm.vmx });
        watchWorkstation();
      });
      const prepare = (label) => action(label, async () => {
        report('Updating the VM adapter…');
        const result = await call('prepareVmConnection', { ...args, step: plan.step, vmnet: plan.vmnet, plannedNicIndex: plan.nicIndex });
        if (!result.ok) throw new Error(result.error || 'VMware could not update the adapter.');
        await refresh();
        await load();
      }, true);
      const vmnet = 'VMnet' + plan.vmnet;
      const targetInfo = h('p.sub', {}, [plan.ip, plan.network].filter(Boolean).join(' · '));
      if (plan.step !== 'address') {
        let detail;
        let change;
        switch (plan.step) {
          case 'network-down':
            detail = 'Reconnect the network carrying this device, then check again.';
            break;
          case 'bridge':
            detail = 'In VMware Virtual Network Editor, bridge a free VMnet to ' + plan.network + '.';
            change = action('Open Virtual Network Editor', async () => {
              const result = await call('apply', { type: 'openVmnetEditor' });
              if (!result.ok) throw new Error(result.error || 'VMware’s network editor could not open.');
              watchWorkstation();
            }, true);
            break;
          case 'reconnect':
            detail = 'Connect adapter ' + (plan.nicIndex + 1) + ' on ' + vmnet + '. In Workstation, enable Connected and Connect at power on.';
            change = plan.action ? prepare('Connect VM adapter') : openWorkstation();
            break;
          case 'boot':
            detail = 'Start the VM in Workstation to continue on ' + vmnet + '.';
            change = openWorkstation();
            watchWorkstation();
            break;
          case 'adapter-wait':
            detail = 'Waiting for VMware to report the adapter on ' + vmnet + '.';
            watchWorkstation();
            break;
          default:
            detail = plan.action ? 'Add a dedicated VM adapter on ' + vmnet + ' for this device.'
              : 'In VMware Workstation, open VM Settings and add a Network Adapter. Choose Custom, select ' + vmnet +
                ', and enable Connected and Connect at power on. Shut down the VM first if Workstation requires it.';
            change = plan.action ? prepare('Add VM adapter') : openWorkstation();
        }
        fill(body, [targetInfo, h('p', {}, detail),
          h('div.actions', {}, change, checkAgain, paired ? test(true) : download, pair), output]);
        return;
      }

      const settings = plan.address;
      const path = settings.via === 'bridged' ? ' · VMnet' + settings.vmnet + ' (bridged)' : '';
      const here = 'Adapter ' + (settings.nicIndex + 1) + path;
      const addresses = settings.addresses?.length ? h('div', {},
        h('span.sub', {}, 'Current addresses'), vmAddressList(settings.addresses)) : null;
      if (settings.already) {
        const sameSubnet = settings.currentAddress ? addressText(settings.currentAddress) + ' on target subnet' : 'On target subnet';
        fill(body, [targetInfo, h('p', {}, here + ' · ' + sameSubnet), addresses,
          h('div.actions', {}, paired ? test() : download, pair, checkAgain), output]);
        return;
      }
      const address = h('input', { id: 'guestTempAddress', value: settings.ip, required: true });
      const prefix = h('input', { id: 'guestTempPrefix', value: String(settings.prefix), required: true });
      const command = h('pre.guest-command', { hidden: true });
      const requestedAddress = () => ({ ...args, nicIndex: settings.nicIndex, address: address.value.trim(), prefix: prefix.value.trim() });
      const apply = action('Add temporary IP to VM', async () => {
        report('Adding the temporary address inside the VM…');
        const result = await call('applyGuestTemporaryIp', { ...requestedAddress(), expectedVmAdapter: settings.mac });
        if (result.state) setState(result.state);
        const existing = result.alreadyOnSubnet || result.already;
        const configured = result.ip ? addressText(result) : 'an address in this subnet';
        const assignment = existing ? 'The VM already has ' + configured + '.'
          : 'Added ' + configured + ' to ' + result.adapter + '.';
        const verification = result.targetReplied === true ? ' The device answered ARP.'
          : result.targetReplied === false ? ' No matching ARP reply yet.' : '';
        const source = result.source && result.source !== result.ip ? ' The VM used ' + result.source + '.' : '';
        tested = settings.mac;
        await load();
        report(assignment + verification + source, result.targetReplied === false ? 'warn' : 'ok');
      }, true);
      const copy = action('Copy command', async () => {
        const updated = await call('planGuestAddress', requestedAddress());
        if (updated.already) {
          await load();
          report('The VM already has ' + (updated.currentAddress ? addressText(updated.currentAddress) : 'an address in this subnet') + '.');
          return;
        }
        command.textContent = updated.command;
        command.hidden = false;
        await navigator.clipboard.writeText(updated.command);
        report('Run the copied command inside the VM as administrator.');
      });
      const host = target.hostAdapterGuid && state.st.adapters.find((a) => a.guid === target.hostAdapterGuid && !a.monitorOnly);
      const nic = state.st.vms.find((entry) => entry.vmx === vm.vmx)?.nics.find((entry) => entry.index === settings.nicIndex);
      const hostIp = host && nic && isIp(nic.ips[0]) ? h('button.btn', {
        onclick: () => showHostTemporaryIpForVm(host, { vm, nic, ip: nic.ips[0] }),
      }, 'Add temporary IP to this PC') : null;
      fill(body, [targetInfo, h('p', {}, here), addresses,
        h('div.workflow-pair', {}, h('div.field', {}, h('label', { for: 'guestTempAddress' }, 'Temporary IP (until VM restart)'), address),
          h('div.field', {}, h('label', { for: 'guestTempPrefix' }, 'Subnet prefix or mask'), prefix)),
        h('div.actions', {}, paired ? apply : download, pair, paired ? test(true) : null, hostIp, copy, checkAgain), command, output]);
    }

    load();
  }

  function showVmInternetTest(vm, nicIndex, runNow = false) {
    const system = h('select', { id: 'internetGuestOS' }, h('option', { value: 'windows' }, 'Windows'), h('option', { value: 'linux' }, 'Linux'));
    if (/ubuntu|debian|fedora|linux|rhel|centos|suse|oracle|mint/i.test(vm.guestOS || '')) system.value = 'linux';
    const report = h('textarea', { id: 'internetGuestReport', rows: 2, spellcheck: 'false' });
    const output = h('p.workflow-feedback', { role: 'status' });
    const command = h('pre.guest-command', { hidden: true });
    const setup = h('div', { hidden: true });
    const setupButton = h('button.btn', { onclick: checkSetup }, 'Check Internet setup');
    const openWorkstation = h('button.btn', { onclick: async () => {
      try { await call('openVmInWorkstation', { vmx: vm.vmx }); }
      catch (err) { output.textContent = err.message; }
    } }, 'Open VMware Workstation');
    async function repair(plan) {
      fill(setup, []);
      test.disabled = setupButton.disabled = true;
      output.textContent = 'Applying the internet repair…';
      try {
        const result = await call('repairVmInternet', { vmx: vm.vmx, token: plan.token });
        if (!output.isConnected) return;
        if (result.reboot) { output.textContent = 'Windows requires a VM restart to finish this repair. Check again after restarting.'; return; }
        if (result.state) await presentTest(result.state);
        else { output.textContent = result.message || 'Network settings updated.'; await checkSetup(); }
      } catch (err) {
        if (output.isConnected) { output.textContent = err.message; await checkSetup(); }
      } finally { test.disabled = setupButton.disabled = false; }
    }
    async function checkSetup() {
      setup.hidden = false;
      setupButton.disabled = true;
      setup.textContent = 'Checking host and VMware network settings…';
      try {
        const plan = await call('planVmInternet', { vmx: vm.vmx });
        if (!setup.isConnected) return;
        if (plan.setup && download) download.hidden = false;
        fill(setup, [h('p', {}, plan.message),
          plan.token ? h('button.btn.primary', { onclick: () => repair(plan) }, plan.label) : null,
          plan.alternative ? h('p.sub', {}, plan.alternative.message) : null,
          plan.workstation || plan.alternative?.workstation ? openWorkstation : null]);
      } catch (err) { setup.textContent = err.message; }
      finally { setupButton.disabled = false; }
    }

    async function presentTest(next) {
      setState(next);
      if (!output.isConnected) return;
      const result = next.vms.find((entry) => entry.vmx === vm.vmx)?.internet;
      if (result?.level === 'ok') openVm(vm.vmx, nicIndex);
      else {
        output.textContent = result?.summary || 'The guest internet test failed.';
        await checkSetup();
      }
    }

    const pair = h('button.btn', { onclick: () => showGuestPairing(vm, () => showVmInternetTest(vm, nicIndex, true)) }, 'Pair guest');
    const download = canDownloadGuestHelper(vm) ? guestHelperDownloadButton(vm, () => {
      output.textContent = 'Copy the installer into the VM and run it.';
      waitForGuestHelper(vm, modal, showTest);
    }, { class: 'primary' }) : null;
    const run = async () => {
      test.disabled = setupButton.disabled = true;
      setup.hidden = true;
      output.textContent = 'Checking the VM’s Internet connection…';
      try {
        await presentTest(await call('testPairedGuestInternet', { vmx: vm.vmx }));
      } catch (err) { output.textContent = err.message; pair.hidden = false; if (output.isConnected) await checkSetup(); }
      finally { test.disabled = setupButton.disabled = false; }
    };
    const test = h('button.btn.primary', { hidden: true, onclick: run }, 'Test VM Internet');
    const importResult = async (text) => {
      await presentTest(await call('checkGuestInternet', { vmx: vm.vmx, report: text }));
    };
    const manual = h('details.device-details', {}, h('summary', {}, 'Manual setup'),
      download ? pair : null,
      h('div.field', {}, h('label', { for: 'internetGuestOS' }, 'Guest operating system'), system),
      h('button.btn', { onclick: async () => {
        try {
          const test = await call('checkGuestInternet', { vmx: vm.vmx, os: system.value });
          command.textContent = test.command;
          command.hidden = false;
          await navigator.clipboard.writeText(test.command);
          output.textContent = system.value === 'windows'
            ? 'Run the command in PowerShell inside the VM. It copies the result when finished.'
            : 'Run the command in a terminal inside the VM. Copy the JSON line it prints.';
        } catch (err) { output.textContent = err.message; }
      } }, 'Copy VM test'),
      command,
      h('button.btn.primary', { onclick: async () => {
        try { await importResult(await navigator.clipboard.readText()); }
        catch (err) { output.textContent = `${err.message} You can also paste the result below.`; }
      } }, 'Read result from clipboard'),
      h('div.field', {}, h('label', { for: 'internetGuestReport' }, 'Result from the VM'), report),
      h('button.btn', { onclick: async () => {
        try { await importResult(report.value); } catch (err) { output.textContent = err.message; }
      } }, 'Use result'));
    const modal = toolModal('tool', `Connect ${vm.name} to Internet`, h('div.workflow', {},
      h('div.actions', {}, test, download, download ? null : pair, setupButton), output, setup, manual),
    h('button.btn.small', { onclick: () => openVm(vm.vmx, nicIndex) }, 'Back to VM'));
    function showTest() {
      if (state.modal !== modal || !test.hidden) return;
      pair.hidden = true;
      if (download) download.hidden = true;
      test.hidden = false;
      output.textContent = '';
      if (runNow) run();
    }
    call('guestPairing', { vmx: vm.vmx }).then((paired) => {
      if (state.modal !== modal) return;
      if (paired && vm.running) showTest();
      else if (runNow) checkSetup();
    }).catch((err) => { if (output.isConnected) output.textContent = err.message; });
  }

  function showPlans() {
    const plans = state.st.plans || [];
    const pick = h('select', { id: 'savedPlan' }, plans.map((p) => h('option', { value: p.id }, p.name)));
    const interfaceChoice = h('select', { id: 'planAdapter' },
      h('option', { value: '' }, 'All networks'),
      state.st.adapters.map((a) => h('option', { value: a.ifIndex }, a.name)));
    const output = h('div.workflow-feedback', { role: 'status' });
    const selection = () => ({ id: pick.value, ifIndex: interfaceChoice.value ? Number(interfaceChoice.value) : undefined });
    const save = h('button.btn', { onclick: async () => {
      try { if (await call('saveComparison', selection())) flash('IP plan comparison saved.'); }
      catch (err) { output.textContent = err.message; }
    }, disabled: !plans.length }, 'Save comparison');
    function showComparison(data) {
      const words = { matches: 'Matches', unverified: 'Identity incomplete', conflict: 'Duplicate IP', ambiguous: 'On multiple networks', missing: 'Missing', replacement: 'Possible replacement', differs: 'Identity differs' };
      const head = h('thead', {}, h('tr', {}, ['Device', 'IP address', 'Result', 'Live identity'].map((key) => h('th', { scope: 'col' }, key))));
      const rows = data.rows.map(({ expected, observed, status, changes }) => h('tr', {},
        h('td', {}, expected.label || expected.name || expected.model || 'Device'),
        h('td.mono', {}, expected.ip),
        h('td', {}, words[status], changes.length ? h('small', {}, changes.join(', ')) : null),
        h('td', {}, observed.map((d) => h('div', {},
          d.hardware?.model || d.label, h('small', {}, [d.hardware?.serial, d.mac].filter(Boolean).join(' · ')))))));
      const extra = data.extra.length ? h('details', {},
        h('summary', {}, plural(data.extra.length, 'observed device') + ' outside the plan'),
        h('ul', {}, data.extra.map((d) => h('li', {}, [d.assetLabel || d.label, d.ip, d.mac].filter(Boolean).join(' · '))))) : null;
      fill(output, [h('h3', {}, data.name), h('div.plan-results', {}, h('table', {}, head, h('tbody', {}, rows))), extra]);
    }
    const compare = async () => {
      if (!pick.value) return;
      output.textContent = 'Comparing with the current map…';
      try { showComparison(await call('comparePlan', selection())); }
      catch (err) { output.textContent = err.message; }
    };
    const name = h('input', { id: 'planName', maxlength: 80, placeholder: 'Packaging line' });
    const upload = h('input', { id: 'planFile', type: 'file', accept: '.csv,text/csv', tabindex: '-1', 'aria-hidden': 'true' });
    const fileName = h('span.file-name');
    const csv = h('textarea', { id: 'planCsv', rows: 3, spellcheck: 'false', placeholder: 'ip,label,name,manufacturer,model,serial,mac' });
    upload.onchange = async () => {
      const file = upload.files[0];
      if (!file) return;
      if (file.size > 256 * 1024) { output.textContent = 'Use a CSV smaller than 256 KB.'; return; }
      csv.value = await file.text();
      fileName.textContent = file.name;
    };
    const savedPlan = h('div.field', { hidden: !plans.length }, h('label', { for: 'savedPlan' }, 'Saved plan'), pick);
    const actions = h('div.detail-actions', { hidden: !plans.length }, h('button.btn', { onclick: compare }, 'Compare'), save);
    const importer = h('details.device-details', { open: !plans.length },
      h('summary', {}, 'Import CSV'),
      h('p.sub', {}, 'Only the ', h('code', {}, 'ip'), ' column is required.'),
      h('div.field', {}, h('label', { for: 'planName' }, 'Plan name'), name),
      h('div.file-pick', {}, upload, h('button.btn', { type: 'button', onclick: () => upload.click() }, 'Choose CSV…'), fileName),
      h('details', {}, h('summary', {}, 'Paste CSV'),
        h('div.field', {}, h('label', { for: 'planCsv' }, 'CSV contents'), csv)),
      h('button.btn.primary', { onclick: async (e) => {
        const button = e.currentTarget;
        button.disabled = true;
        try {
          const id = await call('importPlan', { name: name.value, csv: csv.value });
          if (![...pick.options].some((option) => option.value === id)) pick.add(h('option', { value: id }, name.value.trim()));
          pick.value = id;
          savedPlan.hidden = actions.hidden = save.disabled = false;
          importer.open = false;
          pick.focus();
          await compare();
        } catch (err) { output.textContent = err.message; }
        finally { button.disabled = false; }
      } }, 'Save and compare'));
    toolModal('tool', 'IP plans', h('div.workflow', {},
      h('div.workflow-pair', {}, savedPlan,
        h('div.field', {}, h('label', { for: 'planAdapter' }, 'Compare on'), interfaceChoice)),
      actions, importer, output));
  }

  function showCommission(request) {
    const output = h('div.workflow-feedback', { role: 'status' });
    const adapterName = (index) => state.st.adapters.find((a) => a.ifIndex === index)?.name || 'Ethernet';
    const warning = h('p.change-result', { role: 'status', 'data-level': 'warn' });
    let preferred = request ? `${request.ifIndex}|${request.mac}` : '';
    let sending = false;
    const requests = h('select', { id: 'commissionRequest', required: true, onchange: () => {
      preferred = requests.value;
      lease.value = 'hour';
      updateControls();
    } });
    const lease = h('select', { id: 'commissionLease', 'aria-describedby': 'commissionLeaseHint' },
      h('option', { value: 'hour' }, '1 hour'), h('option', { value: 'no-expiry' }, 'No expiration'));
    const leaseField = h('div.field', { hidden: true }, h('label', { for: 'commissionLease' }, 'DHCP lease duration'), lease,
      h('p.sub', { id: 'commissionLeaseHint' }, 'The device controls whether it keeps the lease after a reboot.'));
    const assign = h('button.btn.primary', { type: 'submit' }, 'Assign address');
    function updateControls() {
      requests.disabled = sending || requests.options.length === 1;
      leaseField.hidden = requests.selectedOptions[0]?.dataset.type !== 'DHCP';
      lease.disabled = sending || leaseField.hidden;
      assign.disabled = sending || !requests.value;
    }
    function loadRequests() {
      warning.hidden = !state.st.wireWarning;
      warning.textContent = state.st.wireWarning || '';
      const boot = (state.st.bootRequests || []).filter(canCommission);
      fill(requests, [h('option', { value: '' }, boot.length ? 'Choose a request' : 'No recent BOOTP or DHCP requests'), boot.map((entry) =>
        h('option', { value: entry.ifIndex + '|' + entry.mac, 'data-type': entry.type },
          [entry.hostname, entry.mac, adapterName(entry.ifIndex), entry.type].filter(Boolean).join(' · ')))]);
      if (boot.some((entry) => `${entry.ifIndex}|${entry.mac}` === preferred)) requests.value = preferred;
      updateControls();
    }
    const address = h('input', { id: 'commissionAddress', placeholder: '192.168.1.50/24', required: true });
    const isolated = h('input', { type: 'checkbox', required: true });
    const modal = toolModal('commission', 'Commission a device', h('form.workflow', { onsubmit: async (event) => {
      event.preventDefault();
      if (sending || !requests.value) return;
      const [index, mac] = requests.value.split('|');
      const [ip, prefix] = address.value.trim().split('/');
      const noExpiry = !leaseField.hidden && lease.value === 'no-expiry';
      sending = true;
      updateControls();
      output.textContent = 'Waiting for the selected device…';
      try {
        const result = await call('commission', { ifIndex: Number(index), mac, ip, prefix: Number(prefix), isolated: isolated.checked, noExpiry });
        const assignment = result.type === 'DHCP' ? `${noExpiry ? 'No-expiry' : 'One-hour'} DHCP lease` : 'BOOTP address';
        output.textContent = `${assignment} sent to ${result.mac}. Verify the device now uses ${result.ip}.`;
      } catch (err) { output.textContent = err.message; }
      finally { sending = false; loadRequests(); }
    } }, h('p', {}, 'Use isolated Ethernet with this PC on the target subnet.'),
      warning,
      h('div.field', {}, h('label', { for: 'commissionRequest' }, 'Device request'), requests),
      h('div.field', {}, h('label', { for: 'commissionAddress' }, 'New IP and prefix'), address),
      leaseField,
      h('label.workflow-toggle', {}, isolated, 'I confirm this link is isolated.'), output, h('div.actions', {}, assign)));
    modal.update = loadRequests;
    loadRequests();
  }

  async function showWatch(pin, title) {
    const body = h('div.workflow', { role: 'status' }, 'Loading Watch history…');
    const modal = toolModal('watch', 'Watch history · ' + (title || pin.ip || pin.mac), body);
    modal.pin = pin.id;
    modal.update = async () => {
      try {
        const { samples, changes } = await call('watchHistory', { id: pin.id });
        if (state.modal !== modal) return;
        if (!samples.length) { body.textContent = 'Waiting for the first check.'; return; }
        const detail = h('p.chart-detail', { role: 'status' }, modal.selected?.summary || modal.selected?.text || samples.at(-1).text);
        const select = (point) => {
          modal.selected = point;
          detail.textContent = new Date(point.ts).toLocaleString() + ' · ' + (point.summary || point.text) +
            (point.ip ? ' · ' + point.ip : '') + (point.adapter ? ' · ' + point.adapter : '');
        };
        const canvas = h('canvas.watch-chart', { role: 'img', 'aria-label': 'Watch timeline showing connection state and response time. Select an event below for details.' });
        const list = h('ul.event-list', { 'aria-label': 'Timeline events' });
        const existing = body.querySelector('canvas');
        if (existing && modal.lastSample === samples.at(-1).ts && modal.changeCount === changes.length) return;
        modal.lastSample = samples.at(-1).ts;
        modal.changeCount = changes.length;
        fill(body, [h('div.chart-legend', {}, h('span.chart-ok', {}, 'Working'), h('span.chart-warn', {}, 'Check needed'), h('span.chart-fail', {}, 'Blocked')), canvas, detail, list]);
        requestAnimationFrame(() => {
          if (!canvas.isConnected) return;
          const events = window.drawWatchTimeline(canvas, samples, changes, select);
          fill(list, events.slice(-12).reverse().map((point) => h('li', {}, h('button', { type: 'button', onclick: () => select(point) },
            h('time', {}, new Date(point.ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })), h('span', {}, point.summary || point.text)))));
        });
      } catch (err) { if (state.modal === modal) body.textContent = err.message; }
    };
    await modal.update();
  }

  function guestHelperBadge(vm, helper) {
    let text = 'Checking…';
    let tone = 'muted';
    if (!vm.running) text = vm.suspended ? 'VM suspended' : 'VM off';
    else if (helper?.ready) { text = 'Ready'; tone = 'ok'; }
    else if (helper?.installed) { text = 'No recent heartbeat'; tone = 'warn'; }
    else if (helper?.waiting) text = 'Waiting for setup';
    else if (helper?.unavailable) { text = 'Status unavailable'; tone = 'warn'; }
    else if (helper) text = 'Not paired';
    return h('span.diagnosis-state', { class: tone, role: 'status' }, text);
  }

  function renderVm() {
    const m = state.modal;
    const st = state.st;
    const vm = st.vms.find((v) => v.vmx === m.vmx);
    if (!vm) { closeModal(); return; }
    const options = [];
    for (const a of st.adapters) if (a.kind !== 'vmnet') for (const n of a.bridgedVmnets) options.push({ vmnet: n, label: `${a.name}${a.up ? '' : ' (not connected)'}` });
    for (const s of st.segments) {
      if (s.kind === 'nat') options.push({ vmnet: s.vmnets[0], connectionType: s.vmnets[0] === 8 ? 'nat' : undefined, label: 'NAT · ' + s.label });
      if (s.kind === 'hostonly') options.push({ vmnet: s.vmnets[0], connectionType: s.vmnets[0] === 1 ? 'hostonly' : undefined, label: 'Host-only · ' + s.label });
    }
    const networkOf = (nic) => {
      if (nic.via === 'nat') return 'VMware NAT';
      if (nic.via === 'hostonly') return 'VMware host-only';
      return st.segments.find((s) => s.id === nic.segmentId)?.label || 'Private LAN segment';
    };
    const select = (label, current, onPick) => h('select', { 'aria-label': label, 'data-focus': label,
      disabled: !vm.editable || m.operation?.text === 'Applying change…', onchange: (e) => onPick(options.find((o) => String(o.vmnet) === e.target.value)) },
      current && !options.some((o) => o.vmnet === current.vmnet) ? h('option', { value: '', selected: true }, networkOf(current)) : null,
      options.map((o) => h('option', { value: o.vmnet, selected: o.vmnet === current?.vmnet }, o.label)));
    const adapterSelect = (nic) => vm.editable ? select(`Network for adapter ${nic.index + 1}`, nic, (pick) => {
      if (pick && pick.vmnet !== nic.vmnet) applyAction({ type: 'setNic', vmx: vm.vmx, nic: nic.index, vmnet: pick.vmnet, connectionType: pick.connectionType });
    }) : null;
    const adapterAddress = (nic) => vmAddressList(vmAddresses(nic)) ||
      (vm.running && !nic.why ? h('p.vm-address', {}, 'No guest IP detected') : null);
    const adapterTitle = (nic) => `Adapter ${nic.index + 1} · ${networkOf(nic)}`;
    const selected = vm.nics.find((nic) => nic.index === m.nicIndex);
    const other = vm.nics.filter((nic) => nic !== selected);
    let adding = options[0];
    const unbridged = st.adapters.filter((a) => (a.kind === 'ethernet' || a.kind === 'wifi') && a.up && !a.bridgedVmnets.length);
    const adapterRows = h('ul.row-list.vm-adapter-list', {},
      other.map((nic) => h('li', {}, h('div.main', {}, h('strong', {}, adapterTitle(nic)),
        adapterAddress(nic), nic.why ? h('small', {}, nic.why) : null), adapterSelect(nic))),
      vm.editable && options.length ? h('li', {},
        h('div.main', {}, h('strong', {}, 'New adapter')),
        select('Network for new adapter', undefined, (pick) => { adding = pick; }),
        h('button.btn.small', { disabled: m.operation?.text === 'Applying change…', onclick: (e) => applyAction({ type: 'addNic', vmx: vm.vmx, vmnet: adding.vmnet, connectionType: adding.connectionType }, e.currentTarget) }, 'Add')) : null);
    const adapterSettings = [adapterRows.hasChildNodes() ? adapterRows : null,
      vm.editBlock ? h('p.sub', {}, vm.editBlock) : null,
      unbridged.length ? h('div.diagnosis-action', {},
        h('p.sub', {}, `No VMware network is bridged to ${unbridged.map((a) => a.name).join(' or ')}.`),
        h('button.btn.small', { onclick: (e) => applyAction({ type: 'openVmnetEditor' }, e.currentTarget) }, 'Open VMware network editor')) : null];
    const internet = vm.internet;

    showModal(
      [h('span.d-name', { title: vm.name, oncontextmenu: vm.exists ? (event) => openVmHelperMenu(event, vm, m.nicIndex) : null }, vm.name),
        h('span.d-item', {}, vm.running ? 'Running' : vm.suspended ? 'Suspended' : 'Powered off')],
      h('button.btn.small', { 'data-focus': 'vm-connect-to', onclick: () => showVmConnectionPicker(vm, m.nicIndex) }, 'Connect to…'),
      [
        operation(m),
        selected ? h('section.settings-section.vm-adapter', {},
          h('div', {}, h('h3', {}, adapterTitle(selected)),
            adapterAddress(selected),
            selected.why ? h('p.sub', {}, selected.why) : null), adapterSelect(selected)) : null,
        requestFor(selected) ? addressRequestStatus(requestFor(selected)) : null,
        selected ? h('details.settings-section.device-details.vm-disclosure', { 'data-section': 'vm-adapters' },
          h('summary', { 'data-focus': 'vm-adapters' }, other.length ? `Other VM adapters (${other.length})` : 'Adapter settings'), adapterSettings)
          : h('section.settings-section', {}, h('h3', {}, 'VM adapters'), adapterSettings),
        canDownloadGuestHelper(vm) ? h('section.settings-section', {},
          h('div.diagnosis-heading', {}, h('h3', {}, 'Guest helper'), guestHelperBadge(vm, m.helper)),
          h('div.vm-check-actions', {},
            guestHelperDownloadButton(vm, () => { if (state.modal === m) openVm(vm.vmx, m.nicIndex); },
              { class: 'small', 'data-focus': 'vm-download-helper' }))) : null,
        h('section.settings-section', {},
          h('div.diagnosis-heading', {}, h('h3', {}, 'Internet'), internet
            ? h('span.diagnosis-state', { class: VERDICT[internet.level][0], role: 'status' }, internet.label) : null),
          internet ? h('p.diagnosis-summary', {}, internet.summary) : null,
          internet?.next ? h('p.sub', {}, internet.next) : null,
          internet ? h('p.sub', {}, 'Last guest test ' + ago(internet.ts)) : null,
          vm.running ? vm.nics.filter((nic) => nic.state === 'ok' && adapterInternetText(nic)).map((nic) =>
            h('p.sub', { title: 'Observed from this PC' }, `Adapter ${nic.index + 1} · ${adapterInternetText(nic)}`)) : null,
          h('div.vm-check-actions', {},
            h('button.btn.small', { 'data-focus': 'vm-host-check', 'aria-disabled': String(m.running), onclick: () => runModalCheck() }, 'Check host and VMware'),
            h('button.btn.small', { onclick: () => showVmInternetTest(vm, m.nicIndex, true) }, 'Connect VM to Internet'),
            vm.running && !windowsGuest(vm) ? h('button.btn.small', { onclick: () => showGuestPairing(vm) }, 'Pair guest') : null),
          m.running ? h('p.diagnosis-progress', { role: 'status' }, 'Checking…') : null,
          m.result ? h('ul.verdicts', {}, verdictRow('Host and VMware', m.result, 'vm')) : null),
      ]);
  }

  function renderHistory() {
    const changes = state.st.changes;
    showModal(h('h2', {}, 'History'), null,
      changes.length ? h('ul.verdicts', {}, changes.map((c) => h('li.h-row', { class: c.undone ? 'reverted' : '' },
        h('time.h-time', {}, new Date(c.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })),
        h('span.h-change', {}, c.summary),
        h('div.h-actions', {}, c.undone ? 'Undone' : c.undo ? h('button.btn.small', {
          onclick: async (e) => {
            e.currentTarget.disabled = true;
            try { const r = await call('undo', { id: c.id }); flash(r.ok ? 'Undone.' : r.cancelled ? 'Cancelled. Nothing was changed.' : r.error, r.ok || r.cancelled ? undefined : 'error'); } catch (err) { flash(err.message, 'error'); }
            await refresh();
            renderModal();
            checkPins();
          },
        }, 'Undo') : null))))
        : h('p.sub.compact-tool', {}, 'No changes yet.'));
  }

  function renderModal() {
    const m = state.modal;
    if (!m) return;
    if (m.type === 'device') renderDevice();
    else if (m.type === 'vm') renderVm();
    else if (m.type === 'history') renderHistory();
  }

  /** Run (or re-run) the check behind the open dialog. */
  async function runModalCheck(afterChange = false) {
    const m = state.modal;
    if (!m || !['device', 'vm'].includes(m.type) || m.running) return;
    if (m.type === 'device' && !m.ip) { renderModal(); return; }
    const ip = m.ip;
    const cacheKey = 'device|' + (m.segmentId || '') + '|' + ip;
    m.running = true;
    m.message = '';
    if (!afterChange) m.operation = null;
    if (m.type === 'vm') m.result = null;
    renderModal();
    try {
      const res = m.type === 'vm' ? await call('checkVm', { vmx: m.vmx }) : await call('check', { ip, segmentId: m.segmentId });
      if (state.modal !== m || m.ip !== ip) return;
      m.result = res;
      const { state: snapshot, ...details } = res;
      if (m.type === 'device') {
        state.results.set(cacheKey, details);
        if (state.results.size > 100) state.results.delete(state.results.keys().next().value);
      }
      setState(snapshot);
      if (afterChange) {
        const worked = (m.type === 'device' ? res.pc.verdict : res.verdict) === 'ok';
        m.operation = { text: worked ? 'Change applied. The recheck passed.' : 'Change applied. Review the remaining issue below.', level: worked ? 'ok' : 'warn' };
      }
    } catch (err) {
      if (m.type === 'device') state.results.delete(cacheKey);
      m.result = null;
      m.operation = { text: err.message, level: 'fail' };
    } finally {
      m.running = false;
      // A live address change can arrive while this check is in flight.
      if (state.modal === m && m.ip !== ip) runModalCheck();
    }
    if (state.modal === m) renderModal();
  }

  function openDevice(row) {
    const key = 'device|' + (row.segmentId || '') + '|' + row.ip;
    state.modal = { type: 'device', ip: row.ip || null, mac: row.mac || null, name: row.name, segmentId: row.segmentId, result: state.results.get(key) || null, running: false };
    runModalCheck();
  }
  function openVm(vmx, nicIndex) {
    const modal = { type: 'vm', vmx, nicIndex, result: null, running: false };
    state.modal = modal;
    renderModal();
    const checkHelper = async () => {
      if (state.modal !== modal) return;
      try {
        const helper = await call('guestHelperStatus', { vmx });
        if (state.modal !== modal) return;
        if (modal.helper?.installed !== helper.installed || modal.helper?.ready !== helper.ready || modal.helper?.waiting !== helper.waiting) {
          modal.helper = helper;
          renderModal();
        }
      } catch {
        if (state.modal === modal && !modal.helper?.unavailable) {
          modal.helper = { unavailable: true };
          renderModal();
        }
      }
      if (state.modal === modal) setTimeout(checkHelper, 2500);
    };
    checkHelper();
  }
  function openHistory() {
    state.modal = { type: 'history' };
    renderModal();
  }

  async function showUpdates() {
    const version = h('span.sub');
    const output = h('p.workflow-feedback', { role: 'status' }, 'Loading…');
    const body = h('div.workflow.compact-tool', {}, output);
    const modal = toolModal('updates', 'Automatic updates', body, version);
    let preferences;
    try {
      preferences = await call('updatePreferences');
    } catch (err) {
      output.textContent = err.message;
      return;
    }
    if (state.modal !== modal) return;
    version.textContent = 'NetWiz ' + preferences.version;
    if (preferences.feed === 'local' || preferences.feed === 'invalid') {
      output.textContent = preferences.feed === 'local' ? 'Install a signed release to receive updates.'
        : 'Invalid update configuration. Reinstall NetWiz.';
      return;
    }
    output.textContent = '';
    const options = [['app', 'NetWiz on exit'], ['helper', 'Guest helpers in paired VMs']].map(([component, label]) => {
      const id = 'update-' + component;
      const input = h('input', { id, type: 'checkbox', 'aria-describedby': id + '-status' });
      const status = h('span.update-status', { id: id + '-status', role: 'status' });
      input.checked = preferences[component];
      input.onchange = async () => {
        const enabled = input.checked;
        input.disabled = true;
        output.textContent = '';
        try {
          const saved = await call('setUpdatePreference', { component, enabled });
          input.checked = saved[component];
        } catch (err) {
          input.checked = !enabled;
          output.textContent = err.message;
        } finally {
          input.disabled = false;
          modal.update();
        }
      };
      const row = h('div.update-preference', {}, h('label.toggle', { for: id }, input, label), status);
      return { component, input, status, row };
    });
    const needsToken = preferences.feed === 'token-required';
    fill(body, [needsToken ? h('p.sub', {}, 'Private feed unavailable. Set NETWIZ_UPDATE_TOKEN and restart NetWiz.') : null,
      options.map(({ row }) => row), output]);
    modal.update = (checks = preferences.checks) => {
      preferences.checks = checks;
      for (const { component, input, status } of options) {
        const check = checks[component];
        status.classList.toggle('failed', input.checked && check?.phase === 'error');
        if (!input.checked || needsToken || !check) status.textContent = '';
        else if (check.phase === 'checked') status.textContent = 'Checked ' + new Date(check.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        else if (check.phase === 'ready') status.textContent = check.version + ' ready';
        else status.textContent = { checking: 'Checking…', downloading: 'Downloading…', error: 'Check failed' }[check.phase];
      }
    };
    modal.update();
  }

  // ----------------------------------------------------------------- wiring

  // One button: it starts a scan, and stops the one that is running.
  $('scan').onclick = () => {
    if (!state.scanning) { showScan(); return; }
    call('stopScan');
    state.stopping = true;
    renderChrome();
  };
  $('openHistory').onclick = openHistory;
  $('checkHost').onclick = () => showHost();
  $('openIpSettings').onclick = () => showIpSettings();
  $('openPlans').onclick = showPlans;
  $('openCommission').onclick = () => showCommission();
  $('openGuestSharing').onclick = showGuestSharing;
  $('openUpdates').onclick = showUpdates;
  for (const [id, list] of [['viewMap', false], ['viewList', true]]) {
    $(id).onclick = () => {
      if (state.list === list) return;
      state.list = list;
      try { localStorage.setItem('netwiz.list', list ? '1' : '0'); } catch { /* use the session value */ }
      render();
    };
  }
  $('toastClose').onclick = () => flash('');
  $('startupRetry').onclick = () => refresh().then(checkPins);
  try {
    state.deep = localStorage.getItem('netwiz.deep') === '1';
    state.list = localStorage.getItem('netwiz.list') === '1';
  } catch { /* defaults */ }

  const search = $('search');
  search.oninput = () => { state.query = search.value; $('searchClear').hidden = !search.value; if (state.st) renderMap(); };
  search.onkeydown = (e) => {
    const value = search.value.trim();
    if (e.key === 'Enter' && state.st && isIp(value)) openDevice({ ip: value, name: value });
    if (e.key === 'Escape') { search.value = ''; search.oninput(); }
  };
  $('searchClear').onclick = () => { search.value = ''; search.oninput(); search.focus(); };

  // A menu or a popover goes away when something else is pressed, and a popover when what it points at moves.
  document.addEventListener('pointerdown', (e) => {
    if (!$('popover').contains(e.target)) closePopover();
    for (const menu of document.querySelectorAll('details.menu[open]')) if (!menu.contains(e.target)) menu.open = false;
  }, true);
  $('map').addEventListener('scroll', () => closePopover(), { passive: true });
  window.addEventListener('resize', () => closePopover());

  $('detailModal').onclick = (e) => { if (e.target === $('detailModal')) closeModal(); };
  document.addEventListener('keydown', (e) => {
    if (!$('askModal').hidden) return;
    if (e.key === 'Escape') {
      if (board.cancel() || closePopover()) { e.preventDefault(); return; }
      if (document.querySelector('details.menu[open]')) { closeMenus(); return; }
      if (state.modal) closeModal();
      return;
    }
    if (e.key !== 'Tab' || !state.modal) return;
    const controls = [...$('detailModal').querySelectorAll('button:not(:disabled), summary, input:not([tabindex="-1"]), select, textarea, [tabindex="0"]')]
      .filter((node) => !node.disabled && node.offsetParent !== null);
    const bound = e.shiftKey ? controls[0] : controls.at(-1);
    const next = e.shiftKey ? controls.at(-1) : controls[0];
    if (document.activeElement === bound && next) { e.preventDefault(); next.focus(); }
  });

  api.onProgress((p) => { if (state.scanning) { state.progress = p; renderChrome(); } });
  api.onUpdate((event) => {
    const modal = state.modal;
    if (event.kind === 'map') {
      setState(event.state);
    } else if (event.kind === 'app-update') {
      note(event.message);
    } else if (event.kind === 'update-status' && modal?.type === 'updates') {
      modal.update?.(event.checks);
    } else if (event.kind === 'watch') {
      state.pins.set(event.result.id, event.result);
      if (state.st) scheduleRender();
      if (modal?.type === 'watch' && modal.pin === event.result.id) modal.update();
    } else if (event.kind === 'check' && modal?.type === 'device' && modal.ip === event.ip && modal.segmentId === event.segmentId) {
      modal.message = event.message;
      const progress = $('diagnosisProgress');
      if (progress) progress.textContent = event.message;
    } else if (event.kind === 'discovery') {
      state.discovering = event.active ? event.names : null;
      if (state.st) renderChrome();
    } else if (event.kind === 'link') {
      note(event.message);
      state.results.clear();
    } else if (event.kind === 'device') {
      if (event.change && event.mac) {
        const key = event.ifIndex + '|' + event.mac;
        const prior = state.recentDevices.get(key);
        if (prior) clearTimeout(prior.timer);
        const timer = setTimeout(() => { state.recentDevices.delete(key); if (state.st) scheduleRender(); }, 45000);
        state.recentDevices.set(key, { change: event.change, timer });
        if (state.st) scheduleRender();
      }
      const segmentId = state.st?.adapters.find((adapter) => adapter.ifIndex === event.ifIndex)?.segmentId;
      if (modal?.type === 'device' && modal.mac && modal.mac === event.mac && (!modal.segmentId || modal.segmentId === segmentId) && event.ip && modal.ip !== event.ip) {
        modal.ip = event.ip;
        modal.result = null;
        modal.message = '';
        if (modal.running) renderModal();
        else runModalCheck();
      }
      note(event.message);
    }
  });

  let netTimer = 0;
  api.onNetChange(() => {
    clearTimeout(netTimer);
    state.results.clear();
    netTimer = setTimeout(async () => { await refresh(); if (state.modal) renderModal(); checkPins(); updateInternetDots(); }, 180);
  });

  setInterval(() => { if (!document.hidden && !state.scanning) refresh(true); }, 15000);
  setInterval(() => { if (!document.hidden) checkPins(); }, 9000);
  setInterval(updateInternetDots, 60000);

  showStartupAddresses();
  // Opening the app runs a Scan, so the map starts from what answers now.
  refresh().then(() => {
    checkPins();
    setTimeout(updateInternetDots, 500);
    if (state.st?.adapters.some((a) => a.up && !a.monitorOnly)) scan();
  });

  // For scripts/shot.js and quick poking from DevTools.
  window.NetWiz = { state, scan, openDevice, openVm, openHistory, closeModal, render, setState };
})();

