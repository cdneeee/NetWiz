'use strict';
// Talks to PowerShell. Two things live here:
//   PsWorker    - a long-lived, read-only worker process (worker.ps1) spoken to in JSON lines.
//   AdminWorker - a session-scoped, UAC-gated helper for named changes.

const { spawn } = require('node:child_process');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');

const POWERSHELL = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

/** Electron packs sources into app.asar, which powershell.exe cannot read. */
function scriptPath(name) {
  return path.join(__dirname, name).replace(/app\.asar([\\/])/, 'app.asar.unpacked$1');
}

/** JSON with every non-ASCII char escaped, so console code pages cannot mangle it. */
function asciiJson(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

class PsWorker {
  constructor(name = 'worker', { script = 'worker.ps1', onEvent = () => {} } = {}) {
    this.name = name;
    this.proc = null;
    this.pending = new Map();
    this.nextId = 1;
    this.script = script;
    this.onEvent = onEvent;
  }

  start() {
    if (this.proc) return;
    const proc = spawn(POWERSHELL, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath(this.script)], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.proc = proc;
    let stderr = '';
    proc.stderr.setEncoding('utf8');
    proc.stderr.on('data', (d) => { stderr = (stderr + d).slice(-2000); });
    const rl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });
    rl.on('line', (raw) => {
      const line = raw.replace(/^\uFEFF/, '').trim();
      if (!line.startsWith('{')) return;
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      if (msg.event && this.proc === proc) { this.onEvent(msg); return; }
      const waiter = this.pending.get(msg.id);
      if (!waiter || waiter.proc !== proc) return;
      this.pending.delete(msg.id);
      clearTimeout(waiter.timer);
      if (msg.ok) waiter.resolve(msg.data);
      else waiter.reject(new Error(msg.error || 'PowerShell worker error'));
    });
    const fail = (why) => {
      if (this.proc === proc) this.proc = null;
      for (const [id, waiter] of this.pending) {
        if (waiter.proc !== proc) continue;
        this.pending.delete(id);
        clearTimeout(waiter.timer);
        waiter.reject(new Error(`PowerShell ${this.name} ${why}${stderr ? ': ' + stderr.trim() : ''}`));
      }
    };
    proc.on('exit', (code) => fail(`exited (code ${code})`));
    proc.on('error', (err) => fail(`failed to start: ${err.message}`));
    proc.stdin.on('error', () => {});
  }

  /** Send one request. Requests are answered in order; a timeout restarts the worker. */
  call(cmd, args = {}, timeoutMs = 20000) {
    return new Promise((resolve, reject) => {
      this.start();
      const proc = this.proc;
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`PowerShell ${this.name} timed out on "${cmd}"`));
        if (this.proc === proc) this.stop();
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer, proc });
      proc.stdin.write(asciiJson({ id, cmd, args }) + '\n');
    });
  }

  stop() {
    const proc = this.proc;
    this.proc = null;
    if (proc) {
      try { proc.stdin.end(); } catch { /* already gone */ }
      setTimeout(() => { try { proc.kill(); } catch { /* already gone */ } }, 300).unref?.();
    }
  }
}

function launchAdmin(pipeName, token, alreadyElevated) {
  const script = scriptPath('elevated.ps1');
  const args = ['-NoLogo', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', script,
    '-Pipe', pipeName, '-ParentId', String(process.pid), '-Token', token];
  if (alreadyElevated) return spawn(POWERSHELL, args, { windowsHide: true, stdio: 'ignore' });
  const launcher = "$ErrorActionPreference='Stop'; "
    + 'try { $p = Start-Process -FilePath $env:NETWIZ_PS -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList $env:NETWIZ_ELEVATED_ARGS; exit $p.ExitCode } '
    + 'catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; if ($e.NativeErrorCode -eq 1223) { exit 1223 }; exit 1 }';
  return spawn(POWERSHELL, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', launcher], {
    windowsHide: true, stdio: 'ignore',
    env: { ...process.env, NETWIZ_PS: POWERSHELL, NETWIZ_ELEVATED_ARGS: args.map((arg) => arg === script ? `"${arg}"` : arg).join(' ') },
  });
}

class AdminWorker {
  constructor({ onStatus = () => {}, launch = launchAdmin, timeoutMs = 120000 } = {}) {
    this.onStatus = onStatus;
    this.launch = launch;
    this.timeoutMs = timeoutMs;
    this.session = null;
  }

  get active() { return Boolean(this.session?.active); }

  async call(op, args = {}, { alreadyElevated = false } = {}) {
    const session = this.session ??= this.start(alreadyElevated);
    const ready = await session.ready;
    if (!ready.ok) return ready;
    const run = session.queue.then(() => this.session === session ? session.send(op, args)
      : { ok: false, error: 'The admin session closed. Try the change again.' });
    session.queue = run.catch(() => {});
    return run;
  }

  stop() { this.session?.close({ ok: false, error: 'The admin session closed.' }); }

  start(alreadyElevated) {
    const pipeName = `netwiz-${crypto.randomBytes(12).toString('hex')}`;
    const token = crypto.randomBytes(32).toString('hex');
    const sockets = new Set();
    const pending = new Map();
    let nextId = 1;
    let client = null;
    let closed = false;
    let signalReady;

    function receive(socket, message) {
      if (!client) {
        if (message.token !== token || message.elevated !== true) { socket.destroy(); return; }
        client = socket;
        clearTimeout(startupTimer);
        server.close();
        for (const candidate of sockets) if (candidate !== client) candidate.destroy();
        signalReady({ ok: true });
        session.active = true;
        session.notify();
        return;
      }
      if (socket !== client) return;
      const waiter = pending.get(message.id);
      if (!waiter) return;
      pending.delete(message.id);
      clearTimeout(waiter.timer);
      waiter.resolve(typeof message.result?.ok === 'boolean' ? message.result
        : { ok: false, error: 'The admin helper returned an unreadable result.' });
    }

    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.setEncoding('utf8');
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk;
        if (buffer.length > 65536) { socket.destroy(); return; }
        let end;
        while (!socket.destroyed && (end = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, end);
          buffer = buffer.slice(end + 1);
          let message;
          try { message = JSON.parse(line); } catch { socket.destroy(); return; }
          if (!message || typeof message !== 'object') { socket.destroy(); return; }
          receive(socket, message);
        }
      });
      socket.on('error', () => socket.destroy());
      socket.on('close', () => {
        sockets.delete(socket);
        if (socket === client) close({ ok: false, error: 'The admin helper disconnected. Check the adapter before retrying a change.' });
      });
    });
    const close = (result) => {
      if (closed) return;
      closed = true;
      clearTimeout(startupTimer);
      if (server.listening) server.close();
      for (const socket of sockets) socket.destroy();
      signalReady(result);
      for (const waiter of pending.values()) { clearTimeout(waiter.timer); waiter.resolve(result); }
      pending.clear();
      if (this.session === session) this.session = null;
      if (session.active) session.notify();
    };
    const session = {
      active: false,
      close,
      queue: Promise.resolve(),
      ready: new Promise((resolve) => { signalReady = resolve; }),
      notify: this.onStatus,
      send: (op, args) => new Promise((resolve) => {
        const id = nextId++;
        const timer = setTimeout(() => close({ ok: false, error: 'The admin change timed out. Check the adapter before retrying.' }), this.timeoutMs);
        pending.set(id, { resolve, timer });
        client.write(asciiJson({ id, op, args }) + '\n');
      }),
    };
    const startupTimer = setTimeout(() => close({ ok: false, error: 'Timed out waiting for Windows permission.' }), this.timeoutMs);
    server.on('error', (err) => close({ ok: false, error: `Could not start the admin session: ${err.message}` }));
    server.listen(`\\\\.\\pipe\\${pipeName}`, () => {
      if (closed) { server.close(); return; }
      let child;
      try { child = this.launch(pipeName, token, alreadyElevated); }
      catch (err) { close({ ok: false, error: `Could not start PowerShell: ${err.message}` }); return; }
      child.on('error', (err) => close({ ok: false, error: `Could not start PowerShell: ${err.message}` }));
      child.on('exit', (code) => close(code === 1223
        ? { ok: false, cancelled: true, error: 'Cancelled at the Windows permission prompt.' }
        : { ok: false, error: `The admin helper exited (code ${code}).` }));
    });
    return session;
  }
}

/** Keep the single-operation API available to older callers. */
async function runElevated(op, args, options = {}) {
  const worker = new AdminWorker({ timeoutMs: options.timeoutMs });
  try { return await worker.call(op, args, options); }
  finally { worker.stop(); }
}

module.exports = { PsWorker, AdminWorker, runElevated, POWERSHELL, scriptPath };
