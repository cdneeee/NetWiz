'use strict';

const { isUnicastIPv4, normMac } = require('./net-util');
const { execFile } = require('node:child_process');
const os = require('node:os');
const path = require('node:path');

const ENDPOINTS = ['https://www.microsoft.com/', 'https://www.cloudflare.com/'];
const CURL_ARGS = ['-q', '--head', '--silent', '--max-time', '5', '--write-out', '%{http_code} %{local_ip}'];

async function run(token) {
  const success = ([code, reply]) => code === 0 && /^[234][0-9]{2} /.test(reply) && !reply.startsWith('407 ');
  const checks = ENDPOINTS.map(() => [-1, '000']);
  const controller = new AbortController();
  const result = Promise.withResolvers();
  let pending = ENDPOINTS.length;
  const curl = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'curl.exe');
  for (const [index, url] of ENDPOINTS.entries()) {
    execFile(curl, [...CURL_ARGS, '--output', 'NUL', url], { windowsHide: true, timeout: 6000, signal: controller.signal }, (error, stdout) => {
      checks[index] = [error ? (Number.isInteger(error.code) ? error.code : -1) : 0, stdout.trim()];
      pending -= 1;
      if (!pending || success(checks[index])) result.resolve([...checks]);
    });
  }
  const completed = await result.promise;
  controller.abort();
  const adapters = Object.values(os.networkInterfaces()).flat().filter(Boolean);
  const source = completed.find(success)?.[1].split(/\s+/)[1];
  return JSON.stringify({ test: 'netwiz-internet', token, checks: completed, macs: [...new Set(adapters.map((entry) => entry.mac))],
    sourceMac: adapters.find((entry) => entry.address === source)?.mac || '' });
}

function command(token, os) {
  if (os === 'linux') return [
    `python3 - '${token}' <<'NETWIZ'`,
    'import json, pathlib, re, shutil, subprocess, sys',
    'if not shutil.which("curl"):',
    '    sys.exit("The VM internet test requires curl.")',
    'checks = []',
    `for url in ${JSON.stringify(ENDPOINTS)}:`,
    `    result = subprocess.run(["curl", *${JSON.stringify(CURL_ARGS)}, "--output", "/dev/null", url], capture_output=True, text=True)`,
    '    checks.append([result.returncode, result.stdout.strip()])',
    '    if result.returncode == 0 and re.match(r"^[234][0-9]{2} ", result.stdout) and not result.stdout.startswith("407 "):',
    '        break',
    'macs = [p.read_text().strip() for p in pathlib.Path("/sys/class/net").glob("*/address")]',
    'source_mac = ""',
    'try:',
    '    source = checks[-1][1].split()[1]',
    '    interfaces = json.loads(subprocess.check_output(["ip", "-j", "address", "show"], stderr=subprocess.DEVNULL))',
    '    source_mac = next((i.get("address", "") for i in interfaces if any(a.get("local") == source for a in i.get("addr_info", []))), "")',
    'except (IndexError, OSError, subprocess.SubprocessError, ValueError):',
    '    pass',
    'print(json.dumps(dict(test="netwiz-internet", token=sys.argv[1], checks=checks, macs=macs, sourceMac=source_mac)))',
    'NETWIZ',
  ].join('\n');
  return ['& {', `  $token = '${token}'`, ...windowsTest(true), '}'].join('\n');
}

function windowsTest(clipboard = false) {
  return [
    "  $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'",
    "  if (-not [IO.File]::Exists($curl)) { throw 'The VM internet test requires curl.exe.' }",
    '  $checks = @()',
    `  foreach ($url in @(${ENDPOINTS.map((url) => `'${url}'`).join(', ')})) {`,
    `    $reply = & $curl ${CURL_ARGS.map((arg) => `'${arg}'`).join(' ')} --output NUL $url`,
    '    $checks += ,@($LASTEXITCODE, [string]$reply)',
    `    if ($LASTEXITCODE -eq 0 -and $reply -match '^[234][0-9]{2} ' -and $reply -notmatch '^407 ') { break }`,
    '  }',
    '  $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)',
    '  $macs = @($adapters | Select-Object -ExpandProperty MacAddress)',
    `  $local = ([string]$reply -split '\\s+')[1]`,
    '  $source = if ($local) { Get-NetIPAddress -IPAddress $local -ErrorAction SilentlyContinue | Select-Object -First 1 }',
    '  $sourceMac = if ($source) { $adapters | Where-Object ifIndex -eq $source.InterfaceIndex | Select-Object -First 1 -ExpandProperty MacAddress }',
    `  $report = @{test = 'netwiz-internet'; token = $token; checks = $checks; macs = $macs; sourceMac = $sourceMac} | ConvertTo-Json -Compress -Depth 4`,
    ...(clipboard ? ['  Set-Clipboard -Value $report -ErrorAction SilentlyContinue'] : []),
    '  Write-Output $report',
  ];
}

function analyze(report, token, vm) {
  if (typeof report !== 'string' || report.length > 8192) throw new Error('Paste the JSON line printed by the VM internet test.');
  let data;
  try { data = JSON.parse(report); } catch { throw new Error('Paste the JSON line printed by the VM internet test.'); }
  if (data?.test !== 'netwiz-internet' || data.token !== token || !Array.isArray(data.checks) || !data.checks.length || data.checks.length > ENDPOINTS.length) {
    throw new Error('This report does not match the current VM test. Copy and run a fresh test.');
  }
  const macs = new Set(Array.isArray(data.macs) ? data.macs.map(normMac).filter(Boolean) : []);
  const expected = vm.nics.map((nic) => normMac(nic.mac)).filter(Boolean);
  if (macs.size && expected.length && !expected.some((mac) => macs.has(mac))) {
    throw new Error('The report came from a different VM. Run the test in ' + vm.name + '.');
  }
  const checks = data.checks.map((check, index) => {
    if (!Array.isArray(check) || !Number.isInteger(check[0]) || typeof check[1] !== 'string') throw new Error('The VM internet report is incomplete.');
    const match = /^(\d{3})(?:\s+([\dA-Fa-f:.]+))?$/.exec(check[1].trim());
    return { exitCode: check[0], code: Number(match?.[1] || 0), source: match?.[2] || null, host: new URL(ENDPOINTS[index]).hostname };
  });
  const success = checks.find((check) => check.exitCode === 0 && check.code >= 200 && check.code < 500 && check.code !== 407);
  if (success) {
    const mac = normMac(data.sourceMac);
    const nic = vm.nics.find((entry) => entry.state === 'ok' && (mac ? normMac(entry.mac) === mac : isUnicastIPv4(success.source) && entry.ips.includes(success.source)));
    return { level: 'ok', label: 'Internet working', summary: `The VM reached ${success.host} over HTTPS${nic ? ` using adapter ${nic.index + 1}` : ''}.`,
      source: success.source, nicIndex: nic?.index ?? null };
  }
  const dns = checks.every(({ exitCode }) => exitCode === 5 || exitCode === 6);
  const proxy = checks.some(({ code }) => code === 407);
  const tls = checks.some(({ exitCode }) => [35, 51, 60].includes(exitCode));
  return { level: 'fail', label: 'Internet check failed', summary: dns ? 'The guest could not resolve the test names or its proxy.'
    : proxy ? 'The guest’s proxy requires authentication.' : tls ? 'The guest could not establish a trusted HTTPS connection.'
      : 'Neither HTTPS test succeeded inside the VM.',
  next: dns ? 'Check DNS and the default gateway inside the VM.' : proxy ? 'Check the proxy settings inside the VM.'
    : tls ? 'Check the guest’s clock, trusted certificates, and HTTPS inspection settings.' : 'Check the guest’s default route, proxy, and firewall.' };
}

module.exports = { command, analyze, run, windowsTest };
