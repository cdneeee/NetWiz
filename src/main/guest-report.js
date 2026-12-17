'use strict';

const { isUnicastIPv4, normMac } = require('./net-util');

function command(ip, port, os) {
  if (os === 'linux') return [
    `python3 - '${ip}' '${port}' <<'NETWIZ'`,
    'import errno, json, socket, subprocess, sys',
    'target, port = sys.argv[1], int(sys.argv[2])',
    'try:',
    '    raw = subprocess.check_output(["ip", "-j", "route", "get", target], stderr=subprocess.DEVNULL)',
    '    route = json.loads(raw)[0]',
    'except (OSError, subprocess.SubprocessError, ValueError, IndexError):',
    '    route = {}',
    'mac = ""',
    'if route.get("dev"):',
    '    try:',
    '        raw = subprocess.check_output(["ip", "-j", "link", "show", "dev", route["dev"]], stderr=subprocess.DEVNULL)',
    '        mac = json.loads(raw)[0].get("address", "")',
    '    except (OSError, subprocess.SubprocessError, ValueError, IndexError):',
    '        pass',
    'status = "Connected"',
    'try:',
    '    with socket.create_connection((target, port), timeout=2.5):',
    '        pass',
    'except TimeoutError:',
    '    status = "TimedOut"',
    'except OSError as error:',
    '    status = {errno.ECONNREFUSED: "ConnectionRefused", errno.EACCES: "AccessDenied",',
    '              errno.EPERM: "AccessDenied", errno.ENETUNREACH: "NetworkUnreachable",',
    '              errno.EHOSTUNREACH: "HostUnreachable", errno.EADDRNOTAVAIL: "AddressNotAvailable"}.get(error.errno, "Unknown")',
    'print(json.dumps(dict(target=target, port=port, os="linux", status=status, mac=mac,',
    '                      source=route.get("prefsrc", route.get("src", "")), adapter=route.get("dev", ""),',
    '                      gateway=route.get("gateway", ""), route=route.get("dst", ""))))',
    'NETWIZ',
  ].join('\n');
  return [
    `$target = '${ip}'; $port = ${port}`,
    `$route = @(Find-NetRoute -RemoteIPAddress $target -ErrorAction SilentlyContinue)`,
    `$source = $route | Where-Object { $_.IPAddress } | Select-Object -First 1`,
    `$next = $route | Where-Object { $_.DestinationPrefix } | Select-Object -First 1`,
    `$adapter = if ($source) { Get-NetAdapter -InterfaceIndex $source.InterfaceIndex -ErrorAction SilentlyContinue }`,
    `$client = New-Object Net.Sockets.TcpClient`,
    `$status = 'Connected'`,
    `try { if (-not $client.ConnectAsync($target, $port).Wait(2500)) { $status = 'TimedOut' } } catch {`,
    `  $errorInfo = $_.Exception.GetBaseException()`,
    `  $status = if ($errorInfo -is [Net.Sockets.SocketException]) { [string]$errorInfo.SocketErrorCode } else { 'Unknown' }`,
    `} finally { $client.Dispose() }`,
    `@{ target = $target; port = $port; status = $status; source = [string]$source.IPAddress; mac = [string]$adapter.MacAddress; adapter = [string]$next.InterfaceAlias; gateway = [string]$next.NextHop; route = [string]$next.DestinationPrefix } | ConvertTo-Json -Compress`,
  ].join('\n');
}

function explain(data, port, vm, segmentId, source, matched) {
  const adapter = typeof data.adapter === 'string' ? data.adapter.slice(0, 100) : '';
  const detail = source ? `Guest source ${source}${adapter ? ` on ${adapter}` : ''}.` : 'The guest supplied no source address.';
  const destination = vm?.nics.find((nic) => segmentId && nic.segmentId === segmentId);
  const selected = matched || vm?.nics.find((nic) => source && nic.ips.includes(source));
  if (data.status !== 'Connected' && destination && selected && selected.index !== destination.index) {
    return { level: 'fail', title: `The VM used adapter ${selected.index + 1} instead of adapter ${destination.index + 1}`, detail,
      next: `Check the guest's IP and route on adapter ${destination.index + 1}, which is on the device's network.` };
  }
  switch (data.status) {
    case 'Connected':
      return { level: 'ok', title: `The VM connected on TCP ${port}`, detail, next: 'If the engineering app still fails, check its target, selected interface, and protocol settings.' };
    case 'ConnectionRefused':
      return { level: 'warn', title: `TCP ${port} was refused`, detail, next: 'Check that the requested service is running and listening on that address and port.' };
    case 'AccessDenied':
      return { level: 'fail', title: data.os === 'linux' ? 'Linux denied the connection inside the VM' : 'Windows denied the connection inside the VM',
        detail, next: 'Review outbound firewall, VPN, or endpoint policy in the VM for this application and destination.' };
    case 'NetworkUnreachable':
    case 'HostUnreachable':
    case 'AddressNotAvailable':
      return { level: 'fail', title: 'The VM reported an unreachable network or host', detail, next: 'Check the guest NIC address, subnet and selected route, then check where that virtual NIC is bridged.' };
    case 'TimedOut':
      return { level: 'warn', title: `The VM received no response on TCP ${port}`, detail, next: source && data.route ? 'Compare this port from the host, then check the VM’s selected adapter and the network path.' : 'Configure a valid IP and route on the VM’s network adapter, then retry.' };
    default:
      return { level: 'warn', title: 'The guest check could not determine a cause', detail, next: 'Confirm the guest’s adapter and route, then rerun the check.' };
  }
}

function analyze(report, ip, port, vm, segmentId) {
  if (typeof report !== 'string' || report.length > 4096) throw new Error('Paste the short JSON report from the VM.');
  let data;
  try { data = JSON.parse(report); } catch { throw new Error('Paste the JSON line printed by the VM check.'); }
  if (!data || data.target !== ip || data.port !== port) throw new Error('This report belongs to a different address or service port.');
  const source = isUnicastIPv4(data.source) ? data.source : null;
  const mac = typeof data.mac === 'string' ? normMac(data.mac) : null;
  const matches = mac && vm?.running ? vm.nics.filter((nic) => nic.mac === mac) : [];
  const matched = matches.length === 1 ? matches[0] : null;
  const result = explain(data, port, vm, segmentId, source, matched);
  if (source && matched?.state === 'ok' && matched.via === 'bridged') {
    result.observation = { ip: source, mac, segmentId: matched.segmentId, index: matched.index };
  }
  return result;
}

module.exports = { command, analyze };
