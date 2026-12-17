# NetWiz host-state worker.
# Reads one JSON request per line on stdin: {"id":1,"cmd":"snapshot","args":{...}}
# Writes one JSON response per line on stdout: {"id":1,"ok":true,"data":...}
# Read-only: nothing in this file changes system configuration.

$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}

function Get-RegValue($path, $name) {
  try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}

function Get-NeighborList {
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($n in @(Get-NetNeighbor -State Reachable, Stale, Delay, Probe -ErrorAction SilentlyContinue)) {
    $mac = [string]$n.LinkLayerAddress
    if (-not $mac -or $mac -eq '00-00-00-00-00-00' -or $mac -eq '000000000000') { continue }
    $ip = [string]$n.IPAddress
    $v6 = ([string]$n.AddressFamily -eq 'IPv6')
    if ($v6 -and -not $ip.StartsWith('fe80', [StringComparison]::OrdinalIgnoreCase)) { continue }
    $out.Add(@{ ifIndex = [int]$n.InterfaceIndex; ip = $ip; mac = $mac; state = [string]$n.State; v6 = $v6 })
  }
  return , $out.ToArray()
}

function Get-VMwareState {
  $install = $null
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation', 'HKLM:\SOFTWARE\VMware, Inc.\VMware Workstation', 'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Player') {
    $p = Get-RegValue $k 'InstallPath'
    if ($p -and (Test-Path -LiteralPath (Join-Path $p 'vmrun.exe'))) { $install = [string]$p; break }
  }
  if (-not $install) {
    foreach ($p in "$env:ProgramFiles\VMware\VMware Workstation", "${env:ProgramFiles(x86)}\VMware\VMware Workstation") {
      if ($p -and (Test-Path -LiteralPath (Join-Path $p 'vmrun.exe'))) { $install = $p; break }
    }
  }

  $vmnets = New-Object System.Collections.Generic.List[object]
  $seen = @{}
  foreach ($root in 'HKLM:\SOFTWARE\VMware, Inc.\VMnetLib\VMnetConfig', 'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig') {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
      $name = $key.PSChildName.ToLower()
      if ($name -notmatch '^vmnet(\d+)$' -or $seen.ContainsKey($name)) { continue }
      $seen[$name] = $true
      $kp = $key.PSPath
      $vmnets.Add(@{
          number     = [int]$Matches[1]
          subnet     = [string](Get-RegValue $kp 'IPSubnetAddress')
          mask       = [string](Get-RegValue $kp 'IPSubnetMask')
          useAdapter = ((Get-RegValue "$kp\Adapter" 'UseAdapter') -eq 1)
          useDhcp    = ((Get-RegValue "$kp\DHCP" 'UseDHCP') -eq 1)
          useNat     = ((Get-RegValue "$kp\NAT" 'UseNAT') -eq 1)
        })
    }
  }

  # Which physical adapter each VMnet is bridged onto. 0xFFFFFFFF means "not bridged".
  $bridge = New-Object System.Collections.Generic.List[object]
  $bk = 'HKLM:\SYSTEM\CurrentControlSet\Services\VMnetBridge\Parameters\Adapters'
  if (Test-Path -LiteralPath $bk) {
    foreach ($key in @(Get-ChildItem -LiteralPath $bk -ErrorAction SilentlyContinue)) {
      $v = Get-RegValue $key.PSPath 'VMnet'
      if ($null -eq $v) { continue }
      $n = [int64]$v
      if ($n -ge 0 -and $n -le 19) { $bridge.Add(@{ guid = $key.PSChildName.ToUpper(); vmnet = [int]$n }) }
    }
  }

  $services = New-Object System.Collections.Generic.List[object]
  foreach ($s in @(Get-Service -Name 'VMnetDHCP', 'VMware NAT Service', 'VMAuthdService' -ErrorAction SilentlyContinue)) {
    $services.Add(@{ name = $s.Name; status = [string]$s.Status })
  }

  return @{
    installPath = $install
    vmnets      = $vmnets.ToArray()
    bridge      = $bridge.ToArray()
    services    = $services.ToArray()
    bridgeInstalled = (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\VMnetBridge')
  }
}

function Get-Snapshot([switch]$WithoutNeighbors) {
  $ipif = @{}
  foreach ($i in @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $ipif[[int]$i.ifIndex] = $i }
  $dns = @{}
  foreach ($d in @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { $dns[[int]$d.InterfaceIndex] = @($d.ServerAddresses) }
  $profiles = @{}
  foreach ($p in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) { $profiles[[int]$p.InterfaceIndex] = $p }

  $addrByIf = @{}
  $persistent = @{}
  $persistentKnown = $true
  try {
    foreach ($a in @(Get-NetIPAddress -PolicyStore PersistentStore -ErrorAction Stop)) {
      if ([string]$a.AddressFamily -ne 'IPv4') { continue }
      $persistent["$($a.InterfaceIndex)|$($a.IPAddress)"] = $a
    }
  } catch { $persistentKnown = $false }
  foreach ($a in @(Get-NetIPAddress -ErrorAction SilentlyContinue)) {
    $idx = [int]$a.InterfaceIndex
    if (-not $addrByIf.ContainsKey($idx)) { $addrByIf[$idx] = New-Object System.Collections.Generic.List[object] }
    $key = "$idx|$($a.IPAddress)"
    $addrByIf[$idx].Add(@{
        ip           = [string]$a.IPAddress
        prefix       = [int]$a.PrefixLength
        v6           = ([string]$a.AddressFamily -eq 'IPv6')
        origin       = [string]$a.PrefixOrigin
        state        = [string]$a.AddressState
        skipAsSource = [bool]$a.SkipAsSource
        store        = if ($persistent.ContainsKey($key)) { 'PersistentStore' } elseif ($persistentKnown) { 'ActiveStore' } else { $null }
      })
    $persistent.Remove($key)
  }
  foreach ($a in $persistent.Values) {
    $idx = [int]$a.InterfaceIndex
    if (-not $addrByIf.ContainsKey($idx)) { $addrByIf[$idx] = New-Object System.Collections.Generic.List[object] }
    $addrByIf[$idx].Add(@{ ip = [string]$a.IPAddress; prefix = [int]$a.PrefixLength; v6 = $false;
        origin = [string]$a.PrefixOrigin; state = 'Configured'; skipAsSource = [bool]$a.SkipAsSource; store = 'PersistentStore' })
  }

  $routes = New-Object System.Collections.Generic.List[object]
  foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    $dest = [string]$r.DestinationPrefix
    if ($dest.StartsWith('224.') -or $dest.StartsWith('255.')) { continue }
    $routes.Add(@{ dest = $dest; nextHop = [string]$r.NextHop; ifIndex = [int]$r.InterfaceIndex; metric = [int]$r.RouteMetric; store = [string]$r.Store })
  }

  $adapters = New-Object System.Collections.Generic.List[object]
  foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
    $status = [string]$a.Status
    if ($status -eq 'Not Present') { continue }
    $idx = [int]$a.ifIndex
    $if4 = $ipif[$idx]
    $adapters.Add(@{
        ifIndex    = $idx
        name       = [string]$a.Name
        desc       = [string]$a.InterfaceDescription
        guid       = ([string]$a.InterfaceGuid).ToUpper()
        mac        = [string]$a.MacAddress
        status     = $status
        media      = [string]$a.PhysicalMediaType
        virtual    = [bool]$a.Virtual
        hardware   = [bool]$a.HardwareInterface
        linkSpeed  = [string]$a.LinkSpeed
        dhcp       = if ($if4) { ([string]$if4.Dhcp -eq 'Enabled') } else { $false }
        ipv4Enabled = [bool]$if4
        metric     = if ($if4) { [int]$if4.InterfaceMetric } else { 0 }
        forwarding = if ($if4) { ([string]$if4.Forwarding -eq 'Enabled') } else { $false }
        # @( ) matters: an `if` expression unrolls a one-element array into a scalar.
        addresses  = @(if ($addrByIf.ContainsKey($idx)) { $addrByIf[$idx].ToArray() })
        dns        = @(if ($dns.ContainsKey($idx)) { $dns[$idx] })
        profile    = if ($profiles.ContainsKey($idx)) { [string]$profiles[$idx].NetworkCategory } else { $null }
        ipv4Connectivity = if ($profiles.ContainsKey($idx)) { [string]$profiles[$idx].IPv4Connectivity } else { $null }
        ipv6Connectivity = if ($profiles.ContainsKey($idx)) { [string]$profiles[$idx].IPv6Connectivity } else { $null }
      })
  }

  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

  $snapshot = @{
    hostname  = $env:COMPUTERNAME
    elevated  = [bool]$admin
    adapters  = $adapters.ToArray()
    routes    = $routes.ToArray()
    vmware    = (Get-VMwareState)
  }
  if (-not $WithoutNeighbors) { $snapshot['neighbors'] = Get-NeighborList }
  return $snapshot
}

function Invoke-PingMany($ips, [int]$timeout) {
  $items = New-Object System.Collections.Generic.List[object]
  foreach ($ip in @($ips)) {
    $p = New-Object System.Net.NetworkInformation.Ping
    $task = $null
    try { $task = $p.SendPingAsync([string]$ip, $timeout) } catch {}
    $items.Add(@{ ip = [string]$ip; ping = $p; task = $task })
  }
  $tasks = [System.Threading.Tasks.Task[]]@($items | Where-Object { $_.task } | ForEach-Object { $_.task })
  if ($tasks.Length -gt 0) { try { [void][System.Threading.Tasks.Task]::WaitAll($tasks, $timeout + 1500) } catch {} }
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($i in $items) {
    $entry = @{ ip = $i.ip; ok = $false; ms = $null; status = 'Error' }
    if ($i.task -and [string]$i.task.Status -eq 'RanToCompletion') {
      $r = $i.task.Result
      $entry.status = [string]$r.Status
      if ($r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $entry.ok = $true; $entry.ms = [int]$r.RoundtripTime }
    }
    $out.Add($entry)
    try { $i.ping.Dispose() } catch {}
  }
  return , $out.ToArray()
}

function Find-RouteFor([string]$ip, [uint32]$ifIndex = 0) {
  $res = @{ ip = $ip; ifIndex = $null; source = $null; nextHop = $null; dest = $null }
  $parameters = @{ RemoteIPAddress = $ip; ErrorAction = 'Stop' }
  if ($ifIndex -gt 0) { $parameters.InterfaceIndex = $ifIndex }
  foreach ($o in @(Find-NetRoute @parameters)) {
    if ($o.PSObject.Properties['DestinationPrefix']) {
      $res.ifIndex = [int]$o.InterfaceIndex; $res.nextHop = [string]$o.NextHop; $res.dest = [string]$o.DestinationPrefix
    } elseif ($o.PSObject.Properties['IPAddress']) {
      $res.source = [string]$o.IPAddress
    }
  }
  return $res
}

# ARP on a chosen interface for ANY IPv4 address, in or out of the interface's own
# subnets. This is what lets NetWiz find devices sitting in a foreign subnet on the
# same wire without first re-addressing the adapter.
$script:ArpReady = $null
function Initialize-Arp {
  if ($null -ne $script:ArpReady) { return $script:ArpReady }
  try {
    Add-Type -Path (Join-Path $PSScriptRoot 'NetWizArp.cs')
    $script:ArpReady = $true
  } catch {
    $script:ArpReady = $false
    $script:ArpError = $_.Exception.Message
  }
  return $script:ArpReady
}

function Invoke-ArpSweep($items, [int]$threads) {
  if (-not (Initialize-Arp)) { throw "ARP helper unavailable: $($script:ArpError)" }
  $list = [string[]]@($items | ForEach-Object { "$([int]$_.ifIndex) $([string]$_.ip)" })
  if ($list.Length -eq 0) { return , @() }
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($hit in [NetWizArp]::Sweep($list, $threads)) {
    $parts = $hit.Split(' ')
    $out.Add(@{ ifIndex = [int]$parts[0]; ip = $parts[1]; mac = $parts[2] })
  }
  return , $out.ToArray()
}

while ($true) {
  $line = [Console]::In.ReadLine()
  if ($null -eq $line) { break }
  if (-not $line.Trim()) { continue }
  $id = 0
  $resp = $null
  try {
    $req = $line | ConvertFrom-Json
    $id = $req.id
    $a = $req.args
    $data = $null
    switch ([string]$req.cmd) {
      'ping'      { $data = @{ pong = $true } }
      'snapshot'  { $data = Get-Snapshot -WithoutNeighbors:([bool]$a.withoutNeighbors) }
      'neighbors' { $data = Get-NeighborList }
      'pingMany'  { $data = Invoke-PingMany $a.ips ([int]$a.timeout) }
      'route'     { $data = Find-RouteFor ([string]$a.ip) ([uint32]$a.ifIndex) }
      'pathRules' {
        $data = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name 'NetWizPath-*' -ErrorAction SilentlyContinue | Where-Object {
          $_.Group -eq 'NetWiz connection controls' -and [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Block'
        } | ForEach-Object { [string]$_.Name })
      }
      'proxy'     {
        $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $data = @{ manual = if ((Get-RegValue $key 'ProxyEnable') -eq 1) { [string](Get-RegValue $key 'ProxyServer') } else { $null }; automatic = [bool](Get-RegValue $key 'AutoConfigURL') }
      }
      'arp'       { $data = Invoke-ArpSweep $a.items ([int]$a.threads) }
      'natConnections' {
        # VMware NAT makes its guests' connections from this PC; established ones show which work.
        $nat = Get-Process vmnat -ErrorAction SilentlyContinue | Select-Object -First 1
        $data = if (-not $nat) { @() } else {
          @(Get-NetTCPConnection -OwningProcess $nat.Id -State Established -ErrorAction SilentlyContinue |
            ForEach-Object { @{ remote = [string]$_.RemoteAddress; port = [int]$_.RemotePort } })
        }
      }
      default     { throw "Unknown command '$($req.cmd)'" }
    }
    $resp = @{ id = $id; ok = $true; data = $data }
  } catch {
    $resp = @{ id = $id; ok = $false; error = [string]$_.Exception.Message }
  }
  [Console]::Out.WriteLine(($resp | ConvertTo-Json -Depth 8 -Compress))
}
