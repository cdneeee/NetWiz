# NetWiz's session helper accepts only the named network operations below.
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^netwiz-[a-f0-9]{24}$')]
  [string]$Pipe,

  [Parameter(Mandatory = $true)]
  [uint32]$ParentId,

  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[a-f0-9]{64}$')]
  [string]$Token
)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
Set-Location -LiteralPath ([Environment]::SystemDirectory)
. (Join-Path $PSScriptRoot 'temporary-ip.ps1')
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function New-Result($result) {
  $result.log = $log.ToArray()
  return $result
}

function Get-TargetAdapter {
  $adapter = Get-NetAdapter -InterfaceIndex $IfIndex -ErrorAction Stop
  if (-not $adapter) { throw "No network adapter with index $IfIndex." }
  if ($AdapterGuid -and [guid]$adapter.InterfaceGuid -ne [guid]$AdapterGuid) { throw 'Windows assigned this interface index to a different adapter. Reopen IP settings.' }
  return $adapter
}

function Get-ValidIp {
  $parsed = $null
  if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork') { throw "Not an IPv4 address: '$Ip'." }
  return $parsed.ToString()
}

function Get-ManualIpv4Addresses([int]$Index, [string]$Store) {
  Get-NetIPAddress -PolicyStore $Store | Where-Object {
    $_.InterfaceIndex -eq $Index -and [string]$_.AddressFamily -eq 'IPv4' -and [string]$_.PrefixOrigin -eq 'Manual'
  }
}

function Read-Ipv4Policy([int]$Index, [string]$Store) {
  $addresses = @(Get-ManualIpv4Addresses $Index $Store | Sort-Object IPAddress | ForEach-Object {
    [ordered]@{ ip = [string]$_.IPAddress; prefix = [int]$_.PrefixLength; skip = [bool]$_.SkipAsSource; type = [string]$_.Type }
  })
  # A CIM property filter can throw on a store with no IPv4 entries. Filter after reading it.
  $gateways = @(Get-NetRoute -PolicyStore $Store | Where-Object {
    $_.InterfaceIndex -eq $Index -and [string]$_.AddressFamily -eq 'IPv4' -and $_.DestinationPrefix -eq '0.0.0.0/0' -and [string]$_.Protocol -eq 'NetMgmt'
  } | Sort-Object NextHop | ForEach-Object {
    [ordered]@{ ip = [string]$_.NextHop; metric = [int]$_.RouteMetric }
  })
  return [ordered]@{ addresses = $addresses; gateways = $gateways }
}

function Read-Ipv4Configuration([int]$Index) {
  $interface = Get-NetIPInterface -InterfaceIndex $Index -AddressFamily IPv4
  return [ordered]@{
    dhcp = ([string]$interface.Dhcp -eq 'Enabled')
    persistent = (Read-Ipv4Policy $Index 'PersistentStore')
    active = (Read-Ipv4Policy $Index 'ActiveStore')
  }
}

function Compare-Ipv4Configuration($First, $Second) {
  return (ConvertTo-Json -InputObject $First -Depth 8 -Compress) -ceq (ConvertTo-Json -InputObject $Second -Depth 8 -Compress)
}

function Set-Ipv4Policy([int]$Index, [string]$Store, [bool]$Dhcp, $Policy) {
  # Both stores are captured separately. Windows can have temporary aliases and routes.
  $addresses = @($Policy.addresses | Where-Object { $_ })
  $gateways = @($Policy.gateways | Where-Object { $_ })
  foreach ($entry in $addresses) {
    if ([string]$entry.ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$' -or $entry.prefix -lt 1 -or $entry.prefix -gt 32 -or
        $entry.type -notin @('Unicast', 'Anycast')) { throw 'Invalid address in the saved IPv4 settings.' }
  }
  foreach ($entry in $gateways) {
    if ([string]$entry.ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$' -or $entry.metric -lt 0 -or $entry.metric -gt 65535) { throw 'Invalid gateway in the saved IPv4 settings.' }
  }
  $indexArg = "name=$Index"
  $storeArg = "store=$Store"
  if ($Dhcp) {
    Invoke-Netsh interface ipv4 set address $indexArg source=dhcp $storeArg
    if ($addresses.Count) { Invoke-Netsh interface ipv4 set interface "$Index" dhcpstaticipcoexistence=enabled $storeArg }
  } else {
    $argsForSet = @('interface', 'ipv4', 'set', 'address', $indexArg, 'source=static', $storeArg, 'gateway=none')
    if ($addresses.Count) {
      $first = $addresses[0]
      $argsForSet += @("address=$($first.ip)/$([int]$first.prefix)", "type=$($first.type)")
    }
    Invoke-Netsh @argsForSet
    if ($addresses.Count -and $first.skip) {
      $policyStore = if ($Store -eq 'persistent') { 'PersistentStore' } else { 'ActiveStore' }
      Set-NetIPAddress -InterfaceIndex $Index -PolicyStore $policyStore -IPAddress $first.ip -SkipAsSource $true
    }
    $addresses = @($addresses | Select-Object -Skip 1)
  }
  foreach ($entry in $addresses) {
    $skip = ([string][bool]$entry.skip).ToLowerInvariant()
    Invoke-Netsh interface ipv4 add address $indexArg "address=$($entry.ip)/$([int]$entry.prefix)" "type=$($entry.type)" "skipassource=$skip" $storeArg
  }
  foreach ($entry in $gateways) {
    Invoke-Netsh interface ipv4 add route prefix=0.0.0.0/0 "interface=$Index" "nexthop=$($entry.ip)" "metric=$([int]$entry.metric)" $storeArg
  }
}

function Restore-Ipv4Configuration([int]$Index, $Configuration) {
  Set-Ipv4Policy $Index 'persistent' $Configuration.dhcp $Configuration.persistent
  if (!(Compare-Ipv4Configuration (Read-Ipv4Policy $Index 'ActiveStore') $Configuration.active)) {
    Set-Ipv4Policy $Index 'active' $Configuration.dhcp $Configuration.active
  }
}

function Wait-ForStaticAddress([int]$Index, [string]$Address) {
  for ($i = 0; $i -lt 16; $i++) {
    $entry = Get-NetIPAddress -InterfaceIndex $Index -IPAddress $Address -AddressFamily IPv4 -ErrorAction SilentlyContinue
    switch ([string]$entry.AddressState) {
      'Preferred' { return }
      'Duplicate' { throw "Another device is already using $Address." }
    }
    Start-Sleep -Milliseconds 400
  }
  throw "Windows did not make $Address usable on this adapter."
}

function Set-NetWizPathBlock($Adapter, [string]$Remote, [bool]$Block) {
  $group = 'NetWiz connection controls'
  $key = ([guid]$Adapter.InterfaceGuid).ToString('N')
  $paths = @('Inbound', 'Outbound')
  $names = @($paths | ForEach-Object { "NetWizPath-$key-$Remote-$_" })
  if (!$Block) {
    foreach ($name in $names) {
      $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
      if ($rule -and $rule.Group -eq $group) { Remove-NetFirewallRule -InputObject $rule }
    }
    return
  }
  if ([System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters([string]$Adapter.Name)) {
    throw 'This adapter name contains wildcard characters and cannot be matched safely.'
  }
  $category = [string](Get-NetConnectionProfile -InterfaceIndex $Adapter.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1).NetworkCategory
  $profileName = if ($category -eq 'DomainAuthenticated') { 'Domain' } elseif ($category -eq 'Private') { 'Private' } else { 'Public' }
  $profile = Get-NetFirewallProfile -Name $profileName -PolicyStore ActiveStore
  if ([string]$profile.Enabled -ne 'True' -or [string]$profile.AllowLocalFirewallRules -eq 'False') {
    throw 'Windows Firewall policy does not allow NetWiz to block traffic on this adapter.'
  }
  $created = @()
  try {
    for ($i = 0; $i -lt $names.Count; $i++) {
      $name = $names[$i]
      $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
      if ($rule) {
        if ($rule.Group -ne $group) { throw 'A different application owns a firewall rule with this name.' }
        Enable-NetFirewallRule -InputObject $rule
        continue
      }
      $created += $name
      $null = New-NetFirewallRule -Name $name -DisplayName "NetWiz block $Remote on $($Adapter.Name) ($($paths[$i]))" `
        -Group $group -InterfaceAlias $Adapter.Name -RemoteAddress $Remote -Direction $paths[$i] -Action Block -Profile Any -PolicyStore PersistentStore
    }
    foreach ($name in $names) {
      $rule = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue
      if (!$rule -or [string]$rule.Enabled -ne 'True' -or [string]$rule.Action -ne 'Block') { throw 'Windows did not activate the NetWiz firewall rules.' }
    }
  } catch {
    foreach ($name in $created) { Remove-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue }
    throw
  }
}

function Invoke-Change {
  param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('selfTest', 'addIp', 'removeIp', 'configureIpv4', 'restoreIpv4', 'addRoute', 'removeRoute', 'restartVmwareNet', 'setPathBlocked', 'setAdapterEnabled')]
    [string]$Op,
    [ValidateRange(0, 100000)]
    [int]$IfIndex = 0,
    [ValidatePattern('^$|^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$Ip = '',
    [ValidateRange(0, 32)]
    [int]$Prefix = 0,
    [string]$AdapterGuid = '',
    [ValidateSet('', 'static', 'dhcp')]
    [string]$Mode = '',
    [ValidatePattern('^$|^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$Gateway = '',
    [ValidateSet('', 'internet', 'peer')]
    [string]$Scope = '',
    [bool]$Enabled = $false,
    $Configuration,
    $ExpectedConfiguration
  )
  $log = New-Object System.Collections.Generic.List[string]
  if (!$admin -and $Op -ne 'selfTest') { throw 'Windows administrator permission is required.' }
  switch ($Op) {
    'selfTest' {
      return (New-Result @{ ok = $true; elevated = [bool]$admin })
    }

    'addIp' {
      return (New-Result (Add-TemporaryIPv4 (Get-TargetAdapter) (Get-ValidIp) $Prefix))
    }

    'removeIp' {
      $adapter = Get-TargetAdapter
      $address = Get-ValidIp
      $existing = Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $address }
      if (-not $existing) { return (New-Result @{ ok = $true; note = "$address was not on $($adapter.Name)." }) }
      if ([string]$existing.PrefixOrigin -ne 'Manual') { throw "$address was assigned by DHCP, not added manually. NetWiz only removes manual addresses." }
      if (Get-ManualIpv4Addresses $IfIndex 'PersistentStore' | Where-Object IPAddress -eq $address) {
        throw "$address is a persistent address. Use IP settings to change it."
      }
      Invoke-Netsh interface ipv4 delete address "$IfIndex" "address=$address" store=active
      # Last manual address gone: put the adapter back to plain DHCP, as it was found.
      $left = Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { [string]$_.PrefixOrigin -eq 'Manual' }
      $ip4 = Get-NetIPInterface -InterfaceIndex $IfIndex -AddressFamily IPv4
      if (-not $left -and [string]$ip4.Dhcp -eq 'Enabled') {
        try { Invoke-Netsh interface ipv4 set interface "$IfIndex" dhcpstaticipcoexistence=disabled store=active } catch {}
      }
      return (New-Result @{ ok = $true; adapter = [string]$adapter.Name })
    }

    { $_ -in 'configureIpv4', 'restoreIpv4' } {
      $adapter = Get-TargetAdapter
      $before = Read-Ipv4Configuration $IfIndex
      if ($Op -eq 'restoreIpv4') {
        if (!$Configuration -or !(Compare-Ipv4Configuration $before $ExpectedConfiguration)) {
          throw 'IPv4 settings changed after this History entry. Open IP settings to review the current configuration.'
        }
      } elseif ($Mode -eq 'static') {
        $address = Get-ValidIp
        if ($Prefix -lt 1 -or $address -ne $Ip) { throw 'Enter a valid IPv4 address and subnet prefix.' }
        if ($Gateway -and ([System.Net.IPAddress]::Parse($Gateway)).ToString() -ne $Gateway) { throw 'Enter a valid default gateway.' }
      } elseif ($Mode -ne 'dhcp') { throw 'Choose static IPv4 or DHCP.' }
      try {
        if ($Op -eq 'restoreIpv4') {
          Restore-Ipv4Configuration $IfIndex $Configuration
        } elseif ($Mode -eq 'dhcp') {
          Invoke-Netsh interface ipv4 set address "name=$IfIndex" source=dhcp store=persistent
        } else {
          $nextHop = if ($Gateway) { $Gateway } else { 'none' }
          Invoke-Netsh interface ipv4 set address "name=$IfIndex" source=static "address=$address/$Prefix" "gateway=$nextHop" store=persistent
          if ([string]$adapter.Status -eq 'Up') { Wait-ForStaticAddress $IfIndex $address }
        }
        $after = Read-Ipv4Configuration $IfIndex
        if ($Op -eq 'restoreIpv4' -and !(Compare-Ipv4Configuration $after $Configuration)) { throw 'Windows could not restore the saved IPv4 settings exactly.' }
        if ($Op -eq 'configureIpv4' -and ($after.dhcp -ne ($Mode -eq 'dhcp') -or ($Mode -eq 'static' -and
            !(($after.persistent.addresses | Where-Object { $_.ip -eq $address -and $_.prefix -eq $Prefix }))))) {
          throw 'Windows did not save the requested IPv4 settings.'
        }
        if ($Op -eq 'configureIpv4' -and $Mode -eq 'static' -and $Gateway -and [string]$adapter.Status -eq 'Up' -and
            $Gateway -notin $after.active.gateways.ip) { throw 'Windows did not install the requested default gateway.' }
        return (New-Result @{ ok = $true; before = $before; after = $after; changed = !(Compare-Ipv4Configuration $before $after) })
      } catch {
        $reason = $_.Exception.Message
        try {
          $matchesBefore = $false
          try { $matchesBefore = Compare-Ipv4Configuration (Read-Ipv4Configuration $IfIndex) $before } catch {}
          if (!$matchesBefore) {
            $null = Get-TargetAdapter
            Restore-Ipv4Configuration $IfIndex $before
          }
          if (!(Compare-Ipv4Configuration (Read-Ipv4Configuration $IfIndex) $before)) { throw 'The previous and current settings differ.' }
        } catch { throw "$reason Windows could not fully restore the previous IPv4 settings. Review this adapter in Windows." }
        throw "$reason The previous IPv4 settings are in place."
      }
    }

    'addRoute' {
      $adapter = Get-TargetAdapter
      $address = Get-ValidIp
      Invoke-Netsh interface ipv4 add route "prefix=$address/32" "interface=$IfIndex" store=active
      return (New-Result @{ ok = $true; adapter = [string]$adapter.Name })
    }

    'removeRoute' {
      $adapter = Get-TargetAdapter
      $address = Get-ValidIp
      Invoke-Netsh interface ipv4 delete route "prefix=$address/32" "interface=$IfIndex"
      return (New-Result @{ ok = $true; adapter = [string]$adapter.Name })
    }

    'setPathBlocked' {
      if (!$AdapterGuid -or !$Scope) { throw 'An adapter and connection scope are required.' }
      $adapter = Get-TargetAdapter
      $remote = if ($Scope -eq 'internet') { 'Internet' } else { Get-ValidIp }
      Set-NetWizPathBlock $adapter $remote $Enabled
      return (New-Result @{ ok = $true })
    }

    'setAdapterEnabled' {
      if (!$AdapterGuid) { throw 'An adapter identity is required.' }
      $adapter = Get-TargetAdapter
      if ($Enabled -and [string]$adapter.Status -eq 'Disabled') {
        Enable-NetAdapter -InputObject $adapter -Confirm:$false
      } elseif (!$Enabled -and [string]$adapter.Status -ne 'Disabled') {
        Disable-NetAdapter -InputObject $adapter -Confirm:$false
      }
      return (New-Result @{ ok = $true })
    }

    'restartVmwareNet' {
      foreach ($name in 'VMnetDHCP', 'VMware NAT Service') {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc) { $log.Add("$name is not installed"); continue }
        Restart-Service -Name $name -Force
        $log.Add("restarted $name")
      }
      return (New-Result @{ ok = $true })
    }
  }
}

if ($admin) {
  $compilerTemp = [IO.Directory]::CreateDirectory([IO.Path]::Combine([Environment]::SystemDirectory, 'config\systemprofile\AppData\Local\Temp'))
  $env:TEMP = $env:TMP = $compilerTemp.FullName
}
Add-Type @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

public static class NetWizPipe {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverId);
}
'@

$client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut,
  [System.IO.Pipes.PipeOptions]::None, [System.Security.Principal.TokenImpersonationLevel]::Identification)
try {
  $client.Connect(5000)
  [uint32]$serverId = 0
  if (![NetWizPipe]::GetNamedPipeServerProcessId($client.SafePipeHandle, [ref]$serverId) -or $serverId -ne $ParentId) {
    throw 'The pipe does not belong to the NetWiz process that requested permission.'
  }
  $utf8 = [System.Text.UTF8Encoding]::new($false)
  $reader = [System.IO.StreamReader]::new($client, $utf8)
  $writer = [System.IO.StreamWriter]::new($client, $utf8)
  $writer.AutoFlush = $true
  $writer.WriteLine((@{ token = $Token; elevated = [bool]$admin } | ConvertTo-Json -Compress))
  while ($null -ne ($line = $reader.ReadLine())) {
    if ($line.Length -gt 65536) { break }
    $request = ConvertFrom-Json -InputObject $line
    try {
      $result = Invoke-Change -Op $request.op -IfIndex $request.args.IfIndex -Ip $request.args.Ip -Prefix $request.args.Prefix `
        -AdapterGuid $request.args.AdapterGuid -Mode $request.args.Mode -Gateway $request.args.Gateway `
        -Scope $request.args.Scope -Enabled ([bool]$request.args.Enabled) `
        -Configuration $request.args.Configuration -ExpectedConfiguration $request.args.ExpectedConfiguration
    } catch {
      $result = @{ ok = $false; error = [string]$_.Exception.Message }
    }
    $writer.WriteLine((@{ id = $request.id; result = $result } | ConvertTo-Json -Depth 10 -Compress))
  }
} finally { $client.Dispose() }
