# Installed by the VM owner and started by Task Scheduler as SYSTEM.
param([string]$InstallRoot = $PSScriptRoot, [string]$Release, [switch]$Candidate)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
$env:TEMP = $env:TMP = $InstallRoot
. (Join-Path $PSScriptRoot 'temporary-ip.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'GuestSocket.cs')
. (Join-Path $PSScriptRoot 'guest-nat.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'NetWizArp.cs')

function Get-GuestAddresses {
  $addresses = Get-NetIPAddress -PolicyStore ActiveStore | Group-Object -Property InterfaceIndex -AsHashTable -AsString
  $rows = @(foreach ($adapter in Get-NetAdapter) {
    if (!$adapter.MacAddress) { continue }
    @{
      mac = [string]$adapter.MacAddress
      addresses = @(foreach ($address in $addresses[[string]$adapter.ifIndex]) {
        if ($address.AddressState -in 'Preferred', 'Deprecated') {
          @{ ip = [string]$address.IPAddress; prefix = [int]$address.PrefixLength }
        }
      })
    }
  })
  return @{ adapters = $rows }
}

function Read-GuestIPv4([string]$text) {
  $address = $null
  if (![Net.IPAddress]::TryParse($text, [ref]$address) -or $address.AddressFamily -ne 'InterNetwork' -or
      $address.ToString() -cne $text) { throw 'Enter an IPv4 address.' }
  $bytes = $address.GetAddressBytes()
  if ($bytes[0] -eq 0 -or $bytes[0] -eq 127 -or $bytes[0] -ge 224) { throw 'Enter a unicast IPv4 address.' }
  [Array]::Reverse($bytes)
  return [BitConverter]::ToUInt32($bytes, 0)
}

function Test-GuestDevice($request) {
  [void](Read-GuestIPv4 $request.target)
  if (Get-NetIPAddress -IPAddress $request.target -AddressFamily IPv4 -ErrorAction SilentlyContinue) {
    return @{ reachable = $false; conflict = $true }
  }
  $parameters = @{ RemoteIPAddress = $request.target; ErrorAction = 'SilentlyContinue' }
  if ($request.mac) {
    $mac = ([string]$request.mac) -replace '[:-]', ''
    $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.MacAddress -replace '[:-]', '') -eq $mac } |
      Select-Object -First 1
    if (!$adapter) { return @{ reachable = $false } }
    $parameters.InterfaceIndex = $adapter.ifIndex
  }
  $route = @(Find-NetRoute @parameters)
  $source = $route | Where-Object IPAddress | Select-Object -First 1
  if (!$source) { return @{ reachable = $false } }
  if ($adapter) {
    if (!($route | Where-Object NextHop -eq '0.0.0.0')) { return @{ reachable = $false } }
    $reply = [NetWizArp]::Resolve($adapter.ifIndex, $request.target)
    $targetMac = ([string]$request.targetMac) -replace '[:-]', ''
    $matched = $reply -and (!$targetMac -or ($reply -replace '-', '') -eq $targetMac)
    return @{ reachable = [bool]$matched; direct = $true; source = $source.IPAddress; prefix = [int]$source.PrefixLength; adapter = $adapter.Name }
  }
  $ping = [Net.NetworkInformation.Ping]::new()
  try {
    $reply = $ping.Send([string]$request.target, 800)
    return @{ reachable = ($reply.Status -eq 'Success'); direct = $false; source = $source.IPAddress }
  } finally { $ping.Dispose() }
}

function Set-GuestTemporaryAddress($request) {
  $mac = ([string]$request.mac) -replace '[:-]', ''
  if ($mac -notmatch '^[a-f0-9]{12}$' -or ([Convert]::ToInt32($mac.Substring(0, 2), 16) -band 1) -or
      $mac -eq '000000000000') { throw 'Select a VM network adapter.' }
  $ip = Read-GuestIPv4 $request.ip
  $target = Read-GuestIPv4 $request.target
  $prefix = $request.prefix
  if ($prefix -isnot [int] -or $prefix -lt 8 -or $prefix -gt 30) { throw 'Enter a subnet prefix between /8 and /30.' }
  $size = [math]::Pow(2, 32 - $prefix)
  if ($ip -eq $target -or [math]::Floor($ip / $size) -ne [math]::Floor($target / $size) -or
      $ip % $size -in @(0, ($size - 1))) { throw 'Choose an unused address in the device subnet.' }

  $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.MacAddress -replace '[:-]', '') -eq $mac } |
    Select-Object -First 1
  if (!$adapter) { throw 'The selected adapter is unavailable inside the VM.' }
  $addresses = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue
  foreach ($entry in $addresses) {
    if ($entry.AddressState -ne 'Preferred' -or $entry.IPAddress -match '^(0|127)\.') { continue }
    $current = Read-GuestIPv4 $entry.IPAddress
    $localSize = [math]::Pow(2, 32 - $entry.PrefixLength)
    if ([math]::Floor($current / $size) -eq [math]::Floor($target / $size) -and
        [math]::Floor($current / $localSize) -eq [math]::Floor($target / $localSize)) {
      $test = Test-GuestDevice $request
      return @{ ip = $entry.IPAddress; prefix = $entry.PrefixLength; adapter = $adapter.Name;
        already = $true; targetReplied = $test.reachable; source = $test.source }
    }
  }
  $log = New-Object System.Collections.Generic.List[string]
  $result = Add-TemporaryIPv4 $adapter $request.ip $prefix
  $assigned = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq $request.ip -and $_.PrefixLength -eq $prefix -and $_.AddressState -eq 'Preferred' }
  if (!$assigned) { throw 'Windows did not confirm the temporary address inside the VM. Check the adapter before retrying.' }
  $reply = [NetWizArp]::Resolve($adapter.ifIndex, $request.target)
  $targetMac = ([string]$request.targetMac) -replace '[:-]', ''
  $replied = $reply -and (!$targetMac -or ($reply -replace '-', '') -eq $targetMac)
  return @{ ip = $request.ip; prefix = $prefix; adapter = $adapter.Name; already = [bool]$result.note; targetReplied = [bool]$replied }
}

function Invoke-GuestRequest($request) {
  if ($request.method -isnot [string]) { throw 'Invalid NetWiz guest request.' }
  switch -CaseSensitive ($request.method) {
    'hello' { return @{ version = 1 } }
    'addresses' { return Get-GuestAddresses }
    'inspectNat' { return @{ plans = @(Get-NatPlans $request.args) } }
    'repairNat' { return Repair-NatAdapter $request.args }
    'checkDevice' { return Test-GuestDevice $request.args }
    'temporaryIp' { return Set-GuestTemporaryAddress $request.args }
    'internet' {
      $token = [string]$request.args.token
      if ($token -cnotmatch '^[0-9a-f]{24}$') { throw 'Start a new VM Internet test.' }
      return & (Join-Path $PSScriptRoot 'guest-internet.ps1') $token
    }
    'installUpdate' {
      if (!$settings.updateKey -or !$Release) { throw 'The NetWiz guest helper has no update signing key.' }
      return Stage-GuestRelease $InstallRoot $Release $settings.updateKey $request.args
    }
    'sightings' {
      $file = Join-Path (Split-Path -Parent $InstallRoot) 'host-sightings.json'
      $temp = $file + '.new'
      [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject @($request.args) -Depth 8 -Compress))
      if ([IO.File]::Exists($file)) { [IO.File]::Replace($temp, $file, [NullString]::Value) }
      else { [IO.File]::Move($temp, $file) }
      $report = Get-GuestAddresses
      if ($settings.updateKey -and $Release) { $report.helperRelease = $Release }
      return $report
    }
    default { throw 'Unknown NetWiz guest request.' }
  }
}

$settings = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $InstallRoot 'settings.json')))
if ($settings.updateKey) { . (Join-Path $InstallRoot 'guest-update.ps1') }
$cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$($settings.certificate)"
$pin = [GuestSocket]::Fingerprint($cert.RawData)
$enrollmentPath = Join-Path $InstallRoot 'enrollment-key'
$enrollmentKey = if ([IO.File]::Exists($enrollmentPath)) { [IO.File]::ReadAllText($enrollmentPath) }
$listener = $null
for ($attempt = 0; !$listener; $attempt++) {
  try { $listener = [GuestSocket]::Listen([uint32]$settings.port) }
  catch {
    if ($attempt -ge 10) { throw }
    Start-Sleep -Milliseconds 500
  }
}
try {
  if ($Candidate) { Write-GuestUpdateFile (Join-Path $InstallRoot 'active-release') $Release }
  [IO.File]::WriteAllText((Join-Path $InstallRoot 'ready'), '')
  while ($true) {
    $stream = [GuestSocket]::AcceptHost($listener)
    if (!$stream) { continue }
    $tls = $null
    try {
      $tls = [GuestSocket]::AuthenticateHost($stream, $cert)
      $request = ConvertFrom-Json -InputObject ([GuestSocket]::ReadMessage($tls))
      if ($request.method -ceq 'pairingChallenge') {
        if (!$enrollmentKey -or $request.challenge -cnotmatch '^[a-f0-9]{64}$') { continue }
        $proof = [GuestSocket]::EnrollmentProof($enrollmentKey, [string]$request.challenge, $pin)
        [GuestSocket]::WriteMessage($tls, (@{ ok = $true; data = $proof } | ConvertTo-Json -Compress))
        $claim = ConvertFrom-Json -InputObject ([GuestSocket]::ReadMessage($tls))
        if ($claim.method -ceq 'pairGuestHelper' -and [GuestSocket]::MatchSecret($enrollmentKey, [string]$claim.secret)) {
          [GuestSocket]::WriteMessage($tls, (@{ ok = $true; data = $settings.secret } | ConvertTo-Json -Compress))
        }
        continue
      }
      if (![GuestSocket]::MatchSecret([string]$settings.secret, [string]$request.secret)) { continue }
      try {
        # The host has saved the persistent pairing when it first uses this key.
        if ($enrollmentKey) {
          [IO.File]::Delete($enrollmentPath)
          $enrollmentKey = $null
        }
        $reply = @{ ok = $true; data = (Invoke-GuestRequest $request) }
      }
      catch { $reply = @{ ok = $false; error = [string]$_.Exception.Message } }
      [GuestSocket]::WriteMessage($tls, (ConvertTo-Json -InputObject $reply -Depth 8 -Compress))
      if ($request.method -ceq 'installUpdate' -and $reply.ok -and $reply.data.staged) { exit 77 }
    } catch {} finally {
      if ($tls) { $tls.Dispose() }
      $stream.Dispose()
    }
  }
} finally { $listener.Dispose() }
