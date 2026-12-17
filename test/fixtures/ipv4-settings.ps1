param([string]$Helper)

$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Helper, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($function in $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] }) {
  . ([scriptblock]::Create($function.Extent.Text))
}

$admin = $true
$guid = '11111111-2222-3333-4444-555555555555'
$script:dhcp = $true
$script:duplicate = $false
$script:commandCount = 0
$script:allowRouteQueries = $true
$script:policies = @{
  persistent = [ordered]@{ addresses = @(); gateways = @() }
  active = [ordered]@{ addresses = @([ordered]@{ ip = '192.0.2.20'; prefix = 24; skip = $false; type = 'Unicast' }); gateways = @() }
}

$script:adapterStatus = 'Up'
function Get-NetAdapter([int]$InterfaceIndex) { @{ InterfaceGuid = $guid; Status = $script:adapterStatus; Name = 'Test adapter'; ifIndex = 47 } }
function Get-NetIPInterface([int]$InterfaceIndex, [string]$AddressFamily) { @{ Dhcp = if ($script:dhcp) { 'Enabled' } else { 'Disabled' } } }
function Get-NetIPAddress {
  [CmdletBinding()]
  param([int]$InterfaceIndex, [string]$AddressFamily, [string]$PolicyStore = 'ActiveStore')
  $addresses = @($script:policies[($PolicyStore -replace 'Store$', '')].addresses)
  if ($AddressFamily -and !$addresses.Count) {
    Write-Error 'No MSFT_NetIPAddress objects found.' -Category ObjectNotFound -ErrorId CmdletizationQuery_NotFound_AddressFamily
  }
  foreach ($entry in $addresses) {
    [pscustomobject]@{ InterfaceIndex = 47; AddressFamily = 'IPv4'; IPAddress = $entry.ip;
      PrefixOrigin = 'Manual'; PrefixLength = $entry.prefix; SkipAsSource = $entry.skip; Type = $entry.type }
  }
}

function Get-NetRoute {
  [CmdletBinding()]
  param([string]$AddressFamily, [string]$PolicyStore = 'ActiveStore')
  if (!$script:allowRouteQueries) { throw 'Removing a temporary alias should not query any routes.' }
  $gateways = @($script:policies[($PolicyStore -replace 'Store$', '')].gateways)
  if ($AddressFamily -and !$gateways.Count) {
    Write-Error 'No MSFT_NetRoute objects found.' -Category ObjectNotFound -ErrorId CmdletizationQuery_NotFound_AddressFamily
  }
  foreach ($entry in $gateways) {
    [pscustomobject]@{ InterfaceIndex = 47; AddressFamily = 'IPv4'; NextHop = $entry.ip;
      Protocol = 'NetMgmt'; DestinationPrefix = '0.0.0.0/0'; RouteMetric = $entry.metric }
  }
}
function Wait-ForStaticAddress([int]$Index, [string]$Address) { if ($script:duplicate) { throw 'Duplicate address in the fixture.' } }
function Set-NetIPAddress { throw 'The fixture does not allow real Windows changes.' }
function Invoke-Netsh {
  $script:commandCount++
  $fields = @{}
  foreach ($field in $args) {
    if ($field -match '^([^=]+)=(.*)$') { $fields[$Matches[1]] = $Matches[2] }
  }
  $store = $fields.store
  if ($args[2] -eq 'set' -and $args[3] -eq 'address') {
    $script:dhcp = $fields.source -eq 'dhcp'
    $policy = [ordered]@{ addresses = @(); gateways = @() }
    if ($fields.address) {
      $ip, $prefix = $fields.address.Split('/')
      $policy.addresses += [ordered]@{ ip = $ip; prefix = [int]$prefix; skip = $false; type = 'Unicast' }
    }
    if ($fields.gateway -and $fields.gateway -ne 'none') {
      $policy.gateways += [ordered]@{ ip = $fields.gateway; metric = 0 }
    }
    $script:policies[$store] = $policy
    if ($store -eq 'persistent') { $script:policies.active = Read-Ipv4Policy 47 'PersistentStore' }
  } elseif ($args[2] -eq 'add' -and $args[3] -eq 'address' -and $store -eq 'active') {
    $ip, $prefix = $fields.address.Split('/')
    $script:policies.active.addresses += [ordered]@{ ip = $ip; prefix = [int]$prefix; skip = $false; type = 'Unicast' }
  } elseif ($args[2] -eq 'delete' -and $args[3] -eq 'address' -and $store -eq 'active') {
    $script:policies.active.addresses = @($script:policies.active.addresses | Where-Object ip -ne $fields.address)
  } elseif ($args[2] -ne 'set' -or $args[3] -ne 'interface') {
    throw 'Unexpected command in the fixture.'
  }
}

$previous = Read-Ipv4Configuration 47
$result = Invoke-Change -Op configureIpv4 -IfIndex 47 -AdapterGuid $guid -Mode static -Ip '192.0.2.10' -Prefix 24 -Gateway '192.0.2.1'
if (!$result.ok -or $result.after.dhcp -or $result.after.persistent.addresses[0].ip -ne '192.0.2.10') { throw 'Static configuration failed.' }
$historyEntry = ConvertTo-Json $result -Depth 10 -Compress | ConvertFrom-Json
$null = Invoke-Change -Op restoreIpv4 -IfIndex 47 -AdapterGuid $guid -Configuration $historyEntry.before -ExpectedConfiguration $historyEntry.after
if (!(Compare-Ipv4Configuration (Read-Ipv4Configuration 47) $previous)) { throw 'Undo failed to restore the temporary address and DHCP.' }
$countBefore = $script:commandCount
try {
  $null = Invoke-Change -Op restoreIpv4 -IfIndex 47 -AdapterGuid $guid -Configuration $historyEntry.before -ExpectedConfiguration $historyEntry.after
  throw 'Undo accepted stale settings.'
} catch { if ($_.Exception.Message -notlike '*changed after this History entry*') { throw } }
if ($script:commandCount -ne $countBefore) { throw 'Stale undo attempted a write.' }

$script:duplicate = $true
try {
  $null = Invoke-Change -Op configureIpv4 -IfIndex 47 -AdapterGuid $guid -Mode static -Ip '192.0.2.10' -Prefix 24
  throw 'Windows accepted a duplicate address.'
} catch { if ($_.Exception.Message -notlike '*previous IPv4 settings are in place*') { throw } }
if (!(Compare-Ipv4Configuration (Read-Ipv4Configuration 47) $previous)) { throw 'Rollback failed after a duplicate address.' }

$dhcpResult = Invoke-Change -Op configureIpv4 -IfIndex 47 -AdapterGuid $guid -Mode dhcp
if (!$dhcpResult.after.dhcp -or $dhcpResult.after.active.addresses.Count -ne 0) { throw 'DHCP did not replace the configured address.' }

$script:policies.active.addresses = @($previous.active.addresses)
$script:allowRouteQueries = $false
$removed = Invoke-Change -Op removeIp -IfIndex 47 -AdapterGuid $guid -Ip '192.0.2.20'
if (!$removed.ok -or $script:policies.active.addresses.Count -ne 0 -or !$script:dhcp) {
  throw 'Temporary address removal failed with an empty persistent store.'
}
$script:policies.active.addresses = @($previous.active.addresses)
$script:policies.persistent.addresses = @($previous.active.addresses)
$countBefore = $script:commandCount
try {
  $null = Invoke-Change -Op removeIp -IfIndex 47 -AdapterGuid $guid -Ip '192.0.2.20'
  throw 'Temporary address removal accepted a persistent address.'
} catch { if ($_.Exception.Message -notlike '*is a persistent address*') { throw } }
if ($script:commandCount -ne $countBefore) { throw 'Removing a persistent address attempted a write.' }
Write-Output 'IPv4 configuration checks passed.'

$script:pathRules = @{}
$script:effective = $true
function Get-NetConnectionProfile { [pscustomobject]@{ NetworkCategory = 'Private' } }
function Get-NetFirewallProfile { [pscustomobject]@{ Enabled = 'True'; AllowLocalFirewallRules = 'True' } }
function Get-NetFirewallRule {
  [CmdletBinding()]
  param($Name, $PolicyStore)
  if ($PolicyStore -ne 'ActiveStore' -or $script:effective) { $script:pathRules[$Name] }
}
function New-NetFirewallRule {
  param($Name, $DisplayName, $Group, $InterfaceAlias, $RemoteAddress, $Direction, $Action, $Profile, $PolicyStore)
  $script:pathRules[$Name] = [pscustomobject]@{ Name = $Name; Group = $Group; Enabled = 'True'; Action = $Action;
    Alias = $InterfaceAlias; Remote = $RemoteAddress; Direction = $Direction }
}
function Remove-NetFirewallRule {
  [CmdletBinding()]
  param($Name, $InputObject, $PolicyStore)
  if ($InputObject) { $Name = $InputObject.Name }
  $script:pathRules.Remove($Name)
}
function Disable-NetAdapter { [CmdletBinding(SupportsShouldProcess)] param($InputObject); $script:adapterStatus = 'Disabled' }
function Enable-NetAdapter { [CmdletBinding(SupportsShouldProcess)] param($InputObject); $script:adapterStatus = 'Up' }

$result = Invoke-Change -Op setPathBlocked -IfIndex 47 -AdapterGuid $guid -Scope internet -Enabled $true
if (!$result.ok -or $script:pathRules.Count -ne 2 -or @($script:pathRules.Values | Where-Object { $_.Alias -ne 'Test adapter' -or $_.Remote -ne 'Internet' }).Count) {
  throw 'The internet block did not create the two adapter-scoped rules.'
}
$null = Invoke-Change -Op setPathBlocked -IfIndex 47 -AdapterGuid $guid -Scope peer -Ip '192.168.5.242' -Enabled $true
$null = Invoke-Change -Op setPathBlocked -IfIndex 47 -AdapterGuid $guid -Scope internet -Enabled $false
if ($script:pathRules.Count -ne 2 -or @($script:pathRules.Values | Where-Object Remote -ne '192.168.5.242').Count) { throw 'Reconnecting internet modified another path.' }

$script:effective = $false
try {
  $null = Invoke-Change -Op setPathBlocked -IfIndex 47 -AdapterGuid $guid -Scope internet -Enabled $true
  throw 'Missing policy enforcement was accepted.'
} catch { if ($_.Exception.Message -notlike '*did not activate*') { throw } }
if ($script:pathRules.Count -ne 2) { throw 'Failed activation left new blocking rules installed.' }
$null = Invoke-Change -Op setAdapterEnabled -IfIndex 47 -AdapterGuid $guid -Enabled $false
if ($script:adapterStatus -ne 'Disabled') { throw 'Bulk disconnect did not disable the adapter.' }
$null = Invoke-Change -Op setAdapterEnabled -IfIndex 47 -AdapterGuid $guid -Enabled $true
if ($script:adapterStatus -ne 'Up' -or $script:commandCount -ne $countBefore) { throw 'Reconnecting did not preserve the adapter IP configuration.' }
Write-Output 'Connection policy checks passed.'
