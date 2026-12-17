param([string]$Source)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
namespace NetWiz {
  public static class GuestNetworkDriver {
    public static string[] Replaced;
    public static bool Restore(string instance, string inf, string version, string provider) {
      Replaced = new string[] { instance, inf, version, provider };
      return true;
    }
  }
}
'@
. $Source

$model = 'VEN_8086&DEV_10D3&SUBSYS_07D015AD'
$macs = '000C29000020', '000C2900002A', '000C29000034'
function Controller($name, $mac, $code, $service) {
  @{ instance = "PCI\$model\$name"; name = $name; model = $model; service = $service; code = $code
     macs = @($mac | Where-Object { $_ }); up = ($code -eq 0)
     config = @{ DHCPEnabled = $false; IPAddress = @('192.168.5.16'); DefaultIPGateway = @() } }
}
$failed = Controller TwinCAT $null 10 'TCI8254X'
$wifi = Controller WiFi $macs[1] 0 'e1i68x64'
$plc = Controller PLC $macs[2] 0 'e1i68x64'
$nodes = @($failed,$wifi,$plc)
$request = @{ macs = $macs; targets = @($macs[0]) }
function Get-NatInventory { $nodes }
function Get-CimInstance([string]$ClassName, [string]$Filter) {
  if ($ClassName -ceq 'Win32_NetworkAdapterConfiguration' -and $Filter -ceq 'DHCPEnabled = TRUE AND IPEnabled = TRUE') {
    return $macs | ForEach-Object { [PSCustomObject]@{ MACAddress = $_ } }
  }
  if ($ClassName -ceq 'Win32_PnPSignedDriver' -and $Filter -match 'IsSigned = TRUE') {
    return $wifi,$plc | ForEach-Object {
      [PSCustomObject]@{ DeviceID = $_.instance; DeviceName = 'Standard Intel'; InfName = 'nete1.inf'
        DriverProviderName = 'Intel'; DriverVersion = '1.2.3.4' }
    }
  }
  throw "Unexpected request for $ClassName"
}
function Test-NatDriver($node, $driver) { $node.instance -ceq $failed.instance -and $driver.InfName -ceq 'nete1.inf' }
function Invoke-CimMethod($InputObject, $MethodName) {
  if ($MethodName -cne 'RenewDHCPLease' -or $InputObject.MACAddress -cne $macs[0]) { throw 'Incorrect DHCP target.' }
  $script:renewed = $true
  return @{ ReturnValue = 0 }
}
function Expect($kind) {
  $plan = @(Get-NatPlans $request)
  if ($plan.Count -ne 1 -or $plan[0].kind -cne $kind) { throw "Expected $kind, got $($plan.kind)" }
}
Expect restoreDriver
$request.expected = (Get-NatPlans $request | ConvertTo-Json -Depth 5 | ConvertFrom-Json)
if ($request.expected.instance -ne $failed.instance) { throw 'Incorrect target device.' }
$result = Repair-NatAdapter $request
if (!$result.reboot -or ([NetWiz.GuestNetworkDriver]::Replaced -join ',') -cne "$($failed.instance),nete1.inf,1.2.3.4,Intel") {
  throw 'Incorrect driver or reboot result.'
}
$nodes += (Controller Other $null 10 'other')
Expect missing
try { Repair-NatAdapter $request; throw 'Accepted stale device selection.' }
catch { if ($_.Exception.Message -notlike '*changed*') { throw } }
$nodes = @($failed,$wifi,$plc)
$failed.code = 28
Expect driver
$failed.code = 10
$plc.macs = @($macs[1])
Expect missing
$plc.macs = @($macs[2])
$failed.macs = @($macs[0])
$failed.code = 0
$failed.up = $true
Expect configured
$failed.config.DHCPEnabled = $true
Expect renewLease
$request.expected = (Get-NatPlans $request | ConvertTo-Json -Depth 5 | ConvertFrom-Json)
$result = Repair-NatAdapter $request
if (!$renewed -or $result.reboot) { throw 'Expected a DHCP renewal on the NAT adapter.' }
$failed.config.DefaultIPGateway = @('192.168.172.2')
Expect addressed
