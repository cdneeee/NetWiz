# Loaded by the paired Windows helper. Keep hardware identity and driver selection in the guest.
if (-not ('NetWiz.GuestNetworkDriver' -as [type])) {
  Add-Type -Path (Join-Path $PSScriptRoot 'GuestNetworkDriver.cs')
}

function ConvertTo-NatMac($value) {
  $mac = ([string]$value -replace '[:-]', '').ToUpperInvariant()
  if ($mac -cmatch '^[0-9A-F]{12}$' -and $mac -ne '000000000000' -and !([Convert]::ToInt32($mac.Substring(0, 2), 16) -band 1)) { return $mac }
}

function Get-NatInventory {
  $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object Status -ne 'Not Present')
  $configs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')
  $nodes = @(Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'PCI%'" | Where-Object {
    $_.Present -eq $true -and ($_.CompatibleID -like 'PCI\CC_0200*')
  })
  foreach ($node in $nodes) {
    $nic = @($adapters | Where-Object PnPDeviceID -eq $node.PNPDeviceID)
    $macs = @($nic | ForEach-Object { ConvertTo-NatMac $_.MacAddress; ConvertTo-NatMac $_.PermanentAddress } | Select-Object -Unique)
    $cfg = if ($nic.Count -eq 1) { $configs | Where-Object InterfaceIndex -eq $nic[0].ifIndex | Select-Object -First 1 }
    $model = if ($node.PNPDeviceID -match '^PCI\\(VEN_[\dA-F]{4}&DEV_[\dA-F]{4}&SUBSYS_[\dA-F]{8})') { $Matches[1] }
    @{
      instance = $node.PNPDeviceID; name = $node.Name; service = $node.Service; code = $node.ConfigManagerErrorCode
      model = $model; macs = $macs; config = $cfg; up = ($nic.Count -eq 1 -and $nic[0].Status -eq 'Up')
    }
  }
}

function Get-NatPlans($request) {
  if (@($request.macs).Count -gt 10 -or @($request.targets).Count -gt 10) { throw 'Invalid VMware adapter list.' }
  $macs = @($request.macs | ForEach-Object { ConvertTo-NatMac $_ })
  $nodes = @(Get-NatInventory)
  $matched = @{}
  foreach ($mac in $macs) {
    $found = @($nodes | Where-Object { $_.macs -contains $mac })
    if ($found.Count -eq 1 -and @($macs | Where-Object { $found[0].macs -contains $_ }).Count -eq 1) { $matched[$mac] = $found[0] }
  }
  $used = @($matched.Values | ForEach-Object { $_.instance } | Select-Object -Unique)
  $unknown = @($nodes | Where-Object { $used -notcontains $_.instance })
  $canInfer = $macs.Count -eq @($request.macs).Count -and $macs.Count -eq $nodes.Count -and
    @($macs | Select-Object -Unique).Count -eq $macs.Count -and $used.Count -eq ($nodes.Count - 1) -and
    $unknown.Count -eq 1 -and !$unknown[0].macs.Count
  $signed = $null
  foreach ($value in $request.targets) {
    $mac = ConvertTo-NatMac $value
    if (!$mac -or $macs -notcontains $mac) { throw 'Invalid NAT adapter identity.' }
    $node = $matched[$mac]
    if (!$node -and $canInfer) { $node = $unknown[0] }
    $plan = @{ mac = $mac; kind = 'missing' }
    if ($node) {
      $plan.instance = $node.instance; $plan.name = $node.name
      $plan.service = $node.service; $plan.code = $node.code
      $plan.kind = 'configured'
      if ($node.code -ne 0) {
        $plan.kind = 'driver'
        if ($node.code -eq 10 -and $node.model -match '^VEN_15AD&|&SUBSYS_[\dA-F]{4}15AD$') {
          if ($null -eq $signed) { $signed = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass = 'NET' AND IsSigned = TRUE") }
          $donors = @($matched.Values | Where-Object {
            $_.model -eq $node.model -and $_.instance -ne $node.instance -and $_.up -and $_.config -and
            $_.code -eq 0 -and $_.service -ne $node.service -and $_.name -notmatch 'TwinCAT|EtherCAT|real.time'
          } | ForEach-Object { $_.instance })
          $candidates = @($signed | Where-Object { $donors -contains $_.DeviceID -and
            $_.InfName -match '^[a-z0-9_-][a-z0-9_.-]*\.inf$' -and $_.DriverVersion -match '^\d+\.\d+\.\d+\.\d+$' -and $_.DriverProviderName
          } | Sort-Object InfName,DriverVersion,DriverProviderName -Unique)
          $driver = $candidates | Select-Object -First 1
          if ($candidates.Count -eq 1 -and (Test-NatDriver $node $driver)) {
            $plan.kind = 'restoreDriver'; $plan.inf = $driver.InfName; $plan.version = $driver.DriverVersion
            $plan.provider = $driver.DriverProviderName; $plan.replacement = $driver.DeviceName
          }
        }
      } elseif ($node.up -and $node.config.DHCPEnabled -and
          (!@($node.config.IPAddress | Where-Object { $_ -match '^\d+\.' -and $_ -notmatch '^(169\.254\.|0\.)' }).Count -or
           !@($node.config.DefaultIPGateway | Where-Object { $_ -match '^\d+\.' }).Count)) {
        $plan.kind = 'renewLease'
      } elseif ($node.up -and $node.config.DefaultIPGateway -and $node.config.IPAddress) {
        $plan.kind = 'addressed'
      }
    }
    $plan
  }
}

function Test-NatDriver($node, $driver) {
  try {
    return [NetWiz.GuestNetworkDriver]::Compatible($node.instance, $driver.InfName, $driver.DriverVersion, $driver.DriverProviderName)
  } catch { return $false }
}

function Repair-NatAdapter($request) {
  $plans = @(Get-NatPlans $request)
  $plan = @($plans | Where-Object { $_.mac -ceq $request.expected.mac })
  if ($plan.Count -ne 1) { throw 'The NAT adapter changed. Check the connection again.' }
  $plan = $plan[0]
  foreach ($field in 'instance','kind','code','service','inf','version','provider') {
    if ($plan[$field] -cne $request.expected.$field) { throw 'The NAT adapter or its driver changed. Check the connection again.' }
  }
  switch ($plan.kind) {
    'restoreDriver' {
      $reboot = [NetWiz.GuestNetworkDriver]::Restore($plan.instance, $plan.inf, $plan.version, $plan.provider)
      if (!$reboot) {
        # The replacement miniport may still be coming up when SetupAPI returns.
        for ($i = 0; $i -lt 10; $i++) {
          $ready = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' |
            Where-Object { (ConvertTo-NatMac $_.MACAddress) -ceq $plan.mac -and $_.DefaultIPGateway }
          if ($ready) { break }
          Start-Sleep -Seconds 1
        }
      }
      return @{ reboot = $reboot }
    }
    'renewLease' {
      $cfg = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled = TRUE AND IPEnabled = TRUE' |
        Where-Object { (ConvertTo-NatMac $_.MACAddress) -ceq $plan.mac })
      if ($cfg.Count -ne 1) { throw 'The DHCP adapter changed. Check the connection again.' }
      $renew = Invoke-CimMethod -InputObject $cfg[0] -MethodName RenewDHCPLease
      if ($renew.ReturnValue -notin 0,1) { throw "Windows could not renew the NAT lease (code $($renew.ReturnValue))." }
      return @{ reboot = ($renew.ReturnValue -eq 1) }
    }
    default { throw 'There is no automatic repair for this adapter.' }
  }
}
