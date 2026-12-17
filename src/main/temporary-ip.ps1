function Invoke-Netsh {
  $ErrorActionPreference = 'Continue'
  $netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
  $text = (& $netsh @args 2>&1 | Out-String).Trim()
  $log.Add("netsh $($args -join ' ') -> exit $LASTEXITCODE $text")
  if ($LASTEXITCODE -ne 0) { throw "netsh: $text" }
}

function Add-TemporaryIPv4($adapter, [string]$address, [int]$prefix) {
  $index = $adapter.ifIndex
  if ($prefix -lt 1 -or $prefix -gt 30) { throw 'Prefix length must be between 1 and 30.' }
  $bits = ('1' * $prefix).PadRight(32, '0')
  $mask = (0..3 | ForEach-Object { [Convert]::ToInt32($bits.Substring($_ * 8, 8), 2) }) -join '.'

  $existing = Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object IPAddress -eq $address
  if ($existing) { return @{ ok = $true; note = "$address is already on $($adapter.Name)." } }

  # Keep the DHCP address and add the temporary address to the active store.
  $ip4 = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4
  if ([string]$ip4.Dhcp -eq 'Enabled') {
    Invoke-Netsh interface ipv4 set interface "$index" dhcpstaticipcoexistence=enabled store=active
  }
  Invoke-Netsh interface ipv4 add address "$index" "address=$address" "mask=$mask" store=active

  $state = 'Tentative'
  for ($i = 0; $i -lt 16 -and $state -eq 'Tentative'; $i++) {
    Start-Sleep -Milliseconds 400
    $now = Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object IPAddress -eq $address
    if ($now) { $state = [string]$now.AddressState }
  }
  if ($state -eq 'Duplicate') {
    try { Invoke-Netsh interface ipv4 delete address "$index" "address=$address" store=active } catch {}
    throw "Another device on that network already uses $address. Nothing was changed; pick a different address."
  }
  return @{ ok = $true; state = $state; mask = $mask; adapter = [string]$adapter.Name }
}
