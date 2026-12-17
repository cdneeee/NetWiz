# Npcap and local Windows change notifications. Raw frames stay in memory.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
Add-Type -Path (Join-Path $PSScriptRoot 'WireCapture.cs')
[NetWizWire]::WatchChanges()

while ($null -ne ($line = [Console]::In.ReadLine())) {
  $id = 0
  try {
    $request = $line | ConvertFrom-Json
    $id = $request.id
    $a = $request.args
    $data = switch ($request.cmd) {
      'links' {
        ,@([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
          @{ guid = $_.Id.ToUpperInvariant(); status = [string]$_.OperationalStatus }
        })
        break
      }
      'listen' { [NetWizWire]::Listen([int]$a.index, [string]$a.guid); break }
      'stop' { [NetWizWire]::Stop([int]$a.index); break }
      'send' { [NetWizWire]::Send([int]$a.index, [Convert]::FromBase64String([string]$a.frame)); break }
      default { throw 'Unknown wire operation.' }
    }
    [NetWizWire]::Write((@{ id = $id; ok = $true; data = $data } | ConvertTo-Json -Compress))
  } catch {
    [NetWizWire]::Write((@{ id = $id; ok = $false; error = $_.Exception.GetBaseException().Message } | ConvertTo-Json -Compress))
  }
}
[NetWizWire]::StopAll()
