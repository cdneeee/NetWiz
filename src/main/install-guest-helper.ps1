param([Parameter(Mandatory = $true)][string]$PackageFile, [switch]$Remove, [switch]$Rollback)

# Windows Installer provides the files from its cabinet in a protected folder.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory

function Install-NetWizGuestHelper($package, [string]$root) {
  $taskName = 'NetWiz Guest Helper'
  $folder = Join-Path $root $package.id
  $previous = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
  $previousXml = if ($previous) { Export-ScheduledTask -TaskName $taskName -TaskPath '\' }
  $changedTask = $false
  $cert = $null
  $settingsPath = Join-Path $folder 'settings.json'

  # Components are read by SYSTEM. Keep the helper and its key in an
  # admin-only subdirectory of Program Files.
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
  }
  if ([IO.Directory]::Exists($folder)) { throw 'This guest helper setup has already run.' }
  [void][IO.Directory]::CreateDirectory($folder, $acl)
  try {
    foreach ($name in 'guest-helper.ps1', 'temporary-ip.ps1', 'guest-internet.ps1', 'GuestSocket.cs', 'NetWizArp.cs', 'start-guest-helper.ps1', 'guest-update.ps1') {
      $body = [string]$package.files.$name
      if (!$body) { throw 'The guest helper package is incomplete.' }
      [IO.File]::WriteAllText((Join-Path $folder $name), $body)
    }
    [IO.File]::WriteAllText((Join-Path $folder 'LICENSE.txt'), [string]$package.files.'LICENSE.txt')
    $env:TEMP = $env:TMP = $folder
    Add-Type -Path (Join-Path $folder 'GuestSocket.cs')
    [void][GuestSocket]::Family()
    $cert = New-SelfSignedCertificate -Subject 'CN=NetWiz Guest Helper' -CertStoreLocation 'Cert:\LocalMachine\My' `
      -Type SSLServerAuthentication -KeyAlgorithm RSA -KeyLength 2048 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(20)
    [IO.File]::WriteAllText($settingsPath, (@{ secret = [GuestSocket]::RandomSecret(); port = $package.port; certificate = $cert.Thumbprint;
      release = $package.release; updateKey = $package.updateKey } | ConvertTo-Json -Depth 4 -Compress))
    [IO.File]::WriteAllText((Join-Path $folder 'enrollment-key'), [string]$package.key)

    $ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $helper = Join-Path $folder 'start-guest-helper.ps1'
    $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$helper`""
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
      -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 5 -MultipleInstances IgnoreNew
    $trigger = New-ScheduledTaskTrigger -AtStartup
    if ($previous -and $previous.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName -TaskPath '\' }
    $changedTask = $true
    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings -Trigger $trigger `
      -Description 'Lets the paired NetWiz host add temporary IPs, test Internet access, and share network sightings over VMware.' -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'

    $ready = Join-Path $folder 'ready'
    for ($i = 0; $i -lt 60 -and ![IO.File]::Exists($ready); $i++) { Start-Sleep -Milliseconds 250 }
    if (![IO.File]::Exists($ready)) {
      throw 'The guest helper could not start. Verify that the VMware Tools VMCI driver is installed and enabled in the VM.'
    }

    if ($previousXml) {
      [IO.File]::WriteAllText((Join-Path $folder 'previous-task.xml'), $previousXml)
      if ($previous.State -eq 'Running') { [IO.File]::WriteAllText((Join-Path $folder 'previous-task-running'), '') }
    }
  } catch {
    if ($changedTask) {
      Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
      if ($previousXml) {
        Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Xml $previousXml -Force -ErrorAction SilentlyContinue | Out-Null
        if ($previous.State -eq 'Running') { Start-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue }
      } else { Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue }
    }
    if ($cert) { Remove-Item -LiteralPath $cert.PSPath -DeleteKey -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
    throw
  }
}

function Remove-NetWizGuestHelper([string]$root, [string]$id, [bool]$restore) {
  $folder = Join-Path $root $id
  if (!(Test-Path -LiteralPath $folder) -or ((Get-Item -LiteralPath $folder -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
  $taskName = 'NetWiz Guest Helper'
  $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
  $helper = '"' + (Join-Path $folder 'start-guest-helper.ps1') + '"'
  if ($task.Actions | Where-Object { $_.Arguments -and $_.Arguments.IndexOf($helper, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) {
    if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName -TaskPath '\' }
    Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
    $previous = Join-Path $folder 'previous-task.xml'
    if ($restore -and [IO.File]::Exists($previous)) {
      Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Xml ([IO.File]::ReadAllText($previous)) -Force | Out-Null
      if ([IO.File]::Exists((Join-Path $folder 'previous-task-running'))) { Start-ScheduledTask -TaskName $taskName -TaskPath '\' }
    }
  }
  $settings = Join-Path $folder 'settings.json'
  if ([IO.File]::Exists($settings)) {
    $old = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($settings))
    if ($old.certificate -cmatch '^[0-9A-F]{40}$') {
      Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($old.certificate)" -DeleteKey -ErrorAction SilentlyContinue
    }
  }
  Remove-Item -LiteralPath $folder -Recurse -Force
}

try {
  $package = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($PackageFile))
  if ($package.id -cnotmatch '^[0-9a-f]{32}$' -or $package.key -cnotmatch '^[0-9a-f]{64}$' -or
      $package.release -cnotmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -or
      $package.port -lt 1024 -or $package.port -ge [uint32]::MaxValue) { throw 'The guest helper installer is invalid. Download it again from NetWiz.' }
  $root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'NetWiz Guest Helper'
  if ((Test-Path -LiteralPath $root) -and ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Windows cannot install the helper into the current NetWiz Guest Helper folder.'
  }
  if ($Remove -or $Rollback) { Remove-NetWizGuestHelper $root $package.id ([bool]$Rollback) }
  else {
    [void][IO.Directory]::CreateDirectory($root)
    Install-NetWizGuestHelper $package $root
  }
} catch {
  [Console]::WriteLine([string]$_.Exception.Message)
  exit 1
}
