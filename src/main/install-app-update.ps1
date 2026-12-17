param([Parameter(Mandatory = $true)][ValidateLength(1, 24576)][string]$Request)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
Set-Location -LiteralPath ([Environment]::SystemDirectory)
. (Join-Path $PSScriptRoot 'guest-update.ps1')

function Read-DesktopManifest($envelope, $config) {
  $manifest = Read-SignedNetWizPayload $envelope $config.trust
  if ($manifest.kind -cne 'netwiz-app-v1' -or $manifest.version -cnotmatch $guestReleaseVersion -or
    $config.version -cnotmatch $guestReleaseVersion -or [version]$manifest.version -le [version]$config.version -or
    $manifest.file -cne "NetWiz-Setup-$($manifest.version).exe" -or $manifest.sha512 -cnotmatch '^[A-Za-z0-9+/]{86}==$' -or
    [long]$manifest.size -lt 1) { throw 'Invalid desktop update manifest.' }
  return $manifest
}

function Copy-VerifiedInstaller($source, $path, $manifest) {
  $reader = [IO.File]::Open($source, 'Open', 'Read', 'Read')
  try {
    if ($reader.Length -ne [long]$manifest.size) { throw 'Incorrect installer size.' }
    $staged = [IO.File]::Open($path, 'CreateNew', 'ReadWrite', 'None')
    try {
      $reader.CopyTo($staged)
      $staged.Position = 0
      $hash = [Security.Cryptography.SHA512]::Create()
      try { $digest = [Convert]::ToBase64String($hash.ComputeHash($staged)) } finally { $hash.Dispose() }
      if ($digest -cne $manifest.sha512) { throw 'Incorrect installer checksum.' }
    } finally { $staged.Dispose() }
  } finally { $reader.Dispose() }
}

function Install-DesktopUpdate([string]$root) {
  # Only the installed configuration supplies the trust anchor and current version.
  $resources = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..\..\..'))
  $config = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $resources 'netwiz-release\config.json')))
  $inputData = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Request)))
  $manifest = Read-DesktopManifest $inputData.envelope $config
  $source = [string]$inputData.file
  if ($source -notmatch '^[a-z]:\\' -or [IO.Path]::GetFileName($source) -cne $manifest.file) { throw 'Invalid installer path.' }

  # Stage in an administrator-controlled directory outside the installation being replaced.
  $stage = Join-Path $root ('NetWiz-Update-' + [guid]::NewGuid().ToString('N'))
  $path = Join-Path $stage $manifest.file
  $acl = [Security.AccessControl.DirectorySecurity]::new()
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
  }
  [void][IO.Directory]::CreateDirectory($stage, $acl)
  try {
    Copy-VerifiedInstaller $source $path $manifest
    $installer = Start-Process -FilePath $path -ArgumentList '--updated', '/S' -WorkingDirectory $stage -PassThru -Wait
    if ($installer.ExitCode -ne 0) { throw 'The NetWiz update installer did not complete.' }
  } finally {
    [IO.File]::Delete($path)
    [IO.Directory]::Delete($stage)
  }
}

$root = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
# Two signed-in Windows users can close NetWiz at the same time. Check the
# installed version while holding the machine lock through installer exit.
$lockPath = Join-Path $root 'NetWiz-Desktop-Update.lock'
$lock = [IO.FileStream]::new($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite,
  [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
try { Install-DesktopUpdate $root } finally { $lock.Dispose() }
