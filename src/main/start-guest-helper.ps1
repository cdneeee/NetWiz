# Starts the helper from its protected installation directory.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
. (Join-Path $PSScriptRoot 'guest-update.ps1')

$settings = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'settings.json')))
$ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$active = Join-Path $PSScriptRoot 'active-release'
$pending = Join-Path $PSScriptRoot 'pending-release.json'
$ready = Join-Path $PSScriptRoot 'ready'

while ($true) {
  $version = [string]$settings.release
  $folder = $PSScriptRoot
  $candidate = $false
  if ([IO.File]::Exists($active)) {
    $installed = [IO.File]::ReadAllText($active)
    if ($installed -cmatch $guestReleaseVersion -and [version]$installed -gt [version]$version) {
      $version = $installed
      $folder = Join-Path $PSScriptRoot ('release-' + $version)
    }
  }
  $previous = $version
  if ([IO.File]::Exists($pending)) {
    try {
      $envelope = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($pending))
      $release = Read-GuestRelease $envelope $settings.updateKey
      if ([version]$release.version -gt [version]$version) {
        $target = Join-Path $PSScriptRoot ('release-' + $release.version)
        [void][IO.Directory]::CreateDirectory($target)
        foreach ($name in $guestReleaseFiles) {
          [IO.File]::WriteAllText((Join-Path $target $name), [string]$release.files.$name)
        }
        $version = $release.version
        $folder = $target
        $candidate = $true
      }
    } catch { [Console]::Error.WriteLine('Could not stage the signed NetWiz guest update.') }
    finally { [IO.File]::Delete($pending) }
  }
  [IO.File]::Delete($ready)
  $launch = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File',
    (Join-Path $folder 'guest-helper.ps1'), '-InstallRoot', $PSScriptRoot, '-Release', $version)
  if ($candidate) { $launch += '-Candidate' }
  & $ps @launch
  $result = $LASTEXITCODE
  if ($candidate -and ![IO.File]::Exists($ready)) {
    if ($previous -ceq $settings.release) { [IO.File]::Delete($active) }
    else { Write-GuestUpdateFile $active $previous }
    Write-GuestUpdateFile (Join-Path $PSScriptRoot 'failed-release') $version
    continue
  }
  if ($result -ne 77 -or ![IO.File]::Exists($pending)) { exit $result }
}
