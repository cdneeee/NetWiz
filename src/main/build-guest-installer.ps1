param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{32}$')][string]$Id,
  [Parameter(Mandatory = $true)][guid]$ComponentId
)

$ErrorActionPreference = 'Stop'
$work = (Get-Location).Path
$product = ([guid]::ParseExact($Id, 'N')).ToString('B').ToUpperInvariant()
$upgrade = '{2F4CE044-A489-49FE-8CCF-F413A115E7C0}'
$version = '1.0.0'

@'
.OPTION EXPLICIT
.Set CabinetNameTemplate=guest.cab
.Set DiskDirectoryTemplate=.
.Set Cabinet=on
.Set Compress=on
"install-guest-helper.ps1" "NetWizInstall"
"package.json" "NetWizPackage"
'@ | Set-Content -Encoding Ascii -LiteralPath (Join-Path $work 'cabinet.ddf')
$makecab = Join-Path ([Environment]::SystemDirectory) 'makecab.exe'
& $makecab /F cabinet.ddf | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Windows could not package the guest helper files.' }

$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.OpenDatabase((Join-Path $work 'NetWiz Guest Helper.msi'), 3)

# IDT is Windows Installer's tab-separated format for authoring database tables.
function Import-Table([string]$name, [string]$columns, [string]$types, [string]$key, [string[]]$rows) {
  $file = $name + '.idt'
  $lines = @($columns, $types, "$name|$key") + $rows
  [IO.File]::WriteAllLines((Join-Path $work $file), ($lines | ForEach-Object { $_.Replace('|', "`t").Replace('<long>', '|') }), [Text.Encoding]::ASCII)
  $db.Import($work, $file)
}

Import-Table Property 'Property|Value' 's72|l0' 'Property' @(
  'ProductName|NetWiz Guest Helper'
  "ProductCode|$product"
  "UpgradeCode|$upgrade"
  "ProductVersion|$version"
  'Manufacturer|NetWiz'
  'ProductLanguage|1033'
  'ALLUSERS|1'
  'ARPNOMODIFY|1'
  'SecureCustomProperties|NETWIZPREVIOUS'
)
Import-Table Directory 'Directory|Directory_Parent|DefaultDir' 's72|S72|l255' 'Directory' @(
  'TARGETDIR||SourceDir'
  'ProgramFiles64Folder|TARGETDIR|.'
  'System64Folder|TARGETDIR|.'
  'NetWizRootDir|ProgramFiles64Folder|NETWIZ~1<long>NetWiz Guest Helper'
  "NetWizSetupDir|NetWizRootDir|SETUP~1<long>Installer-$Id"
)
Import-Table Component 'Component|ComponentId|Directory_|Attributes|Condition|KeyPath' 's72|S38|s72|i2|S255|S72' 'Component' @(
  "NetWizFiles|$($ComponentId.ToString('B').ToUpperInvariant())|NetWizSetupDir|256||NetWizInstall"
)
Import-Table CreateFolder 'Directory_|Component_' 's72|s72' 'Directory_|Component_' @('NetWizSetupDir|NetWizFiles')
Import-Table MsiLockPermissionsEx 'MsiLockPermissionsEx|LockObject|Table|SDDLText|Condition' 's72|s72|s32|l0|S255' 'MsiLockPermissionsEx' @(
  'NetWizSetupPermissions|NetWizSetupDir|CreateFolder|D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)|'
)
Import-Table Feature 'Feature|Feature_Parent|Title|Description|Display|Level|Directory_|Attributes' 's38|S38|L64|L255|I2|i2|S72|i2' 'Feature' @(
  'GuestHelper||NetWiz Guest Helper||1|1||0'
)
Import-Table FeatureComponents 'Feature_|Component_' 's38|s72' 'Feature_|Component_' @('GuestHelper|NetWizFiles')
$scriptSize = (Get-Item -LiteralPath (Join-Path $work 'install-guest-helper.ps1')).Length
$packageSize = (Get-Item -LiteralPath (Join-Path $work 'package.json')).Length
Import-Table File 'File|Component_|FileName|FileSize|Version|Language|Attributes|Sequence' 's72|s72|l255|i4|S72|S20|I2|i2' 'File' @(
  "NetWizInstall|NetWizFiles|Setup.ps1|$scriptSize|||16384|1"
  "NetWizPackage|NetWizFiles|PACKAGE.JSN<long>Package.json|$packageSize|||16384|2"
)
Import-Table Media 'DiskId|LastSequence|DiskPrompt|Cabinet|VolumeLabel|Source' 'i2|i2|L64|S255|S32|S72' 'DiskId' @('1|2||#guest.cab||')
Import-Table Upgrade 'UpgradeCode|VersionMin|VersionMax|Language|Attributes|Remove|ActionProperty' 's38|S20|S20|S255|i4|S255|s72' 'UpgradeCode|VersionMin|VersionMax|Language|Attributes' @(
  "$upgrade||$version||512||NETWIZPREVIOUS"
)

$setup = '"[System64Folder]WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "[#NetWizInstall]" -PackageFile "[#NetWizPackage]"'
# Type 34 starts an installed executable by path. The flags schedule it in the
# installation script under the Windows Installer service after UAC approval.
$deferred = 34 + 1024 + 2048
$rollback = $deferred + 256
Import-Table CustomAction 'Action|Type|Source|Target' 's72|i2|S72|S255' 'Action' @(
  "InstallGuestHelper|$deferred|NetWizSetupDir|$setup"
  "RemoveGuestHelper|$deferred|NetWizSetupDir|$setup -Remove"
  "RollbackGuestHelper|$rollback|NetWizSetupDir|$setup -Rollback"
)
Import-Table InstallExecuteSequence 'Action|Condition|Sequence' 's72|S255|I2' 'Action' @(
  'FindRelatedProducts||25'
  'CostInitialize||800'
  'FileCost||900'
  'CostFinalize||1000'
  'InstallValidate||1400'
  'InstallInitialize||1500'
  'ProcessComponents||1600'
  'UnpublishFeatures||1800'
  'RemoveGuestHelper|Installed AND REMOVE="ALL"|3400'
  'RemoveFiles||3500'
  'RemoveFolders||3600'
  'CreateFolders||3700'
  'InstallFiles||4000'
  'RegisterUser||6000'
  'RegisterProduct||6100'
  'PublishFeatures||6300'
  'PublishProduct||6400'
  'RollbackGuestHelper|NOT Installed|6490'
  'InstallGuestHelper|NOT Installed|6500'
  'InstallFinalize||6600'
  'RemoveExistingProducts||6700'
)

$summary = $db.SummaryInformation(20)
function Set-Summary([int]$property, $value) {
  [void]$summary.GetType().InvokeMember('Property', [Reflection.BindingFlags]::SetProperty, $null, $summary, @($property, $value))
}
Set-Summary 2 'Installation Database'
Set-Summary 3 'NetWiz Guest Helper'
Set-Summary 4 'NetWiz'
Set-Summary 7 'x64;1033'
Set-Summary 9 ([guid]::NewGuid().ToString('B').ToUpperInvariant())
Set-Summary 14 500
Set-Summary 15 2
$summary.Persist()

$stream = $installer.CreateRecord(2)
[void]$stream.GetType().InvokeMember('StringData', [Reflection.BindingFlags]::SetProperty, $null, $stream, @(1, 'guest.cab'))
$stream.SetStream(2, (Join-Path $work 'guest.cab'))
$view = $db.OpenView('INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)')
$view.Execute($stream)
$view.Close()
$db.Commit()
