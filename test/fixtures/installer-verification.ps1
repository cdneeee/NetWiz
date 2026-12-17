param([string]$Verifier, [string]$Directory)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path $Verifier) 'guest-update.ps1')
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Verifier, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($function in $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }) {
  . ([scriptblock]::Create($function.Extent.Text))
}
function Assert-Rejected([scriptblock]$action, [string]$expected) {
  try { & $action } catch { if ($_.Exception.Message -match $expected) { return }; throw }
  throw 'Expected the verifier to reject the fixture.'
}
$data = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $Directory 'fixture.json')))
$manifest = Read-DesktopManifest $data.signed $data.config
$source = Join-Path $Directory $manifest.file
$stage = Join-Path $Directory 'staged'
Copy-VerifiedInstaller $source $stage $manifest
[IO.File]::Delete($stage)
[IO.File]::WriteAllText($source, ('x' * [int]$manifest.size))
Assert-Rejected { Copy-VerifiedInstaller $source $stage $manifest } 'checksum'
Assert-Rejected { Read-DesktopManifest $data.helper $data.config } 'manifest'
$data.config.version = $manifest.version
Assert-Rejected { Read-DesktopManifest $data.signed $data.config } 'manifest'
