$guestReleaseVersion = '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$'
$guestReleaseFiles = 'guest-helper.ps1', 'temporary-ip.ps1', 'guest-internet.ps1', 'GuestSocket.cs', 'NetWizArp.cs'

function Write-GuestUpdateFile([string]$path, [string]$text) {
  $temp = $path + '.new'
  [IO.File]::WriteAllText($temp, $text)
  if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp, $path, [NullString]::Value) }
  else { [IO.File]::Move($temp, $path) }
}

function Read-SignedNetWizPayload($envelope, $key) {
  if (!$key -or !$envelope.payload -or !$envelope.signature -or $envelope.payload.Length -gt 524288 -or $envelope.signature.Length -gt 4096) {
    throw 'Invalid NetWiz guest update.'
  }
  $payload = [Convert]::FromBase64String([string]$envelope.payload)
  $signature = [Convert]::FromBase64String([string]$envelope.signature)
  $rsa = [Security.Cryptography.RSACng]::new()
  try {
    $parameters = New-Object Security.Cryptography.RSAParameters
    $parameters.Modulus = [Convert]::FromBase64String([string]$key.modulus)
    $parameters.Exponent = [Convert]::FromBase64String([string]$key.exponent)
    if ($parameters.Modulus.Length -lt 256) { throw 'Invalid NetWiz update signing key.' }
    $rsa.ImportParameters($parameters)
    if (!$rsa.VerifyData($payload, $signature, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
      throw 'The NetWiz guest update signature is invalid.'
    }
  } finally { $rsa.Dispose() }
  return ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($payload))
}

function Read-GuestRelease($envelope, $key) {
  $release = Read-SignedNetWizPayload $envelope $key
  if ($release.kind -cne 'netwiz-guest-v1' -or $release.version -cnotmatch $guestReleaseVersion -or !$release.files) {
    throw 'Invalid NetWiz guest update.'
  }
  foreach ($name in $guestReleaseFiles) {
    if ($release.files.$name -isnot [string] -or !$release.files.$name) { throw 'The NetWiz guest update is incomplete.' }
  }
  return $release
}

function Stage-GuestRelease([string]$root, [string]$current, $key, $envelope) {
  $release = Read-GuestRelease $envelope $key
  if ([version]$release.version -le [version]$current) { throw 'The helper already has this release or a newer one.' }
  $failed = Join-Path $root 'failed-release'
  if ([IO.File]::Exists($failed) -and [IO.File]::ReadAllText($failed) -ceq $release.version) {
    throw 'This helper release could not start.'
  }
  Write-GuestUpdateFile (Join-Path $root 'pending-release.json') (ConvertTo-Json -InputObject $envelope -Compress)
  return @{ staged = $true; release = $release.version }
}
