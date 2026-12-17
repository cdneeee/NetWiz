# Unprivileged host-side vSocket client. The renderer never receives pairing keys.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$env:PATH = [Environment]::SystemDirectory
$fromHost = [Console]::In
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -Path (Join-Path $PSScriptRoot 'GuestSocket.cs')

function Invoke-NetWizGuest($peer, [bool]$enroll) {
  $stream = [GuestSocket]::Connect([uint32]$peer.cid, [uint32]$peer.port, 3500)
  try {
    if ($enroll) { $tls = [GuestSocket]::BeginEnrollment($stream) }
    else { $tls = [GuestSocket]::AuthenticateGuest($stream, [string]$peer.pin) }
    try {
      $tls.ReadTimeout = [int]$peer.timeout
      if ($enroll) {
        $challenge = [GuestSocket]::RandomSecret()
        $pin = [GuestSocket]::Fingerprint($tls.RemoteCertificate.GetRawCertData())
        [GuestSocket]::WriteMessage($tls, (@{ method = 'pairingChallenge'; challenge = $challenge } | ConvertTo-Json -Compress))
        $hello = ConvertFrom-Json -InputObject ([GuestSocket]::ReadMessage($tls))
        $proof = [GuestSocket]::EnrollmentProof([string]$peer.key, $challenge, $pin)
        if (!$hello.ok -or ![GuestSocket]::MatchSecret($proof, [string]$hello.data)) {
          throw 'The guest did not prove its installer identity.'
        }
        $message = @{ method = 'pairGuestHelper'; secret = $peer.key }
      } else { $message = $peer.message }
      [GuestSocket]::WriteMessage($tls, (ConvertTo-Json -InputObject $message -Depth 10 -Compress))
      $reply = ConvertFrom-Json -InputObject ([GuestSocket]::ReadMessage($tls))
      if ($enroll -and $reply.ok) { $reply.data = @{ pin = $pin; secret = $reply.data } }
      return $reply
    } finally { $tls.Dispose() }
  } finally { $stream.Dispose() }
}

while ($null -ne ($line = $fromHost.ReadLine())) {
  $request = ConvertFrom-Json -InputObject $line
  try {
    if ($request.cmd -in 'request', 'enroll') {
      try { $reply = Invoke-NetWizGuest $request.args ($request.cmd -eq 'enroll') }
      catch { throw 'The guest helper is unavailable. Check that the VM is running and VMware Tools has started.' }
      if ($reply.ok -ne $true) { throw [string]$reply.error }
      $data = $reply.data
    } else { throw 'Unknown guest helper operation.' }
    $answer = @{ id = $request.id; ok = $true; data = $data }
  } catch {
    $answer = @{ id = $request.id; ok = $false; error = [string]$_.Exception.Message }
  }
  [Console]::WriteLine((ConvertTo-Json -InputObject $answer -Depth 10 -Compress))
}
