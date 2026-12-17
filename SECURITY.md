# Security

## Report a vulnerability

[Open a private security report](https://github.com/cdneeee/NetWiz/security/advisories/new). Include the affected version, Windows build, impact and steps to reproduce with sample data. Keep pairing codes, private keys, guest installers, packet captures and production network details out of the report.

Security fixes target the latest desktop and guest helper releases. Update each component through **Tools → Updates**.

## Installation and updates

The [0.1.1 Windows installer](https://github.com/cdneeee/NetWiz/releases/tag/v0.1.1) and the guest MSIs it generates have no Authenticode publisher signature. Windows may show an unknown publisher. Compare the desktop installer’s SHA-256 value with the release notes before running it.

```powershell
Get-FileHash .\NetWiz-Setup-*.exe -Algorithm SHA256
```

NetWiz checks desktop and helper update signatures against the [release public key](release-signing-public.pem). Before starting an update, the elevated installer checks the signed version and SHA-512 digest on a protected copy. Windows publisher verification is separate from this update mechanism.

The guest MSI contains a secret unique to its pairing. Generate it on a trusted host, transfer it privately, and delete it after installation. Enroll cloned VMs separately. The helper runs as SYSTEM in the guest.

## Network changes

Use NetWiz only on networks you’re authorized to test. Discovery replies, names and MAC addresses can be impersonated. Verify the physical device and isolate the commissioning link before assigning addresses. An address probe can miss a silent device.

Review the change before granting Windows administrator access. The elevated worker remains available to NetWiz until the app closes.
