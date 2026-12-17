<div align="center">
  <img src="build/icon.svg" alt="" width="76" height="76">
  <h1>NetWiz</h1>
  <p>See how your Windows PC, VMware guests and PLCs connect.</p>
  <p>
    <a href="https://github.com/cdneeee/NetWiz/releases/latest"><strong>Download for Windows x64</strong></a> ·
    <a href="docs/guide.md">User guide</a> ·
    <a href="https://github.com/cdneeee/NetWiz/issues">Report an issue</a>
  </p>
  <p>
    <a href="https://github.com/cdneeee/NetWiz/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/cdneeee/NetWiz?color=2563eb&amp;label=Windows"></a>
    <a href="https://github.com/cdneeee/NetWiz/actions/workflows/test.yml"><img alt="Windows tests" src="https://github.com/cdneeee/NetWiz/actions/workflows/test.yml/badge.svg"></a>
    <a href="LICENSE"><img alt="License AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-475569"></a>
  </p>
</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/netwiz-dark.png">
  <img src="docs/images/netwiz-light.png" alt="NetWiz map showing a PC and a VMware guest connected to a PLC, with a second subnet that needs a temporary IP address. Example devices.">
</picture>

## Your PC can reach the PLC. Why can’t the VM?

Drag the VM onto the PLC. NetWiz checks the route, shows which adapter reaches the device and offers a temporary IP when the guest is on the wrong subnet.

| What you need | Where to start |
| --- | --- |
| Find a device with an unknown IP | **Scan** groups devices by adapter and subnet. |
| Reach a second subnet | **Add temporary IP** keeps your existing addresses and DHCP settings. |
| Catch an intermittent connection | **Watch** records reachability and latency over time. |
| Set up a controller on the bench | **Tools → Commission a device** handles BOOTP and DHCP requests. |
| Review a network change | **History** shows recent changes and available undo actions. |

## Get started

**The Windows installer is unsigned.** Check its [SHA-256 checksum](https://github.com/cdneeee/NetWiz/releases/latest) before installation. NetWiz verifies signed updates for both the app and the guest helper.

1. Download `NetWiz-Setup-*.exe` from the [latest release](https://github.com/cdneeee/NetWiz/releases/latest) for Windows 10 or 11 x64.
2. Install [Npcap](https://npcap.com/#download) for live traffic detection, LLDP, PROFINET and commissioning.
3. Open NetWiz on a network you’re authorized to scan. Select a device or enter its IP to check connectivity.

**Using VMware Workstation?** Open a Windows VM card and choose **Download guest helper**. Install the generated MSI inside that VM. Each installer contains a private pairing secret.

**Updates** are checked at startup and every 15 minutes. Review both update channels in **Tools → Updates**.

## Run from source

Use Windows x64 and Node.js 24.

```powershell
git clone https://github.com/cdneeee/NetWiz.git
cd NetWiz
npm ci
npm start
```

Run `npm test` for the Windows test suite or `npm run dist` for a local installer. Development builds have automatic updates disabled.

[User guide](docs/guide.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Releases](docs/releases.md) · [AGPL-3.0-only](LICENSE)
