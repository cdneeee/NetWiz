# Contributing to NetWiz

For a bug, [open an issue](https://github.com/cdneeee/NetWiz/issues/new) with the NetWiz version, Windows version, steps to reproduce and expected result. Include the VMware Workstation and Npcap versions if relevant. Use sample IP addresses and remove names, paths, MAC addresses and pairing information. [Report security issues privately](SECURITY.md).

## Development

On Windows x64 with Node.js 24, run `npm ci` and `npm test`. Use `npm start` on an authorized test network. The desktop app performs active discovery at startup. Tests use fixtures for network changes.

| Directory | Contents |
| --- | --- |
| `src/main` | Electron main process, network model, Windows workers and VMware integration |
| `src/renderer` | Map, list, diagnostics and dialogs |
| `scripts` | Packaging, command-line diagnostics and vendor data refresh |
| `test` | Node tests and Windows fixtures |

Keep pull requests focused. Add a regression test for behavior changes. For UI changes, include a screenshot using sample devices. Run `npm run dist` to check Windows packaging locally.

Keep generated installers, packet captures, VM files, enrollment secrets and signing keys out of pull requests. See [release instructions](docs/releases.md) for the publishing workflow.
