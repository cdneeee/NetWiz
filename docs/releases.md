# Releasing NetWiz

| Component | Version source | Tag | Release channel |
| --- | --- | --- | --- |
| Desktop | `package.json` and `package-lock.json` | `vX.Y.Z` | Latest |
| Guest helper | `src/main/guest-version.json` | `helper-vX.Y.Z` | Prerelease |

Each updater accepts higher versions for its own component. GitHub marks helpers as prereleases so the latest desktop download stays on the desktop version.

## Publish a release

1. Bump the relevant version, review changes and wait for [Windows tests](https://github.com/cdneeee/NetWiz/actions/workflows/test.yml) to pass on `main`. Test installation, update, restart and recovery on disposable Windows machines.
2. Create a tag on the reviewed commit. Run [NetWiz release](https://github.com/cdneeee/NetWiz/actions/workflows/release.yml) from `main` with that tag. The workflow validates the source, runs tests and prepares a draft.
3. Download the draft assets into an empty directory. From a checkout of the tag, run `node scripts/verify-release.js <tag> <directory>`. This checks the signed payload against the desktop download or the guest source. The desktop check prints the SHA-256 checksum.
4. Review the release notes, Windows publisher status, checksum and intended channel before publishing. Check both feeds from an installed copy using **Tools → Updates**.

A tag, commit or unpublished draft does not trigger client updates. Never replace an existing version with different bytes.

## Signing configuration

Restrict the [GitHub environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) to the `main` branch. Protect release tags against edits and deletion. Review workflow, signing code and dependency changes before creating a tag.

- **Update signatures** use the RSA private key matching [release-signing-public.pem](../release-signing-public.pem). Store it as `NETWIZ_UPDATE_SIGNING_KEY` in the `release-signing` environment. Keep a protected backup outside the repository. The signing job runs on a fresh runner without installing npm packages. Existing clients pin this key.
- **Windows publisher signing** takes place during packaging in `windows-build`. For [Microsoft Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart), configure a validated public trust profile and a client with signing permission scoped to that profile. Set the repository variable `NETWIZ_WINDOWS_SIGNING` to `azure`. Set `NETWIZ_SIGNING_ENDPOINT`, `NETWIZ_SIGNING_ACCOUNT`, `NETWIZ_SIGNING_PROFILE`, `NETWIZ_SIGNING_PUBLISHER`, `AZURE_TENANT_ID` and `AZURE_CLIENT_ID` as variables in `windows-build`. Store `AZURE_CLIENT_SECRET` there as an environment secret.
- **Local Windows signing** can use a code signing certificate in the Windows certificate store. Set `NETWIZ_WINDOWS_CERT_SHA1` to its thumbprint. The signing account needs access to the private key. Verify the resulting installer with `Get-AuthenticodeSignature`.

Without a configured publisher, the workflow reports the installer as unsigned. Guest enrollment MSIs are generated locally per VM and contain a pairing secret. Never upload them to a release.

## Build locally

Use Node.js 24 and Windows x64. Run `npm ci` and `npm test`. Set `NETWIZ_UPDATE_REPOSITORY` to `cdneeee/NetWiz` and `NETWIZ_UPDATE_SIGNING_KEY_FILE` to a private key file outside the checkout. Run `npm run release:build` for the desktop or `npm run release:helper` for the guest. Find the assets in `dist/`.

The public feed requires no token. Private forks can set `NETWIZ_UPDATE_PRIVATE=1` during packaging and provide a read-only `NETWIZ_UPDATE_TOKEN` to each Windows user. Local development and `npm run dist` use no update feed.
