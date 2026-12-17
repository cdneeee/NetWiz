'use strict';

// Authenticode signs the Windows binaries before electron-builder creates the
// block map. The update signing key is never used by electron-builder.
function publisherSigning(env) {
  const thumbprint = env.NETWIZ_WINDOWS_CERT_SHA1?.trim();
  const mode = env.NETWIZ_WINDOWS_SIGNING?.trim() || (thumbprint ? 'store' : '');
  if (!mode) return {};
  if (mode === 'store') {
    if (!/^[a-f0-9]{40}$/i.test(thumbprint || '')) throw new Error('Supply the Windows signing certificate thumbprint.');
    return { forceCodeSigning: true, win: { signtoolOptions: { certificateSha1: thumbprint } } };
  }
  if (mode !== 'azure') throw new Error('Unsupported NETWIZ_WINDOWS_SIGNING configuration.');
  const options = {
    endpoint: env.NETWIZ_SIGNING_ENDPOINT?.trim(),
    codeSigningAccountName: env.NETWIZ_SIGNING_ACCOUNT?.trim(),
    certificateProfileName: env.NETWIZ_SIGNING_PROFILE?.trim(),
    publisherName: env.NETWIZ_SIGNING_PUBLISHER?.trim(),
  };
  if (!Object.values(options).every(Boolean) || !/^https:\/\/[a-z0-9-]+\.codesigning\.azure\.net\/?$/i.test(options.endpoint)) {
    throw new Error('Configure the Microsoft Artifact Signing endpoint, account, certificate profile and publisher.');
  }
  return { forceCodeSigning: true, win: { azureSignOptions: options } };
}

module.exports = { publisherSigning };
