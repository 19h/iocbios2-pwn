# Artifacts

The test-signing material for the helper drivers lives here.

- **`testcert.cer`** is added to the WinPE guest's `TrustedPublisher` and
  `TrustedRoot` stores by `loaddrv.exe`.
- **`testcert.pem`** and **`testkey.pem`** are the certificate and key passed to
  `osslsigncode` when rebuilding the helper drivers. They are lab material, not
  a secret.

Hashes are in [`SHA256SUMS`](SHA256SUMS).

The bigger runtime files (`winpe_exp_crlf.iso`, `iocdata_base.raw`), the target
driver, and the reference kernel live in
[`../third_party/`](../third_party/README.md), outside Git, so they can be
distributed from MEGA.
