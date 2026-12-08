# TPM Provisioning

[tpm_provisioning.py](tpm_provisioning.py) is the TPM API.
For the per-account key layout, PIN handling, and lockout model across Parts 2
and 4, see [TPM keys and per-user PINs](../tpm-keys-and-user-pins.md).

Each non-exportable signing key stores its PIN authorization in the TPM and
requires `PolicyAuthValue` for signing. Enrollment and PIN change use salted
AES-CFB parameter-encrypting HMAC sessions so the PIN value is encrypted on
the TPM command channel. There is no separate replaceable PIN
anchor object. Enrollment of additional keys verifies the PIN against an
already enrolled key. `change-pin` updates every enrolled TPM key before
replacing their local private blobs. A durable transaction manifest lets the
next operation finish an interrupted replacement before using any key.
Restoring an old blob from a filesystem snapshot can restore that key's old PIN
authorization; prevent rollback with protected backups or re-enroll after
restoring state.

TPMs already have dictionary attack logic. Device-wide settings are initialized
explicitly with `configure-lockout` (`MAX_TRIES=5`, `RECOVERY=600`,
`LOCKOUT_RECOVERY=86400` by default). Ordinary user provisioning never changes
the shared TPM lockout policy. Run `configure-lockout` once during device setup,
then run `provision` for the user's PIN-gated credentials.

`selftest` runs only the ephemeral provider key check and does not configure
device lockout or touch user credentials. `pin-selftest` runs the destructive
PIN/lockout integration sequence and refuses to run unless an explicit
`swtpm:` TCTI is configured. Start a fresh disposable simulator for each run.
