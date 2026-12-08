# Switch to the TPM stack without PAM

For the key and PIN design, see [TPM keys and per-user PINs](../../tpm-keys-and-user-pins.md).

This switches the installed Part 3 stack to the Part 2 TPM broker and Part 1
secure TTY prompt. It does not edit `/etc/pam.d` or enable a PAM hook. It
installs the root-only helper for manual enrollment/authentication checks, but
does not configure PAM to invoke it. It stops the old credentialsd/UI services and
disables `passless-system.service`; its files and keys are not deleted.

Build from the existing nested credentialsd checkout as your normal user. The
nested checkout remains its own repository and does not need to be staged in
the ECE50877 parent repository:

```bash
cd project/part2-credentialsd-provider
./scripts/build-credentialsd.sh
```

The TPM service needs `/var/lib/credentialsd-tpm/lockout.auth`. If that file
already exists from TPM setup, leave it in place. Otherwise, only initialize a
fresh TPM after confirming that no earlier stack owns its lockout authorization:

```bash
sudo ./scripts/initialize-tpm-lockout.sh --initialize-fresh-device
```

The initializer refuses to replace an existing `lockout.auth`, requires a
second typed confirmation, and defaults to `/dev/tpmrm0`. For a different TPM,
set `TPM2PYTSS_TCTI` explicitly when invoking it and put the same setting in
`/etc/credentialsd/tpm.env` for the running service. If the TPM was initialized
before but its authorization file is missing, recover that file from the prior
protected state; do not initialize the TPM again.

Switch the services as root:

```bash
sudo ./scripts/activate-tpm-stack-no-pam.sh
```

The script requires the new broker binary, initialized lockout state, system
Python TPM dependencies, and an available tty8. It asks you to type `SWITCH`,
then stops/replaces the old broker and UI, installs the TPM service and secure
TTY prompt, disables the old software passkey service, and starts the new stack.
PAM files are untouched.

To rebuild/restart credentialsd with the Firefox real-RP test bridge, run the
same build and activation commands after the extension code is updated. Then
run `./scripts/setup-firefox-webauthn-test.sh` as your desktop user and follow
the Firefox instructions in [the web extension guide](../src/credentialsd/webext/README.md).

The cutover does not migrate old global credential records into the new
per-account state layout. State directories are left on disk; existing passkeys
may need account-by-account re-enrollment. No rollback to the previous stack is
provided.

After activation, inspect:

```bash
systemctl --no-pager --full status credentialsd-tpm credsd-tty-ui credentialsd-system
journalctl -b -u credentialsd-tpm -u credsd-tty-ui -u credentialsd-system
```

With the services active, check TPM health and counters, enroll one account,
then authenticate it without a PAM hook:

```bash
sudo ./scripts/smoke-test-tpm-stack.sh USERNAME
sudo ./scripts/enroll-tpm-user.sh USERNAME
sudo ./scripts/test-tpm-user.sh USERNAME
```

The enrollment and authentication clients call credentialsd directly as root.
Press Ctrl+Alt+Delete when a request is pending to reveal the secure prompt on
tty8. These commands do not install or enable a PAM rule.
