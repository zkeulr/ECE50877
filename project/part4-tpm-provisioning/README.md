# TPM Provisioning

[tpm_provisioning.py](tpm_provisioning.py) is the TPM API.

TPMs already have dictionary attack logic. Number of tries,
delay between tries, and lockout duration defaults to `max_tries=5, recovery=600, lockout_recovery=86400`.

Provisioned state contains `lockout.auth`, `pin.nv` (the NV index number and public
verifier bytes), and `keys/`. It does not contain a PIN verifier blob.
