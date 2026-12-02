# TPM Provisioning

[tpm_provisioning.py](tpm_provisioning.py) is the TPM API.

Signing keys are protected by the provided PIN.

TPMs already have dictionary attack logic. Number of tries,
delay between tries, and lockout duration defaults to `max_tries=5, recovery=600, lockout_recovery=86400`.
