# Part 3 Readme
## The whole project

Part 3 is the yellow box. The PAM module asks credentialsd for a passkey and checks what comes back. It
doesn't care which key did the signing. A YubiKey and our TPM provider look the same to it.

```mermaid
flowchart TB
    user(["User at sudo, TTY login or the GDM login screen"])

    subgraph P3["Part 3 · Passkey login (Rakib)"]
        direction TB
        pam["PAM login module<br/>asks for a passkey and checks the signature"]
        rec[("Enrolled public keys<br/>/etc/credsd-pam/")]
    end

    broker["credentialsd · shared FIDO2 broker<br/>runs on the system bus (Part 3 change)"]

    subgraph P1["Part 1 · Secure prompt (Sai)"]
        prompt["Prompt on a separate TTY<br/>opened with Ctrl+Alt+Del"]
    end

    subgraph P2["Part 2 · TPM provider (Aayuman)"]
        prov["Credential provider for credentialsd<br/>only privileged access to the TPM"]
    end

    subgraph P4["Part 4 · TPM provisioning (Zeke)"]
        tpm["TPM key behind a PIN<br/>with a lockout policy"]
    end

    usb["Hardware key<br/>for example a YubiKey"]

    user --> pam
    pam -.- rec
    pam -->|"GetCredential<br/>(system bus)"| broker
    broker <-->|"approval and PIN"| prompt
    broker --> prov
    broker --> usb
    prov --> tpm

    classDef mine fill:#ffd966,stroke:#b8860b,stroke-width:2px,color:#000
    classDef shared fill:#ffffff,stroke:#b8860b,stroke-width:3px,stroke-dasharray:6 4,color:#000
    classDef other fill:#eef2f7,stroke:#8a99ad,color:#000
    class pam,rec mine
    class broker shared
    class prompt,prov,tpm,usb,user other
    style P3 fill:#fff4cc,stroke:#b8860b,stroke-width:4px,color:#000
    style P1 fill:#f7f9fc,stroke:#8a99ad,color:#000
    style P2 fill:#f7f9fc,stroke:#8a99ad,color:#000
    style P4 fill:#f7f9fc,stroke:#8a99ad,color:#000
```

## Part 3 in detail

```mermaid
flowchart TB
    LP["Login program<br/>sudo · TTY login · GDM login screen"]

    pamexec["pam_exec.so<br/>stock Linux PAM module"]
    helper["credsd_pam.py · PAM helper<br/>challenge, call, signature check"]
    rec[("/etc/credsd-pam/&lt;user&gt;.json<br/>root-owned public key")]

    subgraph SB["System bus · root services that start at boot"]
        direction TB
        cd["credentialsd v0.4.0<br/>+ one-line system-bus patch"]
        ui["credsd_tty_ui.py<br/>approval prompt on tty8<br/>(stand-in for Sai's prompt)"]
        pl["passless 0.27.3<br/>software FIDO2 key<br/>(stand-in for Aayuman's TPM provider)"]
    end

    LP -->|"1 · PAM passkey line"| pamexec
    pamexec -->|"2 · run as root"| helper
    helper -->|"3 · read the record,<br/>make a challenge"| rec
    helper -->|"4 · GetCredential"| cd
    cd -->|"5 · CreateSession"| ui
    ui -->|"6 · DiscoveryRequested"| cd
    cd -->|"7 · sign"| pl
    pl -->|"8 · signature"| cd
    cd -->|"9 · response"| helper
    helper -->|"10 · exit 0 or 1"| pamexec
    pamexec -->|"11 · login allowed,<br/>or password prompt"| LP

    classDef keep fill:#ffd966,stroke:#b8860b,stroke-width:2px,color:#000
    classDef standin fill:#ffffff,stroke:#c0504d,stroke-width:2px,stroke-dasharray:6 4,color:#000
    classDef plain fill:#eef2f7,stroke:#8a99ad,color:#000
    class cd,rec,helper,pamexec keep
    class ui,pl standin
    class LP plain
    style SB fill:#fffbea,stroke:#b8860b,stroke-width:2px,color:#000
```

What the colors mean:
- **Solid yellow:** Part 3. That's the PAM helper, the passkey records, and credentialsd on the system bus.
- **Dashed red:** stand-ins for testing. Sai's secure prompt replaces `credsd_tty_ui.py`. Aayuman's TPM
  provider replaces passless.

## How it works

### Logging in (user is already enrolled)

The numbers match the diagram.

1. You start a login: `sudo`, a TTY login, or GDM. PAM hits our passkey line. It sits right above the
   password line and is marked `sufficient`.
2. `pam_exec.so` runs `credsd_pam.py` as root.
3. The helper reads your record from `/etc/credsd-pam/`. That gives it your credential ID and public key.
   Then it makes a random 32-byte challenge.
4. The helper sends the challenge to credentialsd with `GetCredential`, over the **system bus**.
   - By default, credentialsd runs on your session bus, that only shows up AFTER login. So here, credentialsd to run on the system bus.
   - credentialsd was made for website logins (WebAuthn), so every request needs a website origin. For now
    `https://example.com` is used.
5. credentialsd asks the approval prompt to show the request (`CreateSession`).
   - For now, `credsd_tty_ui.py` shows it on tty8. Sai will modify it later according to his design.
6. You press <kbd>Enter</kbd> on tty8. The prompt tells credentialsd to go ahead (`DiscoveryRequested`).
7. credentialsd asks the key to sign the challenge.
   - As I don't have a FIDO key, I used "passless", a software key. Aayuman's TPM provider will take over here.
8. The key sends the signature back to credentialsd.
9. credentialsd passes it on to the helper.
10. The helper checks everything: challenge, origin, RP ID hash, user verification, signature, sign counter
    and credential ID. Then it saves the new counter and exits with 0 (yes) or 1 (no).
11. `pam_exec.so` tells the login program. On 0, you're in. On 1, PAM moves to the next line and asks for
    your password as usual.

### Enrolling a user (once per user)

You need a record before passkey login works. Root sets it up with `sudo ./scripts/enroll.sh <user>`.

1. The helper checks that the user exists. It makes a random 16-byte user handle and a random challenge.
2. It asks credentialsd to make a new passkey (`CreateCredential`), over the system bus. The request
   includes the RP ID (`example.com`), the user name, the algorithm (ES256), and "user verification required".
3. tty8 shows the request. You press <kbd>Enter</kbd>.
4. The key makes a new key pair. The private key stays inside the key. It never comes out.
5. The key sends back the credential ID and the public key, signed together with the challenge.
6. The helper checks the answer: challenge, origin, RP ID hash and flags.
7. The helper saves the record as `/etc/credsd-pam/<user>.json` (owned by root, mode 0644). It writes a temp
   file first, then renames it. So a login never sees a half-written file.

What's in a record? The user name, credential ID, public key, user handle, sign counter, and three flags
from the key. Nothing secret. But **only root** can change it, and the helper rejects any record that other
users could edit. 

## Versions I used

| Software | Version |
|---|---|
| Ubuntu | 26.04.1 LTS Desktop (ARM64 VM) |
| dbus-daemon | 1.16.2 |
| credentialsd | v0.4.0 (with system-bus patch) |
| libwebauthn | 0.11.0 (pinned by credentialsd) |
| Rust | 1.97.1 |
| passless | 0.27.3 |
| Python / dbus-next | 3.14 / Ubuntu's `python3-dbus-next` |

## What's in this folder

| Path | What it does |
|---|---|
| `pam-helper/credsd_pam.py` | The PAM helper. It asks credentialsd for a passkey and checks the answer. It also enrolls users. |
| `ui-standin/credsd_tty_ui.py` | Shows each request on tty8 and waits for you. Sai's prompt replaces it. |
| `system/dbus/xyz.iinuwa.credentialsd.conf` | Only root gets to use credentialsd and the prompt on the system bus. |
| `system/systemd/` | Starts passless, the prompt and credentialsd at boot, as root. |
| `patches/credentialsd-v0.4.0-system-bus.patch` | A one-line change that moves credentialsd to the system bus. |
| `scripts/` | Install, enroll, turn the passkey line on or off, uninstall. Versions live in `scripts/common.sh`. |
| `tools/check_bus.py` | Checks that the system bus gives credentialsd what it needs (`ProcessFD`). |

## Install

> **Run these from this folder (`part3-pam-login/`).**

```bash
sudo ./scripts/install-deps.sh        # apt packages, Rust, passless
sudo ./scripts/build-credentialsd.sh  # clone v0.4.0, apply the patch, build, install
sudo ./scripts/install.sh             # copy the files, start the three services (they also start at boot)
sudo ./scripts/enroll.sh <user>       # register a passkey; press Enter on tty8
sudo ./scripts/pam-enable.sh          # turn on the passkey for sudo, login and GDM
```

Every script stops at the first error. You can run any of them again without harm. Only `pam-enable.sh`
touches PAM, so you can install and play around without changing how you log in.

### TPM-backed services on Arch

Build with Part 2's `scripts/build-credentialsd.sh`. Install Arch's
`python-cryptography`, `python-dbus-next`, `python-tpm2-pytss`, and
`publicsuffix-list` packages, then run Part 2's
`sudo ./scripts/install-tpm-services.sh` from its directory. This installs
the three service units and reloads D-Bus policy. It leaves PAM configuration
alone. Use this installer in place of the Passless service installer above.

The TPM service defaults to `device:/dev/tpmrm0`. For a simulator, run
`swtpm` separately and put the matching endpoint in
`/etc/credentialsd/tpm.env`, for example
`TPM2PYTSS_TCTI=swtpm:host=127.0.0.1,port=2321`. Use that same TCTI during
initial provisioning. For a fresh simulator on port 2321:

```bash
sudo -u credentialsd-tpm env STATE=/var/lib/credentialsd-tpm \
  TPM2PYTSS_TCTI=swtpm:host=127.0.0.1,port=2321 \
  /usr/bin/python3 -I /usr/local/lib/credsd-tpm/tpm_provisioning.py configure-lockout
sudo -u credentialsd-tpm env STATE=/var/lib/credentialsd-tpm \
  TPM2PYTSS_TCTI=swtpm:host=127.0.0.1,port=2321 \
  /usr/bin/python3 -I /usr/local/lib/credsd-tpm/tpm_provisioning.py provision
sudo systemctl start credentialsd-system.service
```

The broker starts the TPM service and the tty8 UI. The prompt asks for
approval first, then requests a hidden PIN. An empty PIN submission cancels
the request. PAM sends the target account UID with each request; credentialsd
accepts it only from the configured root PAM origin and keeps TPM records and
logical PIN failure counts under that UID's private state directory. TPM
dictionary-attack lockout remains device-wide. The broker defaults to the PAM helper's current RP ID,
`example.com`. If the helper uses a different RP, set the same
`CREDSD_PAM_RP_ID` in `/etc/credentialsd/broker.env`. Enable the broker at
boot once its TPM endpoint is available at boot.

Root can call the broker's `xyz.iinuwa.credentialsd.TpmManagement1` interface
at `/xyz/iinuwa/credentialsd/TpmManagement` for `Provision`, `ChangePin`,
`Revoke`, `AdministratorReset`, `Deprovision`, `Status`, and `SelfTest`. PIN values for
`ChangePin` are Unix file descriptors. A normal PIN change preserves enrolled
keys; administrator reset deletes the account's TPM keys and broker records,
so that account must enroll again. `Deprovision` additionally removes the
account's broker state directory; later use starts with an empty account and
requires enrollment. These lifecycle methods are root-only and write audit
events without PIN values.

## Use

When a passkey request is waiting (at `sudo`, at a TTY login, or after you click your name at the GDM
login screen):
1. Press <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>F8</kbd>. tty8 shows the request: what it is, the origin, the RP ID, and who's asking.
2. Press <kbd>Enter</kbd> to approve. Or type <kbd>c</kbd> and <kbd>Enter</kbd> to cancel.
3. After half a second, you're back on your screen.

No answer in 40s?: The request gets cancelled. Cancel, timeout or error, you always fall back to the normal
password prompt. Nobody gets locked out.

Something not working?: `sudo tail -n 20 /var/log/credsd-pam.log` tells you why (`denied <user>: ...`).
For the service logs, try `journalctl -u credentialsd-system -u passless-system -u credsd-tty-ui -b`.

## Undo

```bash
sudo ./scripts/pam-disable.sh         # remove the passkey line from sudo, login and GDM
sudo ./scripts/uninstall.sh           # also remove the services, the bus policy and the files
sudo ./scripts/uninstall.sh --purge   # also remove the passkey records and passless's keys
```
`pam-enable.sh` saves the original PAM files in `/root/part3-pam-backup/`.

## How the other parts plug in

Everything meets at credentialsd. Each part plugs into it. Nobody has to touch the PAM helper.

| Part | Replaces | What it needs to do |
|---|---|---|
| Part 1 · secure prompt (Sai) | `credsd_tty_ui.py` | Take the bus name `xyz.iinuwa.credentialsd.UiControl` on the system bus. When credentialsd calls `CreateSession`, show the request. Send `DiscoveryRequested` to approve, or `Session.Closed` to cancel. `credsd_tty_ui.py` is a working example. |
| Part 2 · TPM provider (Aayuman) | passless | Start at boot, before anyone logs in, as a system service. credentialsd has to see it as a key. |
| Part 4 · TPM PIN and lockout (Zeke) | the <kbd>Enter</kbd> on tty8 | The PIN check goes where you press Enter now. |

Two quick notes:
- If Sai's prompt doesn't run as root, the bus policy needs one extra rule for its user.
- Sai decides how you get to the prompt (for example, Ctrl+Alt+Del). The stand-in only switches you back afterwards.
