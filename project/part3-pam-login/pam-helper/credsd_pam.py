#!/usr/bin/env python3
"""Passkey login via credentialsd (system bus), for pam_exec.so. Must run as root.

Install:
    /usr/local/lib/credsd-pam/credsd_pam.py, util.py, webauthn.py, cbor.py
    /etc/credsd-pam/<user>.json   (root-owned, 0644; created by "enroll")

Usage:
    credsd_pam.py enroll USER   Register a passkey and write USER.json.
    credsd_pam.py               pam_exec mode (reads PAM_USER).
                                Exit 0 = authenticated, 1 = denied.

Notes:
    * credentialsd is a root service on the system bus, so it works before any
      user session exists (TTY, GDM). Only root may call it.
    * Authentication verifies challenge, origin, RP ID hash, UV, signature,
      sign counter and credential ID, then saves the new counter.
"""

import asyncio
import json
import os
import pwd
import secrets
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import util  # noqa: E402  (from credentialsd demo_client)
import webauthn  # noqa: E402

# --- credentialsd v0.4.0 D-Bus target (now on the system bus) ----------------
BUS_NAME = "xyz.iinuwa.credentialsd.Credentials"
OBJ_PATH = "/org/freedesktop/portal/desktop"
IFACE = "org.freedesktop.handler.portal.experimental.Credential"

# --- Relying-party identity ---------------------------------------------------
# TODO (RQ3 finding 3): credentialsd accepts only https:// origins from
# privileged callers. The final origin for local login is a team decision.
ORIGIN = "https://example.com"
RP_ID = "example.com"
APP_ID = "xyz.iinuwa.credentialsd.DemoCredentialsUi"

CRED_DIR = "/etc/credsd-pam"
# Shorter than LOGIN_TIMEOUT (60 s in /etc/login.defs, used by TTY login).
# The TTY prompt itself gives up after 40 s.
TIMEOUT_S = 45


def log(msg):
    # pam_exec copies stderr to its log= file.
    print(f"credsd_pam: {msg}", file=sys.stderr, flush=True)


def require_root():
    if os.geteuid() != 0:
        raise PermissionError("must run as root (only root may call credentialsd on the system bus)")
    # Under sudo, PAM runs us with effective UID 0 but real UID = the user.
    # dbus-next logs in to the bus (SASL EXTERNAL) with the REAL UID, and the
    # bus daemon rejects it because the socket belongs to UID 0. We already
    # have root rights, so set all IDs to root (group first, then user).
    if os.getuid() != 0 or os.getgid() != 0:
        os.setresgid(0, 0, 0)
        os.setresuid(0, 0, 0)


# --- D-Bus call ------------------------------------------------------------------
async def _dbus_call(member, signature, body):
    from dbus_next import BusType, Message, MessageType
    from dbus_next.aio import MessageBus

    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    try:
        reply = await bus.call(
            Message(
                destination=BUS_NAME,
                path=OBJ_PATH,
                interface=IFACE,
                member=member,
                signature=signature,
                body=body,
            )
        )
    finally:
        bus.disconnect()
    if reply.message_type == MessageType.ERROR:
        raise RuntimeError(f"D-Bus error {reply.error_name}: {reply.body}")
    code, results = reply.body
    if code != 0:
        raise RuntimeError(f"portal response code {code}")
    return results


def _call(member, signature, body):
    return asyncio.run(asyncio.wait_for(_dbus_call(member, signature, body), TIMEOUT_S))


# --- Authentication (pam_exec mode) -------------------------------------------
def load_record(user):
    path = os.path.join(CRED_DIR, f"{user}.json")
    st = os.stat(path)
    # The record holds the public key. It must not be writable by the user.
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError(f"{path} must be owned by root and not group/world-writable")
    with open(path) as f:
        rec = json.load(f)
    return path, rec


def save_record(path, rec):
    os.makedirs(CRED_DIR, mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f, indent=2)
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def authenticate(user):
    require_root()
    target_uid = pwd.getpwnam(user).pw_uid  # the target account must exist
    path, rec = load_record(user)
    cred = dict(rec)
    for k in ("cred_id", "pub_key", "user_handle"):
        cred[k] = util.b64_decode(rec[k])

    from dbus_next import Variant

    options = {
        "challenge": util.b64_encode(secrets.token_bytes(32)),
        "rpId": RP_ID,
        "allowCredentials": [{"type": "public-key", "id": rec["cred_id"]}],
        "userVerification": "required",
    }
    log(f"{user}: approve on the console (tty8)")
    results = _call(
        "GetCredential",
        "ssa{sv}s",
        ["", ORIGIN, {"public_key": Variant("s", json.dumps(options)),
                      "target_uid": Variant("u", target_uid)}, APP_ID],
    )
    resp = json.loads(results["public_key"].value["authentication_response_json"].value)
    resp["rawId"] = util.b64_decode(resp["rawId"])
    if uh := resp["response"].get("userHandle"):
        resp["response"]["userHandle"] = util.b64_decode(uh)

    # Only the credential registered for this user is acceptable.
    if resp["rawId"] != cred["cred_id"]:
        raise RuntimeError("assertion is for a different credential")

    # Checks challenge, origin, RP ID hash, flags, signature and sign counter.
    webauthn.verify_get_response(resp, options, ORIGIN, lambda _uh, _cid: cred)

    # Store the new counter (we always run as root now).
    auth_data = util.b64_decode(resp["response"]["authenticatorData"])
    new_count = struct.unpack(">I", auth_data[33:37])[0]
    if new_count > rec.get("sign_count", 0):
        rec["sign_count"] = new_count
        save_record(path, rec)


# --- Enrollment (as root) --------------------------------------------------------
def enroll(user):
    require_root()
    from dbus_next import Variant

    target_uid = pwd.getpwnam(user).pw_uid  # the target account must exist
    user_handle = secrets.token_bytes(16)
    options = {
        "challenge": util.b64_encode(secrets.token_bytes(32)),
        "rp": {"name": "Linux login", "id": RP_ID},
        "user": {"id": util.b64_encode(user_handle), "name": user, "displayName": user},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],  # ES256
        "authenticatorSelection": {"userVerification": "required"},
    }
    print("Approve the registration on the console (tty8).", flush=True)
    results = _call(
        "CreateCredential",
        "sssa{sv}s",
        ["", ORIGIN, "publicKey", {"public_key": Variant("s", json.dumps(options)),
                                   "target_uid": Variant("u", target_uid)}, APP_ID],
    )
    resp = json.loads(results["public_key"].value["registration_response_json"].value)
    ad = webauthn.verify_create_response(resp, options, ORIGIN)
    rec = {
        "name": user,
        "user_handle": util.b64_encode(user_handle),
        "cred_id": util.b64_encode(ad.cred_id),
        "pub_key": util.b64_encode(ad.pub_key_bytes),
        "sign_count": ad.sign_count,
        "backup_eligible": ad.has_flag("BE"),
        "backup_state": ad.has_flag("BS"),
        "uv_initialized": ad.has_flag("UV"),
    }
    path = os.path.join(CRED_DIR, f"{user}.json")
    save_record(path, rec)
    print(f"Enrolled {user}: {path}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "enroll":
        enroll(sys.argv[2])
        return 0

    user = os.environ.get("PAM_USER")
    if not user:
        print(__doc__)
        return 2
    try:
        authenticate(user)
    except Exception as e:  # any failure = deny
        log(f"denied {user}: {type(e).__name__}: {e}")
        return 1
    log(f"authenticated {user}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
