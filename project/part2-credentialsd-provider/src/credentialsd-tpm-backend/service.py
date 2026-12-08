"""Private system-bus adapter for the Part 4 TPM authenticator."""
import argparse
import asyncio
import logging
import mmap
import os
import secrets
import shutil
import stat
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from dbus_next import BusType, DBusError
from dbus_next.aio import MessageBus
from dbus_next.constants import NameFlag, RequestNameReply
from dbus_next.service import ServiceInterface, method
from tpm2_pytss import TPM2_RC, TSS2_Exception

# The installer copies Part 4 alongside this service. Also support a source checkout.
module_dir = Path(__file__).resolve().parent
if not (module_dir / "tpm_provisioning.py").is_file():
    module_dir = module_dir.parents[2] / "part4-tpm-provisioning"
sys.path.insert(0, str(module_dir))
from tpm_provisioning import Authenticator, PinError

BUS_NAME = "xyz.iinuwa.credentialsd.Tpm"
OBJECT_PATH = "/xyz/iinuwa/credentialsd/Tpm"
INTERFACE = BUS_NAME + "1"
MAX_PIN_BYTES = 4096
KEY_ID_BYTES = 32


def error(name, message):
    return DBusError(INTERFACE + ".Error." + name, message)


def read_pin(fd):
    if fd is None:
        raise error("InvalidPinFd", "A PIN file descriptor is required")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PIN_BYTES:
            raise error("InvalidPinFd", "Expected a nonempty PIN buffer of at most 4096 bytes")
        with mmap.mmap(fd, info.st_size, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ) as pin:
            return pin[:].decode("utf-8")
    except (OSError, ValueError) as exc:
        raise error("InvalidPinFd", "Could not read a UTF-8 PIN from the descriptor") from exc
    finally:
        os.close(fd)


def tpm_call(operation, *args):
    try:
        return operation(*args)
    except PinError as exc:
        if exc.code == 2:
            raise error("WrongPin", "The TPM rejected the PIN") from exc
        if exc.code == 3:
            raise error("LockedOut", "The TPM is locked out") from exc
        raise error("TpmFailure", "The TPM operation failed") from exc
    except (OSError, TSS2_Exception) as exc:
        if isinstance(exc, TSS2_Exception) and exc.rc == TPM2_RC.OBJECT_MEMORY:
            logging.warning("TPM operation=%s error_class=ObjectMemory retryable=true", operation.__name__)
            raise error("ContextMemory", "The TPM is temporarily out of transient object memory") from exc
        logging.error("TPM %s failed (%s)", operation.__name__, type(exc).__name__)
        raise error("TpmFailure", "The TPM operation failed") from exc


class TpmService(ServiceInterface):
    def __init__(self, state, tcti):
        super().__init__(INTERFACE)
        self.state = state
        self.tcti = tcti
        self.device_authenticator = Authenticator(state, tcti)

    def account_state(self, uid, *, create=True):
        path = self.state / str(uid)
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise error("TpmFailure", "Unsafe account state directory")
        return path

    @method()
    def Enroll(self, uid: "u", pin_fd: "h") -> "ayay":
        pin = read_pin(pin_fd)
        key_id = secrets.token_bytes(KEY_ID_BYTES)
        authenticator = Authenticator(self.account_state(uid), self.tcti)
        try:
            pem = tpm_call(authenticator.enroll, key_id.hex(), pin)
            public_key = serialization.load_pem_public_key(pem)
            return [key_id, public_key.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )]
        finally:
            authenticator.close()

    @method()
    def Provision(self, uid: "u") -> "b":
        authenticator = Authenticator(self.account_state(uid), self.tcti)
        try:
            tpm_call(authenticator.provision)
            return True
        finally:
            authenticator.close()

    @method()
    def Sign(self, uid: "u", key_id: "ay", data: "ay", pin_fd: "h") -> "ay":
        pin = read_pin(pin_fd)
        if len(key_id) != KEY_ID_BYTES:
            raise error("InvalidKeyId", "Expected a 32-byte TPM key ID")
        name = key_id.hex()
        authenticator = Authenticator(self.account_state(uid), self.tcti)
        try:
            if not (authenticator.state / "keys" / (name + ".pub")).is_file():
                raise error("UnknownKey", "No TPM key matches this ID")
            return tpm_call(authenticator.sign, name, data, pin)
        finally:
            authenticator.close()

    @method()
    def ChangePin(self, uid: "u", old_pin_fd: "h", new_pin_fd: "h") -> "b":
        try:
            old_pin = read_pin(old_pin_fd)
        except Exception:
            os.close(new_pin_fd)
            raise
        new_pin = read_pin(new_pin_fd)
        authenticator = Authenticator(self.state / str(uid), self.tcti)
        try:
            tpm_call(authenticator.change_pin, old_pin, new_pin)
            logging.info("PIN changed for account uid %d", uid)
            return True
        finally:
            authenticator.close()

    @method()
    def Revoke(self, uid: "u", key_id: "ay") -> "b":
        if len(key_id) != KEY_ID_BYTES:
            raise error("InvalidKeyId", "Expected a 32-byte TPM key ID")
        base = self.account_state(uid, create=False) / "keys" / key_id.hex()
        removed = False
        for suffix in (".pub", ".priv", ".pem", ".name"):
            path = base.with_suffix(suffix)
            try:
                path.unlink()
                removed = True
            except FileNotFoundError:
                continue
        if not removed:
            raise error("UnknownKey", "No TPM key matches this ID")
        Authenticator._fsync_dir(base.parent)
        logging.info("Revoked TPM key for account uid %d", uid)
        return True

    @method()
    def AdministratorReset(self, uid: "u") -> "b":
        """Destroy this account's enrolled keys; recovery requires re-enrollment."""
        account_state = self.account_state(uid, create=False)
        if account_state.exists():
            shutil.rmtree(account_state)
        account_state.mkdir(mode=0o700)
        logging.warning("Administrator reset destroyed TPM keys for account uid %d", uid)
        return True

    @method()
    def Deprovision(self, uid: "u") -> "b":
        """Remove all TPM key material for an account; future use needs enrollment."""
        account_state = self.account_state(uid, create=False)
        if account_state.exists():
            shutil.rmtree(account_state)
            Authenticator._fsync_dir(self.state)
        logging.info("Deprovisioned TPM keys for account uid %d", uid)
        return True

    @method()
    def SelfTest(self) -> "b":
        from tpm_provisioning import _provider_selftest
        tpm_call(_provider_selftest, self.tcti)
        return True

    @method()
    def GetPinStatus(self) -> "bu":
        lockout, failed = tpm_call(self.device_authenticator.pin_status)
        return [lockout, failed]


async def serve(state, tcti):
    bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
    try:
        bus.export(OBJECT_PATH, TpmService(state, tcti))
        reply = await bus.request_name(BUS_NAME, NameFlag.DO_NOT_QUEUE)
        if reply != RequestNameReply.PRIMARY_OWNER:
            raise RuntimeError(f"Could not acquire D-Bus name {BUS_NAME}: {reply.name}")
        logging.info("Serving %s at %s", INTERFACE, OBJECT_PATH)
        await bus.wait_for_disconnect()
    finally:
        bus.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True, help="Provisioned Part 4 state directory")
    parser.add_argument("--tcti", default=os.environ.get("TPM2PYTSS_TCTI") or
                        os.environ.get("TPM2TOOLS_TCTI"), help="TPM TCTI configuration")
    args = parser.parse_args()
    try:
        state_stat = args.state.lstat()
        auth_stat = (args.state / "lockout.auth").lstat()
    except OSError:
        parser.error("--state must point to a device-initialized Part 4 state directory")
    if (not stat.S_ISDIR(state_stat.st_mode) or state_stat.st_uid != os.geteuid()
            or state_stat.st_mode & 0o077 or not stat.S_ISREG(auth_stat.st_mode)
            or auth_stat.st_uid != os.geteuid() or auth_stat.st_mode & 0o077):
        parser.error("--state must point to a device-initialized Part 4 state directory")

    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    try:
        asyncio.run(serve(args.state, args.tcti))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
