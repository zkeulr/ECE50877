"""Private system-bus adapter for the Part 4 TPM authenticator."""
import argparse
import asyncio
import logging
import mmap
import os
import secrets
import stat
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from dbus_next import BusType, DBusError
from dbus_next.aio import MessageBus
from dbus_next.constants import NameFlag, RequestNameReply
from dbus_next.service import ServiceInterface, method
from tpm2_pytss import TSS2_Exception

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
        logging.error("TPM %s failed (%s)", operation.__name__, type(exc).__name__)
        raise error("TpmFailure", "The TPM operation failed") from exc


class TpmService(ServiceInterface):
    def __init__(self, authenticator):
        super().__init__(INTERFACE)
        self.authenticator = authenticator

    @method()
    def Enroll(self, pin_fd: "h") -> "ayay":
        pin = read_pin(pin_fd)
        key_id = secrets.token_bytes(KEY_ID_BYTES)
        pem = tpm_call(self.authenticator.enroll, key_id.hex(), pin)
        public_key = serialization.load_pem_public_key(pem)
        return [key_id, public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )]

    @method()
    def Sign(self, key_id: "ay", data: "ay", pin_fd: "h") -> "ay":
        pin = read_pin(pin_fd)
        if len(key_id) != KEY_ID_BYTES:
            raise error("InvalidKeyId", "Expected a 32-byte TPM key ID")
        name = key_id.hex()
        if not (self.authenticator.state / "keys" / (name + ".pub")).is_file():
            raise error("UnknownKey", "No TPM key matches this ID")
        return tpm_call(self.authenticator.sign, name, data, pin)

    @method()
    def GetPinStatus(self) -> "bb":
        lockout, failed = tpm_call(self.authenticator.pin_status)
        return [lockout, failed]


async def serve(authenticator):
    bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
    try:
        bus.export(OBJECT_PATH, TpmService(authenticator))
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
    if not all((args.state / name).is_file() for name in ("pin.pub", "pin.priv")):
        parser.error("--state must point to a provisioned Part 4 state directory")

    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    authenticator = Authenticator(args.state, args.tcti)
    try:
        asyncio.run(serve(authenticator))
    except KeyboardInterrupt:
        pass
    finally:
        authenticator.close()


if __name__ == "__main__":
    main()
