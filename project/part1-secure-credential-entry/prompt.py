#!/usr/bin/env python3
"""Unprivileged credentialsd UI for a dedicated console.

CreateSession queues a request. The root switcher gets its handle with
GetPendingSession, switches VTs, then calls RunSession with that handle.
RunSession replies only after the ceremony ends and terminal input is restored.
"""

import asyncio
from dataclasses import dataclass, field
import fcntl
import os
import select
import signal
import sys
import termios
import threading
import time

from dbus_next import BusType, DBusError, Message, MessageFlag, MessageType
from dbus_next.aio import MessageBus
from dbus_next.constants import NameFlag, RequestNameReply

UI_NAME = "xyz.iinuwa.credentialsd.UiControl"
BROKER_NAME = "xyz.iinuwa.credentialsd.Credentials"
UI_PATH = "/org/freedesktop/portal/desktop"
UI_INTERFACE = "org.freedesktop.impl.portal.experimental.Credential"
SESSION_INTERFACE = "org.freedesktop.impl.portal.Session"
SWITCHER_INTERFACE = "xyz.iinuwa.credentialsd.SecurePrompt1"

ERROR_PREFIX = "org.freedesktop.DBus.Error."
PIN_LOCKED = 0x80000007
UNKNOWN_ATTEMPTS = 0xFFFFFFFF
MAX_PIN_BYTES = 4096
CLEAR_SCREEN = b"\x1b[H\x1b[2J"


def bus_error(name, text):
    return DBusError(ERROR_PREFIX + name, text)


async def bus_daemon_call(bus, method, name):
    reply = await bus.call(Message(
        destination="org.freedesktop.DBus",
        path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus",
        member=method,
        signature="s",
        body=[name],
    ))
    if reply.message_type == MessageType.ERROR:
        raise DBusError(reply.error_name, reply.body[0])
    return reply.body[0]


def display_text(value):
    """Keep request metadata from emitting terminal control sequences."""
    return "".join(char if char.isprintable() else "?" for char in str(value)[:256])


@dataclass
class Ceremony:
    handle: str
    broker: str
    summary: str
    deadline: float
    stop_input: threading.Event = field(default_factory=threading.Event)
    pin_requests: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=1))
    expiry: asyncio.TimerHandle | None = None
    active: bool = False
    discovery_started: bool = False
    pin_pending: bool = False
    pin_submitted: bool = False
    result: str | None = None


class Console:
    def __init__(self, path, inherited_fd=None):
        self.path = path
        self.inherited_fd = inherited_fd

    def open(self):
        if self.inherited_fd is not None:
            return os.dup(self.inherited_fd)
        return os.open(self.path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)

    def clear(self):
        fd = self.open()
        try:
            os.set_blocking(fd, False)
            os.write(fd, CLEAR_SCREEN)
        finally:
            os.close(fd)

    def read_line(self, ceremony, text, *, secret=False):
        """Read on a worker thread and restore termios before returning."""
        if ceremony.stop_input.is_set():
            return None
        fd = self.open()
        original = None
        try:
            os.set_blocking(fd, False)
            original = termios.tcgetattr(fd)
            settings = termios.tcgetattr(fd)
            settings[3] |= termios.ICANON
            if secret:
                settings[3] &= ~(termios.ECHO | termios.ECHONL)
            termios.tcsetattr(fd, termios.TCSAFLUSH, settings)
            os.write(fd, CLEAR_SCREEN + text.encode())
            while not ceremony.stop_input.is_set():
                remaining = ceremony.deadline - time.monotonic()
                if remaining <= 0:
                    break
                readable, _, _ = select.select([fd], [], [], min(remaining, 0.2))
                if not readable or ceremony.stop_input.is_set():
                    continue
                line = bytearray(MAX_PIN_BYTES + 1)
                try:
                    size = os.readv(fd, [line])
                except BlockingIOError:
                    continue
                if not size:
                    break
                del line[size:]
                while line and line[-1] in (10, 13):
                    line.pop()
                return line
            return None
        finally:
            try:
                if original is not None:
                    termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            finally:
                os.close(fd)


class PromptService:
    def __init__(self, bus, console, timeout, *, switcher_uid=0):
        self.bus = bus
        self.console = console
        self.timeout = timeout
        self.switcher_uid = switcher_uid
        self.session = None

    def handle(self, message):
        if message.message_type != MessageType.METHOD_CALL:
            return False
        on_ui_path = message.path == UI_PATH and message.interface in (
            UI_INTERFACE, SWITCHER_INTERFACE,
        )
        close_session = message.interface == SESSION_INTERFACE and message.member == "Close"
        if not on_ui_path and not close_session:
            return False
        asyncio.create_task(self.reply(message))
        return True

    async def reply(self, message):
        try:
            response = await self.dispatch(message)
        except DBusError as error:
            response = Message.new_error(message, error.type, error.text)
        except Exception as error:
            print(f"secure prompt: {error}", file=sys.stderr)
            response = Message.new_error(message, ERROR_PREFIX + "Failed", "prompt operation failed")
        if not message.flags & MessageFlag.NO_REPLY_EXPECTED:
            await self.bus.send(response)

    async def dispatch(self, message):
        if message.interface == SWITCHER_INTERFACE:
            return await self.handle_switcher(message)
        if message.interface == UI_INTERFACE and message.member == "CreateSession":
            await self.create_session(message)
            return Message.new_method_return(message)

        session = self.session
        if message.interface == SESSION_INTERFACE:
            handle = message.path
        else:
            handle = message.body[0] if message.body else None
        if session is None or handle != session.handle or message.sender != session.broker:
            raise bus_error("AccessDenied", "caller does not own this ceremony")

        if message.interface == SESSION_INTERFACE:
            self.finish(session, "closed")
        else:
            await self.notify(session, message.member, message.body[1:])
        return Message.new_method_return(message)

    async def create_session(self, message):
        owner = await bus_daemon_call(self.bus, "GetNameOwner", BROKER_NAME)
        if message.sender != owner:
            raise bus_error("AccessDenied", "only credentialsd may create a ceremony")
        if self.session is not None:
            raise bus_error("LimitsExceeded", "a console ceremony is already pending")
        if len(message.body) != 8:
            raise bus_error("InvalidArgs", "invalid credentialsd CreateSession")

        handle, _, origin, operation, _, app_id, app_pid, options = message.body
        rp_id = options.get("rp_id")
        operation_name = {0: "Register passkey", 1: "Use passkey"}.get(operation, "Passkey request")
        summary = (
            f"\r\n=== {operation_name} ===\r\n"
            f"Origin: {display_text(origin)}\r\n"
            f"RP ID: {display_text(rp_id.value if rp_id else '')}\r\n"
            f"Caller: {display_text(app_id)} (pid {display_text(app_pid)})\r\n"
        )
        session = Ceremony(handle, owner, summary, time.monotonic() + self.timeout)
        self.session = session
        session.expiry = asyncio.get_running_loop().call_later(
            self.timeout, lambda: asyncio.create_task(self.cancel(session, "timed out"))
        )

    async def handle_switcher(self, message):
        uid = await bus_daemon_call(self.bus, "GetConnectionUnixUser", message.sender)
        if uid != self.switcher_uid:
            raise bus_error("AccessDenied", "only the privileged switcher may reveal a ceremony")
        session = self.session
        if message.member == "GetPendingSession" and message.signature == "":
            handle = session.handle if session and not session.active and not session.result else "/"
            return Message.new_method_return(message, "o", [handle])
        if message.member != "RunSession" or message.signature != "o":
            raise bus_error("UnknownMethod", "unknown switcher operation")
        if session is None or session.handle != message.body[0] or session.active or session.result:
            raise bus_error("Failed", "the requested ceremony is no longer pending")

        session.active = True
        try:
            await self.interact(session)
        except (OSError, termios.error) as error:
            print(f"secure prompt: console or PIN transfer failed: {error}", file=sys.stderr)
            await self.cancel(session, "failed")
        finally:
            session.stop_input.set()
            try:
                self.console.clear()
            except OSError as error:
                print(f"secure prompt: cannot clear console: {error}", file=sys.stderr)
            if self.session is session:
                self.session = None
        return Message.new_method_return(message, "s", [session.result or "failed"])

    async def interact(self, session):
        answer = await asyncio.to_thread(
            self.console.read_line, session,
            session.summary + "Press Enter to approve, or c then Enter to cancel: ",
        )
        if session.result is not None:
            return
        if answer is None or answer.strip().lower().startswith(b"c"):
            await self.cancel(session, "cancelled")
            return

        session.discovery_started = True
        await self.signal(session, UI_PATH, UI_INTERFACE, "DiscoveryRequested", "oa{sv}",
                          [session.handle, {}])
        while session.result is None:
            attempts = await session.pin_requests.get()
            if session.result is not None:
                break
            await self.submit_pin(session, attempts)

    async def submit_pin(self, session, attempts):
        retry = "PIN rejected. " if session.pin_submitted else ""
        count = "" if attempts == UNKNOWN_ATTEMPTS else f" ({attempts} attempts left)"
        pin = await asyncio.to_thread(
            self.console.read_line, session,
            session.summary + f"{retry}Enter authenticator PIN{count}, or Enter to cancel: ",
            secret=True,
        )
        try:
            if session.result is not None:
                return
            if not pin or len(pin) > MAX_PIN_BYTES:
                await self.cancel(session, "cancelled")
                return

            fd = os.memfd_create("credentialsd-pin", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            try:
                if os.write(fd, pin) != len(pin):
                    raise OSError("incomplete PIN write")
                seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
                session.pin_submitted = True
                session.pin_pending = False
                await self.signal(session, UI_PATH, UI_INTERFACE, "ClientPinEntered", "oha{sv}",
                                  [session.handle, 0, {}], unix_fds=[fd])
            finally:
                os.close(fd)
        finally:
            if pin:
                pin[:] = bytes(len(pin))

    async def notify(self, session, method, arguments):
        if session.result is not None:
            return
        if method == "NotifyCeremonyCompleted":
            self.finish(session, "completed")
        elif method == "NotifyErrorOccurred":
            self.finish(session, "PIN locked out" if arguments == [PIN_LOCKED] else "failed")
        elif method == "NotifyNeedsPin" and session.discovery_started and not session.pin_pending:
            if len(arguments) == 2 and isinstance(arguments[0], int):
                session.pin_pending = True
                session.pin_requests.put_nowait(arguments[0])
        elif method == "NotifyPinNotSet":
            await self.cancel(session, "PIN not provisioned")

    def finish(self, session, result):
        if self.session is not session or session.result is not None:
            return False
        session.result = result
        session.stop_input.set()
        if session.expiry is not None:
            session.expiry.cancel()
        if not session.active:
            self.session = None
        elif not session.pin_requests.full():
            session.pin_requests.put_nowait(None)
        return True

    async def cancel(self, session, result):
        if self.finish(session, result):
            await self.signal(session, session.handle, SESSION_INTERFACE, "Closed", "", [])

    async def signal(self, session, path, interface, member, signature, body, *, unix_fds=None):
        await self.bus.send(Message(
            destination=session.broker,
            path=path,
            interface=interface,
            member=member,
            message_type=MessageType.SIGNAL,
            signature=signature,
            body=body,
            unix_fds=unix_fds or [],
        ))


async def serve():
    if os.geteuid() == 0:
        raise PermissionError("run the secure prompt under its unprivileged service account")
    tty = os.environ.get("CREDSD_TTY", "/dev/tty8")
    inherited_fd = 0 if os.environ.get("CREDSD_TTY_STDIN") == "1" else None
    if inherited_fd is not None and os.ttyname(inherited_fd) != tty:
        raise RuntimeError(f"standard input must be connected to {tty}")
    console = Console(tty, inherited_fd=inherited_fd)
    timeout = float(os.environ.get("CREDSD_UI_TIMEOUT", "40"))
    bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
    service = PromptService(bus, console, timeout)
    bus.add_message_handler(service.handle)
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, bus.disconnect)
    try:
        reply = await bus.request_name(UI_NAME, NameFlag.DO_NOT_QUEUE)
        if reply != RequestNameReply.PRIMARY_OWNER:
            raise RuntimeError(f"could not own {UI_NAME}: {reply.name}")
        await bus.wait_for_disconnect()
    finally:
        if service.session is not None:
            service.finish(service.session, "closed")
        loop.remove_signal_handler(signal.SIGTERM)
        bus.disconnect()


if __name__ == "__main__":
    asyncio.run(serve())
