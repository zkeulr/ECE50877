#!/usr/bin/env python3
"""Text-console approval prompt for credentialsd (stand-in for the GTK UI).

Takes the bus name xyz.iinuwa.credentialsd.UiControl on the system bus, so
credentialsd requests can be approved before login, on a text console
(default /dev/tty8). Run as root via credsd-tty-ui.service.

Protocol (credentialsd v0.4.0):
  * credentialsd calls CreateSession; we reply at once.
  * Enter        -> signal DiscoveryRequested(o, a{sv}); credentialsd then
                    asks the USB key.
  * "c" + Enter, or timeout -> signal org.freedesktop.impl.portal.Session.Closed;
                    credentialsd cancels the request.
  * Signals are sent directly to credentialsd's unique name (its match rule
    filters on destination, sender, path and arg0).
  * Notify* calls are notices only; some are shown on the console.

When a request ends, the screen returns to the console that was active when
it arrived (after CREDSD_RETURN_DELAY), but only if tty8 is still active.

Environment:
  CREDSD_TTY (/dev/tty8), CREDSD_UI_TIMEOUT (40 s),
  CREDSD_RETURN_DELAY (0.5 s; 0 = never switch back).
  Tests only: CREDSD_BUS_ADDRESS, CREDSD_VT_SYSFS, CREDSD_VT_DRYRUN,
  CREDSD_PROMPT_VT.
"""

import asyncio
import fcntl
import os
import select
import sys
import termios
import threading

from dbus_next import BusType, Message, MessageFlag, MessageType, Variant
from dbus_next.aio import MessageBus
from dbus_next.constants import NameFlag, RequestNameReply

UI_NAME = "xyz.iinuwa.credentialsd.UiControl"
BROKER_NAME = "xyz.iinuwa.credentialsd.Credentials"
UI_PATH = "/org/freedesktop/portal/desktop"
UI_IFACE = "org.freedesktop.impl.portal.experimental.Credential"
SESSION_IFACE = "org.freedesktop.impl.portal.Session"

TTY = os.environ.get("CREDSD_TTY", "/dev/tty8")
TIMEOUT_S = float(os.environ.get("CREDSD_UI_TIMEOUT", "40"))
RETURN_DELAY_S = float(os.environ.get("CREDSD_RETURN_DELAY", "0.5"))
VT_SYSFS = os.environ.get("CREDSD_VT_SYSFS", "/sys/class/tty/tty0/active")
VT_DRYRUN = os.environ.get("CREDSD_VT_DRYRUN") == "1"
VT_ACTIVATE = 0x5606  # linux/vt.h


def log(msg):
    print(f"credsd_tty_ui: {msg}", file=sys.stderr, flush=True)


def active_vt():
    """Number of the active virtual console (for example 2 for tty2), or None."""
    try:
        name = open(VT_SYSFS).read().strip()  # "tty2"
        return int(name[3:]) if name.startswith("tty") else None
    except (OSError, ValueError):
        return None


def prompt_vt():
    if os.environ.get("CREDSD_PROMPT_VT"):  # tests only
        return int(os.environ["CREDSD_PROMPT_VT"])
    base = os.path.basename(TTY)  # "tty8"
    return int(base[3:]) if base.startswith("tty") and base[3:].isdigit() else None


def switch_vt(n):
    if VT_DRYRUN:
        log(f"(dry run) would switch to tty{n}")
        return
    fd = os.open("/dev/tty0", os.O_RDWR | os.O_NOCTTY)
    try:
        fcntl.ioctl(fd, VT_ACTIVATE, n)
    finally:
        os.close(fd)


def _plain(v):
    """Turn dbus-next Variants into plain Python values, for display only."""
    if isinstance(v, Variant):
        return _plain(v.value)
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    return v


class Prompt:
    """One request at a time on the console. Blocking reads run in a thread."""

    def __init__(self):
        self.cancel = threading.Event()

    def ask(self, text):
        """Show text, wait for a line. Returns 'approve', 'cancel' or 'timeout'."""
        fd = os.open(TTY, os.O_RDWR | os.O_NOCTTY)
        try:
            termios.tcflush(fd, termios.TCIFLUSH)  # drop old key presses
            os.write(fd, text.encode())
            buf = b""
            remaining = TIMEOUT_S
            while remaining > 0 and not self.cancel.is_set():
                r, _, _ = select.select([fd], [], [], 0.5)
                remaining -= 0.5
                if not r:
                    continue
                chunk = os.read(fd, 256)
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf or b"\r" in buf:
                    line = buf.strip().lower()
                    answer = "cancel" if line.startswith(b"c") else "approve"
                    os.write(fd, f"  -> {answer}\r\n".encode())
                    return answer
            if self.cancel.is_set():
                os.write(fd, b"  -> request ended by credentialsd\r\n")
                return "cancel"
            os.write(fd, b"  -> no answer, request cancelled\r\n")
            return "timeout"
        finally:
            os.close(fd)

    def say(self, text):
        try:
            fd = os.open(TTY, os.O_WRONLY | os.O_NOCTTY)
            try:
                os.write(fd, text.encode())
            finally:
                os.close(fd)
        except OSError as e:
            log(f"cannot write to {TTY}: {e}")


class TtyUi:
    def __init__(self, bus):
        self.bus = bus
        self.sessions = {}  # session_handle -> Prompt
        self.return_vt = {}  # session_handle -> console to go back to

    async def broker_owner(self):
        reply = await self.bus.call(
            Message(
                destination="org.freedesktop.DBus",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus",
                member="GetNameOwner",
                signature="s",
                body=[BROKER_NAME],
            )
        )
        if reply.message_type == MessageType.ERROR:
            return None
        return reply.body[0]

    def send_signal(self, dest, path, iface, member, signature, body):
        self.bus.send(
            Message(
                message_type=MessageType.SIGNAL,
                destination=dest,
                path=path,
                interface=iface,
                member=member,
                signature=signature,
                body=body,
            )
        )

    async def run_prompt(self, caller, session, origin, op, rp_id, app_id, app_pid):
        prompt = self.sessions[session]
        text = (
            "\r\n\033[1m=== Passkey request ===\033[0m\r\n"
            f"  operation : {op}\r\n"
            f"  origin    : {origin}\r\n"
            f"  RP ID     : {rp_id}\r\n"
            f"  caller    : {app_id} (pid {app_pid})\r\n"
            f"Press Enter to approve, or type c and Enter to cancel ({int(TIMEOUT_S)} s).\r\n> "
        )
        loop = asyncio.get_running_loop()
        try:
            answer = await loop.run_in_executor(None, prompt.ask, text)
        except OSError as e:
            log(f"cannot use {TTY}: {e}")
            answer = "cancel"
        log(f"{session}: {answer}")
        if session not in self.sessions:
            return  # credentialsd already closed this session
        if answer == "approve":
            self.send_signal(caller, UI_PATH, UI_IFACE, "DiscoveryRequested", "oa{sv}", [session, {}])
        else:
            self.sessions.pop(session, None)
            self.send_signal(caller, session, SESSION_IFACE, "Closed", "", [])
            self.schedule_return(session)

    def end_session(self, session, text=None):
        prompt = self.sessions.pop(session, None)
        if prompt:
            prompt.cancel.set()
        if text:
            Prompt().say(text)
        self.schedule_return(session)

    def schedule_return(self, session):
        """Go back to the console of the request, after a short delay."""
        target = self.return_vt.pop(session, None)
        if target is None or RETURN_DELAY_S <= 0:
            return
        asyncio.get_running_loop().call_later(RETURN_DELAY_S, self.do_return, target)

    def do_return(self, target):
        here = prompt_vt()
        now = active_vt()
        if here is None or now != here:
            log(f"not switching back: active console is tty{now}, prompt is tty{here}")
            return
        try:
            switch_vt(target)
            log(f"switched back to tty{target}")
        except OSError as e:
            log(f"cannot switch to tty{target}: {e}")

    def handle(self, msg):
        """Message handler for every incoming message."""
        if msg.message_type != MessageType.METHOD_CALL:
            return False
        no_reply = bool(msg.flags & MessageFlag.NO_REPLY_EXPECTED)

        if msg.interface == UI_IFACE and msg.member == "CreateSession":
            asyncio.ensure_future(self.create_session(msg))
            return True  # the reply is sent in create_session()

        if msg.interface == UI_IFACE:
            # Notify* calls: notices only.
            session = msg.body[0] if msg.body else None
            m = msg.member
            if m == "NotifyCeremonyCompleted":
                self.end_session(session, "  -> done\r\n")
            elif m == "NotifyErrorOccurred":
                self.end_session(session, f"  -> error: {_plain(msg.body[1:])}\r\n")
            elif m in ("NotifyNeedsPin", "NotifyPinNotSet"):
                # passless runs without a PIN in this setup. A PIN entry is
                # part 1's job; we cancel instead of guessing.
                log(f"{m} received; PIN entry is not supported by this stand-in")
                self.end_session(session, "  -> key asks for a PIN: not supported, cancelled\r\n")
                if session:
                    self.send_signal(msg.sender, session, SESSION_IFACE, "Closed", "", [])
            else:
                log(f"{m}: {_plain(msg.body[1:])}")
            return True if no_reply else Message.new_method_return(msg)

        if msg.interface == SESSION_IFACE and msg.member == "Close":
            self.end_session(msg.path)
            return True if no_reply else Message.new_method_return(msg)

        if msg.interface == "org.freedesktop.DBus.Properties" and msg.member == "GetAll":
            return Message.new_method_return(msg, "a{sv}", [{}])

        return False  # dbus-next answers UnknownMethod

    async def create_session(self, msg):
        owner = await self.broker_owner()
        if owner is None or msg.sender != owner:
            log(f"CreateSession from {msg.sender} refused (broker owner is {owner})")
            self.bus.send(
                Message.new_error(msg, "org.freedesktop.DBus.Error.AccessDenied", "caller is not credentialsd")
            )
            return
        body = msg.body
        session = body[0]
        # Order from ui_control.rs: session_handle, parent_window, origin,
        # type, devices, app_id, app_pid, options.
        origin = _plain(body[2]) if len(body) > 2 else "?"
        op = _plain(body[3]) if len(body) > 3 else "?"
        app_id = _plain(body[5]) if len(body) > 5 else "?"
        app_pid = _plain(body[6]) if len(body) > 6 else "?"
        options = _plain(body[7]) if len(body) > 7 else {}
        rp_id = options.get("rp_id", "?") if isinstance(options, dict) else "?"
        self.sessions[session] = Prompt()
        vt = active_vt()
        if vt is not None and vt != prompt_vt():
            self.return_vt[session] = vt
        self.bus.send(Message.new_method_return(msg))
        log(f"CreateSession {session} op={op} origin={origin} rp={rp_id} app={app_id}")
        await self.run_prompt(msg.sender, session, origin, op, rp_id, app_id, app_pid)


async def main():
    addr = os.environ.get("CREDSD_BUS_ADDRESS")
    if addr:
        bus = await MessageBus(bus_address=addr).connect()
    else:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    ui = TtyUi(bus)
    bus.add_message_handler(ui.handle)
    reply = await bus.request_name(UI_NAME, NameFlag.DO_NOT_QUEUE)
    if reply != RequestNameReply.PRIMARY_OWNER:
        log(f"could not own {UI_NAME}: {reply}")
        return 1
    log(f"ready on {UI_NAME}, console {TTY}")
    await bus.wait_for_disconnect()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
