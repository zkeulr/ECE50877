#!/usr/bin/env python3
"""Privileged hotkey handler. Switch VTs and wait for the prompt's result."""

import asyncio
import ctypes
import fcntl
import os
import signal
import sys

from dbus_next import BusType, Message, MessageType
from dbus_next.aio import MessageBus

UI_NAME = "xyz.iinuwa.credentialsd.UiControl"
UI_PATH = "/org/freedesktop/portal/desktop"
SWITCHER_INTERFACE = "xyz.iinuwa.credentialsd.SecurePrompt1"
VT_GETSTATE = 0x5603
VT_ACTIVATE = 0x5606
SESSION_TIMEOUT = 45


class VtState(ctypes.Structure):
    _fields_ = [
        ("active", ctypes.c_ushort),
        ("signal", ctypes.c_ushort),
        ("state", ctypes.c_ushort),
    ]


def active_vt(console_fd):
    state = VtState()
    fcntl.ioctl(console_fd, VT_GETSTATE, state)
    return state.active


async def checked_call(bus, message):
    response = await bus.call(message)
    if response.message_type == MessageType.ERROR:
        raise RuntimeError(f"{response.error_name}: {response.body[0]}")
    return response.body[0]


async def run_pending_session(bus, prompt_vt):
    # Pin both calls to the same owner so a restarted service cannot inherit the activation.
    owner = await asyncio.wait_for(checked_call(bus, Message(
        destination="org.freedesktop.DBus",
        path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus",
        member="GetNameOwner",
        signature="s",
        body=[UI_NAME],
    )), 2)
    handle = await asyncio.wait_for(checked_call(bus, Message(
        destination=owner, path=UI_PATH, interface=SWITCHER_INTERFACE, member="GetPendingSession",
    )), 2)
    if handle == "/":
        return

    fd = os.open("/dev/tty0", os.O_RDONLY | os.O_NOCTTY)
    try:
        previous = active_vt(fd)
        try:
            if previous != prompt_vt:
                fcntl.ioctl(fd, VT_ACTIVATE, prompt_vt)
                async with asyncio.timeout(2):
                    while active_vt(fd) != prompt_vt:
                        await asyncio.sleep(0.05)
            result = await asyncio.wait_for(checked_call(bus, Message(
                destination=owner, path=UI_PATH, interface=SWITCHER_INTERFACE,
                member="RunSession", signature="o", body=[handle],
            )), SESSION_TIMEOUT)
            print(f"secure prompt: {result}")
        finally:
            if previous > 0 and previous != prompt_vt and active_vt(fd) == prompt_vt:
                fcntl.ioctl(fd, VT_ACTIVATE, previous)
    finally:
        os.close(fd)


async def main():
    if os.geteuid() != 0:
        raise PermissionError("the VT switcher must run as root")
    tty = os.environ.get("CREDSD_TTY", "/dev/tty8")
    if not tty.startswith("/dev/tty") or not tty[8:].isdecimal() or not 1 <= int(tty[8:]) <= 63:
        raise ValueError("CREDSD_TTY must name a Linux virtual console")
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    try:
        await run_pending_session(bus, int(tty[8:]))
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        bus.disconnect()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except asyncio.CancelledError:
        sys.exit(1)
    except (OSError, RuntimeError, ValueError, TimeoutError) as error:
        print(f"tty-switcher: {error}", file=sys.stderr)
        sys.exit(1)
