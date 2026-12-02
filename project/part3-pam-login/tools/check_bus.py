#!/usr/bin/env python3
"""Preflight: does the system bus give a process handle (ProcessFD)?
credentialsd v0.4.0 needs it for its caller check. Run as root.
The daemon sends ProcessFD only to a client that accepts file descriptors,
so this check must set negotiate_unix_fd=True (credentialsd uses zbus, which does)."""
import asyncio, sys
from dbus_next import BusType, Message
from dbus_next.aio import MessageBus
async def main():
    bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
    r = await bus.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
        interface="org.freedesktop.DBus", member="GetConnectionCredentials", signature="s", body=[bus.unique_name]))
    keys = sorted(r.body[0].keys()) if r.body else []
    print("credentials keys:", keys)
    print("OK: ProcessFD present" if "ProcessFD" in keys else "FAIL: no ProcessFD (credentialsd caller check cannot work)")
    return 0 if "ProcessFD" in keys else 1
sys.exit(asyncio.run(main()))
