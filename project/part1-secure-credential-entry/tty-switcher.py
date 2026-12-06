import ctypes
import fcntl
import os
import asyncio
from dbus_next import BusType, Message, MessageType
from dbus_next.aio import MessageBus

TTY = 6
STATE = 0x5603
ACTIVATE = 0x5606
WAIT_ACTIVE = 0x5607

class TTYStatus(ctypes.Structure):
    _fields_ = [
        ("v_active", ctypes.c_ushort),
        ("v_signal", ctypes.c_ushort),
        ("v_state", ctypes.c_ushort),
    ]

class Result:
    status: str

def get_tty() -> int:
    status = TTYStatus()
    with open("/dev/tty0", "rb", buffering=0) as fd:
        fcntl.ioctl(fd, STATE, status)
    return int(status.v_active)

def switch_tty(tty_number: int) -> None:
    with open(f"/dev/tty{tty_number}", "r+b", buffering=0) as fd:
        fcntl.ioctl(fd, ACTIVATE, tty_number)
        fcntl.ioctl(fd, WAIT_ACTIVE, tty_number)
        fd.close()

async def wait_for_completion(bus: MessageBus) -> str:
    done = asyncio.Event()
    result = Result(status=False)
    
    body = (
        "type='signal',path='com/test/TTYSwitch',"
        "interface='com.test.TTYSwitch',member='finished'"
    )
    
    await bus.call(
        Message(
            destination="org.freedesktop.DBus",
            path="/org/freedesktop/DBus",
            interface="org.freedesktop.DBus",
            member="AddMatch",
            signature="s",
            body=[body],
        )
    )
    
    def message_received(msg: Message) -> bool:
        if (msg.message_type == MessageType.SIGNAL and msg.path == "/com/test/TTYSwitch" and msg.interface == "com.test.TTYSwitch" and msg.member == "finished"):
            result.status = msg.body[0]
            done.set()
            return True
        else:
            return False
    
    bus.add_message_handler(message_received)
    
    try:
        await done.wait()
        return result.status
    finally:
        bus.remove_message_handler(message_received)
        
async def ttyswitcher() -> None:
    bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
    
    try:
        old_tty = get_tty()
        switch_tty(TTY)
        
        result = await wait_for_completion(bus)
        # check failure and tell credentialsd

        if old_tty >= 1:
            switch_tty(old_tty)
    finally:
        bus.disconnect()


def main():
    if (os.geteuid() != 0):
        raise PermissionError("This script can only be run as root.")
    
    asyncio.run(ttyswitcher)

if __name__ == "__main__":
    main()