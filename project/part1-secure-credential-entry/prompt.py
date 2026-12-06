import getpass
import asyncio
from dbus_next import Message
from dbus_next.aio import MessageBus
from dbus_next.constants import BusType

async def send_completion_signal(status: str) -> None:
    bus = await MessageBus(bus_type=BusType.SESSION).connect()
    
    msg = Message.new_signal(
        path="/com/test/TTYSwitch",
        interface="com.test.TTYSwitch",
        name="thing",
        signature="s",
        body=[status],
    )
    
    await bus.send(msg)
    bus.disconnect()

def credential_requested() -> bool:
    return

def prompt_user(prompt: str) -> None:
    password = str()
    try:
        print("\033[2J\033[H")
        print("==============================")
        print("Passkey Request")
        print("==============================")
        password = getpass.getpass(prompt=prompt)
        print("\033[2J\033[H")
        asyncio.run(send_completion_signal("pass"))
    except KeyboardInterrupt:
        asyncio.run(send_completion_signal("fail"))
    finally:
        del password
    return

if __name__ == "__main__":
    if (credential_requested()):
        prompt_user()
    else:
        send_completion_signal("none")
