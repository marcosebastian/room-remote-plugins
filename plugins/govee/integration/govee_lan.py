"""Govee’s documented IPv4 multicast and UDP lighting protocol."""

from __future__ import annotations

import ctypes
import errno
import json
import socket
import struct
import sys
import time
from typing import Any


_MULTICAST = "239.255.255.250"
_SCAN_PORT = 4001
_REPLY_PORT = 4002
_CONTROL_PORT = 4003
_SCAN_SECONDS = 1.7
_STATE_QUERY = {"msg": {"cmd": "devStatus", "data": {}}}
_SCAN = {"msg": {"cmd": "scan", "data": {"account_topic": "reserve"}}}


class GoveeError(RuntimeError):
    """An error safe to show in the client."""


class _InterfaceAddress(ctypes.Structure):
    pass


_InterfaceAddress._fields_ = [
    ("next", ctypes.POINTER(_InterfaceAddress)),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("address", ctypes.c_void_p),
    ("netmask", ctypes.c_void_p),
    ("destination", ctypes.c_void_p),
    ("data", ctypes.c_void_p),
]


def light_id(raw_id: str) -> str:
    return f"govee:{raw_id.strip().upper()}"


def discover() -> list[dict[str, Any]]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(("", _REPLY_PORT))
            return _scan(listener)
    except OSError as error:
        raise _network_error(error) from error


def send(light: dict[str, Any], command: dict[str, Any]) -> None:
    address = light["address"]
    message = _command_packet(command)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(("", _REPLY_PORT))
            _transmit(listener, message, (address, _CONTROL_PORT))
            time.sleep(0.12)

            for _ in range(3):
                _transmit(listener, _STATE_QUERY, (address, _CONTROL_PORT))
                deadline = time.monotonic() + 0.275
                while packet := _receive(listener, deadline):
                    source, response, data = packet
                    if source == address and response == "devStatus" and _confirms(command, data):
                        return
        raise GoveeError("The Govee light didn’t confirm the change.")
    except OSError as error:
        raise _network_error(error) from error


def _scan(listener: socket.socket) -> list[dict[str, Any]]:
    interfaces = _interface_addresses()
    group = socket.inet_aton(_MULTICAST)
    for _, address in interfaces:
        try:
            listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + socket.inet_aton(address))
        except OSError:
            # Replies are addressed to the listener, even if a group join is unavailable.
            continue

    _broadcast(listener, interfaces)
    started = time.monotonic()
    end = started + _SCAN_SECONDS
    scan_retry = started + 0.3
    status_retry = started + 0.9
    by_id: dict[str, dict[str, Any]] = {}
    by_address: dict[str, str] = {}

    while (now := time.monotonic()) < end:
        if now >= scan_retry:
            try:
                _broadcast(listener, interfaces)
            except OSError:
                pass
            scan_retry = end
        if now >= status_retry:
            for light in by_id.values():
                if light["isReachable"] is None:
                    _request_status(listener, light["address"])
            status_retry = end

        packet = _receive(listener, min(end, scan_retry, status_retry))
        if packet is None:
            continue
        address, response, data = packet
        if response == "scan":
            device, sku = data.get("device"), data.get("sku")
            if not isinstance(device, str) or not device.strip() or not isinstance(sku, str) or not sku.strip():
                continue
            if data.get("ip", address) != address:
                continue
            identity = light_id(device)
            if identity in by_id or address in by_address:
                continue
            by_id[identity] = _local_light(identity, sku, address)
            by_address[address] = identity
            _request_status(listener, address)
        elif response == "devStatus" and address in by_address:
            _apply_status(by_id[by_address[address]], data)

    return list(by_id.values())


def _local_light(identity: str, sku: str, address: str) -> dict[str, Any]:
    suffix = identity.replace(":", "")[-4:]
    return {
        "id": identity,
        "name": f"Govee {sku} · {suffix}",
        "brand": "govee",
        "room": None,
        "model": sku,
        "address": address,
        "capabilities": {"power": True, "brightness": True, "color": True, "temperature": [2000, 9000]},
        "isOn": None,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": None,
    }


def _apply_status(light: dict[str, Any], state: dict[str, Any]) -> None:
    power = _bounded_int(state.get("onOff"), 0, 1)
    kelvin = _bounded_int(state.get("colorTemInKelvin"), 2000, 9000)
    light.update(
        isOn=bool(power) if power is not None else None,
        brightness=_bounded_int(state.get("brightness"), 1, 100),
        color=_color(state.get("color")) if kelvin is None else None,
        kelvin=kelvin,
        isReachable=True,
    )


def _bounded_int(value: Any, lower: int, upper: int) -> int | None:
    return value if type(value) is int and lower <= value <= upper else None


def _color(value: Any) -> dict[str, int] | None:
    if not isinstance(value, dict):
        return None
    channels = {channel: _bounded_int(value.get(wire), 0, 255)
                for channel, wire in (("red", "r"), ("green", "g"), ("blue", "b"))}
    return channels if None not in channels.values() else None


def _command_packet(command: dict[str, Any]) -> dict[str, Any]:
    name, value = command["type"], command["value"]
    if name == "power":
        message = {"cmd": "turn", "data": {"value": int(value)}}
    elif name == "brightness":
        message = {"cmd": "brightness", "data": {"value": value}}
    elif name == "color":
        color = {"r": value["red"], "g": value["green"], "b": value["blue"]}
        message = {"cmd": "colorwc", "data": {"color": color, "colorTemInKelvin": 0}}
    else:
        white = {"r": 255, "g": 255, "b": 255}
        message = {"cmd": "colorwc", "data": {"color": white, "colorTemInKelvin": value}}
    return {"msg": message}


def _confirms(command: dict[str, Any], state: dict[str, Any]) -> bool:
    name, target = command["type"], command["value"]
    if name == "power":
        return _bounded_int(state.get("onOff"), 0, 1) == int(target)
    if name == "brightness":
        value = _bounded_int(state.get("brightness"), 1, 100)
        return value is not None and abs(value - target) <= 1
    if name == "temperature":
        value = _bounded_int(state.get("colorTemInKelvin"), 2000, 9000)
        return value is not None and abs(value - target) <= 100

    value = _color(state.get("color"))
    return value is not None and all(abs(value[channel] - target[channel]) <= 2 for channel in target)


def _interface_addresses() -> list[tuple[str, str]]:
    if not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        return []

    darwin = sys.platform == "darwin"
    interface_flags = 0x1 | 0x40 | (0x8000 if darwin else 0x1000)
    loopback = 0x8
    library = ctypes.CDLL(None, use_errno=True)
    first = ctypes.POINTER(_InterfaceAddress)()
    if library.getifaddrs(ctypes.byref(first)) != 0:
        return []

    addresses = set()
    try:
        current = first
        while current:
            entry = current.contents
            current = entry.next
            if not entry.address or not entry.name:
                continue
            if (entry.flags & interface_flags) != interface_flags or entry.flags & loopback:
                continue

            header = ctypes.string_at(entry.address, 2)
            family = header[1] if darwin else struct.unpack("H", header)[0]
            if family != socket.AF_INET:
                continue
            ip = socket.inet_ntoa(ctypes.string_at(entry.address + 4, 4))
            addresses.add((entry.name.decode(errors="replace"), ip))
    finally:
        library.freeifaddrs(first)
    return sorted(addresses)


def _broadcast(listener: socket.socket, interfaces: list[tuple[str, str]]) -> None:
    target = (_MULTICAST, _SCAN_PORT)
    if not interfaces:
        _transmit(listener, _SCAN, target)
        return

    failures = []
    for name, address in interfaces:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                if sys.platform == "darwin":
                    sender.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_BOUND_IF", 25), socket.if_nametoindex(name))
                sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
                sender.bind((address, 0))
                _transmit(sender, _SCAN, target)
        except OSError as error:
            failures.append(error)
    if len(failures) == len(interfaces):
        raise failures[0]


def _request_status(listener: socket.socket, address: str) -> None:
    try:
        _transmit(listener, _STATE_QUERY, (address, _CONTROL_PORT))
    except OSError:
        pass


def _transmit(listener: socket.socket, message: dict[str, Any], target: tuple[str, int]) -> None:
    listener.sendto(json.dumps(message, separators=(",", ":")).encode(), target)


def _receive(listener: socket.socket, deadline: float) -> tuple[str, str, dict[str, Any]] | None:
    while (remaining := deadline - time.monotonic()) > 0:
        listener.settimeout(remaining)
        try:
            payload, (origin, _) = listener.recvfrom(8192)
        except socket.timeout:
            return None
        try:
            response = json.loads(payload)
        except (ValueError, RecursionError):
            continue
        message = response.get("msg") if isinstance(response, dict) else None
        if not isinstance(message, dict):
            continue
        command, data = message.get("cmd"), message.get("data")
        if isinstance(command, str) and isinstance(data, dict):
            return origin, command, data
    return None


def _network_error(error: OSError) -> GoveeError:
    if error.errno == errno.EADDRINUSE:
        message = f"UDP port {_REPLY_PORT} is in use by another program."
    elif error.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN, errno.EACCES, errno.EPERM}:
        message = "Check that Room Remote is on the lights’ local network and that local network access is allowed."
    else:
        message = error.strerror or "The UDP connection failed."
    return GoveeError(f"Couldn’t use Govee LAN. {message}")
