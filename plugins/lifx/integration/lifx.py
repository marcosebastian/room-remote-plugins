"""LIFX local-network and cloud control and account scenes."""

from __future__ import annotations

import colorsys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
import json
import logging
import random
import re
import socket
import sqlite3
import struct
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID

from .lifx_products import PRODUCTS, Product


class LifxError(RuntimeError):
    """A displayable LIFX provider failure."""


class _SceneDeliveryUnknown(LifxError):
    """The activation was sent but LIFX timed out before returning results."""


class _LocalSceneUnavailable(LifxError):
    """No LAN scene work was completed, so Cloud activation may still be used."""


class Message(IntEnum):
    GET_SERVICE = 2
    STATE_SERVICE = 3
    GET_FIRMWARE = 14
    STATE_FIRMWARE = 15
    GET_VERSION = 32
    STATE_VERSION = 33
    ACKNOWLEDGEMENT = 45
    GET_GROUP = 51
    STATE_GROUP = 53
    GET_COLOR = 101
    STATE_COLOR = 107
    SET_POWER = 117
    SET_CHANNELS = 119
    GET_INFRARED = 120
    STATE_INFRARED = 121
    SET_INFRARED = 122
    STATE_UNHANDLED = 223
    SET_COLOR_ZONES = 501
    GET_COLOR_ZONES = 502
    STATE_ZONE = 503
    STATE_MULTIZONE = 506
    GET_MULTIZONE_EFFECT = 507
    STATE_MULTIZONE_EFFECT = 509
    GET_DEVICE_CHAIN = 701
    STATE_DEVICE_CHAIN = 702
    GET_TILE = 707
    STATE_TILE = 711
    SET_TILE = 715
    GET_TILE_EFFECT = 718
    STATE_TILE_EFFECT = 720


_HEADER = struct.Struct("<HHI8s6xBB8xH2x")
_LIGHT_STATE = struct.Struct("<4H2xH32s")
_CHANNELS = struct.Struct("<2x4HIfhB4B")
_SERVICE_PORT = 56700
_SCENES_URL = "https://api.lifx.com/v1/scenes"
_LIGHTS_URL = "https://api.lifx.com/v1/lights"
_SERIAL_PATTERN = re.compile(r"^[0-9a-fA-F]{12}$")
_SCENE_PREFIX = "lifx:scene:"
_STATE_KEYS = {"selector", "serial_number", "power", "brightness", "color", "infrared"}
_COLOR_KEYS = ("kelvin", "hue", "saturation")
_RETRYABLE_RESULT = {"offline", "timed_out"}
_LAN_SCENE_DURATION_MS = 120
_LAN_SCENE_REPLY_WINDOW = 0.65
_LAN_SCENE_MAX_LIGHTS = 256
_LAN_SCENE_MAX_PACKETS = 1200
_TILE_METADATA = struct.Struct("<16xBBBIIIQ8xHH4x")
_HSBK = struct.Struct("<4H")
_SCENE_REPLY_LENGTHS = {
    Message.STATE_COLOR: _LIGHT_STATE.size,
    Message.STATE_INFRARED: 2,
    Message.STATE_ZONE: 10,
    Message.STATE_MULTIZONE: 66,
    Message.STATE_MULTIZONE_EFFECT: 5,
    Message.STATE_DEVICE_CHAIN: 2 + 16 * _TILE_METADATA.size,
    Message.STATE_TILE: 5 + 64 * _HSBK.size,
    Message.STATE_TILE_EFFECT: 6,
}
Endpoint = tuple[str, int]
HSBK = tuple[int | None, int | None, int | None, int | None]
logger = logging.getLogger(__name__)


def _serial(value: object) -> bytes | None:
    if not isinstance(value, str) or not _SERIAL_PATTERN.fullmatch(value):
        return None
    serial = bytes.fromhex(value)
    return serial if any(serial) else None


def _scene_serial(state: dict) -> bytes | None:
    serial = _serial(state.get("serial_number"))
    selector = state.get("selector")
    if selector is None:
        return serial
    selected = _serial(selector[3:]) if isinstance(selector, str) and selector.startswith("id:") else None
    return selected if "serial_number" not in state or serial == selected else None


def _component(value: object, low: float, high: float) -> bool:
    return type(value) in (float, int) and low <= value <= high


def _scene_state(state: dict) -> dict | None:
    """Keep only documented absolute values that can be round-tripped as Set State."""
    if state.keys() - _STATE_KEYS:
        return None
    command = {}
    if "power" in state:
        if state["power"] not in ("on", "off"):
            return None
        command["power"] = state["power"]
    for name in ("brightness", "infrared"):
        if name in state:
            if not _component(state[name], 0, 1):
                return None
            command[name] = state[name]
    if "color" in state:
        color = state["color"]
        if (not isinstance(color, dict) or set(color) != set(_COLOR_KEYS)
                or type(color["kelvin"]) is not int or not 1500 <= color["kelvin"] <= 9000
                or not _component(color["hue"], 0, 360) or not _component(color["saturation"], 0, 1)):
            return None
        command["color"] = color
    return command or None


def _matches_scene_state(expected: dict, actual: dict) -> bool | None:
    results = []
    if "power" in expected:
        power = actual.get("power")
        results.append(power == expected["power"] if power in ("on", "off") else None)
    for name in ("brightness", "infrared"):
        if name in expected:
            value = actual.get(name)
            results.append(abs(value - expected[name]) <= 0.01 if _component(value, 0, 1) else None)
    if (color := expected.get("color")) is not None:
        observed = actual.get("color")
        if not isinstance(observed, dict):
            return None
        hue, saturation, kelvin = (observed.get(name) for name in ("hue", "saturation", "kelvin"))
        if not (_component(hue, 0, 360) and _component(saturation, 0, 1) and _component(kelvin, 1500, 9000)):
            return None
        # Hue wraps at 360 degrees and has no visible effect at zero saturation.
        results.append(color["saturation"] == 0 or abs((hue - color["hue"] + 180) % 360 - 180) <= 1)
        results.append(abs(saturation - color["saturation"]) <= 0.01)
        results.append(abs(kelvin - color["kelvin"]) <= 50)
    return all(results) if None not in results else None


def _fresh_cloud_read(light: dict, since: datetime) -> bool:
    try:
        seen = datetime.fromisoformat(light["last_seen"])
        now = datetime.now(timezone.utc)
        return seen.tzinfo is not None and max(since, now - timedelta(seconds=10)) <= seen <= now + timedelta(seconds=5)
    except (KeyError, TypeError, ValueError):
        return False


def _uniform_light(light: dict) -> bool:
    return light.get("effect") == "OFF" and "zones" not in light and "chain" not in light


def _scene_retry_command(serial: str, state: dict) -> dict:
    command = {"selector": "id:" + serial, **state}
    if (color := state.get("color")) is not None:
        # Setting kelvin resets saturation. Send the saved saturation after kelvin.
        command["color"] = " ".join(f"{name}:{color[name]}" for name in _COLOR_KEYS)
    return command


def _lan_color(color: dict, brightness: float | None) -> HSBK:
    # Hue is cyclic and all other channels use the LIFX LAN wire ranges.
    return (int(color["hue"] * 65536 / 360 + 0.5) % 65536, _level(color["saturation"]),
            None if brightness is None else _level(brightness), color["kelvin"])


def _stored_scene_state(state: object) -> bool:
    if not isinstance(state, dict) or state.keys() - (_STATE_KEYS | {"zones", "chain"}):
        return False
    if ("selector" in state and (not isinstance(state["selector"], str) or len(state["selector"]) > 256)
            or "serial_number" in state and _serial(state["serial_number"]) is None):
        return False
    settings = {key: value for key, value in state.items() if key in _STATE_KEYS}
    if any(key in settings for key in ("power", "brightness", "color", "infrared")) and _scene_state(settings) is None:
        return False
    if "zones" in state:
        zones = state["zones"]
        if not isinstance(zones, list) or len(zones) > 255:
            return False
        for zone in zones:
            if (not isinstance(zone, dict) or set(zone) != {"start_index", "end_index", "state"}
                    or not all(type(zone[key]) is int and 0 <= zone[key] <= 254 for key in ("start_index", "end_index"))
                    or not isinstance(nested := zone["state"], dict)
                    or set(nested) != {"brightness", "color", "serial_number"}
                    or _serial(nested["serial_number"]) is None or _scene_state(nested) is None):
                return False
    if "chain" in state:
        chain = state["chain"]
        if not isinstance(chain, list) or len(chain) > 16:
            return False
        for tile in chain:
            if (not isinstance(tile, dict) or set(tile) != {"index", "width", "colors"}
                    or type(tile["index"]) is not int or not 0 <= tile["index"] <= 15
                    or type(tile["width"]) is not int or not 1 <= tile["width"] <= 64
                    or not isinstance(colors := tile["colors"], list) or not 1 <= len(colors) <= 64):
                return False
            for color in colors:
                if (not isinstance(color, dict) or set(color) != {"brightness", *_COLOR_KEYS}
                        or not _component(color["brightness"], 0, 1) or not _component(color["hue"], 0, 360)
                        or not _component(color["saturation"], 0, 1) or type(color["kelvin"]) is not int
                        or not 1500 <= color["kelvin"] <= 9000):
                    return False
    return True


@dataclass(frozen=True)
class _SceneTarget:
    power: int | None
    channels: HSBK
    infrared: int | None
    zones: tuple[tuple[int, int, HSBK], ...] = ()
    tiles: tuple[tuple[int, int, tuple[HSBK, ...]], ...] = ()


def _lan_scene_targets(states: object) -> dict[bytes, _SceneTarget] | None:
    if not isinstance(states, list) or not 1 <= len(states) <= _LAN_SCENE_MAX_LIGHTS:
        return None
    targets = {}
    for state in states:
        if (not _stored_scene_state(state) or (serial := _scene_serial(state)) is None or serial in targets
                or ("zones" in state and "chain" in state)):
            return None
        power = None if "power" not in state else (65535 if state["power"] == "on" else 0)
        brightness = state.get("brightness")
        color = state.get("color")
        infrared = None if "infrared" not in state else _level(state["infrared"])
        channels = _lan_color(color, brightness) if color is not None else (
            None, None, None if brightness is None else _level(brightness), None)
        zones, tiles = [], []
        if "zones" in state:
            next_zone = 0
            for zone in sorted(state["zones"], key=lambda item: item["start_index"]):
                start, end, value = zone["start_index"], zone["end_index"], zone["state"]
                if start != next_zone or end < start or _serial(value["serial_number"]) != serial:
                    return None
                zones.append((start, end, _lan_color(value["color"], value["brightness"])))
                next_zone = end + 1
            if not zones:
                return None
        if "chain" in state:
            for index, tile in enumerate(sorted(state["chain"], key=lambda item: item["index"])):
                if tile["index"] != index:
                    return None
                colors = tuple(_lan_color(color, color["brightness"]) for color in tile["colors"])
                tiles.append((index, tile["width"], colors))
            if not tiles:
                return None
        if power is None and infrared is None and not any(channel is not None for channel in channels) and not zones and not tiles:
            return None
        # Per-pixel scene colors supersede the representative device color.
        if zones or tiles:
            channels = (None, None, None, None)
        targets[serial] = _SceneTarget(power, channels, infrared, tuple(zones), tuple(tiles))
    return targets if sum(len(target.zones) + len(target.tiles) + 3 for target in targets.values()) <= _LAN_SCENE_MAX_PACKETS else None


def _scene_queries(target: _SceneTarget) -> list[tuple[Message, bytes]]:
    requests = [(Message.GET_COLOR, b"")]
    if target.infrared is not None:
        requests.append((Message.GET_INFRARED, b""))
    if target.zones:
        requests.extend(((Message.GET_COLOR_ZONES, b"\x00\xff"), (Message.GET_MULTIZONE_EFFECT, b"")))
    if target.tiles:
        requests.extend(((Message.GET_DEVICE_CHAIN, b""), (Message.GET_TILE_EFFECT, b"\x00\x00")))
        requests.extend((Message.GET_TILE, struct.pack("<BB3xB", index, 1, width)) for index, width, _ in target.tiles)
    return requests


def _matches_lan_color(expected: HSBK, reading: HSBK) -> bool:
    return all(value is None or value == actual or (index == 0 and expected[1] == 0)
               for index, (value, actual) in enumerate(zip(expected, reading)))


def _scene_topology(target: _SceneTarget, responses: dict) -> bool | None:
    if target.infrared is not None and not responses.get(Message.STATE_INFRARED):
        return None
    if target.zones:
        effect = responses.get(Message.STATE_MULTIZONE_EFFECT)
        records = responses.get(Message.STATE_ZONE, []) + responses.get(Message.STATE_MULTIZONE, [])
        if not effect or len(effect[0]) < 5 or not records:
            return None
        return effect[0][4] == 0 and all(record[0] == target.zones[-1][1] + 1 for record in records)
    if target.tiles:
        effect = responses.get(Message.STATE_TILE_EFFECT)
        chain = responses.get(Message.STATE_DEVICE_CHAIN)
        if not effect or len(effect[0]) < 6 or not chain or len(chain[0]) < 2 + 16 * _TILE_METADATA.size:
            return None
        if (effect[0][5] != 0 or chain[0][0] != 0
                or chain[0][1 + 16 * _TILE_METADATA.size] != len(target.tiles)):
            return False
        for index, width, colors in target.tiles:
            tile_width, tile_height, _, vendor, *_ = _TILE_METADATA.unpack_from(
                chain[0], 1 + index * _TILE_METADATA.size)
            if vendor != 1 or width != tile_width or not 1 <= tile_width * tile_height <= 64:
                return False
            if len(colors) not in (tile_width * tile_height, 64):
                return False
    return True


def _scene_lan_match(target: _SceneTarget, responses: dict) -> bool:
    if _scene_topology(target, responses) is not True or not responses.get(Message.STATE_COLOR):
        return False
    hue, saturation, brightness, kelvin, power, _ = _LIGHT_STATE.unpack_from(responses[Message.STATE_COLOR][0])
    if target.power is not None and bool(target.power) != bool(power):
        return False
    if not _matches_lan_color(target.channels, (hue, saturation, brightness, kelvin)):
        return False
    if target.infrared is not None and struct.unpack_from("<H", responses[Message.STATE_INFRARED][0])[0] != target.infrared:
        return False
    if target.zones:
        actual = {}
        for message, count in ((Message.STATE_ZONE, 1), (Message.STATE_MULTIZONE, 8)):
            for record in responses.get(message, []):
                zones_count, index = record[:2]
                for zone in range(index, min(index + count, zones_count)):
                    actual[zone] = _HSBK.unpack_from(record, 2 + (zone - index) * _HSBK.size)
        return all(zone in actual and _matches_lan_color(color, actual[zone])
                   for start, end, color in target.zones for zone in range(start, end + 1))
    if target.tiles:
        records = {record[0]: record for record in responses.get(Message.STATE_TILE, [])}
        chain = responses[Message.STATE_DEVICE_CHAIN][0]
        for index, width, colors in target.tiles:
            record = records.get(index)
            if record is None or record[2:5] != bytes((0, 0, width)):
                return False
            height = chain[1 + index * _TILE_METADATA.size + 17]
            for number, color in enumerate(colors[:width * height]):
                if not _matches_lan_color(color, _HSBK.unpack_from(record, 5 + number * _HSBK.size)):
                    return False
    return True


def _scene_commands(target: _SceneTarget) -> list[tuple[Message, bytes]]:
    commands = []
    if target.power == 0:
        commands.append((Message.SET_POWER, struct.pack("<HI", 0, _LAN_SCENE_DURATION_MS)))
    if any(channel is not None for channel in target.channels):
        commands.append((Message.SET_CHANNELS, _channels(*target.channels, duration_ms=_LAN_SCENE_DURATION_MS)))
    if target.infrared is not None:
        commands.append((Message.SET_INFRARED, struct.pack("<H", target.infrared)))
    for index, (start, end, color) in enumerate(target.zones):
        apply = int(index == len(target.zones) - 1)
        commands.append((Message.SET_COLOR_ZONES, struct.pack("<BB4HIB", start, end, *color, _LAN_SCENE_DURATION_MS, apply)))
    for index, width, colors in target.tiles:
        pixels = b"".join(_HSBK.pack(*color) for color in colors).ljust(64 * _HSBK.size, b"\0")
        commands.append((Message.SET_TILE, struct.pack("<BB3xBI", index, 1, width, _LAN_SCENE_DURATION_MS) + pixels))
    if target.power == 65535:
        commands.append((Message.SET_POWER, struct.pack("<HI", 65535, _LAN_SCENE_DURATION_MS)))
    return commands


def _encode(message: Message, source: int, serial: bytes | None, payload: bytes = b"", ack: bool = False) -> bytes:
    header = _HEADER.pack(
        _HEADER.size + len(payload), 0x3400 if serial is None else 0x1400,
        source, serial or b"", 2 if ack else 0, message & 0xff, message,
    )
    return header + payload


@dataclass(frozen=True)
class Packet:
    message: int
    sequence: int
    serial: bytes
    payload: bytes


def _decode(data: bytes, source: int) -> Packet | None:
    if len(data) < _HEADER.size:
        return None
    size, frame, received_source, target, _, sequence, message = _HEADER.unpack_from(data)
    serial = target[:6]
    if size != len(data) or frame & 0x0fff != 1024 or received_source != source or not any(serial):
        return None
    return Packet(message, sequence, serial, data[_HEADER.size:])


def _receive(sock: socket.socket, source: int, deadline: float) -> tuple[Packet, Endpoint] | None:
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            data, address = sock.recvfrom(2048)
        except socket.timeout:
            return None
        if (packet := _decode(data, source)) is not None:
            return packet, address
    return None


def _broadcasts(sock: socket.socket) -> set[Endpoint]:
    targets = {("255.255.255.255", _SERVICE_PORT)}
    if not sys.platform.startswith("linux"):
        return targets

    import fcntl

    # Read the broadcast address of each up IPv4 broadcast interface on Linux.
    for _, name in socket.if_nameindex():
        request = struct.pack("256s", name.encode()[:15])
        try:
            flags = struct.unpack_from("H", fcntl.ioctl(sock, 0x8913, request), 16)[0]
            if flags & 0x3 != 0x3:
                continue
            try:
                broadcast = fcntl.ioctl(sock, 0x891a, request)[20:24]
            except OSError:
                # Synology can deny SIOCGIFBRDADDR in host-network containers.
                address = fcntl.ioctl(sock, 0x8915, request)[20:24]
                netmask = fcntl.ioctl(sock, 0x891b, request)[20:24]
                broadcast = bytes(octet | (255 ^ mask) for octet, mask in zip(address, netmask))
            targets.add((socket.inet_ntoa(broadcast), _SERVICE_PORT))
        except OSError:
            continue
    return targets


def _label(data: bytes) -> str | None:
    return data.split(b"\0", 1)[0].decode("utf-8", errors="replace").strip() or None


def _level(value: float) -> int:
    return int(value * 65535 + 0.5)


def _channels(
    hue: int | None = None,
    saturation: int | None = None,
    brightness: int | None = None,
    kelvin: int | None = None,
    *, duration_ms: int = 120,
) -> bytes:
    channels = (hue, saturation, brightness, kelvin)
    # One non-transient sawtooth applies only the indicated HSBK channels.
    return _CHANNELS.pack(
        *(value or 0 for value in channels), duration_ms, 1.0, 0, 0,
        *(value is not None for value in channels),
    )


def _rgb_hsv(value: dict) -> tuple[float, float, float]:
    rgb = tuple(value.get(key) for key in ("red", "green", "blue"))
    if any(type(component) is not int or not 0 <= component <= 255 for component in rgb):
        raise LifxError("Color requires red, green and blue values between 0 and 255.")
    return colorsys.rgb_to_hsv(*(component / 255 for component in rgb))


def _rgb_channels(value: dict, *, duration_ms: int = 120) -> bytes:
    hue, saturation, intensity = _rgb_hsv(value)
    if intensity == 0:
        return _channels(brightness=_level(0.01), duration_ms=duration_ms)
    if saturation == 0:
        return _channels(saturation=0, duration_ms=duration_ms)
    return _channels(hue=int(hue * 65536 + 0.5) % 65536, saturation=_level(saturation), duration_ms=duration_ms)


@dataclass
class Device:
    endpoint: Endpoint
    state: tuple[int, int, int, int, int, bytes] | None = None
    product: Product | None = None
    group: str | None = None
    firmware: tuple[int, int] | None = None
    pending: set[Message] = field(default_factory=lambda: {
        Message.GET_COLOR, Message.GET_VERSION, Message.GET_GROUP, Message.GET_FIRMWARE,
    })

    def apply(self, packet: Packet) -> None:
        message, sequence, data = packet.message, packet.sequence, packet.payload
        if message == Message.STATE_COLOR and sequence == Message.GET_COLOR and len(data) >= _LIGHT_STATE.size:
            self.state = _LIGHT_STATE.unpack_from(data)
            self.pending.discard(Message.GET_COLOR)
        elif message == Message.STATE_VERSION and sequence == Message.GET_VERSION and len(data) >= 8:
            vendor, product = struct.unpack_from("<II", data)
            if vendor == 1:
                self.product = PRODUCTS.get(product)
            self.pending.discard(Message.GET_VERSION)
        elif message == Message.STATE_GROUP and sequence == Message.GET_GROUP and len(data) >= 48:
            self.group = _label(data[16:48])
            self.pending.discard(Message.GET_GROUP)
        elif message == Message.STATE_FIRMWARE and sequence == Message.GET_FIRMWARE and len(data) >= 20:
            minor, major = struct.unpack_from("<HH", data, 16)
            self.firmware = (major, minor)
            self.pending.discard(Message.GET_FIRMWARE)
        elif message == Message.STATE_UNHANDLED and len(data) >= 2 and struct.unpack_from("<H", data)[0] == sequence:
            self.pending.discard(sequence)

    def light(self, serial: bytes) -> dict | None:
        if self.state is None or (self.product and not self.product.light):
            return None
        hue, saturation, brightness, kelvin, power, label = self.state
        model = self.product.name if self.product else None
        color_capability = self.product.color if self.product else saturation > 0
        temperature = self.product.supported_temperature(self.firmware) if self.product else None
        color = None
        if color_capability and saturation:
            rgb = colorsys.hsv_to_rgb(hue / 65536, saturation / 65535, 1)
            color = {key: int(component * 255 + 0.5) for key, component in zip(("red", "green", "blue"), rgb)}
        return {
            "id": "lifx:" + serial.hex(),
            "name": _label(label) or model or f"LIFX {serial.hex()[-6:].upper()}",
            "brand": "lifx",
            "room": self.group,
            "model": model,
            "address": self.endpoint[0],
            "capabilities": {
                "power": True,
                "brightness": True,
                "color": color_capability,
                "temperature": list(temperature) if temperature is not None else None,
            },
            "isOn": power > 0,
            "brightness": int(brightness * 100 / 65535 + 0.5),
            "color": color,
            "kelvin": kelvin if saturation == 0 and kelvin else None,
            "isReachable": True,
        }


def _cloud_label(value: object) -> str | None:
    if isinstance(value, str) and value.isprintable():
        value = value.strip()
        if 1 <= len(value) <= 250:
            return value
    return None


def _cloud_light(light: object) -> dict | None:
    if not isinstance(light, dict) or (serial := _serial(light.get("id"))) is None:
        return None
    product = light.get("product")
    product = product if isinstance(product, dict) else {}
    capabilities = product.get("capabilities")
    capabilities = capabilities if isinstance(capabilities, dict) else {}
    if light.get("type") == "switch" or capabilities.get("has_relays") is True or "relays" in light:
        return None
    model = _cloud_label(product.get("name"))
    group = light.get("group")
    brightness = light.get("brightness")
    power = light.get("power")
    color_capability = capabilities.get("has_color") is True
    low, high = capabilities.get("min_kelvin"), capabilities.get("max_kelvin")
    temperature = None
    if (capabilities.get("has_variable_color_temp") is not False
            and type(low) is int and type(high) is int and 1500 <= low < high <= 9000):
        temperature = [low, high]
    color, kelvin = None, None
    if isinstance(channels := light.get("color"), dict):
        hue, saturation = channels.get("hue"), channels.get("saturation")
        if color_capability and _component(hue, 0, 360) and _component(saturation, 0, 1) and saturation:
            rgb = colorsys.hsv_to_rgb(hue / 360, saturation, 1)
            color = {key: int(component * 255 + 0.5) for key, component in zip(("red", "green", "blue"), rgb)}
        if _component(saturation, 0, 1) and saturation == 0 and type(white := channels.get("kelvin")) is int:
            kelvin = white if 1500 <= white <= 9000 else None
    identifier = serial.hex()
    return {
        "id": "lifx:" + identifier,
        "name": _cloud_label(light.get("label")) or model or f"LIFX {identifier[-6:].upper()}",
        "brand": "lifx",
        "room": _cloud_label(group.get("name")) if isinstance(group, dict) else None,
        "model": model,
        "capabilities": {"power": True, "brightness": True, "color": color_capability, "temperature": temperature},
        "isOn": power == "on" if power in ("on", "off") else None,
        "brightness": int(brightness * 100 + 0.5) if _component(brightness, 0, 1) else None,
        "color": color,
        "kelvin": kelvin,
        "isReachable": light.get("connected") is True,
    }


class LifxProvider:
    def __init__(self, token: str | None = None, *, scene_snapshots=None, cloud_only: bool = False):
        self._token = token.strip() if token else None
        self.cloud_only = cloud_only
        self._endpoints: dict[bytes, Endpoint] = {}
        self._scene_snapshots = scene_snapshots
        self._scene_entries: dict[str, dict] = {}
        self.discovery_warning: str | None = None
        self.scene_warning: str | None = None

    def use_scene_snapshots(self, store) -> None:
        self._scene_snapshots = store

    def configure_scenes(self, token: str | None) -> None:
        token = token.strip() if token else None
        if token != self._token:
            self._scene_entries = {}
            if self._scene_snapshots is not None:
                self._scene_snapshots.clear()
        self._token = token
        self.scene_warning = None

    def discover(self) -> list[dict]:
        self.discovery_warning = None
        if self.cloud_only:
            return self._cloud_lights() if self._token else []
        source = random.randrange(2, 2 ** 32)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
                devices = self._scan(sock, source)
                self._query_devices(sock, source, devices)
        except OSError as error:
            raise LifxError(f"LIFX local network error: {error.strerror or error}") from error

        lights = []
        for serial, device in devices.items():
            if (light := device.light(serial)) is not None:
                self._endpoints[serial] = device.endpoint
                lights.append(light)
        return lights

    def validate_cloud(self) -> int:
        return len(self._cloud_lights())

    def _cloud_lights(self) -> list[dict]:
        _, rows = self._cloud_request(f"{_LIGHTS_URL}/all", timeout=8)
        if not isinstance(rows, list):
            raise LifxError("LIFX returned an unexpected light list.")
        lights = {}
        for row in rows:
            if (light := _cloud_light(row)) is not None:
                lights.setdefault(light["id"], light)
        return list(lights.values())

    @staticmethod
    def _scan(sock: socket.socket, source: int) -> dict[bytes, Device]:
        targets = _broadcasts(sock)
        devices: dict[bytes, Device] = {}
        request = _encode(Message.GET_SERVICE, source, None)
        for _ in range(2):
            delivered = False
            last_error = None
            for address in targets:
                try:
                    sock.sendto(request, address)
                    delivered = True
                except OSError as error:
                    last_error = error
            if not delivered and last_error is not None:
                raise last_error

            deadline = time.monotonic() + 0.55
            while reply := _receive(sock, source, deadline):
                packet, sender = reply
                if packet.message != Message.STATE_SERVICE or packet.sequence != Message.GET_SERVICE or len(packet.payload) < 5:
                    continue
                service, port = struct.unpack_from("<BI", packet.payload)
                if service == 1 and 0 < port <= 65535:
                    devices.setdefault(packet.serial, Device((sender[0], port)))
        return devices

    @staticmethod
    def _query_devices(sock: socket.socket, source: int, devices: dict[bytes, Device]) -> None:
        for _ in range(2):
            if not any(device.pending for device in devices.values()):
                break
            for serial, device in devices.items():
                for message in device.pending:
                    try:
                        sock.sendto(_encode(message, source, serial), device.endpoint)
                    except OSError:
                        # A disconnected device does not prevent discovery of the others.
                        continue

            deadline = time.monotonic() + 0.5
            while any(device.pending for device in devices.values()):
                reply = _receive(sock, source, deadline)
                if reply is None:
                    break
                packet, sender = reply
                if (device := devices.get(packet.serial)) and device.endpoint[0] == sender[0]:
                    device.apply(packet)

    def send(self, light: dict, command: dict) -> None:
        light_id = light.get("id", "")
        name = light.get("name") or "The light"
        serial = _serial(light_id[5:]) if isinstance(light_id, str) and light_id.startswith("lifx:") else None
        if self.cloud_only:
            if serial is None:
                raise LifxError(f"Refresh the light list to find {name} in LIFX Cloud.")
            self._send_cloud(serial, light, command)
            return
        if serial is None or (endpoint := self._endpoints.get(serial)) is None:
            raise LifxError(f"Refresh the light list to find {name} on the local network.")
        message, payload = self._command(light, command)
        source = random.randrange(2, 2 ** 32)
        request = _encode(message, source, serial, payload, ack=True)

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for _ in range(2):
                    sock.sendto(request, endpoint)
                    deadline = time.monotonic() + 0.45
                    while reply := _receive(sock, source, deadline):
                        packet, sender = reply
                        if packet.serial != serial or packet.sequence != message or sender[0] != endpoint[0]:
                            continue
                        if packet.message == Message.STATE_UNHANDLED:
                            raise LifxError(f"{name} doesn’t support this control.")
                        if packet.message == Message.ACKNOWLEDGEMENT:
                            return
        except OSError as error:
            raise LifxError(f"LIFX local network error: {error.strerror or error}") from error
        raise LifxError(f"{name} didn’t respond. Check that it’s powered and on the local network.")

    def _send_cloud(self, serial: bytes, light: dict, command: dict) -> None:
        kind = command.get("type")
        value = command.get("value")
        name = light.get("name") or "the light"
        capabilities = light.get("capabilities") or {}
        duration = command.get("transitionSeconds")
        state = {"duration": 0.12 if duration is None else duration}
        if kind == "power" and capabilities.get("power") and type(value) is bool:
            state["power"] = "on" if value else "off"
        elif kind == "brightness" and capabilities.get("brightness") and type(value) is int:
            state["brightness"] = min(100, max(1, value)) / 100
        elif kind == "color" and capabilities.get("color") and isinstance(value, dict):
            hue, saturation, intensity = _rgb_hsv(value)
            if intensity == 0:
                state["brightness"] = 0.01
            elif saturation == 0:
                state["color"] = "saturation:0"
            else:
                state["color"] = f"hue:{hue * 360:g} saturation:{saturation:g}"
        elif kind == "temperature" and capabilities.get("temperature") and type(value) is int:
            low, high = capabilities["temperature"]
            state["color"] = f"kelvin:{min(high, max(low, value))}"
        else:
            raise LifxError(f"{name} doesn’t support this control or value.")

        _, data = self._cloud_request(f"{_LIGHTS_URL}/id:{serial.hex()}/state", json.dumps(state).encode(), timeout=8)
        results = data.get("results") if isinstance(data, dict) else None
        if (not isinstance(results, list) or len(results) != 1 or not isinstance(result := results[0], dict)
                or _serial(result.get("id")) != serial or result.get("status") != "ok"):
            raise LifxError(f"LIFX Cloud didn’t confirm the update for {name}.")

    @staticmethod
    def _command(light: dict, command: dict) -> tuple[Message, bytes]:
        kind = command.get("type")
        value = command.get("value")
        capabilities = light.get("capabilities") or {}
        duration = command.get("transitionSeconds")
        duration_ms = 120 if duration is None else duration * 1000
        message = Message.SET_CHANNELS
        if kind == "power" and capabilities.get("power") and type(value) is bool:
            message = Message.SET_POWER
            payload = struct.pack("<HI", 65535 if value else 0, duration_ms)
        elif kind == "brightness" and capabilities.get("brightness") and type(value) is int:
            payload = _channels(brightness=_level(min(100, max(1, value)) / 100), duration_ms=duration_ms)
        elif kind == "color" and capabilities.get("color") and isinstance(value, dict):
            payload = _rgb_channels(value, duration_ms=duration_ms)
        elif kind == "temperature" and capabilities.get("temperature") and type(value) is int:
            low, high = capabilities["temperature"]
            payload = _channels(saturation=0, kelvin=min(high, max(low, value)), duration_ms=duration_ms)
        else:
            raise LifxError(f"{light.get('name') or 'The light'} doesn’t support this control or value.")
        return message, payload

    def _saved_scenes(self) -> dict[str, dict]:
        if not self._scene_entries and self._scene_snapshots is not None:
            try:
                self._scene_entries = {entry["uuid"]: entry for entry in self._scene_snapshots.load()}
            except (OSError, ValueError, sqlite3.Error) as error:
                logger.warning("LIFX scene snapshots could not be read: %s", error)
        return self._scene_entries

    def scenes(self) -> list[dict]:
        self.scene_warning = None
        if not self._token:
            self.scene_warning = "Connect LIFX Cloud in Room Remote Client Settings to import account scenes."
            return self._scene_rows(self._saved_scenes())
        try:
            _, data = self._cloud_request(_SCENES_URL)
            if not isinstance(data, list):
                raise LifxError("LIFX returned an unexpected response.")
        except LifxError:
            cached = self._saved_scenes()
            if not cached:
                raise
            self.scene_warning = "LIFX Cloud is unavailable. Room Remote is showing the last saved scenes."
            return self._scene_rows(cached)

        entries = {}
        skipped = 0
        for entry in data:
            try:
                identifier = str(UUID(entry["uuid"]))
                name = entry["name"].strip()
            except (KeyError, TypeError, ValueError, AttributeError):
                skipped += 1
                continue
            if identifier in entries or len(name) > 256 or not name.isprintable():
                skipped += 1
                continue
            states = entry.get("states")
            member_ids = self._scene_device_ids(states)
            saved = {
                "uuid": identifier,
                "name": name or "Untitled scene",
                "states": states if isinstance(states, list) and len(states) <= _LAN_SCENE_MAX_LIGHTS
                and all(_stored_scene_state(state) for state in states) else None,
            }
            if member_ids is not None and len(member_ids) <= _LAN_SCENE_MAX_LIGHTS:
                saved["deviceIDs"] = member_ids
            if type(entry.get("updated_at")) is int and 0 <= entry["updated_at"] <= 2**53 - 1:
                saved["updated_at"] = entry["updated_at"]
            entries[identifier] = saved
        if skipped:
            self.scene_warning = f"LIFX returned {skipped} scene entries that couldn’t be read."
            entries = {**self._saved_scenes(), **entries}
        elif self._scene_snapshots is not None:
            try:
                self._scene_snapshots.replace(list(entries.values()))
                entries = {entry["uuid"]: entry for entry in self._scene_snapshots.load()}
            except (OSError, ValueError, sqlite3.Error) as error:
                logger.warning("LIFX scene snapshots could not be saved: %s", error)
                self.scene_warning = "LIFX Cloud scenes loaded, but could not be saved on the server."
        self._scene_entries = entries
        return self._scene_rows(entries)

    def _scene_rows(self, entries: dict[str, dict]) -> list[dict]:
        rows = []
        for identifier, entry in entries.items():
            members = entry.get("deviceIDs")
            if members is None:
                members = self._scene_device_ids(entry["states"])
            row = {
                "id": _SCENE_PREFIX + identifier, "name": entry["name"], "brand": "lifx", "kind": "account",
                "lightCount": len(members) if members is not None else None,
                "localAvailable": not self.cloud_only and _lan_scene_targets(entry["states"]) is not None,
                "cloudAvailable": bool(self._token),
            }
            if members is not None:
                row["deviceIDs"] = members
            rows.append(row)
        return rows

    @staticmethod
    def _scene_device_ids(states: object) -> list[str] | None:
        if not isinstance(states, list):
            return None
        serials = set()
        for state in states:
            if not isinstance(state, dict):
                return None
            serial = _serial(state.get("serial_number"))
            selector = state.get("selector")
            if serial is None and isinstance(selector, str) and selector.startswith("id:"):
                serial = _serial(selector[3:])
            if serial is None:
                return None
            serials.add(serial)
        return ["lifx:" + serial.hex() for serial in sorted(serials)]

    @staticmethod
    def _scene_uuid(scene_id: str) -> UUID:
        if not scene_id.startswith(_SCENE_PREFIX):
            raise LifxError("This LIFX scene is unavailable. Refresh scenes and try again.")
        try:
            return UUID(scene_id[len(_SCENE_PREFIX):])
        except ValueError as error:
            raise LifxError("This LIFX scene is unavailable. Refresh scenes and try again.") from error

    def _activate_scene(self, scene_uuid: UUID) -> list[dict] | None:
        status, data = self._cloud_request(f"{_SCENES_URL}/scene_id:{scene_uuid}/activate", b"{}")
        if status == 202:
            return None
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list) or any(not isinstance(result, dict) for result in results):
            raise LifxError("LIFX returned an unexpected response.")
        return results

    @staticmethod
    def _require_scene_acknowledgement(results: list[dict] | None) -> None:
        if results is None:
            return
        successes = sum(result.get("status") == "ok" for result in results)
        if not successes:
            raise LifxError("LIFX did not apply the scene to any lights.")
        if successes != len(results):
            raise LifxError(f"LIFX applied the scene to {successes} of {len(results)} lights.")

    def activate(self, scene_id: str, *, mode: str = "auto") -> None:
        scene_uuid = self._scene_uuid(scene_id)
        if not self._scene_run_locally(scene_uuid, mode, time.sleep):
            self._require_scene_acknowledgement(self._activate_scene(scene_uuid))

    def _scene_run_locally(self, scene_uuid: UUID, mode: str, wait) -> bool:
        if mode not in ("auto", "local", "cloud"):
            raise LifxError("Choose Automatic, Local or Cloud scene activation.")
        if mode == "cloud":
            return False
        if self.cloud_only:
            if mode == "local":
                raise LifxError("This server can run LIFX scenes through LIFX Cloud.")
            return False
        entry = self._saved_scenes().get(str(scene_uuid))
        targets = _lan_scene_targets(entry["states"]) if entry else None
        try:
            if targets is None:
                raise _LocalSceneUnavailable("This scene does not have a complete LIFX snapshot that can run locally.")
            self._activate_lan_scene(targets, wait)
        except _LocalSceneUnavailable:
            if mode == "local" or not self._token:
                raise
            return False
        return True

    def _activate_lan_scene(self, targets: dict[bytes, _SceneTarget], wait) -> None:
        pending = dict(targets)
        sent = False
        for _ in range(2):
            can_fall_back = not sent and len(pending) == len(targets)
            try:
                devices = self._local_scene_devices(pending)
                observations = self._read_lan_scene(pending, devices)
            except OSError as error:
                if can_fall_back:
                    raise _LocalSceneUnavailable("The LIFX local network could not be reached.") from error
                break
            eligible = {}
            for serial, target in pending.items():
                device = devices.get(serial)
                observation = observations.get(serial, {})
                compatible = _scene_topology(target, observation)
                if (device and device.product and not device.product.light) or compatible is False:
                    if can_fall_back:
                        raise _LocalSceneUnavailable("The saved LIFX scene doesn’t match the local light configuration.")
                    continue
                if device and compatible is True and observation.get(Message.STATE_COLOR):
                    eligible[serial] = target
            if not eligible and can_fall_back:
                raise _LocalSceneUnavailable("Room Remote couldn’t verify any lights in this LIFX scene on the local network.")
            # Verification and the writes both use fresh reads, never a cached success.
            for serial in list(eligible):
                if _scene_lan_match(eligible[serial], observations[serial]):
                    pending.pop(serial)
                    del eligible[serial]
            if not pending:
                return
            if not eligible:
                continue
            sent = True
            try:
                self._write_lan_scene(eligible, devices)
                wait(0.35)
                current = self._read_lan_scene(eligible, devices)
            except OSError:
                continue
            for serial, target in eligible.items():
                if _scene_lan_match(target, current.get(serial, {})):
                    pending.pop(serial)
            if not pending:
                return
        raise LifxError(f"LIFX verified {len(targets) - len(pending)} of {len(targets)} light states locally. "
                        "Some lights are offline, incompatible, or didn’t match the saved scene.")

    def _local_scene_devices(self, targets: dict[bytes, _SceneTarget]) -> dict[bytes, Device]:
        source = random.randrange(2, 2 ** 32)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
            devices = {serial: device for serial, device in self._scan(sock, source).items() if serial in targets}
            # Ask only the scene members for their capabilities. The current HSBK and power
            # are checked on a new source ID in the following targeted readback.
            for device in devices.values():
                device.pending = {Message.GET_VERSION}
            self._query_devices(sock, source, devices)
        self._endpoints.update({serial: device.endpoint for serial, device in devices.items()})
        return devices

    @staticmethod
    def _read_lan_scene(targets: dict[bytes, _SceneTarget], devices: dict[bytes, Device]) -> dict:
        if not devices:
            return {}
        queries = {serial: _scene_queries(target) for serial, target in targets.items() if serial in devices}
        responses = LifxProvider._read_lan_scene_packets(queries, devices)
        # Some lights answer the spatial queries but drop GetColor when they arrive together.
        # Give missing LightState replies their own batch after checking the returned topology.
        retry = {serial: [(Message.GET_COLOR, b"")] for serial, reply in responses.items()
                 if Message.STATE_COLOR not in reply
                 and (devices[serial].product is None or devices[serial].product.light)
                 and _scene_topology(targets[serial], reply) is True}
        if retry:
            for serial, reply in LifxProvider._read_lan_scene_packets(retry, devices).items():
                if Message.STATE_COLOR in reply:
                    responses[serial][Message.STATE_COLOR] = reply[Message.STATE_COLOR]
        return responses

    @staticmethod
    def _read_lan_scene_packets(queries: dict[bytes, list[tuple[Message, bytes]]], devices: dict[bytes, Device]) -> dict:
        source = random.randrange(2, 2 ** 32)
        responses = {serial: {} for serial in queries}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
            requests = {}
            for serial, messages in queries.items():
                requests[serial] = {message & 0xff for message, _ in messages}
                for message, payload in messages:
                    try:
                        sock.sendto(_encode(message, source, serial, payload), devices[serial].endpoint)
                    except OSError:
                        continue
            deadline = time.monotonic() + _LAN_SCENE_REPLY_WINDOW
            while reply := _receive(sock, source, deadline):
                packet, sender = reply
                if (packet.serial not in devices or sender != devices[packet.serial].endpoint
                        or packet.sequence not in requests.get(packet.serial, ())
                        or len(packet.payload) < _SCENE_REPLY_LENGTHS.get(packet.message, 2049)):
                    continue
                responses[packet.serial].setdefault(packet.message, []).append(packet.payload)
        return responses

    @staticmethod
    def _write_lan_scene(targets: dict[bytes, _SceneTarget], devices: dict[bytes, Device]) -> None:
        source = random.randrange(2, 2 ** 32)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for serial, target in targets.items():
                for message, payload in _scene_commands(target):
                    try:
                        sock.sendto(_encode(message, source, serial, payload), devices[serial].endpoint)
                    except OSError:
                        # A local write that fails to queue must not stop verification of other lights.
                        continue

    def _scheduled_states(self, scene_uuid: UUID) -> dict[str, dict | None] | None:
        try:
            _, scenes = self._cloud_request(_SCENES_URL, timeout=5)
        except LifxError:
            return None
        if not isinstance(scenes, list):
            return None
        entries = [scene for scene in scenes if isinstance(scene, dict)
                   and str(scene.get("uuid", "")).lower() == str(scene_uuid)]
        if len(entries) != 1 or not isinstance(states := entries[0].get("states"), list):
            return None
        expected = {}
        for state in states:
            if not isinstance(state, dict) or (serial := _scene_serial(state)) is None or serial.hex() in expected:
                return None
            expected[serial.hex()] = _scene_state(state)
        return expected or None

    def _scheduled_readings(self, scene_uuid: UUID, expected: dict) -> dict[str, dict]:
        try:
            _, lights = self._cloud_request(f"{_LIGHTS_URL}/scene_id:{scene_uuid}", timeout=8)
        except LifxError:
            return {}
        if not isinstance(lights, list):
            return {}
        readings = {}
        for light in lights:
            if not isinstance(light, dict) or (serial := _serial(light.get("id"))) is None:
                return {}
            identifier = serial.hex()
            # A conflicting membership response is unsafe to use for further writes.
            if identifier not in expected or identifier in readings:
                return {}
            readings[identifier] = light
        return readings

    @staticmethod
    def _scheduled_outcomes(expected: dict, readings: dict, since: datetime) -> tuple[set[str], set[str], set[str]]:
        matched, mismatched, offline = set(), set(), set()
        for serial, state in expected.items():
            light = readings.get(serial)
            if light is None:
                continue
            if light.get("connected") is False:
                offline.add(serial)
            # Never reapply a uniform color over a reported spatial scene or an active effect.
            if state is None or not _uniform_light(light):
                continue
            if light.get("connected") is True and _fresh_cloud_read(light, since):
                match = _matches_scene_state(state, light)
                if match is True:
                    matched.add(serial)
                elif match is False:
                    mismatched.add(serial)
        return matched, mismatched, offline

    def activate_scheduled(self, scene_id: str, wait=time.sleep, *, mode: str = "auto") -> str | None:
        """Activate once; verify and retry only proven absolute per-light misses."""
        scene_uuid = self._scene_uuid(scene_id)
        if self._scene_run_locally(scene_uuid, mode, wait):
            return None
        expected = self._scheduled_states(scene_uuid)
        since = datetime.now(timezone.utc).replace(microsecond=0)
        activation_timeout = False
        try:
            results = self._activate_scene(scene_uuid)
        except _SceneDeliveryUnknown:
            if not expected:
                raise
            activation_timeout = True
            results = None
        if not expected:
            self._require_scene_acknowledgement(results)
            return "LIFX accepted the scene. The saved light states couldn’t be verified."

        failures = {}
        failures_without_id = 0
        for result in results or ():
            status = result.get("status")
            if status == "ok":
                continue
            serial = _serial(result.get("id"))
            if serial is not None and serial.hex() in expected:
                failures[serial.hex()] = status if isinstance(status, str) else None
            else:
                failures_without_id += 1
        wait(1.5)
        readings = self._scheduled_readings(scene_uuid, expected)
        matched, mismatched, offline = self._scheduled_outcomes(expected, readings, since)
        retry_ids = mismatched | {
            serial for serial in offline
            if failures.get(serial) in _RETRYABLE_RESULT and expected[serial] is not None
            and _uniform_light(readings[serial])
        }
        if retry_ids and len(retry_ids) <= 50:
            commands = [_scene_retry_command(serial, expected[serial]) for serial in sorted(retry_ids)]
            retry_started = datetime.now(timezone.utc).replace(microsecond=0)
            _, retry_data = self._cloud_request(
                f"{_LIGHTS_URL}/states", json.dumps({"states": commands}).encode(), timeout=15)
            retry_results = retry_data.get("results") if isinstance(retry_data, dict) else None
            if isinstance(retry_results, list):
                for result in retry_results:
                    if not isinstance(result, dict):
                        continue
                    serial = _serial(result.get("id"))
                    if serial is None or serial.hex() not in retry_ids:
                        continue
                    if result.get("status") == "ok":
                        failures.pop(serial.hex(), None)
                    else:
                        failures[serial.hex()] = result.get("status")
            wait(1.5)
            latest = self._scheduled_readings(scene_uuid, expected)
            checked, differed, disconnected = self._scheduled_outcomes(expected, latest, retry_started)
            matched.update(checked & retry_ids)
            mismatched = differed & retry_ids
            offline = (offline - retry_ids) | (disconnected & retry_ids)

        failed = (set(failures) | mismatched | offline) - matched
        missing = len(expected) - len(matched)
        if missing and (failed or failures_without_id or results == []):
            raise LifxError(f"LIFX matched {len(matched)} of {len(expected)} light states. "
                            "Some lights are offline, did not respond, or didn’t match the scene.")
        if missing:
            if activation_timeout:
                return f"LIFX timed out. Room Remote verified {len(matched)} of {len(expected)} light states."
            return f"LIFX matched {len(matched)} of {len(expected)} light states. The remaining lights couldn’t be verified."
        return None

    def _cloud_request(self, url: str, body: bytes | None = None, *, timeout: int | None = None) -> tuple[int, object]:
        token = self._token
        if not token or not all(33 <= ord(character) <= 126 for character in token):
            raise LifxError("Provide a valid LIFX access token in the Room Remote Server configuration.")
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=body, headers=headers, method="PUT" if body is not None else "GET")
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with urlopen(request, timeout=timeout if timeout is not None else (45 if body is not None else 20)) as response:
                status = response.status
                data = None if status == 202 else json.load(response)
        except HTTPError as error:
            code = error.code
            error.close()
            message = {
                401: "LIFX rejected the access token. Check the token in the Room Remote Server configuration.",
                403: "LIFX rejected the access token. Check the token in the Room Remote Server configuration.",
                404: ("This LIFX light is unavailable. Refresh lights and try again."
                      if self.cloud_only and url.startswith(_LIGHTS_URL)
                      else "This LIFX scene is unavailable. Refresh scenes and try again."),
                429: "LIFX is limiting requests. Wait a minute and try again.",
            }.get(code, f"LIFX Cloud returned HTTP {code}. Try again later.")
            raise LifxError(message) from error
        except (URLError, OSError) as error:
            reason = error.reason if isinstance(error, URLError) else error
            if body is not None and isinstance(reason, TimeoutError):
                if url.endswith("/activate"):
                    raise _SceneDeliveryUnknown(
                        "LIFX Cloud didn’t confirm the scene before timing out. Some lights may have changed.") from error
                raise LifxError("LIFX Cloud didn’t confirm the light update before timing out. Some lights may have changed.") from error
            raise LifxError("Couldn’t connect to LIFX Cloud. Check the server’s internet connection.") from error
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise LifxError("LIFX returned an unexpected response.") from error
        return status, data
