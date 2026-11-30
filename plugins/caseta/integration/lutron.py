"""Local Lutron Caséta pairing and controls over LEAP."""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from datetime import timedelta
import errno
from functools import partial
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import re
import ssl
import stat
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Any

from .device_settings import choices, number, reading
from .pico import GESTURES, PicoGestures


_PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_PAIR_TIMEOUT = 30
_READ_TIMEOUT = 9
_PAIR_LOCK = Lock()
_DISCOVERY_LOCK = Lock()
_DISCOVERY_TYPE = "_lutron._tcp.local."
_DISCOVERY_BROWSE_SECONDS = 2.7
_DISCOVERY_RESOLVE_MS = 1000
_DISCOVERY_LIMIT = 16
_DISCOVERY_HOST = re.compile(r"lutron-([a-z0-9]{4,32})[.]local[.]?", re.ASCII)
_DISCOVERY_SYSTEM = re.compile(rb"smartbridge[a-z0-9 _-]{0,16}")
_PEM_FILES = {"key": "client.key", "cert": "client.crt", "ca": "bridge.crt"}
_DOMAINS = {"light": "light", "switch": "switch", "cover": "shade", "fan": "fan", "sensor": "remote"}
_FAN_STATES = {"Off": "Off", "Low": "Low", "Medium": "Medium", "MediumHigh": "Medium high", "High": "High"}
_PICO_MODELS = {"Pico1Button", "Pico2Button", "Pico2ButtonRaiseLower", "Pico3Button", "Pico3ButtonRaiseLower",
                "Pico4Button", "Pico4ButtonScene", "Pico4ButtonZone", "Pico4Button2Group", "PaddleSwitchPico"}
_PICO_DIRECTIONAL = {"Pico2Button", "Pico2ButtonRaiseLower", "Pico3Button", "Pico3ButtonRaiseLower",
                     "Pico4ButtonZone", "PaddleSwitchPico"}


class LutronError(RuntimeError):
    """An error safe to show in Room Remote Client."""


def discover_bridges() -> list[dict[str, str]]:
    """Browse local advertisements for Caséta, without connecting or pairing."""
    if not _DISCOVERY_LOCK.acquire(blocking=False):
        raise LutronError("Room Remote is already looking for Caséta Smart Hubs. Try again after it finishes.")
    try:
        return asyncio.run(asyncio.wait_for(_browse_bridges(), timeout=4))
    except ImportError:
        raise LutronError("This server does not include Caséta discovery. Enter the Smart Hub’s address manually.") from None
    except (OSError, RuntimeError, ValueError):
        raise LutronError("Caséta discovery could not run. Check the server’s local network or enter the Smart Hub’s address.") from None
    finally:
        _DISCOVERY_LOCK.release()


async def _browse_bridges() -> list[dict[str, str]]:
    from zeroconf import DNSQuestionType, InterfaceChoice, IPVersion, ServiceStateChange
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

    names = {}

    def changed(zeroconf, service_type, name, state_change):
        if (service_type != _DISCOVERY_TYPE or len(name) > 255
                or not name.lower().endswith("." + _DISCOVERY_TYPE)):
            return
        key = name.casefold()
        if state_change == ServiceStateChange.Removed:
            names.pop(key, None)
        elif key not in names and len(names) < _DISCOVERY_LIMIT:
            names[key] = name

    async with AsyncZeroconf(interfaces=InterfaceChoice.All, ip_version=IPVersion.V4Only) as mdns:
        await mdns.zeroconf.async_wait_for_start()
        # A co-located responder such as Synology's Avahi can consume unicast replies to UDP 5353.
        browser = AsyncServiceBrowser(
            mdns.zeroconf, _DISCOVERY_TYPE, handlers=[changed], question_type=DNSQuestionType.QM,
        )
        try:
            await asyncio.sleep(_DISCOVERY_BROWSE_SECONDS)
        finally:
            await browser.async_cancel()
        # Resolve in parallel against one deadline. This never opens a TCP connection.
        records = await asyncio.gather(*(mdns.async_get_service_info(
            _DISCOVERY_TYPE, name, timeout=_DISCOVERY_RESOLVE_MS, question_type=DNSQuestionType.QM,
        ) for name in names.values()))
    candidates = {}
    for info in records:
        if info is not None:
            for bridge in _bridge_candidates(info.server, info.properties, info.parsed_addresses(IPVersion.V4Only)):
                candidates.setdefault(bridge["address"], bridge)
    return sorted(candidates.values(), key=lambda bridge: (bridge["name"], IPv4Address(bridge["address"])))[:_DISCOVERY_LIMIT]


def _bridge_candidates(hostname, properties, addresses):
    hub = _DISCOVERY_HOST.fullmatch(hostname.lower()) if isinstance(hostname, str) else None
    if hub is None:
        return
    system_type = next((value for key, value in properties.items() if isinstance(key, bytes)
                        and key.lower() == b"systype" and isinstance(value, bytes)), b"")
    if not _DISCOVERY_SYSTEM.fullmatch(system_type.strip().lower()):
        return
    name = f"Caséta Smart Hub · {hub.group(1)[-6:].upper()}"
    for raw_address in addresses[:_DISCOVERY_LIMIT]:
        try:
            address = _private_address(raw_address)
        except LutronError:
            continue
        yield {"address": address, "name": name}


class LutronProvider:
    def __init__(self, bridge_ip: str | None, data: Path) -> None:
        self._address = _private_address(bridge_ip) if bridge_ip is not None else None
        self._directory = Path(data) / "caseta"

    def discover(self) -> list[dict[str, Any]]:
        if self._address is None:
            return []
        return self._inventory()

    def watch_button_events(self, stopped, callback):
        if self._address is None or stopped():
            return
        gestures = None
        disconnected = False

        def reset():
            nonlocal disconnected
            disconnected = True
            if gestures is not None:
                gestures.clear()

        async def listen(bridge):
            nonlocal gestures
            loop = asyncio.get_running_loop()

            def active():
                return not stopped() and not disconnected and bridge.is_connected()

            def emit(*event):
                if active():
                    callback(*event)

            def receive(device_id, button_id, event):
                if active():
                    gestures.receive(device_id, button_id, event)

            gestures = PicoGestures(loop, emit)
            try:
                button_maps = _pico_buttons(bridge)
                for row, raw_device in _device_rows(bridge, self._address, button_maps):
                    if row["kind"] == "remote":
                        for raw_button, button in button_maps.get(raw_device, ()):
                            bridge.add_button_subscriber(raw_button, partial(receive, row["id"], button["id"]))
                # Refresh the set of subscribed buttons if a remote is paired in Lutron's app.
                end = loop.time() + 300
                while button_maps and active() and loop.time() < end:
                    await asyncio.sleep(0.2)
            finally:
                gestures.clear()

        self._bridge_request(listen, on_disconnect=reset)

    def validate_local(self, *, allow_pair: bool = False) -> int:
        if self._address is None:
            raise LutronError("Enter the Caséta Smart Hub’s private IPv4 address.")
        if allow_pair and not self._has_pairing_files():
            if not _PAIR_LOCK.acquire(blocking=False):
                raise LutronError("Room Remote is already pairing a Caséta Smart Hub. Try again after it finishes.")
            try:
                if not self._has_pairing_files():
                    self._pair()
            finally:
                _PAIR_LOCK.release()
        return len(self._inventory())

    def forget_pairing(self) -> None:
        """Remove the local certificates for this hub."""
        if self._address is None:
            return
        if not _PAIR_LOCK.acquire(blocking=False):
            raise LutronError("Room Remote is pairing a Caséta Smart Hub. Try removing it after pairing finishes.")
        try:
            pairing = self._pairing_path()
            _require_private_path(self._directory, stat.S_ISDIR)
            _require_private_path(pairing, stat.S_ISDIR)
            for filename in _PEM_FILES.values():
                (pairing / filename).unlink(missing_ok=True)
            try:
                pairing.rmdir()
            except OSError as error:
                if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise
        except FileNotFoundError:
            return
        except OSError:
            raise LutronError("Room Remote could not remove the local Caséta pairing from its server data.") from None
        finally:
            _PAIR_LOCK.release()

    def send(self, device: dict[str, Any], command: dict[str, Any]) -> None:
        async def apply(bridge, device_id):
            kind = command["type"]
            value = command["value"]
            duration = command.get("transitionSeconds")
            if duration is not None and device["kind"] == "light":
                fade = timedelta(seconds=duration)
                if kind == "brightness":
                    await bridge.set_value(device_id, value, fade_time=fade)
                elif kind == "power" and value:
                    await bridge.turn_on(device_id, fade_time=fade)
                elif kind == "power":
                    await bridge.turn_off(device_id, fade_time=fade)
                else:
                    raise LutronError("This Caséta light does not provide that fade control.")
            elif kind == "power" and device["kind"] == "fan":
                await bridge.set_fan(device_id, "Medium" if value else "Off")
            elif kind == "power" and value:
                await bridge.turn_on(device_id)
            elif kind == "power":
                await bridge.turn_off(device_id)
            elif kind == "brightness":
                await bridge.set_value(device_id, value)
            else:
                raise LutronError("This Caséta device does not provide that control.")

        self._with_device(device, apply)

    def set_setting(self, device, setting, value):
        async def apply(bridge, device_id):
            if setting == "fanSpeed":
                await bridge.set_fan(device_id, value)
            elif setting == "position":
                await bridge.set_value(device_id, int(value))
            elif setting == "tilt":
                await bridge.set_tilt(device_id, int(value))
            elif setting == "raise":
                await bridge.raise_cover(device_id)
            elif setting == "lower":
                await bridge.lower_cover(device_id)
            elif setting == "stop":
                await bridge.stop_cover(device_id)
            else:
                raise LutronError("This Caséta device does not provide that control.")

        self._with_device(device, apply)

    def _with_device(self, device, apply):
        async def control(bridge):
            targets = {row["id"]: raw_id for row, raw_id in _device_rows(bridge, self._address)}
            raw_id = targets.get(device["id"])
            if not raw_id:
                raise LutronError("This device is no longer available from the Caséta Smart Hub.")
            await asyncio.wait_for(apply(bridge, raw_id), _READ_TIMEOUT)

        self._bridge_request(control)

    def _pairing_path(self) -> Path:
        return self._directory / self._address

    def _has_pairing_files(self) -> bool:
        pairing = self._pairing_path()
        try:
            _require_private_path(self._directory, stat.S_ISDIR)
            _require_private_path(pairing, stat.S_ISDIR)
        except FileNotFoundError:
            return False
        except OSError:
            raise LutronError("Room Remote could not read its private Caséta pairing directory.") from None
        return any(os.path.lexists(pairing / filename) for filename in _PEM_FILES.values())

    def _pair(self) -> None:
        async_pair, _ = _sdk()
        ready = False

        def ready_for_button() -> None:
            nonlocal ready
            ready = True

        try:
            self._directory.mkdir(mode=0o700, exist_ok=True)
            _require_private_path(self._directory, stat.S_ISDIR)
        except OSError:
            raise LutronError("Room Remote could not prepare private storage for the Caséta pairing.") from None

        try:
            pairing = asyncio.run(asyncio.wait_for(async_pair(self._address, ready_for_button), _PAIR_TIMEOUT))
        except (asyncio.TimeoutError, TimeoutError):
            message = (
                "Caséta pairing timed out. Select Connect again, wait a moment, then press the button on the back of the hub."
                if ready else
                "The Caséta Smart Hub did not respond. Check its address and Room Remote Server’s access to TCP 8083."
            )
            raise LutronError(message) from None
        except ssl.SSLError:
            raise LutronError("Room Remote could not verify the Caséta Smart Hub’s pairing certificate.") from None
        except OSError:
            raise LutronError("Room Remote could not reach the Caséta Smart Hub. Check its local IP and TCP 8081 and 8083.") from None
        except Exception:
            raise LutronError("The Caséta Smart Hub returned an invalid pairing response.") from None

        try:
            with TemporaryDirectory(prefix=".pairing-", dir=self._directory) as staged:
                staging = Path(staged)
                for field, filename in _PEM_FILES.items():
                    with (staging / filename).open("x", encoding="ascii") as out:
                        os.fchmod(out.fileno(), 0o600)
                        out.write(pairing[field])
                        out.flush()
                        os.fsync(out.fileno())
                self._save_pairing(staging)
        except (KeyError, TypeError, ValueError):
            raise LutronError("The Caséta Smart Hub returned an incomplete pairing certificate.") from None
        except OSError:
            raise LutronError("Room Remote could not save the private Caséta pairing.") from None

    def _save_pairing(self, staging: Path) -> None:
        pairing = self._pairing_path()
        if not pairing.exists():
            staging.rename(pairing)
            return
        # A previous disconnect may have left unrelated files in the directory.
        _require_private_path(pairing, stat.S_ISDIR)
        with ExitStack() as rollback:
            for filename in _PEM_FILES.values():
                destination = pairing / filename
                os.link(staging / filename, destination)
                rollback.callback(destination.unlink, missing_ok=True)
            rollback.pop_all()

    def _inventory(self) -> list[dict[str, Any]]:
        async def read(bridge):
            return _devices(bridge, self._address)

        return self._bridge_request(read)

    def _bridge_request(self, operation, *, on_disconnect=None):
        try:
            pairing = self._pairing_path()
            _require_private_path(self._directory, stat.S_ISDIR)
            _require_private_path(pairing, stat.S_ISDIR)
            files = [pairing / filename for filename in _PEM_FILES.values()]
            for path in files:
                _require_private_path(path, stat.S_ISREG)
        except FileNotFoundError:
            raise LutronError("Pair with the Caséta Smart Hub in Vendor Accounts first.") from None
        except OSError:
            raise LutronError("Room Remote could not read a private Caséta pairing from its server data.") from None

        _, smartbridge = _sdk()

        async def run():
            options = {"on_disconnect_callback": on_disconnect} if on_disconnect is not None else {}
            bridge = smartbridge.create_tls(self._address, *(str(path) for path in files), **options)
            try:
                await asyncio.wait_for(bridge.connect(), _READ_TIMEOUT)
                return await operation(bridge)
            finally:
                await bridge.close()

        try:
            return asyncio.run(run())
        except LutronError:
            raise
        except (asyncio.TimeoutError, TimeoutError, OSError):
            raise LutronError(
                "Room Remote could not reach the Caséta Smart Hub. Check its address, TCP 8081 and the saved pairing."
            ) from None
        except Exception:
            # SDK exceptions can include raw bridge responses. Keep them out of account errors and server logs.
            raise LutronError("The Caséta Smart Hub could not complete the request.") from None


def _sdk():
    try:
        from pylutron_caseta.pairing import async_pair
        from pylutron_caseta.smartbridge import Smartbridge
        return async_pair, Smartbridge
    except ImportError:
        raise LutronError("This Room Remote Server build does not include the Caséta connection library.") from None


def _private_address(value: str) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError
        address = IPv4Address(value.strip())
        if any(address in network for network in _PRIVATE_NETWORKS):
            return str(address)
    except (TypeError, ValueError):
        pass
    raise LutronError("Enter the Caséta Smart Hub’s private IPv4 address.")


def _require_private_path(path: Path, file_type) -> None:
    details = path.lstat()
    if not file_type(details.st_mode) or details.st_uid != os.geteuid() or details.st_mode & 0o077:
        raise PermissionError("Caséta pairing paths must be private and owned by Room Remote.")


def _devices(bridge, address: str) -> list[dict[str, Any]]:
    return sorted((row for row, _ in _device_rows(bridge, address)),
                  key=lambda item: (item["name"].casefold(), item["id"]))


def _device_rows(bridge, address, pico_buttons=None):
    if pico_buttons is None:
        pico_buttons = _pico_buttons(bridge)
    seen = set()
    for domain, kind in _DOMAINS.items():
        for source in bridge.get_devices_by_domain(domain):
            # Keypad LED indicators are not separate devices.
            if source.get("type") == "KeypadLED":
                continue
            device_id = _numeric_id(source.get("device_id"))
            serial = _numeric_id(source.get("serial"))
            if not device_id:
                continue
            identifier = f"caseta:{serial}" if serial else f"caseta:{address}:{device_id}"
            if identifier in seen:
                identifier = f"caseta:{address}:{device_id}"
            seen.add(identifier)
            area = bridge.areas.get(source.get("area"), {})
            name = _text(source.get("device_name")) or _text(source.get("name")) or f"Caséta device {device_id}"
            state, unit, is_on = _state(kind, source)
            level = source.get("current_state")
            level = level if type(level) is int and 0 <= level <= 100 else None
            settings = []
            if kind == "fan":
                settings.append(choices("fanSpeed", "Fan speed", list(_FAN_STATES), source.get("fan_speed")))
            elif kind == "shade":
                settings.extend({"id": action, "label": title, "kind": "action"}
                                for action, title in (("raise", "Open"), ("stop", "Stop"), ("lower", "Close")))
                if level is not None:
                    settings.append(number("position", "Open percentage", 0, 100, level, unit="%"))
                tilt = source.get("tilt")
                if type(tilt) is int and 0 <= tilt <= 100:
                    settings.append(number("tilt", "Tilt", 0, 100, tilt, unit="%"))
            row = {
                "id": identifier,
                "name": name,
                "kind": kind,
                "brand": "caseta",
                "room": _text(area.get("name")),
                "model": _text(source.get("model")),
                "isOn": is_on,
                "isReachable": True,
                "state": state,
                "unit": unit,
                "brightness": level if kind == "light" else None,
                "capabilities": {"power": kind in {"light", "switch", "fan"}, "brightness": kind == "light",
                                 "color": False, "temperature": None},
                "settings": settings,
                "readings": [item for item in [reading("state", "State", state, unit)] if item],
            }
            if kind == "remote" and device_id in pico_buttons:
                row["buttons"] = [button for _, button in pico_buttons[device_id]]
            yield row, device_id


def _pico_buttons(bridge):
    get_buttons = getattr(bridge, "get_buttons", None)
    if not callable(get_buttons):
        return {}
    pending = {}
    for raw_id, button in get_buttons().items():
        if not isinstance(button, dict):
            continue
        model = button.get("type")
        if not isinstance(model, str) or model not in _PICO_MODELS:
            continue
        raw_button = _numeric_id(raw_id)
        parent = _numeric_id(button.get("parent_device"))
        number = button.get("button_number")
        if raw_button is not None and parent is not None and type(number) is int and 0 <= number <= 255:
            pending.setdefault(parent, []).append((number, raw_button, button))

    result = {}
    for parent, buttons in pending.items():
        numbers = [number for number, _, _ in buttons]
        result[parent] = []
        for number, raw, button in sorted(buttons, key=lambda item: (item[0], int(item[1]))):
            identifier = f"button:{number}" if numbers.count(number) == 1 else f"button:{number}:{raw}"
            result[parent].append((raw, {"id": identifier, "name": _pico_label(button, number),
                                         "number": number, "gestures": list(GESTURES)}))
    return result


def _pico_label(button, number):
    name = _text(button.get("button_name"))
    if name and (len(name) > 100 or not name.isprintable()):
        name = None
    if name and not re.fullmatch(r"Button [0-9]+", name, re.I):
        return name
    if button.get("type") in _PICO_DIRECTIONAL:
        model = _text(button.get("model")) or ""
        is_shade = re.search(r"-S[0-9]{2}$", model, re.I) is not None
        label = {0: "Open" if is_shade else "On", 1: "Favorite", 2: "Close" if is_shade else "Off",
                 3: "Raise", 4: "Lower"}.get(number)
        if label:
            return label
    return name or f"Button {number + 1}"


def _numeric_id(value: Any) -> str | None:
    if type(value) is int and 0 < value < 2**64:
        return str(value)
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        return _numeric_id(int(value, 10))
    return None


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _state(kind: str, device: dict[str, Any]) -> tuple[str | None, str | None, bool | None]:
    if kind == "fan":
        fan_speed = device.get("fan_speed")
        if isinstance(fan_speed, str) and fan_speed in _FAN_STATES:
            return _FAN_STATES[fan_speed], None, fan_speed != "Off"
    level = device.get("current_state")
    if type(level) is not int or not 0 <= level <= 100:
        return None, None, None
    if kind == "light":
        return ("Off", None, False) if level == 0 else (str(level), "%", True)
    if kind == "shade":
        return str(level), "%", None
    if kind == "switch":
        return ("On", None, True) if level > 0 else ("Off", None, False)
    return None, None, None
