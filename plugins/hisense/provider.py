"""Discover and pair Hisense Google TV and Android TV devices on the home network."""

import asyncio
from base64 import b64decode, b64encode
from concurrent.futures import TimeoutError as FutureTimeout
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path
import re
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic

from androidtvremote2 import AndroidTVRemote, CannotConnect, ConnectionClosed, InvalidAuth
from zeroconf import ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from ogar.device_settings import number, reading
from ogar.provider_plugins import PluginConfigurationError, ProviderPlugin


SERVICE = "_androidtvremote2._tcp.local."
CAST_SERVICE = "_googlecast._tcp.local."
REMOTE_PORT = 6466
PAIR_PORT = 6467
# Google's supported device catalog identifies this Cast model as Hisense.
CAST_MODELS = {"smartlaser 4k"}
PAIRING_LIFETIME = 120
LOCAL_NETWORKS = tuple(ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10",
))
CONNECTION_ERRORS = (CannotConnect, ConnectionClosed, InvalidAuth, OSError, TimeoutError)
KEYS = {
    "home": ("Home", "HOME"),
    "back": ("Back", "BACK"),
    "up": ("Up", "DPAD_UP"),
    "left": ("Left", "DPAD_LEFT"),
    "select": ("OK", "DPAD_CENTER"),
    "right": ("Right", "DPAD_RIGHT"),
    "down": ("Down", "DPAD_DOWN"),
    "playPause": ("Play / Pause", "MEDIA_PLAY_PAUSE"),
    "volumeDown": ("Volume Down", "VOLUME_DOWN"),
    "volumeUp": ("Volume Up", "VOLUME_UP"),
}
STORAGE = ("address", "discovery_id", "name", "model", "fingerprint", "certificate", "private_key")


def _display(value, fallback=""):
    value = "".join(char for char in value if char.isprintable()).strip()[:120] if isinstance(value, str) else ""
    return value or fallback


def _local_address(value):
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in LOCAL_NETWORKS)


def _hisense_name(value):
    return re.search(r"\bhisense\b", value, re.IGNORECASE) is not None


def _is_hisense(info):
    manufacturer = _display(info.get("manufacturer")).casefold()
    model = _display(info.get("model")).casefold()
    return _hisense_name(manufacturer) or (
        manufacturer == "hvcl" and model in CAST_MODELS | {"hengshan"}
    )


async def _remote_ports_available(address):
    async def connect(port):
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=0.8)
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, TimeoutError):
            return False

    return all(await asyncio.gather(connect(REMOTE_PORT), connect(PAIR_PORT)))


async def _discover_tvs():
    names = {SERVICE: set(), CAST_SERVICE: set()}

    def found(zeroconf, service_type, name, state_change):
        instances = names[service_type]
        if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated) and len(instances) < 32:
            instances.add(name)
        elif state_change is ServiceStateChange.Removed:
            instances.discard(name)

    async def resolve(zeroconf, service, service_name):
        info = AsyncServiceInfo(service, service_name)
        if not await info.async_request(zeroconf, 1200):
            return None
        addresses = sorted({value for value in info.parsed_scoped_addresses() if _local_address(value)},
                           key=lambda value: (":" in value, value))
        if not addresses:
            return None
        fallback_identity = service_name.casefold().encode("utf-8")
        if service == SERVICE:
            if info.port != REMOTE_PORT:
                return None
            name = _display(service_name[:-len(SERVICE) - 1], "Hisense TV")
            bluetooth = info.properties.get(b"bt") or b""
            identity = (bluetooth.lower() if re.fullmatch(rb"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", bluetooth)
                        else fallback_identity)
        else:
            model = _display((info.properties.get(b"md") or b"").decode("utf-8", "replace"))
            if model.casefold() not in CAST_MODELS and not _hisense_name(model):
                return None
            name = _display((info.properties.get(b"fn") or b"").decode("utf-8", "replace"), model)
            identity = b"cast:" + (info.properties.get(b"id") or fallback_identity)
        return sha256(identity).hexdigest()[:32], name, addresses

    async with AsyncZeroconf() as dns:
        browser = AsyncServiceBrowser(dns.zeroconf, list(names), handlers=[found])
        try:
            await asyncio.sleep(2)
            remote_records, cast_records = await asyncio.gather(*(
                asyncio.gather(*(resolve(dns.zeroconf, service, name) for name in sorted(instances)))
                for service, instances in names.items()
            ))
        finally:
            await browser.async_cancel()

    cast_records = [record for record in cast_records if record is not None]
    cast_addresses = {address for _, _, addresses in cast_records for address in addresses}
    remote_addresses = set()
    devices = {}
    for identifier, name, addresses in (record for record in remote_records if record is not None):
        if _hisense_name(name) or not cast_addresses.isdisjoint(addresses):
            devices[identifier] = {"id": identifier, "name": name, "address": addresses[0]}
            remote_addresses.update(addresses)

    async def cast_fallback(identifier, name, addresses):
        if not remote_addresses.isdisjoint(addresses):
            return None
        reachable = await asyncio.gather(*(_remote_ports_available(address) for address in addresses))
        address = next((address for address, available in zip(addresses, reachable) if available), None)
        return {"id": identifier, "name": name, "address": address} if address is not None else None

    for device in await asyncio.gather(*(cast_fallback(*record) for record in cast_records)):
        if device is not None:
            devices[device["id"]] = device
    return sorted(devices.values(), key=lambda tv: tv["name"].casefold())


def _fingerprint(transport):
    return sha256(transport.get_extra_info("ssl_object").getpeercert(binary_form=True)).hexdigest()


class _Pairing:
    def __init__(self, device):
        self.device = device
        self.id = token_urlsafe(24)
        self.expires = monotonic() + PAIRING_LIFETIME
        self.attempts = 0
        self.loop = asyncio.new_event_loop()
        self.directory = TemporaryDirectory(prefix="room-remote-hisense-")
        path = Path(self.directory.name)
        self.cert_path = path / "client.pem"
        self.key_path = path / "key.pem"
        self.remote = AndroidTVRemote(
            "Room Remote", str(self.cert_path), str(self.key_path), device["address"],
            loop=self.loop, enable_ime=False,
        )
        self.thread = Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.loop.call_later(PAIRING_LIFETIME, self.loop.stop)
            self.loop.run_forever()
        finally:
            self.remote.disconnect()
            tasks = asyncio.all_tasks(self.loop)
            for task in tasks:
                task.cancel()
            if tasks:
                self.loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            self.loop.run_until_complete(self.loop.shutdown_default_executor())
            self.loop.close()
            self.directory.cleanup()

    def close(self):
        try:
            self.loop.call_soon_threadsafe(self.loop.stop)
        except RuntimeError:
            pass  # The pairing timer may already have closed the loop.

    def call(self, operation):
        request = self._bounded(operation)
        try:
            future = asyncio.run_coroutine_threadsafe(request, self.loop)
        except RuntimeError:
            request.close()
            raise ConnectionClosed() from None
        try:
            return future.result(timeout=11)
        except FutureTimeout:
            future.cancel()
            raise

    async def _bounded(self, operation):
        return await asyncio.wait_for(operation(), timeout=10)

    async def start(self):
        await self.remote.async_generate_cert_if_missing()
        await self.remote.async_start_pairing()
        # The pinned upstream client has no public accessor for the pairing or remote TLS peer.
        # Keep the certificate authenticated by the TV code, then check it on each control connection.
        self.fingerprint = _fingerprint(self.remote._pairing_message_protocol.transport)

    async def finish(self, code):
        await self.remote.async_finish_pairing(code)
        return {
            "address": self.device["address"], "discovery_id": self.device["id"], "name": self.device["name"],
            "model": "Google TV", "fingerprint": self.fingerprint,
            "certificate": b64encode(self.cert_path.read_bytes()).decode("ascii"),
            "private_key": b64encode(self.key_path.read_bytes()).decode("ascii"),
        }


class HisensePairing:
    def __init__(self):
        self.devices = {}
        self.discovery_expires = 0
        self.challenge = None

    def discover(self):
        try:
            devices = asyncio.run(asyncio.wait_for(_discover_tvs(), timeout=5))
        except (OSError, TimeoutError):
            raise PluginConfigurationError("Room Remote couldn’t look for TVs. Try again.") from None
        self.devices = {device["id"]: device for device in devices}
        self.discovery_expires = monotonic() + PAIRING_LIFETIME
        return [{"id": device["id"], "name": device["name"], "detail": "Google TV or Android TV"}
                for device in devices]

    def begin(self, device_id):
        device = self.devices.get(device_id)
        if device is None or self.discovery_expires < monotonic():
            raise PluginConfigurationError("Find nearby TVs again, then choose your Hisense TV.")
        self.close()
        challenge = self.challenge = _Pairing(device)
        try:
            challenge.call(challenge.start)
        except CONNECTION_ERRORS:
            self.close()
            raise PluginConfigurationError("The TV didn’t show a code. Make sure it is on, then try again.") from None
        return challenge.id

    def finish(self, challenge_id, code):
        challenge = self.challenge
        if challenge is None or challenge.id != challenge_id or challenge.expires <= monotonic():
            raise PluginConfigurationError("That TV code expired. Request a new code to continue.")
        code = code.strip().upper()
        if not re.fullmatch(r"[0-9A-F]{6}", code):
            raise PluginConfigurationError("Enter the six characters shown on your TV.")
        try:
            configuration = challenge.call(lambda: challenge.finish(code))
        except InvalidAuth:
            challenge.attempts += 1
            if challenge.attempts < 3:
                raise PluginConfigurationError("That code didn’t match. Check the TV screen and try again.") from None
            self.close()
            raise PluginConfigurationError("Request a new code, then enter the characters shown on your TV.") from None
        except CONNECTION_ERRORS:
            self.close()
            raise PluginConfigurationError("The TV closed pairing. Request a new code to continue.") from None
        self.close()
        return configuration

    def cancel(self, challenge_id):
        if self.challenge is not None and self.challenge.id == challenge_id:
            self.close()

    def close(self):
        if self.challenge is not None:
            self.challenge.close()
            self.challenge = None


class HisenseTV:
    def __init__(self, configuration):
        self.config = dict(configuration)
        self.address = self.config["address"]
        if not _local_address(self.address):
            raise ValueError("Invalid TV address.")
        self.next_discovery = 0

    def configuration_for_storage(self):
        return dict(self.config)

    def validate_connection(self):
        try:
            row = asyncio.run(self._request(self._row))
        except CONNECTION_ERRORS:
            raise PluginConfigurationError("Room Remote couldn’t connect to the TV after pairing. Try again with the TV on.") from None
        self.config["model"] = row["model"]
        return 1

    def initial_devices(self):
        return [self._device()]

    def discover(self):
        try:
            return [asyncio.run(self._request(self._row))]
        except CONNECTION_ERRORS:
            return self.initial_devices()

    async def _request(self, operation, *, timeout=3):
        with TemporaryDirectory(prefix="room-remote-hisense-") as folder:
            cert = Path(folder) / "client.pem"
            key = Path(folder) / "key.pem"
            cert.write_bytes(b64decode(self.config["certificate"], validate=True))
            key.write_bytes(b64decode(self.config["private_key"], validate=True))
            try:
                remote = await self._connect(self.address, cert, key)
            except CONNECTION_ERRORS:
                now = monotonic()
                if now < self.next_discovery:
                    raise
                self.next_discovery = now + 30
                devices = await asyncio.wait_for(_discover_tvs(), timeout=5)
                replacement = next((tv["address"] for tv in devices if tv["id"] == self.config["discovery_id"]), None)
                if not replacement or replacement == self.address:
                    raise
                remote = await self._connect(replacement, cert, key)
                self.address = replacement
            try:
                return await asyncio.wait_for(operation(remote), timeout=timeout)
            finally:
                remote.disconnect()

    async def _connect(self, address, cert, key):
        remote = AndroidTVRemote("Room Remote", str(cert), str(key), address, enable_ime=False)
        try:
            await asyncio.wait_for(remote.async_connect(), timeout=2.5)
            if _fingerprint(remote._transport) != self.config["fingerprint"]:
                raise InvalidAuth()
            info = remote.device_info or {}
            if not _is_hisense(info):
                raise PluginConfigurationError("The selected device didn’t identify itself as a Hisense TV. Choose your Hisense TV and try again.")
            if remote.volume_info is None:
                await asyncio.sleep(0.18)
            return remote
        except BaseException:
            remote.disconnect()
            raise

    async def _row(self, remote):
        return self._device(remote)

    def _device(self, remote=None):
        online = remote is not None
        is_on = remote.is_on if online else None
        info = (remote.device_info or {}) if online else {}
        volume = remote.volume_info if online else None
        readings = [reading("status", "Status", "Online" if online else "Offline")]
        settings = [{"id": name, "label": label, "kind": "action"} for name, (label, _) in KEYS.items()]
        if volume and 0 < volume["max"] <= 100 and 0 <= volume["level"] <= volume["max"]:
            settings = [number("volume", "Volume", 0, volume["max"], volume["level"]),
                        {"id": "mute", "label": "Mute", "kind": "toggle", "value": volume["muted"]},
                        *[item for item in settings if item["id"] not in ("volumeUp", "volumeDown")]]
            readings.append(reading("volume", "Volume", round(volume["level"] * 100 / volume["max"]), "%"))
        return {
            "id": "hisense:" + self.config["fingerprint"][:32],
            "name": self.config["name"], "kind": "television", "brand": "Hisense",
            "model": _display(info.get("model"), self.config["model"]), "isReachable": online,
            "isOn": is_on, "capabilities": {"power": type(is_on) is bool, "brightness": False,
                                            "color": False, "temperature": None},
            "readings": readings, "settings": settings if online else [],
        }

    def send(self, device, command):
        async def power(remote):
            if remote.is_on is None:
                raise RuntimeError("The TV hasn’t reported its power state.")
            if remote.is_on != command["value"]:
                remote.send_key_command("POWER")
                await asyncio.sleep(0.12)

        asyncio.run(self._request(power))

    def set_setting(self, device, setting, value):
        async def set_value(remote):
            if setting == "volume":
                await self._set_volume(remote, int(value))
            elif setting == "mute":
                if remote.volume_info is None:
                    raise RuntimeError("The TV hasn’t reported its volume.")
                if remote.volume_info["muted"] != value:
                    await self._volume_key(remote, "VOLUME_MUTE", "muted")
            else:
                remote.send_key_command(KEYS[setting][1])
                await asyncio.sleep(0.12)
            return self._device(remote)

        return asyncio.run(self._request(set_value, timeout=24 if setting == "volume" else 3))

    @staticmethod
    async def _set_volume(remote, target):
        volume = remote.volume_info
        if volume is None or not 0 <= target <= volume["max"] <= 100:
            raise RuntimeError("The TV hasn’t reported a supported volume range.")
        current = volume["level"]
        if current == target:
            return
        increasing = current < target
        key = "VOLUME_UP" if increasing else "VOLUME_DOWN"
        for _ in range(abs(target - current)):
            await HisenseTV._volume_key(remote, key, "level")
            level = remote.volume_info["level"]
            if (increasing and level >= target) or (not increasing and level <= target):
                return
            if (level > current) != increasing:
                raise RuntimeError("The TV didn’t confirm the volume change.")
            current = level

    @staticmethod
    async def _volume_key(remote, key, field):
        changed = asyncio.Event()
        previous = remote.volume_info[field]

        def updated(volume):
            if volume[field] != previous:
                changed.set()

        remote.add_volume_info_updated_callback(updated)
        try:
            remote.send_key_command(key)
            await asyncio.wait_for(changed.wait(), timeout=0.6)
        finally:
            remote.remove_volume_info_updated_callback(updated)


ROOM_REMOTE_PLUGIN = ProviderPlugin(
    id="hisense", name="Hisense", category="Televisions", connection="lan", fields=(),
    factory=HisenseTV, normalize=dict, storage_fields=STORAGE, tv_pairing=HisensePairing,
    description="Find your Hisense Google TV or Android TV and connect with the code on its screen.",
)
