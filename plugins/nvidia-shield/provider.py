"""NVIDIA SHIELD TV provider using Android TV Remote v2.

https://github.com/tronikos/androidtvremote2/tree/f95bfb4046668dcd770e569479f645ded4530c28/src/androidtvremote2
"""

import asyncio
from base64 import b64decode, b64encode
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from hmac import compare_digest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
from secrets import token_urlsafe
from select import select
from socket import create_connection
import ssl
from tempfile import TemporaryDirectory
from threading import Lock, Timer
from time import monotonic

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ogar.device_settings import reading
from ogar.provider_plugins import PluginConfigurationError, ProviderPlugin


_PROVIDER_ID = "nvidia-shield"
_CLIENT_NAME = "Room Remote"
_DEFAULT_NAME = "NVIDIA SHIELD TV"
_PAIR_PORT = 6467
_REMOTE_PORT = 6466
_NETWORK_TIMEOUT = 6.0
_WATCH_IDLE_TIMEOUT = 25
_PAIRING_LIFETIME = 120.0
_FRAME_LIMIT = 32768
_DISCOVERY_TYPE = "_androidtvremote2._tcp.local."
_PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_CODE = re.compile(r"[0-9a-fA-F]{6}\Z")
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
_KEY_FEATURE = 2
_POWER_FEATURE = 32
_VOLUME_FEATURE = 64
_REMOTE_FEATURES = 1 | _KEY_FEATURE | _POWER_FEATURE | _VOLUME_FEATURE
_VOLUME_CONTROLS = {"volumeDown", "mute", "volumeUp"}
_KEYS = {
    "up": ("Up", 19),
    "left": ("Left", 21),
    "select": ("Select", 23),
    "right": ("Right", 22),
    "down": ("Down", 20),
    "back": ("Back", 4),
    "home": ("Home", 3),
    "playPause": ("Play / Pause", 85),
    "volumeDown": ("Volume Down", 25),
    "mute": ("Mute", 164),
    "volumeUp": ("Volume Up", 24),
}
_CONNECT_ERROR = "Could not reach the SHIELD TV. Turn it on and check that it is on the Room Remote server’s local network."
_EXPIRED = "The pairing session ended. Request a new code on the SHIELD TV and try again."
_BAD_CODE = "Enter the six-character code shown on the SHIELD TV."


class _WrongCode(ValueError):
    pass


class _KeysUnavailable(OSError):
    pass


def _private_address(value):
    try:
        address = IPv4Address(value.strip())
    except (ValueError, AttributeError):
        address = None
    if address is None or not any(address in network for network in _PRIVATE_NETWORKS):
        raise PluginConfigurationError("Enter the SHIELD TV’s private IPv4 address.")
    return str(address)


def discover_shields():
    try:
        return asyncio.run(asyncio.wait_for(_browse_shields(), timeout=4))
    except (ImportError, OSError, RuntimeError, ValueError, TimeoutError):
        raise PluginConfigurationError("Local discovery is unavailable. Enter the SHIELD TV’s IP address.") from None


async def _browse_shields():
    from zeroconf import DNSQuestionType, InterfaceChoice, IPVersion, ServiceStateChange
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

    names = set()

    def changed(zeroconf, service_type, name, state_change):
        if service_type != _DISCOVERY_TYPE or not name.lower().endswith("." + _DISCOVERY_TYPE):
            return
        if state_change == ServiceStateChange.Removed:
            names.discard(name)
        elif len(names) < 16 and len(name) <= 255:
            names.add(name)

    async with AsyncZeroconf(interfaces=InterfaceChoice.All, ip_version=IPVersion.V4Only) as mdns:
        await mdns.zeroconf.async_wait_for_start()
        browser = AsyncServiceBrowser(
            mdns.zeroconf, _DISCOVERY_TYPE, handlers=[changed], question_type=DNSQuestionType.QM,
        )
        try:
            await asyncio.sleep(2)
        finally:
            await browser.async_cancel()
        services = await asyncio.gather(*(mdns.async_get_service_info(
            _DISCOVERY_TYPE, name, timeout=800, question_type=DNSQuestionType.QM,
        ) for name in sorted(names)))

    candidates = {}
    for service in services:
        if service is None:
            continue
        name = _name(service.name[: -len(_DISCOVERY_TYPE) - 1], "Android TV")
        for raw_address in service.parsed_addresses(IPVersion.V4Only):
            try:
                address = _private_address(raw_address)
            except PluginConfigurationError:
                continue
            candidates.setdefault(address, {"id": address, "name": name, "detail": address})
    return sorted(candidates.values(), key=lambda item: (
        "shield" not in item["name"].lower(), item["name"].casefold(), IPv4Address(item["id"]),
    ))[:16]


def _name(value, fallback):
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        value = "".join(character for character in value if character.isprintable()).strip()
        if value:
            return value[:80]
    return fallback


def _varint(value):
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _field(identifier, value):
    if isinstance(value, int):
        return _varint(identifier << 3) + _varint(value)
    return _varint(identifier << 3 | 2) + _varint(len(value)) + value


def _read_varint(read_byte):
    value = 0
    for shift in range(0, 70, 7):
        byte = read_byte()
        value |= (byte & 127) << shift
        if byte < 128 and (shift < 63 or byte <= 1):
            return value
    raise OSError("Invalid protobuf integer.")


def _fields(data):
    """Decode the protobuf wire types used by Android TV Remote v2."""
    position = 0

    def take(length):
        nonlocal position
        end = position + length
        if end > len(data):
            raise OSError("Truncated protobuf field.")
        result = data[position:end]
        position = end
        return result

    def read_byte():
        return take(1)[0]

    result = {}
    while position < len(data):
        identifier, wire_type = divmod(_read_varint(read_byte), 8)
        if identifier == 0:
            raise OSError("Invalid protobuf field.")
        if wire_type == 0:
            result[identifier] = _read_varint(read_byte)
        elif wire_type == 2:
            result[identifier] = take(_read_varint(read_byte))
        elif wire_type in (1, 5):
            take(8 if wire_type == 1 else 4)
        else:
            raise OSError("Unsupported protobuf field.")
    return result


def _nested(fields, identifier):
    data = fields.get(identifier, b"")
    if not isinstance(data, bytes):
        raise OSError("Invalid protobuf message.")
    return _fields(data)


class _Connection:
    def __init__(self, address, port, client_cert, client_key, *, fingerprint=None):
        self.deadline = monotonic() + _NETWORK_TIMEOUT
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # The TV's self-signed certificate is authenticated by the PIN on the pairing socket.
        # Subsequent sockets must present that same certificate before any remote command is sent.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with TemporaryDirectory(prefix="room-remote-shield-") as temporary:
            cert_path = Path(temporary) / "client.crt"
            key_path = Path(temporary) / "client.key"
            cert_path.write_bytes(client_cert)
            key_path.touch(mode=0o600)
            key_path.write_bytes(client_key)
            context.load_cert_chain(cert_path, key_path)
        sock = create_connection((address, port), timeout=self._remaining())
        try:
            self.socket = context.wrap_socket(sock, do_handshake_on_connect=False)
        except BaseException:
            sock.close()
            raise
        try:
            self.socket.settimeout(self._remaining())
            self.socket.do_handshake()
            self.peer_cert = self.socket.getpeercert(binary_form=True)
            if not self.peer_cert or fingerprint is not None and not compare_digest(self.fingerprint, fingerprint):
                raise OSError("SHIELD certificate mismatch.")
        except BaseException:
            self.close()
            raise

    @property
    def fingerprint(self):
        return sha256(self.peer_cert).hexdigest()

    def _remaining(self):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("SHIELD TV response timed out.")
        return remaining

    def _read(self, length):
        data = bytearray()
        while len(data) < length:
            self.socket.settimeout(self._remaining())
            chunk = self.socket.recv(length - len(data))
            if not chunk:
                raise OSError("SHIELD TV closed the connection.")
            data.extend(chunk)
        return bytes(data)

    def receive(self):
        length = _read_varint(lambda: self._read(1)[0])
        if not 0 < length <= _FRAME_LIMIT:
            raise OSError("Invalid SHIELD TV message length.")
        return _fields(self._read(length))

    def send(self, data):
        self.socket.settimeout(self._remaining())
        self.socket.sendall(_varint(len(data)) + data)

    def close(self):
        self.socket.close()


def _client_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _CLIENT_NAME)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption(),
    )


def _rsa_public_bytes(cert):
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        raise OSError("Unsupported SHIELD TV pairing key.")
    numbers = key.public_numbers()
    return b"".join(value.to_bytes((value.bit_length() + 7) // 8, "big") for value in (numbers.n, numbers.e))


def _certificate_identity(cert):
    parts = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = parts[0].value.split("/") if parts else []
    qualifiers = cert.subject.get_attributes_for_oid(NameOID.DN_QUALIFIER)
    display_name = qualifiers[0].value.split("/")[-1] if qualifiers else None
    if display_name is None and len(common_name) > 2:
        display_name = common_name[-2]
    mac = common_name[-1] if common_name else ""
    return _name(display_name, ""), mac.replace(":", "").lower() if _MAC.fullmatch(mac) else ""


class _Pairing:
    def __init__(self, address):
        self.address = address
        self.attempts = 0
        self.client_cert, self.client_key = _client_identity()
        self.connection = _Connection(address, _PAIR_PORT, self.client_cert, self.client_key)
        try:
            server = x509.load_der_x509_certificate(self.connection.peer_cert)
            self.name, self.device_id = _certificate_identity(server)
            self.public_keys = _rsa_public_bytes(x509.load_pem_x509_certificate(self.client_cert)) + _rsa_public_bytes(server)
            encoding = _field(1, 3) + _field(2, 6)
            self._exchange(10, _field(1, b"atvremote") + _field(2, _CLIENT_NAME.encode()), 11)
            self._exchange(20, _field(1, encoding) + _field(3, 1), 20)
            self._exchange(30, _field(1, encoding) + _field(2, 1), 31)
        except BaseException:
            self.close()
            raise

    def _exchange(self, identifier, data, expected):
        self.connection.send(_field(1, 2) + _field(2, 200) + _field(identifier, data))
        reply = self.connection.receive()
        if reply.get(2) != 200 or not isinstance(reply.get(expected), bytes):
            raise OSError("SHIELD TV rejected the pairing exchange.")

    def finish(self, code):
        code_bytes = bytes.fromhex(code)
        secret = sha256(self.public_keys + code_bytes[1:]).digest()
        if not compare_digest(secret[:1], code_bytes[:1]):
            raise _WrongCode
        self.connection.deadline = monotonic() + _NETWORK_TIMEOUT
        self._exchange(40, _field(1, secret), 41)
        fingerprint = self.connection.fingerprint
        return {
            "address": self.address,
            "clientCert": b64encode(self.client_cert).decode("ascii"),
            "clientKey": b64encode(self.client_key).decode("ascii"),
            "fingerprint": fingerprint,
            "name": self.name or _DEFAULT_NAME,
            "deviceID": self.device_id or fingerprint[:32],
        }

    def close(self):
        self.connection.close()


class ShieldPairing:
    def __init__(self):
        self.lock = Lock()
        self.pending = None

    def discover(self):
        return discover_shields()

    def begin(self, device_id):
        address = _private_address(device_id)
        with self.lock:
            self._discard()
            try:
                pairing = _Pairing(address)
            except (OSError, ValueError):
                raise PluginConfigurationError(_CONNECT_ERROR) from None
            token = token_urlsafe(32)
            timer = Timer(_PAIRING_LIFETIME, self.cancel, args=(token,))
            timer.daemon = True
            self.pending = token, pairing, timer, monotonic() + _PAIRING_LIFETIME
            timer.start()
            return token

    def finish(self, challenge_id, code):
        code = code.strip()
        if not _CODE.fullmatch(code):
            raise PluginConfigurationError(_BAD_CODE)
        with self.lock:
            if self.pending is None or self.pending[0] != challenge_id:
                raise PluginConfigurationError(_EXPIRED)
            _, pairing, _, expires = self.pending
            if monotonic() >= expires:
                self._discard()
                raise PluginConfigurationError(_EXPIRED)
            try:
                saved = pairing.finish(code.upper())
            except _WrongCode:
                pairing.attempts += 1
                if pairing.attempts >= 5:
                    self._discard()
                    raise PluginConfigurationError(_EXPIRED) from None
                raise PluginConfigurationError("That code doesn’t match. Check the SHIELD TV and try again.") from None
            except (OSError, ValueError):
                self._discard()
                raise PluginConfigurationError(_EXPIRED) from None
            self._discard()
            return saved

    def cancel(self, challenge_id):
        with self.lock:
            if self.pending is not None and self.pending[0] == challenge_id:
                self._discard()

    def close(self):
        with self.lock:
            self._discard()

    def _discard(self):
        if self.pending is not None:
            _, pairing, timer, _ = self.pending
            self.pending = None
            timer.cancel()
            pairing.close()


@dataclass(frozen=True)
class _Credentials:
    address: str
    client_cert: bytes
    client_key: bytes
    fingerprint: str

    @classmethod
    def read(cls, config):
        fingerprint = config["fingerprint"]
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("Invalid SHIELD TV certificate pin.")
        return cls(_private_address(config["address"]), b64decode(config["clientCert"], validate=True),
                   b64decode(config["clientKey"], validate=True), fingerprint)


class _Remote:
    def __init__(self, credentials):
        self.credentials = credentials
        self.features = 0
        self.on = None
        self.volume = None
        self.model = ""
        self.vendor = ""
        self.connection = None

    def __enter__(self):
        credentials = self.credentials
        self.connection = _Connection(credentials.address, _REMOTE_PORT, credentials.client_cert,
                                      credentials.client_key, fingerprint=credentials.fingerprint)
        try:
            self.connect()
        except BaseException:
            self.connection.close()
            raise
        return self

    def __exit__(self, *unused):
        self.connection.close()

    def connect(self):
        received_configure = False
        while True:
            fields = self.connection.receive()
            if 1 in fields:
                configuration = _nested(fields, 1)
                device = _nested(configuration, 2)
                self.model = _name(device.get(1), "")
                self.vendor = _name(device.get(2), "")
                features = configuration.get(1)
                if not isinstance(features, int) or not features & _KEY_FEATURE:
                    raise _KeysUnavailable
                self.features = features & _REMOTE_FEATURES
                identity = _field(3, 1) + _field(4, b"1") + _field(5, b"atvremote") + _field(6, b"1.0.0")
                self.connection.send(_field(1, _field(1, self.features) + _field(2, identity)))
                received_configure = True
            elif 2 in fields:
                self.connection.send(_field(2, _field(1, self.features)))
            elif 3 in fields:
                raise OSError("The device rejected its remote configuration.")
            elif self._read_state(fields):
                if not received_configure:
                    raise OSError("SHIELD TV remote negotiation was incomplete.")
                return

    def _read_state(self, fields):
        if 8 in fields:
            ping = _nested(fields, 8).get(1, 0)
            if not isinstance(ping, int):
                raise OSError("Invalid SHIELD TV ping.")
            self.connection.send(_field(9, _field(1, ping)))
        if 50 in fields:
            self._read_volume(_nested(fields, 50))
        if 40 in fields:
            self.on = _nested(fields, 40).get(1, 0) == 1
            return True
        return False

    def _read_volume(self, fields):
        maximum, level, muted = fields.get(6, 0), fields.get(7, 0), fields.get(8, 0)
        if isinstance(maximum, int) and isinstance(level, int) and 0 <= level <= maximum <= 1024 and maximum:
            self.volume = (round(level * 100 / maximum), muted == 1)

    def read_initial_volume(self):
        if self.volume is not None or not self.features & _VOLUME_FEATURE:
            return
        # Some SHIELD versions send the initial volume after the remote-start message.
        self.connection.deadline = min(self.connection.deadline, monotonic() + 0.2)
        try:
            while True:
                fields = self.connection.receive()
                self._read_state(fields)
                if 50 in fields:
                    return
        except OSError:
            return

    def send_key(self, key):
        self.connection.send(_field(10, _field(1, key) + _field(2, 3)))


class ShieldProvider:
    def __init__(self, config):
        self.saved = dict(config)
        self.credentials = _Credentials.read(self.saved)
        self.last_device = None

    def validate_connection(self):
        try:
            with _Remote(self.credentials) as remote:
                if not remote.vendor.casefold().startswith("nvidia") and "shield" not in remote.model.casefold():
                    raise PluginConfigurationError("The selected device is not an NVIDIA SHIELD TV.")
                self.last_device = self._device(remote)
        except _KeysUnavailable:
            raise PluginConfigurationError("The SHIELD TV did not enable remote buttons. Update Android TV Remote Service on the SHIELD TV and try again.") from None
        except (OSError, ValueError):
            raise PluginConfigurationError("The SHIELD TV could not open its remote connection. Request a new pairing code and try again.") from None
        return 1

    def configuration_for_storage(self):
        return dict(self.saved)

    def initial_devices(self):
        return [self.last_device or self._device()]

    def discover(self):
        try:
            with _Remote(self.credentials) as remote:
                remote.read_initial_volume()
                self.last_device = self._device(remote)
                return [self.last_device]
        except (OSError, ValueError):
            previous = self.last_device or self._device()
            return [{**previous, "isReachable": False, "isOn": None, "state": "offline",
                     "readings": [reading("status", "Status", "Offline")]}]

    def watch_automation_state(self, publish, should_continue):
        with _Remote(self.credentials) as remote:
            connection = remote.connection
            sock = connection.socket
            idle_until = monotonic() + _WATCH_IDLE_TIMEOUT
            previous = None
            while should_continue():
                state = remote.on, remote.volume
                if state != previous:
                    previous = state
                    publish(self._device(remote))
                if sock.pending() or select([sock], [], [], 0.5)[0]:
                    connection.deadline = monotonic() + 1
                    remote._read_state(connection.receive())
                    idle_until = monotonic() + _WATCH_IDLE_TIMEOUT
                elif monotonic() >= idle_until:
                    raise TimeoutError("SHIELD TV stopped sending remote updates.")

    def send(self, device, command):
        if device["id"] != self._device_id() or command["type"] != "power" or type(command["value"]) is not bool:
            raise ValueError("Unsupported SHIELD TV command.")
        with _Remote(self.credentials) as remote:
            if not remote.features & _POWER_FEATURE or remote.on is None:
                raise ValueError("SHIELD TV did not report its power state.")
            if remote.on != command["value"]:
                remote.send_key(26)

    def set_setting(self, device, setting, value):
        if device["id"] != self._device_id() or value is not None or setting not in _KEYS:
            raise ValueError("Unsupported SHIELD TV control.")
        with _Remote(self.credentials) as remote:
            if setting in _VOLUME_CONTROLS and not remote.features & _VOLUME_FEATURE:
                raise ValueError("This SHIELD TV does not expose volume control.")
            remote.send_key(_KEYS[setting][1])

    def _device_id(self):
        return f"{_PROVIDER_ID}:{self.saved['deviceID']}"

    def _device(self, remote=None):
        on = remote.on if remote else None
        features = remote.features if remote else 0
        status = "On" if on is True else "Asleep" if on is False else "Offline"
        readings = [reading("status", "Status", status)]
        if remote and remote.volume is not None:
            percent, muted = remote.volume
            readings.append(reading("volume", "Volume", "Muted" if muted else percent, None if muted else "%"))
        return {
            "id": self._device_id(), "name": self.saved["name"], "kind": "media-player", "brand": "NVIDIA",
            "model": (remote.model or _DEFAULT_NAME) if remote else _DEFAULT_NAME,
            "isReachable": remote is not None, "isOn": on, "state": status.lower(),
            "capabilities": {"power": bool(features & _POWER_FEATURE), "brightness": False, "color": False, "temperature": None},
            "readings": readings,
            "settings": [{"id": identifier, "label": label, "kind": "action"}
                         for identifier, (label, _) in _KEYS.items()
                         if identifier not in _VOLUME_CONTROLS or features & _VOLUME_FEATURE],
        }


ROOM_REMOTE_PLUGIN = ProviderPlugin(
    id=_PROVIDER_ID,
    name=_DEFAULT_NAME,
    category="Media",
    connection="lan",
    fields=(),
    factory=ShieldProvider,
    normalize=dict,
    tv_pairing=ShieldPairing,
    storage_fields=("address", "clientCert", "clientKey", "fingerprint", "name", "deviceID"),
    description="Find your SHIELD TV on the local network and enter the code shown on the TV.",
)
