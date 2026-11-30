"""Room Remote provider for supported Anker SOLIX devices over local Modbus TCP."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import re
import socket
import struct
from time import monotonic

from ogar.device_settings import reading
from ogar.provider_plugins import PluginConfigurationError, PluginField, ProviderPlugin


_PROVIDER_ID = "anker-solix"
_PORT = 502
_UNIT = 1
_TIMEOUT = 4
_READ_INPUT = 4
_WRITE_SINGLE = 6
_PRIVATE_NETWORKS = tuple(IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

# Part-number fingerprints and product codes from Anker's official Home Assistant integration.
_PART_PROFILES = {
    "482b2e95c3aaf78b871f463a71ba7f4fc87f9181872ac6168a90ad198fa3853a": ("Anker SOLIX Solarbank Max", "energy"),
    "8fcbb87c685781b1d70d784a79eb923098955df2aaf199095ce7767bb70b913d": ("Anker SOLIX Solarbank Max AC", "energy"),
    "3c176e100f3c1d7a36ef64571e6aacd16b539f3657c11745f7bd969ccaf8b213": ("Anker SOLIX XE", "energy"),
    "58f0132b5f7979b2cfa43a0eb1fca770053288032386ff6a4da5ed2d72d4ea35": ("Anker SOLIX Solarbank 4 E5000 Pro", "energy"),
    "575f793986f8d2a7c714eab09c021064533d656b4c56bd9e8c72824e351d3bce": ("Anker SOLIX Smart Plug Gen 2", "outlet"),
    "42bcf12f6663b19b5eaa517f050b6cbf286037eed3c569a5ccae6724c19de64e": ("Anker SOLIX Smart Meter Gen 2", "meter"),
}
_SOLARBANK_VARIANTS = {
    "DNMT": "Anker SOLIX XE", "DPP5": "Anker SOLIX XE", "DNN4": "Anker SOLIX XE",
    "DNMS": "Anker SOLIX XE AC", "DPP4": "Anker SOLIX XE AC", "DNN3": "Anker SOLIX XE AC",
}
_X1_MODELS = {
    "X1-H3.68K-S", "X1-H4.6K-S", "X1-H5K-S", "X1-H5K-S BE", "X1-H6K-S",
    "X1-H5K-T", "X1-H8K-T", "X1-H10K-T", "X1-H10K-T BE", "X1-H12K-T",
}
_CONNECT_ERROR = "Could not read an Anker SOLIX device. Check its local IP address and enable Modbus TCP in the Anker app."
_UNSUPPORTED = "A device at the supplied address is outside this plugin's supported Anker SOLIX models."


class _ModbusReplyError(OSError):
    def __init__(self, code):
        super().__init__("The device returned a Modbus exception.")
        self.code = code


class _Modbus:
    def __init__(self, connection, deadline):
        self.connection = connection
        self.deadline = deadline
        self.transaction = 0

    def _set_timeout(self):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("The Modbus request timed out.")
        self.connection.settimeout(remaining)

    def _receive(self, size):
        data = bytearray()
        while len(data) < size:
            self._set_timeout()
            chunk = self.connection.recv(size - len(data))
            if not chunk:
                raise OSError("Incomplete Modbus response.")
            data.extend(chunk)
        return bytes(data)

    def _request(self, function, address, argument, expected_length):
        self.transaction += 1
        self._set_timeout()
        self.connection.sendall(struct.pack("!HHHBBHH", self.transaction, 0, 6, _UNIT, function, address, argument))
        transaction, protocol, length, unit = struct.unpack("!HHHB", self._receive(7))
        if (transaction, protocol, unit) != (self.transaction, 0, _UNIT) or length not in (3, expected_length + 1):
            raise OSError("Invalid Modbus response header.")
        response = self._receive(length - 1)
        if len(response) == 2 and response[0] == (function | 0x80):
            raise _ModbusReplyError(response[1])
        if len(response) != expected_length or response[0] != function:
            raise OSError("Invalid Modbus response function or length.")
        return response[1:]

    def read(self, address, count):
        response = self._request(_READ_INPUT, address, count, 2 + 2 * count)
        if response[0] != 2 * count:
            raise OSError("Invalid Modbus register count.")
        return response[1:]

    def write(self, address, value):
        response = self._request(_WRITE_SINGLE, address, value, 5)
        if response != struct.pack("!HH", address, value):
            raise OSError("The Modbus device did not acknowledge the requested change.")


def _normalize(values):
    try:
        addresses = [IPv4Address(value.strip()) for value in values["addresses"].split(",")]
    except ValueError:
        raise PluginConfigurationError("Enter up to four local IPv4 addresses, separated by commas.") from None
    if (len(addresses) > 4 or len(set(addresses)) != len(addresses)
            or any(not any(address in network for network in _PRIVATE_NETWORKS) for address in addresses)):
        raise PluginConfigurationError("Enter up to four distinct private IPv4 addresses, separated by commas.")
    return {"addresses": ", ".join(map(str, addresses))}


def _read_optional_identity(modbus, address, count):
    try:
        return modbus.read(address, count)
    except _ModbusReplyError as error:
        if error.code not in {1, 2, 3}:
            raise
        return b""


def _text(registers):
    return registers.rstrip(b"\x00 ").decode("ascii").strip()


def _serial(registers):
    serial = _text(registers).upper()
    if not re.fullmatch(r"[A-Z0-9-]{8,24}", serial):
        raise PluginConfigurationError("The Anker SOLIX device did not report a valid serial number.")
    return serial


def _device_id(serial):
    return f"{_PROVIDER_ID}:{sha256(serial.encode('ascii')).hexdigest()[:32]}"


def _model(modbus):
    part = _read_optional_identity(modbus, 32768, 5).replace(b" ", b"").replace(b"\x00", b"")
    fingerprint = sha256(b"anker_solix_ha_2024" + part).hexdigest()
    if fingerprint in _PART_PROFILES:
        return _PART_PROFILES[fingerprint]
    model = _text(_read_optional_identity(modbus, 10090, 10))
    if model in _X1_MODELS:
        return f"Anker SOLIX {model}", "energy"
    raise PluginConfigurationError(_UNSUPPORTED)


def _energy_readings(modbus):
    # Plant summary, common to the documented Solarbank and X1 families.
    summary = modbus.read(10000, 20)
    pv, third_party_pv, output, battery, load, grid, charge = struct.unpack_from("!6iH", summary, 4)
    generation, = struct.unpack_from("!I", summary, 36)
    values = [
        reading("solarPower", "Solar power", pv + third_party_pv, "W"),
        reading("gridPower", "Grid power", grid, "W"),
        reading("outputPower", "Inverter power", output, "W"),
        reading("loadPower", "Home load", load, "W"),
        reading("batteryPower", "Battery power", battery, "W"),
        reading("energy", "Total solar generation", generation / 10, "kWh"),
    ]
    if charge <= 100:
        values.insert(0, reading("battery", "Battery charge", charge, "%"))
    return values


def _meter_readings(modbus):
    data = modbus.read(10632, 34)
    voltage, = struct.unpack_from("!H", data)
    current, = struct.unpack_from("!h", data, 6)
    grid, = struct.unpack_from("!i", data, 24)
    power_factor, = struct.unpack_from("!h", data, 32)
    grid_import, = struct.unpack_from("!I", data, 48)
    grid_export, = struct.unpack_from("!I", data, 64)
    return [
        reading("gridPower", "Grid power", grid, "W"),
        reading("gridImportEnergy", "Total grid import", grid_import / 10, "kWh"),
        reading("gridExportEnergy", "Total grid export", grid_export / 10, "kWh"),
        reading("voltage", "Phase 1 voltage", voltage / 10, "V"),
        reading("current", "Phase 1 current", current / 100, "A"),
        reading("powerFactor", "Power factor", power_factor / 1000),
    ]


def _plug_report(modbus):
    data = modbus.read(30005, 30)
    serial = _serial(data[:24])
    if len(serial) != 16 or serial[3:6] != "QNA":
        raise PluginConfigurationError(_UNSUPPORTED)
    firmware = _text(data[24:36]).lower().removeprefix("v")
    if (not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}", firmware)
            or tuple(map(int, firmware.split("."))) < (0, 0, 8, 4)):
        raise PluginConfigurationError("Update the Anker SOLIX Smart Plug Gen 2 to firmware 0.0.8.4 or newer.")
    switch, power, voltage, current, energy = struct.unpack_from("!4HI", data, 48)
    return serial, switch, [
        reading("outputPower", "Power draw", power / 10, "W"),
        reading("energy", "Total energy", energy / 1000, "kWh"),
        reading("voltage", "Voltage", voltage / 10, "V"),
        reading("current", "Current", current / 100, "A"),
    ]


def _probe(host):
    deadline = monotonic() + _TIMEOUT
    with socket.create_connection((host, _PORT), timeout=_TIMEOUT) as connection:
        modbus = _Modbus(connection, deadline)
        model, profile = _model(modbus)
        switch = None
        if profile == "outlet":
            serial, switch, readings = _plug_report(modbus)
        elif profile == "meter":
            serial = _serial(modbus.read(10702, 10))
            readings = _meter_readings(modbus)
        else:
            serial = _serial(modbus.read(10100, 12))
            if len(serial) == 17 and not model.startswith("Anker SOLIX X1-"):
                model = _SOLARBANK_VARIANTS.get(serial[3:7], model)
            readings = _energy_readings(modbus)
    can_switch = switch in (0, 1)
    device = {
        "id": _device_id(serial), "name": model, "model": model, "brand": "Anker SOLIX",
        "kind": "outlet" if profile == "outlet" else "energy", "isReachable": True,
        "capabilities": {"power": can_switch, "brightness": False, "color": False, "temperature": None},
        "readings": readings, "state": "Online",
    }
    if can_switch:
        device.update(isOn=bool(switch), state="on" if switch else "off")
    return device


class AnkerSolix:
    def __init__(self, configuration):
        self.addresses = _normalize(configuration)["addresses"].split(", ")
        self.discovery_warning = None
        self._plug_hosts = {}

    def _poll(self):
        def probe(host):
            try:
                return _probe(host), None
            except PluginConfigurationError as error:
                return None, str(error)
            except (OSError, ValueError):
                return None, _CONNECT_ERROR

        with ThreadPoolExecutor(max_workers=len(self.addresses)) as workers:
            return list(workers.map(probe, self.addresses))

    def validate_connection(self):
        identifiers = set()
        for device, error in self._poll():
            if error:
                raise PluginConfigurationError(error)
            if device["id"] in identifiers:
                raise PluginConfigurationError("The same Anker SOLIX device responded at more than one address.")
            identifiers.add(device["id"])
        return len(identifiers)

    def discover(self):
        devices = {}
        plugs = {}
        self.discovery_warning = None
        for host, (device, error) in zip(self.addresses, self._poll(), strict=True):
            if error:
                self.discovery_warning = error
                continue
            identifier = device["id"]
            if identifier in devices:
                self.discovery_warning = "The same Anker SOLIX device responded at more than one address."
                continue
            devices[identifier] = device
            if device["capabilities"]["power"]:
                plugs[identifier] = host
        self._plug_hosts = plugs
        return list(devices.values())

    def send(self, device, command):
        host = self._plug_hosts.get(device["id"])
        if not host or command.get("type") != "power" or type(command.get("value")) is not bool:
            raise ValueError("This Anker SOLIX device does not support that command.")
        deadline = monotonic() + _TIMEOUT
        with socket.create_connection((host, _PORT), timeout=_TIMEOUT) as connection:
            modbus = _Modbus(connection, deadline)
            _, profile = _model(modbus)
            if profile != "outlet":
                raise ValueError("Refresh devices before controlling this Anker SOLIX plug.")
            serial, switch, _ = _plug_report(modbus)
            if _device_id(serial) != device["id"] or switch not in (0, 1):
                raise ValueError("Refresh devices before controlling this Anker SOLIX plug.")
            value = int(command["value"])
            if switch != value:
                modbus.write(30047, value)


ROOM_REMOTE_PLUGIN = ProviderPlugin(
    id=_PROVIDER_ID,
    name="Anker SOLIX",
    category="Energy & vehicles",
    connection="lan",
    fields=(PluginField("addresses", "Device IP addresses", hint="Enable Modbus TCP in the Anker app. Enter up to four local IPv4 addresses separated by commas."),),
    factory=AnkerSolix,
    normalize=_normalize,
    description="View energy readings from compatible Solarbank, X1, and Smart Meter models. Monitor and switch a Smart Plug Gen 2.",
)
