"""Direct LAN control for supported Dyson fan and purifier MQTT devices."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import time

from .device_settings import number, reading
from .provider_plugins import PluginConfigurationError


class DysonError(PluginConfigurationError):
    pass


MQTT_PORT = 1883
LAN_RANGES = tuple(ipaddress.IPv4Network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))
MODELS = {
    "469": "Dyson Pure Cool Link Desk",
    "475": "Dyson Pure Cool Link",
    "520": "Dyson Pure Cool Desk",
    "438": "Dyson Pure Cool",
    "438E": "Dyson Purifier Cool",
    "438K": "Dyson Purifier Cool Formaldehyde",
    "438M": "Dyson Purifier Cool",
    "358": "Dyson Pure Humidify+Cool",
    "358E": "Dyson Purifier Humidify+Cool",
    "358K": "Dyson Purifier Humidify+Cool Formaldehyde",
    "664": "Dyson Purifier Big+Quiet",
    "455": "Dyson Pure Hot+Cool Link",
    "527": "Dyson Pure Hot+Cool",
    "527E": "Dyson Purifier Hot+Cool",
    "527K": "Dyson Purifier Hot+Cool Formaldehyde",
    "527M": "Dyson Purifier Hot+Cool",
}
LEGACY_MODELS = frozenset({"455", "469", "475"})
HEATER_MODELS = frozenset({"455", "527", "527E", "527K", "527M"})
ON_OFF = {"ON": True, "OFF": False}
LEGACY_MODES = {"FAN": True, "AUTO": True, "OFF": False}
SERIAL = re.compile(r"[A-Z0-9]{3}-[A-Z]{2}-[A-Z0-9]{8,20}")


def device_identifier(serial):
    return "dyson:" + hashlib.sha256(serial.encode()).hexdigest()[:24]


def device_kind(product_type):
    return "airpurifyhumidifier" if product_type.startswith("358") else "airpurifier"


def private_address(raw_address):
    try:
        address = ipaddress.IPv4Address(raw_address.strip())
    except (AttributeError, ValueError):
        return None
    return str(address) if any(address in network for network in LAN_RANGES) else None


def normalize_device_profile(serial, product_type, credential):
    serial = serial.strip().upper()
    if not SERIAL.fullmatch(serial):
        raise DysonError("Enter the serial number printed on the Dyson device.")
    product_type = product_type.strip().upper()
    if product_type == "455A":
        product_type = "455"  # Older labels use 455A for MQTT product 455.
    if product_type not in MODELS:
        raise DysonError("Enter the supported MQTT product type for the Dyson device.")

    credential = credential.strip()
    if re.fullmatch(r"[A-Za-z0-9]{8}", credential):
        credential = base64.b64encode(hashlib.sha512(credential.encode()).digest()).decode()
    elif not re.fullmatch(r"[A-Za-z0-9+/]{86}==", credential):
        raise DysonError("Enter the device’s eight-character sticker password or its MQTT credential.")
    return {"serial": serial, "productType": product_type, "credential": credential}


class DysonProvider:
    def __init__(self, configuration: dict | None):
        self.configuration = self.validate_configuration(configuration) if configuration is not None else None
        self.discovery_warning = None
        if self.configuration:
            self.identifier = device_identifier(self.configuration["serial"])

    @staticmethod
    def validate_configuration(configuration: dict) -> dict:
        fields = {"address", "serial", "productType", "credential"}
        if (not isinstance(configuration, dict) or set(configuration) != fields
                or any(not isinstance(configuration[key], str) for key in fields)):
            raise DysonError("Enter the Dyson device’s IP address, serial number, MQTT product type and credential.")
        address = private_address(configuration["address"])
        if address is None:
            raise DysonError("Enter the Dyson device’s private IPv4 address.")
        identity = normalize_device_profile(configuration["serial"], configuration["productType"], configuration["credential"])
        return {"address": address, **identity}

    def validate_local(self) -> int:
        if self.configuration is None:
            raise DysonError("Connect a Dyson device first.")
        return len(self.discover())

    validate_connection = validate_local

    def discover(self) -> list[dict]:
        if self.configuration is None:
            return []
        with _DysonSession(self.configuration) as session:
            session.read_environment()
            return [self._device(session.state, session.environment)]

    def send(self, device: dict, command: dict) -> None:
        value = command.get("value")
        if command.get("type") != "power" or type(value) is not bool:
            raise DysonError("This Dyson device supports only reported power controls here.")
        self._require_device(device)
        with _DysonSession(self.configuration) as session:
            product_type = self.configuration["productType"]
            power = _power(product_type, session.state)
            if product_type in HEATER_MODELS or power is None:
                raise DysonError("Power control is unavailable for this Dyson device.")
            if power != value:
                session.write(_power_change(product_type, value))

    def set_setting(self, device: dict, setting: str, value) -> dict:
        self._require_device(device)
        with _DysonSession(self.configuration) as session:
            product_type = self.configuration["productType"]
            advertised = next((item for item in _settings(product_type, session.state) if item["id"] == setting), None)
            if advertised is None:
                raise DysonError("This setting is unavailable for the Dyson device.")
            if setting == "fanSpeed":
                if type(value) not in (int, float) or value not in range(1, 11):
                    raise DysonError("Choose a Dyson fan speed from 1 to 10.")
                value = int(value)
            elif type(value) is not bool:
                raise DysonError("Choose on or off for this Dyson setting.")
            if advertised["value"] != value:
                session.write(_setting_change(product_type, setting, value))
            session.read_environment()
            return self._device(session.state, session.environment)

    def _require_device(self, device: dict) -> None:
        if self.configuration is None or device.get("id") != self.identifier:
            raise DysonError("This Dyson device is unavailable.")

    def _device(self, state: dict, environment: dict) -> dict:
        product_type = self.configuration["productType"]
        power = _power(product_type, state)
        temperature = _integer(environment.get("tact"), 2332, 3332)
        measured = [
            reading("temperature", "Temperature", round(temperature / 10 - 273.15, 1) if temperature is not None else None, "°C"),
            reading("humidity", "Humidity", _integer(environment.get("hact"), 0, 100), "%"),
            reading("pm25", "PM2.5", _particle_count(environment, "p25r", "pm25"), "µg/m³"),
            reading("pm10", "PM10", _particle_count(environment, "p10r", "pm10"), "µg/m³"),
            reading("hepaFilter", "HEPA filter", _integer(state.get("hflr"), 0, 100), "%"),
            reading("carbonFilter", "Carbon filter", _integer(state.get("cflr"), 0, 100), "%"),
        ]
        return {
            "id": self.identifier, "name": MODELS[product_type], "model": MODELS[product_type],
            "modelCode": product_type,
            "kind": device_kind(product_type),
            "state": {True: "on", False: "off", None: None}[power],
            "isReachable": True, "isOn": power,
            "capabilities": {"power": power is not None and product_type not in HEATER_MODELS,
                             "brightness": False, "color": False, "temperature": None},
            "readings": [item for item in measured if item is not None],
            "settings": _settings(product_type, state),
        }


def _power(product_type, state):
    if product_type in LEGACY_MODELS:
        return LEGACY_MODES.get(state.get("fmod"))
    return ON_OFF.get(state.get("fpwr"))


def _power_change(product_type, enabled):
    if product_type in LEGACY_MODELS:
        return {"fmod": "FAN" if enabled else "OFF"}
    return {"fpwr": "ON" if enabled else "OFF"}


def _settings(product_type, state):
    if product_type in HEATER_MODELS or _power(product_type, state) is None:
        return []
    settings = []
    speed = _integer(state.get("fnsp"), 1, 10)
    if speed is not None or state.get("fnsp") == "AUTO":
        settings.append(number("fanSpeed", "Fan speed", 1, 10, speed))
    if product_type in LEGACY_MODELS:
        # Changing the legacy mode is also a power command when the fan is off.
        if _power(product_type, state):
            settings.append(_toggle("autoMode", "Auto mode", state.get("fmod") == "AUTO"))
        oscillation = ON_OFF.get(state.get("oson"))
        if oscillation is not None:
            settings.append(_toggle("oscillation", "Oscillation", oscillation))
    else:
        automatic = ON_OFF.get(state.get("auto"))
        if automatic is not None:
            settings.append(_toggle("autoMode", "Auto mode", automatic))
    night = ON_OFF.get(state.get("nmod"))
    if night is not None:
        settings.append(_toggle("nightMode", "Night mode", night))
    return settings


def _setting_change(product_type, setting, value):
    if setting == "fanSpeed":
        return {**_power_change(product_type, True), "fnsp": f"{value:04d}"}
    if setting == "autoMode" and product_type in LEGACY_MODELS:
        return {"fmod": "AUTO" if value else "FAN"}
    field = {"autoMode": "auto", "nightMode": "nmod", "oscillation": "oson"}[setting]
    return {field: "ON" if value else "OFF"}


def _toggle(identifier, label, value):
    return {"id": identifier, "label": label, "kind": "toggle", "value": value}


def _integer(value, minimum, maximum):
    if type(value) is int:
        number_value = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}", value):
        number_value = int(value)
    else:
        return None
    return number_value if minimum <= number_value <= maximum else None


def _particle_count(environment, measured, fallback):
    result = _integer(environment.get(measured), 0, 9999)
    return result if result is not None else _integer(environment.get(fallback), 0, 9999)


class _DysonSession:
    """Short-lived MQTT v3.1 subscription with bounded device readback after writes."""

    def __init__(self, configuration):
        try:
            import paho.mqtt.client as mqtt
        except ImportError:
            raise DysonError("The Room Remote server is missing its Dyson MQTT runtime.") from None
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv31, reconnect_on_failure=False)
        self.client.connect_timeout = 3
        self.client.username_pw_set(configuration["serial"], configuration["credential"])
        self.address = configuration["address"]
        self.status_topic = f"{configuration['productType']}/{configuration['serial']}/status/current"
        self.command_topic = f"{configuration['productType']}/{configuration['serial']}/command"
        self.client.on_connect = self._connected
        self.client.on_subscribe = self._subscribed
        self.client.on_message = self._message
        self.state = {}
        self.environment = {}
        self._ready = False
        self._issue = None

    def __enter__(self):
        try:
            if self.client.connect(self.address, MQTT_PORT, keepalive=15) != 0:
                raise DysonError("The Dyson device did not accept a local MQTT connection.")
            self._wait(lambda: self._ready, 4, "The Dyson device did not accept a local MQTT connection.")
            self._publish("REQUEST-CURRENT-STATE")
            self._wait(lambda: bool(self.state), 4, "The Dyson device did not report state for that product type.")
            return self
        except DysonError:
            self.close()
            raise
        except (OSError, ValueError, RuntimeError):
            self.close()
            raise DysonError("The Dyson device could not be reached on the local network.") from None

    def __exit__(self, *_):
        self.close()

    def close(self):
        sock = self.client.socket()
        try:
            self.client.disconnect()
        except OSError:
            pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def read_environment(self):
        try:
            self._publish("REQUEST-PRODUCT-ENVIRONMENT-CURRENT-SENSOR-DATA")
            self._wait(lambda: bool(self.environment), 0.7)
        except DysonError:
            # Optional sensor data does not invalidate a confirmed product state.
            pass

    def write(self, changes):
        sent = self._publish("STATE-SET", changes)
        self._wait(sent.is_published, 2, "The Dyson device did not acknowledge the command.")
        self._publish("REQUEST-CURRENT-STATE")
        self._wait(lambda: all(self._matches(key, value) for key, value in changes.items()), 4,
                   "The Dyson device did not confirm the requested change.")

    def _matches(self, key, value):
        reported = self.state.get(key)
        if key == "fnsp":
            return _integer(reported, 1, 10) == int(value)
        return reported == value

    def _publish(self, message, changes=None):
        payload = {"msg": message, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if changes is not None:
            payload.update({"mode-reason": "LAPP", "data": changes})
        try:
            result = self.client.publish(self.command_topic, json.dumps(payload, separators=(",", ":")),
                                         qos=1 if changes is not None else 0)
        except (OSError, ValueError, RuntimeError):
            raise DysonError("The Dyson device lost its local MQTT connection.") from None
        if result.rc != 0:
            raise DysonError("The Dyson device lost its local MQTT connection.")
        return result

    def _wait(self, condition, timeout, timeout_message=None):
        deadline = time.monotonic() + timeout
        while not condition():
            if self._issue is not None:
                raise DysonError(self._issue)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if timeout_message:
                    raise DysonError(timeout_message)
                return
            try:
                status = self.client.loop(timeout=min(0.2, remaining))
            except (OSError, ValueError, RuntimeError):
                raise DysonError("The Dyson device lost its local MQTT connection.") from None
            if status != 0:
                raise DysonError(self._issue or "The Dyson device lost its local MQTT connection.")

    def _connected(self, client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            self._issue = "The Dyson device rejected the local credentials or MQTT connection."
        elif client.subscribe(self.status_topic)[0] != 0:
            self._issue = "The Dyson device did not allow a status subscription."

    def _subscribed(self, client, userdata, packet_id, reason_codes, properties):
        if any(reason.is_failure for reason in reason_codes):
            self._issue = "The Dyson device did not allow a status subscription."
        else:
            self._ready = True

    def _message(self, client, userdata, message):
        if message.topic != self.status_topic or message.retain or len(message.payload) > 32_768:
            return
        try:
            payload = json.loads(message.payload)
        except (ValueError, RecursionError):
            return
        if not isinstance(payload, dict):
            return
        kind = payload.get("msg")
        if kind in ("CURRENT-STATE", "STATE-CHANGE"):
            state = _reported_fields(payload.get("product-state"))
            if state and kind == "CURRENT-STATE":
                self.state = state
            elif state and self.state:
                self.state.update(state)
        elif kind == "ENVIRONMENTAL-CURRENT-SENSOR-DATA":
            self.environment = _reported_fields(payload.get("data"))


def _reported_fields(values):
    if not isinstance(values, dict):
        return {}
    fields = {}
    for key, value in values.items():
        if isinstance(value, list) and len(value) == 2:
            value = value[1]
        if type(value) in (str, int):
            fields[key] = value
    return fields
