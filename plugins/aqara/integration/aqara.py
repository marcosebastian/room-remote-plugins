"""Local Aqara bridges and accessories using the standard Matter clusters."""

from __future__ import annotations

from colorsys import hsv_to_rgb, rgb_to_hsv
from math import ceil, floor
import re
from time import monotonic, sleep

from .device_settings import choices, number, reading
from .matter_controller import (
    CLEANUP_RESERVE, DISCOVERY_TIMEOUT, INVENTORY_TIMEOUT,
    PAIRING_TIMEOUT, UNEXPECTED_RESPONSE, MatterError, MatterRequestError,
    connect_controller, controller_url, node_id, normalize_code, request,
)
from .provider_plugins import PluginConfigurationError, PluginField, ProviderPlugin
from .schedules import read_command, supports_command


_AQARA_VENDOR_ID = 0x115F  # Connectivity Standards Alliance vendor allocation.
_DESCRIPTOR = 0x001D
_BASIC_INFO = 0x0028
_BRIDGED_INFO = 0x0039
_ON_OFF = 0x0006
_LEVEL = 0x0008
_COLOR = 0x0300
_COVER = 0x0102
_ACCEPTED_COMMANDS = 0xFFF9
_LIGHT_TYPES = {0x0100, 0x0101, 0x010C, 0x010D}
_OUTLET_TYPES = {0x010A, 0x010B}
_SWITCH_TYPES = {0x010F, 0x0110}
_SENSOR_TYPES = {0x0015, 0x0043, 0x0106, 0x0107, 0x0302, 0x0307}
_COVER_TYPE = 0x0202
_AGGREGATOR_TYPE = 0x000E
_BRIDGED_NODE_TYPE = 0x0013
_MAX_ENDPOINTS = 254
_COVER_MOTIONS = {"open": (0, "upOrOpen"), "close": (1, "downOrClose"), "stop": (2, "stopMotion")}
_INVALID_CODE = "Enter a fresh Matter setup code from Aqara Home."
_PAIRING_TIMEOUT_MESSAGE = "Matter pairing took too long. Wait briefly and refresh before trying a fresh code."
_PAIRING_MESSAGES = {
    "invalid-payload": _INVALID_CODE,
    "not-discovered": "Room Remote could not find the Aqara device. Keep it on the NAS network and open a new Matter pairing window.",
    "passcode-mismatch": "The Aqara device rejected the code. Open a fresh Matter pairing window in Aqara Home.",
    "attestation-rejected": "Matter did not accept the Aqara device certificate. Check for a firmware update in Aqara Home.",
    "timeout": _PAIRING_TIMEOUT_MESSAGE,
}


def aqara_plugin(port: int) -> ProviderPlugin:
    return ProviderPlugin(
        "aqara", "Aqara", "Smart home", "lan",
        (PluginField("setupCode", "Matter setup code", "secret",
                     hint="In Aqara Home, open your hub or accessory, choose Matter sharing, and generate a new code. Keep it on the Room Remote server’s network while pairing."),),
        lambda configuration: AqaraProvider(configuration, port), AqaraProvider.validate_configuration,
        description="Pair supported Aqara hubs, lights, switches, sensors, and shades through Matter. A wired G410 can also stream video when RTSP is enabled in Aqara Home.",
        storage_fields=("nodeID",),
    )


class AqaraProvider:
    @staticmethod
    def validate_configuration(values):
        try:
            return {"setupCode": normalize_code(values.get("setupCode"), _INVALID_CODE)}
        except MatterError as error:
            raise PluginConfigurationError(str(error)) from None

    def __init__(self, configuration, port: int = 5581):
        self._url = controller_url(port)
        self._setup_code = configuration.get("setupCode")
        identifier = configuration.get("nodeID")
        self._node = None
        self._commissioned_here = False
        if identifier is not None:
            if not isinstance(identifier, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", identifier):
                raise ValueError("Invalid Aqara node ID.")
            self._node = node_id({"node_id": int(identifier)})
            if self._node is None:
                raise ValueError("Invalid Aqara node ID.")

    def validate_connection(self):
        try:
            return self._pair()
        except MatterError as error:
            raise PluginConfigurationError(str(error)) from None

    def has_saved_pairing(self):
        with connect_controller(self._url) as socket:
            return self._node in _node_ids(socket)

    def recover_existing_bridge(self):
        """Adopt an existing bridge pairing from this controller without commissioning."""
        try:
            with connect_controller(self._url) as socket:
                nodes = _call(socket, "get_nodes", {"only_available": True})
            if not isinstance(nodes, list):
                raise MatterError(UNEXPECTED_RESPONSE)
            matches = []
            for node in nodes:
                identifier = node_id(node)
                attributes = _attributes(node, identifier)
                if attributes is not None and node.get("available") is True and _is_bridge(node, attributes):
                    matches.append((identifier, node))
            if not matches:
                raise MatterError("No already-paired Aqara bridge is online. Check that the hub can reach this server.")
            if len(matches) != 1:
                raise MatterError("Several paired Aqara bridges are online. Leave only the hub you want to recover online, then try again.")
            self._node, node = matches[0]
            return len(_devices(node, self._node))
        except MatterError as error:
            raise PluginConfigurationError(str(error)) from None

    def _pair(self):
        code = normalize_code(self._setup_code, _INVALID_CODE)
        self._setup_code = None
        deadline = monotonic() + PAIRING_TIMEOUT
        pairing_deadline = deadline - CLEANUP_RESERVE
        with connect_controller(self._url) as socket:
            payload = _call(socket, "parse_onboarding_payload", {"code": code})
            _check_payload(payload)
            existing = _node_ids(socket)
            result = _call(socket, "commission_with_code", {
                "code": code, "network_only": True, "discovery_timeout_s": DISCOVERY_TIMEOUT,
            }, pairing_deadline)
            identifier = node_id(result)
            if identifier is None:
                raise MatterError(UNEXPECTED_RESPONSE)
            interview_deadline = min(pairing_deadline, monotonic() + INVENTORY_TIMEOUT)
            while True:
                attributes = _attributes(result, identifier)
                if attributes is not None:
                    vendor = attributes.get("0/40/2")
                    if type(vendor) is int and vendor != _AQARA_VENDOR_ID:
                        break
                    rows = _devices(result, identifier)
                    if result.get("available") is True and (rows or _is_bridge(result, attributes)):
                        self._node = identifier
                        self._commissioned_here = identifier not in existing
                        return len(rows)
                remaining = interview_deadline - monotonic()
                if remaining <= 0:
                    break
                sleep(min(.25, remaining))
                try:
                    result = _call(socket, "get_node", {"node_id": identifier}, interview_deadline)
                except MatterError:
                    break
        if identifier not in existing:
            try:
                with connect_controller(self._url) as socket:
                    _call(socket, "remove_node", {"node_id": identifier}, deadline)
            except MatterError:
                raise MatterError(
                    "Room Remote could not verify this Aqara device. Remove Room Remote under Matter in Aqara Home if it appears there."
                ) from None
        raise MatterError("Room Remote could not verify a compatible Aqara hub or device. Use its code from Aqara Home.")

    def configuration_for_storage(self):
        return {"nodeID": str(self._node)}

    def discover(self):
        if self._node is None:
            return []
        with connect_controller(self._url) as socket:
            node = _call(socket, "get_node", {"node_id": self._node})
        rows = _devices(node, self._node)
        attributes = _attributes(node, self._node)
        if attributes is not None and _is_bridge(node, attributes):
            model = _label(_value(attributes, 0, _BASIC_INFO, 3))
            name = _label(_value(attributes, 0, _BASIC_INFO, 5)) or model or "Aqara Matter Hub"
            online = node.get("available") is True
            rows.insert(0, {
                **_base_endpoint("hub", readings=[reading("matter-role", "Matter role", "Bridge")]),
                "id": f"aqara:{self._node}:0", "provider": "aqara", "name": name, "model": model,
                "isReachable": online, "state": "Online" if online else None, "address": None, "room": None,
            })
        return rows

    def forget_pairing(self):
        if self._node is None:
            return
        with connect_controller(self._url) as socket:
            if self._node not in _node_ids(socket):
                return
            node = _call(socket, "get_node", {"node_id": self._node})
            attributes = _attributes(node, self._node)
            if attributes is None or attributes.get("0/40/2") != _AQARA_VENDOR_ID:
                raise MatterError("Room Remote could not verify the saved Aqara device. Check Matter sharing in Aqara Home.")
            if node.get("available") is not True:
                raise MatterError("Bring your Aqara device online before disconnecting Matter in Room Remote.")
            _call(socket, "remove_node", {"node_id": self._node})

    def discard_unsaved_pairing(self):
        if self._commissioned_here:
            self.forget_pairing()

    def send(self, device, command):
        command = read_command(command)
        with connect_controller(self._url) as socket:
            endpoint, attributes, current = self._live_endpoint(socket, device["id"])
            if not supports_command(current, command):
                raise MatterError("The Aqara device no longer advertises that command.")
            cluster, name, payload = _light_invocation(endpoint, attributes, command)
            self._invoke(socket, endpoint, cluster, name, payload)

    def set_setting(self, device, setting, value):
        with connect_controller(self._url) as socket:
            endpoint, attributes, current = self._live_endpoint(socket, device["id"])
            if current["kind"] != "shade":
                raise MatterError("This Aqara device does not support shade controls.")
            if setting == "position" and type(value) is int and 0 <= value <= 100 and _accepts(attributes, endpoint, _COVER, 5):
                self._invoke(socket, endpoint, _COVER, "goToLiftPercentage", {"liftPercent100thsValue": (100 - value) * 100})
            elif setting == "motion" and isinstance(value, str) and value in _COVER_MOTIONS:
                command, name = _COVER_MOTIONS[value]
                if not _accepts(attributes, endpoint, _COVER, command):
                    raise MatterError("The Aqara shade does not advertise that command.")
                self._invoke(socket, endpoint, _COVER, name, {})
            else:
                raise MatterError("The Aqara shade does not support that setting.")

    def _live_endpoint(self, socket, identifier):
        node = _call(socket, "get_node", {"node_id": self._node})
        attributes = _attributes(node, self._node)
        if attributes is not None:
            for row in _devices(node, self._node):
                if row["id"] == identifier and row["isReachable"]:
                    return int(identifier.rsplit(":", 1)[1]), attributes, row
        raise MatterError("This Aqara device is offline or no longer available.")

    def _invoke(self, socket, endpoint, cluster, name, payload):
        _call(socket, "device_command", {
            "node_id": self._node, "endpoint_id": endpoint, "cluster_id": cluster,
            "command_name": name, "payload": payload,
        })


def _call(socket, command, arguments, deadline=None):
    try:
        return request(socket, command, arguments, deadline if deadline is not None else monotonic() + INVENTORY_TIMEOUT)
    except MatterRequestError as error:
        if command in {"commission_with_code", "parse_onboarding_payload"}:
            raise MatterError(_PAIRING_MESSAGES.get(error.reason, "Aqara pairing failed. Try a fresh code in Aqara Home.")) from None
        raise
    except TimeoutError:
        message = _PAIRING_TIMEOUT_MESSAGE if command == "commission_with_code" else "The Room Remote Matter controller did not respond in time."
        raise MatterError(message) from None


def _check_payload(payload):
    if isinstance(payload, dict) and payload.get("type") == "qr":
        entries = payload.get("payloads")
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise MatterError("Enter the Matter code for one Aqara hub or device at a time.")
        fields = entries[0]
    elif isinstance(payload, dict) and payload.get("type") == "manual":
        fields = payload
    else:
        raise MatterError(UNEXPECTED_RESPONSE)
    if fields.get("vendor_id") not in (None, _AQARA_VENDOR_ID):
        raise MatterError("This Matter code did not come from Aqara. Use a fresh code in Aqara Home.")


def _node_ids(socket):
    nodes = _call(socket, "get_nodes", {"only_available": False})
    if not isinstance(nodes, list):
        raise MatterError(UNEXPECTED_RESPONSE)
    identifiers = {node_id(node) for node in nodes}
    if None in identifiers:
        raise MatterError(UNEXPECTED_RESPONSE)
    return identifiers


def _attributes(node, identifier):
    if identifier is not None and node_id(node) == identifier and isinstance(node.get("attributes"), dict):
        return node["attributes"]
    return None


def _part_ids(attributes):
    values = attributes.get("0/29/3")
    if not isinstance(values, list) or len(values) > _MAX_ENDPOINTS:
        return ()
    return sorted({value for value in values if type(value) is int and 1 <= value < 65535})


def _device_types(attributes, endpoint):
    values = _value(attributes, endpoint, _DESCRIPTOR, 0)
    return {item["0"] for item in values if isinstance(item, dict) and type(item.get("0")) is int} if isinstance(values, list) else set()


def _is_bridge(node, attributes):
    return attributes.get("0/40/2") == _AQARA_VENDOR_ID and node.get("is_bridge") is True and any(
        _AGGREGATOR_TYPE in _device_types(attributes, endpoint) for endpoint in _part_ids(attributes)
    )


def _value(attributes, endpoint, cluster, attribute):
    return attributes.get(f"{endpoint}/{cluster}/{attribute}")


def _accepts(attributes, endpoint, cluster, *commands):
    values = _value(attributes, endpoint, cluster, _ACCEPTED_COMMANDS)
    return isinstance(values, list) and all(command in values for command in commands)


def _bounded(value, low, high):
    return value if type(value) is int and low <= value <= high else None


def _label(value):
    return value.strip()[:150] if isinstance(value, str) and value.isprintable() and value.strip() else None


def _devices(node, identifier):
    attributes = _attributes(node, identifier)
    if attributes is None or attributes.get("0/40/2") != _AQARA_VENDOR_ID:
        return []
    bridge = node.get("is_bridge") is True
    rows = []
    for endpoint in _part_ids(attributes):
        types = _device_types(attributes, endpoint)
        if bridge and _BRIDGED_NODE_TYPE not in types and _value(attributes, endpoint, _BRIDGED_INFO, 17) is None:
            continue
        row = _endpoint(attributes, endpoint, types)
        if row is None:
            continue
        bridged = bridge or _BRIDGED_NODE_TYPE in types
        info_endpoint, info_cluster = (endpoint, _BRIDGED_INFO) if bridged else (0, _BASIC_INFO)
        model = _label(_value(attributes, info_endpoint, info_cluster, 3))
        name = _label(_value(attributes, info_endpoint, info_cluster, 5)) or model
        online = node.get("available") is True and _value(attributes, endpoint, _BRIDGED_INFO, 17) is not False
        rows.append({
            "id": f"aqara:{identifier}:{endpoint}", "provider": "aqara",
            "name": name or f"Aqara {row['kind']} {endpoint}", "model": model,
            "isReachable": online, "address": None, "room": None, **row,
        })
    return rows


def _endpoint(attributes, endpoint, types):
    if types & _LIGHT_TYPES:
        return _power_endpoint(attributes, endpoint, "light")
    if types & _OUTLET_TYPES:
        return _power_endpoint(attributes, endpoint, "outlet")
    if types & _SWITCH_TYPES:
        return _power_endpoint(attributes, endpoint, "switch")
    if _COVER_TYPE in types:
        return _cover_endpoint(attributes, endpoint)
    if types & _SENSOR_TYPES:
        readings = _sensor_readings(attributes, endpoint, types)
        return _base_endpoint("sensor", readings=readings) if readings else None
    return None


def _base_endpoint(kind, *, readings=None, settings=None):
    return {
        "kind": kind, "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None, "brightness": None, "color": None, "kelvin": None, "state": None,
        "readings": readings or [], "settings": settings or [],
    }


def _power_endpoint(attributes, endpoint, kind):
    state = _value(attributes, endpoint, _ON_OFF, 0)
    power = _accepts(attributes, endpoint, _ON_OFF, 0, 1)
    if type(state) is not bool and not power:
        return None
    row = _base_endpoint(kind)
    row["capabilities"]["power"] = power
    if type(state) is bool:
        row["isOn"] = state
        row["state"] = "on" if state else "off"
    if kind != "light":
        return row
    level = _bounded(_value(attributes, endpoint, _LEVEL, 0), 0, 254)
    row["brightness"] = round(level * 100 / 254) if level is not None else None
    row["capabilities"]["brightness"] = _accepts(attributes, endpoint, _LEVEL, 0)
    minimum = _bounded(_value(attributes, endpoint, _COLOR, 0x400B), 1, 1000)
    maximum = _bounded(_value(attributes, endpoint, _COLOR, 0x400C), 1, 1000)
    if minimum is not None and maximum is not None and minimum <= maximum and _accepts(attributes, endpoint, _COLOR, 0x0A):
        limits = max(1000, ceil(1000000 / maximum)), min(20000, floor(1000000 / minimum))
        if limits[0] <= limits[1]:
            row["capabilities"]["temperature"] = limits
    mode = _value(attributes, endpoint, _COLOR, 8)
    white = _bounded(_value(attributes, endpoint, _COLOR, 7), 1, 1000)
    if mode == 2 and white is not None:
        row["kelvin"] = round(1000000 / white)
    row["capabilities"]["color"] = _accepts(attributes, endpoint, _COLOR, 6)
    hue = _bounded(_value(attributes, endpoint, _COLOR, 0), 0, 254)
    saturation = _bounded(_value(attributes, endpoint, _COLOR, 1), 0, 254)
    if mode == 0 and hue is not None and saturation is not None:
        rgb = hsv_to_rgb(hue / 254, saturation / 254, 1)
        row["color"] = dict(zip(("red", "green", "blue"), [round(value * 255) for value in rgb]))
    return row


def _light_invocation(endpoint, attributes, command):
    kind, value = command["type"], command["value"]
    if kind == "power":
        return _ON_OFF, "on" if value else "off", {}
    options = {"transitionTime": 0, "optionsMask": 0, "optionsOverride": 0}
    if kind == "brightness":
        minimum = _bounded(_value(attributes, endpoint, _LEVEL, 2), 0, 254)
        maximum = _bounded(_value(attributes, endpoint, _LEVEL, 3), 1, 254)
        level = min(maximum or 254, max(minimum or 1, round(value * 254 / 100)))
        return _LEVEL, "moveToLevel", {"level": level, **options}
    if kind == "temperature":
        return _COLOR, "moveToColorTemperature", {"colorTemperatureMireds": round(1000000 / value), **options}
    hue, saturation, _ = rgb_to_hsv(value["red"] / 255, value["green"] / 255, value["blue"] / 255)
    return _COLOR, "moveToHueAndSaturation", {"hue": round(hue * 254), "saturation": round(saturation * 254), **options}


def _cover_endpoint(attributes, endpoint):
    raw = _bounded(_value(attributes, endpoint, _COVER, 14), 0, 10000)
    position = 100 - round(raw / 100) if raw is not None else None
    readings = [reading("position", "Open position", position, "%")] if position is not None else []
    settings = []
    if _accepts(attributes, endpoint, _COVER, 5):
        settings.append({**number("position", "Open position", 0, 100, position, unit="%"), "confirm": True})
    motions = [name for name, (command, _) in _COVER_MOTIONS.items() if _accepts(attributes, endpoint, _COVER, command)]
    if cover := choices("motion", "Shade movement", motions, confirm=True):
        settings.append(cover)
    if readings or settings:
        return _base_endpoint("shade", readings=readings, settings=settings)
    return None


def _sensor_readings(attributes, endpoint, types):
    rows = []
    for cluster, identifier, name, minimum, maximum, unit, convert in (
        (0x0402, "temperature", "Temperature", -27315, 32767, "°C", lambda raw: raw / 100),
        (0x0405, "humidity", "Humidity", 0, 10000, "%", lambda raw: raw / 100),
        (0x0400, "illuminance", "Illuminance", 0, 65534, "lux", lambda raw: round(10 ** ((raw - 1) / 10000), 2) if raw else 0),
        (0x0406, "occupancy", "Occupancy", 0, 255, None, lambda raw: bool(raw & 1)),
    ):
        raw = _bounded(_value(attributes, endpoint, cluster, 0), minimum, maximum)
        if raw is not None:
            rows.append(reading(identifier, name, convert(raw), unit))
    state = _value(attributes, endpoint, 0x0045, 0)
    if type(state) is bool:
        if 0x0043 in types:
            rows.append(reading("leak", "Water leak", state))
        elif 0x0015 in types:
            rows.append(reading("contact", "Contact", "Closed" if state else "Open"))
    return rows
