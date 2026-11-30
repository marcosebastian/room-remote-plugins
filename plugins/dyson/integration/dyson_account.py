"""MyDyson account import followed by serial-matched local DNS-SD discovery."""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import re
from secrets import compare_digest, token_urlsafe
from threading import Lock
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .dyson import (MODELS, MQTT_PORT, SERIAL, DysonError, DysonProvider, device_identifier,
                    device_kind, normalize_device_profile, private_address)


# MyDyson mobile compatibility protocol, described by the libdyson working group.
ORIGIN = "https://appapi.cp.dyson.com"
PROVISION = "/v1/provisioningservice/application/Android/version"
USER_STATUS = "/v3/userregistration/email/userstatus"
EMAIL_AUTH = "/v3/userregistration/email/auth"
EMAIL_VERIFY = "/v3/userregistration/email/verify"
MANIFEST = "/v3/manifest"
LEGACY_MANIFEST = "/v2/provisioningservice/manifest"
_MAX_RESPONSE = 2_000_000
_MAX_LOCAL_PROFILES = 64
_EXPIRED = "This Dyson sign-in has expired. Request a new email code."
_UNAVAILABLE = "MyDyson could not complete sign-in. Try again shortly."
_RATE_LIMIT = "MyDyson is limiting requests. Wait a few minutes before trying again."
_EMAIL = re.compile(r"[^\s@\x00-\x20\x7f]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{1,8192}")
_SERVICE_TYPE = "_dyson_mqtt._tcp.local."
_MODEL_ALIASES = {
    "TP01": "475", "TP02": "475", "DP01": "469", "DP02": "469", "DP04": "520", "AM06": "520",
    "TP04": "438", "TP07": "438", "TP09": "438", "TP11": "438", "PC1": "438",
    "HP02": "455", "HP04": "527", "HP07": "527", "HP09": "527", "HP11": "527",
    "PH01": "358", "PH02": "358", "PH03": "358", "PH04": "358", "PH05": "358",
    "BP02": "664", "BP03": "664", "BP04": "664", "BP06": "664",
}

_RETAIL_MODEL_FAMILIES = {
    **_MODEL_ALIASES,
    "DP03": "469", "TP03": "475", "TP05": "438", "TP06": "438",
    "TP12": "438", "PC2": "438", "HP06": "527", "HP1": "527", "PH2": "358",
}


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class _DysonHTTPError(DysonError):
    def __init__(self, status):
        message = _RATE_LIMIT if status == 429 else _UNAVAILABLE
        if status in (400, 401, 403):
            message = "MyDyson rejected the sign-in details. Check the account country, password and code."
        super().__init__(message)
        self.status = status


def _request(method, path, *, parameters=None, body=None, token=None):
    suffix = "?" + urlencode(parameters) if parameters else ""
    data = json.dumps(body, ensure_ascii=True).encode() if body is not None else None
    request = Request(ORIGIN + path + suffix, method=method, data=data,
                      headers={"User-Agent": "android client", "Accept": "application/json"})
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with build_opener(_RejectRedirects()).open(request, timeout=8) as response:
            if response.status != 200:
                raise _DysonHTTPError(response.status)
            payload = response.read(_MAX_RESPONSE + 1)
        if len(payload) > _MAX_RESPONSE:
            raise ValueError
        return json.loads(payload)
    except HTTPError as error:
        error.close()
        raise _DysonHTTPError(error.code) from None
    except (URLError, OSError, ValueError, RecursionError):
        raise DysonError(_UNAVAILABLE) from None


@dataclass(repr=False)
class _Challenge:
    local_id: str
    upstream_id: str
    email: str
    expires: float
    attempts: int = 0
    retry_after: float = 0


class DysonAccountLogin:
    def __init__(self, transport=None):
        self._request = transport or _request
        self._lock = Lock()
        self._pending = None
        self._send_after = 0

    def begin(self, email: str, country: str = "US") -> str:
        if not isinstance(email, str) or len(email) > 254 or not _EMAIL.fullmatch(email.strip()):
            raise DysonError("Enter the email address for your MyDyson account.")
        if not isinstance(country, str) or not re.fullmatch(r"[A-Z]{2}", country.strip().upper()):
            raise DysonError("Enter the two-letter country code for your MyDyson account.")
        email, country = email.strip(), country.strip().upper()
        if country == "CN":
            raise DysonError("Mainland China MyDyson accounts use a mobile verification flow.")
        with self._lock:
            if monotonic() < self._send_after:
                raise DysonError("Wait before requesting another Dyson email code.")
            self._send_after = monotonic() + 30
            try:
                self._request("GET", PROVISION)
                status = self._request("POST", USER_STATUS, parameters={"country": country}, body={"email": email})
                if _object(status).get("accountStatus") != "ACTIVE":
                    raise DysonError("MyDyson could not find an active account for that email and country.")
                result = self._request("POST", EMAIL_AUTH, parameters={"country": country, "culture": "en-US"},
                                       body={"email": email})
            except _DysonHTTPError as error:
                if error.status == 429:
                    self._send_after = monotonic() + 120
                raise
            self._pending = None
            upstream_id = _object(result).get("challengeId")
            if not isinstance(upstream_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,160}", upstream_id):
                raise DysonError(_UNAVAILABLE)
            identifier = token_urlsafe(24)
            self._pending = _Challenge(identifier, upstream_id, email, monotonic() + 300)
            return identifier

    def finish(self, challenge_id: str, code: str, password: str) -> list[dict]:
        if not isinstance(challenge_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", challenge_id):
            raise DysonError(_EXPIRED)
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{4,8}", code.strip()):
            raise DysonError("Enter the numeric code from the MyDyson verification email.")
        if not isinstance(password, str) or not 1 <= len(password) <= 1024 or "\x00" in password:
            raise DysonError("Enter your MyDyson account password.")
        with self._lock:
            challenge = self._pending
            now = monotonic()
            if (challenge is None or not compare_digest(challenge.local_id, challenge_id)
                    or now >= challenge.expires or challenge.attempts >= 4):
                raise DysonError(_EXPIRED)
            if now < challenge.retry_after:
                raise DysonError("Wait a moment before submitting another Dyson code.")
            challenge.attempts += 1
            challenge.retry_after = now + 2
            try:
                self._request("GET", PROVISION)
                login = self._request("POST", EMAIL_VERIFY,
                                      body={"email": challenge.email, "challengeId": challenge.upstream_id,
                                            "otpCode": code.strip(), "password": password})
            except _DysonHTTPError as error:
                if error.status == 429:
                    challenge.retry_after = monotonic() + 60
                raise
            self._pending = None
        details = _object(login)
        token = details.get("token")
        if details.get("tokenType") != "Bearer" or not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise DysonError(_UNAVAILABLE)
        try:
            manifest = self._request("GET", MANIFEST, token=token)
        except _DysonHTTPError as error:
            if error.status != 404:
                raise
            manifest = self._request("GET", LEGACY_MANIFEST, token=token)
        profiles = _profiles(manifest)
        if not profiles:
            raise DysonError("MyDyson did not list a supported Wi-Fi fan or purifier on this account.")
        return profiles

    def cancel(self):
        with self._lock:
            self._pending = None


def _object(value):
    return value if isinstance(value, dict) else {}


def _profiles(manifest):
    if not isinstance(manifest, list):
        raise DysonError(_UNAVAILABLE)
    profiles = {}
    for record in manifest:
        row = _object(record)
        connection = _object(row.get("connectedConfiguration"))
        mqtt = _object(connection.get("mqtt"))
        encrypted = mqtt.get("localBrokerCredentials") or row.get("LocalCredentials")
        product_type = _product_type(row, connection, mqtt)
        serial = row.get("serialNumber") or row.get("Serial")
        if not product_type or not isinstance(serial, str) or not isinstance(encrypted, str):
            continue
        try:
            credential = _decrypt_local_credential(encrypted, serial)
            profile = normalize_device_profile(serial, product_type, credential)
        except _MissingCrypto:
            raise
        except (TypeError, ValueError, RecursionError, DysonError):
            continue
        name = _device_name(row.get("name") or row.get("Name"), profile["productType"])
        profile["name"] = name
        for candidate in (row.get("model"), row.get("type"), row.get("ProductType")):
            if model_code := _retail_model_code(candidate, profile["productType"]):
                profile["modelCode"] = model_code
                break
        profiles.setdefault(profile["serial"], profile)
    return list(profiles.values())


def _product_type(row, connection, mqtt):
    root = mqtt.get("mqttRootTopicLevel")
    if isinstance(root, str) and root:
        code = root.upper()
        return code if code in MODELS or code == "455A" else None
    candidate = row.get("ProductType") or row.get("type") or row.get("model")
    if not isinstance(candidate, str):
        return None
    candidate = candidate.upper()
    base = _MODEL_ALIASES.get(candidate, candidate)
    if base not in MODELS and base != "455A":
        return None
    if base in {"438", "527", "358"}:
        variant = row.get("variant")
        version = _object(connection.get("firmware")).get("version") or row.get("Version")
        suffix = base + variant.upper() if isinstance(variant, str) else None
        if suffix in MODELS:
            return suffix
        if isinstance(version, str):
            prefix = version[:4].upper()
            if prefix.startswith(base) and prefix in MODELS:
                return prefix
            if base == "358" and prefix == "ECG2":
                return "358E"
    return base


def _retail_model_code(value, product_type):
    if isinstance(value, str):
        code = value.strip().upper()
        family = _RETAIL_MODEL_FAMILIES.get(code)
        if family and product_type.startswith(family):
            return code
    return None


class _MissingCrypto(DysonError):
    pass


def _decrypt_local_credential(encrypted, serial):
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
    except ImportError:
        raise _MissingCrypto("This Room Remote server does not include the Dyson credential runtime.") from None
    if not 1 <= len(encrypted) <= 4096:
        raise ValueError
    cipher = AES.new(bytes(range(1, 33)), AES.MODE_CBC, iv=bytes(16))
    value = _object(json.loads(unpad(cipher.decrypt(base64.b64decode(encrypted, validate=True)), AES.block_size)))
    credential = value.get("apPasswordHash")
    embedded = value.get("serial")
    if embedded is not None and (not isinstance(embedded, str) or embedded.upper() != serial.upper()):
        raise ValueError
    if not isinstance(credential, str) or not re.fullmatch(r"[A-Za-z0-9+/]{86}==", credential):
        raise ValueError
    return credential


def _device_name(value, product_type):
    if isinstance(value, str):
        trimmed = value.strip()
        if 1 <= len(trimmed) <= 120 and trimmed.isprintable():
            return trimmed
    return MODELS[product_type]


def _normalized_profile(value):
    profile = normalize_device_profile(value["serial"], value["productType"], value["credential"])
    product_type = profile["productType"]
    return {**profile, "name": _device_name(value.get("name"), product_type),
            "modelCode": _retail_model_code(value.get("modelCode"), product_type) or product_type}


def local_device_profiles(setting):
    """Return only credentials for direct connections to the saved devices."""
    values = setting.get("dysonProfiles")
    if values is None:
        configuration = setting.get("configuration")
        values = [] if configuration is None else [DysonProvider.validate_configuration(configuration)]
    if not isinstance(values, list) or len(values) > _MAX_LOCAL_PROFILES:
        raise DysonError("Room Remote could not prepare the saved Dyson devices for this device.")

    profiles = {}
    for value in values:
        try:
            profile = _normalized_profile(value)
        except (AttributeError, KeyError, TypeError, DysonError):
            raise DysonError("Room Remote could not prepare the saved Dyson devices for this device.") from None
        identifier = device_identifier(profile["serial"])
        if identifier in profiles:
            raise DysonError("The saved Dyson connection contains duplicate devices.")
        profiles[identifier] = {"id": identifier, **profile}
    return list(profiles.values())


class DysonAccountProvider:
    def __init__(self, profiles):
        self._profiles = {}
        for value in profiles if isinstance(profiles, list) else ():
            try:
                profile = _normalized_profile(value)
                self._profiles[device_identifier(profile["serial"])] = profile
            except (AttributeError, KeyError, TypeError, DysonError):
                continue
        self._active = {}
        self._previous = {}
        self._known_services = {}
        self._misses = {}
        self.discovery_warning = None

    def validate_connection(self):
        if not self._profiles:
            raise DysonError("MyDyson did not list a supported Wi-Fi fan or purifier on this account.")
        return len(self._profiles)

    def initial_devices(self):
        return [self._display_row(identifier, profile) for identifier, profile in self._profiles.items()]

    def discover(self):
        serials = {value["serial"] for value in self._profiles.values()}
        addresses = _lan_addresses(serials, self._known_services) if serials else {}
        self._active = {}
        resolved = [(identifier, value, addresses[value["serial"]]) for identifier, value in self._profiles.items()
                    if value["serial"] in addresses]
        if resolved:
            with ThreadPoolExecutor(max_workers=min(8, len(resolved))) as pool:
                for result in pool.map(_probe_device, resolved):
                    if result is not None:
                        identifier, provider, row = result
                        self._active[identifier] = provider
                        self._previous[identifier] = row
        self._misses = {identifier: min(2, self._misses.get(identifier, 0) + 1)
                        for identifier in self._profiles if identifier not in self._active}
        rows = self.initial_devices()
        self.discovery_warning = ("Some Dyson devices are awaiting discovery. Power them on and make sure they are on "
                                  "the same local network as Room Remote Server.") if any(
            row["isReachable"] is False for row in rows) else None
        return rows

    def _display_row(self, identifier, profile):
        if identifier in self._previous:
            reachable = True if identifier in self._active else None if self._misses.get(identifier) == 1 else False
            return {**self._previous[identifier], "isReachable": reachable}
        product_type = profile["productType"]
        return {"id": identifier, "name": profile["name"], "model": MODELS[product_type],
                "modelCode": profile["modelCode"], "kind": device_kind(product_type), "isReachable": False,
                "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None}}

    def _provider(self, device):
        provider = self._active.get(device.get("id"))
        if provider is None:
            raise DysonError("This Dyson device is awaiting local discovery.")
        return provider

    def send(self, device, command):
        self._provider(device).send(device, command)

    def set_setting(self, device, setting, value):
        result = self._provider(device).set_setting(device, setting, value)
        identifier = device["id"]
        profile = self._profiles[identifier]
        result.update(name=profile["name"], modelCode=profile["modelCode"])
        self._previous[identifier] = result
        return result


def _probe_device(target):
    identifier, profile, address = target
    try:
        provider = DysonProvider({"address": address, "serial": profile["serial"],
                                  "productType": profile["productType"], "credential": profile["credential"]})
        row, = provider.discover()
        return identifier, provider, {**row, "name": profile["name"], "modelCode": profile["modelCode"]}
    except (OSError, ValueError, DysonError):
        return None


def _service_serial(name):
    suffix = "." + _SERVICE_TYPE
    if not isinstance(name, str) or len(name) > 255 or not name.lower().endswith(suffix):
        return None
    instance = name[:-len(suffix)]
    serial = instance.rsplit("_", 1)[-1].upper()
    return serial if SERIAL.fullmatch(serial) else None


def _lan_addresses(serials, known_services):
    try:
        return asyncio.run(asyncio.wait_for(_browse(serials, known_services), timeout=4))
    except (OSError, RuntimeError, ImportError, ValueError, TimeoutError):
        return {}


async def _browse(serials, known_services=None):
    from zeroconf import DNSQuestionType, InterfaceChoice, IPVersion, ServiceStateChange
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

    # A direct lookup by a previously resolved instance need not wait for another announcement.
    # Every lookup still proves a fresh matching private address before opening MQTT.
    names = {name: serial for serial, name in (known_services or {}).items() if serial in serials}

    def changed(zeroconf, service_type, name, state_change):
        serial = _service_serial(name)
        if service_type != _SERVICE_TYPE or serial not in serials:
            return
        if state_change == ServiceStateChange.Removed:
            names.pop(name, None)
        elif name in names or len(names) < 4 * len(serials):
            names[name] = serial

    async with AsyncZeroconf(interfaces=InterfaceChoice.All, ip_version=IPVersion.V4Only) as mdns:
        await mdns.zeroconf.async_wait_for_start()
        browser = AsyncServiceBrowser(mdns.zeroconf, _SERVICE_TYPE, handlers=[changed], question_type=DNSQuestionType.QM)
        try:
            await asyncio.sleep(2.5)
        finally:
            await browser.async_cancel()
        entries = list(names.items())
        records = await asyncio.gather(*(mdns.async_get_service_info(
            _SERVICE_TYPE, name, timeout=1000, question_type=DNSQuestionType.QM,
        ) for name, _ in entries))

    candidates = {}
    confirmed_names = {}
    for (name, expected_serial), record in zip(entries, records):
        if record is None or record.port != MQTT_PORT or _service_serial(record.name) != expected_serial:
            continue
        addresses = candidates.setdefault(expected_serial, set())
        for raw in record.parsed_addresses(IPVersion.V4Only):
            if address := private_address(raw):
                addresses.add(address)
                confirmed_names[expected_serial] = name
    # Conflicting advertisements stay offline instead of trying a credential against multiple hosts.
    resolved = {serial: next(iter(addresses)) for serial, addresses in candidates.items() if len(addresses) == 1}
    if known_services is not None:
        known_services.update({serial: confirmed_names[serial] for serial in resolved})
    return resolved
