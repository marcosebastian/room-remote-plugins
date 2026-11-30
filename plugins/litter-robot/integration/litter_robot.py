"""Whisker account inventory and individual Litter-Robot clean-cycle controls."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
import hashlib
import math
import re
from time import monotonic

from .device_settings import reading
from .provider_plugins import PluginConfigurationError


_EMAIL = re.compile(r"[^\s@\x00-\x20\x7f]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_TOKEN_FIELDS = frozenset({"access_token", "id_token", "refresh_token"})
_INPUT_FIELDS = frozenset({"email", "password"})
_API_HOSTS = frozenset({"v2.api.whisker.iothings.site", "lr4.iothings.site", "ub.prod.iothings.site"})
_MODEL_NUMBERS = {"Litter-Robot 3": 3, "Litter-Robot 4": 4, "Litter-Robot 5": 5, "Litter-Robot 5 Pro": 5}


class LitterRobotError(PluginConfigurationError):
    """A safe status message without account, token, or upstream response details."""


class LitterRobotProvider:
    def __init__(self, configuration):
        self._credentials = None
        self._tokens = None
        if isinstance(configuration, dict) and set(configuration) == _TOKEN_FIELDS:
            self._tokens = _tokens(configuration)
        elif configuration is not None:
            self._credentials = self.validate_configuration(configuration)
        self._rows = []
        self._update_after = 0.0
        self._cycle_again_at = {}
        self.discovery_warning = None

    @staticmethod
    def validate_configuration(configuration):
        if not isinstance(configuration, dict) or set(configuration) != _INPUT_FIELDS:
            raise LitterRobotError("Enter your Whisker account email and password.")
        email, password = configuration["email"], configuration["password"]
        if not isinstance(email, str) or len(email) > 254 or not _EMAIL.fullmatch(email.strip()):
            raise LitterRobotError("Enter the email address you use in the Whisker app.")
        if not isinstance(password, str) or not 1 <= len(password) <= 1024 or not password.isprintable():
            raise LitterRobotError("Enter your Whisker account password.")
        return {"email": email.strip(), "password": password}

    def validate_connection(self):
        rows = self.discover()
        if not rows:
            raise LitterRobotError("Whisker did not return a supported Litter-Robot. Add it in the Whisker app first.")
        return len(rows)

    def configuration_for_storage(self):
        if self._tokens is None:
            raise LitterRobotError("Sign in to Whisker before saving this connection.")
        return self._tokens.copy()

    def discover(self):
        if self._credentials is None and self._tokens is None:
            return []
        if monotonic() >= self._update_after:
            self._rows = self._run()
            self._update_after = monotonic() + 20
        return [self._without_pending_action(row) for row in self._rows]

    def set_setting(self, device, setting, value):
        identifier = device.get("id")
        if setting != "cleanCycle" or value is not None or not isinstance(identifier, str):
            raise LitterRobotError("This Litter-Robot action is unavailable.")
        if self._cycle_again_at.get(identifier, 0) > monotonic():
            raise LitterRobotError("A clean cycle was just requested. Check the device status before trying again.")
        updated = self._run(cycle_id=identifier)
        self._rows = [updated if row["id"] == identifier else row for row in self._rows]
        self._update_after = 0
        return self._without_pending_action(updated)

    def _run(self, *, cycle_id=None):
        try:
            return asyncio.run(self._operate(cycle_id))
        except LitterRobotError:
            raise
        except Exception:
            raise LitterRobotError("Whisker could not complete this request. Check your account in the Whisker app.") from None

    async def _operate(self, cycle_id):
        async with _whisker_account(self._tokens, self._credentials) as account:
            self._tokens = _tokens(account.session.tokens)
            self._credentials = None
            robots = {}
            for robot in account.robots:
                identifier = _identifier(robot)
                if identifier is not None:
                    robots.setdefault(identifier, robot)
            if cycle_id is None:
                return [_row(identifier, robot) for identifier, robot in robots.items()]

            robot = robots.get(cycle_id)
            if robot is None:
                raise LitterRobotError("Whisker did not return this Litter-Robot.")
            await robot.refresh()
            if not _ready_to_clean(robot):
                raise LitterRobotError("The Litter-Robot must be online and ready to start a clean cycle.")
            # An upstream timeout can leave the command outcome uncertain. Avoid immediate duplicate cycles.
            self._cycle_again_at[cycle_id] = monotonic() + 20
            if await robot.start_cleaning() is not True:
                raise LitterRobotError("Whisker did not accept the clean-cycle request.")
            return _row(cycle_id, robot)

    def _without_pending_action(self, row):
        identifier = row["id"]
        if self._cycle_again_at.get(identifier, 0) > monotonic():
            return {**row, "settings": []}
        self._cycle_again_at.pop(identifier, None)
        return row


def _tokens(value):
    if (not isinstance(value, dict) or not _TOKEN_FIELDS.issubset(value)
            or any(not isinstance(value[key], str) or not re.fullmatch(r"[!-~]{1,4096}", value[key])
                   for key in _TOKEN_FIELDS)):
        raise LitterRobotError("Whisker did not issue a reusable session. Sign in again.")
    return {key: value[key] for key in _TOKEN_FIELDS}


@asynccontextmanager
async def _whisker_account(tokens, credentials):
    try:
        from aiohttp import ClientSession, ClientTimeout, TraceConfig
        from pylitterbot import Account, LitterRobot3, LitterRobot4, LitterRobot5
    except ImportError:
        raise LitterRobotError("This Room Remote server does not include the Whisker runtime.") from None

    trace = TraceConfig()
    trace.on_request_start.append(_check_origin)
    trace.on_request_redirect.append(_reject_redirect)
    async with ClientSession(timeout=ClientTimeout(total=7), trace_configs=[trace], trust_env=False) as transport:
        account = Account(token=tokens, websession=transport, robot_types=(LitterRobot3, LitterRobot4, LitterRobot5))
        # The SDK class-level asyncio lock may be shared across account loops otherwise.
        account.session._lock = asyncio.Lock()
        username = credentials["email"] if credentials else None
        account.session._user = await asyncio.to_thread(_cognito, tokens, username)
        try:
            async with asyncio.timeout(28):
                await account.connect(username=username, password=credentials["password"] if credentials else None,
                                      load_robots=True, load_pets=False, subscribe_for_updates=False)
            yield account
        finally:
            await account.disconnect()


def _cognito(tokens, username):
    from botocore import UNSIGNED
    from botocore.config import Config
    from pycognito import Cognito
    from pylitterbot.session import LitterRobotSession
    from pylitterbot.utils import decode

    pool = decode(LitterRobotSession.USER_POOL_ID)
    region = pool.partition("_")[0]
    return Cognito(pool, decode(LitterRobotSession.CLIENT_ID), username=username,
                   botocore_config=Config(signature_version=UNSIGNED, connect_timeout=4, read_timeout=5,
                                          retries={"total_max_attempts": 1}),
                   boto3_client_kwargs={"endpoint_url": f"https://cognito-idp.{region}.amazonaws.com"}, **(tokens or {}))


async def _check_origin(_session, _context, params):
    url = params.url
    if (url.scheme != "https" or url.host not in _API_HOSTS or url.port != 443
            or url.user is not None or url.password is not None):
        raise LitterRobotError("Whisker returned an unexpected API address.")


async def _reject_redirect(_session, _context, _params):
    raise LitterRobotError("Whisker redirected the account request unexpectedly.")


def _identifier(robot):
    model, serial = robot.model, robot.serial
    if model not in _MODEL_NUMBERS or not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9_-]{4,100}", serial):
        return None
    return "litter-robot:" + hashlib.sha256(serial.upper().encode()).hexdigest()[:24]


def _ready_to_clean(robot):
    return (robot.is_online is True and robot.is_on is True and robot.status.name == "READY"
            and robot.is_sleeping is False and robot.is_waste_drawer_full is False)


def _row(identifier, robot):
    model = robot.model
    family = _MODEL_NUMBERS[model]
    data = robot.to_dict()
    state = data.get("state") if family == 5 else data
    if not isinstance(state, dict):
        state = {}
    drawer, litter, cycles = None, None, None
    if family == 3:
        cycles = _range(state.get("cycleCount"), 0, 100_000_000)
        capacity = _range(state.get("cycleCapacity"), 1, 1000)
        if cycles is not None and capacity is not None:
            drawer = round(min(100, 100 * cycles / capacity), 1)
    if family == 4:
        drawer = _range(state.get("DFILevelPercent"), 0, 100)
        proportion = _range(state.get("litterLevelPercentage"), 0, 1)
        if proportion is not None:
            litter = round(proportion * 100, 1)
    if family == 5:
        drawer = _range(state.get("dfiLevelPercent"), 0, 100)
        litter = _range(state.get("litterLevelPercent"), 0, 100)
    if family in (4, 5):
        cycles = _range(state.get("odometerCleanCycles"), 0, 100_000_000)

    reachable = robot.is_online is True
    status = robot.status_text if reachable else "Offline"
    name = robot.name
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120 or not name.isprintable():
        name = model
    measured = [reading("wasteDrawer", "Waste drawer", drawer, "%"),
                reading("litterLevel", "Litter level", litter, "%"),
                reading("cleanCycles", "Clean cycles", cycles)]
    try:
        seen = robot.last_seen
    except (TypeError, ValueError, OSError, OverflowError):
        seen = None
    if isinstance(seen, datetime) and seen.tzinfo is not None:
        measured.append(reading("lastSeen", "Last seen", seen.isoformat()))
    settings = [{"id": "cleanCycle", "label": "Start Clean Cycle", "kind": "action", "confirm": True}]
    return {"id": identifier, "name": name.strip(), "kind": "litterrobot", "model": model,
            "state": status, "isReachable": reachable, "isOn": robot.is_on if reachable else None,
            "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
            "readings": [item for item in measured if item is not None], "settings": settings if _ready_to_clean(robot) else []}


def _range(value, minimum, maximum):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,6})?", value):
        value = float(value) if "." in value else int(value)
    return value if type(value) in (int, float) and math.isfinite(value) and minimum <= value <= maximum else None
