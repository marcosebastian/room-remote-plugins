#!/usr/bin/env python3
"""Share active Codex chat titles with a paired Room Remote server."""

import argparse
from base64 import urlsafe_b64encode
from contextlib import ExitStack
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
from functools import partial
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Event, Thread
from time import time
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

DEFAULT_STATE = Path.home() / "Library/Application Support/Room Remote Codex"
MAX_RESPONSE_BYTES = 256 * 1024
HOSTED_STATUS_INTERVAL = 20
HOSTED_STATES = {"running", "waitingForInput", "waitingForApproval"}


def setup_code(endpoint, token, fingerprint):
    payload = {"endpoint": endpoint, "token": token, "fingerprint": fingerprint}
    encoded = urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return "Codex1." + encoded.decode("ascii").rstrip("=")


def bridge_identity(state):
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = state.lstat()
    if state.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Choose a bridge data directory that only your Mac user can access (chmod 700).")

    cert = state / "bridge.pem"
    key = state / "bridge-key.pem"
    token_path = state / "access-token"
    with (state / "identity.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not cert.is_file() or not key.is_file():
            with tempfile.TemporaryDirectory(dir=state) as scratch:
                new_cert = Path(scratch) / cert.name
                new_key = Path(scratch) / key.name
                subprocess.run(
                    ["/usr/bin/openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-sha256", "-days", "3650", "-subj", "/CN=Room Remote Codex Bridge",
                     "-keyout", str(new_key), "-out", str(new_cert)],
                    check=True, timeout=20, stdin=subprocess.DEVNULL, capture_output=True,
                )
                new_key.replace(key)
                new_cert.replace(cert)
        if not token_path.exists():
            with tempfile.NamedTemporaryFile(mode="w", dir=state, delete=False) as file:
                file.write(secrets.token_hex(32) + "\n")
            Path(file.name).replace(token_path)
        token = token_path.read_text(encoding="ascii").strip()

    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise ValueError("The bridge access-token file must contain 64 lowercase hexadecimal characters.")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))).hexdigest()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context, fingerprint, token


def hosted_status_config(state):
    path = state / "hosted-status.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 1024:
        raise ValueError("Use a private hosted-status.json file for the Codex bridge.")
    config = json.loads(path.read_bytes())
    if (not isinstance(config, dict) or set(config) != {"homeID", "key"}
            or not isinstance(config["homeID"], str) or str(UUID(config["homeID"])) != config["homeID"]
            or not isinstance(config["key"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", config["key"])):
        raise ValueError("The hosted Codex bridge configuration is invalid.")
    return config


def hosted_status(chats, home_id):
    try:
        activity = chats()
    except (OSError, RuntimeError, ValueError):
        return {"homeID": home_id, "available": False, "chats": []}
    if not isinstance(activity, list):
        return {"homeID": home_id, "available": False, "chats": []}
    rows = []
    latest_start = time() + 30
    for chat in activity:
        if not isinstance(chat, dict):
            continue
        state = chat.get("state")
        title = chat.get("title")
        if not isinstance(state, str) or state not in HOSTED_STATES or not isinstance(title, str):
            continue
        title = " ".join(title.split())
        title = "".join(character for character in title if character.isprintable()).strip()
        started_at = chat.get("startedAt")
        started_at = int(started_at) if type(started_at) in (int, float) and 1 <= started_at <= latest_start else None
        rows.append({"title": title[:180].strip() or "Untitled chat", "state": state, "startedAt": started_at})
    rows.sort(key=lambda chat: chat["state"] == "running")
    return {"homeID": home_id, "available": True, "chats": rows[:50]}


class HostedStatusNoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class HostedStatusPublisher:
    def __init__(self, config, chats):
        self.home_id = config["homeID"]
        self.url = f"https://{self.home_id}.homes.roomremote.com/v1/hosted/codex/activity"
        self.authorization = "Bearer " + config["key"]
        self.chats = chats
        self.stop = Event()
        self.thread = Thread(target=self.run, name="codex-hosted-status", daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=6)

    def publish(self):
        payload = hosted_status(self.chats, self.home_id)
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        request = Request(self.url, data=body, method="POST", headers={"Content-Type": "application/json"})
        request.add_unredirected_header("Authorization", self.authorization)
        with build_opener(HostedStatusNoRedirects()).open(request, timeout=5):
            pass

    def run(self):
        while not self.stop.is_set():
            try:
                self.publish()
            except (OSError, HTTPException, RuntimeError, ValueError):
                # The next short refresh retries. Do not log chat payloads or authorization.
                pass
            self.stop.wait(HOSTED_STATUS_INTERVAL)


class BridgeServer(HTTPServer):
    def __init__(self, address, tls_context, token, chats):
        self.tls_context = tls_context
        self.authorization = f"Bearer {token}".encode("ascii")
        self.chats = chats
        super().__init__(address, BridgeRequest)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(4)
        try:
            return self.tls_context.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


class BridgeRequest(BaseHTTPRequestHandler):
    server_version = "RoomRemoteCodex"
    sys_version = ""

    def do_GET(self):
        if self.path != "/v1/chats":
            self.send_json(404, b'{"error":"Unknown endpoint"}')
            return
        credentials = self.headers.get_all("Authorization", [])
        if len(credentials) != 1 or not hmac.compare_digest(
            credentials[0].encode("latin-1"), self.server.authorization,
        ):
            self.send_json(401, b'{"error":"Invalid bridge access token"}')
            return
        try:
            payload = json.dumps({"chats": self.server.chats()}, ensure_ascii=False).encode("utf-8")
            if len(payload) > MAX_RESPONSE_BYTES:
                raise RuntimeError("The Codex activity response is too large.")
        except (OSError, RuntimeError, ValueError):
            self.send_json(503, b'{"error":"Codex activity is unavailable on this Mac"}')
            return
        self.send_json(200, payload)

    def send_json(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


def listener_address(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as error:
        raise argparse.ArgumentTypeError("Enter this Mac’s IPv4 address.") from error
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise argparse.ArgumentTypeError("Use the Mac’s specific IPv4 address or 127.0.0.1.")
    return str(address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", type=listener_address,
                        help="IPv4 address of this Mac (default loopback, or the default LAN in pairing mode)")
    parser.add_argument("--port", type=int, default=18790)
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--codex-home", type=Path, default=Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")))
    parser.add_argument("--app-server-socket", type=Path,
                        help="Unix socket of the Codex App Server that owns the chats")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check local Codex availability without starting a listener")
    mode.add_argument("--pair", action="store_true", help="Start the Mac bridge and show a Room Remote setup code")
    mode.add_argument("--stop", action="store_true", help="Stop the background Mac bridge")
    parser.add_argument("--background", action="store_true", help="Keep the bridge running after pairing")
    parser.add_argument("--server-host", help="Paired Room Remote host used to choose this Mac’s network address")
    parser.add_argument("--emit-setup-code", action="store_true", help="Return the setup code through the calling app")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Choose a port from 1 through 65535.")
    if args.background and not args.pair:
        parser.error("Use --background with --pair.")
    if args.emit_setup_code and not args.background:
        parser.error("Use --emit-setup-code with --pair --background.")

    if args.stop:
        from macos_pairing import stop_background_bridge

        try:
            os.umask(0o077)
            stop_background_bridge(args.state_dir.expanduser().absolute())
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            print(str(error), file=sys.stderr)
            return 1
        print("The background Codex bridge is stopped.")
        return 0

    if args.app_server_socket is None:
        from desktop_activity import list_chats

        chats = partial(list_chats, args.codex_home.expanduser())
    else:
        from app_server_activity import list_chats

        chats = partial(list_chats, args.app_server_socket.expanduser())
    if args.check:
        try:
            count = len(chats())
        except RuntimeError as error:
            print(str(error), file=sys.stderr)
            return 1
        print(f"Codex activity is available. Active chats: {count}")
        return 0

    os.umask(0o077)
    state = args.state_dir.expanduser().absolute()
    try:
        bind = args.bind or "127.0.0.1"
        if args.pair:
            from macos_pairing import lan_address_for_server, show_setup_code

            bind = args.bind or lan_address_for_server(args.server_host)
            chats()
        context, fingerprint, token = bridge_identity(state)
        endpoint = f"https://{bind}:{args.port}"
        if args.background:
            from macos_pairing import start_background_bridge

            command = [sys.executable, "-B"]
            if args.emit_setup_code:
                command.extend(("-E", "-s"))
            command.extend((str(Path(__file__).resolve()), "--bind", bind, "--port", str(args.port),
                            "--state-dir", str(state), "--codex-home", str(args.codex_home.expanduser().absolute())))
            if args.app_server_socket is not None:
                command.extend(("--app-server-socket", str(args.app_server_socket.expanduser().absolute())))
            start_background_bridge(state, command, bind, args.port, fingerprint)
            code = setup_code(endpoint, token, fingerprint)
            if args.emit_setup_code:
                print(code, flush=True)
            else:
                show_setup_code(code, state)
                print("Codex Chats will keep running after this window closes.", flush=True)
            return 0
        with ExitStack() as services:
            server = services.enter_context(BridgeServer((bind, args.port), context, token, chats))
            try:
                hosted = hosted_status_config(state)
            except (OSError, ValueError, RecursionError):
                hosted = None
                print("Could not load the Codex bridge’s hosted status configuration.", file=sys.stderr)
            if hosted is not None:
                services.enter_context(HostedStatusPublisher(hosted, chats))
            if args.pair:
                with tempfile.TemporaryDirectory(prefix="pairing-", dir=state) as scratch:
                    show_setup_code(setup_code(endpoint, token, fingerprint), Path(scratch))
                    print("Keep this window open while Room Remote uses Codex Chats.", flush=True)
                    server.serve_forever()
            else:
                print(f"Bridge URL: {endpoint}\n"
                      f"Certificate SHA-256: {fingerprint}\n"
                      f"Access token file: {state / 'access-token'}", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Could not start the Room Remote Codex bridge: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
