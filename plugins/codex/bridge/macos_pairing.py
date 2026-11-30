"""Present the Codex bridge setup code using macOS system tools."""

import fcntl
from hashlib import sha256
from hmac import compare_digest
import ipaddress
import os
import plistlib
import re
import socket
import ssl
import subprocess
import time


_QR_NAME = "Scan Codex Setup Code"
_SERVICE_FILENAME = "bridge-service.plist"
_QR_SCRIPT = """
ObjC.import('AppKit');
ObjC.import('CoreImage');

function run(argv) {
    const filter = $.CIFilter.filterWithName('CIQRCodeGenerator');
    filter.setValueForKey($.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile, 'inputMessage');
    filter.setValueForKey('M', 'inputCorrectionLevel');
    const qr = filter.outputImage;
    const white = $.CIImage.imageWithColor($.CIColor.whiteColor)
        .imageByCroppingToRect($.CGRectInset(qr.extent, -4, -4));
    const image = qr.imageByCompositingOverImage(white)
        .imageByApplyingTransform($.CGAffineTransformMakeScale(8, 8));
    const bitmap = $.NSBitmapImageRep.alloc.initWithCIImage(image);
    const png = bitmap.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
    if (!png.writeToFileAtomically($(argv[0]), true)) throw Error('Could not save the setup QR code.');
}
"""


def _is_lan_address(address):
    return (address.is_private and not address.is_loopback and not address.is_link_local
            and not address.is_unspecified and not address.is_multicast and not address.is_reserved)


def default_lan_address():
    try:
        route = subprocess.run(["/sbin/route", "-n", "get", "-inet", "default"],
                               text=True, capture_output=True, check=True, timeout=3).stdout
        interface = re.search(r"^\s*interface: ([\w.]+)\s*$", route, re.MULTILINE)
        if interface is None:
            raise ValueError
        result = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", interface[1]],
                                text=True, capture_output=True, check=True, timeout=3)
        address = ipaddress.IPv4Address(result.stdout.strip())
        if not _is_lan_address(address):
            raise ValueError
        return str(address)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError("Connect this Mac to the same network as Room Remote, or choose its address with --bind.") from None


def lan_address_for_server(host):
    if not host:
        return default_lan_address()
    host = host.lower().strip("[]").rstrip(".")
    if host in {"localhost", "::1"}:
        return "127.0.0.1"
    try:
        address = ipaddress.IPv4Address(host)
        if address.is_loopback:
            return "127.0.0.1"
        candidates = [str(address)]
    except ipaddress.AddressValueError:
        try:
            result = subprocess.run(["/usr/bin/dscacheutil", "-q", "host", "-a", "name", host],
                                    text=True, capture_output=True, check=True, timeout=2)
            candidates = re.findall(r"^\s*ip_address:\s*(\S+)\s*$", result.stdout, re.MULTILINE)
        except (OSError, subprocess.SubprocessError):
            candidates = []
    for candidate in candidates:
        try:
            target = ipaddress.IPv4Address(candidate)
            if not _is_lan_address(target):
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                route.connect((str(target), 8766))
                source = ipaddress.IPv4Address(route.getsockname()[0])
                if _is_lan_address(source):
                    return str(source)
        except (OSError, ValueError):
            continue
    return default_lan_address()


def _write_qr(code, path):
    subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", _QR_SCRIPT, str(path)],
                   input=code.encode("ascii"), capture_output=True, check=True, timeout=10)
    path.chmod(0o600)


def show_setup_code(code, directory):
    revision = sha256(code.encode("ascii")).hexdigest()[:12]
    qr = directory / f"{_QR_NAME}.{revision}.png"
    copied = False
    try:
        subprocess.run(["/usr/bin/pbcopy"], input=code.encode("ascii"), capture_output=True, check=True, timeout=3)
        copied = True
        print("Setup code copied. Open Plugins → Codex in Room Remote and choose Paste Setup Code.", flush=True)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        _write_qr(code, qr)
        subprocess.run(["/usr/bin/open", "-a", "Preview", str(qr)],
                       capture_output=True, check=True, timeout=10)
        for previous in directory.glob(f"{_QR_NAME}.*.png"):
            if previous != qr:
                previous.unlink(missing_ok=True)
        print("On iPhone or iPad, choose Scan QR Code in the Codex plugin.", flush=True)
    except (OSError, subprocess.SubprocessError):
        if not copied:
            raise RuntimeError("Could not copy or show a Codex setup code. Open Pair Codex from Finder.") from None


def _service(state):
    domain = f"gui/{os.getuid()}"
    name = "com.roomremote.codex-bridge." + sha256(os.fsencode(state.resolve())).hexdigest()[:16]
    return domain, name, f"{domain}/{name}"


def _launchctl(*arguments):
    return subprocess.run(["/bin/launchctl", *arguments], capture_output=True, timeout=8)


def _has_bridge_certificate(address, port, fingerprint):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=0.4) as connection:
            with context.wrap_socket(connection, server_hostname=address) as tls:
                certificate = tls.getpeercert(binary_form=True)
                return bool(certificate and compare_digest(sha256(certificate).hexdigest(), fingerprint))
    except OSError:
        return False


def start_background_bridge(state, arguments, address, port, fingerprint):
    domain, name, service = _service(state)
    manifest = state / _SERVICE_FILENAME
    definition = {
        "Label": name,
        "ProgramArguments": arguments,
        "RunAtLoad": True,
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": str(state / "bridge-error.log"),
    }
    with (state / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        loaded = _launchctl("print", service).returncode == 0
        if loaded and (not manifest.is_file() or plistlib.loads(manifest.read_bytes()) != definition):
            if _launchctl("bootout", service).returncode != 0:
                raise RuntimeError("Could not restart the Codex bridge for this network.")
            loaded = False
        if loaded:
            if not _has_bridge_certificate(address, port, fingerprint):
                _launchctl("kickstart", service)
        else:
            manifest.write_bytes(plistlib.dumps(definition))
            if _launchctl("bootstrap", domain, str(manifest)).returncode != 0:
                manifest.unlink(missing_ok=True)
                raise RuntimeError("Could not start the Codex bridge. Open Pair Codex from your Mac desktop.")

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if _has_bridge_certificate(address, port, fingerprint):
                return
            time.sleep(0.15)
        if not loaded and _launchctl("bootout", service).returncode == 0:
            manifest.unlink(missing_ok=True)
        raise RuntimeError("The Codex bridge could not open its local HTTPS port. Check bridge-error.log or stop the bridge and try again.")


def stop_background_bridge(state):
    if not state.is_dir():
        return
    if state.is_symlink() or state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise ValueError("Choose a bridge data directory that only your Mac user can access (chmod 700).")
    _, _, service = _service(state)
    with (state / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _launchctl("print", service).returncode == 0 and _launchctl("bootout", service).returncode != 0:
            raise RuntimeError("Could not stop the Codex bridge.")
        (state / _SERVICE_FILENAME).unlink(missing_ok=True)
        for qr in state.glob(f"{_QR_NAME}.*.png"):
            qr.unlink(missing_ok=True)
