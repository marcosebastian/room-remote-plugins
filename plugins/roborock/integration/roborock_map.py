"""Bounded rendering of a Roborock V1 map for display in Room Remote."""

from base64 import b64encode
from datetime import datetime, timezone
from io import BytesIO
from struct import unpack_from
import zlib


_MAX_ENCRYPTED_BYTES = 1024 * 1024
_MAX_MAP_BYTES = 2 * 1024 * 1024
_MAX_PNG_BYTES = 1024 * 1024
_MAX_SIDE = 1024
_MAX_BLOCKS = 128
_MAX_PARTS = 64
_MAX_PENDING_MAPS = 3


def bounded_map_channel(channel):
    from roborock.devices.rpc.v1_channel import RpcChannel

    # python-roborock 7.30.1's public map channel inflates its response without a size limit.
    # Reuse the SDK's MQTT, request/response matching and encryption, with a bounded decoder.
    decode = _bounded_map_decoder(channel._security_data)
    return RpcChannel(lambda: [channel._create_mqtt_rpc_strategy(decode)], channel._logger)


def _bounded_map_decoder(security):
    from roborock.exceptions import RoborockException
    from roborock.protocol import Utils
    from roborock.protocols.v1_protocol import MapResponse
    from roborock.roborock_message import RoborockMessageProtocol

    pending = {}
    endpoint = security.endpoint.encode()
    prefix = endpoint.ljust(8, b"\0")
    last = RoborockMessageProtocol.MAP_RESPONSE
    partial = RoborockMessageProtocol.MAP_RESPONSE_PART

    def decode_payload(payload):
        if not 40 <= len(payload) <= _MAX_ENCRYPTED_BYTES or payload[:8] != prefix:
            raise RoborockException("Invalid Roborock map frame.")
        try:
            compressed = Utils.decrypt_cbc(payload[24:], security.nonce)
            inflater = zlib.decompressobj(zlib.MAX_WBITS + 16)
            data = inflater.decompress(compressed, _MAX_MAP_BYTES + 1)
        except (ValueError, zlib.error):
            raise RoborockException("Could not decode the Roborock map.") from None
        if not data or len(data) > _MAX_MAP_BYTES or not inflater.eof or inflater.unused_data:
            raise RoborockException("The Roborock map exceeds the supported format or size.")
        return MapResponse(request_id=unpack_from("<H", payload, 16)[0], data=data)

    def decode(message):
        if message.protocol not in (last, partial):
            return None
        payload = message.payload
        if not isinstance(payload, bytes) or not 0 < len(payload) <= _MAX_ENCRYPTED_BYTES:
            raise RoborockException("Invalid Roborock map frame.")
        key = message.random, message.timestamp
        if message.protocol == last and key not in pending and payload.startswith(prefix):
            return decode_payload(payload)

        parts = pending.pop(key, {})
        parts[message.seq] = (message.protocol == last, payload)
        if len(parts) > _MAX_PARTS or sum(len(chunk) for _, chunk in parts.values()) > _MAX_ENCRYPTED_BYTES:
            raise RoborockException("The Roborock map exceeds the supported size.")
        first, final = min(parts), max(parts)
        if (parts[final][0] and final - first + 1 == len(parts) and parts[first][1].startswith(prefix)):
            return decode_payload(b"".join(parts[index][1] for index in range(first, final + 1)))
        pending[key] = parts
        if len(pending) > _MAX_PENDING_MAPS:
            del pending[next(iter(pending))]
        return None

    return decode


def _map_blocks(data):
    """Keep the floor image, route, dock, and robot pose; discard other map blocks."""
    from roborock.map.dynamic_blocks import iter_blocks

    if not isinstance(data, bytes) or not 20 <= len(data) <= _MAX_MAP_BYTES or not data.startswith(b"rr"):
        raise ValueError("Invalid Roborock map.")
    header_length = unpack_from("<H", data, 2)[0]
    if not 20 <= header_length <= min(128, len(data)):
        raise ValueError("Invalid Roborock map header.")
    geometry = {}
    for index, block in enumerate(iter_blocks(data, header_length)):
        if index >= _MAX_BLOCKS:
            raise ValueError("Too many blocks in the Roborock map.")
        size = len(block.payload)
        if block.block_type == 2:
            if not 16 <= len(block.extra_header) <= 56 or 2 in geometry:
                raise ValueError("Invalid Roborock map image.")
            top, left, height, width = unpack_from("<iiii", block.extra_header, len(block.extra_header) - 16)
            if (not 1 <= width <= _MAX_SIDE or not 1 <= height <= _MAX_SIDE or size != width * height
                    or abs(top) > 2048 or abs(left) > 2048):
                raise ValueError("The Roborock map image exceeds the supported dimensions.")
            geometry[2] = block
        elif block.block_type in (1, 8) and block.header_length == 8 and size in (8, 12):
            geometry.setdefault(block.block_type, block)
        elif block.block_type == 3 and block.header_length == 20 and 0 < size <= 65536 and size % 4 == 0:
            geometry.setdefault(3, block)
    if 2 not in geometry:
        raise ValueError("The Roborock map has no floor image.")
    position = None
    if pose := geometry.get(8):
        # The SDK looks up the vacuum's room from this pose before we can render it.
        # Drop out-of-bounds poses so a valid floor image can still be displayed.
        x, y = unpack_from("<ii", pose.payload)
        column, row = round(x / 50 - left), round(y / 50 - top)
        if 0 <= column < width and 0 <= row < height:
            position = (column, row)
        else:
            del geometry[8]
    return data[:header_length], geometry, width, position


def _map_geometry(data):
    header, blocks, _, _ = _map_blocks(data)
    return header + b"".join(block.encode() for block in blocks.values())


def room_segment(data):
    """Read the exact room pixel beneath the robot without rendering the map."""
    from vacuum_map_parser_roborock.image_parser import RoborockImageParser

    _, blocks, width, position = _map_blocks(data)
    if position is not None:
        return RoborockImageParser.get_room_at_pixel(blocks[2].payload, width, *position)


def render_map(identifier, data):
    from PIL import ImageDraw
    from roborock.map.map_parser import MapParser, MapParserConfig
    from vacuum_map_parser_base.config.drawable import Drawable

    config = MapParserConfig(show_background=False, map_scale=1, drawables=[Drawable.CHARGER, Drawable.PATH])
    parsed = MapParser(config).parse(_map_geometry(data))
    png = parsed.image_content if parsed else None
    if not isinstance(png, bytes) or not 33 <= len(png) <= _MAX_PNG_BYTES or png[:16] != b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR":
        raise ValueError("Invalid Roborock map image.")
    width, height = unpack_from(">II", png, 16)
    if not 1 <= width <= _MAX_SIDE or not 1 <= height <= _MAX_SIDE:
        raise ValueError("The Roborock map image exceeds the supported dimensions.")
    position_marked = False
    if (map_data := parsed.map_data) is not None and map_data.image is not None and map_data.vacuum_position is not None:
        image = map_data.image
        point = map_data.vacuum_position.to_img(image.dimensions).rotated(image.dimensions)
        x, y = round(point.x), round(point.y)
        if 0 <= x < width and 0 <= y < height:
            draw = ImageDraw.Draw(image.data)
            radius = max(8, round(max(width, height) / 32))
            draw.ellipse((x - radius, y - radius, x + radius, y + radius),
                         fill="#091525", outline="#ffffff", width=max(1, radius // 8))
            marker = round(radius * 0.65)
            draw.ellipse((x - marker, y - marker, x + marker, y + marker), fill="#47dcff")
            center = max(1, round(radius * 0.18))
            draw.ellipse((x - center, y - center, x + center, y + center), fill="#091525")
            output = BytesIO()
            image.data.save(output, format="PNG")
            if len(marked_png := output.getvalue()) <= _MAX_PNG_BYTES:
                png = marked_png
                position_marked = True
    snapshot = {
        "id": identifier, "imagePNG": b64encode(png).decode("ascii"), "width": width, "height": height,
        "updatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if position_marked:
        snapshot["hasRobotPosition"] = True
    return snapshot
