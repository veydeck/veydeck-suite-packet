"""逐条读取 PCAP 和 PCAPNG，校验记录边界并保存可随机访问的原始字节位置。"""

from collections.abc import Iterator
from pathlib import Path
from struct import unpack, unpack_from
from typing import BinaryIO, NamedTuple

# 限制单个畸形记录的内存开销，不限制文件中的记录数。
MAX_FRAME = 4 * 1024 * 1024
SECTION = b"\x0a\x0d\x0d\x0a"
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureError(ValueError):
    """文件结构无效，已校验的前缀仍可提供给用户。"""


class Frame(NamedTuple):
    """offset 指向帧的首字节，不含包头或对齐填充。"""

    offset: int
    data: bytes
    linktype: int
    timestamp: float | None


class Interface(NamedTuple):
    """同一文件不同节的接口编号从零重新开始。"""

    linktype: int
    snaplen: int
    resolution: int
    time_offset: int


def read_exact(file: BinaryIO, length: int) -> bytes:
    """将短读视为截断，防止损坏的尾包被计入完整解析。"""
    if not 0 <= length <= MAX_FRAME:
        raise CaptureError("单条记录超过 4 MiB 或长度无效")
    data = file.read(length)
    if len(data) != length:
        raise CaptureError("抓包文件记录不完整")
    return data


def _interface(file: BinaryIO, end: int, order: str) -> Interface:
    """读取接口时间精度和秒偏移，跳过其他可选字段。"""
    if end - file.tell() < 8:
        raise CaptureError("接口描述块不完整")
    link, snaplen = unpack(order + "H2xI", read_exact(file, 8))
    resolution, offset = 1_000_000, 0
    while file.tell() < end:
        code, size = unpack(order + "HH", read_exact(file, 4))
        if file.tell() + size + (-size) % 4 > end:
            raise CaptureError("接口选项长度无效")
        if not code:
            break
        value = read_exact(file, size)
        if code == 9 and size != 1 or code == 14 and size != 8:
            raise CaptureError("接口时间选项长度无效")
        if code == 9:
            resolution = (2 if value[0] & 128 else 10) ** (value[0] & 127)
        elif code == 14:
            offset = unpack(order + "q", value)[0]
        file.seek((-size) % 4, 1)
    return Interface(link, snaplen, resolution, offset)


def _blocks(file: BinaryIO, size: int) -> Iterator[Frame]:
    """解析节、接口和三种包块，并逐块验证长度副本。"""
    order = "<"
    interfaces: list[Interface] = []
    while file.tell() < size:
        start = file.tell()
        header = read_exact(file, 12)
        section = header[:4] == SECTION
        if section:
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(
                header[8:], ""
            )
            if not order:
                raise CaptureError("PCAPNG 节字节序无效")
            interfaces.clear()
        kind, length, first = unpack(order + "III", header)
        end = start + length - 4
        if length < (28 if section else 12) or length % 4 or end + 4 > size:
            raise CaptureError("PCAPNG 块长度无效")
        frame = None
        if kind == 1:
            if len(interfaces) >= 65536:
                raise CaptureError("单节接口数超过限制")
            file.seek(start + 8)
            interfaces.append(_interface(file, end, order))
        elif kind in (2, 3, 6):
            if length < (16 if kind == 3 else 32):
                raise CaptureError("包块头不完整")
            number = 0 if kind == 3 else first
            if kind == 2:
                number = unpack_from(order + "H", header, 8)[0]
            if number >= len(interfaces):
                raise CaptureError("包块引用未知接口")
            interface = interfaces[number]
            timestamp = None
            if kind == 3:
                captured = min(first, interface.snaplen or first)
            else:
                high, low, captured, _ = unpack(order + "IIII", read_exact(file, 16))
                timestamp = (
                    (high << 32) | low
                ) / interface.resolution + interface.time_offset
            offset = file.tell()
            if offset + captured + (-captured) % 4 > end:
                raise CaptureError("包数据超出块边界")
            frame = Frame(
                offset, read_exact(file, captured), interface.linktype, timestamp
            )
        file.seek(end)
        if read_exact(file, 4) != header[4:8]:
            raise CaptureError("PCAPNG 块尾长度不一致")
        if frame is not None:
            yield frame


def frames(path: Path) -> Iterator[Frame]:
    """通过文件头识别格式，严格区分自然结束和不完整记录。"""
    with path.open("rb") as file:
        magic = read_exact(file, 4)
        if magic == SECTION:
            file.seek(0)
            yield from _blocks(file, path.stat().st_size)
            return
        if magic not in MAGIC:
            raise CaptureError("无法识别 PCAP 文件头")
        order, precision = MAGIC[magic]
        linktype = unpack_from(order + "I", read_exact(file, 20), 16)[0] & 0xFFFF
        while header := file.read(16):
            if len(header) != 16:
                raise CaptureError("包记录头不完整")
            seconds, fraction, length, _ = unpack(order + "IIII", header)
            yield Frame(
                file.tell(),
                read_exact(file, length),
                linktype,
                seconds + fraction / precision,
            )
