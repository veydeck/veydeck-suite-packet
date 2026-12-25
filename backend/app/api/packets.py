"""按已提交的索引范围浏览、按需读取详情及分段追踪双向会话。"""

from typing import BinaryIO

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.models import PacketSummary as Packet
from app.models.models import PcapFile
from app.schemas.schemas import (
    FollowStreamResponse,
    PacketDetailResponse,
    PacketListResponse,
)
from app.services.capture_reader import read_exact
from app.services.packet_detail import bytes_to_escaped_string, packet_to_detail
from app.services.packet_utils import get_transport_payload_bytes, parse_raw_packet

router = APIRouter()


def _file(db: Session, pcap_id: str) -> PcapFile:
    """重建索引期间仅允许查询当前任务已成功提交的范围。"""
    record = db.query(PcapFile).filter(PcapFile.id == pcap_id).first()
    if not record:
        raise HTTPException(404, "Capture not found")
    return record


@router.get("", response_model=PacketListResponse)
def get_packet_list(
    pcap_id: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=1000),
    protocol: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    port: int | None = None,
    after: int | None = Query(None, ge=0),
    db: Session = Depends(get_db),
):
    """连续页用包序号游标，无筛选跳页直接计算位置，筛选跳页才用偏移。"""
    file = _file(db, pcap_id)
    count = file.packet_count
    query = db.query(Packet).filter(
        Packet.file_key == file.storage_id, Packet.packet_index <= count
    )
    if protocol:
        query = query.filter(Packet.protocol == protocol.upper())
    if src_ip:
        query = query.filter(Packet.src_ip == src_ip)
    if dst_ip:
        query = query.filter(Packet.dst_ip == dst_ip)
    if port is not None:
        query = query.filter(or_(Packet.src_port == port, Packet.dst_port == port))
    filtered = bool(protocol or src_ip or dst_ip or port is not None)
    total = query.with_entities(func.count()).scalar() if filtered else count
    offset = (page - 1) * page_size
    if after is not None or not filtered:
        query = query.filter(Packet.packet_index > (offset if after is None else after))
        offset = 0
    items = query.order_by(Packet.packet_index).offset(offset).limit(page_size).all()
    return {"items": items, "total": total, "page": page, "page_size": page_size}


def _packet(db: Session, file: PcapFile, index: int) -> Packet:
    """屏蔽已取消任务重新入队后尚未清理的旧行。"""
    row = (
        db.query(Packet)
        .filter(Packet.file_key == file.storage_id, Packet.packet_index == index)
        .first()
    )
    if not row or index > file.packet_count:
        raise HTTPException(404, "Packet not found in this PCAP")
    return row


def _read(source: BinaryIO, row: Packet) -> bytes:
    """使用捕获长度精确读取原始数据，排除记录头和填充字节。"""
    source.seek(row.file_offset)
    return read_exact(source, row.length or 0)


@router.get("/{packet_index}", response_model=PacketDetailResponse)
def get_packet_details(pcap_id: str, packet_index: int, db: Session = Depends(get_db)):
    """详情只解码指定帧。"""
    file = _file(db, pcap_id)
    row = _packet(db, file, packet_index)
    try:
        with open(file.file_path, "rb") as source:
            return packet_to_detail(packet_index, _read(source, row), row.linktype)
    except (OSError, ValueError) as exc:
        raise HTTPException(409, "Original capture is missing or incomplete") from exc


@router.get("/{packet_index}/follow-stream", response_model=FollowStreamResponse)
def follow_stream(
    pcap_id: str,
    packet_index: int,
    after: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """每页最多读取 512 包或 256 KiB 帧数据，单个超大帧独立成页。"""
    file = _file(db, pcap_id)
    row = _packet(db, file, packet_index)
    proto = row.transport
    if (
        proto not in ("TCP", "UDP")
        or not row.src_ip
        or not row.dst_ip
        or row.src_port is None
        or row.dst_port is None
    ):
        raise HTTPException(400, "Follow stream requires TCP or UDP endpoints")
    query = (
        db.query(Packet)
        .filter(
            Packet.file_key == file.storage_id,
            Packet.packet_index <= file.packet_count,
            Packet.transport == proto,
            or_(
                and_(
                    Packet.src_ip == row.src_ip,
                    Packet.src_port == row.src_port,
                    Packet.dst_ip == row.dst_ip,
                    Packet.dst_port == row.dst_port,
                ),
                and_(
                    Packet.src_ip == row.dst_ip,
                    Packet.src_port == row.dst_port,
                    Packet.dst_ip == row.src_ip,
                    Packet.dst_port == row.src_port,
                ),
            ),
        )
        .order_by(Packet.packet_index)
    )
    first = (
        query.filter(Packet.initial_syn.is_(True)).first() if proto == "TCP" else None
    )
    first = first or query.first()
    if not first:
        raise HTTPException(404, "Flow not found")
    chunks = []
    consumed = packet_count = byte_count = 0
    next_after = None
    cursor = after
    try:
        with open(file.file_path, "rb") as source:
            for part in (
                query.filter(Packet.packet_index > after).limit(513).yield_per(32)
            ):
                length = part.length or 0
                if packet_count and (
                    consumed + length > 256 * 1024 or packet_count == 512
                ):
                    next_after = cursor
                    break
                consumed += length
                packet_count += 1
                cursor = part.packet_index
                pkt = parse_raw_packet(_read(source, part), part.linktype)
                payload = get_transport_payload_bytes(pkt, proto)
                if not payload:
                    continue
                byte_count += len(payload)
                direction = (
                    "client"
                    if (part.src_ip, part.src_port) == (first.src_ip, first.src_port)
                    else "server"
                )
                if not chunks or chunks[-1]["direction"] != direction:
                    chunks.append(
                        dict(
                            direction=direction,
                            packet_index=cursor,
                            start_packet_index=cursor,
                            data=bytearray(),
                        )
                    )
                chunks[-1]["end_packet_index"] = cursor
                chunks[-1]["data"].extend(payload)
    except (OSError, ValueError) as exc:
        raise HTTPException(409, "Original capture is missing or incomplete") from exc
    for chunk in chunks:
        chunk["byte_count"] = len(chunk["data"])
        chunk["data"] = bytes_to_escaped_string(bytes(chunk["data"]))
    return dict(
        protocol=proto,
        client_ip=first.src_ip,
        client_port=first.src_port,
        server_ip=first.dst_ip,
        server_port=first.dst_port,
        packet_count=packet_count,
        byte_count=byte_count,
        chunks=chunks,
        next_after=next_after,
    )
