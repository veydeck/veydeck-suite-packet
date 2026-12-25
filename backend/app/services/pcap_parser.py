"""用 SQLite 持久化解析队列，单个工作线程批量发布可查询的结果。"""

import json
import logging
import shutil
from pathlib import Path
from threading import Event
from time import monotonic

from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session
from veydeck_suite_runtime import OperationImpact, OperationOutcome

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.models import PacketSummary, PcapFile
from app.services.capture_reader import CaptureError, frames
from app.services.frame_summary import SummaryCounts, TcpHistory, summarize
from app.services.operation_audit import emit, pcap_event
from app.services.statistics import snapshot

logger = logging.getLogger(__name__)
wake = Event()


class StorageLimit(OSError):
    """存储空间触及保护阈值。"""


def require_space(extra: int = 0) -> None:
    """为 WAL 和错误状态提交保留磁盘空间。"""
    if shutil.disk_usage(settings.DATA_ROOT).free < settings.MIN_FREE_BYTES + extra:
        raise StorageLimit("存储空间不足，请清理磁盘后重试")


def _publish(
    db: Session,
    file_id: str,
    batch: list[dict],
    count: int,
    position: int,
    started: float,
    **fields,
) -> bool:
    """状态比较与数据写入共用事务，取消后拒绝发布迟到的进度或成功结果。"""
    result = db.connection().execute(
        update(PcapFile)
        .where(PcapFile.id == file_id, PcapFile.status == "parsing")
        .values(
            packet_count=count,
            parsed_bytes=position,
            elapsed_seconds=monotonic() - started,
            **fields,
        )
    )
    if not result.rowcount:
        db.rollback()
        return False
    if batch:
        db.connection().execute(insert(PacketSummary), batch)
    db.commit()
    batch.clear()
    return True


def parse_next(db: Session, stop: Event) -> bool:
    """领取最早任务。重试和重启均从原文件重建，避免丢失接口和 TCP 上下文。"""
    record = db.scalars(
        select(PcapFile)
        .where(PcapFile.status == "queued")
        .order_by(PcapFile.updated_at, PcapFile.id)
        .limit(1)
    ).first()
    if record is None:
        return False
    file_key = record.storage_id
    file_id, path, size, context = (
        record.id,
        Path(record.file_path),
        record.file_size,
        record.operation_context,
    )
    if (
        not db.connection()
        .execute(
            update(PcapFile)
            .where(PcapFile.id == file_id, PcapFile.status == "queued")
            .values(status="parsing")
        )
        .rowcount
    ):
        db.rollback()
        return True
    db.commit()
    started = monotonic()
    counts = SummaryCounts()
    summary_s = write_s = stats_s = 0.0
    state = "interrupted"

    def publish(position: int, **fields) -> bool:
        """单独计量批量写入与事务提交时间，避免混入解码和末尾统计。"""
        nonlocal write_s
        before = monotonic()
        try:
            return _publish(db, file_id, batch, count, position, started, **fields)
        finally:
            write_s += monotonic() - before

    try:
        require_space()
        # 分批清理上次中断的索引，避免一次事务阻塞其他文件的上传和取消。
        while not stop.is_set():
            ids = (
                select(PacketSummary.id)
                .where(PacketSummary.file_key == file_key)
                .limit(10000)
            )
            removed = db.connection().execute(
                delete(PacketSummary).where(PacketSummary.id.in_(ids))
            )
            db.commit()
            if not removed.rowcount:
                break
            if (
                db.scalar(select(PcapFile.status).where(PcapFile.id == file_id))
                != "parsing"
            ):
                return True
        if stop.is_set():
            return True
        if path.stat().st_size != size:
            raise CaptureError("原始文件大小已改变")
        history = TcpHistory()
        batch = []
        count = 0
        last = monotonic()
        try:
            for count, frame in enumerate(frames(path), 1):
                if stop.is_set():
                    return True
                before = monotonic()
                batch.append(summarize(file_key, count, frame, history, counts))
                summary_s += monotonic() - before
                if len(batch) >= settings.BATCH_SIZE or monotonic() - last >= 1:
                    require_space()
                    if not publish(frame.offset + len(frame.data)):
                        return True
                    last = monotonic()

        except CaptureError:
            # 读取下一条时遇到损坏记录也要保留当前批中已经校验的前缀。
            if batch:
                require_space()
                position = batch[-1]["file_offset"] + batch[-1]["length"]
                if not publish(position):
                    return True
            raise

        require_space()
        if not publish(size):
            return True
        before = monotonic()
        stats = json.dumps(snapshot(db, file_key, count))
        stats_s = monotonic() - before
        if not publish(size, status="parsed", stats_json=stats):
            return True
        state = "parsed"
    except Exception as error:
        db.rollback()
        logger.exception("解析文件 %s 失败", file_id)
        # 仅将已经提交并能够查询的记录计入部分结果。
        saved = (
            db.scalar(select(PcapFile.packet_count).where(PcapFile.id == file_id)) or 0
        )
        reason = (
            str(error)
            if isinstance(error, (CaptureError, StorageLimit))
            else "无法读取文件或写入索引，请检查原文件及磁盘空间"
        )
        state = "partial" if saved else "failed"
        changed = db.connection().execute(
            update(PcapFile)
            .where(PcapFile.id == file_id, PcapFile.status == "parsing")
            .values(status=state, error_message=reason[:256])
        )
        db.commit()
        if changed.rowcount:
            emit(
                pcap_event(
                    "pcap_parse_" + state,
                    "流量部分解析" if saved else "流量解析失败",
                    "Traffic parsing incomplete" if saved else "Traffic parsing failed",
                    file_id,
                    OperationOutcome.PARTIAL if saved else OperationOutcome.FAILURE,
                    OperationImpact.ERROR,
                    operation_context_id=context,
                    packet_count=saved,
                    error_code="PCAP_PARSE_INCOMPLETE",
                    error_summary="PCAP parsing incomplete",
                )
            )
        return True
    finally:
        elapsed = monotonic() - started
        processed = counts.fast + counts.scapy
        logger.info(
            "pcap_parse_metrics id=%s state=%s frames=%d fast=%d scapy=%d fast_pct=%.2f "
            "summary_s=%.4f write_s=%.4f stats_s=%.4f elapsed_s=%.4f packets_per_s=%.1f",
            file_id,
            state,
            processed,
            counts.fast,
            counts.scapy,
            100 * counts.fast / processed if processed else 0,
            summary_s,
            write_s,
            stats_s,
            elapsed,
            processed / elapsed if elapsed else 0,
        )
    emit(
        pcap_event(
            "pcap_parse_succeeded",
            "流量解析完成",
            "Traffic parsing completed",
            file_id,
            OperationOutcome.SUCCESS,
            OperationImpact.INFO,
            operation_context_id=context,
            packet_count=count,
        )
    )
    return True


def recover(db: Session) -> None:
    """仅在启动时回收上一次进程中断的任务，不自动重试用户取消的任务。"""
    db.execute(
        update(PcapFile)
        .where(PcapFile.status == "parsing")
        .values(
            status="queued",
            packet_count=0,
            parsed_bytes=0,
            elapsed_seconds=None,
            stats_json=None,
        )
    )
    db.commit()


def run_queue(stop: Event) -> None:
    """单消费者串行写入索引，空闲时休眠，故障后避免忙循环。"""
    while not stop.is_set():
        wake.clear()
        try:
            with SessionLocal() as db:
                if parse_next(db, stop):
                    continue
        except Exception:
            logger.exception("读取解析队列失败")
            stop.wait(2)
            continue
        wake.wait(10)
