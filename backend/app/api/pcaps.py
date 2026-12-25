import logging
import uuid
from pathlib import Path
from typing import List

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)
from fastapi.responses import FileResponse
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from veydeck_suite_runtime import (
    OperationImpact,
    OperationOutcome,
    operation_context_from_headers,
)

from app.core.config import settings
from app.db.session import get_db
from app.models.models import PcapFile
from app.schemas.schemas import PcapFileResponse
from app.services.capture_upload import receive_capture
from app.services.operation_audit import emit, pcap_event
from app.services.pcap_parser import wake

logger = logging.getLogger(__name__)
router = APIRouter()


def _get_pcap_or_404(pcap_id: str, db: Session) -> PcapFile:
    """文件 ID 是外部稳定标识，不暴露数据库的内部整数键。"""
    pcap_record = db.query(PcapFile).filter(PcapFile.id == pcap_id).first()
    if not pcap_record:
        raise HTTPException(status_code=404, detail="PCAP file not found")
    return pcap_record


def _identity(request: Request, name: str) -> str:
    """浏览器代理会剥离所有 x-veydeck-* 头，内部导入仅接受 Agent 注入的 UUID。"""
    try:
        return str(uuid.UUID(request.headers[name]))
    except (KeyError, ValueError) as exc:
        raise HTTPException(403, "Invalid import identity") from exc


def _source(instance: str, artifact: str | None = None) -> dict:
    """目标实例由独立数据卷隔离，生成成品的套件实例与成品 ID 联合唯一。"""
    identity = dict(
        source_type="suite_capture",
        source_suite_id="veydeck.protocol-simulation",
        source_instance_id=instance,
    )
    if artifact is not None:
        identity["source_artifact_id"] = artifact
    return identity


def _available(record: PcapFile) -> bool:
    """已删除的原件或不完整文件不能作为命中结果。"""
    path = Path(record.file_path)
    try:
        return path.is_file() and path.stat().st_size == record.file_size
    except OSError:
        return False


@router.post("/sources/lookup")
def lookup_sources(
    request: Request, artifacts: list[uuid.UUID], db: Session = Depends(get_db)
):
    """批量查询当前来源已存在的成品，仅返回可打开的映射。"""
    instance = _identity(request, "x-veydeck-source-instance")
    if len(artifacts) > 256:
        raise HTTPException(400, "Too many capture IDs")
    source = _source(instance)
    rows = db.scalars(
        select(PcapFile)
        .filter_by(**source)
        .where(PcapFile.source_artifact_id.in_([str(value) for value in artifacts]))
    )
    return {row.source_artifact_id: row.id for row in rows if _available(row)}


@router.post("/from-simulation", response_model=PcapFileResponse)
async def import_simulation(request: Request, db: Session = Depends(get_db)):
    """来源与普通上传分离，避免普通上传意外参与去重。"""
    return await _upload(
        request,
        db,
        _source(
            _identity(request, "x-veydeck-source-instance"),
            _identity(request, "x-veydeck-source-artifact"),
        ),
    )


@router.post("", response_model=PcapFileResponse)
async def upload_pcap(request: Request, db: Session = Depends(get_db)):
    """手动上传和文件管理器导入始终创建独立副本。"""
    return await _upload(request, db, {})


async def _upload(request: Request, db: Session, source: dict):
    """先接收完整文件，再原子改名并注册可跨重启恢复的解析任务。"""
    context = operation_context_from_headers(request.headers)
    file_id = str(uuid.uuid4())
    temp = settings.UPLOAD_DIR / f"{file_id}.part"
    try:
        filename, size = await receive_capture(request, temp)
        path = temp.with_suffix(Path(filename).suffix.lower())
        temp.rename(path)
        record = PcapFile(
            id=file_id,
            filename=path.name,
            original_filename=filename,
            file_path=str(path),
            file_size=size,
            status="queued",
            operation_context=context,
            **source,
        )

        def register():
            """数据库提交与审计在工作线程执行，不阻塞其他上传。"""
            stale: Path | None = None
            try:
                if source:
                    # 写锁内重新检查，避免并发提交或丢失回执产生第二个副本。
                    db.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    current = db.scalar(select(PcapFile).filter_by(**source))
                    if current is not None:
                        if _available(current):
                            path.unlink(missing_ok=True)
                            db.commit()
                            return current
                        stale = Path(current.file_path)
                        db.delete(current)
                        db.flush()
                db.add(record)
                db.commit()
            except Exception:
                path.unlink(missing_ok=True)
                raise
            if stale is not None:
                # 新副本提交后才移除损坏的旧文件，清理失败不改变已提交结果。
                try:
                    stale.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Could not clean up replaced capture")
            db.refresh(record)
            wake.set()
            emit(
                pcap_event(
                    "pcap_upload_submitted",
                    "提交流量文件",
                    "Submit traffic file",
                    file_id,
                    OperationOutcome.SUCCESS,
                    OperationImpact.INFO,
                    operation_context_id=context,
                )
            )

            return record

        return await run_in_threadpool(register)
    except Exception:
        await run_in_threadpool(
            emit,
            pcap_event(
                "pcap_upload_submitted",
                "提交流量文件",
                "Submit traffic file",
                file_id,
                OperationOutcome.FAILURE,
                OperationImpact.ERROR,
                operation_context_id=context,
                error_code="PCAP_UPLOAD_FAILED",
                error_summary="PCAP upload failed",
            ),
        )
        raise
    finally:
        temp.unlink(missing_ok=True)


@router.post("/{pcap_id}/cancel", response_model=PcapFileResponse)
def cancel_pcap(pcap_id: str, request: Request, db: Session = Depends(get_db)):
    """取消等待或运行中的任务，保留原文件和已提交的摘要。"""
    changed = db.connection().execute(
        update(PcapFile)
        .where(PcapFile.id == pcap_id, PcapFile.status.in_(("queued", "parsing")))
        .values(status="cancelled")
    )
    if not changed.rowcount:
        raise HTTPException(409, "Task is no longer active")
    db.commit()
    emit(
        pcap_event(
            "pcap_parse_cancelled",
            "取消流量解析",
            "Traffic parsing cancelled",
            pcap_id,
            OperationOutcome.CANCELED,
            OperationImpact.INFO,
            operation_context_id=operation_context_from_headers(request.headers),
        )
    )
    return _get_pcap_or_404(pcap_id, db)


@router.post("/{pcap_id}/retry", response_model=PcapFileResponse)
def retry_pcap(pcap_id: str, request: Request, db: Session = Depends(get_db)):
    """重排任务，旧索引在工作线程领取后分批清理。"""
    changed = db.connection().execute(
        update(PcapFile)
        .where(
            PcapFile.id == pcap_id,
            PcapFile.status.in_(("cancelled", "partial", "failed")),
        )
        .values(
            status="queued",
            parsed_bytes=0,
            elapsed_seconds=None,
            packet_count=0,
            error_message=None,
            stats_json=None,
            operation_context=operation_context_from_headers(request.headers),
        )
    )
    if not changed.rowcount:
        raise HTTPException(409, "Task cannot be retried")
    db.commit()
    wake.set()
    return _get_pcap_or_404(pcap_id, db)


@router.get("", response_model=List[PcapFileResponse])
def list_pcaps(db: Session = Depends(get_db)):
    """仅读取文件元数据，轮询时不展开数据包。"""
    return db.query(PcapFile).order_by(PcapFile.created_at.desc()).all()


@router.get("/{pcap_id}", response_model=PcapFileResponse)
def get_pcap_info(pcap_id: str, db: Session = Depends(get_db)):
    """获取单个文件及最新进度。"""
    return _get_pcap_or_404(pcap_id, db)


@router.delete("/{pcap_id}")
def delete_pcap(pcap_id: str, request: Request, db: Session = Depends(get_db)):
    """先提交数据库删除，阻止解析线程继续写入此文件。"""
    operation_context_id = operation_context_from_headers(request.headers)
    pcap_record = _get_pcap_or_404(pcap_id, db)

    # 依赖数据库外键级联，避免 ORM 将数百万行加载到内存。
    path = Path(pcap_record.file_path)
    db.delete(pcap_record)
    db.commit()
    path.unlink(missing_ok=True)
    emit(
        pcap_event(
            "pcap_deleted",
            "删除流量文件",
            "Delete traffic file",
            pcap_id,
            OperationOutcome.SUCCESS,
            OperationImpact.WARNING,
            operation_context_id=operation_context_id,
        )
    )
    return {"message": "PCAP file and analysis results deleted successfully"}


@router.get("/{pcap_id}/download")
def download_pcap(pcap_id: str, db: Session = Depends(get_db)):
    """下载原始文件，与解析进度无关。"""
    pcap_record = _get_pcap_or_404(pcap_id, db)
    file_path = Path(pcap_record.file_path)

    if not file_path.exists():
        raise HTTPException(
            status_code=404, detail="PCAP file has been missing from storage"
        )

    return FileResponse(
        path=file_path,
        filename=pcap_record.original_filename,
        media_type="application/vnd.tcpdump.pcap",
    )
