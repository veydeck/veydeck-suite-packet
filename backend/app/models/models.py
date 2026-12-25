from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class PcapFile(Base):
    """PCAP 文件记录。"""

    __tablename__ = "pcap_files"

    __table_args__ = {"sqlite_autoincrement": True}

    storage_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    """仅在索引内引用紧凑的整数键，避免每包及每个复合索引重复 UUID。"""
    id: Mapped[str] = mapped_column(String, unique=True)
    """PCAP 唯一标识。"""
    source_type: Mapped[str | None] = mapped_column(String)
    source_suite_id: Mapped[str | None] = mapped_column(String)
    source_instance_id: Mapped[str | None] = mapped_column(String)
    source_artifact_id: Mapped[str | None] = mapped_column(String)
    """节点受信导入来源。普通上传和手动构造的来源为空。"""
    filename: Mapped[str] = mapped_column(String, nullable=False)
    """存储文件名。"""
    original_filename: Mapped[str] = mapped_column(String, nullable=False)
    """原始上传文件名。"""
    file_path: Mapped[str] = mapped_column(String, nullable=False)
    """本地存储路径。"""
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    """文件大小，单位字节。"""
    status: Mapped[str] = mapped_column(String, default="queued", nullable=False)
    """解析状态。"""
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    """已解析包数量。"""
    error_message: Mapped[str | None] = mapped_column(String, nullable=True)
    """解析失败原因。"""
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    """创建时间。"""
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )
    """更新时间。"""

    parsed_bytes: Mapped[int] = mapped_column(default=0)
    """已提交记录对应的文件读取位置。"""
    elapsed_seconds: Mapped[float | None] = mapped_column(Float)
    """本次解析已用时间，不含队列等待时间。"""
    stats_json: Mapped[str | None] = mapped_column(String)
    """完整解析后生成的统计快照。"""
    operation_context: Mapped[str | None] = mapped_column(String)
    """队列跨进程重启后仍能关联原始操作。"""


source_index = Index(
    "uq_pcap_source",
    PcapFile.source_type,
    PcapFile.source_suite_id,
    PcapFile.source_instance_id,
    PcapFile.source_artifact_id,
    unique=True,
)


class PacketSummary(Base):
    """数据包摘要记录。"""

    __tablename__ = "packet_summaries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    """摘要唯一标识。"""
    file_key: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("pcap_files.storage_id", ondelete="CASCADE"),
        nullable=False,
    )
    """所属 PCAP 标识。"""
    packet_index: Mapped[int] = mapped_column(Integer, nullable=False)
    """包序号，从 1 开始。"""
    timestamp: Mapped[float | None] = mapped_column(Float, nullable=True)
    """抓包时间戳。"""
    length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    """包长度，单位字节。"""
    protocol: Mapped[str | None] = mapped_column(String, nullable=True)
    """识别出的协议名称。"""
    src_mac: Mapped[str | None] = mapped_column(String, nullable=True)
    """源 MAC 地址。"""
    dst_mac: Mapped[str | None] = mapped_column(String, nullable=True)
    """目的 MAC 地址。"""
    src_ip: Mapped[str | None] = mapped_column(String, nullable=True)
    """源 IP 地址。"""
    dst_ip: Mapped[str | None] = mapped_column(String, nullable=True)
    """目的 IP 地址。"""
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    """源端口。"""
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    """目的端口。"""
    summary: Mapped[str | None] = mapped_column(String, nullable=True)
    """数据包摘要文本。"""
    file_offset: Mapped[int] = mapped_column(Integer)
    """原始帧在文件内的起始偏移。"""
    linktype: Mapped[int] = mapped_column(Integer)
    """该帧所属接口的链路类型。"""
    transport: Mapped[str | None] = mapped_column(String)
    """与应用协议区分的传输层类型。"""
    initial_syn: Mapped[bool] = mapped_column(default=False)
    """用于确定双向流发起端的首个 SYN 标志。"""
    anomalies: Mapped[str | None] = mapped_column(String)
    """异常类型标识列表，以逗号分隔。"""


Index(
    "idx_file_packet", PacketSummary.file_key, PacketSummary.packet_index, unique=True
)
for field in ("protocol", "src_ip", "dst_ip", "src_port", "dst_port"):
    Index(
        f"idx_file_{field}",
        PacketSummary.file_key,
        getattr(PacketSummary, field),
        PacketSummary.packet_index,
    )

Index(
    "idx_flow_syn",
    PacketSummary.file_key,
    PacketSummary.packet_index,
    sqlite_where=PacketSummary.initial_syn.is_(True),
)
