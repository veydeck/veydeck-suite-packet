"""为文件生成固定包序号范围内的统计快照。"""

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import PacketSummary


def snapshot(db: Session, file_key: int, count: int) -> dict:
    """只在同一已提交范围内聚合，避免解析进度变化导致各项分母不同。"""
    # 1. 协议分布
    proto_query = (
        db.query(PacketSummary.protocol, func.count(PacketSummary.id))
        .filter(PacketSummary.file_key == file_key, PacketSummary.packet_index <= count)
        .group_by(PacketSummary.protocol)
        .all()
    )
    protocol_distribution = {proto or "UNKNOWN": count for proto, count in proto_query}

    # 2. Top Source IPs
    src_ip_query = (
        db.query(PacketSummary.src_ip, func.count(PacketSummary.id).label("count"))
        .filter(
            PacketSummary.file_key == file_key,
            PacketSummary.packet_index <= count,
            PacketSummary.src_ip.isnot(None),
        )
        .group_by(PacketSummary.src_ip)
        .order_by(func.count(PacketSummary.id).desc())
        .limit(10)
        .all()
    )
    top_src_ips = [{"ip": ip, "count": count} for ip, count in src_ip_query]

    # 3. Top Destination IPs
    dst_ip_query = (
        db.query(PacketSummary.dst_ip, func.count(PacketSummary.id).label("count"))
        .filter(
            PacketSummary.file_key == file_key,
            PacketSummary.packet_index <= count,
            PacketSummary.dst_ip.isnot(None),
        )
        .group_by(PacketSummary.dst_ip)
        .order_by(func.count(PacketSummary.id).desc())
        .limit(10)
        .all()
    )
    top_dst_ips = [{"ip": ip, "count": count} for ip, count in dst_ip_query]

    # 4. Top Destination Ports
    dst_port_query = (
        db.query(PacketSummary.dst_port, func.count(PacketSummary.id).label("count"))
        .filter(
            PacketSummary.file_key == file_key,
            PacketSummary.packet_index <= count,
            PacketSummary.dst_port.isnot(None),
        )
        .group_by(PacketSummary.dst_port)
        .order_by(func.count(PacketSummary.id).desc())
        .limit(10)
        .all()
    )
    top_dst_ports = [{"port": port, "count": count} for port, count in dst_port_query]

    return {
        "total_packets": count,
        "protocol_distribution": protocol_distribution,
        "top_src_ips": top_src_ips,
        "top_dst_ips": top_dst_ips,
        "top_dst_ports": top_dst_ports,
    }
