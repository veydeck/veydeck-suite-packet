import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.models import PcapFile
from app.schemas.schemas import PcapStatsResponse
from app.services.statistics import snapshot

router = APIRouter()


@router.get("", response_model=PcapStatsResponse)
def get_pcap_stats(pcap_id: str, db: Session = Depends(get_db)):
    """完整文件直接读缓存，进行中的统计只包含当前已提交的数据。"""
    pcap_record = db.query(PcapFile).filter(PcapFile.id == pcap_id).first()
    if not pcap_record:
        raise HTTPException(status_code=404, detail="PCAP file not found")

    if pcap_record.stats_json:
        return json.loads(pcap_record.stats_json)
    return snapshot(db, pcap_record.storage_id, pcap_record.packet_count)
