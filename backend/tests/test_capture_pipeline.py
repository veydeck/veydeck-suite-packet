"""端到端验证队列、文件边界、解析可见范围和随机访问结果。"""

import asyncio
from struct import pack
from threading import Event

import httpx
import pytest
from fastapi import FastAPI
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from app.api import packets, pcaps, stats
from app.core.config import settings
from app.db.session import create_database_engine, get_db, init_db
from app.models.models import PacketSummary, PcapFile
from app.services import pcap_parser as parser
from app.services.capture_reader import CaptureError, frames
from app.services.frame_summary import TcpHistory, summarize
from benchmarks.capture import generate


@pytest.fixture
def service(tmp_path, monkeypatch):
    """每例独立数据库，同步驱动消费者以稳定验证临界状态。"""
    monkeypatch.setattr(settings, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(parser, "emit", lambda _: None)
    monkeypatch.setattr(pcaps, "emit", lambda _: None)
    engine = create_database_engine(settings.DATABASE_URL)
    init_db(engine)
    app = FastAPI()

    def session():
        """读请求与工作线程使用独立连接。"""
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = session
    app.include_router(pcaps.router, prefix="/api/pcaps")
    app.include_router(packets.router, prefix="/api/pcaps/{pcap_id}/packets")
    app.include_router(stats.router, prefix="/api/pcaps/{pcap_id}/stats")
    try:
        with Session(engine) as db:
            yield app, db
    finally:
        engine.dispose()


def call(app, method, path="", **kwargs):
    """模拟套件 HTTP 请求，流式传输 multipart 而非整包聚合。"""

    async def request():
        """独立客户端不保留文件引用。"""
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            return await client.request(method, "/api/pcaps" + path, **kwargs)

    return asyncio.run(request())


def upload(app, data: bytes) -> str:
    """验证已保存文件进入等待队列。"""
    response = call(app, "POST", files={"file": ("test.pcap", data)})
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "queued"
    return "/" + response.json()["id"]


def capture(*packets: bytes) -> bytes:
    """构造大端纳秒时间戳样本。"""
    return pack(">IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1) + b"".join(
        pack(">IIII", 1, 500000000, len(data), len(data)) + data for data in packets
    )


def datagram(payload: bytes = b"abc") -> bytes:
    """只使用文档示例地址，固定端点便于追踪。"""
    return bytes(
        Ether(src="00:01:02:03:04:05", dst="00:06:07:08:09:0a")
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / UDP(sport=1111, dport=2222)
        / payload
    )


def test_upload_limit_and_incomplete_form(service, monkeypatch):
    """模拟没有 Content-Length 的 Agent，缺尾或超限不能留下文件。"""
    app, db = service
    assert settings.MAX_FILE_SIZE == 512 * 1024**2
    data = capture(datagram())
    monkeypatch.setattr(settings, "MAX_FILE_SIZE", len(data))

    async def chunks():
        """末尾没有关闭边界。"""
        yield b'--boundary\r\nContent-Disposition: form-data; name="file"; filename="x.pcap"\r\n\r\n'
        yield data

    assert (
        call(
            app,
            "POST",
            headers={"content-type": "multipart/form-data; boundary=boundary"},
            content=chunks(),
        ).status_code
        == 400
    )
    assert call(app, "POST", files={"file": ("x.pcap", data + b"x")}).status_code == 413
    assert not list(settings.UPLOAD_DIR.iterdir())
    assert not parser.parse_next(db, Event())
    url = upload(app, data)
    assert call(app, "GET", url + "/download").content == data


@pytest.mark.parametrize("count", [200000, 200001])
def test_count_boundary_and_query(service, tmp_path, count):
    """完整处理旧限制边界并核对最后一包、筛选、游标与缓存。"""
    app, db = service
    path = tmp_path / "test.pcap"
    assert generate(path, 24 + 80 * count, 64) == count
    url = upload(app, path.read_bytes())
    assert parser.parse_next(db, Event())
    state = call(app, "GET", url).json()
    assert state["status"] == "parsed" and state["packet_count"] == count
    assert state["parsed_bytes"] == path.stat().st_size
    assert db.scalar(select(PcapFile.stats_json))
    assert "raw_packet" not in {
        c["name"] for c in inspect(db.get_bind()).get_columns("packet_summaries")
    }
    assert call(app, "GET", url + "/stats").json()["protocol_distribution"] == {
        "UDP": count
    }
    rows = call(app, "GET", url + f"/packets?after={count - 1}&protocol=UDP").json()
    assert rows["total"] == count and rows["items"][0]["index"] == count
    assert (
        call(app, "GET", url + f"/packets/{count}").json()["hex"]
        == path.read_bytes()[-64:].hex()
    )
    assert call(app, "GET", url + "/packets?port=9999").json()["total"] == 0
    assert call(app, "POST", url + "/cancel").status_code == 409


def test_partial_retry_cancel_and_delete(service):
    """损坏尾包只发布有效前缀，重排时立即屏蔽旧索引，删除触发级联清理。"""
    app, db = service
    url = upload(app, capture(datagram()) + b"broken")
    parser.parse_next(db, Event())
    state = call(app, "GET", url).json()
    assert (
        state["status"] == "partial"
        and state["packet_count"] == 1
        and state["error_message"]
    )
    assert call(app, "GET", url + "/stats").json()["total_packets"] == 1
    assert call(app, "POST", url + "/retry").json()["status"] == "queued"
    assert call(app, "GET", url + "/packets/1").status_code == 404
    assert call(app, "GET", url + "/packets").json()["items"] == []
    assert call(app, "POST", url + "/cancel").json()["status"] == "cancelled"
    assert not parser.parse_next(db, Event())
    assert call(app, "POST", url + "/retry").status_code == 200
    assert parser.parse_next(db, Event())
    assert db.query(PacketSummary).count() == 1
    assert call(app, "DELETE", url).status_code == 200
    assert not list(settings.UPLOAD_DIR.iterdir())
    assert db.query(PacketSummary).count() == 0


def test_cancel_running_and_restart(service, monkeypatch):
    """取消与晚到写入竞争，重启回收后不重复发布。"""
    app, db = service
    url = upload(app, capture(*([datagram()] * 4)))
    monkeypatch.setattr(settings, "BATCH_SIZE", 2)
    original = parser.frames

    def interrupt(path):
        """在第一个批次提交之后发出取消。"""
        for index, frame in enumerate(original(path)):
            if index == 2:
                assert call(app, "GET", url + "/packets").json()["total"] == 2
                assert call(app, "POST", url + "/cancel").status_code == 200
            yield frame

    monkeypatch.setattr(parser, "frames", interrupt)
    parser.parse_next(db, Event())
    assert call(app, "GET", url).json()["status"] == "cancelled"
    assert db.query(PacketSummary).count() == 2
    monkeypatch.setattr(parser, "frames", original)
    assert call(app, "POST", url + "/retry").status_code == 200
    stop = Event()
    stop.set()
    parser.parse_next(db, stop)
    parser.recover(db)
    assert call(app, "GET", url).json()["status"] == "queued"
    parser.parse_next(db, Event())
    assert db.query(PacketSummary).count() == 4
    assert call(app, "GET", url).json()["status"] == "parsed"


def test_disk_guard(service, monkeypatch):
    """上传前和解析中都需要检查数据卷余量。"""
    app, db = service
    data = capture(datagram())
    url = upload(app, data)
    monkeypatch.setattr(settings, "MIN_FREE_BYTES", 2**60)
    assert call(app, "POST", files={"file": ("x.pcap", data)}).status_code == 507
    parser.parse_next(db, Event())
    assert call(app, "GET", url).json()["status"] == "failed"


def test_stream_segments(service):
    """同一会话超过 512 包时分段游标不重复上一包。"""
    app, db = service
    pkt = datagram()
    url = upload(app, capture(*([pkt] * 513)))
    parser.parse_next(db, Event())
    route = url + "/packets/513/follow-stream"
    page = call(app, "GET", route).json()
    assert page["next_after"] == 512 and page["packet_count"] == 512
    assert page["chunks"][0]["data"] == "abc" * 512
    last = call(app, "GET", route + "?after=512").json()
    assert last["next_after"] is None and last["chunks"][0]["start_packet_index"] == 513


def test_history_is_bounded(tmp_path):
    """序列号与流数量各自有上限，最近一次重复载荷仍可识别。"""
    history = TcpHistory(max_flows=2, max_sequences=3)
    path = tmp_path / "tcp.pcap"
    path.write_bytes(
        capture(
            *(
                bytes(
                    Ether(src="00:01:02:03:04:05", dst="00:06:07:08:09:0a")
                    / IP()
                    / TCP(sport=port, dport=2222, flags="PA", seq=port)
                    / b"data"
                )
                for port in [1, 2, 3, 4, 4]
            )
        )
    )
    items = [summarize(1, i, f, history) for i, f in enumerate(frames(path), 1)]
    assert len(history.flows) == 2 and len(history.sequences) == 3
    assert items[-1]["anomalies"] == "TCP Retransmission"


def test_pcapng_interfaces_sections_and_trailers(service, tmp_path):
    """校验大小端节切换、接口时间精度、无时间戳简单块和非以太网详情。"""

    def block(order, kind, body):
        """块长度同时写入头尾。"""
        return (
            pack(order + "II", kind, len(body) + 12)
            + body
            + pack(order + "I", len(body) + 12)
        )

    def section(order):
        """同一节内第一接口为 Ethernet，第二接口为原始 IP。"""
        raw = datagram()[14:]
        padded = raw + bytes(-len(raw) % 4)
        eth = datagram()
        return (
            block(order, 0x0A0D0D0A, pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
            + block(order, 1, pack(order + "HHI", 1, 0, 65535))
            + block(order, 1, pack(order + "HHIHHB3x", 101, 0, 65535, 9, 1, 9))
            + block(
                order,
                6,
                pack(order + "IIIII", 1, 0, 123456, len(raw), len(raw)) + padded,
            )
            + block(order, 3, pack(order + "I", len(eth)) + eth + bytes(-len(eth) % 4))
        )

    data = section("<") + section(">")
    app, db = service
    url = upload(app, data)
    parser.parse_next(db, Event())
    assert call(app, "GET", url).json()["packet_count"] == 4
    assert call(app, "GET", url + "/packets").json()["items"][0][
        "timestamp"
    ] == pytest.approx(123456 / 1e9)
    assert call(app, "GET", url + "/packets/3").json()["hex"] == datagram()[14:].hex()
    assert call(app, "GET", url + "/packets/3").json()["layers"][0]["name"] == "IP"
    assert call(app, "GET", url + "/packets/4").json()["hex"] == datagram().hex()
    path = tmp_path / "broken.pcapng"
    path.write_bytes(data[:-1])
    with pytest.raises(CaptureError):
        list(frames(path))


def test_rebuild_existing_database(tmp_path, monkeypatch):
    """旧库仅重建可再生摘要，原文件、外部 ID 和时间不变，二次初始化不重复排队。"""
    monkeypatch.setattr(settings, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(parser, "emit", lambda _: None)
    path = tmp_path / "existing.pcap"
    data = capture(datagram())
    path.write_bytes(data)
    engine = create_database_engine(settings.DATABASE_URL)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE pcap_files (id TEXT PRIMARY KEY, filename TEXT, original_filename TEXT, file_path TEXT, file_size INTEGER,created_at DATETIME,updated_at DATETIME)"
            )
            connection.exec_driver_sql(
                "CREATE TABLE packet_summaries (pcap_id TEXT REFERENCES pcap_files(id),raw_packet BLOB)"
            )
            connection.exec_driver_sql(
                "INSERT INTO pcap_files VALUES ('old','existing.pcap','original.pcap',?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
                (str(path), len(data)),
            )
            connection.exec_driver_sql(
                "INSERT INTO packet_summaries VALUES ('old',X'00')"
            )
        init_db(engine)
        with Session(engine) as db:
            assert db.scalar(select(PcapFile.status)) == "queued"
            assert parser.parse_next(db, Event())
        init_db(engine)
        with Session(engine) as db:
            assert db.scalar(select(PcapFile.id)) == "old"
            assert db.scalar(select(PcapFile.original_filename)) == "original.pcap"
            assert db.scalar(select(PcapFile.status)) == "parsed"
            assert db.scalar(select(PcapFile.packet_count)) == 1
            assert not parser.parse_next(db, Event())
        assert path.read_bytes() == data
    finally:
        engine.dispose()


def test_fifo_and_oversized_record(service):
    """单个畸形长度不能触发大额分配，也不影响排在后面的文件。"""
    app, db = service
    first = upload(app, capture() + pack(">IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
    second = upload(app, capture(datagram()))
    assert parser.parse_next(db, Event())
    assert call(app, "GET", first).json()["status"] == "failed"
    assert call(app, "GET", second).json()["status"] == "queued"
    assert parser.parse_next(db, Event())
    assert call(app, "GET", second).json()["status"] == "parsed"


def test_late_syn_and_mixed_transports(service):
    """首包是反向响应时优先按 SYN 定方向，同端口的 UDP 不进入 TCP 结果。"""
    app, db = service
    ether = Ether(src="00:01:02:03:04:05", dst="00:06:07:08:09:0a")
    layer = ether / IP(src="192.0.2.1", dst="192.0.2.1")
    data = capture(
        bytes(layer / TCP(sport=2222, dport=1111, flags="PA") / b"response"),
        bytes(layer / UDP(sport=1111, dport=2222) / b"unrelated"),
        bytes(layer / TCP(sport=1111, dport=2222, flags="S")),
        bytes(layer / TCP(sport=1111, dport=2222, flags="PA") / b"request"),
    )
    url = upload(app, data)
    parser.parse_next(db, Event())
    stream = call(app, "GET", url + "/packets/1/follow-stream").json()
    assert stream["client_port"] == 1111
    assert stream["packet_count"] == 3
    assert [part["direction"] for part in stream["chunks"]] == ["server", "client"]
    assert [part["data"] for part in stream["chunks"]] == ["response", "request"]


def test_delete_while_parsing(service, monkeypatch):
    """文件被删除后尚未提交的批次不能写回数据库或重新创建记录。"""
    app, db = service
    url = upload(app, capture(datagram(), datagram()))
    monkeypatch.setattr(settings, "BATCH_SIZE", 1)
    original = parser.frames

    def remove_after_first(path):
        """在两个批次之间模拟用户删除。"""
        for index, frame in enumerate(original(path)):
            if index == 1:
                assert call(app, "DELETE", url).status_code == 200
            yield frame

    monkeypatch.setattr(parser, "frames", remove_after_first)
    assert parser.parse_next(db, Event())
    assert call(app, "GET", url).status_code == 404
    assert db.query(PacketSummary).count() == 0
    assert not list(settings.UPLOAD_DIR.iterdir())


def test_simulation_import_is_atomic_and_scoped(service):
    """重复提交只注册一份解析任务，独立上传、不同安装及新成品互不合并。"""
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path
    from uuid import uuid4

    app, db = service
    instance, artifact = str(uuid4()), str(uuid4())
    data = capture(datagram())

    def submit(source=instance, item=artifact):
        """模拟 Agent 已核验的来源。"""
        result = call(
            app,
            "POST",
            "/from-simulation",
            headers={
                "x-veydeck-source-instance": source,
                "x-veydeck-source-artifact": item,
            },
            files={"file": ("same.pcap", data)},
        )
        assert result.status_code == 200, result.text
        return result.json()["id"]

    def lookup():
        """查询只返回仍可用的关联文件。"""
        return call(
            app,
            "POST",
            "/sources/lookup",
            headers={"x-veydeck-source-instance": instance},
            json=[artifact],
        ).json()

    assert call(app, "POST", "/from-simulation").status_code == 403
    assert call(app, "POST", "/sources/lookup", json=[artifact]).status_code == 403
    assert lookup() == {}
    with ThreadPoolExecutor(2) as workers:
        first, second = [workers.submit(submit) for _ in range(2)]
        initial = first.result()
        assert initial == second.result()
    assert lookup() == {artifact: initial}
    assert len(list(settings.UPLOAD_DIR.iterdir())) == 1
    assert (
        len(
            {
                initial,
                submit(str(uuid4())),
                submit(item=str(uuid4())),
                upload(app, data)[1:],
            }
        )
        == 4
    )
    assert call(app, "DELETE", "/" + initial).is_success
    assert lookup() == {}
    replaced = submit()
    assert replaced != initial
    file = db.scalars(select(PcapFile).where(PcapFile.id == replaced)).one()
    Path(file.file_path).unlink()
    assert lookup() == {}
    latest = submit()
    assert latest != replaced
    broken = Path(
        db.scalars(select(PcapFile).where(PcapFile.id == latest)).one().file_path
    )
    broken.write_bytes(b"incomplete")
    assert lookup() == {}
    assert submit() != latest
    assert not broken.exists()
    assert not list(settings.UPLOAD_DIR.glob("*.part"))


def test_upgrade_preserves_indexed_capture(service):
    """已有摘要库增补成品索引时，不重新排队或重写手动上传的文件。"""
    app, db = service
    existing = upload(app, capture(datagram()))[1:]
    assert parser.parse_next(db, Event())
    db.close()
    engine = db.get_bind()
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP INDEX uq_pcap_source")
        for name in (
            "source_type",
            "source_suite_id",
            "source_instance_id",
            "source_artifact_id",
        ):
            connection.exec_driver_sql(f"ALTER TABLE pcap_files DROP COLUMN {name}")
    init_db(engine)
    init_db(engine)
    restored = db.scalars(select(PcapFile)).one()
    assert restored.id == existing
    assert restored.status == "parsed" and restored.packet_count == 1
    assert restored.source_artifact_id is None
    assert any(
        index["name"] == "uq_pcap_source"
        for index in inspect(engine).get_indexes("pcap_files")
    )


def test_mixed_capture_metrics_and_details(service, caplog):
    """混合文件应能按协议检索，按原偏移取详情，并为每次解析记录独立的聚合指标。"""
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Dot1AD, Dot1Q

    app, db = service
    ether = Ether(src="00:01:02:03:04:05", dst="00:06:07:08:09:0a")
    tagged = bytes(
        ether
        / Dot1AD(vlan=25)
        / Dot1Q(vlan=17)
        / IPv6(src="2001:db8::1", dst="2001:db8::2")
        / TCP(sport=32000, dport=80, flags="PA")
        / b"GET / HTTP/1.1\r\n\r\n"
    )
    slow = bytes(
        ether / ARP(hwsrc="00:01:02:03:04:05", psrc="192.0.2.1", pdst="192.0.2.2")
    )
    caplog.set_level("INFO", logger=parser.__name__)
    url = upload(app, capture(slow, tagged, datagram()))
    assert parser.parse_next(db, Event())
    rows = call(app, "GET", url + "/packets?protocol=HTTP").json()
    assert rows["total"] == 1 and rows["items"][0]["index"] == 2
    assert call(app, "GET", url + "/packets/2").json()["hex"] == tagged.hex()
    assert call(app, "GET", url + "/stats").json()["protocol_distribution"] == {
        "ARP": 1,
        "HTTP": 1,
        "UDP": 1,
    }
    upload(app, capture(datagram()))
    assert parser.parse_next(db, Event())
    messages = [
        r.getMessage()
        for r in caplog.records
        if r.getMessage().startswith("pcap_parse_metrics ")
    ]
    assert len(messages) == 2
    assert "frames=3 fast=2 scapy=1 fast_pct=66.67" in messages[0]
    assert "frames=1 fast=1 scapy=0 fast_pct=100.00" in messages[1]
    for message in messages:
        assert "2001:db8" not in message and "GET /" not in message
        metrics = dict(part.split("=") for part in message.split()[1:])
        for key in ("summary_s", "write_s", "stats_s", "elapsed_s", "packets_per_s"):
            assert float(metrics[key]) >= 0
        assert float(metrics["packets_per_s"]) > 0
