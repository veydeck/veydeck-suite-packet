"""用真实的详情、前端映射和构造器预览检验单帧载荷。"""

import gzip
import json
import shutil
import subprocess
from functools import cache
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP, IPOption_NOP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1AD, Dot1Q, Ether
from scapy.packet import Padding, Raw

from app.api.builders import preview_packet
from app.schemas.schemas import PacketDetailResponse, PacketPreviewRequest
from app.services.packet_detail import bytes_to_escaped_string, packet_to_detail

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
ETHER = Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")
DNS_QUERY = bytes(DNS(id=123, qd=DNSQR(qname="example.test.")))
DNS_REPLY = bytes(
    DNS(
        id=123,
        qr=1,
        qd=DNSQR(qname="example.test."),
        an=DNSRR(rrname="example.test.", rdata="192.0.2.1"),
    )
)
GZIP_BODY = gzip.compress(b"compressed response", mtime=0)


@cache
def _supports_typescript() -> bool:
    """后端可独立运行，跨端用例需要能直接导入 TypeScript 的 Node。"""
    return (
        bool(shutil.which("node"))
        and subprocess.run(
            ["node", "-p", "!!process.features.typescript"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        == "true"
    )


def _map_frame(frame: bytes):
    """通过项目使用的 Node 原生 TypeScript 支持调用实际前端映射，无需启动服务。"""
    if not _supports_typescript():
        pytest.skip("跨端测试需要 Node.js 24")
    detail = PacketDetailResponse.model_validate(packet_to_detail(1, frame, 1))
    result = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            """
            import { readFileSync } from "node:fs";
            import { mapDetailToBuilderLayers } from "./src/packetToBuilder.ts";
            const detail = JSON.parse(readFileSync(0, "utf8"));
            process.stdout.write(JSON.stringify(mapDetailToBuilderLayers(detail)));
            """,
        ],
        cwd=FRONTEND,
        input=detail.model_dump_json(),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize(
    ("transport", "payload"),
    [
        pytest.param(
            TCP(sport=45000, dport=80),
            b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
            id="get",
        ),
        pytest.param(
            TCP(sport=45000, dport=80),
            b"POST / HTTP/1.1\r\nHost: example.test\r\nX-Key: a\r\nX-Key: b\r\nContent-Length: 6\r\n\r\n\x00\xff\\\t\r\n",
            id="post-binary",
        ),
        pytest.param(
            TCP(sport=80, dport=45000),
            b"HTTP/1.1 204 No Content\r\n\r\n",
            id="no-content",
        ),
        pytest.param(
            TCP(sport=80, dport=45000),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            id="chunked",
        ),
        pytest.param(
            TCP(sport=80, dport=45000),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "
            + str(len(GZIP_BODY)).encode()
            + b"\r\n\r\n"
            + GZIP_BODY,
            id="gzip",
        ),
        pytest.param(TCP(dport=80), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", id="http2"),
        pytest.param(UDP(dport=53), DNS_QUERY, id="dns-query"),
        pytest.param(UDP(sport=53), DNS_REPLY, id="dns-reply"),
        pytest.param(UDP(dport=5353), DNS_QUERY, id="mdns"),
        pytest.param(
            TCP(dport=53), len(DNS_QUERY).to_bytes(2, "big") + DNS_QUERY, id="dns-tcp"
        ),
        pytest.param(TCP(dport=443), b"\x17\x03\x03\x00\x03abc", id="tls"),
        pytest.param(TCP(dport=22), b"SSH-2.0-Test\r\n", id="ssh"),
        pytest.param(TCP(dport=21), b"NOOP\r\n", id="ftp"),
        pytest.param(TCP(dport=1883), b"\xc0\x00", id="mqtt"),
        pytest.param(UDP(dport=41234), bytes(range(256)) + b"\\x00 ", id="binary-udp"),
        pytest.param(TCP(flags="A"), b"", id="empty-ack"),
    ],
)
def test_transfer_round_trip(transport, payload):
    """协议解码结果不能替换或重复原始载荷，预览应保留字节和独立填充。"""
    padding = b"\x00\xff\x00"
    frame = bytes(ETHER / IP() / transport / Raw(payload) / Padding(padding))
    result = _map_frame(frame)
    assert result["skippedLayers"] == []
    layers = result["layers"]
    editable = payload.startswith((b"GET ", b"POST ", b"HTTP/1.1 204"))
    names = (
        ["Ether", "IP", transport.name]
        + (["HTTP" if editable else "Raw"] if payload else [])
        + ["Padding"]
    )
    assert [layer["name"] for layer in layers] == names
    if payload and not editable:
        assert layers[-2]["fields"]["load"] == bytes_to_escaped_string(payload)
    preview = preview_packet(PacketPreviewRequest.model_validate(result))
    assert bytes.fromhex(preview["hex"]) == frame


@pytest.mark.parametrize(
    "headers",
    [
        ETHER
        / Dot1Q(vlan=3)
        / IP(options=[IPOption_NOP()])
        / TCP(options=[("MSS", 1460)]),
        ETHER / Dot1AD() / Dot1Q() / IPv6() / IPv6ExtHdrHopByHop() / UDP(),
    ],
)
def test_payload_range_accounts_for_encapsulation_and_options(headers):
    """扩展头和选项改变起始位置，抓包截断只影响可用长度。"""
    frame = bytes(headers / Raw(b"captured-tail"))
    detail = packet_to_detail(1, frame[:-5], 1)
    assert detail["transport_payload"] == {"offset": len(frame) - 13, "length": 8}


def test_transfer_keeps_unsupported_header_warning():
    """嵌套 VLAN 不应错位读取载荷，仍需提示构造器不支持的外层封装。"""
    payload = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    frame = bytes(ETHER / Dot1AD() / Dot1Q() / IPv6() / TCP(dport=80) / Raw(payload))
    result = _map_frame(frame)
    assert result["skippedLayers"] == ["802_1AD"]
    assert result["layers"][-1]["http"]["headers"][0]["value"] == "example.test"


def test_udp_length_separates_all_trailing_bytes():
    """UDP 长度之外的数据与链路填充合并为一个尾部层。"""
    frame = bytes(ETHER / IP() / UDP(len=10) / Raw(b"abextra") / Padding(b"pad"))
    assert _map_frame(frame)["layers"][-2:] == [
        {"name": "Raw", "fields": {"load": "ab"}},
        {"name": "Padding", "fields": {"load": "extrapad"}},
    ]


@pytest.mark.parametrize("transport", [TCP(dataofs=4), TCP(dataofs=15), UDP(len=6)])
def test_invalid_transport_header_does_not_import_partial_data(transport):
    """头长无效时拒绝转换，防止误用应用层解码后的局部内容。"""
    frame = bytes(ETHER / IP() / transport / Raw(b"body"))
    assert packet_to_detail(1, frame, 1)["transport_payload"] is None
    assert _map_frame(frame) is None


def test_arp_padding_stays_separate():
    """无 TCP 或 UDP 的帧保留已有字段映射和填充。"""
    frame = bytes(ETHER / ARP(hwsrc=ETHER.src) / Padding(b"\x00\xff"))
    result = _map_frame(frame)
    assert result["skippedLayers"] == []
    assert [layer["name"] for layer in result["layers"]] == ["Ether", "ARP", "Padding"]
    assert result["layers"][1]["fields"]["op"] == "who-has"
    assert result["layers"][-1]["fields"]["load"] == r"\x00\xff"


def test_http_body_split_across_frames():
    """请求头与首段正文一起导入，后续帧不重复生成请求头或拼接其他帧。"""
    first = b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 15\r\n\r\nfirst"
    for seq, payload in [(1, first), (1 + len(first), b"next-part!")]:
        frame = bytes(
            ETHER
            / IP()
            / TCP(sport=45000, dport=80, seq=seq, flags="PA")
            / Raw(payload)
        )
        if seq == 1:
            layers = packet_to_detail(1, frame, 1)["layers"]
            assert [layer["name"] for layer in layers[-3:]] == [
                "HTTP 1",
                "HTTP Request",
                "Raw",
            ]
        result = _map_frame(frame)
        assert result["skippedLayers"] == []
        assert result["layers"][3:] == [
            {"name": "Raw", "fields": {"load": bytes_to_escaped_string(payload)}}
        ]
        preview = preview_packet(PacketPreviewRequest.model_validate(result))
        assert bytes.fromhex(preview["hex"]) == frame
