"""用离线构造的报文核对快速摘要、完整详情与原始记录的一致性。"""

from struct import pack

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP, IPOption_NOP
from scapy.layers.inet6 import (
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
)
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether

from app.services.capture_reader import Frame
from app.services.frame_summary import (
    SummaryCounts,
    TcpHistory,
    detect_protocol,
    summarize,
)
from app.services.packet_utils import parse_raw_packet
from app.services.protocol_decode import decode_application_protocols

SRC = "00:11:22:33:44:55"
DST = "00:aa:bb:cc:dd:ee"


def ethernet():
    """明确指定两端地址，避免测试依赖本机网卡与路由。"""
    return Ether(src=SRC, dst=DST)


def ipv4():
    """使用文档示例网段生成 IPv4 头。"""
    return IP(src="192.0.2.1", dst="198.51.100.1")


def ipv6():
    """使用文档示例地址生成 IPv6 头。"""
    return IPv6(src="2001:db8::1", dst="2001:db8::2")


def fast(data: bytes, history: TcpHistory | None = None):
    """必须实际命中快速路径，避免完整解码掩盖覆盖率回退。"""
    counts = SummaryCounts()
    row = summarize(7, 13, Frame(97, data, 1, 1.25), history or TcpHistory(), counts)
    assert counts == SummaryCounts(fast=1)
    assert (
        row["file_key"],
        row["packet_index"],
        row["file_offset"],
        row["timestamp"],
        row["length"],
    ) == (7, 13, 97, 1.25, len(data))
    assert (row["src_mac"], row["dst_mac"]) == (SRC, DST)
    return row


@pytest.mark.parametrize("tags", [(), (42,), (300, 42)])
@pytest.mark.parametrize("network", [ipv4, ipv6])
@pytest.mark.parametrize("transport", [TCP, UDP])
def test_tagged_endpoints(tags, network, transport):
    """单标签和双标签不能改变原始端点、协议和文件位置。"""
    packet = ethernet()
    if len(tags) == 2:
        packet = packet / Dot1AD(vlan=tags[0])
    if tags:
        packet = packet / Dot1Q(vlan=tags[-1])
    data = bytes(packet / network() / transport(sport=32001, dport=9001) / b"data")
    row = fast(data)
    decoded = parse_raw_packet(data, 1)
    ip = decoded[IP] if network is ipv4 else decoded[IPv6]
    assert (row["src_ip"], row["dst_ip"]) == (ip.src, ip.dst)
    assert (row["src_port"], row["dst_port"]) == (32001, 9001)
    assert row["transport"] == row["protocol"] == transport.__name__
    for tag in tags:
        assert f"VLAN {tag}" in row["summary"]


def test_offsets_and_tcp_padding():
    """变长 IP/TCP 头与链路填充不进入 TCP 载荷计数。"""
    ip = ipv4()
    ip.options = [IPOption_NOP()]
    for network in (ip, ipv6() / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt()):
        base = (
            ethernet()
            / Dot1Q(vlan=25)
            / network
            / TCP(
                sport=43001,
                dport=80,
                flags="A",
                seq=42,
                options=[("Timestamp", (1, 2))],
            )
        )
        history = TcpHistory()
        assert fast(bytes(base) + bytes(12), history)["anomalies"] is None
        data = bytes(base / b"body")
        assert fast(data, history)["anomalies"] is None
        assert fast(data, history)["anomalies"] == "TCP Retransmission"


@pytest.mark.parametrize(
    ("payload", "label"),
    [
        (b"GET / HTTP/1.1\r\nHost: test.invalid\r\n\r\n", "HTTP"),
        (b"HTTP/1.0 200 OK\r\n\r\n", "HTTP"),
        (b"GET /with space HTTP/1.1\r\n\r\n", "HTTP"),
        (b"PATCH / HTTP/1.1\r\n\r\n", "HTTP"),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HTTP/2"),
        (b"content with HTTP/1.1\r\n", "TCP"),
        (b"GET / HTTP/1.1", "TCP"),
        (b"HTTP/1.1 abc Bad\r\n", "TCP"),
        (b"", "TCP"),
    ],
)
def test_http_start_line(payload, label):
    """首行必须完整，HTTP/2 前言、续传数据和空 ACK 分别处理。"""
    data = bytes(ethernet() / ipv6() / TCP(sport=40000, dport=8080) / payload)
    assert fast(data)["protocol"] == label


@pytest.mark.parametrize(("tcp", "port"), [(False, 53), (False, 5353), (True, 53)])
@pytest.mark.parametrize("answer", [False, True])
def test_dns_frames(tcp, port, answer):
    """DNS 事务号可能与 TLS 记录类型同前缀，TCP 首部还需处理长度字段。"""
    query = DNSQR(qname="example.invalid")
    dns = DNS(id=0x1603, qd=query, qr=int(answer))
    if answer:
        dns.an = DNSRR(rrname="example.invalid", rdata="192.0.2.1")
    body = bytes(dns)
    if tcp:
        body = pack("!H", len(body)) + body
    ports = (port, 49001) if answer else (49001, port)
    network = (
        ethernet()
        / Dot1Q(vlan=2)
        / ipv4()
        / (TCP if tcp else UDP)(sport=ports[0], dport=ports[1])
    )
    raw = bytes(network / body)
    assert fast(raw)["protocol"] == "DNS"
    packet = parse_raw_packet(raw, 1)
    assert detect_protocol(packet) == "DNS"
    assert not decode_application_protocols(packet)


@pytest.mark.parametrize("tcp", [False, True])
def test_dns_requires_valid_structure(tcp):
    """不能仅凭 DNS 端口识别截断报文或随机正文。"""
    transport = TCP if tcp else UDP
    pkt = ethernet() / ipv6() / transport(sport=50001, dport=53)
    invalid = [
        b"",
        b"not a dns packet",
        bytes(12),
        bytes(DNS(qd=DNSQR(qname="example.invalid")))[:-1],
    ]
    for payload in invalid:
        if tcp:
            payload = pack("!H", len(payload) + 1) + payload
        assert fast(bytes(pkt / payload))["protocol"] == transport.__name__


def test_slow_path_and_short_frames():
    """不支持的协议、分片、异常长度和截断帧必须交给完整解码。"""
    udp = UDP(sport=40000, dport=9999)
    tagged = bytes(
        ethernet() / Dot1AD() / Dot1Q() / ipv6() / IPv6ExtHdrDestOpt() / udp / b"xyz"
    )
    malformed = [
        bytes(ethernet() / IP(flags="MF") / udp / b"x"),
        bytes(ethernet() / ipv6() / IPv6ExtHdrFragment() / udp / b"x"),
        bytes(ethernet() / Dot1Q() / Dot1Q() / Dot1Q() / ipv4() / udp),
        bytes(ethernet() / ipv4() / UDP(len=40)),
        bytes(ethernet() / ipv6() / TCP(dataofs=4)),
        bytes(ethernet() / ipv6() / IPv6ExtHdrDestOpt(len=100) / udp),
    ]
    for raw in malformed + [tagged[:i] for i in range(len(tagged))]:
        counts = SummaryCounts()
        row = summarize(1, 1, Frame(24, raw, 1, 0.5), TcpHistory(), counts)
        assert counts == SummaryCounts(scapy=1)
        assert row["length"] == len(raw)


@pytest.mark.parametrize("tpid", [0x8100, 0x88A8, 0x9100])
def test_qinq_http_details(tpid):
    """不同外层标识的 QinQ 均支持端口 8000 摘要识别，详情保留两层标签。"""
    raw = bytes(
        Ether(src=SRC, dst=DST, type=tpid)
        / Dot1AD(vlan=42)
        / Dot1Q(vlan=7)
        / ipv4()
        / TCP(sport=40001, dport=8000)
        / b"GET / HTTP/1.1\r\n\r\n"
    )
    assert fast(raw)["protocol"] == "HTTP"
    packet = parse_raw_packet(raw, 1)
    assert packet[TCP].dport == 8000
    assert packet.payload.vlan == 42 and packet.payload.payload.vlan == 7
