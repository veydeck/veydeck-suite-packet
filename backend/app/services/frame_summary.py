"""从帧头生成轻量摘要，复杂协议交给 Scapy，按最近活动限制异常检测状态。"""

import re
from collections import OrderedDict
from dataclasses import dataclass
from socket import AF_INET6, inet_ntoa, inet_ntop
from struct import unpack_from
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from app.services.capture_reader import Frame
from app.services.packet_utils import (
    get_tcp_application_payload_len,
    get_transport_protocol,
    parse_raw_packet,
)
from app.services.protocol_decode import decode_payload, detect_application_protocol


def detect_protocol(pkt: Any) -> str:
    """识别应用层协议，并保留未识别报文的底层协议。"""
    app_protocol = detect_application_protocol(pkt)
    if app_protocol:
        return app_protocol
    if HTTPRequest in pkt or HTTPResponse in pkt:
        return "HTTP"
    if DNS in pkt:
        return "DNS"
    if TCP in pkt:
        return "TCP"
    if UDP in pkt:
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    if ARP in pkt:
        return "ARP"
    if IPv6 in pkt:
        return "IPv6"
    if IP in pkt:
        return "IP"
    if Ether in pkt:
        return "Ether"
    return "UNKNOWN"


def packet_to_summary_dict(index: int, pkt: Any) -> dict:
    """保留非常规链路和嵌套协议的 Scapy 解码结果。"""
    item = {
        "packet_index": index,
        "timestamp": float(pkt.time)
        if hasattr(pkt, "time") and pkt.time is not None
        else None,
        "length": len(pkt),
        "protocol": detect_protocol(pkt),
        "src_mac": None,
        "dst_mac": None,
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "summary": pkt.summary() if hasattr(pkt, "summary") else "",
        "transport": get_transport_protocol(pkt),
        "initial_syn": False,
        "anomalies": None,
    }

    if Ether in pkt:
        item["src_mac"] = pkt[Ether].src
        item["dst_mac"] = pkt[Ether].dst

    if IP in pkt:
        item["src_ip"] = pkt[IP].src
        item["dst_ip"] = pkt[IP].dst
    elif IPv6 in pkt:
        item["src_ip"] = pkt[IPv6].src
        item["dst_ip"] = pkt[IPv6].dst

    if TCP in pkt:
        item["src_port"] = pkt[TCP].sport
        item["dst_port"] = pkt[TCP].dport
    elif UDP in pkt:
        item["src_port"] = pkt[UDP].sport
        item["dst_port"] = pkt[UDP].dport

    return item


class TcpHistory:
    """按方向保留最近活跃连接及有载荷序列号，淘汰后不再推断久远的重传。"""

    def __init__(self, max_flows: int = 16384, max_sequences: int = 131072):
        """流和序列号使用两个独立的全局上限。"""
        self.flows = OrderedDict()
        self.sequences = OrderedDict()
        self.max_flows = max_flows
        self.max_sequences = max_sequences

    def observe(self, item: dict, seq: int, flags: int, length: int):
        """仅有应用载荷的包参与重传及乱序判断，排除保活探测。"""
        key = (item["src_ip"], item["src_port"], item["dst_ip"], item["dst_port"])
        syn = bool(flags & 2)
        item["initial_syn"] = syn and not flags & 16
        prior = self.flows.pop(key, None)
        maximum, next_seq, seen_syn, generation = prior or (
            seq,
            seq + length,
            False,
            object(),
        )
        errors = []
        if syn and seen_syn:
            errors.append("TCP Dup SYN")
        if length:
            entry = (generation, seq)
            if entry in self.sequences:
                errors.append("TCP Retransmission")
                self.sequences.move_to_end(entry)
            else:
                if seq < maximum and not (
                    length == 1 and seq in (next_seq - 1, maximum - 1)
                ):
                    errors.append("TCP Out-of-Order")
                self.sequences[entry] = None
                if len(self.sequences) > self.max_sequences:
                    self.sequences.popitem(last=False)
        self.flows[key] = (
            max(maximum, seq),
            max(next_seq, seq + length),
            seen_syn or syn,
            generation,
        )
        if len(self.flows) > self.max_flows:
            self.flows.popitem(last=False)
        item["anomalies"] = ",".join(errors) or None


@dataclass(slots=True)
class SummaryCounts:
    """按文件累计实际生成摘要的路径，不记录报文内容。"""

    fast: int = 0
    scapy: int = 0


# 限制在首行，允许实际抓包中未转义的空格，禁止跨行匹配请求目标。
_HTTP_LINE = re.compile(
    rb"(?:(?:GET|HEAD|POST|PUT|PATCH|DELETE|CONNECT|OPTIONS|TRACE) [^\x00-\x20][^\x00-\x1f]* HTTP/1\.[01]"
    rb"|HTTP/1\.[01] [1-5][0-9]{2}(?: [^\r\n]*)?)\r\n"
)


def _dns_message(payload: bytes, tcp: bool) -> bool:
    """校验 DNS 帧边界、标准操作码和首个问题，详情中的完整记录由 Scapy 解码。"""
    offset = 2 if tcp else 0
    if len(payload) < offset + 12:
        return False
    end = offset + unpack_from("!H", payload)[0] if tcp else len(payload)
    if end > len(payload) or end < offset + 12:
        return False
    flags, questions, answers, authority, extra = unpack_from(
        "!5H", payload, offset + 2
    )
    if flags & 0x7840:  # 非标准查询或保留位
        return False
    start = offset + 12
    records = answers + authority + extra
    if start + 5 * questions + 11 * records > end:
        return False
    if not questions:
        # mDNS 可直接发布资源记录，无问题区。至少要容纳一条完整记录头。
        return bool(flags & 0x8000 and records)
    cursor = start
    limit = min(end - 4 - 5 * (questions - 1) - 11 * records, start + 255)
    while cursor < limit:
        length = payload[cursor]
        if not length:
            return True
        if length > 63:
            return False
        cursor += 1 + length
    return False


def _protocol(payload: bytes, ports: set[int], tcp: bool) -> str:
    """按首行或消息结构识别应用层，避免将端口上的空包及续传正文直接标为应用协议。"""
    transport = "TCP" if tcp else "UDP"
    if not payload:
        return transport
    if tcp and ports & {80, 8080, 8000} and _HTTP_LINE.match(payload, 0, 8192):
        return "HTTP"
    if (53 in ports or (not tcp and 5353 in ports)) and _dns_message(payload, tcp):
        return "DNS"
    insights = decode_payload(payload, ports)
    return insights[0]["protocol"] if insights else transport


def _ethernet(data: bytes, history: TcpHistory) -> dict | None:
    """逐层校验以太网、VLAN 和 IP 边界，始终使用原始帧偏移，排除链路填充。"""
    if len(data) < 14:
        return None
    network = 14
    kind = unpack_from("!H", data, 12)[0]
    tags = ""
    # 只展开两层标签，保留更深嵌套的完整解码行为。
    for _ in range(2):
        if kind not in (0x8100, 0x88A8, 0x9100):
            break
        if len(data) < network + 4:
            return None
        tci, kind = unpack_from("!HH", data, network)
        tags += f" / VLAN {tci & 0xFFF}"
        network += 4
    if kind == 0x0800:
        if len(data) < network + 20 or data[network] >> 4 != 4:
            return None
        header = (data[network] & 15) * 4
        size, _, fragment = unpack_from("!HHH", data, network + 2)
        if header < 20 or fragment & 0x3FFF or network + size > len(data):
            return None
        end = network + size
        segment = network + header
        proto = data[network + 9]
        layer = "IP"
        src = inet_ntoa(data[network + 12 : network + 16])
        dst = inet_ntoa(data[network + 16 : network + 20])
    elif kind == 0x86DD:
        if len(data) < network + 40 or data[network] >> 4 != 6:
            return None
        size, proto = unpack_from("!HB", data, network + 4)
        segment = network + 40
        end = segment + size
        if not size or end > len(data):
            return None
        # 仅跳过长度明确的逐跳、路由和目的选项，分片及其他扩展头交给完整解码。
        for _ in range(8):
            if proto not in (0, 43, 60):
                break
            if segment + 2 > end:
                return None
            proto = data[segment]
            segment += (data[segment + 1] + 1) * 8
        layer = "IPv6"
        src = inet_ntop(AF_INET6, data[network + 8 : network + 24])
        dst = inet_ntop(AF_INET6, data[network + 24 : network + 40])
    else:
        return None
    if proto not in (6, 17) or segment + 8 > end:
        return None
    tcp = proto == 6
    sport, dport = unpack_from("!HH", data, segment)
    if tcp:
        if segment + 20 > end:
            return None
        start = segment + (data[segment + 12] >> 4) * 4
        if start < segment + 20 or start > end:
            return None
    else:
        start = segment + 8
        if unpack_from("!H", data, segment + 4)[0] != end - segment:
            return None
    protocol = _protocol(data[start:end], {sport, dport}, tcp)
    endpoints = (
        f"{src}:{sport} > {dst}:{dport}"
        if layer == "IP"
        else f"[{src}]:{sport} > [{dst}]:{dport}"
    )
    item = {
        "src_mac": data[6:12].hex(":"),
        "dst_mac": data[:6].hex(":"),
        "src_ip": src,
        "dst_ip": dst,
        "src_port": sport,
        "dst_port": dport,
        "transport": "TCP" if tcp else "UDP",
        "protocol": protocol,
        "initial_syn": False,
        "summary": f"Ether{tags} / {layer} / {protocol} {endpoints}",
        "anomalies": None,
    }
    if tcp:
        history.observe(
            item,
            unpack_from("!I", data, segment + 4)[0],
            data[segment + 13],
            end - start,
        )
    return item


def summarize(
    file_key: int,
    index: int,
    frame: Frame,
    history: TcpHistory,
    counts: SummaryCounts | None = None,
) -> dict:
    """只存帧位置与检索字段，时间戳来自文件中的记录而非解码时间。"""
    item = _ethernet(frame.data, history) if frame.linktype == 1 else None
    if item is None:
        packet = parse_raw_packet(frame.data, frame.linktype)
        item = packet_to_summary_dict(index, packet)
        if item["src_ip"] and TCP in packet:
            tcp = packet[TCP]
            history.observe(
                item, int(tcp.seq), int(tcp.flags), get_tcp_application_payload_len(tcp)
            )
        if counts is not None:
            counts.scapy += 1
    elif counts is not None:
        counts.fast += 1
    item.update(
        file_key=file_key,
        packet_index=index,
        timestamp=frame.timestamp,
        file_offset=frame.offset,
        linktype=frame.linktype,
        length=len(frame.data),
    )
    return item
