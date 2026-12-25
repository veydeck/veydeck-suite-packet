"""从帧头生成轻量摘要，复杂协议交给 Scapy，按最近活动限制异常检测状态。"""

from collections import OrderedDict
from socket import inet_ntoa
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


def _ipv4(data: bytes, history: TcpHistory) -> dict | None:
    """普通以太网 IPv4 帧直接读取定长字段，分片和特殊协议使用完整解码。"""
    if len(data) < 42 or data[12:15] != b"\x08\x00\x45" or data[23] not in (6, 17):
        return None
    size, _, fragment = unpack_from("!HHH", data, 16)
    end = 14 + size
    if fragment & 0x3FFF or end > len(data) or size < 28:
        return None
    tcp = data[23] == 6
    sport, dport = unpack_from("!HH", data, 34)
    ports = {sport, dport}
    if ports & {53, 5353, 5355}:
        return None
    if tcp:
        if size < 40:
            return None
        start = 34 + (data[46] >> 4) * 4
        if start < 54 or start > end:
            return None
    else:
        start = 42
        if unpack_from("!H", data, 38)[0] != size - 20:
            return None
    payload = data[start:end]
    if (
        tcp
        and ports & {80, 8080, 8000}
        and payload
        and (payload.startswith(b"HTTP/") or b" HTTP/" in payload[:8192])
    ):
        return None
    transport = "TCP" if tcp else "UDP"
    insights = decode_payload(payload, ports)
    protocol = insights[0]["protocol"] if insights else transport
    src, dst = inet_ntoa(data[26:30]), inet_ntoa(data[30:34])
    item = {
        "src_mac": data[6:12].hex(":"),
        "dst_mac": data[:6].hex(":"),
        "src_ip": src,
        "dst_ip": dst,
        "src_port": sport,
        "dst_port": dport,
        "transport": transport,
        "protocol": protocol,
        "initial_syn": False,
        "summary": f"Ether / IP / {protocol} {src}:{sport} > {dst}:{dport}",
        "anomalies": None,
    }
    if tcp:
        history.observe(item, unpack_from("!I", data, 38)[0], data[47], len(payload))
    return item


def summarize(file_key: int, index: int, frame: Frame, history: TcpHistory) -> dict:
    """只存帧位置与检索字段，时间戳来自文件中的记录而非解码时间。"""
    item = _ipv4(frame.data, history) if frame.linktype == 1 else None
    if item is None:
        packet = parse_raw_packet(frame.data, frame.linktype)
        item = packet_to_summary_dict(index, packet)
        if item["src_ip"] and TCP in packet:
            tcp = packet[TCP]
            history.observe(
                item, int(tcp.seq), int(tcp.flags), get_tcp_application_payload_len(tcp)
            )
    item.update(
        file_key=file_key,
        packet_index=index,
        timestamp=frame.timestamp,
        file_offset=frame.offset,
        linktype=frame.linktype,
        length=len(frame.data),
    )
    return item
