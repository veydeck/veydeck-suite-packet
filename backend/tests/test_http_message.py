"""HTTP 编辑的消息边界、字节保真、长度校验及实际预览与导出回归。"""

import pytest
from scapy.utils import wrpcap

from app.api.builders import preview_packet
from app.schemas.schemas import (
    HttpHeader,
    HttpMessage,
    PacketPreviewRequest,
    PacketPreviewResponse,
)
from app.services.capture_reader import frames
from app.services.http_message import inspect_http, serialize_http
from app.services.packet_builder import build_packet_from_spec


@pytest.mark.parametrize(
    "payload",
    [
        b"GET /p?q=%2F+a HTTP/1.0\r\nX-Empty:\r\n\r\n",
        b"CHECK / HTTP/1.1\r\nhOst:\texample.test  \r\nX-A:a\r\nX-A: b\r\n\r\n",
        b"HTTP/1.1 200 Custom OK\r\nSet-Cookie:a=1\r\nSet-Cookie:  b=2\r\ncontent-length:\t0004 \r\n\r\nbody",
        b"HTTP/1.0 304 Not Modified\r\nContent-Length: 4000\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n\x00\x01\xff\\a",
        b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{}\r\n",
    ],
)
def test_lossless_http_preview_and_export(payload, tmp_path):
    """非标准端口、二进制、重复头和原始空白经预览、PCAP 写入仍一致。"""
    message = inspect_http(payload)["http"]
    spec = PacketPreviewRequest.model_validate(
        {
            "layers": [
                {
                    "name": "Ether",
                    "fields": {"src": "00:11:22:33:44:55", "dst": "00:11:22:33:44:66"},
                },
                {
                    "name": "IPv6",
                    "fields": {"src": "2001:db8::1", "dst": "2001:db8::2"},
                },
                {"name": "TCP", "fields": {"sport": 45000, "dport": 8123}},
                {"name": "HTTP", "http": message},
                {"name": "Padding", "fields": {"load": r"\x00\xff"}},
            ]
        }
    )
    preview = PacketPreviewResponse.model_validate(preview_packet(spec))
    assert preview.http and serialize_http(preview.http) == payload
    assert bytes.fromhex(preview.hex)[74:] == payload + b"\x00\xff"
    path = tmp_path / "http.pcap"
    wrpcap(str(path), [build_packet_from_spec(spec.model_dump())])
    assert next(frames(path)).data == bytes.fromhex(preview.hex)


def test_edit_header_then_utf8_body():
    """单独编辑头字段不改变其余行，修改正文按 UTF-8 字节数更新长度。"""
    payload = (
        b"HTTP/1.1 200 OK\r\nX-A:  one\r\nX-A:\ttwo \r\ncontent-length:003\r\n\r\nabc"
    )
    message = HttpMessage.model_validate(inspect_http(payload)["http"])
    message.headers[0].value = "changed"
    assert serialize_http(message) == payload.replace(b"one", b"changed")
    message.body = "中文"
    assert serialize_http(message).endswith(
        b"X-A:\ttwo \r\ncontent-length:6\r\n\r\n" + "中文".encode()
    )


@pytest.mark.parametrize(
    ("payload", "issue"),
    [
        (b"GET / HTTP/1.1\r\nHost: x\r\n", "incomplete"),
        (b"HTTP/1.1 200 OK\r\n\r\nabc", "unframed"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\na", "incomplete"),
        (b"GET / HTTP/1.0\r\n\r\nGET / HTTP/1.0\r\n\r\n", "trailing"),
        (b"HTTP/1.1 204 Empty\r\n\r\nabc", "trailing"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "transfer"),
        (b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n", "compressed"),
        (
            b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "invalid",
        ),
        (b"GET / HTTP/1.1\r\nHost: x\r\nBad Header: x\r\n\r\n", "invalid"),
        (b"GET / HTTP/1.1\r\nHost: x\r\nX: \xff\r\n\r\n", "invalid"),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "version"),
    ],
)
def test_raw_keeps_uncertain_payload(payload, issue):
    """无法可靠还原的载荷不提供结构化消息，并解释保留原因。"""
    assert inspect_http(payload) == {"http_issue": issue}


@pytest.mark.parametrize(
    "patch",
    [
        {"status": "204", "body": "abc"},
        {"status": "304", "body": "abc"},
        {"status": "600"},
        {"reason": "bad\nline"},
        {"body_format": "hex", "body": "ff 0"},
        {"headers": [{"name": "X-Test", "value": "first\r\nsecond"}]},
        {
            "headers": [
                {"name": "Transfer-Encoding", "value": "chunked"},
                {"name": "Content-Length", "value": "0"},
            ]
        },
        {"headers": [{"name": "Host", "value": "x", "whitespace": "\n"}]},
        {"kind": "request", "method": "bad method"},
        {"kind": "request", "target": "a b"},
        {"kind": "request", "headers": []},
        {"body": "x" * 65536},
    ],
    ids=[
        "204",
        "304",
        "status",
        "reason",
        "hex",
        "line",
        "encoding",
        "whitespace",
        "method",
        "target",
        "host",
        "size",
    ],
)
def test_reject_invalid_message(patch):
    """直接调用构造接口也不能绕过字段和消息边界检查。"""
    message = HttpMessage.model_validate({"kind": "response", "headers": [], **patch})
    with pytest.raises(ValueError, match="HTTP"):
        serialize_http(message)


def test_automatic_length_for_text_and_hex():
    """无正文请求不强行添加长度，十六进制正文使用解码后的字节数。"""
    message = HttpMessage(
        kind="request", headers=[HttpHeader(name="Host", value="example.test")]
    )
    assert b"Content-Length" not in serialize_http(message)
    message.body_format = "hex"
    message.body = "ff 00 5c 0a"
    assert serialize_http(message).endswith(b"Content-Length: 4\r\n\r\n\xff\0\\\n")


@pytest.mark.parametrize(
    "names",
    [
        ["IP", "UDP", "HTTP"],
        ["IP", "TCP", "HTTP", "Raw"],
        ["HTTP"],
        ["IP", "TCP", "HTTP", "HTTP"],
    ],
)
def test_http_requires_exclusive_tcp_payload(names):
    """HTTP 层和其他业务载荷不能重复序列化。"""
    layers = [{"name": name, "fields": {}} for name in names]
    for layer in layers:
        if layer["name"] == "HTTP":
            layer["http"] = {"kind": "response", "headers": []}
    with pytest.raises(ValueError, match="HTTP"):
        build_packet_from_spec({"layers": layers})
