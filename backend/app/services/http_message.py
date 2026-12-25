"""单帧 HTTP/1.x 无损编解码。只在消息边界明确且可逐字节往返时开放编辑。"""

import re
from typing import Any

from app.schemas.schemas import HttpHeader, HttpMessage

_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_REQUEST = re.compile(rb"([^ ]+) ([^ ]+) HTTP/(1\.[01])")
_RESPONSE = re.compile(rb"HTTP/(1\.[01]) ([1-5][0-9]{2}) (.*)")
_MAX_MESSAGE = 65535


def _body_bytes(message: HttpMessage) -> bytes:
    """文本按 UTF-8 编码，二进制只接受完整的十六进制字节。"""
    if message.body_format != "hex":
        return message.body.encode("utf-8")
    try:
        return bytes.fromhex(re.sub(r"[ \t\r\n]", "", message.body))
    except ValueError as exc:
        raise ValueError("HTTP: invalid hexadecimal body") from exc


def _start_line(message: HttpMessage) -> str:
    """校验首行的分隔符和取值，保留请求目标的原始编码。"""
    version = f"HTTP/{message.version}"
    if message.kind == "request":
        if not _TOKEN.fullmatch(message.method):
            raise ValueError("HTTP: invalid method")
        if not re.fullmatch(r"[!-~]+", message.target):
            raise ValueError("HTTP: invalid request target")
        return f"{message.method} {message.target} {version}"
    if not re.fullmatch(r"[1-5][0-9]{2}", message.status) or _CONTROL.search(
        message.reason
    ):
        raise ValueError("HTTP: invalid status line")
    return f"{version} {message.status} {message.reason}"


def _no_body(message: HttpMessage) -> bool:
    """依据当前响应状态判断能否携带正文，不猜测其他帧中的请求方法。"""
    return message.kind == "response" and (
        message.status.startswith("1") or message.status in ("204", "304")
    )


def _length_value(value: str) -> int:
    """限制长度字段的十进制语法，避免把非法值当作自动长度。"""
    digits = value.strip(" \t")
    if not re.fullmatch("[0-9]{1,20}", digits):
        raise ValueError("HTTP: invalid Content-Length")
    return int(digits)


def serialize_http(message: HttpMessage) -> bytes:
    """预览和导出共用同一份编码逻辑，仅在长度变化时改写原长度字段。"""
    lines = [_start_line(message)]
    body = _body_bytes(message)
    no_body = _no_body(message)
    if no_body and body:
        raise ValueError("HTTP: this status does not allow a body")
    has_length = False
    hosts = 0
    for header in message.headers:
        name, value = header.name.lower(), header.value
        if (
            not _TOKEN.fullmatch(header.name)
            or _CONTROL.search(value)
            or header.whitespace.strip(" \t")
        ):
            raise ValueError("HTTP: invalid header name or value")
        if name == "host":
            hosts += 1
            if not value.strip() or hosts > 1:
                raise ValueError("HTTP: invalid or duplicate Host")
        if name == "transfer-encoding" or (
            name == "content-encoding" and value.strip().lower() != "identity"
        ):
            raise ValueError("HTTP: use Raw for transfer or content encoding")
        if name == "content-length":
            if has_length or (no_body and message.status != "304"):
                raise ValueError("HTTP: duplicate or forbidden Content-Length")
            has_length = True
            if _length_value(value) != len(body) and not no_body:
                value = str(len(body))
        lines.append(f"{header.name}:{header.whitespace}{value}")
    if message.kind == "request" and message.version == "1.1" and hosts != 1:
        raise ValueError("HTTP: Host is required for HTTP/1.1")
    if not has_length and not no_body and (body or message.kind == "response"):
        lines.append(f"Content-Length: {len(body)}")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    if len(payload) > _MAX_MESSAGE:
        raise ValueError("HTTP: message exceeds a single packet")
    return payload


def _parse_start(line: bytes) -> HttpMessage | None:
    """识别 HTTP/1.x 请求或响应，拒绝其他版本和非标准分隔符。"""
    if match := _REQUEST.fullmatch(line):
        return HttpMessage(
            kind="request",
            method=match[1].decode("ascii"),
            target=match[2].decode("ascii"),
            version="1.0" if match[3] == b"1.0" else "1.1",
            headers=[],
        )
    if match := _RESPONSE.fullmatch(line):
        return HttpMessage(
            kind="response",
            version="1.0" if match[1] == b"1.0" else "1.1",
            status=match[2].decode(),
            reason=match[3].decode(),
            headers=[],
        )
    return None


def _read_message(payload: bytes) -> tuple[HttpMessage | None, str | None]:
    """检查消息定界与编码，不尝试拼接分段、解压或拆分流水线消息。"""
    head, separator, body = payload.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if lines[0] == b"PRI * HTTP/2.0":
        return None, "version"
    message = _parse_start(lines[0])
    if not message:
        return None, "invalid"
    if not separator:
        return None, "incomplete"
    length = None
    content_type = ""
    for line in lines[1:]:
        key, colon, rest = line.partition(b":")
        if not colon:
            return None, "invalid"
        value = rest.lstrip(b" \t")
        header = HttpHeader(
            name=key.decode("ascii"),
            value=value.decode(),
            whitespace=rest[: len(rest) - len(value)].decode(),
        )
        message.headers.append(header)
        name = header.name.lower()
        if name == "transfer-encoding":
            return None, "transfer"
        if name == "content-encoding" and header.value.strip().lower() != "identity":
            return None, "compressed"
        if name == "content-type":
            content_type = header.value.lower()
        if name == "content-length":
            if length is not None:
                return None, "invalid"
            length = _length_value(header.value)

    if _no_body(message):
        length = 0
    elif length is None:
        if message.kind == "response":
            return None, "unframed"
        length = 0
    if len(body) != length:
        return None, "incomplete" if len(body) < length else "trailing"

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if (
        text is None
        or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", body)
        or "octet-stream" in content_type
    ):
        message.body_format, message.body = "hex", body.hex(" ")
    else:
        message.body_format = "json" if "json" in content_type else "text"
        message.body = text
    if serialize_http(message) != payload:
        return None, "invalid"
    return message, None


def inspect_http(payload: bytes) -> dict[str, Any]:
    """非 HTTP 载荷不附加提示，无法无损解析的疑似 HTTP 报文继续使用 Raw。"""
    first = payload[:_MAX_MESSAGE].partition(b"\n")[0]
    if not first.startswith(b"HTTP/") and b" HTTP/" not in first:
        return {}
    if len(payload) > _MAX_MESSAGE:
        return {"http_issue": "oversize"}
    try:
        message, issue = _read_message(payload)
    except ValueError:
        return {"http_issue": "invalid"}
    return {"http": message.model_dump()} if message else {"http_issue": issue}
