"""把单个 multipart 文件直接写入数据卷，避免临时目录和持久卷各存一份。"""

from pathlib import Path

from fastapi import HTTPException, Request
from python_multipart import MultipartParser
from python_multipart.multipart import parse_options_header
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.services.pcap_parser import require_space


async def receive_capture(request: Request, target: Path) -> tuple[str, int]:
    """累计文件内容而非 HTTP 包装字节，并验证结束分隔符以识别中断的节点导入。"""
    media, options = parse_options_header(request.headers.get("content-type", ""))
    boundary = options.get(b"boundary")
    if media != b"multipart/form-data" or not boundary or len(boundary) > 200:
        raise HTTPException(400, "Invalid multipart boundary")
    name = bytearray()
    value = bytearray()
    filename = ""
    complete = False
    size = 0
    received = 0

    def field(data: bytes, start: int, end: int):
        """分块拼接有限长度的表单头名称。"""
        name.extend(data[start:end])
        if len(name) > 256:
            raise HTTPException(400, "Invalid header")

    def header(data: bytes, start: int, end: int):
        """拒绝过长的文件名及表单头值。"""
        value.extend(data[start:end])
        if len(value) > 8192:
            raise HTTPException(400, "Invalid header")

    def header_end():
        """只接受一个名为 file 的文件字段。"""
        nonlocal filename
        if name.lower() == b"content-disposition":
            _, params = parse_options_header(bytes(value))
            if (
                filename
                or params.get(b"name") != b"file"
                or not params.get(b"filename")
            ):
                raise HTTPException(400, "Expected one capture file")
            filename = Path(params[b"filename"].decode("utf-8", "replace")).name
        name.clear()
        value.clear()

    def begin():
        """额外的分段不能拼接到已接收的文件。"""
        if filename:
            raise HTTPException(400, "Expected one capture file")

    def validate():
        """上传前检查扩展名，原始文件名不作为存储路径。"""
        if Path(filename).suffix.lower() not in settings.ALLOWED_PCAP_EXTENSIONS:
            raise HTTPException(400, "Only .pcap and .pcapng files are supported")

    def finish():
        """完整接收最终边界后才可提交任务。"""
        nonlocal complete
        complete = True

    def write(data: bytes, start: int, end: int):
        """在写入前校验实际文件大小，定期检查卷剩余空间。"""
        nonlocal size
        if size + end - start > settings.MAX_FILE_SIZE:
            raise HTTPException(
                413, f"File exceeds {settings.MAX_FILE_SIZE // (1024**2)} MiB"
            )
        if size == 0 or (size >> 20) != ((size + end - start) >> 20):
            require_space(end - start)
        output.write(data[start:end])
        size += end - start

    parser = MultipartParser(
        boundary,
        {
            "on_part_begin": begin,
            "on_header_field": field,
            "on_header_value": header,
            "on_header_end": header_end,
            "on_headers_finished": validate,
            "on_part_data": write,
            "on_end": finish,
        },
    )
    try:
        require_space()
        with target.open("xb") as output:
            async for chunk in request.stream():
                received += len(chunk)
                if received > settings.MAX_FILE_SIZE + 65536:
                    raise HTTPException(413, "Upload too large")
                if chunk:
                    await run_in_threadpool(parser.write, chunk)
            parser.finalize()
        if not complete or not filename or not size:
            raise HTTPException(400, "Incomplete capture upload")
        return filename, size
    except OSError as exc:
        raise HTTPException(507, "Insufficient storage for capture") from exc
    except ValueError as exc:
        raise HTTPException(400, "Invalid multipart upload") from exc
