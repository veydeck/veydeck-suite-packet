"""在临时目录中处理只读抓包或生成离线 TCP、UDP 样本，通过 ASGI 流式上传并验证队列、统计和末页。"""

import argparse
import asyncio
import json
import os
import resource
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

import httpx


def generate(path: Path, size: int, length: int, tcp: bool = False) -> int:
    """重复 256 组端点，末包补齐文件边界，不产生任何网络流量。"""

    def record(index: int, captured: int, group: int = 0) -> bytes:
        """构造以太网 IPv4 帧及其小端记录头。"""
        ethernet = bytes.fromhex("000102030405060708090a0b0800")
        ip = pack(
            "!BBHHHBBHII",
            69,
            0,
            captured - 14,
            0,
            0,
            64,
            6 if tcp else 17,
            0,
            0xC0000200 + index,
            0xC6336401,
        )
        if tcp:
            transport = pack(
                "!HHIIBBHHH",
                40000 + index,
                9000,
                group * (length - 54),
                0,
                80,
                24,
                4096,
                0,
                0,
            )
        else:
            transport = pack("!HHHH", 40000 + index, 9000, captured - 34, 0)
        return (
            pack("<IIII", 1700000000, index, captured, captured)
            + ethernet
            + ip
            + transport
            + bytes(captured - 34 - len(transport))
        )

    count, rest = divmod(size - 24, length + 16)
    block = b"".join(record(i, length) for i in range(256))
    with path.open("wb") as target:
        target.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for group in range((count - 1) // 256):
            target.write(
                b"".join(record(i, length, group) for i in range(256)) if tcp else block
            )
        target.write(
            b"".join(
                record(i, length, (count - 1) // 256) for i in range((count - 1) % 256)
            )
        )
        target.write(record(255, length + rest, (count - 1) // 256))
    assert path.stat().st_size == size
    return count


async def run(
    root: Path, size: int, length: int, tcp: bool, source: Path | None = None
):
    """测量解析期间进程驻留峰值、落盘体积与全文件查询响应。"""
    token = root / "test-entry"
    token.write_text("test-only")
    os.environ.update(DATA_ROOT=str(root), VEYDECK_ENTRY_TOKEN_FILE=str(token))
    from app.main import app

    if source is None:
        path = root / "sample.pcap"
        expected = generate(path, size, length, tcp)
    else:
        from app.services.capture_reader import frames

        path = source
        size = path.stat().st_size
        expected = sum(1 for _ in frames(path))
        if not expected:
            raise ValueError("样本中没有数据包")
    print("samples", expected, flush=True)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
            headers={"x-veydeck-entry-token": "test-only"},
        ) as client,
    ):
        start = perf_counter()
        with path.open("rb") as file:
            response = await client.post("/api/pcaps", files={"file": file})
        response.raise_for_status()
        url = "/api/pcaps/" + response.json()["id"]
        submitted = perf_counter()
        previous = 0
        while True:
            state = (await client.get(url)).raise_for_status().json()
            if state["status"] not in ("parsing", "queued"):
                break
            if state["packet_count"] - previous >= 250000:
                previous = state["packet_count"]
                print(
                    "indexed",
                    previous,
                    round(perf_counter() - submitted, 2),
                    flush=True,
                )
            await asyncio.sleep(0.2)
        parsed = perf_counter()
        assert (
            state["status"] == "parsed"
            and state["packet_count"] == expected
            and state["parsed_bytes"] == size
        ), state
        page = (expected + 99) // 100
        rows = (
            (await client.get(url + f"/packets?page={page}")).raise_for_status().json()
        )
        assert rows["items"][-1]["index"] == expected
        listed = perf_counter()
        detail = (
            (await client.get(url + f"/packets/{expected}")).raise_for_status().json()
        )
        assert detail["index"] == expected
        decoded = perf_counter()
        stats = (await client.get(url + "/stats")).raise_for_status().json()
        distribution = stats["protocol_distribution"]
        assert sum(distribution.values()) == expected
        if source is None:
            assert distribution == {("TCP" if tcp else "UDP"): expected}
        aggregated = perf_counter()
        if source is None and size == 512 * 1024**2:
            with path.open("ab") as target:
                target.write(b"x")
            with path.open("rb") as file:
                assert (
                    await client.post("/api/pcaps", files={"file": file})
                ).status_code == 413
            assert len((await client.get("/api/pcaps")).json()) == 1
        print(
            json.dumps(
                dict(
                    frames=expected,
                    frame_size=length if source is None else None,
                    protocols=distribution,
                    parser_s=state["elapsed_seconds"],
                    file_bytes=size,
                    upload_s=submitted - start,
                    parse_s=parsed - submitted,
                    last_page_ms=1000 * (listed - parsed),
                    detail_ms=1000 * (decoded - listed),
                    stats_ms=1000 * (aggregated - decoded),
                    transport=("TCP" if tcp else "UDP") if source is None else None,
                    max_rss_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                    / 1024,
                    sqlite_mib=sum(p.stat().st_size for p in root.glob("packet.db*"))
                    / 1024**2,
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--length", type=int, choices=(64, 496, 1500), default=496)
    cli.add_argument("--mib", type=int, default=512)
    cli.add_argument("--tcp", action="store_true")
    cli.add_argument(
        "--input", type=Path, help="只读已有 PCAP 或 PCAPNG，跳过合成及超限测试"
    )
    args = cli.parse_args()
    if not 1 <= args.mib <= 512:
        cli.error("文件大小必须在 1 到 512 MiB 之间")
    if args.input is not None and (
        not args.input.is_file()
        or args.input.suffix.lower() not in {".pcap", ".pcapng"}
        or not 0 < args.input.stat().st_size <= 512 * 1024**2
    ):
        cli.error("需要 512 MiB 以内的非空 PCAP 或 PCAPNG 文件")
    with TemporaryDirectory(prefix="pcap-bench-") as directory:
        with (
            patch.dict(os.environ, {"DATA_ROOT": directory}),
            patch("app.services.operation_audit._emit"),
        ):
            asyncio.run(
                run(
                    Path(directory),
                    args.mib * 1024**2,
                    args.length,
                    args.tcp,
                    args.input,
                )
            )
