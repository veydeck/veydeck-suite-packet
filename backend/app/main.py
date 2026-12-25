"""初始化流量解析服务，使用项目清单中的套件版本。"""

import hmac
import logging
import os
import tomllib
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Event, Thread

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import PlainTextResponse

from app.api.builders import router as builders_router
from app.api.packets import router as packets_router
from app.api.pcaps import router as pcaps_router
from app.api.stats import router as stats_router
from app.core.config import settings
from app.db.session import SessionLocal, init_db
from app.services.pcap_parser import recover, run_queue, wake

# 设置基本日志
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """只在应用启动时恢复队列，关闭时等待工作线程释放文件和数据库。"""
    init_db()
    with SessionLocal() as db:
        recover(db)
    for path in settings.UPLOAD_DIR.glob("*.part"):
        path.unlink(missing_ok=True)
    stop = Event()
    worker = Thread(target=run_queue, args=(stop,), name="pcap-indexer")
    worker.start()
    try:
        yield
    finally:
        stop.set()
        wake.set()
        worker.join()


with (Path(__file__).resolve().parents[1] / "pyproject.toml").open("rb") as manifest:
    version = tomllib.load(manifest)["project"]["version"]
app = FastAPI(title=settings.PROJECT_NAME, version=version, lifespan=lifespan)

entry_token = Path(os.environ["VEYDECK_ENTRY_TOKEN_FILE"]).read_bytes().strip()
if not entry_token:
    raise RuntimeError("入口令牌为空")


class EntryAuth:
    """在路由和静态资源之前校验入口令牌，保持上传下载流式传输。"""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        """仅开放 GET /health，剥离入口凭据后转交业务应用。"""
        if scope["type"] == "http":
            headers = scope["headers"]
            tokens = [v for k, v in headers if k == b"x-veydeck-entry-token"]
            scope["headers"] = [
                (k, v) for k, v in headers if k != b"x-veydeck-entry-token"
            ]
            probe = scope["method"] == "GET" and scope["path"] == "/health"
            if not probe and (
                len(tokens) != 1 or not hmac.compare_digest(tokens[0], entry_token)
            ):
                return await PlainTextResponse("Forbidden", 403)(scope, receive, send)
        await self.app(scope, receive, send)


app.add_middleware(EntryAuth)

# 注册 API 路由
app.include_router(pcaps_router, prefix="/api/pcaps", tags=["pcaps"])
app.include_router(
    packets_router, prefix="/api/pcaps/{pcap_id}/packets", tags=["packets"]
)
app.include_router(stats_router, prefix="/api/pcaps/{pcap_id}/stats", tags=["stats"])
app.include_router(builders_router, prefix="/api", tags=["builders"])


# 健康检查接口
@app.get("/health")
def health_check():
    return {"status": "ok", "ok": True}


# SPA 静态文件映射与 Fallback 处理器
class SPAStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope):
        try:
            return await super().get_response(path, scope)
        except (HTTPException, StarletteHTTPException) as e:
            if e.status_code == 404:
                # 只让前端路由回退到 index.html；静态资源缺失必须返回 404，
                # 否则浏览器加载 JS/CSS 时会收到 text/html 并触发 MIME 错误。
                is_api_path = path.startswith("api/") or path == "api"
                is_static_asset = path.startswith("assets/") or "." in os.path.basename(
                    path
                )
                if not is_api_path and not is_static_asset:
                    return await super().get_response("index.html", scope)
            raise e


# 检测并挂载前端静态文件目录
static_dir = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "static")
)
if not os.path.exists(static_dir):
    static_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "static")
    )

if os.path.exists(static_dir) and os.path.exists(
    os.path.join(static_dir, "index.html")
):
    logger.info(f"Mounting frontend static files from: {static_dir}")
    app.mount("/", SPAStaticFiles(directory=static_dir, html=True), name="static")
else:
    logger.warning(
        f"Static directory not found or index.html missing at {static_dir}. Frontend will not be served."
    )

    @app.get("/")
    def index_fallback():
        return {
            "message": "Welcome to Packet backend! Frontend assets are not compiled yet."
        }
