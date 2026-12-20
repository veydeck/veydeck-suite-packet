"""使用平台只读挂载的密钥启动 HTTPS 入口。"""

import os
from pathlib import Path

import uvicorn

if __name__ == "__main__":
    cert = Path(os.environ["VEYDECK_ENTRY_TLS_CERT_FILE"])
    key = Path(os.environ["VEYDECK_ENTRY_TLS_KEY_FILE"])
    if not cert.is_file() or not key.is_file():
        raise RuntimeError("入口证书或私钥缺失")
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8080,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        access_log=False,
        proxy_headers=False,
    )
