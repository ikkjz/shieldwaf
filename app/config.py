"""路径与运行参数（全部可用环境变量覆盖，方便测试与自定义部署）。"""
from __future__ import annotations

import os
from pathlib import Path

VERSION = "1.0.0"

HOME = Path(os.getenv("SHIELDWAF_HOME") or "/www/server/shieldwaf")
DATA_DIR = Path(os.getenv("SHIELDWAF_DATA") or (HOME / "data"))
LOG_DIR = Path(os.getenv("SHIELDWAF_LOG") or (HOME / "logs"))
DB_PATH = Path(os.getenv("SHIELDWAF_DB") or (DATA_DIR / "waf.db"))

# 对外监听（接管 80/443 后由 WAF 接收流量）
HTTP_PORT = int(os.getenv("SHIELDWAF_HTTP_PORT") or "80")
HTTPS_PORT = int(os.getenv("SHIELDWAF_HTTPS_PORT") or "443")
ENABLE_HTTPS = (os.getenv("SHIELDWAF_ENABLE_HTTPS") or "1") == "1"

# 回源到本机 Nginx（接管时把站点 listen 改到这两个回环端口）
UPSTREAM_HTTP = ("127.0.0.1", int(os.getenv("SHIELDWAF_UPSTREAM_HTTP_PORT") or "18080"))
UPSTREAM_HTTPS = ("127.0.0.1", int(os.getenv("SHIELDWAF_UPSTREAM_HTTPS_PORT") or "18443"))

# 管理面（仅监听回环地址，接口需要 token）
ADMIN_HOST = os.getenv("SHIELDWAF_ADMIN_HOST") or "127.0.0.1"
ADMIN_PORT = int(os.getenv("SHIELDWAF_ADMIN_PORT") or "8789")
TOKEN_FILE = Path(os.getenv("SHIELDWAF_TOKEN_FILE") or (DATA_DIR / "token"))
PID_FILE = Path(os.getenv("SHIELDWAF_PID_FILE") or (DATA_DIR / "shieldwafd.pid"))

# 宝塔 Nginx 站点配置目录（接管/还原时改写 listen）
VHOST_DIR = Path(os.getenv("SHIELDWAF_VHOST_DIR") or "/www/server/panel/vhost/nginx")

# 单次请求最多读到内存的请求体（超出部分直接放行不检测正文）
BODY_INSPECT_LIMIT = int(os.getenv("SHIELDWAF_BODY_INSPECT_LIMIT") or str(128 * 1024))
# 单个请求体硬上限（超出返回 413）
BODY_HARD_LIMIT = int(os.getenv("SHIELDWAF_BODY_HARD_LIMIT") or str(16 * 1024 * 1024))

# 上游超时（秒）
UPSTREAM_TIMEOUT = float(os.getenv("SHIELDWAF_UPSTREAM_TIMEOUT") or "30")
