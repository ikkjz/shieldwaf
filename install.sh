#!/bin/bash
# ShieldWAF 一键安装 / 升级脚本（宝塔用户专用，免费开源 Apache-2.0）
#
# 在线安装（宝塔风格）：
#   curl -sSO https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh && bash install.sh
# 或免落盘执行：
#   curl -fsSL https://raw.githubusercontent.com/ikkjz/shieldwaf/main/install.sh | bash
#
# 国内服务器加速 GitHub 下载（可选）：
#   GH_PROXY=https://ghfast.top bash install.sh
#
# 可选参数：
#   --version <tag>      指定版本标签（如 v2.37.1；默认自动读取最新 GitHub Release）
#   --build              强制从源码编译（默认优先下载官方预编译插件包，下载/校验失败自动回退源码编译）
#   --no-panel           只安装核心服务与 shieldwaf 终端命令，不安装宝塔插件
#   --takeover [站点名]   安装完成后立即接管 80/443（不带域名=全部站点拦截并检测；
#                        带域名则只保护这些站点、其它站点模式设为 off；可多次指定）
#                        不传此参数则默认不接管任何站点，不影响现有业务
#   --prefix <目录>       沙箱测试前缀（所有文件安装到 <目录> 下，不操作系统服务，仅供测试）
set -e

REPO="${SHIELDWAF_REPO:-ikkjz/shieldwaf}"
GH_PROXY="${GH_PROXY:-}"
GH_PROXY="${GH_PROXY%/}"
VER="${SHIELDWAF_VERSION:-}"
BUILD_FROM_SRC=0
NO_PANEL=0
PREFIX=""
TAKEOVER=0
TAKEOVER_SITES=""

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VER="${2:-}"; shift 2 ;;
        --build) BUILD_FROM_SRC=1; shift ;;
        --no-panel) NO_PANEL=1; shift ;;
        --takeover)
            TAKEOVER=1
            shift
            if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then
                TAKEOVER_SITES="$TAKEOVER_SITES $1"
                shift
            fi
            ;;
        --prefix) PREFIX="${2%/}"; shift 2 ;;
        -h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$0" 2>/dev/null || true; exit 0 ;;
        *) echo "未知参数: $1（使用 --help 查看帮助）" >&2; exit 1 ;;
    esac
done

SW_HOME="${PREFIX}/www/server/shieldwaf"
PLUGIN_HOME="${PREFIX}/www/server/panel/plugin/shieldwaf"
BIN_PATH="$SW_HOME/shieldwafd"
BACKUP_DIR="$SW_HOME/backups"

C_G='\033[32m'; C_Y='\033[33m'; C_C='\033[36m'; C_R='\033[31m'; C_B='\033[1m'; C_N='\033[0m'
[ -t 1 ] || { C_G=''; C_Y=''; C_C=''; C_R=''; C_B=''; C_N=''; }

say()  { echo -e "${C_C}[ShieldWAF]${C_N} $*"; }
ok()   { echo -e "${C_G}[ OK ]${C_N} $*"; }
warn() { echo -e "${C_Y}[WARN]${C_N} $*"; }
die()  { echo -e "${C_R}[FAIL]${C_N} $*" >&2; exit 1; }

TMP_DIR="$(mktemp -d /tmp/shieldwaf_install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

download_raw() {
    local url="$1" dst="$2"
    rm -f "$dst"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 580 --retry 1 -sS -o "$dst" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -t 2 -O "$dst" "$url" 2>/dev/null
    else
        python3 - "$url" "$dst" <<'PY'
import sys, urllib.request
try:
    req = urllib.request.Request(sys.argv[1], headers={"User-Agent": "shieldwaf-installer"})
    with urllib.request.urlopen(req, timeout=60) as r, open(sys.argv[2], "wb") as f:
        while True:
            chunk = r.read(1024 * 256)
            if not chunk:
                break
            f.write(chunk)
except Exception:
    sys.exit(1)
PY
    fi
}

download_url() {
    local url="$1" dst="$2" u
    echo "  -> 下载: $(echo "$url" | sed 's#^https\?://##' | cut -c1-96)"
    if [ -n "$GH_PROXY" ]; then
        for u in "${GH_PROXY}/${url}" "${GH_PROXY}/${url#https://}"; do
            if download_raw "$u" "$dst"; then return 0; fi
            warn "加速通道失败，改试直连..."
        done
    fi
    download_raw "$url" "$dst"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    fi
}

# sha_from_sums <SHA256SUMS 文件> <文件名>：兼容 "hash  name" 与 "hash *name" 两种格式
sha_from_sums() {
    [ -s "$1" ] || return 0
    awk -v f="$2" '{n=$2; sub(/^\*/,"",n); if (n==f) {print $1; exit}}' "$1"
}

unzip_to() {
    python3 - "$1" "$2" <<'PY'
import os, sys, zipfile
zip_path, dest = sys.argv[1], sys.argv[2]
dest = os.path.abspath(dest)
os.makedirs(dest, exist_ok=True)
with zipfile.ZipFile(zip_path) as z:
    for info in z.infolist():
        name = info.filename
        if name.startswith("/") or ".." in name.split("/"):
            sys.exit("压缩包内存在非法路径: " + name)
        target = os.path.join(dest, name)
        if info.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with z.open(info) as src, open(target, "wb") as out:
            out.write(src.read())
        mode = (info.external_attr >> 16) & 0o777
        if mode:
            os.chmod(target, mode)
PY
}

json_get() {
    python3 -c 'import json,sys;d=json.load(open(sys.argv[1],encoding="utf-8"));print(d.get(sys.argv[2],""))' "$1" "$2" 2>/dev/null || true
}

[ -z "$PREFIX" ] && [ "$(id -u)" -ne 0 ] && die "请使用 root 权限运行（例如 sudo bash install.sh）"
[ -z "$PREFIX" ] && [ "$(uname -s)" != "Linux" ] && die "仅支持 Linux 系统"

echo -e "${C_B}============================================================${C_N}"
echo -e "${C_B}   ShieldWAF 一键安装程序 · 宝塔面板的免费开源网站防火墙${C_N}"
echo -e "   仓库: https://github.com/${REPO}"
echo -e "${C_B}============================================================${C_N}"

# ---------------------------------------------------------------- [1/6] 环境
say "[1/6] 检查运行环境与基础工具..."
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "暂不支持的 CPU 架构：$ARCH（支持 amd64 / arm64）" ;;
esac

missing=()
command -v python3 >/dev/null 2>&1 || missing+=(python3)
command -v tar >/dev/null 2>&1 || missing+=(tar)
command -v gzip >/dev/null 2>&1 || missing+=(gzip)
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing+=(curl)
fi
if [ ${#missing[@]} -gt 0 ] && [ -z "$PREFIX" ]; then
    say "安装缺失的基础工具: ${missing[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y >/dev/null 2>&1 || true
        apt-get install -y "${missing[@]}" >/dev/null || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "${missing[@]}" >/dev/null || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "${missing[@]}" >/dev/null || true
    fi
fi
command -v python3 >/dev/null 2>&1 || die "缺少 python3（宝塔插件需要 Python3）"
say "系统架构: Linux ${ARCH}"

# ---------------------------------------------------------------- [2/6] 版本
VER_TAG="$VER"
if [ -z "$VER_TAG" ]; then
    say "查询最新发布版本..."
    if download_url "https://api.github.com/repos/${REPO}/releases/latest" "$TMP_DIR/latest.json"; then
        VER_TAG="$(json_get "$TMP_DIR/latest.json" tag_name)"
    fi
fi
if [ -n "$VER_TAG" ]; then
    case "$VER_TAG" in
        v*) ;;
        *) VER_TAG="v${VER_TAG}" ;;
    esac
    VER_NUM="${VER_TAG#v}"
    say "目标版本: ${VER_TAG}"
else
    BUILD_FROM_SRC=1
    VER_NUM=""
    say "未查询到 Release（或网络受限），改用 main 分支源码编译；也可用 --version 指定版本"
fi

# ---------------------------------------------------------------- [3/6] 程序包
say "[3/6] 获取 ShieldWAF 程序包（linux/${ARCH}）..."
mkdir -p "$TMP_DIR"
PKG_ROOT="$TMP_DIR/pkg"
PKG_DIR="$PKG_ROOT/shieldwaf"
GOT_PKG=0

try_prebuilt() {
    local zip_name rel_base expect_zip expect_bin got_zip got_bin
    zip_name="shieldwaf-bt-plugin-${VER_NUM}-linux-${ARCH}.zip"
    rel_base="https://github.com/${REPO}/releases/download/${VER_TAG}"

    download_url "${rel_base}/${zip_name}" "$TMP_DIR/plugin.zip" || return 1
    download_url "${rel_base}/SHA256SUMS" "$TMP_DIR/SHA256SUMS" || true

    expect_zip="$(sha_from_sums "$TMP_DIR/SHA256SUMS" "$zip_name")"
    if [ -n "$expect_zip" ]; then
        got_zip="$(sha256_of "$TMP_DIR/plugin.zip")"
        if [ "$got_zip" != "$expect_zip" ]; then
            warn "插件包 SHA256 与发布页不一致（期望 ${expect_zip}，实际 ${got_zip}）"
            return 1
        fi
        ok "插件包 SHA256 校验通过"
    else
        warn "发布页未提供插件包校验值，改校验包内核心哈希"
    fi

    rm -rf "$PKG_ROOT"
    unzip_to "$TMP_DIR/plugin.zip" "$PKG_ROOT" || return 1
    [ -f "$PKG_DIR/info.json" ] && [ -f "$PKG_DIR/shieldwafd" ] || { warn "插件包结构异常"; return 1; }

    # 架构与 ELF 头
    if ! head -c 4 "$PKG_DIR/shieldwafd" 2>/dev/null | grep -q "ELF"; then
        warn "包内 shieldwafd 不是 Linux ELF 可执行文件"
        return 1
    fi

    # 包内核心哈希 == Release 独立二进制哈希（同一份确定性构建产物）
    expect_bin="$(sha_from_sums "$TMP_DIR/SHA256SUMS" "shieldwafd-linux-${ARCH}")"
    if [ -n "$expect_bin" ]; then
        got_bin="$(sha256_of "$PKG_DIR/shieldwafd")"
        if [ "$got_bin" != "$expect_bin" ]; then
            warn "包内 shieldwafd 哈希与 SHA256SUMS 不一致（期望 ${expect_bin}，实际 ${got_bin}）"
            return 1
        fi
        ok "核心二进制 SHA256 校验通过"
    fi

    # 版本一致性
    if [ "$(json_get "$PKG_DIR/info.json" versions)" != "$VER_NUM" ]; then
        warn "插件包版本与目标版本 ${VER_NUM} 不一致"
        return 1
    fi
    ok "使用官方预编译插件包（v${VER_NUM} / linux-${ARCH}）"
    return 0
}

if [ "$BUILD_FROM_SRC" -eq 0 ] && [ -n "$VER_TAG" ]; then
    if try_prebuilt; then
        GOT_PKG=1
    else
        warn "预编译插件包不可用，自动回退到源码编译（无需提前装 Go）"
    fi
fi

build_from_source() {
    say "准备源码编译（会自动下载 Go 工具链到临时目录，编译完即删除）..."
    local src_url go_bin cand g ver maj min rest
    if [ -n "$VER_TAG" ]; then
        src_url="https://github.com/${REPO}/archive/refs/tags/${VER_TAG}.tar.gz"
    else
        src_url="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
    fi
    download_url "$src_url" "$TMP_DIR/src.tar.gz" || die "源码包下载失败（可设置 GH_PROXY 加速，如 GH_PROXY=https://ghfast.top bash install.sh）"
    mkdir -p "$TMP_DIR/src"
    tar -xzf "$TMP_DIR/src.tar.gz" -C "$TMP_DIR/src" --strip-components=1 || die "源码包解压失败"
    [ -d "$TMP_DIR/src/go" ] && [ -d "$TMP_DIR/src/plugin/shieldwaf" ] || die "源码包结构异常"

    check_go() {
        if [ -x "$1" ]; then g="$1"; else g="$(command -v "$1" 2>/dev/null || true)"; fi
        [ -n "$g" ] && [ -x "$g" ] || return 1
        ver="$("$g" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')"
        maj="${ver%%.*}"; rest="${ver#*.}"; min="${rest%%.*}"
        [ -n "$maj" ] && [ -n "$min" ] || return 1
        if [ "$maj" -gt 1 ] 2>/dev/null || { [ "$maj" -eq 1 ] 2>/dev/null && [ "$min" -ge 26 ] 2>/dev/null; }; then
            GO_BIN="$g"; return 0
        fi
        return 1
    }
    GO_BIN=""
    for cand in go /usr/local/go/bin/go /www/server/go/bin/go; do
        check_go "$cand" && break
    done
    if [ -z "$GO_BIN" ]; then
        local go_tc="${SHIELDWAF_GO_TOOLCHAIN:-go1.27.5}"
        say "服务器无 Go >= 1.26，临时下载官方 Go 工具链（${go_tc}）..."
        download_url "https://go.dev/dl/${go_tc}.linux-${ARCH}.tar.gz" "$TMP_DIR/go.tar.gz" || \
        download_url "https://golang.google.cn/dl/${go_tc}.linux-${ARCH}.tar.gz" "$TMP_DIR/go.tar.gz" || die "Go 工具链下载失败"
        mkdir -p "$TMP_DIR/goroot"
        tar -xzf "$TMP_DIR/go.tar.gz" -C "$TMP_DIR/goroot" || die "Go 工具链解压失败"
        GO_BIN="$TMP_DIR/goroot/go/bin/go"
    fi

    say "使用 $("$GO_BIN" version) 编译静态二进制..."
    rm -rf "$PKG_ROOT"
    mkdir -p "$PKG_DIR"
    (cd "$TMP_DIR/src/go" && \
        CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" GOPROXY="https://goproxy.cn,https://proxy.golang.org,direct" \
        "$GO_BIN" build -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X main.Version=${VER_NUM}" \
        -o "$PKG_DIR/shieldwafd" .) || die "Go 编译失败"
    chmod 755 "$PKG_DIR/shieldwafd"

    cp -a "$TMP_DIR/src/plugin/shieldwaf/." "$PKG_DIR/"
    # 顺带分发 zip 里才有的文档/模板（没有也不影响）
    [ -d "$TMP_DIR/src/deploy/nginx-sidecar" ] && mkdir -p "$PKG_DIR/nginx-sidecar" && cp -a "$TMP_DIR/src/deploy/nginx-sidecar/." "$PKG_DIR/nginx-sidecar/" 2>/dev/null || true
    for f in NGINX_SIDECAR.md ACCEPTANCE_SIDECAR.md; do
        [ -f "$TMP_DIR/src/docs/$f" ] && cp -f "$TMP_DIR/src/docs/$f" "$PKG_DIR/$f" 2>/dev/null || true
    done
    cp -f "$TMP_DIR/src/CHANGELOG.md" "$PKG_DIR/CHANGELOG.md" 2>/dev/null || true
    cp -f "$TMP_DIR/src/LICENSE" "$PKG_DIR/LICENSE" 2>/dev/null || true
    [ -f "$TMP_DIR/src/docs/INSTALL_BT.md" ] && cp -f "$TMP_DIR/src/docs/INSTALL_BT.md" "$PKG_DIR/README-BT.md" || true

    VER_NUM="$(json_get "$PKG_DIR/info.json" versions)"
    ok "源码编译完成（v${VER_NUM} / linux-${ARCH}）"
}

if [ "$GOT_PKG" -eq 0 ]; then
    build_from_source
fi

# ---------------------------------------------------------------- [4/6] 安装
say "[4/6] 安装核心服务与 shieldwaf 终端命令..."
HAS_PANEL=0
if [ -d "${PREFIX}/www/server/panel/plugin" ]; then
    HAS_PANEL=1
fi

# 4a) 宝塔插件目录：先备份旧版，再覆盖（保留 data/ 业务数据与配置）
if [ "$NO_PANEL" -eq 0 ] && [ "$HAS_PANEL" -eq 1 ]; then
    if [ -d "$PLUGIN_HOME" ] && [ -n "$(ls -A "$PLUGIN_HOME" 2>/dev/null)" ]; then
        BK_DIR="$BACKUP_DIR/plugin_$(date +%Y%m%d%H%M%S)"
        mkdir -p "$BK_DIR"
        cp -a "$PLUGIN_HOME/." "$BK_DIR/" 2>/dev/null || true
        say "已备份旧插件目录到 $BK_DIR"
    fi
    mkdir -p "$PLUGIN_HOME"
    (cd "$PKG_DIR" && tar --exclude='__pycache__' -cf - .) | (cd "$PLUGIN_HOME" && tar -xf -)
    chmod 755 "$PLUGIN_HOME"/*.sh 2>/dev/null || true
    chmod 644 "$PLUGIN_HOME"/*.py "$PLUGIN_HOME"/*.json "$PLUGIN_HOME"/*.html 2>/dev/null || true
fi

# 4b) 核心程序（shieldwafd）、systemd 单元、/usr/bin/shieldwaf 命令
if [ -z "$PREFIX" ]; then
    if [ "$NO_PANEL" -eq 0 ] && [ "$HAS_PANEL" -eq 1 ]; then
        bash "$PLUGIN_HOME/install.sh" || die "核心安装失败（可手动执行 bash $PLUGIN_HOME/install.sh 查看原因）"
    else
        # --no-panel：不注入宝塔左侧菜单
        SHIELDWAF_NO_MENU=1 bash "$PKG_DIR/install.sh" || die "核心安装失败"
    fi
    ok "核心与命令已安装到 ${SW_HOME}"
else
    say "沙箱模式（--prefix ${PREFIX}）：已复制文件，跳过 systemd / 服务 / 面板操作"
    mkdir -p "$SW_HOME" "$PLUGIN_HOME"
    cp -a "$PKG_DIR/." "$SW_HOME/" 2>/dev/null || true
    [ "$NO_PANEL" -eq 0 ] && cp -a "$PKG_DIR/." "$PLUGIN_HOME/" 2>/dev/null || true
    ok "沙箱安装完成：${SW_HOME}"
fi

# ---------------------------------------------------------------- [5/6] 接管
if [ "$TAKEOVER" -eq 1 ] && [ -z "$PREFIX" ]; then
    say "[5/6] 接管 80 / 443（站点 listen 改到回环端口、reload Nginx、启动 shieldwafd）..."
    if ! SHIELDWAF_HOME="$SW_HOME" bash "$SW_HOME/shieldwaf.sh" takeover; then
        warn "接管未完成：可稍后在面板「概览 → 接管 80 / 443」重试，或运行 shieldwaf takeover"
    fi

    if [ -n "${TAKEOVER_SITES# }" ]; then
        say "只保护指定域名：${TAKEOVER_SITES# }（其余站点设为 off，不检测直通）"
        SHIELDWAF_HOME="$SW_HOME" python3 - "$SW_HOME" $TAKEOVER_SITES <<'PY' || warn "站点模式设置未完成，可在面板「站点」页手动设置"
import json, os, sys, time, urllib.request

home = sys.argv[1]
wanted = {h.lower() for h in sys.argv[2:]}
port = os.environ.get("SHIELDWAF_ADMIN_PORT", "8789")
try:
    token = open(os.path.join(home, "data", "token"), encoding="utf-8").read().strip()
except OSError:
    print("未找到管理 token，跳过站点模式设置")
    sys.exit(0)
base = "http://127.0.0.1:%s" % port

def call(method, path, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"X-Waf-Token": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))

sites = None
for _ in range(15):
    try:
        sites = call("GET", "/api/sites").get("sites") or []
        break
    except Exception:
        time.sleep(1)
if sites is None:
    print("管理 API 暂未就绪，稍后可到面板「站点」页设置模式")
    sys.exit(0)
# 同一个 vhost 文件里的多个 server_name 视为同一个站点（例如 example.com + www.example.com）
wanted_files = set()
for s in sites:
    if str(s.get("host", "")).lower() in wanted and s.get("file"):
        wanted_files.add(s["file"])

picked = {}
for s in sites:
    host = str(s.get("host", "")).lower()
    if not host or host in picked:
        continue
    on = host in wanted or (s.get("file") in wanted_files)
    picked[host] = "block" if on else "off"
    try:
        call("POST", "/api/sites/mode", {"host": host, "mode": picked[host]})
    except Exception as exc:
        print("设置 %s 模式失败：%s" % (host, exc))
print("站点模式: " + ", ".join("%s=%s" % (h, picked[h]) for h in sorted(picked)))

PY
    fi
else
    say "[5/6] 默认不接管任何站点，现有网站与 80/443 不受影响"
    say "        需要时点面板「概览 → 接管 80 / 443」，或命令行 shieldwaf takeover"
fi

# ---------------------------------------------------------------- [6/6] 完成
echo
echo -e "${C_G}============================================================${C_N}"
echo -e "${C_G}   ShieldWAF 安装/升级完成！（免费开源 · Apache-2.0）${C_N}"
echo -e "${C_G}============================================================${C_N}"
echo -e "  程序目录 : ${SW_HOME}"
echo -e "  核心程序 : ${BIN_PATH}"
echo -e "  终端管理 : ${C_B}shieldwaf${C_N}   （如 shieldwaf status / shieldwaf takeover / shieldwaf emergency）"
if [ "$NO_PANEL" -eq 0 ] && [ "$HAS_PANEL" -eq 1 ] && [ -z "$PREFIX" ]; then
echo -e "  面板入口 : 宝塔面板 -> 左侧菜单「ShieldWAF」（软件商店卡片点进去会报\"插件已不存在\"，用左侧菜单）"
echo -e "             或直接访问 http://<面板地址>:<端口>/shieldwaf/index.html"
echo -e "  开启防护 : 打开 ShieldWAF -> 概览 -> 接管 80 / 443（或命令行 shieldwaf takeover）"
fi
echo -e "  升级方式 : 再次执行同一行安装命令即可（自动备份旧核心/旧插件，保留 data/ 配置与数据）"
echo -e "  卸载方法 : shieldwaf 菜单卸载 或 bash /www/server/panel/plugin/shieldwaf/uninstall.sh（保留数据；彻底清除加 --purge）"
echo -e "  菜单修复 : shieldwaf menu status / shieldwaf menu apply / shieldwaf menu restore"
echo -e "  OWASP CRS: 已内嵌在 shieldwafd 中（无需额外下载规则库）"
echo -e "  GeoIP 库 : 可选（自备 CIDR<TAB>国家码 文本，设 SHIELDWAF_GEO_FILE；仓库 scripts/fetch_geoip.py 可生成）"
echo -e "${C_G}============================================================${C_N}"
echo -e "  下一步：登录宝塔面板打开 ShieldWAF（或终端执行 ${C_B}shieldwaf takeover${C_N}）"
echo -e "  查看日志: journalctl -u shieldwafd -n 50"
