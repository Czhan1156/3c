#!/usr/bin/env bash
# tencent-init.sh — 腾讯云 Ubuntu/Debian 一键初始化（可选）
#
# 用法（在解压后的 3c_server 目录里）:
#   sudo bash deploy/tencent-init.sh
#   sudo WRAITH_DIR=/srv/wraith WRAITH_PORT=9443 bash deploy/tencent-init.sh
#
# 可调环境变量:
#   WRAITH_DIR     安装目录          默认 /opt/wraith
#   WRAITH_USER    运行用户          默认 wraith
#   WRAITH_PORT    监听端口          默认 8443
#   WRAITH_SNI     KDF 盐第二段      默认取腾讯云 metadata 的公网 IP
#   SKIP_DEPS=1    跳过 apt 安装
#   SKIP_SERVICE=1 只准备文件，不装 systemd
#
# 做的事: 装依赖 → 建用户 → 拷文件 → 生成随机 token/盐/管理令牌的 config.json
#        → 装 systemd → 启动 → 打印访问地址与令牌
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="${WRAITH_DIR:-/opt/wraith}"
RUN_USER="${WRAITH_USER:-wraith}"
PORT="${WRAITH_PORT:-8443}"
SKIP_DEPS="${SKIP_DEPS:-0}"
SKIP_SERVICE="${SKIP_SERVICE:-0}"

log() { printf '\033[0;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[0;33m[!]\033[0m %s\n' "$*"; }
die() { printf '\033[0;31m[-]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "请用 root 运行: sudo bash deploy/tencent-init.sh"
[ -f "$SRC/3c_server.py" ] || die "找不到 $SRC/3c_server.py，请在解压后的 3c_server 目录执行"

if [ "$SKIP_DEPS" != "1" ]; then
    log "安装依赖: python3 gcc openssl"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y >/dev/null
    apt-get install -y python3 gcc openssl ca-certificates >/dev/null
fi

command -v python3 >/dev/null 2>&1 || die "缺少 python3"
python3 -c 'import sys;sys.exit(0 if sys.version_info>=(3,7) else 1)' \
    || die "Python 版本过低，需要 >= 3.7"

if ! id "$RUN_USER" >/dev/null 2>&1; then
    log "创建用户 $RUN_USER"
    useradd -r -s /usr/sbin/nologin -d "$DST" "$RUN_USER"
fi

log "复制文件到 $DST"
mkdir -p "$DST/loot" "$DST/certs" "$DST/builds"
for f in 3c_server.py 3c_4.0.c config.example.json README.md; do
    [ -f "$SRC/$f" ] && cp -f "$SRC/$f" "$DST/$f"
done
rm -rf "$DST/webui" "$DST/deploy"
cp -a "$SRC/webui" "$DST/webui"
cp -a "$SRC/deploy" "$DST/deploy"
[ -d "$SRC/tests" ] && cp -a "$SRC/tests" "$DST/tests"

# 公网 IP：腾讯云 metadata（1 秒超时，拿不到就留空）
PUBIP="${WRAITH_SNI:-}"
if [ -z "$PUBIP" ]; then
    PUBIP="$(curl -s --max-time 2 http://metadata.tencentyun.com/latest/meta-data/public-ipv4 || true)"
fi
SNI="${WRAITH_SNI:-$PUBIP}"

if [ ! -f "$DST/config.json" ]; then
    log "生成配置（随机 token / 盐 / 管理令牌）"
    WRAITH_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(16))')"
    WRAITH_SALT="$(python3 -c 'import secrets;print(secrets.token_hex(16))')"
    WRAITH_ADMIN="$(python3 -c 'import secrets;print(secrets.token_hex(16))')"
    export WRAITH_TOKEN WRAITH_SALT WRAITH_ADMIN WRAITH_PORT="$PORT" WRAITH_SNI="$SNI"
    python3 - "$DST" <<'PY'
import json, os, sys
dst = sys.argv[1]
cfg = json.load(open(os.path.join(dst, "config.example.json"), encoding="utf-8"))
cfg["server"]["bind_ip"] = "0.0.0.0"
cfg["server"]["port"] = int(os.environ["WRAITH_PORT"])
cfg["server"]["token"] = os.environ["WRAITH_TOKEN"]
cfg["server"]["salt"] = os.environ["WRAITH_SALT"]
cfg["server"]["sni"] = os.environ.get("WRAITH_SNI") or "127.0.0.1"
cfg["server"]["admin_token"] = os.environ["WRAITH_ADMIN"]
with open(os.path.join(dst, "config.json"), "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
PY
else
    warn "已存在 $DST/config.json，保留原配置不动"
fi

chown -R "$RUN_USER:$RUN_USER" "$DST"
chmod 600 "$DST/config.json"

if [ "$SKIP_SERVICE" != "1" ]; then
    log "安装 systemd 单元"
    sed -e "s#/opt/wraith#$DST#g" \
        -e "s/^User=wraith/User=$RUN_USER/" \
        -e "s/^Group=wraith/Group=$RUN_USER/" \
        "$SRC/deploy/wraith.service" > /etc/systemd/system/wraith.service
    systemctl daemon-reload
    systemctl enable wraith >/dev/null 2>&1 || true
    systemctl restart wraith
    sleep 1
    if ! systemctl is-active --quiet wraith; then
        journalctl -u wraith -n 30 --no-pager || true
        die "服务启动失败，看上面的日志"
    fi
    log "服务已启动: systemctl status wraith"
else
    warn "SKIP_SERVICE=1：未安装 systemd，手动启动:"
    echo "    cd $DST && python3 3c_server.py --config $DST/config.json"
fi

echo
echo "============================================================"
python3 - "$DST/config.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))["server"]
print("  监听        : %s:%s" % (c.get("bind_ip"), c.get("port")))
print("  Web 控制台  : http://<公网IP>:%s/" % c.get("port"))
print("  token       : %s" % c.get("token"))
print("  会话盐      : %s" % (c.get("salt") or "(未设置)"))
print("  管理令牌    : %s" % (c.get("admin_token") or "(未设置)"))
print("  SNI         : %s" % c.get("sni"))
PY
echo "============================================================"
echo
echo "下一步:"
echo "  1) 腾讯云控制台「防火墙/安全组」放行 TCP $PORT（否则外网打不开）"
echo "  2) 浏览器打开 http://<公网IP>:$PORT/  → 点「参数中心」输入上面的管理令牌"
echo "  3) 构建页确认目标 IP / 端口 / SNI / 盐 → 一键生成 beacon"
echo
echo "提示: 监听必须是 0.0.0.0（腾讯云公网 IP 是 NAT，不能直接绑）"
