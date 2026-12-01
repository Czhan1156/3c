#!/usr/bin/env bash
# run.sh — 不装 systemd 时的启动/停止脚本
#
# 用法:
#   bash deploy/run.sh start      # 后台启动（读 config.json）
#   bash deploy/run.sh stop
#   bash deploy/run.sh restart
#   bash deploy/run.sh status
#   bash deploy/run.sh log        # tail -f
#
# 可用环境变量: PYTHON=/usr/bin/python3
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIDF="$DIR/wraith.pid"
LOG="$DIR/wraith.log"
CFG="$DIR/config.json"
PY="${PYTHON:-python3}"

is_running() {
    [ -f "$PIDF" ] || return 1
    local pid
    pid="$(cat "$PIDF" 2>/dev/null || true)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

port_of() {
    python3 - "$CFG" <<'PY' 2>/dev/null || echo "?"
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["server"]["port"])
PY
}

# 访问地址：优先用 config 里的 sni（= 公网 IP / 域名），没有才显示占位符
addr_of() {
    local ip port
    port="$(port_of)"
    ip="$(python3 - "$CFG" <<'PY' 2>/dev/null || true
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))["server"]
print((c.get("sni") or "").strip())
PY
)"
    [ -z "$ip" ] && ip="<公网IP>"
    echo "http://$ip:$port/"
}

case "${1:-start}" in
start)
    if is_running; then
        echo "已在运行 pid=$(cat "$PIDF")"
        exit 0
    fi
    if [ ! -f "$CFG" ]; then
        echo "缺少 $CFG"
        echo "先执行: cp config.example.json config.json && 修改 token/salt/sni/port"
        exit 1
    fi
    command -v "$PY" >/dev/null 2>&1 || { echo "找不到 $PY"; exit 1; }
    cd "$DIR"
    nohup "$PY" 3c_server.py --config "$CFG" >>"$LOG" 2>&1 &
    echo $! >"$PIDF"
    sleep 1
    if is_running; then
        echo "已启动 pid=$(cat "$PIDF")"
        echo "日志: tail -f $LOG"
        echo "地址: $(addr_of)"
    else
        echo "启动失败，最后 20 行日志:"
        tail -20 "$LOG" 2>/dev/null || true
        rm -f "$PIDF"
        exit 1
    fi
    ;;
stop)
    if ! is_running; then
        echo "未运行"
        rm -f "$PIDF"
        exit 0
    fi
    pid="$(cat "$PIDF")"
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "普通停止超时，强制结束"
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PIDF"
    echo "已停止"
    ;;
restart)
    "$0" stop || true
    sleep 1
    "$0" start
    ;;
status)
    if is_running; then
        echo "运行中 pid=$(cat "$PIDF")"
        if command -v curl >/dev/null 2>&1; then
            echo -n "状态: "
            curl -s --max-time 3 "http://127.0.0.1:$(port_of)/api/status" || echo "(接口无响应)"
            echo
        fi
    else
        echo "未运行"
        exit 1
    fi
    ;;
log)
    [ -f "$LOG" ] || { echo "还没有日志: $LOG"; exit 1; }
    tail -f "$LOG"
    ;;
*)
    echo "用法: $0 {start|stop|restart|status|log}"
    exit 2
    ;;
esac
