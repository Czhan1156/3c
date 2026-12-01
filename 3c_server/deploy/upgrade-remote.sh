#!/usr/bin/env bash
# upgrade-remote.sh — 增量同步到服务器并重启（只传变化，不用每次整包上传）
#
# 用法（在你自己的电脑上，Linux / macOS / WSL / Git Bash）:
#   bash deploy/upgrade-remote.sh user@host
#   bash deploy/upgrade-remote.sh user@host '~/3c_server'
#   bash deploy/upgrade-remote.sh user@host '~/3c_server' --dry-run
#
# 依赖: rsync + ssh（Windows 上用 WSL 或 Git Bash 自带）
#
# 同步规则:
#   - 只传有变化的文件（--checksum 按内容比对，不看时间戳）
#   - config.json / loot / certs / builds / 日志 永不覆盖、永不删除
#   - 同步后自动: 语法检查 → 重启 → 打印状态
set -euo pipefail

TARGET="${1:?用法: $0 user@host [远程目录] [--dry-run]}"
REMOTE_DIR="${2:-~/3c_server}"
DRY=0
[ "${3:-}" = "--dry-run" ] && DRY=1
[ "$REMOTE_DIR" = "--dry-run" ] && { DRY=1; REMOTE_DIR="~/3c_server"; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

RSYNC_OPTS=(-az --checksum --itemize-changes
            --exclude 'config.json'
            --exclude 'config.json.*'
            --exclude 'loot/'
            --exclude 'certs/'
            --exclude 'builds/'
            --exclude 'audit.log'
            --exclude 'wraith.log'
            --exclude 'wraith.pid'
            --exclude 'out.log'
            --exclude 'err.log'
            --exclude '__pycache__/'
            --exclude '.git/')

[ "$DRY" = "1" ] && RSYNC_OPTS+=(--dry-run)

echo "[1/3] 同步 $SRC → $TARGET:$REMOTE_DIR ${DRY:+(dry-run)}"
# 注意: 不加 --delete。服务器上的 *.bak / 旧文件不会被删，避免误删你的备份。
rsync "${RSYNC_OPTS[@]}" "$SRC/" "$TARGET:$REMOTE_DIR/"

if [ "$DRY" = "1" ]; then
    echo "[dry-run] 未改动、未重启"
    exit 0
fi

echo "[2/3] 语法检查 + 重启"
ssh "$TARGET" "cd $REMOTE_DIR && python3 -m py_compile 3c_server.py \
  && { bash deploy/run.sh restart 2>/dev/null || sudo systemctl restart wraith; }"

echo "[3/3] 状态"
ssh "$TARGET" "cd $REMOTE_DIR && { bash deploy/run.sh status 2>/dev/null || systemctl is-active wraith; }"

echo "完成。版本可用: curl -s http://<服务器>:<端口>/api/status | grep version"
