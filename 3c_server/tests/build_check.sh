#!/usr/bin/env bash
# build_check.sh — 用与 Web「一键构建」相同的参数编译一次 beacon，验证源码与参数注入
# 用法: ./tests/build_check.sh [/tmp/beacon-check]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/beacon-check}"

gcc -std=gnu99 -O2 -s -Wall -fno-stack-protector -fomit-frame-pointer \
    -DFRONT_HOST='"127.0.0.1"' \
    -DSNI_HOST='"127.0.0.1"' \
    -DFRONT_PATH='"/api/v1/stream"' \
    -DC2_PORT=8080 \
    -DAUTH_TOKEN='"build-check-token"' \
    -DKEY_SEED='"build-check-token"' \
    -DSALT_HOST='"build-check-salt"' \
    -DNO_TLS \
    -o "$OUT" 3c_4.0.c -ldl

file "$OUT"
ls -l "$OUT"
echo -n "salt in .rodata: "; strings "$OUT" | grep -c 'build-check-salt' || true
echo "OK"
