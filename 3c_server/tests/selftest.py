#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selftest.py — 3c_server 端到端自检（不需要真实 beacon）

做四件事：
  1. 用与 beacon 相同的 KDF 派生会话密钥（salt 模式）
  2. 发 NOOP → 断言 agent 注册
  3. 下发 exec 任务 → 断言任务随下一次轮询送达
  4. 回传加密结果 → 断言 /api/result 能读到

用法：
  python3 tests/selftest.py [--port 18090]
退出码 0 = 全部通过。
"""

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKEN = "selftest-token-16"
SNI = "127.0.0.1"
SALT = "selftest-salt-16"

def load_server_module():
    spec = importlib.util.spec_from_file_location("srv", os.path.join(ROOT, "3c_server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def http(url, method="GET", body=None, headers=None, timeout=10):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return r.status, raw


class Beacon:
    """最小 beacon 模拟器：只实现 NOOP / 收任务 / 回结果"""

    def __init__(self, srv, base, key):
        self.srv = srv
        self.base = base
        self.key = key

    def send(self, plaintext):
        srv = self.srv
        nonce = os.urandom(srv.CC_NONCE)
        ct, tag = srv.aead_encrypt(self.key, nonce, srv.AAD_STR, plaintext)
        body = ("data=" + srv.b64enc(nonce + ct + tag)).encode()
        req = urllib.request.Request(self.base + "/api/v1/stream", data=body,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=10) as r:
            text = r.read().decode()
        assert text.startswith("data="), "响应不是 data= 表单: %r" % text[:40]
        enc = srv.b64dec(text[5:])
        n = enc[:srv.CC_NONCE]
        c = enc[srv.CC_NONCE:len(enc) - srv.POLY_TAG]
        t = enc[len(enc) - srv.POLY_TAG:]
        pt = srv.aead_decrypt(self.key, n, srv.AAD_STR, c, t)
        assert pt is not None, "响应解密失败"
        return pt


def wait_server(base, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            http(base + "/api/status")
            return True
        except Exception:
            time.sleep(0.2)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--token", default=TOKEN, help="C2 token（长度不限，可传短 token 验证）")
    ap.add_argument("--salt", default=SALT)
    ap.add_argument("--sni", default=SNI)
    args = ap.parse_args()
    port = args.port
    token, salt, sni = args.token, args.salt, args.sni
    base = "http://127.0.0.1:%d" % port
    cfg_path = os.path.join(HERE, "selftest_config.json")
    if os.path.exists(cfg_path):
        os.remove(cfg_path)

    srv = load_server_module()
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "3c_server.py"),
         "--host", "127.0.0.1", "--port", str(port),
         "--token", token, "--sni", sni, "--salt", salt,
         "--no-web", "--no-legacy-guess", "--config", cfg_path],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ok = True
    try:
        if not wait_server(base):
            print("[FAIL] 服务端未启动")
            print(proc.stdout.read() if proc.stdout else "")
            return 1

        key = srv.derive_key(token, srv.kdf_salt(salt, sni))
        b = Beacon(srv, base, key)

        # 1) 注册
        resp = b.send(b"00\n\n")
        assert resp.startswith(b"00"), "首次心跳响应异常: %r" % resp
        _, raw = http(base + "/api/agents")
        agents = json.loads(raw)["agents"]
        assert len(agents) == 1, "未注册 agent: %s" % raw
        aid = agents[0]["id"]
        print("[ok] 注册 agent %s (ip=%s)" % (aid[:12], agents[0]["ip"]))

        # 2) 下发任务
        st, _ = http(base + "/api/agents/%s/tasks" % aid, method="POST",
                     body={"type": "exec", "command": "id"})
        assert st == 200, "任务下发失败 %s" % st
        resp = b.send(b"00\n\n")
        assert resp.startswith(b"10"), "未收到 EXEC 任务: %r" % resp
        assert b"cmd=id" in resp, "任务内容不对: %r" % resp
        print("[ok] 收到任务 %r" % resp.decode().strip().replace("\n", "\\n"))

        # 3) 回传加密结果
        inner = b"uid=0(root) gid=0(root) groups=0(root)\n"
        n = os.urandom(srv.CC_NONCE)
        ct, tag = srv.aead_encrypt(key, n, srv.AAD_STR, inner)
        msg = b"11\ndata=" + srv.b64enc(n + ct + tag).encode() + b"\n\n"
        resp = b.send(msg)
        assert resp.startswith(b"00"), "回传后响应异常: %r" % resp
        _, raw = http(base + "/api/result?id=" + aid)
        results = json.loads(raw)["results"]
        assert results and "uid=0" in results[-1]["data"], "结果未记录: %s" % raw
        print("[ok] 结果回显: %s" % results[-1]["data"].strip()[:40])

        # 4) 错误盐必须 403
        bad = srv.derive_key(token, srv.kdf_salt("wrong-salt-16", sni))
        nb = os.urandom(srv.CC_NONCE)
        c2, t2 = srv.aead_encrypt(bad, nb, srv.AAD_STR, b"00\n\n")
        body = ("data=" + srv.b64enc(nb + c2 + t2)).encode()
        req = urllib.request.Request(base + "/api/v1/stream", data=body,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            urllib.request.urlopen(req, timeout=5)
            print("[FAIL] 错误盐竟然通过了")
            ok = False
        except urllib.error.HTTPError as e:
            assert e.code == 403, "期望 403，实际 %s" % e.code
            print("[ok] 错误盐被拒 (403)")
    except AssertionError as e:
        print("[FAIL]", e)
        ok = False
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if os.path.exists(cfg_path):
            os.remove(cfg_path)

    print("[PASS] 全部通过" if ok else "[FAIL] 存在失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
