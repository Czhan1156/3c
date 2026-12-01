# 3c_server — 部署说明

参数化的 C2 服务端：监听地址 / 端口 / token / SNI / 会话盐 全部可在 Web 控制台配置，
并支持一键签发证书、一键编译 beacon。零第三方依赖，Python 3.7+ 即可运行。

> 仅用于自有或已获书面授权的环境（靶场、内网测试、红蓝对抗教学）。

---

## 1. 目录结构

```
3c_server/
├── 3c_server.py          # 主程序（唯一需要运行的 py）
├── 3c_4.0.c              # beacon 源码（一键构建的输入，已支持 -DSALT_HOST）
├── config.example.json   # 配置模板，复制成 config.json 后修改
├── webui/
│   ├── index.html
│   ├── css/main.css      # 原控制台样式
│   ├── css/deploy.css    # 参数中心/构建 附加样式
│   ├── js/app.js         # 原控制台逻辑
│   └── js/deploy.js      # 参数中心/证书/构建 逻辑
├── deploy/
│   ├── wraith.service    # systemd 单元
│   ├── nginx.conf        # 反代示例（控制面白名单）
│   ├── tencent-cloud.md  # 腾讯云部署手册（Lighthouse / CVM）
│   ├── tencent-init.sh   # 腾讯云一键初始化（可选）
│   ├── manual-upload.md  # 手动上传部署包 + 启动（无 scp / 无 systemd）
│   └── run.sh            # 不装 systemd 时的 start/stop/status/log
├── tests/
│   ├── selftest.py       # 模拟 beacon 的端到端自检
│   ├── build_check.sh    # 只验证源码可编译 + 盐注入
│   └── build_e2e.sh      # Linux 上验证一键构建产出 ELF
├── docs/                 # 界面截图
├── loot/                 # 运行期生成：下载/截屏
├── certs/                # 运行期生成：证书
├── builds/               # 运行期生成：beacon 产物
├── config.json           # 运行期生成：你的配置（0600）
└── audit.log             # 运行期生成：管理操作审计
```

**最小运行集**：`3c_server.py` + `webui/` 三件套（index.html / main.css / app.js）。
`deploy.css` / `deploy.js` 缺失时只影响「参数中心」「构建」两个页签，C2 功能不受影响。

---

## 2. 三步启动

```bash
# ① 装 Python（Debian/Ubuntu）
sudo apt update && sudo apt install -y python3

# ② 复制目录到服务器
scp -r 3c_server root@SERVER:/opt/wraith

# ③ 启动（首次建议指定参数，之后可在 Web 里改）
cd /opt/wraith
python3 3c_server.py \
  --host 0.0.0.0 --port 8080 \
  --token '你的TOKEN（长度不限）' \
  --sni '10.0.0.5' \
  --salt '你的盐（8-64 位）' \
  --admin-token '管理接口令牌'
```

浏览器打开 `http://SERVER:8080/`，切到「参数中心」改任意参数，「保存并应用」。
热参数（token/SNI/盐）保存即生效；带「重绑」标记的（监听 IP/端口/TLS）会重建监听，
连接瞬断几十毫秒，beacon 会自动重连。

`--ask-bind`：无配置时交互输入监听 IP 和端口。

界面预览：`docs/ui-params.png`（参数中心）、`docs/ui-build.png`（构建）。

---

## 2.1 自检

```bash
python3 tests/selftest.py     # 模拟 beacon：注册 → 收任务 → 回显 → 错误盐 403
bash tests/build_check.sh     # 只验证 3c_4.0.c 可编译、-DSALT_HOST 正确注入
bash tests/build_e2e.sh       # Linux：起服务 → 一键构建 → 下载 ELF（需 gcc）
```

三个脚本都不依赖真实目标机，可以当回归用。

---

## 2.2 腾讯云部署

完整手册见 [`deploy/tencent-cloud.md`](deploy/tencent-cloud.md)，一键初始化：

```bash
cd /opt/wraith
sudo bash deploy/tencent-init.sh          # 默认 /opt/wraith + 8443，自动生成随机 token/盐/管理令牌
```

腾讯云有两条必须记住的差异：

1. **监听必须 `0.0.0.0`**——公网 IP 是 NAT 映射，绑公网 IP 会 `EADDRNOTAVAIL`
2. **端口要在「防火墙 / 安全组」里放行**，8443 这类非标端口不会默认开放

## 2.3 手动上传 + 启动（无 scp / 无 systemd）

完整步骤见 [`deploy/manual-upload.md`](deploy/manual-upload.md)。最短路径：

```bash
# 控制台一键登录 → 上传 zip 到 /root
mkdir -p /opt && unzip -o /root/3c_server_deploy.zip -d /opt/wraith
apt-get update -y && apt-get install -y python3 gcc openssl unzip
cd /opt/wraith && cp config.example.json config.json && chmod 600 config.json && vi config.json
bash deploy/run.sh start        # 后台启动，日志 wraith.log
bash deploy/run.sh status       # 顺带 curl /api/status
bash deploy/run.sh stop
```

---

## 3. 参数说明

配置优先级：**命令行 > config.json > 内置默认**。

### 服务端

| 字段 | CLI | 默认 | 说明 |
|---|---|---|---|
| bind_ip | `--host` | 0.0.0.0 | 监听地址；`0.0.0.0`=全部网卡 |
| port | `--port` | 8080 | 监听端口；443 需 root 或 CAP_NET_BIND_SERVICE |
| token | `--token` | 空→`default-token` | 长度不限（1~4096，字符集 `[A-Za-z0-9_-]`）；必须与 beacon `-DAUTH_TOKEN`/`-DKEY_SEED` 一致 |
| sni | `--sni` | 127.0.0.1 | **KDF 盐的第二段**，必须与 beacon `-DSNI_HOST` 一致 |
| salt | `--salt` | 空 | **KDF 盐前缀**，必须与 beacon `-DSALT_HOST` 一致 |
| legacy_guess | `--no-legacy-guess` | true | 兼容旧 hostname 盐（老 beacon 仍能上线） |
| expected_hostname | `--hostname` | 空 | 仅 legacy 模式需要 |
| tls / cert / key | `--tls --cert --key` | off | 启用 TLS，需证书存在 |
| admin_token | `--admin-token` | 空 | 远程访问管理接口时必填；本机免令牌；**仍要求 8-64 位**（管理面不走短口令） |
| trust_proxy | — | false | 在 nginx 后面时开，用 `X-Real-IP` 判定来源 |

### beacon（构建时注入）

见「参数中心 → beacon 编译」与「执行模块资源上限」两组，字段与 `3c_4.0.c` 的 `-D` 宏一一对应：
`FRONT_HOST / SNI_HOST / FRONT_PATH / C2_PORT / NO_TLS / AUTH_TOKEN / KEY_SEED / SALT_HOST /
CERT_PIN / PROC_MASK / LP_MIN / LP_MAX / DEBUG / EXEC_*`。

「跟随服务端」规则：

```
front_host 空 → 用 server.bind_ip（0.0.0.0 时必须手填公网 IP）
sni_host   空 → 用 front_host
c2_port    0  → 用 server.port
tls        null → 用 server.tls
token      空 → 用 server.token
salt       空 → 用 server.salt
```

> 未显式写 `-DC2_PORT` 时源码默认 443、`--port` 默认 8080 —— 这是最常见的"连不上"。
> 本程序**总是显式注入 `C2_PORT`**，不会踩这个坑。

---

## 4. 盐：一处配置，两端对齐

```
客户端: salt_bytes = SHA256(SALT_HOST ‖ SNI_HOST)   → HKDF(KEY_SEED, salt_bytes) = 会话密钥
服务端: salt_bytes = SHA256(server.salt ‖ server.sni) → 同上
```

两端 `kdf_fp = SHA256(salt‖sni).hex()[:8]` 必须一致。控制台在参数中心和构建结果里都显示这个指纹，
一致才算对齐——不用人脑算哈希。

- **改盐不断线**：已上线 agent 的会话密钥存在内存里，继续用旧密钥；新 beacon 必须用新盐重编。
- **盐不是密钥**：它不是秘密（秘密是 token），但会明文进二进制，属预期。
- 未设置盐时回退到 hostname 猜测（`legacy_guess`），服务端日志会提示。

---

## 5. 证书

参数中心 → TLS 证书 → 填绑定 IP → 生成。自动：

- 带 `subjectAltName=IP:<ip>`，现代浏览器/客户端只认 SAN
- 私钥 0600，**没有任何下载接口**
- 显示 SHA256 指纹（可填进 beacon 的 `CERT_PIN`）
- 「设为默认」= 启用 TLS 并指向该证书（会重绑监听）

自签证书浏览器会告警，继续访问即可；beacon 默认不校验证书（`CERT_PIN` 空）。

---

## 6. 一键生成 beacon

要求：服务器上有 `gcc` 和 `3c_4.0.c`（本目录自带），且**目标平台是 Linux**。
`3c_4.0.c` 里有 `#error "Linux only"`，在 Windows/macOS 上编译必然失败——这不是程序缺陷。

```bash
sudo apt install -y gcc        # 缺 gcc 时构建页会禁用并提示
```

操作：切到「构建」→ 核对目标 IP / 端口 / SNI / 盐 → 「一键生成」→ 完成后「下载 beacon」。
失败时下方日志框是 gcc 原文，直接照着改参数即可。

生成的 argv 可「复制 gcc 命令」取回（token/盐已打码），方便手工复现。

---

## 7. systemd

```bash
sudo cp deploy/wraith.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wraith
sudo journalctl -u wraith -f
```

单元文件默认 `WorkingDirectory=/opt/wraith`、`User=wraith`、`ProtectSystem=strict` 且只放开 `/opt/wraith` 可写
（参数保存会写 `config.json`、审计写 `audit.log`，所以不能只放开 loot/certs/builds）。
监听 443 时靠 `AmbientCapabilities=CAP_NET_BIND_SERVICE`。

---

## 7.5 更新维护：不用每次整包上传

先分清你要改的是哪一类：

| 改了什么 | 要传文件吗 | 怎么做 |
|---|---|---|
| 参数（端口 / token / 盐 / 证书 / 登录账号） | **不用** | 网页「参数中心」保存；或改 `config.json` 后 `run.sh restart` |
| 程序（`3c_server.py` / `webui/`） | 要，但**只传变化的** | rsync 增量，或 scp 单个文件 |
| 数据（`loot/` / `certs/` / `builds/`） | 不用 | 留在服务器上，别覆盖 |

### 方式 A：网页改参数（0 上传，最常用）

热参数（token / sni / salt / 登录账号）保存即生效；带「重绑」标记的（监听/端口/TLS）会重建监听。

### 方式 B：rsync 增量同步（推荐）

在**你自己的电脑**上（Linux / macOS / WSL / Git Bash）：

```bash
# 先看会传什么
bash deploy/upgrade-remote.sh ubuntu@110.40.150.48 '~/3c_server' --dry-run

# 真同步（只传变化的文件）+ 语法检查 + 重启 + 状态
bash deploy/upgrade-remote.sh ubuntu@110.40.150.48 '~/3c_server'
```

脚本行为：

- `--checksum` 按文件内容比对，不看时间戳 → 没改的文件不会重传
- `config.json`、`loot/`、`certs/`、`builds/`、`*.log`、`wraith.pid` **永不覆盖**
- 不加 `--delete` → 服务器上的 `*.bak`、旧文件不会被删
- 同步完自动 `py_compile` → `run.sh restart`（或 `systemctl restart wraith`）→ 打印状态

### 方式 C：只传一个文件

```bash
scp 3c_server.py ubuntu@110.40.150.48:~/3c_server/3c_server.py
ssh ubuntu@110.40.150.48 'cd ~/3c_server && bash deploy/run.sh restart'
```

### 核对版本

```bash
curl -s http://127.0.0.1:8443/api/status | grep -o '"version": *"[^"]*"'
# 期望: "version": "4.2"
```

### 回滚

```bash
cd ~/3c_server
cp 3c_server.py.bak 3c_server.py
bash deploy/run.sh restart
```

---

## 8. nginx 反代（公网推荐）

见 `deploy/nginx.conf`：C2 路径按来源 IP 放行，控制面套 Basic Auth。
启用后请在参数中心把 `trust_proxy` 打开，否则所有请求都会被当成来自 127.0.0.1。

---

## 9. 安全

| 项 | 说明 |
|---|---|
| 管理接口 | 本机（127.0.0.1）免令牌；远程必须 `X-Admin-Token`，否则 503/401 |
| 参数改动 | 全部写 `audit.log`（JSONL，含来源 IP 与字段） |
| 构建 | `shell=False`、参数白名单、并发 1、`nice 10`、120s 超时 |
| 私钥 | 0600，无下载路由 |
| 默认口令 | `token` **长度不限**（1~4096，协议本身无长度限制）；字符集仍限 `[A-Za-z0-9_-]`，因为要安全注入 C 宏。建议 16+，`default-token` 只是兜底，别用 |
| 暴露面 | 控制台默认无登录，公网必须加 nginx Basic Auth + IP 白名单 |

> 这套控制台能编译二进制、能改监听地址，等价于半个远程执行面。**不要裸奔在公网。**

---

## 10. 排障

| 现象 | 原因 | 处理 |
|---|---|---|
| beacon 连不上 | 端口/TLS 不一致 | 核对「构建」页的目标端口、TLS 与服务器一致 |
| TCP/TLS 通但 403 | token / SNI / 盐 不一致 | 看 `/api/status` 的 `decrypt_fail` 是否在涨；核对 kdf_fp |
| 参数保存返回 202 后页面断一下 | 重绑监听，正常 | 等 2~3 秒自动恢复 |
| 绑定失败 | 地址不属于本机 | 云弹性 IP 先绑网卡，或 `sysctl -w net.ipv4.ip_nonlocal_bind=1` |
| 构建失败 `dlfcn.h: No such file` | 在非 Linux 上编译 | 换 Linux；或只把产物在 Linux 上编 |
| 构建页按钮灰 | 缺 gcc / 缺源码 | `apt install gcc`；确认 `3c_4.0.c` 在目录内 |
| 上传的文件是 base64 文本 | beacon 端 `MSG_FILE_UL` 未解码（已知） | 落地后 `base64 -d` |
| 重启后 agent 全没了 | 状态在内存 | 正常，beacon 45~180s 内重新注册 |

---

## 11. 与旧版差异

| 项 | 旧 `3c_server.py` | 本版 |
|---|---|---|
| 监听地址 | 只能命令行 | 命令行 / 配置文件 / Web / 交互询问 |
| 盐 | 猜 hostname | 显式 `--salt` + 兼容旧猜测 |
| 配置 | 无 | `config.json` 原子写、Web 可改 |
| 证书 | 手工 openssl | Web 一键签发/激活 |
| 构建 | 手工 gcc | Web 一键构建 + 下载 + 日志 |
| 鉴权 | 无 | 管理接口令牌（本机免） |
