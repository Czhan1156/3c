# 手动上传部署包 + 启动（不依赖 scp / systemd）

> 场景：只有浏览器（腾讯云控制台「一键登录」/ OrcaTerm / 宝塔 / 任意网页终端），
> 或者不想装 systemd 服务，只想「传上去、解压、跑起来」。
> 前置：`3c_server_deploy.zip` 已在本机。

---

## 0. 如果你已经「直接上传了文件夹」（不用 zip）

跳过 §1 上传和 §2 解压，从下面开始。

### 0.1 找到落点、确认结构

```bash
# 常见落点：/root、/home/<用户>、宝塔是 /www/wwwroot/
ls -d /root/3c_server /www/wwwroot/3c_server /home/*/3c_server 2>/dev/null

cd /root/3c_server          # 改成你实际的路径
ls -1
```

应该能看到这 8 项：

```
3c_4.0.c  3c_server.py  README.md  config.example.json  deploy  docs  tests  webui
```

自检三条：

```bash
python3 -c "import ast;ast.parse(open('3c_server.py',encoding='utf-8').read());print('py OK')"
test -f webui/index.html && test -f webui/js/deploy.js && echo "webui OK"
test -f 3c_4.0.c && echo "src OK"
```

### 0.2 清掉本机残留（很多人栽在这）

如果你在**本地跑过**再上传，目录里可能带着：

- `config.json`（监听 `127.0.0.1:8080`）→ 服务器上只绑回环，**外网永远打不开**
- `loot/`、`builds/`、`certs/`、`__pycache__/` → 无用的本地测试数据

```bash
cd /root/3c_server
rm -rf loot certs builds __pycache__ tests/__pycache__ wraith.log wraith.pid
rm -f config.json          # 需要保留就 vi 改 bind_ip 为 0.0.0.0、port 改成 8443
```

### 0.3 换行检查（Windows 上传最容易翻车）

Windows 上的 FTP/SFTP 工具若开「自动/文本模式」，会把 `.sh`、`.service` 转成 CRLF → 脚本报 `bad interpreter`。

```bash
file deploy/*.sh tests/*.sh deploy/*.service | grep -i crlf \
  && echo "有 CRLF，需要转换" || echo "换行 OK"
```

有的话：

```bash
apt-get install -y dos2unix
dos2unix deploy/*.sh tests/*.sh deploy/*.service deploy/*.conf
```

`.py` / `.js` / `.md` 是 CRLF 也能跑，只有 `.sh` / `.service` 必须 LF。

### 0.4 放到 /opt/wraith

```bash
sudo mkdir -p /opt
sudo mv /root/3c_server /opt/wraith
cd /opt/wraith
sudo chown -R root:root /opt/wraith      # 用 systemd 的 wraith 用户则: chown -R wraith:wraith
ls -l
```

> ⚠️ 两个路径之间**必须有空格**：`sudo mv ~/3c_server /opt/wraith`。
> 写成 `sudo mv /ubuntu/3c_server/opt/wraith` 会报 `missing destination file operand`——
> 一是少了空格，二是家目录是 `/home/ubuntu`，不是 `/ubuntu`。
> 如果你当前就在 `~/3c_server` 里，先 `cd ~` 再 mv。

> 不移动、就地跑也可以，但 systemd 单元里的路径是 `/opt/wraith`，换目录要同步改。

### 0.5 继续

→ 跳回 **§3 依赖** → **§4 写配置** → **§5 启动**。

---

## 1. 上传（三选一）

### A. 控制台网页上传（最省事，无需本地工具）

1. 腾讯云控制台 → 实例 → **登录** → **一键登录（OrcaTerm）**
2. 终端右上角「**文件**」/「上传」→ 选择 `3c_server_deploy.zip`
3. 默认落在当前目录（通常是 `/root`），确认：

```bash
ls -lh /root/3c_server_deploy.zip
```

> 部分镜像的网页上传落点是 `/tmp` 或 `/root`，`ls` 一下就知道，别猜。

### B. 本地 scp / WinSCP（有客户端就用这个，快且能断点）

```bash
scp 3c_server_deploy.zip root@公网IP:/root/
```

### C. COS 中转（跨地域、或网页上传限速时）

本地上传到 COS → 生成临时链接 → 服务器上：

```bash
curl -L -o /root/3c_server_deploy.zip "临时链接"
```

---

## 2. 解压到 /opt/wraith

```bash
# 很多精简镜像没有 unzip
command -v unzip || (apt-get update -y && apt-get install -y unzip)

mkdir -p /opt
unzip -o /root/3c_server_deploy.zip -d /opt/wraith
ls -l /opt/wraith
```

应该看到：`3c_server.py`、`3c_4.0.c`、`webui/`、`deploy/`、`tests/`、`config.example.json`、`README.md`。

> **别只传 `3c_server.py`**：`webui/` 缺了控制台打不开，`3c_4.0.c` 缺了构建页不可用。

---

## 3. 依赖

```bash
apt-get update -y
apt-get install -y python3 gcc openssl unzip
python3 -V            # 需 >= 3.7
```

`gcc` 只影响「一键构建 beacon」；不装也能跑 C2 和控制台。

---

## 4. 写配置（推荐，避免 token 出现在 ps）

```bash
cd /opt/wraith
cp config.example.json config.json
chmod 600 config.json
vi config.json
```

最少改这 5 个字段：

```json
{
  "server": {
    "bind_ip": "0.0.0.0",
    "port": 8443,
    "token": "长度不限，建议16位以上",
    "sni": "你的公网IP或域名",
    "salt": "改成16位以上",
    "admin_token": "远程管理用的令牌",
    "tls": false
  }
}
```

| 字段 | 说明 |
|---|---|
| `bind_ip` | 必须 `0.0.0.0`（腾讯云公网 IP 是 NAT，绑公网 IP 会失败） |
| `sni` | 等于 beacon 的 `-DSNI_HOST`，是 KDF 盐的一部分 |
| `salt` | 等于 beacon 的 `-DSALT_HOST` |
| `admin_token` | 远程访问管理接口用；不设则只有服务器本机能用控制台 |

---

## 5. 启动

### 5.1 先前台跑一次（确认能起来）

```bash
cd /opt/wraith
python3 3c_server.py --config config.json
```

看到 banner：监听地址、Web 地址、`kdf_fp`。另开一个终端（或本机）验证：

```bash
curl -s http://127.0.0.1:8443/api/status
```

`Ctrl-C` 停止。

### 5.2 后台常驻（方案 A：自带脚本，最省事）

```bash
cd /opt/wraith
bash deploy/run.sh start      # 后台启动，pid 写 wraith.pid，日志 wraith.log
bash deploy/run.sh status
bash deploy/run.sh log        # tail -f
bash deploy/run.sh stop
```

### 5.3 后台常驻（方案 B：nohup 手写）

```bash
cd /opt/wraith
nohup python3 3c_server.py --config config.json >> wraith.log 2>&1 &
echo $! > wraith.pid
tail -f wraith.log
```

停止：`kill $(cat wraith.pid)`

### 5.4 后台常驻（方案 C：systemd，开机自启）

```bash
cp /opt/wraith/deploy/wraith.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now wraith
systemctl status wraith --no-pager
journalctl -u wraith -f
```

> 单元里的 `ReadWritePaths=/opt/wraith` 必须与你的实际目录一致；换过目录就 `sed -i` 改一下。

### 5.5 临时调试（tmux / screen）

```bash
tmux new -s c2
cd /opt/wraith && python3 3c_server.py --config config.json
# Ctrl-b d 离开，tmux attach -t c2 回来
```

---

## 6. 放行端口（否则外网打不开）

| 平台 | 位置 | 规则 |
|---|---|---|
| 腾讯云轻量 | 实例 → **防火墙** | 自定义 TCP `8443`，来源 `0.0.0.0/0` |
| 腾讯云 CVM | 控制台 → **安全组** → 入站 | 自定义 TCP `8443` |

服务器内部再确认一遍：

```bash
ss -lntp | grep 8443
ufw status          # inactive 就不用管
```

---

## 7. 验证清单

```bash
# 本机
curl -s http://127.0.0.1:8443/api/status

# 外网（在你电脑上）
curl -s http://公网IP:8443/api/status

# 页面
curl -s -o /dev/null -w '%{http_code}\n' http://公网IP:8443/
curl -s -o /dev/null -w '%{http_code}\n' http://公网IP:8443/js/deploy.js

# 端到端自检（模拟 beacon）
python3 tests/selftest.py

# 构建链路（有 gcc 才跑）
bash tests/build_e2e.sh
```

浏览器打开 `http://公网IP:8443/` → 点「**参数中心**」→ 弹出令牌框时输入 `admin_token` → 能读能存即通。

---

## 8. 停止 / 重启 / 升级

| 操作 | 命令 |
|---|---|
| 停止（脚本） | `bash deploy/run.sh stop` |
| 停止（nohup） | `kill $(cat wraith.pid)` |
| 停止（systemd） | `systemctl stop wraith` |
| 重启 | 先停，再按上面任一方式启动 |
| 看日志 | `tail -f wraith.log` 或 `journalctl -u wraith -f` |
| 升级 | 覆盖 `3c_server.py` / `webui/` / `3c_4.0.c`，然后重启 |
| 保留配置 | `config.json`、`loot/`、`certs/`、`builds/` 不要覆盖 |

---

## 9. 上传后常见的 6 个问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `unzip: command not found` | 精简镜像 | `apt-get install -y unzip` |
| `python3: command not found` | 极简镜像 | `apt-get install -y python3` |
| 启动报 `Permission denied` / makedirs 失败 | 目录不可写 | `chown -R root:root /opt/wraith`（或改用 wraith 用户并 chown） |
| 本地 curl 通、外网不通 | 防火墙/安全组没放行 | 回到 §6 |
| 启动报 `Address already in use` | 端口被占 | `ss -lntp \| grep 8443`，换端口或杀掉占用 |
| 浏览器 401 / 503 | 没输管理令牌 / 服务端没设 `admin_token` | 输令牌；或改 config.json 后重启 |

---

## 10. 一条最短路径

```bash
# 1) 控制台上传 zip 到 /root
mkdir -p /opt && unzip -o /root/3c_server_deploy.zip -d /opt/wraith
# 2) 装依赖
apt-get update -y && apt-get install -y python3 gcc openssl unzip
# 3) 写配置
cd /opt/wraith && cp config.example.json config.json && chmod 600 config.json && vi config.json
# 4) 启动
bash deploy/run.sh start
# 5) 控制台防火墙放行 8443
# 6) 浏览器 http://公网IP:8443/ → 输 admin_token
```
