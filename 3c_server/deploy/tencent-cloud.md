# 腾讯云部署手册（3c_server）

> 适用：腾讯云 **轻量应用服务器（Lighthouse）** 与 **云服务器 CVM**
> 目标：从零到「浏览器打开参数中心 → 一键构建 beacon」可用
> 前置：已完成 [README](../README.md) 的目录与参数说明；本文只讲腾讯云上的差异与具体操作

---

## 0. 选型（先看这三条，能省掉一半坑）

| 项 | 建议 | 原因 |
|---|---|---|
| 产品 | **轻量应用服务器**（2C2G / 3~5 Mbps 起） | 便宜、自带防火墙面板、够跑本服务；CVM 更灵活但要自己配安全组 |
| 地域 | 有域名要备案 → 选**境内**并走备案；不想备案 → **中国香港 / 新加坡** | 境内节点用域名跑 80/443 必须备案 |
| 镜像 | **Ubuntu 22.04 LTS** 或 **Debian 12** | 自带 Python 3.10/3.11，满足 ≥3.7；`apt` 装 gcc/openssl 一步到位 |

**带宽直接影响体验**：3 Mbps ≈ 375 KB/s。命令回显无感，但截图 / 大文件下载会慢（纯 Python AEAD + 小带宽叠加）。内网靶场建议 5 Mbps 起。

---

## 1. 创建实例

### 轻量应用服务器

1. 控制台 → 轻量应用服务器 → **新建**
2. 地域：按上表选；镜像：**系统镜像 → Ubuntu 22.04 LTS**
3. 套餐：2 核 2G / 40G SSD 起
4. 登录方式：设置 **root 密码**（或绑定 SSH 密钥）
5. 购买后在实例详情记下 **公网 IP**

### CVM

1. 控制台 → 云服务器 → **新建**
2. 镜像 Ubuntu 22.04；系统盘 40G 起
3. 网络：默认 VPC，**分配公网 IP**（按流量或带宽计费均可）
4. 安全组：先选「放通 22 端口」的模板，稍后再加规则
5. 记下公网 IP

---

## 2. 放行端口（最关键的一步，漏了就是「本地通、外网不通」）

### 轻量应用服务器：防火墙

实例详情 → **防火墙** → 添加规则：

| 应用类型 | 协议 | 端口 | 来源 | 用途 |
|---|---|---|---|---|
| 自定义 | TCP | `22` | 你的管理 IP（或 0.0.0.0/0） | SSH |
| 自定义 | TCP | `8443` | 0.0.0.0/0 | 控制台 + C2 通道（推荐，免备案） |
| 自定义 | TCP | `443` | 0.0.0.0/0 | 有域名 + 证书时用 |

> 默认模板只放通 22/80/443/3389/ICMP。**8443 这类非标端口必须手动加**。

### CVM：安全组

控制台 → 安全组 → 入站规则 → 添加：

| 类型 | 协议端口 | 来源 | 策略 |
|---|---|---|---|
| 自定义 | TCP:22 | 管理 IP/32 | 允许 |
| 自定义 | TCP:8443 | 0.0.0.0/0 | 允许 |
| 自定义 | TCP:443 | 0.0.0.0/0 | 允许（可选） |

### 实例内部防火墙

腾讯云 Ubuntu 镜像默认 `ufw` 未启用，但仍建议确认：

```bash
sudo ufw status           # inactive 就不用管
sudo iptables -L -n | head
```

---

## 3. 登录与系统准备

```bash
ssh root@公网IP
# 或 ssh -i ~/.ssh/tencent.pem root@公网IP
```

```bash
# 时区与时间同步（影响 last_seen / 审计时间）
timedatectl set-timezone Asia/Shanghai
timedatectl set-ntp true

# 依赖（Ubuntu 22.04 自带 python3.10）
apt-get update -y
apt-get install -y python3 gcc openssl unzip ca-certificates
python3 -V && gcc --version | head -1 && openssl version
```

---

## 4. 上传与安装（三选一）

### 方式 A：本地 scp（最直接）

在**你的电脑**上：

```bash
scp 3c_server_deploy.zip root@公网IP:/opt/
ssh root@公网IP 'cd /opt && unzip -o 3c_server_deploy.zip -d wraith && ls wraith'
```

### 方式 B：控制台「一键登录」+ 网页上传

腾讯云实例详情 → 登录 → **一键登录（OrcaTerm）**，在终端里点「文件上传」，把 zip 传到 `/opt/`，再 `unzip`。

### 方式 C：对象存储 COS 中转（内网、跨地域时更快）

本地 → COS 控制台 → 上传 zip → 生成**临时下载链接** → 服务器上 `curl -o /opt/3c_server_deploy.zip "<链接>"`。

### 可选：一键初始化脚本

```bash
cd /opt/wraith
sudo bash deploy/tencent-init.sh          # 默认装到 /opt/wraith，监听 8443
# 自定义：sudo WRAITH_DIR=/srv/wraith WRAITH_PORT=9443 bash deploy/tencent-init.sh
```

脚本做的事：装依赖 → 建 `wraith` 用户 → 拷文件 → 生成随机 token/盐/管理令牌的 `config.json` → 装 systemd → 启动 → 打印访问地址与令牌。
不想装服务：`SKIP_SERVICE=1`；已装过依赖：`SKIP_DEPS=1`。

---

## 5. 首次启动

**必须 `--host 0.0.0.0`**（原因见 §9.1）。

```bash
cd /opt/wraith
python3 3c_server.py --host 0.0.0.0 --port 8443 \
  --token '你的TOKEN（长度不限）' \
  --sni   '公网IP或域名' \
  --salt  '你的盐（8-64 位）' \
  --admin-token '管理令牌'
```

浏览器：`http://公网IP:8443/`

- 先点「**参数中心**」：远程访问会弹一次令牌输入（就是 `--admin-token`），输一次存 localStorage。
- 核对 `kdf_fp`；改监听/端口/TLS 会提示「重绑」。
- 「构建」页确认目标 IP、端口、SNI、盐后一键生成。

> 参数会持久化到 `/opt/wraith/config.json`（0600）。之后 systemd 启动不用再写一长串参数。

---

## 6. 域名与证书（可选，但公网建议）

### 6.1 备案分叉

| 情况 | 做法 |
|---|---|
| 境内节点 + 域名 + 80/443 | **必须先 ICP 备案**（腾讯云控制台有备案入口，约 7~20 天） |
| 境内节点 + 域名 + 8443 等非标端口 | 一般可用，但仍建议备案；部分拦截策略与端口无关 |
| 境外（香港/新加坡）节点 | **不需要备案**，直接解析即可 |

### 6.2 证书两条路

**① 腾讯云免费 DV 证书**（有域名）

控制台 → SSL 证书 → 申请免费证书 → 签发后**下载 Nginx 格式** → 上传到服务器：

```bash
mkdir -p /opt/wraith/tls
# 把 1_xxx.crt / 2_xxx.key 上传到 /opt/wraith/tls/
cat 1_xxx.crt > /opt/wraith/tls/cert.pem
cp 2_xxx.key /opt/wraith/tls/key.pem
chmod 600 /opt/wraith/tls/key.pem
```

注意：免费证书有效期已缩短（90 天量级），到期要续并替换文件后重载。

**② 服务端自签**（无域名 / 内网）

直接「参数中心 → TLS 证书 → 生成证书」，或见 README §5。beacon 默认不校验证书（`CERT_PIN` 空），浏览器告警忽略即可。

### 6.3 用 nginx 收口（推荐）

```bash
apt-get install -y nginx
cp deploy/nginx.conf /etc/nginx/sites-available/wraith
# 改 server_name / 证书路径 / allow 网段
ln -s /etc/nginx/sites-available/wraith /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

反代后服务端改为监听 `127.0.0.1:8080` 且**不开 `--tls`**，并在参数中心把 **`trust_proxy` 打开**（否则所有请求都会被当成 127.0.0.1，管理接口等于对本机敞开）。

---

## 7. systemd 托管

```bash
cp /opt/wraith/deploy/wraith.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now wraith
systemctl status wraith --no-pager
journalctl -u wraith -f
```

单元里已包含：`User=wraith`、`WorkingDirectory=/opt/wraith`、`CAP_NET_BIND_SERVICE`（绑 443 用）、`ProtectSystem=strict` + 只放开 `/opt/wraith` 可写（`config.json`/`audit.log`/`loot`/`certs`/`builds` 都要写）。

---

## 8. 验证清单

```bash
# 服务活着
curl -s http://127.0.0.1:8443/api/status

# 从外网（你的电脑）
curl -s http://公网IP:8443/api/status

# 页面与静态资源
curl -s -o /dev/null -w '%{http_code}\n' http://公网IP:8443/
curl -s -o /dev/null -w '%{http_code}\n' http://公网IP:8443/js/deploy.js

# 构建链路（Linux 上应直接成功）
bash /opt/wraith/tests/build_e2e.sh

# 模拟 beacon 自检
python3 /opt/wraith/tests/selftest.py
```

浏览器里应看到：顶部在线状态绿、参数中心能读能存、构建页目标 IP 已按服务端填充。

---

## 9. 腾讯云专属的五个坑

### 9.1 公网 IP 是 NAT 的，千万别 `--host 公网IP`

腾讯云 CVM / 轻量的公网 IP 由网关 NAT 映射，**网卡上只有内网 IP（10.x）**。绑公网 IP 会 `EADDRNOTAVAIL`。

✅ 正确：`--host 0.0.0.0`
❌ 错误：`--host 1.2.3.4`（你的公网 IP）
强行绕过：`sysctl -w net.ipv4.ip_nonlocal_bind=1`（不推荐，容易半边可用）

同理，构建页的「目标 IP」要填**公网 IP**（beacon 连的地址），而不是内网 IP。

### 9.2 端口 vs 备案

境内节点 80/443 + 域名 = 备案。想立刻可用：用 **8443**（并在防火墙放行），或选境外节点。

### 9.3 25 端口默认封禁

腾讯云默认封 25（防垃圾邮件），与本项目无关，但如果你的测试要发信，记得申请解封。

### 9.4 主机安全（云镜）会记录行为

腾讯云免费版主机安全会采集进程、外联、登录行为。做红蓝/免杀类测试时它可能告警（一般只记录不阻断），建议：
- 测试前在控制台看清策略，或对测试实例关闭该防护
- 别在承载业务的机器上跑本项目

### 9.5 带宽与流量计费

- 轻量：固定带宽，跑大文件会顶满且拖慢 C2 轮询
- CVM 按流量：截图/下载会真金白银，注意出网流量
- 建议：`loot/` 定期清理（索引只留 500 条但文件不删）

---

## 10. 运维要点

| 项 | 命令/位置 |
|---|---|
| 看日志 | `journalctl -u wraith -f` |
| 改配置 | 浏览器参数中心，或 `vim /opt/wraith/config.json` 后 `systemctl restart wraith` |
| 备份 | `tar czf /root/loot-$(date +%F).tgz /opt/wraith/loot`；控制台打**快照** |
| 升级 | 覆盖 `3c_server.py` + `webui/` + `3c_4.0.c`，`systemctl restart wraith` |
| 磁盘 | `du -sh /opt/wraith/loot /opt/wraith/builds` |
| 令牌丢失 | `grep admin_token /opt/wraith/config.json` |
| 彻底重来 | `systemctl stop wraith && mv /opt/wraith /opt/wraith.bak` |

安全底线：

- 管理接口只对本机免令牌；**公网必须 `admin_token` + nginx Basic Auth + IP 白名单**
- 别用 `default-token`；token 长度不限（`czhan` 这种 5 位也能跑），但越短越容易被猜，建议 16+
- 字符集只能用 `[A-Za-z0-9_-]`——token 要注入成 C 宏 `-DAUTH_TOKEN="..."`，引号/空格/反斜杠会破坏编译
- 443/8443 暴露即等于把「改配置 + 编译」能力暴露出去，务必先看 README §9

---

## 附：一条最短路径（懒人版）

```bash
# 1) 本机
scp 3c_server_deploy.zip root@公网IP:/opt/
# 2) 服务器
ssh root@公网IP
cd /opt && unzip -o 3c_server_deploy.zip -d wraith && cd wraith
apt-get update -y && apt-get install -y python3 gcc openssl unzip
sudo bash deploy/tencent-init.sh
# 3) 控制台防火墙放行 8443
# 4) 浏览器打开 http://公网IP:8443/ → 输入脚本打印的管理令牌
```
