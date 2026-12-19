# ZeroWARP

![ZeroWARP CI](https://github.com/BaikalSky/ZeroWARP/actions/workflows/ci.yml/badge.svg)

单文件、零外部依赖、工业生产级 Cloudflare WARP (AmneziaWG / MASQUE) → **mihomo** 直连订阅引擎，融合前台 **PacketPulse · 路由脉冲** 街机小游戏与隐藏后台管理中心。

> **ZeroWARP v1.6.1** — 零外部依赖 · 零 DNS 泄漏 · 零链式冗余 · 零手动选择 · 零日常维护

## 架构与路由

| 路径 | 职责 | 特点 |
| :--- | :--- | :--- |
| `/` | 前台 **PacketPulse · 路由脉冲** 小游戏 | 零 KV 读取、零敏感信息泄露、零外部资源 |
| `/admin`（或 `env.ADMIN_PATH`） | 隐藏管理控制台 | 深色仪表盘、可视化默认参数、一键体检与备份 |
| `/sub?token=...` | mihomo YAML 订阅端点 | `profile-title: ZeroWARP`、支持 `ETag` / `304` 与 `HEAD` |
| `/health` | 轻量存活探针 | 返回版本与 `WG` / `MASQUE` / `EMAIL` 就绪状态 |

> 流量路径：`客户端 (mihomo) → Cloudflare WARP → 目标服务器`（Worker 仅负责凭证注册与订阅下发，不中转代理流量）。

## 核心特性

- **统一内核（一法两用）**：`fnv1a32`、`mulberry32`、`randInt`、`shuffle`、`pickStratifiedWgSlots`、`pickStratifiedMasqueSlots`、`computeAwgParams`、`buildRuleSet`、`classifyPacket` 9 个纯函数同时驱动后端订阅引擎与前台小游戏。
- **全端口分层保底抽样**：完整保留 WireGuard 全部 4 个标准端口（`2408, 4500, 500, 1701`）与 MASQUE 全部 7 个端口（`443, 8443, 4443, 4500, 500, 1701, 8095`），优先保证主力网段、主力 IP 与 `443` 端口全覆盖。
- **默认开启去广告**：自动生成 `🛡️ 广告拦截` 策略组（默认 `REJECT`，误杀时客户端一键切换 `DIRECT`）；`minimal` 模式自动跳过。
- **WG 混淆档位可配**：支持 `AmneziaWG 均衡` / `AmneziaWG 增强` / `纯 WireGuard（无混淆）` 一键切换。
- **原生 SEC1 转换**：Web Crypto 导出 P-256 PKCS#8 私钥自动转为带 `secp256r1` OID 的完整 SEC1 DER 格式，开箱兼容 mihomo。
- **跨协议自动优选**：内置 `⚡ 全部自动`（默认）、`⚡ AWG自动`、`⚡ MASQUE自动`、`🛟 故障转移`，配合 `max-failed-times: 3` 与 `timeout: 3500` 快速切换坏节点。
- **零 DNS 泄漏分流**：`fake-ip` + `respect-rules: true` + 纯 IP DoH (`1.1.1.1` / `8.8.8.8`) + `nameserver-policy` + `GEOIP,CN,DIRECT,no-resolve`。
- **批次 ETag / 304 缓存**：确定性 6 小时轮换窗口 + 一键「换一批 IP」。
- **工业级安全加固**：
  - `ADMIN` 强密码校验（≥ 8 位且拦截常见弱口令）
  - SHA-256 定长恒定时间比对（原生 `crypto.subtle.timingSafeEqual`，零长度泄露）
  - Cookie 与 `Authorization: Bearer` 双通道防爆破（5 次失败锁定 15 分钟 + IPv6 `/64` 归并）
  - 7 天 `HMAC-SHA256` Cookie、CSRF 同源校验、64 KB 请求体限制、192-bit 高熵订阅 Token
  - 全套安全响应头（`HSTS`、`CSP`、`COOP`、`CORP`、`DENY`、`nosniff`、`no-referrer`）
- **无人值守运维**：Cron 每日自检与缺失自动补注册 + 原生 Cloudflare `send_email` 安全告警与每 7 天自动邮件备份 + 入站邮件指令（`status` / `rotate` / `backup`）+ `/api/diag` 深度体检。
- **前台小游戏 PacketPulse**：`街机无尽` / `60秒竞速` / `每日挑战 (25包)`、Web Audio 合成音效、`OVERDRIVE ×2`、`FLOOD WAVE`、粒子飘字、手机滑屏手势、8 枚本地成就与 Emoji 战绩分享卡。

## 订阅可选 URL 参数（不传即使用后台默认配置）

| 参数 | 说明 |
| :--- | :--- |
| `&ads=0\|1` | 临时开关 `🛡️ 广告拦截` 策略组 |
| `&proto=awg,h2,h3` | 临时筛选启用协议 |
| `&awg=balanced\|strong\|off` | 临时切换 WG 混淆档位 |
| `&rules=cn\|minimal` | 临时切换完整分流 / 离线极简规则 |
| `&ipv6=0\|1` | 临时开关 IPv6 双栈 |
| `&max=16` | 限制最多返回节点数 |
| `&probe=http://...` | 临时覆盖测速地址（拒绝内网与本域名） |
| `&refresh=1` | 跳过确定性批次，临时真随机刷新 |

## 快速部署

1. 在 Cloudflare 创建 **KV Namespace**，绑定变量名为 **`KV`**。
2. 设置 Secret **`ADMIN`**（≥ 8 位强密码），将 `compatibility_date` 设为 **`2024-09-01`** 或更新。
3. （可选）设置环境变量：
   - **`ADMIN_PATH`**：自定义后台路径（如 `/my-ops-9f2a`）；设置后前台 `/` 源码不暴露任何快捷跳转线索。
   - **Send Email Binding `EMAIL`** + **`ALERT_FROM`** + **`ALERT_TO`**（账号内已验证的收件邮箱）。
4. （可选）添加 Cron Trigger **`0 20 * * *`** 与 Email Routing 入站规则（如 `ops@yourdomain.com -> Send to this Worker`）。
5. （推荐）在域名 **Security → WAF → Rate limiting rules** 添加 1 条免费规则：
   - 表达式：`(http.host eq "你的域名" and starts_with(http.request.uri.path, "/api/"))`
   - 阈值：同一 IP `10 秒内超过 10 次` → **`Block`**
6. 访问 `/admin`（或你的 `ADMIN_PATH`）登录 → **一键注册全部** → **下载 JSON 备份** → 点击「一键导入 Clash / Mihomo」。

## 仓库结构

```text
ZeroWARP/
├── _worker.js                  # 单文件核心（前后台 + 订阅 + 邮件 + 体检）
├── wrangler.toml               # Worker 部署配置模板
├── .gitignore                  # 防止误提交密码与备份文件
├── README.md                   # 项目说明
└── .github/workflows/ci.yml    # JS/内联脚本语法 + 安全断言 + 真 mihomo -t + 每周巡检
```

## 安全提醒

切勿将 `ADMIN` 密码、`ADMIN_PATH`、`ALERT_TO` 邮箱或导出的 `zerowarp-backup-*.json` 提交到 GitHub 仓库。
##
![ZeroWARP CI](https://github.com/BaikalSky/ZeroWARP/actions/workflows/ci.yml/badge.svg)