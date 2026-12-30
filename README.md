# ZeroWARP

![ZeroWARP CI](https://github.com/BaikalSky/ZeroWARP/actions/workflows/ci.yml/badge.svg)

单文件、零外部依赖的 Cloudflare WARP (AmneziaWG / MASQUE) → **mihomo** IPv4/IPv6 双栈直连订阅引擎，融合前台 **PacketPulse · 路由脉冲** 街机小游戏与隐藏后台管理中心。

> **ZeroWARP v1.7.6** — 零外部依赖 · 零 DNS 泄漏 · 双栈直连 · 自动优选 · 无人值守运维

## 架构与路由

| 路径 | 职责 | 特点 |
| :--- | :--- | :--- |
| `/` | 前台 **PacketPulse · 路由脉冲** 小游戏 | 单模式街机闯关、零 KV 读取、零敏感信息泄露、零外部资源 |
| `/admin`（或 `env.ADMIN_PATH`） | 隐藏管理控制台 | 深色仪表盘、可视化默认参数、一键体检、全局下线与备份恢复 |
| `/sub?token=...` | mihomo YAML 订阅端点 | `profile-title: ZeroWARP`、支持 `ETag` / `304`、`HEAD` 与边缘缓存 |
| `/health` | 轻量存活探针 | 返回版本、`WG` / `MASQUE` / `EMAIL` 就绪状态与 `regCoolingDown` 冷却信号 |

> 流量路径：`客户端 (mihomo) → Cloudflare WARP → 目标服务器`（Worker 仅负责凭证注册与订阅下发，不中转代理流量）。

## 核心特性

- **统一内核（一法两用）**：`fnv1a32`、`mulberry32`、`randInt`、`shuffle`、`pickStratifiedWgSlots`、`pickStratifiedMasqueSlots`、`computeAwgParams`、`buildRuleSet`、`matchIpv4Cidr`、`expandIpv6`、`classifyPacket` 11 个纯函数同时驱动后端订阅引擎与前台小游戏。
- **IPv4 / IPv6 双栈与全端口分层保底抽样**：
  - WireGuard 入口池：9 个 IPv4 `/24` 网段（含 `162.159.197`）+ IPv6 `/48` 前缀 `2606:4700:100`，覆盖 `2408, 4500, 500, 1701` 全部 4 个标准端口。
  - MASQUE 入口池：`162.159.198.1/2`、`162.159.199.1/2` + IPv6 `2606:4700:103::1/2`，覆盖 `443, 8443, 4443, 4500, 500, 1701, 8095` 全部 7 个端口（SNI：`consumer-masque.cloudflareclient.com`）。
  - 关闭 IPv6（`&ipv6=0` 或后台关闭）时自动省略 IPv6 入口节点，避免纯 IPv4 环境出现不可达节点。
- **多域名多版本注册与冷却退避**：内置 4 组互不重复且经实测返回 `200 OK` 的注册端点（`api.cloudflareclient.com` / `api.devices.cloudflare.com` / `zero-trust-client.cloudflareclient.com` + `v0a4471` / `v0a2158` / `v0a1922` / `v0i1909051800`）；遇 429/1015 或连续失败时通过 KV 持久化指数退避冷却（普通 `60s` 起、限流 `300s` 起、上限 `6h`），避免打爆上游接口。
- **默认开启去广告**：自动生成 `🛡️ 广告拦截` 策略组（默认 `REJECT`，误杀时客户端一键切换 `DIRECT`）；`minimal` 模式自动跳过。
- **WG 混淆档位可配**：支持 `AmneziaWG 均衡` / `AmneziaWG 增强` / `纯 WireGuard（无混淆）` 一键切换。
- **原生 SEC1 转换**：Web Crypto 导出 P-256 PKCS#8 私钥自动转为带 `secp256r1` OID 的完整 SEC1 DER 格式，开箱兼容 mihomo。
- **跨协议自动优选**：内置 `⚡ 全部自动`（默认）、`⚡ AWG自动`、`⚡ MASQUE自动`、`🛟 故障转移`，配合 `max-failed-times: 3` 与 `timeout: 3500` 快速切换坏节点。
- **零 DNS 泄漏分流**：`fake-ip` + `respect-rules: true` + 纯 IP DoH (`1.1.1.1` / `8.8.8.8`) + `nameserver-policy` + `GEOIP,CN,DIRECT,no-resolve`。
- **性能与缓存优化**：AWG 节点混淆参数 `Promise.all` 并行哈希；确定性 6 小时轮换窗口 + `ETag` / `304` + Isolate 内有界 `SUB_CACHE`（命中返回 `x-cache: HIT`，减少重复渲染与 KV 读取）。
- **安全与可观测加固**：
  - `ADMIN` 强密码校验（≥ 8 位且拦截常见弱口令）
  - SHA-256 定长恒定时间比对（原生 `crypto.subtle.timingSafeEqual`，零长度泄露）
  - Cookie 与 `Authorization: Bearer` 双通道防爆破（5 次失败锁定 15 分钟 + IPv6 `/64` 展开规范化归并）
  - 7 天 `HMAC-SHA256` Cookie + KV `sessionEpoch` 全局会话吊销（「下线全部设备」一键失效旧 Cookie）
  - CSRF 同源校验、64 KB 请求体限制、`probeUrl` 防 SSRF 过滤、192-bit 高熵订阅 Token 与全套安全响应头（`HSTS`、`CSP`、`COOP`、`CORP`、`DENY`、`nosniff`、`no-referrer`）
  - 结构化 JSON 日志（`logEvent`）+ `500` 错误统一脱敏返回 `{ error, reqId }` 与 `x-request-id`
- **无人值守运维**：Cron 每日自检与缺失自动补注册（受冷却窗口保护）+ 原生 Cloudflare `send_email` 安全告警与每 7 天自动邮件备份 + 入站邮件指令（`status` / `rotate` / `backup`）+ `/api/diag` 深度体检。
- **前台小游戏 PacketPulse**：单模式 `街机闯关`（支持 `轻松图标` / `硬核 ×1.5` 双难度）、双栈 IPv4/IPv6 节点池实时同步、Web Audio 合成音效、`OVERDRIVE ×2`、`FLOOD WAVE`、粒子飘字、手机滑屏手势与 6 枚本地成就。

## 环境变量与绑定（仅 6 项）

| 名称 | 类型 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| **`KV`** | KV Namespace 绑定 | 是 | 存储凭证、订阅 Token、配置、审计、防爆破计数、`sessionEpoch` 与注册冷却状态 |
| **`ADMIN`** | Secret | 是 | 后台强密码（≥ 8 位，拦截常见弱口令） |
| **`ADMIN_PATH`** | Env Var | 否 | 自定义后台路径（默认 `/admin`）；设置后前台 `/` 源码不暴露任何快捷跳转线索 |
| **`EMAIL`** | Send Email 绑定 | 否 | 配合收发地址启用安全告警、7 天自动备份与入站指令 |
| **`ALERT_FROM`** | Env Var | 否 | 发件地址（例如 `zerowarp@yourdomain.com`） |
| **`ALERT_TO`** | Env Var | 否 | Cloudflare 账号内已验证的收件邮箱（同时也是入站指令唯一白名单发件人） |

> 注册端点与 IPv4/IPv6/SNI 地址池统一维护在 `_worker.js` 内置常量中，无需额外环境变量。

## 订阅可选 URL 参数（不传即使用后台默认配置）

| 参数 | 说明 |
| :--- | :--- |
| `&format=sr\|wg\|uri` | 导出格式：`sr`（Shadowrocket Base64，`wireguard://` + `masque://`）、`wg`（纯 WireGuard Base64，适配 v2rayN 等）、`uri`（明文 URI 列表）；不传默认 mihomo YAML |
| `&ads=0\|1` | 临时开关 `🛡️ 广告拦截` 策略组 |
| `&proto=awg,h2,h3` | 临时筛选启用协议 |
| `&awg=balanced\|strong\|off` | 临时切换 WG 混淆档位 |
| `&rules=cn\|minimal` | 临时切换完整分流 / 离线极简规则 |
| `&ipv6=0\|1` | 临时开关 IPv6 双栈（关闭时省略 IPv6 入口、`ipv6` 字段与 `::/0`） |
| `&tier=priority` | 仅下发优先端口（AWG `2408/4500`，MASQUE `443/8443/4443/4500`），剔除备用低成功率端口 |
| `&max=16` | 限制最多返回节点数 |
| `&probe=http://...` | 临时覆盖测速地址（拒绝内网与本域名） |
| `&refresh=1` | 跳过确定性批次与内存缓存，临时真随机刷新 |

## 快速部署

1. 在 Cloudflare 创建 **KV Namespace**，绑定变量名为 **`KV`**。
2. 设置 Secret **`ADMIN`**（≥ 8 位强密码），将 `compatibility_date` 设为 **`2024-09-01`** 或更新。
3. （可选）配置 `ADMIN_PATH`、Send Email Binding `EMAIL`、`ALERT_FROM`、`ALERT_TO`。
4. （可选）添加 Cron Trigger **`0 20 * * *`** 与 Email Routing 入站规则（如 `ops@yourdomain.com -> Send to this Worker`）。
5. （推荐）在域名 **Security → WAF → Rate limiting rules** 添加 1 条免费规则：
   - 表达式：`(http.host eq "你的域名" and starts_with(http.request.uri.path, "/api/"))`
   - 阈值：同一 IP `10 秒内超过 10 次` → **`Block`**
6. 访问 `/admin`（或你的 `ADMIN_PATH`）登录 → **一键注册全部** → **下载 JSON 备份** → 点击「一键导入 Clash / Mihomo」。

## 日常运维与故障排查

- **外部拨测**：定时请求 `/health`，建议告警条件为 HTTP 非 `200`、`wgReady`/`masqueReady` 均 `false`，或 `regCoolingDown: true` 持续过久。
- **凭证异常 / 冷却期**：访问后台「深度体检」查看 Web Crypto、KV 延迟、SEC1 格式与注册 API 连通性；冷却期内 `POST /api/register` 默认返回 `429` + `Retry-After`，确认上游恢复后可通过后台或带 `{ "force": true }` 的 API 强制重试。
- **会话泄露应急**：点击后台顶栏「下线全部设备」（或 `POST /api/logout` 传入 `{ "all": true }`）立即吊销所有旧 Cookie，必要时同步轮换 `ADMIN` Secret 与重置订阅 Token。
- **灾备恢复**：在后台「本地备份 / 手动导入凭证」粘贴导出的 `zerowarp-backup-*.json` 点击「导入覆盖」（兼容 v2–v5 备份）。
- **日志排障**：`500` 响应携带 `reqId` / `x-request-id`，可在 Cloudflare Workers 日志中按 `reqId` 检索完整 JSON 错误上下文。

## 仓库结构

```text
ZeroWARP/
├── _worker.js                  # 单文件核心（双栈订阅 + 统一内核 + 前后台 + 邮件 + 体检）
├── wrangler.toml               # Worker 部署配置模板
├── .gitignore                  # 防止误提交密码与备份文件
├── README.md                   # 项目说明与运维要点
└── .github/workflows/ci.yml    # 语法/安全断言 + 双栈 cn/minimal 真 mihomo -t + 每周巡检
```

## 安全提醒

- 切勿将 `ADMIN` 密码、`ADMIN_PATH`、`ALERT_TO` 邮箱或导出的 `zerowarp-backup-*.json` 提交到 GitHub 仓库。
- 自动邮件备份当前为明文 JSON 附件，请确保收件邮箱已开启强密码与二次验证，或仅在后台手动下载备份离线保管。
