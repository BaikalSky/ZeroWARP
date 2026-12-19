# ZeroWARP

单文件、零外部依赖、工业生产级 Cloudflare WARP (AmneziaWG / MASQUE) → **mihomo** 直连订阅引擎。

> **ZeroWARP v1.4.0** — 零外部依赖 · 零 DNS 泄漏 · 零链式冗余 · 零手动选择 · 零日常维护

## 核心特性

- **纯粹直连**：`客户端 (mihomo) → Cloudflare WARP → 目标服务器`（Worker 仅负责凭证注册与订阅下发，不中转代理流量）
- **全端口分层保底抽样**：完整保留 WireGuard 全部 4 个标准端口（`2408, 4500, 500, 1701`）与 MASQUE 全部 7 个端口（`443, 8443, 4443, 4500, 500, 1701, 8095`），优先保证主力网段、主力 IP 与 `443` 端口全覆盖
- **WG 混淆档位可配**：支持 `AmneziaWG 均衡` / `AmneziaWG 增强` / `纯 WireGuard（无混淆）` 一键切换
- **原生 SEC1 转换**：Web Crypto 导出 P-256 PKCS#8 私钥自动转为带 `secp256r1` OID 的完整 SEC1 DER 格式，开箱兼容 mihomo
- **跨协议自动优选**：内置 `⚡ 全部自动`（默认）、`⚡ AWG自动`、`⚡ MASQUE自动`、`🛟 故障转移`，配合 `max-failed-times: 3` 与 `timeout: 3500` 快速切换坏节点
- **零 DNS 泄漏分流**：`fake-ip` + `respect-rules: true` + 纯 IP DoH (`1.1.1.1` / `8.8.8.8`) + `nameserver-policy` + `GEOIP,CN,DIRECT,no-resolve`
- **批次 ETag / 304 缓存**：确定性 6 小时轮换窗口 + 一键「换一批 IP」
- **安全加固**：强制 ≥ 8 位非弱口令、5 次失败锁定 15 分钟、7 天 `HMAC-SHA256` Cookie、CSRF 同源校验、64 KB 请求体限制、全套安全响应头、192-bit 高熵订阅 Token
- **无人值守运维**：Cron 每日自检与缺失自动补注册 + 原生 Cloudflare `send_email` 安全告警与每 7 天自动邮件备份 + 入站邮件指令（`status` / `rotate` / `backup`）
- **深度体检与 CI**：`/api/diag` 一键检测 Web Crypto、KV 读写延迟、SEC1 密钥、注册接口状态与边缘机房 (`request.cf`)；GitHub Actions 自动执行 `node --check` + `mihomo -t`

## 快速部署

1. 在 Cloudflare 创建 **KV Namespace**，绑定变量名为 **`KV`**。
2. 设置 Secret **`ADMIN`**（≥ 8 位强密码），`compatibility_date` 设为 `2024-09-01` 或更新。
3. （可选）绑定 **Send Email (`EMAIL`)** 与环境变量 `ALERT_FROM`、`ALERT_TO`，添加 Cron Trigger `0 20 * * *`。
4. 访问 Worker 域名登录 → **一键注册全部** → **下载 JSON 备份** → 点击「一键导入 Clash / Mihomo」。

## 安全提醒

切勿将 `ADMIN` 密码、`ALERT_TO` 邮箱或导出的 `zerowarp-backup-*.json` 提交到 GitHub 仓库。
##
![ZeroWARP CI](https://github.com/BaikalSky/ZeroWARP/actions/workflows/ci.yml/badge.svg)