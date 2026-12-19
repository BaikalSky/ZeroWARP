/**
 * ZeroWARP v1.4.0 — Hardened Production Edition
 * (mihomo only · Direct · Stratified Full-Port Sampling · ETag · Diag · Cron + Native Email Ops)
 *
 * 必需绑定：
 *   - KV Namespace: KV
 *   - Secret / Env: ADMIN (后台管理强密码，强制 >= 8 位)
 * 可选绑定（安全告警、自动灾备邮件与入站指令）：
 *   - Send Email Binding: EMAIL
 *   - Env: ALERT_FROM (例如 zerowarp@680058.xyz)
 *   - Env: ALERT_TO   (Cloudflare 账号内已验证的收件邮箱)
 * 可选触发器：
 *   - Cron Trigger: "0 20 * * *"（每日自检 + 每 7 天自动邮件备份）
 *   - Email Routing Rule: ops@680058.xyz -> Send to this Worker
 *   - Compatibility Date: >= 2024-09-01
 */

const APP_NAME = 'ZeroWARP';
const APP_VERSION = '1.4.0';

const REG_ENDPOINTS = [
    { base: 'https://api.cloudflareclient.com', ver: 'v0a4471', clientVer: 'a-6.35-4471', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0a2158', clientVer: 'a-6.30-2158', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0a1922', clientVer: 'a-6.24-1922', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0i1909051800', clientVer: 'i-1.0-1909051800', ua: 'okhttp/3.12.1' },
];

const WG_CIDRS = [
    '162.159.192', '162.159.193', '162.159.195', '162.159.204',
    '188.114.96', '188.114.97', '188.114.98', '188.114.99',
];
// 保留全部 4 个 WG 官方标准端口，分层保底优先 2408 / 4500
const WG_PORTS_PRIORITY = [2408, 4500];
const WG_PORTS_SECONDARY = [500, 1701];
const WG_PORTS = [...WG_PORTS_PRIORITY, ...WG_PORTS_SECONDARY];

const MASQUE_IPS = ['162.159.198.1', '162.159.198.2', '162.159.199.1', '162.159.199.2'];
// 保留全部 7 个 MASQUE 官方端口，分层保底优先 443 / 8443 / 4443 / 4500
const MASQUE_PORTS_PRIORITY = [443, 8443, 4443, 4500];
const MASQUE_PORTS_SECONDARY = [500, 1701, 8095];
const MASQUE_PORTS = [...MASQUE_PORTS_PRIORITY, ...MASQUE_PORTS_SECONDARY];
const MASQUE_SNIS = ['consumer-masque.cloudflareclient.com'];

// 保持与 v1.0–v1.3 完全兼容的 KV Key 与 Cookie 名
const KV_KEYS = {
    WG: 'warp:wg:v2',
    MASQUE: 'warp:masque:v2',
    SUB_TOKEN: 'auth:subToken',
    SETTINGS: 'cfg:settings:v2',
    AUDIT: 'obs:lastSub:v1',
    LAST_BACKUP_MAIL: 'obs:lastBackupMail:v1',
    LAST_ALERT_MAIL: 'obs:lastCronAlert:v1',
    FAIL_PREFIX: 'auth:fail:',
};

const COOKIE_NAME = 'warp_sid';
const SESSION_TTL_SEC = 86400 * 7;           // 7 天会话有效期
const MAX_FAILS = 5;                         // 连续失败 5 次锁定
const LOCK_TTL_SEC = 900;                    // 锁定 15 分钟
const AUDIT_THROTTLE_MS = 3600 * 1000;       // 订阅审计节流：1 小时
const BACKUP_INTERVAL_MS = 7 * 86400 * 1000; // 自动邮件备份间隔：7 天
const CRON_ALERT_THROTTLE_MS = 86400 * 1000; // Cron 异常告警节流：24 小时
const ROTATE_BUCKET_MS = 6 * 3600 * 1000;    // 自动轮换窗口：6 小时
const FETCH_TIMEOUT_MS = 10000;
const MAX_JSON_BYTES = 65536;
const MIN_ADMIN_LEN = 8;
const DEFAULT_WG_PEER_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const DEFAULT_PROBE_URL = 'http://www.gstatic.com/generate_204';
const VALID_PROTOS = ['awg', 'h2', 'h3'];
const VALID_AWG_MODES = ['balanced', 'strong', 'off'];

const WEAK_PASSWORDS = new Set([
    '12345678', '123456789', '1234567890', 'password', 'password123',
    'admin123', 'admin1234', 'qwerty123', 'letmein123', 'changeme',
]);

const SEC_HEADERS = {
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
};

const PENDING = { wg: null, masque: null };

export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;

        if (!env.KV) {
            return textResp('Misconfigured: Missing KV binding named "KV".', 500);
        }
        const adminPwd = String(env.ADMIN || '');
        if (adminPwd.length < MIN_ADMIN_LEN || WEAK_PASSWORDS.has(adminPwd.toLowerCase())) {
            return textResp(`Misconfigured: ADMIN secret must be at least ${MIN_ADMIN_LEN} chars and not a common weak password.`, 500);
        }

        try {
            // 存活探针
            if (path === '/health') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                if (method === 'HEAD') return new Response(null, { status: 200, headers: { 'cache-control': 'no-store', ...SEC_HEADERS } });
                const [wg, mq] = await Promise.all([
                    env.KV.get(KV_KEYS.WG, 'json'),
                    env.KV.get(KV_KEYS.MASQUE, 'json'),
                ]);
                return jsonResp({
                    ok: true,
                    app: APP_NAME,
                    version: APP_VERSION,
                    wgReady: isValidWgCred(wg),
                    masqueReady: isValidMasqueCred(mq),
                    emailReady: isEmailConfigured(env),
                    ts: new Date().toISOString(),
                });
            }

            // mihomo 订阅端点
            if (path === '/sub') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                return await handleSub(request, env, url, ctx);
            }

            // 内联管理面板
            if (path === '/' || path === '/index.html') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                const headers = {
                    'content-type': 'text/html; charset=utf-8',
                    'cache-control': 'no-store',
                    'content-security-policy': "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
                    ...SEC_HEADERS,
                };
                if (method === 'HEAD') return new Response(null, { status: 200, headers });
                return new Response(ADMIN_HTML, { headers });
            }

            // 登录 / 登出
            if (path === '/api/login') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                return await handleLogin(request, env, ctx);
            }
            if (path === '/api/logout') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                return jsonResp({ ok: true }, 200, {
                    'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`,
                });
            }

            // 受保护管理 API
            if (path.startsWith('/api/')) {
                const auth = await verifySession(request, env);
                if (!auth.ok) return jsonResp({ error: 'Unauthorized' }, 401);

                if (method === 'POST' && auth.mode === 'cookie' && !checkSameOrigin(request, url)) {
                    return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                }

                if (path === '/api/status' && method === 'GET') {
                    return await handleStatus(env, url);
                }
                if (path === '/api/diag' && method === 'GET') {
                    return await handleDiag(request, env, url.hostname);
                }
                if (path === '/api/register' && method === 'POST') {
                    const body = await safeJson(request);
                    if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
                    const type = ['all', 'wg', 'masque'].includes(body?.type) ? body.type : 'all';
                    const resp = await handleRegister(env, type);
                    ctx.waitUntil(sendSecurityAlert(env, request, 'WARP 凭证重新注册', `已更新凭证类型：${type}`));
                    return resp;
                }
                if (path === '/api/settings' && method === 'GET') {
                    return jsonResp({ ok: true, settings: await getSettings(env, url.hostname) });
                }
                if (path === '/api/settings' && method === 'POST') {
                    const body = await safeJson(request);
                    if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
                    const current = await getSettings(env, url.hostname);
                    const settings = sanitizeSettings({ ...body, seedEpoch: current.seedEpoch }, url.hostname);
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(settings));
                    return jsonResp({ ok: true, settings });
                }
                if (path === '/api/seed/rotate' && method === 'POST') {
                    const current = await getSettings(env, url.hostname);
                    const next = { ...current, seedEpoch: current.seedEpoch + 1 };
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
                    return jsonResp({ ok: true, seedEpoch: next.seedEpoch, settings: next });
                }
                if (path === '/api/token/reset' && method === 'POST') {
                    const subToken = await resetSubToken(env);
                    ctx.waitUntil(sendSecurityAlert(env, request, '订阅 Token 已重置', '旧订阅链接已失效，所有客户端请更新为新链接。'));
                    return jsonResp({ ok: true, subToken });
                }
                if (path === '/api/keys/export' && method === 'GET') {
                    return jsonResp({ ok: true, backup: await buildBackupObject(env, url.hostname) });
                }
                if (path === '/api/keys/import' && method === 'POST') {
                    const out = await handleImport(request, env, url.hostname);
                    if (out.ok) {
                        ctx.waitUntil(sendSecurityAlert(env, request, '备份已导入覆盖 KV', '管理员刚刚通过面板导入并覆盖了部分配置。'));
                    }
                    return out;
                }
                if (path === '/api/email/test' && method === 'POST') {
                    if (!isEmailConfigured(env)) {
                        return jsonResp({ error: '未配置邮件：请绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO' }, 400);
                    }
                    const result = await sendMail(env, {
                        subject: `[${APP_NAME}] 测试邮件`,
                        text: `你好！这是一封来自 ${APP_NAME} v${APP_VERSION} (${url.origin}) 的测试邮件。\n时间：${new Date().toISOString()}\n\n邮件告警与自动备份通道已正常工作。`,
                    });
                    return jsonResp({ ok: true, messageId: result?.messageId || '' });
                }
                if (path === '/api/email/backup' && method === 'POST') {
                    if (!isEmailConfigured(env)) {
                        return jsonResp({ error: '未配置邮件：请绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO' }, 400);
                    }
                    const res = await sendBackupEmail(env, url.hostname, '手动触发备份');
                    return jsonResp({ ok: true, messageId: res?.messageId || '', sentAt: res.sentAt });
                }
                return jsonResp({ error: 'Not found' }, 404);
            }

            return textResp('Not Found', 404);
        } catch (err) {
            return jsonResp({ error: err?.message || 'Internal Server Error' }, 500);
        }
    },

    // Cron 触发器：每日自检 + 缺失自动补注册 + 每 7 天自动邮件备份
    async scheduled(_event, env, ctx) {
        if (!env.KV) return;
        ctx.waitUntil((async () => {
            const notes = [];
            let hadError = false;
            try {
                const [wg, mq] = await Promise.all([
                    env.KV.get(KV_KEYS.WG, 'json'),
                    env.KV.get(KV_KEYS.MASQUE, 'json'),
                ]);
                if (!isValidWgCred(wg)) {
                    try {
                        await env.KV.put(KV_KEYS.WG, JSON.stringify(await registerWireGuard()));
                        notes.push('WireGuard 凭证缺失，已自动补注册成功。');
                    } catch (e) {
                        hadError = true;
                        notes.push(`WireGuard 自动补注册失败：${e.message}`);
                    }
                }
                if (!isValidMasqueCred(mq)) {
                    try {
                        await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(await registerMasque()));
                        notes.push('MASQUE 凭证缺失，已自动补注册成功。');
                    } catch (e) {
                        hadError = true;
                        notes.push(`MASQUE 自动补注册失败：${e.message}`);
                    }
                }

                if (notes.length && isEmailConfigured(env)) {
                    const shouldSend = !hadError || (await canSendCronAlert(env));
                    if (shouldSend) {
                        await sendMail(env, {
                            subject: `[${APP_NAME}] ${hadError ? '自检异常告警' : '凭证自愈通知'}`,
                            text: `${APP_NAME} v${APP_VERSION} 定时自检报告\n时间：${new Date().toISOString()}\n\n${notes.join('\n')}`,
                        }).catch(() => { });
                        if (hadError) {
                            await env.KV.put(KV_KEYS.LAST_ALERT_MAIL, JSON.stringify({ ts: Date.now() }));
                        }
                    }
                }

                if (isEmailConfigured(env)) {
                    const last = await env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json');
                    const now = Date.now();
                    if (!last?.ts || now - last.ts >= BACKUP_INTERVAL_MS) {
                        await sendBackupEmail(env, '', '每周定时自动备份').catch(() => { });
                    }
                }
            } catch { }
        })());
    },

    // 入站邮件触发器（可选 Email Routing 规则：ops@680058.xyz -> Send to Worker）
    async email(message, env, ctx) {
        if (!env.KV || !isEmailConfigured(env)) return;

        const autoSubmitted = (message.headers.get('auto-submitted') || '').toLowerCase();
        const precedence = (message.headers.get('precedence') || '').toLowerCase();
        if ((autoSubmitted && autoSubmitted !== 'no') || ['bulk', 'list', 'junk'].includes(precedence)) {
            return;
        }

        const from = String(message.from || '').trim().toLowerCase();
        const allowedFrom = String(env.ALERT_TO || '').trim().toLowerCase();
        const selfFrom = String(env.ALERT_FROM || '').trim().toLowerCase();
        if (!from || from !== allowedFrom || from === selfFrom) {
            return;
        }

        const authResults = String(message.headers.get('authentication-results') || '').toLowerCase();
        const dmarcPass = /\bdmarc=pass\b/.test(authResults);
        const spfPass = /\bspf=pass\b/.test(authResults);
        const dkimPass = /\bdkim=pass\b/.test(authResults);
        if (!dmarcPass && !(spfPass && dkimPass)) {
            return;
        }

        const subject = String(message.headers.get('subject') || '').trim().toLowerCase();
        const cmd = subject.split(/\s+/)[0] || '';

        ctx.waitUntil((async () => {
            try {
                if (cmd === 'status') {
                    const [wg, mq, settings, audit] = await Promise.all([
                        env.KV.get(KV_KEYS.WG, 'json'),
                        env.KV.get(KV_KEYS.MASQUE, 'json'),
                        getSettings(env, ''),
                        env.KV.get(KV_KEYS.AUDIT, 'json'),
                    ]);
                    await sendMail(env, {
                        subject: `[${APP_NAME}] 状态回复`,
                        text: [
                            `${APP_NAME} v${APP_VERSION}`,
                            `时间：${new Date().toISOString()}`,
                            `WireGuard：${isValidWgCred(wg) ? '已就绪 (' + String(wg.deviceId || '').slice(0, 8) + ')' : '未注册'}`,
                            `MASQUE：${isValidMasqueCred(mq) ? '已就绪 (' + String(mq.deviceId || '').slice(0, 8) + ')' : '未注册'}`,
                            `当前批次：#${settings.seedEpoch} (${settings.autoRotate ? '每6h自动轮换' : '已锁定'})`,
                            `混淆档位：${settings.awgMode}`,
                            `启用协议：${settings.protos.join(', ')}`,
                            `最近拉取：${audit ? `${audit.time} | ${audit.ip} | ${audit.ua}` : '暂无'}`,
                        ].join('\n'),
                    });
                } else if (cmd === 'rotate') {
                    const current = await getSettings(env, '');
                    const next = { ...current, seedEpoch: current.seedEpoch + 1 };
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
                    await sendMail(env, {
                        subject: `[${APP_NAME}] 已切换新批次 #${next.seedEpoch}`,
                        text: `已通过邮件指令完成批次轮换。\n新批次：#${next.seedEpoch}\n客户端下次更新订阅即可获取全新 IP 池。`,
                    });
                } else if (cmd === 'backup') {
                    await sendBackupEmail(env, '', '邮件指令触发备份');
                }
            } catch { }
        })());
    },
};

/* ========================= 邮件与自动备份 ========================= */

function isEmailConfigured(env) {
    return Boolean(
        env.EMAIL &&
        typeof env.EMAIL.send === 'function' &&
        env.ALERT_FROM &&
        env.ALERT_TO
    );
}

function maskEmail(addr) {
    const s = String(addr || '');
    const idx = s.indexOf('@');
    if (idx <= 0) return '';
    const local = s.slice(0, idx);
    const domain = s.slice(idx);
    const head = local.length <= 2 ? local[0] : local.slice(0, 2);
    return `${head}***${domain}`;
}

/**
 * @param {any} env
 * @param {{ subject: string, text: string, attachments?: any[] }} opts
 */
async function sendMail(env, { subject, text, attachments = [] }) {
    const payload = {
        from: { email: String(env.ALERT_FROM).trim(), name: APP_NAME },
        to: String(env.ALERT_TO).trim(),
        subject,
        text,
        ...(Array.isArray(attachments) && attachments.length ? { attachments } : {}),
    };
    return await env.EMAIL.send(payload);
}

async function sendSecurityAlert(env, request, title, detail) {
    if (!isEmailConfigured(env)) return;
    try {
        const ip = request?.headers?.get('CF-Connecting-IP') || 'unknown';
        const ua = String(request?.headers?.get('User-Agent') || 'unknown').slice(0, 120);
        await sendMail(env, {
            subject: `[${APP_NAME} 安全告警] ${title}`,
            text: [
                `事件：${title}`,
                `详情：${detail}`,
                `时间：${new Date().toISOString()}`,
                `来源 IP：${ip}`,
                `User-Agent：${ua}`,
            ].join('\n'),
        });
    } catch { }
}

async function canSendCronAlert(env) {
    const prev = await env.KV.get(KV_KEYS.LAST_ALERT_MAIL, 'json');
    return !prev?.ts || Date.now() - prev.ts >= CRON_ALERT_THROTTLE_MS;
}

async function buildBackupObject(env, selfHost) {
    const [wg, masque, settings, subToken] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'),
        env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, selfHost),
        getOrCreateSubToken(env),
    ]);
    return {
        app: APP_NAME,
        version: 4,
        appVersion: APP_VERSION,
        exportedAt: new Date().toISOString(),
        wg,
        masque,
        settings,
        subToken,
    };
}

async function sendBackupEmail(env, selfHost, reason) {
    const backup = await buildBackupObject(env, selfHost);
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `zerowarp-backup-${dateStr}.json`;
    const jsonStr = JSON.stringify(backup, null, 2);
    const res = await sendMail(env, {
        subject: `[${APP_NAME}] 配置备份 (${dateStr})`,
        text: [
            `原因：${reason}`,
            `版本：${APP_NAME} v${APP_VERSION}`,
            `时间：${backup.exportedAt}`,
            `WireGuard：${isValidWgCred(backup.wg) ? '已包含' : '空'}`,
            `MASQUE：${isValidMasqueCred(backup.masque) ? '已包含' : '空'}`,
            '',
            '请妥善保管附件 JSON（内含私钥与订阅 Token），如遇 KV 丢失可在后台“导入覆盖”一键恢复。',
        ].join('\n'),
        attachments: [{
            content: bytesToB64(new TextEncoder().encode(jsonStr)),
            filename,
            type: 'application/json',
            disposition: 'attachment',
        }],
    });
    const sentAt = new Date().toISOString();
    await env.KV.put(KV_KEYS.LAST_BACKUP_MAIL, JSON.stringify({ ts: Date.now(), time: sentAt }));
    return { messageId: res?.messageId || '', sentAt };
}

/* ========================= 鉴权、CSRF 与防爆破 ========================= */

function checkSameOrigin(request, url) {
    const origin = request.headers.get('Origin');
    if (origin) return origin === url.origin;
    const referer = request.headers.get('Referer');
    if (referer) {
        try { return new URL(referer).origin === url.origin; } catch { return false; }
    }
    return false;
}

async function handleLogin(request, env, ctx) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const failKey = KV_KEYS.FAIL_PREFIX + ip;
    const fails = parseInt((await env.KV.get(failKey)) || '0', 10);
    if (fails >= MAX_FAILS) {
        return jsonResp({ error: '尝试次数过多，请 15 分钟后再试' }, 429);
    }

    const body = await safeJson(request);
    if (body === null) return jsonResp({ error: '请求体无效' }, 400);

    const pwd = String(body?.password || '');
    if (!timingSafeEqualStr(pwd, String(env.ADMIN))) {
        const nextFails = fails + 1;
        await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
        if (nextFails >= MAX_FAILS) {
            ctx.waitUntil(sendSecurityAlert(env, request, '后台触发防爆破锁定', `该 IP 已连续输错密码 ${nextFails} 次，已锁定 15 分钟。`));
        }
        return jsonResp({ error: `密码错误（剩余尝试次数：${Math.max(0, MAX_FAILS - nextFails)}）` }, 401);
    }

    if (fails > 0) await env.KV.delete(failKey);
    const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
    const sig = await hmacSign(`${exp}`, env.ADMIN);

    return jsonResp({ ok: true }, 200, {
        'set-cookie': `${COOKIE_NAME}=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}`,
    });
}

async function verifySession(request, env) {
    const authHeader = request.headers.get('Authorization') || '';
    if (authHeader.startsWith('Bearer ') && timingSafeEqualStr(authHeader.slice(7), String(env.ADMIN))) {
        return { ok: true, mode: 'bearer' };
    }
    const cookieHeader = request.headers.get('Cookie') || '';
    const m = cookieHeader.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
    if (!m) return { ok: false };
    const parts = m[1].split('.');
    if (parts.length !== 2) return { ok: false };
    const [expStr, sig] = parts;
    const exp = parseInt(expStr, 10);
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return { ok: false };
    const expected = await hmacSign(expStr, env.ADMIN);
    return timingSafeEqualStr(sig, expected) ? { ok: true, mode: 'cookie' } : { ok: false };
}

async function hmacSign(message, secret) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
        'raw',
        enc.encode(String(secret)),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message))));
}

function timingSafeEqualStr(a, b) {
    const enc = new TextEncoder();
    const ab = enc.encode(a);
    const bb = enc.encode(b);
    if (ab.length !== bb.length) return false;
    let diff = 0;
    for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
    return diff === 0;
}

/* ========================= 状态、深度体检与设置 ========================= */

async function handleStatus(env, url) {
    const [wg, masque, settings, subToken, audit, lastBackup] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'),
        env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, url.hostname),
        getOrCreateSubToken(env),
        env.KV.get(KV_KEYS.AUDIT, 'json'),
        env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json'),
    ]);
    const baseSub = `${url.origin}/sub?token=${subToken}`;
    const bucket = Math.floor(Date.now() / ROTATE_BUCKET_MS);
    return jsonResp({
        ok: true,
        app: APP_NAME,
        version: APP_VERSION,
        wg: isValidWgCred(wg)
            ? { deviceId: String(wg.deviceId || '').slice(0, 8), ipv4: wg.ipv4, ipv6: wg.ipv6, updatedAt: wg.updatedAt }
            : null,
        masque: isValidMasqueCred(masque)
            ? { deviceId: String(masque.deviceId || '').slice(0, 8), ipv4: masque.ipv4, ipv6: masque.ipv6, updatedAt: masque.updatedAt }
            : null,
        settings,
        seedBucket: settings.autoRotate ? bucket : null,
        audit: audit || null,
        email: {
            configured: isEmailConfigured(env),
            from: env.ALERT_FROM ? maskEmail(env.ALERT_FROM) : '',
            to: env.ALERT_TO ? maskEmail(env.ALERT_TO) : '',
            lastBackupAt: lastBackup?.time || null,
        },
        subToken,
        urls: {
            default: baseSub,
            minimal: `${baseSub}&rules=minimal`,
        },
    });
}

function inspectMasqueKeyFormat(keyB64) {
    const clean = normalizePemKey(keyB64);
    try {
        const raw = b64ToBytes(clean);
        const outer = derReadTlv(raw, 0);
        if (outer.tag !== 0x30) return { ok: false, format: '非 DER SEQUENCE' };
        const f1 = derReadTlv(raw, outer.start);
        const f2 = derReadTlv(raw, f1.end);
        if (f2.tag === 0x04) {
            let hasCurve = false;
            let pos = f2.end;
            while (pos < outer.end) {
                const ft = derReadTlv(raw, pos);
                if (ft.tag === 0xa0) hasCurve = true;
                pos = ft.end;
            }
            return hasCurve
                ? { ok: true, format: 'SEC1 + P-256 OID (最佳)' }
                : { ok: true, format: 'SEC1 (缺 OID，渲染时自动补齐)' };
        }
        if (f2.tag === 0x30) return { ok: true, format: 'PKCS#8 (渲染时自动转 SEC1)' };
        return { ok: false, format: '未知密钥结构' };
    } catch {
        return { ok: false, format: 'Base64 解码失败' };
    }
}

/**
 * @param {Request} request
 * @param {any} env
 * @param {string} selfHost
 */
async function handleDiag(request, env, selfHost) {
    const cf = /** @type {any} */ (request).cf || {};
    const checks = [];

    // 1. Web Crypto 能力校验
    try {
        const t0 = Date.now();
        await Promise.all([generateX25519Pair(), generateP256Pair()]);
        checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: true, detail: `支持正常 (${Date.now() - t0} ms)` });
    } catch (e) {
        checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: false, detail: e.message });
    }

    // 2. KV 读写权限与延迟（60s 自动过期，不产生额外 delete）
    try {
        const pingKey = 'obs:diag:ping';
        const val = String(Date.now());
        const t0 = Date.now();
        await env.KV.put(pingKey, val, { expirationTtl: 60 });
        const got = await env.KV.get(pingKey);
        const ms = Date.now() - t0;
        checks.push({
            name: 'KV 读写与延迟',
            ok: got === val,
            detail: got === val ? `读写一致 (${ms} ms)` : '读取值不一致',
        });
    } catch (e) {
        checks.push({ name: 'KV 读写与延迟', ok: false, detail: e.message });
    }

    // 3. WireGuard 凭证完整性
    const wg = await env.KV.get(KV_KEYS.WG, 'json');
    if (isValidWgCred(wg)) {
        const privLen = b64ToBytes(wg.privateKey).length;
        const pubLen = b64ToBytes(wg.peerPublicKey).length;
        const resOk = Array.isArray(wg.reserved) && wg.reserved.length === 3;
        checks.push({
            name: 'WireGuard 凭证完整性',
            ok: privLen === 32 && pubLen === 32 && resOk,
            detail: `priv=${privLen}B, peerPub=${pubLen}B, reserved=${resOk ? '[' + wg.reserved.join(',') + ']' : '异常'}`,
        });
    } else {
        checks.push({ name: 'WireGuard 凭证完整性', ok: false, detail: '未注册或字段缺失' });
    }

    // 4. MASQUE 私钥格式校验
    const mq = await env.KV.get(KV_KEYS.MASQUE, 'json');
    if (isValidMasqueCred(mq)) {
        const fmt = inspectMasqueKeyFormat(mq.privateKey);
        checks.push({ name: 'MASQUE 私钥格式', ok: fmt.ok, detail: fmt.format });
    } else {
        checks.push({ name: 'MASQUE 私钥格式', ok: false, detail: '未注册或字段缺失' });
    }

    // 5. 官方注册接口连通性（无害 GET 探测，不耗注册配额）
    try {
        const ep = REG_ENDPOINTS[0];
        const t0 = Date.now();
        const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, {
            method: 'GET',
            headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer },
        }, 5000);
        const ms = Date.now() - t0;
        const rateLimited = res.status === 429;
        checks.push({
            name: 'CF 注册接口连通性',
            ok: !rateLimited && res.status < 500,
            detail: rateLimited
                ? `触发限流 HTTP 429 (${ms} ms)`
                : `可达 · HTTP ${res.status} (${ms} ms)${res.status === 401 || res.status === 405 ? '，正常' : ''}`,
        });
    } catch (e) {
        checks.push({ name: 'CF 注册接口连通性', ok: false, detail: e.message });
    }

    // 6. 当前默认配置与邮件通道状态
    const settings = await getSettings(env, selfHost);
    checks.push({
        name: '抽样与混淆策略',
        ok: true,
        detail: `WG=${settings.wgCount} (${settings.awgMode}), MASQUE=${settings.masqueCount}×2, 全端口分层保底`,
    });

    const mailOk = isEmailConfigured(env);
    checks.push({
        name: '邮件告警与自动备份',
        ok: mailOk,
        detail: mailOk ? 'EMAIL 绑定与收发地址已就绪' : '未配置（可选功能）',
    });

    return jsonResp({
        ok: true,
        allOk: checks.slice(0, 5).every((c) => c.ok),
        edge: {
            colo: cf.colo || '-',
            country: cf.country || '-',
            asn: cf.asn || '-',
            asOrganization: cf.asOrganization || '-',
            tlsVersion: cf.tlsVersion || '-',
            httpProtocol: cf.httpProtocol || '-',
        },
        checks,
        ts: new Date().toISOString(),
    });
}

async function handleImport(request, env, selfHost) {
    const body = await safeJson(request);
    if (body === null) return jsonResp({ error: '无效或过大的 JSON' }, 400);
    const data = body?.backup || body;
    if (!data || typeof data !== 'object') {
        return jsonResp({ error: '无效的 JSON 对象' }, 400);
    }
    const imported = [];
    if (data.wg !== undefined && data.wg !== null) {
        if (!isValidWgCred(data.wg)) return jsonResp({ error: 'WireGuard 凭证格式校验失败' }, 400);
        await env.KV.put(KV_KEYS.WG, JSON.stringify(data.wg));
        imported.push('wg');
    }
    if (data.masque !== undefined && data.masque !== null) {
        const cleanMq = {
            ...data.masque,
            privateKey: ensureSec1P256(data.masque.privateKey),
            peerPublicKey: normalizePemKey(data.masque.peerPublicKey),
        };
        if (!isValidMasqueCred(cleanMq)) return jsonResp({ error: 'MASQUE 凭证格式校验失败' }, 400);
        await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(cleanMq));
        imported.push('masque');
    }
    if (data.settings && typeof data.settings === 'object') {
        await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(sanitizeSettings(data.settings, selfHost)));
        imported.push('settings');
    }
    if (typeof data.subToken === 'string' && /^[a-f0-9]{16,64}$/i.test(data.subToken)) {
        await env.KV.put(KV_KEYS.SUB_TOKEN, data.subToken);
        imported.push('subToken');
    }
    if (!imported.length) return jsonResp({ error: '未检测到可导入的有效字段' }, 400);
    return jsonResp({ ok: true, imported });
}

function sanitizeSettings(body, selfHost) {
    let protos = Array.isArray(body?.protos)
        ? body.protos.map((s) => String(s).toLowerCase()).filter((s) => VALID_PROTOS.includes(s))
        : [...VALID_PROTOS];
    protos = [...new Set(protos)];
    if (!protos.length) protos = [...VALID_PROTOS];

    const awgModeRaw = String(body?.awgMode || 'balanced').toLowerCase();
    const awgMode = VALID_AWG_MODES.includes(awgModeRaw) ? awgModeRaw : 'balanced';

    return {
        wgCount: clampInt(body?.wgCount, 1, 32, 16),
        masqueCount: clampInt(body?.masqueCount, 1, 28, 8),
        protos,
        awgMode,
        rulesMode: body?.rulesMode === 'minimal' ? 'minimal' : 'cn',
        enableIpv6: body?.enableIpv6 !== false && body?.enableIpv6 !== '0',
        probeUrl: sanitizeProbeUrl(String(body?.probeUrl || '').trim(), selfHost || ''),
        autoRotate: body?.autoRotate !== false && body?.autoRotate !== '0',
        seedEpoch: clampInt(body?.seedEpoch, 1, 999999999, 1),
    };
}

function normalizePemKey(k) {
    return String(k || '')
        .replace(/-----BEGIN [A-Z ]+-----/g, '')
        .replace(/-----END [A-Z ]+-----/g, '')
        .replace(/\s+/g, '');
}

function isValidWgCred(c) {
    return Boolean(
        c &&
        isValidB64(c.privateKey) &&
        isValidB64(c.peerPublicKey) &&
        typeof c.ipv4 === 'string' && c.ipv4.includes('.')
    );
}

function isValidMasqueCred(c) {
    return Boolean(
        c &&
        typeof c.privateKey === 'string' && normalizePemKey(c.privateKey).length > 32 &&
        typeof c.peerPublicKey === 'string' && normalizePemKey(c.peerPublicKey).length > 32 &&
        typeof c.ipv4 === 'string' && c.ipv4.includes('.')
    );
}

function isValidB64(s) {
    if (typeof s !== 'string' || s.length < 16) return false;
    try { atob(s); return true; } catch { return false; }
}

async function getOrCreateSubToken(env) {
    let t = await env.KV.get(KV_KEYS.SUB_TOKEN);
    if (!t) t = await resetSubToken(env);
    return t;
}

async function resetSubToken(env) {
    const rnd = new Uint8Array(24);
    crypto.getRandomValues(rnd);
    const t = bytesToHex(rnd);
    await env.KV.put(KV_KEYS.SUB_TOKEN, t);
    return t;
}

async function getSettings(env, selfHost) {
    const raw = await env.KV.get(KV_KEYS.SETTINGS, 'json');
    return sanitizeSettings(raw || {}, selfHost);
}

/* ========================= ASN.1 DER：PKCS#8 → SEC1 (P-256) ========================= */

function derReadLen(b, pos) {
    let l = b[pos++];
    if (l < 0x80) return [l, pos];
    const n = l & 0x7f;
    let val = 0;
    for (let i = 0; i < n; i++) val = (val << 8) | b[pos++];
    return [val, pos];
}

function derReadTlv(b, pos) {
    const tag = b[pos];
    const [len, start] = derReadLen(b, pos + 1);
    return { tag, start, end: start + len };
}

function derEncodeLen(n) {
    if (n < 0x80) return [n];
    const bytes = [];
    for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
    return [0x80 | bytes.length, ...bytes];
}

function derWrap(tag, content) {
    const lenBytes = derEncodeLen(content.length);
    const out = new Uint8Array(1 + lenBytes.length + content.length);
    out[0] = tag;
    out.set(lenBytes, 1);
    out.set(content, 1 + lenBytes.length);
    return out;
}

function ensureSec1P256(keyB64) {
    const clean = normalizePemKey(keyB64);
    try {
        const raw = b64ToBytes(clean);
        const outer = derReadTlv(raw, 0);
        if (outer.tag !== 0x30) return clean;
        const f1 = derReadTlv(raw, outer.start);
        const f2 = derReadTlv(raw, f1.end);

        let sec1 = f2.tag === 0x04 ? raw : null;
        if (!sec1) {
            if (f2.tag !== 0x30) return clean;
            const f3 = derReadTlv(raw, f2.end);
            if (f3.tag !== 0x04) return clean;
            sec1 = raw.slice(f3.start, f3.end);
        }

        const inner = derReadTlv(sec1, 0);
        if (inner.tag !== 0x30) return clean;
        const iv = derReadTlv(sec1, inner.start);
        const ik = derReadTlv(sec1, iv.end);
        if (iv.tag !== 0x02 || ik.tag !== 0x04) return clean;

        let hasCurve = false;
        let pos = ik.end;
        while (pos < inner.end) {
            const ft = derReadTlv(sec1, pos);
            if (ft.tag === 0xa0) hasCurve = true;
            pos = ft.end;
        }
        if (hasCurve) return bytesToB64(sec1);

        const p256Oid = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        const params = derWrap(0xa0, p256Oid);
        const ver = new Uint8Array([0x02, 0x01, 0x01]);
        const keyTlv = derWrap(0x04, sec1.slice(ik.start, ik.end));
        const rest = sec1.slice(ik.end, inner.end);

        const body = new Uint8Array(ver.length + keyTlv.length + params.length + rest.length);
        let offset = 0;
        body.set(ver, offset); offset += ver.length;
        body.set(keyTlv, offset); offset += keyTlv.length;
        body.set(params, offset); offset += params.length;
        body.set(rest, offset);

        return bytesToB64(derWrap(0x30, body));
    } catch {
        return clean;
    }
}

/* ========================= WARP 自动注册 ========================= */

async function handleRegister(env, type) {
    const result = {};
    if (type === 'all' || type === 'wg') {
        if (!PENDING.wg) {
            PENDING.wg = registerWireGuard().finally(() => { PENDING.wg = null; });
        }
        const wg = await PENDING.wg;
        await env.KV.put(KV_KEYS.WG, JSON.stringify(wg));
        result.wg = { deviceId: wg.deviceId.slice(0, 8), ipv4: wg.ipv4, ipv6: wg.ipv6 };
    }
    if (type === 'all' || type === 'masque') {
        if (!PENDING.masque) {
            PENDING.masque = registerMasque().finally(() => { PENDING.masque = null; });
        }
        const mq = await PENDING.masque;
        await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(mq));
        result.masque = { deviceId: mq.deviceId.slice(0, 8), ipv4: mq.ipv4, ipv6: mq.ipv6 };
    }
    return jsonResp({ ok: true, result });
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
        return await fetch(url, { ...options, signal: ctrl.signal });
    } finally {
        clearTimeout(timer);
    }
}

async function generateX25519Pair() {
    try {
        const kp = /** @type {CryptoKeyPair} */ (
            await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])
        );
        const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
        const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('raw', kp.publicKey));
        return {
            privateKey: bytesToB64(new Uint8Array(privBuf).slice(-32)),
            publicKey: bytesToB64(new Uint8Array(pubBuf)),
        };
    } catch (e) {
        throw new Error(`当前 Worker 运行时不支持 X25519，请将 compatibility_date 调至 2024-09-01 以上 (${e.message})`);
    }
}

async function generateP256Pair() {
    const kp = /** @type {CryptoKeyPair} */ (
        await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    );
    const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('spki', kp.publicKey));
    return {
        privateKey: ensureSec1P256(bytesToB64(new Uint8Array(privBuf))),
        publicKey: bytesToB64(new Uint8Array(pubBuf)),
    };
}

async function cfRegPost(bodyObj) {
    const order = shuffle([...REG_ENDPOINTS]);
    let lastErr = '';
    for (const ep of order) {
        try {
            const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, {
                method: 'POST',
                headers: {
                    'User-Agent': ep.ua,
                    'CF-Client-Version': ep.clientVer,
                    'Content-Type': 'application/json; charset=UTF-8',
                },
                body: JSON.stringify(bodyObj),
            });
            if (!res.ok) {
                lastErr = `${ep.ver} HTTP ${res.status}`;
                continue;
            }
            const data = await res.json();
            const obj = data.result || data;
            if (obj?.id && obj?.token) return { obj, ep };
            lastErr = `${ep.ver} invalid response`;
        } catch (e) {
            lastErr = `${ep.ver} ${e.message}`;
        }
    }
    throw new Error(`WARP 注册失败（可能触发 CF 1015 限流，可稍后重试或手动导入凭证）：${lastErr}`);
}

async function registerWireGuard() {
    const keys = await generateX25519Pair();
    const serial = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
    const { obj } = await cfRegPost({
        key: keys.publicKey,
        key_type: 'curve25519',
        tunnel_type: 'wireguard',
        fcm_token: '',
        install_id: '',
        locale: 'en_US',
        model: 'PC',
        os_version: '',
        serial_number: serial,
        tos: new Date().toISOString(),
    });
    const peer = obj?.config?.peers?.[0] || {};
    const addrs = obj?.config?.interface?.addresses || {};
    const cred = {
        deviceId: obj.id,
        token: obj.token,
        privateKey: keys.privateKey,
        publicKey: keys.publicKey,
        peerPublicKey: peer.public_key || DEFAULT_WG_PEER_PUB,
        ipv4: addrs.v4 || '172.16.0.2',
        ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
        reserved: decodeReserved(obj?.config?.client_id || ''),
        updatedAt: new Date().toISOString(),
    };
    if (!isValidWgCred(cred)) throw new Error('注册返回的 WireGuard 凭证不完整');
    return cred;
}

async function registerMasque() {
    const dummyWg = await generateX25519Pair();
    const serial = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
    const { obj, ep } = await cfRegPost({
        key: dummyWg.publicKey,
        key_type: 'curve25519',
        tunnel_type: 'wireguard',
        fcm_token: '',
        install_id: '',
        locale: 'en_US',
        model: 'PC',
        os_version: '',
        serial_number: serial,
        tos: new Date().toISOString(),
    });

    const ec = await generateP256Pair();
    const patchRes = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg/${obj.id}`, {
        method: 'PATCH',
        headers: {
            'User-Agent': ep.ua,
            'CF-Client-Version': ep.clientVer,
            'Content-Type': 'application/json; charset=UTF-8',
            Authorization: `Bearer ${obj.token}`,
        },
        body: JSON.stringify({
            key: ec.publicKey,
            key_type: 'secp256r1',
            tunnel_type: 'masque',
        }),
    });
    if (!patchRes.ok) {
        throw new Error(`MASQUE 升级失败 HTTP ${patchRes.status}`);
    }
    const patchJson = await patchRes.json();
    const resObj = patchJson.result || patchJson;
    const peer = resObj?.config?.peers?.[0] || {};
    const addrs = resObj?.config?.interface?.addresses || {};
    const cred = {
        deviceId: obj.id,
        token: obj.token,
        privateKey: ec.privateKey,
        publicKey: normalizePemKey(ec.publicKey),
        peerPublicKey: normalizePemKey(peer.public_key || ''),
        ipv4: addrs.v4 || '172.16.0.2',
        ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
        updatedAt: new Date().toISOString(),
    };
    if (!isValidMasqueCred(cred)) throw new Error('注册返回的 MASQUE 凭证缺少 peerPublicKey');
    return cred;
}

function decodeReserved(clientId) {
    if (!clientId) return [0, 0, 0];
    try {
        const bytes = b64ToBytes(clientId);
        if (bytes.length >= 3) return [bytes[0], bytes[1], bytes[2]];
    } catch { }
    return [0, 0, 0];
}

/* ========================= 确定性 PRNG 与 ETag 支持 ========================= */

function fnv1a32(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
}

function mulberry32(seed) {
    let a = seed >>> 0;
    return function () {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function etagMatches(ifNoneMatch, etag) {
    if (!ifNoneMatch) return false;
    return ifNoneMatch.split(',').some((raw) => {
        const token = raw.trim().replace(/^W\//i, '');
        return token === '*' || token === etag;
    });
}

/* ========================= mihomo 订阅渲染（分层保底抽样） ========================= */

function sanitizeProbeUrl(raw, selfHost) {
    if (!raw) return DEFAULT_PROBE_URL;
    try {
        const u = new URL(raw);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return DEFAULT_PROBE_URL;
        const h = u.hostname.toLowerCase();
        if (
            h === 'localhost' ||
            (selfHost && h === selfHost.toLowerCase()) ||
            h.startsWith('127.') ||
            h.startsWith('10.') ||
            h.startsWith('192.168.') ||
            h.startsWith('169.254.') ||
            /^172\.(1[6-9]|2\d|3[01])\./.test(h)
        ) {
            return DEFAULT_PROBE_URL;
        }
        return u.toString();
    } catch {
        return DEFAULT_PROBE_URL;
    }
}

async function handleSub(request, env, url, ctx) {
    const token = url.searchParams.get('token') || '';
    if (!/^[a-f0-9]{16,64}$/i.test(token)) {
        return textResp('Not Found', 404);
    }
    const storedToken = await env.KV.get(KV_KEYS.SUB_TOKEN);
    if (!storedToken || !timingSafeEqualStr(token, storedToken)) {
        return textResp('Not Found', 404);
    }

    const [wg, masque, settings] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'),
        env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, url.hostname),
    ]);

    const wgReady = isValidWgCred(wg);
    const mqReady = isValidMasqueCred(masque);
    if (!wgReady && !mqReady) {
        return textResp('Service unavailable', 503);
    }

    const forceRefresh = url.searchParams.get('refresh') === '1';
    const protoParam = url.searchParams.get('proto');
    const allowedProtos = new Set(
        protoParam
            ? protoParam.toLowerCase().split(',').map((s) => s.trim()).filter((s) => VALID_PROTOS.includes(s))
            : settings.protos
    );
    const awgParam = (url.searchParams.get('awg') || '').toLowerCase();
    const awgMode = VALID_AWG_MODES.includes(awgParam) ? awgParam : settings.awgMode;
    const rulesParam = url.searchParams.get('rules');
    const rulesMode = rulesParam
        ? (rulesParam.toLowerCase() === 'minimal' ? 'minimal' : 'cn')
        : settings.rulesMode;
    const ipv6Param = url.searchParams.get('ipv6');
    const enableIpv6 = ipv6Param !== null ? ipv6Param !== '0' : settings.enableIpv6;
    const maxNodes = url.searchParams.has('max') ? clampInt(url.searchParams.get('max'), 1, 96, 32) : 999;
    const probeParam = url.searchParams.get('probe');
    const probeUrl = probeParam ? sanitizeProbeUrl(probeParam, url.hostname) : settings.probeUrl;

    const bucket = Math.floor(Date.now() / ROTATE_BUCKET_MS);
    const effectiveSeed = forceRefresh
        ? `${Date.now()}-${randInt(1, 999999)}`
        : (settings.autoRotate ? `e${settings.seedEpoch}:b${bucket}` : `e${settings.seedEpoch}:locked`);

    let etag = null;
    if (!forceRefresh) {
        const etagInput = [
            APP_VERSION,
            effectiveSeed,
            wgReady ? wg.updatedAt || wg.deviceId : '',
            mqReady ? masque.updatedAt || masque.deviceId : '',
            [...allowedProtos].sort().join(','),
            awgMode,
            rulesMode,
            enableIpv6 ? '1' : '0',
            maxNodes,
            probeUrl,
            settings.wgCount,
            settings.masqueCount,
        ].join('|');
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(etagInput));
        etag = `"zw-${bytesToHex(new Uint8Array(hashBuf).slice(0, 12))}"`;
    }

    const subHeaders = {
        'content-type': 'text/yaml; charset=utf-8',
        'cache-control': forceRefresh ? 'no-store' : 'private, no-cache, must-revalidate',
        'profile-title': APP_NAME,
        'profile-update-interval': '6',
        'content-disposition': `attachment; filename="${APP_NAME}.yaml"`,
        ...(etag ? { etag } : {}),
        ...SEC_HEADERS,
    };

    if (etag && etagMatches(request.headers.get('If-None-Match'), etag)) {
        return new Response(null, { status: 304, headers: subHeaders });
    }

    if (request.method === 'HEAD') {
        return new Response(null, { status: 200, headers: subHeaders });
    }

    ctx.waitUntil(recordAuditThrottled(env, request, url));

    const rng = forceRefresh ? null : mulberry32(fnv1a32(effectiveSeed));
    const wgNodes = wgReady && allowedProtos.has('awg')
        ? await buildWgNodes(wg, settings.wgCount, rng, awgMode)
        : [];
    const h2Nodes = mqReady && allowedProtos.has('h2')
        ? buildMasqueNodes(masque, 'h2', settings.masqueCount, rng)
        : [];
    const h3Nodes = mqReady && allowedProtos.has('h3')
        ? buildMasqueNodes(masque, 'h3', settings.masqueCount, rng)
        : [];

    const allWarp = [...wgNodes, ...h3Nodes, ...h2Nodes].slice(0, maxNodes);
    if (!allWarp.length) {
        return textResp('No nodes matched current query filters.', 400);
    }

    const yaml = renderMihomoYaml(allWarp, probeUrl, rulesMode, enableIpv6);
    return new Response(yaml, { headers: subHeaders });
}

async function recordAuditThrottled(env, request, url) {
    try {
        const prev = await env.KV.get(KV_KEYS.AUDIT, 'json');
        const now = Date.now();
        if (prev?.ts && now - prev.ts < AUDIT_THROTTLE_MS) return;
        const rawIp = request.headers.get('CF-Connecting-IP') || 'unknown';
        const ipMasked = rawIp.includes('.')
            ? rawIp.split('.').slice(0, 3).join('.') + '.*'
            : rawIp.split(':').slice(0, 3).join(':') + ':*';
        await env.KV.put(KV_KEYS.AUDIT, JSON.stringify({
            ts: now,
            time: new Date(now).toISOString(),
            ip: ipMasked,
            ua: String(request.headers.get('User-Agent') || '').slice(0, 80),
            query: url.search.replace(/token=[^&]+/, 'token=***'),
        }));
    } catch { }
}

/**
 * WG 分层保底抽样：保留全部 4 个端口
 * - Tier 1 (前 8 个)：8 个 /24 网段各占 1 席，均衡分配优先端口 (2408 / 4500)
 * - Tier 2 (第 9-16 个)：8 个 /24 网段各占 1 席，均衡分配次级端口 (500 / 1701)
 * - Tier 3 (17-32 个)：随机补齐其余未用 (cidr, port) 组合
 */
async function buildWgNodes(wg, targetCount, rng, awgMode) {
    const cidrs = shuffle([...WG_CIDRS], rng);
    const prioPorts = shuffle([...WG_PORTS_PRIORITY], rng);
    const secPorts = shuffle([...WG_PORTS_SECONDARY], rng);
    const selected = [];
    const usedCp = new Set();

    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const cidr = cidrs[i];
        const port = prioPorts[i % prioPorts.length];
        selected.push({ host: `${cidr}.${randInt(1, 254, rng)}`, port });
        usedCp.add(`${cidr}:${port}`);
    }

    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const cidr = cidrs[i];
        const port = secPorts[i % secPorts.length];
        selected.push({ host: `${cidr}.${randInt(1, 254, rng)}`, port });
        usedCp.add(`${cidr}:${port}`);
    }

    if (selected.length < targetCount) {
        const rest = [];
        for (const cidr of WG_CIDRS) {
            for (const port of WG_PORTS) {
                if (!usedCp.has(`${cidr}:${port}`)) rest.push({ cidr, port });
            }
        }
        shuffle(rest, rng);
        for (const item of rest) {
            if (selected.length >= targetCount) break;
            selected.push({ host: `${item.cidr}.${randInt(1, 254, rng)}`, port: item.port });
        }
    }

    const nodes = [];
    for (const ep of selected) {
        const awgOpt = await deriveAwgOption(wg.privateKey, `${ep.host}:${ep.port}`, awgMode);
        nodes.push({
            proto: 'awg',
            name: `AWG-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`,
            server: ep.host,
            port: ep.port,
            privateKey: wg.privateKey,
            peerPublicKey: wg.peerPublicKey,
            ipv4: wg.ipv4,
            ipv6: wg.ipv6,
            reserved: Array.isArray(wg.reserved) && wg.reserved.length === 3 ? wg.reserved : [0, 0, 0],
            awgOpt,
        });
    }
    return nodes;
}

/**
 * MASQUE 分层保底抽样：保留全部 7 个端口
 * - Tier 1 (前 4 个)：4 个 IP 各占 1 席，必含 443，覆盖全部优先端口 (443 / 8443 / 4443 / 4500)
 * - Tier 2 (第 5-7 个)：3 个次级端口 (500 / 1701 / 8095) 分散到不同 IP
 * - Tier 3 (第 8-28 个)：先补齐第 4 个 IP 均衡，再按优先→次级随机铺开其余组合
 */
function buildMasqueNodes(mq, network, targetCount, rng) {
    const ips = shuffle([...MASQUE_IPS], rng);
    const otherPrio = shuffle(MASQUE_PORTS_PRIORITY.slice(1), rng);
    const prioPorts = [MASQUE_PORTS_PRIORITY[0], ...otherPrio]; // 确保 443 必在第一层
    const secPorts = shuffle([...MASQUE_PORTS_SECONDARY], rng);

    const selected = [];
    const used = new Set();

    for (let i = 0; i < ips.length && selected.length < targetCount; i++) {
        const host = ips[i];
        const port = prioPorts[i % prioPorts.length];
        selected.push({ host, port });
        used.add(`${host}:${port}`);
    }

    for (let i = 0; i < secPorts.length && selected.length < targetCount; i++) {
        const host = ips[i % ips.length];
        const port = secPorts[i];
        selected.push({ host, port });
        used.add(`${host}:${port}`);
    }

    if (selected.length < targetCount) {
        // 优先给第 4 个 IP 补 1 个未用优先端口，使 masqueCount=8 时恰好 2/2/2/2 且 7 端口全覆盖
        const fourthIp = ips[3];
        const fourthCandidates = shuffle(
            MASQUE_PORTS_PRIORITY.filter((p) => !used.has(`${fourthIp}:${p}`)),
            rng
        );
        if (fourthCandidates.length) {
            const p = fourthCandidates[0];
            selected.push({ host: fourthIp, port: p });
            used.add(`${fourthIp}:${p}`);
        }
    }

    if (selected.length < targetCount) {
        const restPrio = [];
        const restSec = [];
        for (const host of MASQUE_IPS) {
            for (const port of MASQUE_PORTS_PRIORITY) {
                if (!used.has(`${host}:${port}`)) restPrio.push({ host, port });
            }
            for (const port of MASQUE_PORTS_SECONDARY) {
                if (!used.has(`${host}:${port}`)) restSec.push({ host, port });
            }
        }
        shuffle(restPrio, rng);
        shuffle(restSec, rng);
        for (const pair of [...restPrio, ...restSec]) {
            if (selected.length >= targetCount) break;
            selected.push(pair);
        }
    }

    const prefix = network === 'h2' ? 'MASQUE_H2' : 'MASQUE_H3';
    const mqPriv = ensureSec1P256(mq.privateKey);
    const mqPub = normalizePemKey(mq.peerPublicKey);
    return selected.map((ep) => ({
        proto: network,
        name: `${prefix}-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`,
        server: ep.host,
        port: ep.port,
        privateKey: mqPriv,
        peerPublicKey: mqPub,
        ipv4: mq.ipv4,
        ipv6: mq.ipv6,
        sni: MASQUE_SNIS[randInt(0, MASQUE_SNIS.length - 1, rng)],
        network,
    }));
}

async function deriveAwgOption(privateKey, endpoint, awgMode) {
    if (awgMode === 'off') return null;
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${privateKey}|${endpoint}|${awgMode}`));
    const b = new Uint8Array(buf);
    if (awgMode === 'strong') {
        const jc = 6 + (b[0] % 5);        // 6..10
        const jmin = 40 + (b[1] % 51);    // 40..90
        const jmax = jmin + 40 + (b[2] % 81);
        return { jc, jmin, jmax, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
    }
    const jc = 4 + (b[0] % 3);          // 4..6
    const jmin = 10 + (b[1] % 41);      // 10..50
    const jmax = jmin + 20 + (b[2] % 61);
    return { jc, jmin, jmax, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
}

function renderMihomoYaml(warpNodes, probeUrl, rulesMode, enableIpv6) {
    const usedNames = new Set();
    const uniqueName = (raw) => {
        const base = String(raw || 'node').trim() || 'node';
        if (!usedNames.has(base)) { usedNames.add(base); return base; }
        let i = 2;
        while (usedNames.has(`${base}-${i}`)) i++;
        const next = `${base}-${i}`;
        usedNames.add(next);
        return next;
    };
    for (const n of warpNodes) n.name = uniqueName(n.name);

    const awgNames = warpNodes.filter((n) => n.proto === 'awg').map((n) => n.name);
    const mqNames = warpNodes.filter((n) => n.proto === 'h2' || n.proto === 'h3').map((n) => n.name);
    const allNames = warpNodes.map((n) => n.name);

    const proxyLines = [];
    for (const n of warpNodes) {
        if (n.proto === 'awg') {
            proxyLines.push(
                `  - name: ${yq(n.name)}`,
                `    type: wireguard`,
                `    server: ${yq(n.server)}`,
                `    port: ${n.port}`,
                `    ip: ${yq(n.ipv4)}`,
                `    ipv6: ${yq(n.ipv6)}`,
                `    public-key: ${yq(n.peerPublicKey)}`,
                `    private-key: ${yq(n.privateKey)}`,
                `    reserved: [${n.reserved.join(', ')}]`,
                `    allowed-ips: ['0.0.0.0/0', '::/0']`,
                `    udp: true`,
                `    mtu: 1280`,
                `    remote-dns-resolve: true`,
                `    dns: [1.1.1.1, 8.8.8.8]`,
            );
            if (n.awgOpt) {
                proxyLines.push(
                    `    amnezia-wg-option:`,
                    `      jc: ${n.awgOpt.jc}`,
                    `      jmin: ${n.awgOpt.jmin}`,
                    `      jmax: ${n.awgOpt.jmax}`,
                    `      s1: 0`,
                    `      s2: 0`,
                    `      h1: 1`,
                    `      h2: 2`,
                    `      h3: 3`,
                    `      h4: 4`,
                );
            }
        } else {
            proxyLines.push(
                `  - name: ${yq(n.name)}`,
                `    type: masque`,
                `    server: ${yq(n.server)}`,
                `    port: ${n.port}`,
                `    private-key: ${yq(n.privateKey)}`,
                `    public-key: ${yq(n.peerPublicKey)}`,
                `    ip: ${yq(`${n.ipv4}/32`)}`,
                `    ipv6: ${yq(`${n.ipv6}/128`)}`,
                `    mtu: 1280`,
                `    udp: true`,
                `    sni: ${yq(n.sni)}`,
                `    network: ${n.network === 'h3' ? 'quic' : n.network}`,
                `    remote-dns-resolve: true`,
                `    dns: [1.1.1.1, 8.8.8.8]`,
            );
        }
    }

    const groups = [];
    const mainRefs = ['⚡ 全部自动'];
    if (awgNames.length) mainRefs.push('⚡ AWG自动');
    if (mqNames.length) mainRefs.push('⚡ MASQUE自动');
    mainRefs.push('🛟 故障转移');

    groups.push(
        `  - name: "🚀 节点选择"`,
        `    type: select`,
        `    proxies:`,
        ...[...mainRefs, ...allNames].map((x) => `      - ${yq(x)}`),
    );

    groups.push(
        `  - name: "⚡ 全部自动"`,
        `    type: url-test`,
        `    url: ${yq(probeUrl)}`,
        `    expected-status: 204`,
        `    interval: 300`,
        `    timeout: 3500`,
        `    max-failed-times: 3`,
        `    tolerance: 80`,
        `    lazy: true`,
        `    proxies:`,
        ...allNames.map((x) => `      - ${yq(x)}`),
    );

    if (awgNames.length) {
        groups.push(
            `  - name: "⚡ AWG自动"`,
            `    type: url-test`,
            `    url: ${yq(probeUrl)}`,
            `    expected-status: 204`,
            `    interval: 300`,
            `    timeout: 3500`,
            `    max-failed-times: 3`,
            `    tolerance: 80`,
            `    lazy: true`,
            `    proxies:`,
            ...awgNames.map((x) => `      - ${yq(x)}`),
        );
    }

    if (mqNames.length) {
        groups.push(
            `  - name: "⚡ MASQUE自动"`,
            `    type: url-test`,
            `    url: ${yq(probeUrl)}`,
            `    expected-status: 204`,
            `    interval: 300`,
            `    timeout: 3500`,
            `    max-failed-times: 3`,
            `    tolerance: 80`,
            `    lazy: true`,
            `    proxies:`,
            ...mqNames.map((x) => `      - ${yq(x)}`),
        );
    }

    groups.push(
        `  - name: "🛟 故障转移"`,
        `    type: fallback`,
        `    url: ${yq(probeUrl)}`,
        `    expected-status: 204`,
        `    interval: 180`,
        `    timeout: 3500`,
        `    max-failed-times: 3`,
        `    lazy: true`,
        `    proxies:`,
        ...allNames.map((x) => `      - ${yq(x)}`),
    );

    const lanRules = [
        `  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve`,
        `  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`,
        `  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve`,
        `  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve`,
        `  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve`,
        `  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve`,
        `  - IP-CIDR6,::1/128,DIRECT,no-resolve`,
        `  - IP-CIDR6,fc00::/7,DIRECT,no-resolve`,
        `  - IP-CIDR6,fe80::/10,DIRECT,no-resolve`,
    ];

    const useCnRules = rulesMode !== 'minimal';
    const rules = useCnRules
        ? [
            `  - GEOSITE,private,DIRECT`,
            ...lanRules,
            `  - GEOSITE,geolocation-!cn,🚀 节点选择`,
            `  - GEOSITE,cn,DIRECT`,
            `  - GEOIP,CN,DIRECT,no-resolve`,
            `  - MATCH,🚀 节点选择`,
        ]
        : [
            ...lanRules,
            `  - MATCH,🚀 节点选择`,
        ];

    const dnsPolicy = useCnRules
        ? [
            `  nameserver-policy:`,
            `    "geosite:private,cn":`,
            `      - https://223.5.5.5/dns-query`,
            `      - https://doh.pub/dns-query`,
        ]
        : [];

    return [
        `mixed-port: 7890`,
        `allow-lan: false`,
        `mode: rule`,
        `log-level: warning`,
        `ipv6: ${enableIpv6}`,
        `unified-delay: true`,
        `tcp-concurrent: true`,
        `keep-alive-idle: 600`,
        `keep-alive-interval: 30`,
        `find-process-mode: strict`,
        `profile:`,
        `  store-selected: true`,
        `  store-fake-ip: true`,
        `sniffer:`,
        `  enable: true`,
        `  parse-pure-ip: true`,
        `  override-destination: true`,
        `  sniff:`,
        `    HTTP:`,
        `      ports: [80, 8080-8880]`,
        `      override-destination: true`,
        `    TLS:`,
        `      ports: [443, 8443]`,
        `    QUIC:`,
        `      ports: [443, 8443]`,
        `  skip-domain:`,
        `    - "Mijia Cloud"`,
        `    - "+.push.apple.com"`,
        `dns:`,
        `  enable: true`,
        `  ipv6: ${enableIpv6}`,
        `  cache-algorithm: arc`,
        `  enhanced-mode: fake-ip`,
        `  fake-ip-range: 198.18.0.1/16`,
        `  fake-ip-filter:`,
        `    - "*.lan"`,
        `    - "+.local"`,
        `    - "localhost.ptlogin2.qq.com"`,
        `    - "+.msftconnecttest.com"`,
        `    - "+.msftncsi.com"`,
        `    - "time.*.com"`,
        `    - "ntp.*.com"`,
        `  respect-rules: true`,
        `  default-nameserver:`,
        `    - 223.5.5.5`,
        `    - 119.29.29.29`,
        `  proxy-server-nameserver:`,
        `    - https://223.5.5.5/dns-query`,
        `    - https://doh.pub/dns-query`,
        `  direct-nameserver:`,
        `    - https://223.5.5.5/dns-query`,
        `    - https://doh.pub/dns-query`,
        `  nameserver:`,
        `    - https://1.1.1.1/dns-query`,
        `    - https://8.8.8.8/dns-query`,
        ...dnsPolicy,
        `proxies:`,
        ...proxyLines,
        `proxy-groups:`,
        ...groups,
        `rules:`,
        ...rules,
        ``,
    ].join('\n');
}

/* ========================= 工具函数 ========================= */

function yq(s) {
    return JSON.stringify(String(s ?? ''));
}

function randInt(min, max, rng) {
    if (typeof rng === 'function') {
        const val = min + Math.floor(rng() * (max - min + 1));
        return val > max ? max : val;
    }
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return min + (arr[0] % (max - min + 1));
}

function shuffle(arr, rng) {
    for (let i = arr.length - 1; i > 0; i--) {
        const j = randInt(0, i, rng);
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

function clampInt(v, min, max, fallback) {
    const n = parseInt(v, 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
}

function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
}

function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

async function safeJson(req) {
    try {
        const cl = parseInt(req.headers.get('content-length') || '0', 10);
        if (cl > MAX_JSON_BYTES) return null;
        const text = await req.text();
        if (new TextEncoder().encode(text).byteLength > MAX_JSON_BYTES) return null;
        return JSON.parse(text);
    } catch {
        return null;
    }
}

function textResp(body, status = 200) {
    return new Response(body, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS },
    });
}

function jsonResp(obj, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(obj), {
        status,
        headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
            ...SEC_HEADERS,
            ...extraHeaders,
        },
    });
}

/* ========================= 内联管理面板（ZeroWARP v1.4.0） ========================= */

const ADMIN_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroWARP · 控制中心</title>
<style>
  :root{
    --bg:#070b14;--surface:#0f172a;--line:rgba(148,163,184,0.16);--line-strong:rgba(148,163,184,0.28);
    --text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;--accent:#38bdf8;--accent-2:#818cf8;
    --ok:#22c55e;--ok-bg:rgba(34,197,94,0.12);--err:#ef4444;--err-bg:rgba(239,68,68,0.12);
    --radius:14px;--shadow:0 18px 48px rgba(0,0,0,0.42);
  }
  *{box-sizing:border-box} html,body{height:100%}
  body{
    margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
    background:
      radial-gradient(900px 480px at 15% -10%, rgba(56,189,248,0.14), transparent 60%),
      radial-gradient(760px 420px at 88% 0%, rgba(129,140,248,0.12), transparent 55%),
      var(--bg);
    color:var(--text);line-height:1.5;padding:24px 16px 48px;-webkit-font-smoothing:antialiased;
  }
  .wrap{max-width:920px;margin:0 auto} .hide{display:none!important}
  .login-wrap{min-height:calc(100vh - 96px);display:flex;align-items:center;justify-content:center}
  .login-card{width:100%;max-width:400px;background:linear-gradient(180deg,rgba(22,32,54,0.92),rgba(15,23,42,0.96));border:1px solid var(--line-strong);border-radius:18px;padding:32px 28px;box-shadow:var(--shadow)}
  .brand-mark{width:44px;height:44px;border-radius:12px;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#061322;margin-bottom:14px;box-shadow:0 8px 24px rgba(56,189,248,0.28)}
  .brand-mark.sm{width:34px;height:34px;border-radius:10px;margin-bottom:0}
  .login-card h1{font-size:20px;margin:0 0 6px} .login-card p{margin:0 0 22px;color:var(--muted);font-size:13px}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px 20px}
  .topbar-left{display:flex;align-items:center;gap:12px}
  .topbar h1{font-size:18px;margin:0;font-weight:700;display:flex;align-items:center;gap:8px}
  .ver-tag{font-size:11px;font-weight:600;padding:2px 7px;border-radius:999px;background:rgba(56,189,248,0.14);color:var(--accent)}
  .sub-brand{font-size:12px;color:var(--muted)}
  .card{background:linear-gradient(180deg,rgba(22,32,54,0.72),rgba(15,23,42,0.88));border:1px solid var(--line);border-radius:var(--radius);padding:20px;margin-bottom:16px;box-shadow:0 8px 24px rgba(0,0,0,0.2)}
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;flex-wrap:wrap}
  .card-title{display:flex;align-items:center;gap:8px;font-size:14px;font-weight:600} .card-title svg{color:var(--accent)}
  .stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:14px}
  .stat{background:rgba(7,11,20,0.55);border:1px solid var(--line);border-radius:12px;padding:14px}
  .stat-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
  .stat-name{font-size:13px;font-weight:600}
  .badge{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:rgba(15,23,42,0.8)}
  .badge .dot{width:6px;height:6px;border-radius:50%;background:var(--dim)}
  .badge.ok{color:var(--ok);border-color:rgba(34,197,94,0.35);background:var(--ok-bg)} .badge.ok .dot{background:var(--ok);box-shadow:0 0 8px var(--ok)}
  .badge.err{color:var(--err);border-color:rgba(239,68,68,0.35);background:var(--err-bg)} .badge.err .dot{background:var(--err)}
  .stat-meta{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--muted);line-height:1.65;word-break:break-all;white-space:pre-line}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .input-group{display:flex;gap:8px;align-items:stretch;width:100%;margin-bottom:10px} .input-group input{flex:1;min-width:0}
  input[type=text],input[type=password],input[type=url],input[type=number],select,textarea{width:100%;background:rgba(7,11,20,0.75);border:1px solid var(--line-strong);color:var(--text);border-radius:10px;padding:9px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;transition:border-color .15s,box-shadow .15s}
  select{font-family:inherit;cursor:pointer}
  input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(56,189,248,0.16)}
  input[type=number]{width:88px;text-align:center} textarea{min-height:104px;resize:vertical;line-height:1.5}
  .field-label{font-size:12px;color:var(--muted);margin-bottom:6px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
  .field-label .tag{font-size:10px;padding:1px 6px;border-radius:6px;background:rgba(56,189,248,0.14);color:var(--accent);font-weight:600}
  button,.btn-link{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:linear-gradient(135deg,var(--accent),#0ea5e9);color:#051a2a;border:0;border-radius:10px;padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap;text-decoration:none;transition:transform .08s,opacity .15s,filter .15s}
  button:hover:not(:disabled),.btn-link:hover{filter:brightness(1.08)} button:active:not(:disabled),.btn-link:active{transform:translateY(1px)} button:disabled{opacity:0.55;cursor:not-allowed}
  button.sec,.btn-link.sec{background:rgba(51,65,85,0.72);color:var(--text);border:1px solid var(--line)} button.sec:hover:not(:disabled),.btn-link.sec:hover{background:rgba(71,85,105,0.78)}
  button.danger{background:var(--err-bg);color:#fca5a5;border:1px solid rgba(239,68,68,0.35)} button.danger:hover:not(:disabled){background:rgba(239,68,68,0.22)}
  button.copied{background:var(--ok-bg)!important;color:var(--ok)!important;border:1px solid rgba(34,197,94,0.4)!important}
  .audit-bar{margin-top:12px;padding:10px 12px;border-radius:10px;background:rgba(7,11,20,0.48);border:1px solid var(--line);font-size:12px;color:var(--muted);display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .opt-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
  .opt-box{background:rgba(7,11,20,0.48);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
  .opt-box.full{grid-column:1 / -1}
  .check-row{display:flex;gap:14px;flex-wrap:wrap;align-items:center;padding-top:4px}
  .check-item{display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer;user-select:none}
  .check-item input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent);cursor:pointer}
  .pool-grid{display:flex;gap:14px;flex-wrap:wrap;align-items:flex-end} .pool-item{display:flex;flex-direction:column;gap:5px}
  .pool-total{font-size:12px;color:var(--muted);padding:9px 12px;border-radius:10px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.22)} .pool-total strong{color:var(--accent)}
  .chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
  .chip{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--muted);background:rgba(7,11,20,0.6);border:1px solid var(--line);padding:3px 8px;border-radius:7px}
  .footer{text-align:center;font-size:12px;color:var(--dim);margin-top:20px}
  #toast{position:fixed;right:20px;bottom:20px;z-index:50;max-width:360px;padding:11px 15px;border-radius:11px;background:rgba(15,23,42,0.96);border:1px solid var(--line-strong);box-shadow:var(--shadow);font-size:13px;opacity:0;transform:translateY(8px);pointer-events:none;transition:opacity .2s,transform .2s}
  #toast.show{opacity:1;transform:translateY(0)} #toast.ok{border-color:rgba(34,197,94,0.5)} #toast.err{border-color:rgba(239,68,68,0.55);color:#fecaca}
  @media (max-width:680px){.stat-grid,.opt-grid{grid-template-columns:1fr}.input-group{flex-direction:column}.topbar{align-items:flex-start}body{padding:14px 12px 36px}.card{padding:16px}}
</style>
</head>
<body>
<div class="wrap">
  <div id="loginView" class="login-wrap">
    <div class="login-card">
      <div class="brand-mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V7l-9-5z"/><path d="m9 12 2 2 4-4"/></svg></div>
      <h1>ZeroWARP</h1>
      <p>mihomo 直连订阅控制中心 · 输入 ADMIN 强密码继续</p>
      <div style="margin-bottom:14px"><input id="pwd" type="password" autocomplete="current-password" placeholder="请输入 ADMIN 密码" onkeydown="if(event.key==='Enter')login()"></div>
      <button id="loginBtn" style="width:100%" onclick="login()">安全登录</button>
    </div>
  </div>

  <div id="appView" class="hide">
    <header class="topbar">
      <div class="topbar-left">
        <div class="brand-mark sm"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v6c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V7l-9-5z"/><path d="m9 12 2 2 4-4"/></svg></div>
        <div>
          <h1>ZeroWARP <span class="ver-tag">v1.4.0</span></h1>
          <div class="sub-brand">分层保底全端口 · 零 DNS 泄漏 · 深度体检 · Cron + 原生邮件运维</div>
        </div>
      </div>
      <button class="sec" onclick="logout()">退出登录</button>
    </header>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>凭证状态与注册</div>
        <div class="row">
          <button id="btnRegAll" onclick="reg('all')">一键注册全部</button>
          <button id="btnRegWg" class="sec" onclick="reg('wg')">仅注册 WG</button>
          <button id="btnRegMq" class="sec" onclick="reg('masque')">仅注册 MASQUE</button>
        </div>
      </div>
      <div class="stat-grid">
        <div class="stat"><div class="stat-top"><span class="stat-name">WireGuard / AmneziaWG</span><span id="wgBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="wgMeta" class="stat-meta">尚未初始化凭证</div></div>
        <div class="stat"><div class="stat-top"><span class="stat-name">MASQUE (H2 / QUIC)</span><span id="mqBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="mqMeta" class="stat-meta">尚未初始化凭证</div></div>
      </div>
      <div id="auditBar" class="audit-bar">最近订阅拉取：暂无记录</div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>mihomo 订阅链接 <span id="seedBadge" class="badge"><span class="dot"></span>批次 #1</span></div>
        <div class="row">
          <button id="btnRotateSeed" class="sec" onclick="rotateSeed()">换一批 IP</button>
          <button id="btnReset" class="danger" onclick="resetToken()">重置 Token</button>
        </div>
      </div>
      <div class="field-label">主订阅链接 <span class="tag">自动应用下方默认参数</span> · 支持 ETag / 304 与名称 ZeroWARP</div>
      <div class="input-group">
        <input id="subUrl" type="text" readonly aria-label="主订阅链接">
        <button id="copySub" onclick="copyUrl('subUrl','copySub')">复制链接</button>
      </div>
      <div class="row" style="margin-bottom:12px">
        <a id="openClash" class="btn-link" href="#">一键导入 Clash / Mihomo</a>
        <a id="openClashMeta" class="btn-link sec" href="#">唤起 Clash Meta (安卓)</a>
      </div>
      <div class="field-label">离线极简备用链接 · <code>&amp;rules=minimal</code></div>
      <div class="input-group" style="margin-bottom:4px">
        <input id="subMinimal" type="text" readonly aria-label="极简订阅链接">
        <button id="copyMin" class="sec" onclick="copyUrl('subMinimal','copyMin')">复制备用</button>
      </div>
      <div class="chips"><span class="chip">&amp;proto=awg,h3</span><span class="chip">&amp;awg=off|balanced|strong</span><span class="chip">&amp;ipv6=0</span><span class="chip">&amp;refresh=1</span></div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>订阅默认参数</div>
        <button id="btnSave" onclick="saveSettings()">保存默认配置</button>
      </div>
      <div class="opt-grid">
        <div class="opt-box">
          <div class="field-label">默认启用协议（至少保留 1 项）</div>
          <div class="check-row">
            <label class="check-item"><input id="protoAwg" type="checkbox" onchange="updateTotal()">AmneziaWG</label>
            <label class="check-item"><input id="protoH2" type="checkbox" onchange="updateTotal()">MASQUE H2</label>
            <label class="check-item"><input id="protoH3" type="checkbox" onchange="updateTotal()">MASQUE QUIC</label>
          </div>
        </div>
        <div class="opt-box">
          <div class="field-label" for="awgMode">WG 混淆档位（加密强度均相同）</div>
          <select id="awgMode">
            <option value="balanced">AmneziaWG 均衡（推荐：jc 4-6）</option>
            <option value="strong">AmneziaWG 增强（强干扰：jc 6-10）</option>
            <option value="off">纯 WireGuard（无混淆，兼容严格 NAT）</option>
          </select>
        </div>
        <div class="opt-box">
          <div class="field-label">默认分流规则</div>
          <select id="rulesMode">
            <option value="cn">完整分流（局域网/国内直连 + 零 DNS 泄漏）</option>
            <option value="minimal">极简规则（仅局域网直连，免 Geo 数据库）</option>
          </select>
        </div>
        <div class="opt-box">
          <div class="field-label">网络与批次策略</div>
          <div class="check-row">
            <label class="check-item"><input id="enableIpv6" type="checkbox">启用 IPv6 双栈</label>
            <label class="check-item"><input id="autoRotate" type="checkbox">每 6 小时自动换 IP</label>
          </div>
        </div>
        <div class="opt-box full">
          <div class="field-label" for="probeUrl">默认测速地址（勿填本 Worker 域名）</div>
          <input id="probeUrl" type="url" placeholder="http://www.gstatic.com/generate_204">
        </div>
      </div>
      <div class="pool-grid">
        <div class="pool-item"><label class="field-label" style="margin:0" for="wgCount">AWG 节点数 (1-32)</label><input id="wgCount" type="number" min="1" max="32" oninput="updateTotal()"></div>
        <div class="pool-item"><label class="field-label" style="margin:0" for="masqueCount">MASQUE H2/H3 各 (1-28)</label><input id="masqueCount" type="number" min="1" max="28" oninput="updateTotal()"></div>
        <div class="pool-total">预计总节点：<strong id="poolTotal">32</strong> 个（全端口分层保底抽样）</div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>深度体检与边缘信息 <span id="diagBadge" class="badge"><span class="dot"></span>未检测</span></div>
        <button id="btnDiag" class="sec" onclick="runDiag()">一键深度体检</button>
      </div>
      <div id="diagOut" class="stat-meta">点击“一键深度体检”检测 Web Crypto、KV 延迟、SEC1 密钥、注册 API 状态与当前 CF 机房</div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>邮件告警与自动灾备 <span id="mailBadge" class="badge"><span class="dot"></span>未配置</span></div>
        <div class="row">
          <button id="btnTestMail" class="sec" onclick="testMail()">发送测试邮件</button>
          <button id="btnMailBackup" class="sec" onclick="mailBackup()">立即发送备份邮件</button>
        </div>
      </div>
      <div id="mailMeta" class="stat-meta">绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO 后自动启用</div>
      <div class="chips"><span class="chip">入站指令主题：status</span><span class="chip">rotate</span><span class="chip">backup</span><span class="chip">Cron 每 7 天自动邮件备份</span></div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>本地备份 / 手动导入凭证</div>
        <div class="row">
          <button id="btnExport" class="sec" onclick="exportBackup()">读取到文本框</button>
          <button id="btnDownload" class="sec" onclick="downloadBackup()">下载 JSON 文件</button>
          <button id="btnImport" class="sec" onclick="importBackup()">导入覆盖</button>
        </div>
      </div>
      <textarea id="backupJson" placeholder="点击“读取到文本框”查看备份，或在此粘贴导出的 JSON 进行恢复（兼容 v2/v3/v4 备份）"></textarea>
    </section>

    <div class="footer">ZeroWARP v1.4.0 · 客户端 → Cloudflare WARP → 目标服务器 · 凭证仅存于私有 KV</div>
  </div>
</div>

<div id="toast" role="status" aria-live="polite"></div>

<script>
var $ = function(id){ return document.getElementById(id); };
var toastTimer = null;

function toast(msg, kind){
  var el = $('toast'); el.textContent = msg;
  el.className = 'show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function(){ el.className = ''; }, 3200);
}
function setBusy(btn, busy, label){
  if (!btn) return;
  if (busy) { btn.dataset.orig = btn.textContent; btn.textContent = label || '处理中...'; btn.disabled = true; }
  else { btn.textContent = btn.dataset.orig || btn.textContent; btn.disabled = false; }
}
function getSelectedProtos(){
  var list = [];
  if ($('protoAwg').checked) list.push('awg');
  if ($('protoH2').checked) list.push('h2');
  if ($('protoH3').checked) list.push('h3');
  return list;
}
function updateTotal(){
  var w = Math.max(1, Math.min(32, parseInt($('wgCount').value, 10) || 16));
  var m = Math.max(1, Math.min(28, parseInt($('masqueCount').value, 10) || 8));
  $('poolTotal').textContent = String(($('protoAwg').checked ? w : 0) + ($('protoH2').checked ? m : 0) + ($('protoH3').checked ? m : 0));
}
function fmtTime(iso){
  if (!iso) return '未知';
  try { return new Date(iso).toLocaleString(); } catch(e) { return iso; }
}
async function api(path, opts){
  var options = opts || {};
  options.headers = Object.assign({'content-type':'application/json'}, options.headers || {});
  var r = await fetch(path, options);
  var d = await r.json().catch(function(){ return {}; });
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}
function setBadge(el, ok, label){
  el.className = 'badge ' + (ok ? 'ok' : 'err');
  el.textContent = '';
  var dot = document.createElement('span'); dot.className = 'dot';
  el.appendChild(dot); el.appendChild(document.createTextNode(label));
}
function renderCred(badgeId, metaId, cred){
  var m = $(metaId);
  if (cred) {
    setBadge($(badgeId), true, '已就绪');
    m.textContent = 'ID: ' + cred.deviceId + '...  |  IPv4: ' + (cred.ipv4 || '-') + '\\n更新: ' + fmtTime(cred.updatedAt);
  } else {
    setBadge($(badgeId), false, '未注册');
    m.textContent = '请点击右上角按钮初始化凭证';
  }
}
function renderSeedBadge(settings){
  setBadge($('seedBadge'), true, '批次 #' + (settings.seedEpoch || 1) + (settings.autoRotate ? ' · 自动轮换' : ' · 已锁定'));
}
async function loadStatus(){
  try {
    var d = await api('/api/status');
    $('loginView').classList.add('hide'); $('appView').classList.remove('hide');
    renderCred('wgBadge', 'wgMeta', d.wg); renderCred('mqBadge', 'mqMeta', d.masque);
    var mainUrl = d.urls.default;
    $('subUrl').value = mainUrl; $('subMinimal').value = d.urls.minimal;
    $('openClash').href = 'clash://install-config?url=' + encodeURIComponent(mainUrl) + '&name=ZeroWARP';
    $('openClashMeta').href = 'clashmeta://install-config?url=' + encodeURIComponent(mainUrl) + '&name=ZeroWARP';
    var s = d.settings || {}; var ps = Array.isArray(s.protos) ? s.protos : ['awg','h2','h3'];
    $('protoAwg').checked = ps.indexOf('awg') !== -1;
    $('protoH2').checked = ps.indexOf('h2') !== -1;
    $('protoH3').checked = ps.indexOf('h3') !== -1;
    $('awgMode').value = (s.awgMode === 'strong' || s.awgMode === 'off') ? s.awgMode : 'balanced';
    $('rulesMode').value = s.rulesMode === 'minimal' ? 'minimal' : 'cn';
    $('enableIpv6').checked = s.enableIpv6 !== false;
    $('autoRotate').checked = s.autoRotate !== false;
    $('probeUrl').value = s.probeUrl || '';
    $('wgCount').value = s.wgCount || 16; $('masqueCount').value = s.masqueCount || 8;
    renderSeedBadge(s); updateTotal();

    var em = d.email || {};
    if (em.configured) {
      setBadge($('mailBadge'), true, '已启用');
      $('mailMeta').textContent = '发件: ' + em.from + '  →  收件: ' + em.to + '\\n上次自动/邮件备份: ' + (em.lastBackupAt ? fmtTime(em.lastBackupAt) : '尚未发送');
      $('btnTestMail').disabled = false; $('btnMailBackup').disabled = false;
    } else {
      setBadge($('mailBadge'), false, '未配置');
      $('mailMeta').textContent = '需在 Worker 中绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO';
      $('btnTestMail').disabled = true; $('btnMailBackup').disabled = true;
    }

    $('auditBar').textContent = d.audit
      ? ('最近订阅拉取：' + fmtTime(d.audit.time) + '  |  来源：' + d.audit.ip + '  |  UA：' + d.audit.ua)
      : '最近订阅拉取：暂无记录';
  } catch (e) {
    $('loginView').classList.remove('hide'); $('appView').classList.add('hide');
  }
}
async function login(){
  var btn = $('loginBtn'); setBusy(btn, true, '验证中...');
  try { await api('/api/login', { method: 'POST', body: JSON.stringify({ password: $('pwd').value }) }); $('pwd').value = ''; toast('登录成功', 'ok'); await loadStatus(); }
  catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function logout(){ try { await api('/api/logout', { method: 'POST' }); } catch(e) {} await loadStatus(); }
async function reg(type){
  var map = { all: 'btnRegAll', wg: 'btnRegWg', masque: 'btnRegMq' }; var btn = $(map[type]);
  ['btnRegAll','btnRegWg','btnRegMq'].forEach(function(id){ if(id !== map[type]) $(id).disabled = true; });
  setBusy(btn, true, '注册中...');
  try { await api('/api/register', { method: 'POST', body: JSON.stringify({ type: type }) }); toast('注册完成并已写入 KV', 'ok'); await loadStatus(); }
  catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); ['btnRegAll','btnRegWg','btnRegMq'].forEach(function(id){ $(id).disabled = false; }); }
}
async function rotateSeed(){
  var btn = $('btnRotateSeed'); setBusy(btn, true, '切换中...');
  try { var d = await api('/api/seed/rotate', { method: 'POST' }); renderSeedBadge(d.settings); toast('已切换至批次 #' + d.seedEpoch, 'ok'); }
  catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function saveSettings(){
  var protos = getSelectedProtos(); if (!protos.length) { toast('请至少勾选 1 个协议', 'err'); return; }
  var btn = $('btnSave'); setBusy(btn, true, '保存中...');
  try {
    var d = await api('/api/settings', {
      method: 'POST',
      body: JSON.stringify({
        protos: protos,
        awgMode: $('awgMode').value,
        rulesMode: $('rulesMode').value,
        enableIpv6: $('enableIpv6').checked,
        autoRotate: $('autoRotate').checked,
        probeUrl: $('probeUrl').value.trim(),
        wgCount: $('wgCount').value,
        masqueCount: $('masqueCount').value
      })
    });
    $('probeUrl').value = d.settings.probeUrl || ''; renderSeedBadge(d.settings); updateTotal(); toast('默认配置已保存，ETag 已更新', 'ok');
  } catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function runDiag(){
  var btn = $('btnDiag'); setBusy(btn, true, '体检中...');
  try {
    var d = await api('/api/diag');
    setBadge($('diagBadge'), d.allOk, d.allOk ? '全部健康' : '存在异常');
    var lines = ['边缘机房: ' + d.edge.colo + ' (' + d.edge.country + ')  |  ' + d.edge.asOrganization + '  |  ' + d.edge.httpProtocol + ' / ' + d.edge.tlsVersion, ''];
    d.checks.forEach(function(c){ lines.push((c.ok ? '[✓] ' : '[✗] ') + c.name + ' — ' + c.detail); });
    $('diagOut').textContent = lines.join('\\n');
    toast(d.allOk ? '核心项目全部健康' : '检测到异常项，请查看报告', d.allOk ? 'ok' : 'err');
  } catch (e) {
    setBadge($('diagBadge'), false, '检测失败');
    toast('体检失败：' + e.message, 'err');
  } finally { setBusy(btn, false); }
}
async function resetToken(){
  if (!confirm('重置后旧订阅链接将立即失效，确定吗？')) return;
  var btn = $('btnReset'); setBusy(btn, true, '重置中...');
  try { await api('/api/token/reset', { method: 'POST' }); toast('订阅 Token 已重置', 'ok'); await loadStatus(); }
  catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function testMail(){
  var btn = $('btnTestMail'); setBusy(btn, true, '发送中...');
  try { await api('/api/email/test', { method: 'POST' }); toast('测试邮件已发出，请查收收件箱', 'ok'); }
  catch (e) { toast('发送失败：' + e.message, 'err'); } finally { setBusy(btn, false); }
}
async function mailBackup(){
  var btn = $('btnMailBackup'); setBusy(btn, true, '打包发送中...');
  try { await api('/api/email/backup', { method: 'POST' }); toast('备份 JSON 邮件已发出', 'ok'); await loadStatus(); }
  catch (e) { toast('发送失败：' + e.message, 'err'); } finally { setBusy(btn, false); }
}
async function exportBackup(){
  var btn = $('btnExport'); setBusy(btn, true, '读取中...');
  try { var d = await api('/api/keys/export'); $('backupJson').value = JSON.stringify(d.backup, null, 2); toast('备份已载入文本框', 'ok'); }
  catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function downloadBackup(){
  var btn = $('btnDownload'); setBusy(btn, true, '打包中...');
  try {
    var d = await api('/api/keys/export'); var content = JSON.stringify(d.backup, null, 2); $('backupJson').value = content;
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([content], { type: 'application/json' }));
    a.download = 'zerowarp-backup-' + new Date().toISOString().slice(0,10) + '.json';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function(){ URL.revokeObjectURL(a.href); }, 1000);
    toast('备份文件已开始下载', 'ok');
  } catch (e) { toast(e.message, 'err'); } finally { setBusy(btn, false); }
}
async function importBackup(){
  var raw = $('backupJson').value.trim(); if (!raw) { toast('请先粘贴备份 JSON', 'err'); return; }
  var btn = $('btnImport'); setBusy(btn, true, '导入中...');
  try { var d = await api('/api/keys/import', { method: 'POST', body: JSON.stringify(JSON.parse(raw)) }); toast('导入成功：' + d.imported.join(', '), 'ok'); await loadStatus(); }
  catch (e) { toast('导入失败：' + e.message, 'err'); } finally { setBusy(btn, false); }
}
async function copyUrl(inputId, btnId){
  var val = $(inputId).value; var btn = $(btnId);
  try {
    await navigator.clipboard.writeText(val); var orig = btn.textContent;
    btn.textContent = '已复制 ✓'; btn.classList.add('copied'); toast('已复制到剪贴板', 'ok');
    setTimeout(function(){ btn.textContent = orig; btn.classList.remove('copied'); }, 1800);
  } catch (e) { $(inputId).select(); toast('请按 Ctrl/Cmd + C 手动复制', 'err'); }
}
loadStatus();
</script>
</body>
</html>`;