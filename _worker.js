/**
 * ZeroWARP v1.7.6 — Hardened Unified Core & Arcade Edition
 * (Public Arcade `/` · Hidden Admin `/admin` · Default AdBlock · Full-Port Stratified · Cron + Email Ops)
 *
 * 必需绑定：
 *   - KV Namespace: KV
 *   - Secret / Env: ADMIN (后台管理强密码，强制 >= 8 位)
 * 可选绑定 / 环境变量：
 *   - Env: ADMIN_PATH (自定义后台路径，默认 /admin；设置后前台源码不暴露任何快捷线索)
 *   - Send Email Binding: EMAIL
 *   - Env: ALERT_FROM (例如 zerowarp@yourdomain.com)
 *   - Env: ALERT_TO   (Cloudflare 账号内已验证的收件邮箱)
 * 可选触发器 / 建议：
 *   - Cron Trigger: "0 20 * * *"（每日自检 + 每 7 天自动邮件备份）
 *   - Email Routing Rule: ops@yourdomain.com -> Send to this Worker
 *   - Compatibility Date: >= 2024-09-01
 *   - Cloudflare WAF Rate Limiting: 对 /api/* 设置 10s 内超过 10 次拦截
 */

const APP_NAME = 'ZeroWARP';
const APP_VERSION = '1.7.6';
const DEFAULT_ADMIN_PATH = '/admin';

const REG_ENDPOINTS = [
    { base: 'https://api.cloudflareclient.com', ver: 'v0a4471', clientVer: 'a-6.35-4471', ua: 'WARP for Android' },
    { base: 'https://api.devices.cloudflare.com', ver: 'v0a2158', clientVer: 'a-6.30-2158', ua: 'WARP for Android' },
    { base: 'https://zero-trust-client.cloudflareclient.com', ver: 'v0a1922', clientVer: 'a-6.24-1922', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0i1909051800', clientVer: 'i-1.0-1909051800', ua: 'okhttp/3.12.1' },
];

const WG_CIDRS = [
    '162.159.192', '162.159.193', '162.159.195', '162.159.197', '162.159.204',
    '188.114.96', '188.114.97', '188.114.98', '188.114.99',
];
const WG_V6_PREFIXES = ['2606:4700:100', '2606:4700:d0', '2606:4700:d1'];
const WG_PORTS_PRIORITY = [2408, 4500];
const WG_PORTS_SECONDARY = [500, 1701];

const MASQUE_IPS = ['162.159.198.1', '162.159.198.2', '162.159.199.1', '162.159.199.2'];
const MASQUE_H2_CIDRS = ['162.159.198', '162.159.199'];
const MASQUE_V6_IPS = ['2606:4700:103::1', '2606:4700:103::2', '2606:4700:104::1', '2606:4700:104::2'];
const MASQUE_PORTS_PRIORITY = [443, 8443, 4443, 4500];
const MASQUE_PORTS_SECONDARY = [500, 1701, 8095];
// 实测 TCP TLS + ALPN h2 仅 443 / 8443 可协商成功；其余端口为 UDP/QUIC 或不可达
const MASQUE_H2_PORTS_PRIORITY = [443, 8443];
const MASQUE_URI = 'https://cloudflareaccess.com';
const MASQUE_SNIS = ['consumer-masque.cloudflareclient.com'];
// 实测 162.159.198.2:443 使用 consumer-masque.cloudflareclient.com 无法协商 ALPN h2；
// H2 改用实测支持 TLSv1.3 + ALPN: h2 的 Cloudflare 自有域名池（不依赖第三方站点域名）
const MASQUE_H2_SNIS = [
    'cloudflareaccess.com', 'www.cloudflare.com', 'cloudflare.com',
    'one.one.one.one', 'radar.cloudflare.com', 'developers.cloudflare.com',
    'blog.cloudflare.com', 'workers.dev', 'pages.dev',
];

const KV_KEYS = {
    WG: 'warp:wg:v2',
    MASQUE: 'warp:masque:v2',
    SUB_TOKEN: 'auth:subToken',
    SETTINGS: 'cfg:settings:v2',
    AUDIT: 'obs:lastSub:v1',
    LAST_BACKUP_MAIL: 'obs:lastBackupMail:v1',
    LAST_ALERT_MAIL: 'obs:lastCronAlert:v1',
    SESSION_EPOCH: 'auth:sessionEpoch:v1',
    REG_COOLDOWN: 'obs:regCooldown:v1',
    FAIL_PREFIX: 'auth:fail:',
};

const COOKIE_NAME = 'warp_sid';
const SESSION_TTL_SEC = 86400 * 7;
const MAX_FAILS = 5;
const LOCK_TTL_SEC = 900;
const AUDIT_THROTTLE_MS = 3600 * 1000;
const BACKUP_INTERVAL_MS = 7 * 86400 * 1000;
const CRON_ALERT_THROTTLE_MS = 86400 * 1000;
const ROTATE_BUCKET_MS = 6 * 3600 * 1000;
const FETCH_TIMEOUT_MS = 10000;
const REG_COOLDOWN_BASE_SEC = 60;
const REG_COOLDOWN_RATE_LIMIT_MIN_SEC = 300;
const REG_COOLDOWN_MAX_SEC = 6 * 3600;
const REG_COOLDOWN_TTL_SEC = 86400;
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

const HTML_CSP = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const PENDING = { wg: null, masque: null };
const SUB_CACHE = new Map();
const SUB_CACHE_MAX_ENTRIES = 16;

/* ============================================================================
 *  统一内核层（Unified ZeroWARP Engine）
 *  以下 11 个纯函数无外部闭包依赖，同时驱动 Worker 订阅核心与前台小游戏引擎
 * ============================================================================ */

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
        const tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
    return arr;
}

function pickStratifiedWgSlots(cidrsIn, prioIn, secIn, targetCount, rng) {
    const cidrs = shuffle(cidrsIn.slice(), rng);
    const prioPorts = shuffle(prioIn.slice(), rng);
    const secPorts = shuffle(secIn.slice(), rng);
    const selected = [];
    const used = {};

    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const c = cidrs[i];
        const p = prioPorts[i % prioPorts.length];
        selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'priority', proto: 'AWG' });
        used[c + ':' + p] = true;
    }
    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const c = cidrs[i];
        const p = secPorts[i % secPorts.length];
        selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'secondary', proto: 'AWG' });
        used[c + ':' + p] = true;
    }
    if (selected.length < targetCount) {
        const rest = [];
        const allPorts = prioIn.concat(secIn);
        for (let ci = 0; ci < cidrsIn.length; ci++) {
            for (let pi = 0; pi < allPorts.length; pi++) {
                const c = cidrsIn[ci];
                const p = allPorts[pi];
                if (!used[c + ':' + p]) {
                    rest.push({ cidr: c, port: p, tier: prioIn.indexOf(p) !== -1 ? 'priority' : 'secondary' });
                }
            }
        }
        shuffle(rest, rng);
        for (let k = 0; k < rest.length && selected.length < targetCount; k++) {
            selected.push({ host: rest[k].cidr + '.' + randInt(1, 254, rng), port: rest[k].port, tier: rest[k].tier, proto: 'AWG' });
        }
    }
    return selected;
}

function pickStratifiedMasqueSlots(ipsIn, prioIn, secIn, targetCount, rng) {
    const ips = shuffle(ipsIn.slice(), rng);
    const otherPrio = shuffle(prioIn.slice(1), rng);
    const prioPorts = [prioIn[0]].concat(otherPrio);
    const secPorts = shuffle(secIn.slice(), rng);
    const selected = [];
    const used = {};

    for (let i = 0; i < ips.length && selected.length < targetCount; i++) {
        const h = ips[i];
        const p = prioPorts[i % prioPorts.length];
        selected.push({ host: h, port: p, tier: 'priority', proto: 'MASQUE' });
        used[h + ':' + p] = true;
    }
    for (let i = 0; i < secPorts.length && selected.length < targetCount; i++) {
        const h = ips[i % ips.length];
        const p = secPorts[i];
        selected.push({ host: h, port: p, tier: 'secondary', proto: 'MASQUE' });
        used[h + ':' + p] = true;
    }
    if (selected.length < targetCount && ips.length > 3) {
        const fourth = ips[3];
        const cands = shuffle(prioIn.filter(function (p) { return !used[fourth + ':' + p]; }), rng);
        if (cands.length) {
            selected.push({ host: fourth, port: cands[0], tier: 'priority', proto: 'MASQUE' });
            used[fourth + ':' + cands[0]] = true;
        }
    }
    if (selected.length < targetCount) {
        const restPrio = [];
        const restSec = [];
        for (let ii = 0; ii < ipsIn.length; ii++) {
            const h = ipsIn[ii];
            for (let pi = 0; pi < prioIn.length; pi++) {
                if (!used[h + ':' + prioIn[pi]]) restPrio.push({ host: h, port: prioIn[pi], tier: 'priority', proto: 'MASQUE' });
            }
            for (let si = 0; si < secIn.length; si++) {
                if (!used[h + ':' + secIn[si]]) restSec.push({ host: h, port: secIn[si], tier: 'secondary', proto: 'MASQUE' });
            }
        }
        shuffle(restPrio, rng);
        shuffle(restSec, rng);
        const tail = restPrio.concat(restSec);
        for (let k = 0; k < tail.length && selected.length < targetCount; k++) {
            selected.push(tail[k]);
        }
    }
    return selected;
}

function computeAwgParams(b, awgMode) {
    if (awgMode === 'off') return null;
    if (awgMode === 'strong') {
        const jc = 6 + (b[0] % 5);
        const jmin = 40 + (b[1] % 51);
        const jmax = jmin + 40 + (b[2] % 81);
        return { jc, jmin, jmax, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
    }
    const jc = 4 + (b[0] % 3);
    const jmin = 10 + (b[1] % 41);
    const jmax = jmin + 20 + (b[2] % 61);
    return { jc, jmin, jmax, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
}

function buildRuleSet(rulesMode, adBlock) {
    const lan = [
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
        'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
        'IP-CIDR6,::1/128,DIRECT,no-resolve',
        'IP-CIDR6,fc00::/7,DIRECT,no-resolve',
        'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
    ];
    if (rulesMode === 'minimal') {
        return lan.concat(['MATCH,🚀 节点选择']);
    }
    const out = ['GEOSITE,private,DIRECT'].concat(lan);
    if (adBlock) out.push('GEOSITE,category-ads-all,🛡️ 广告拦截');
    out.push(
        'GEOSITE,geolocation-!cn,🚀 节点选择',
        'GEOSITE,cn,DIRECT',
        'GEOIP,CN,DIRECT,no-resolve',
        'MATCH,🚀 节点选择'
    );
    return out;
}

function matchIpv4Cidr(host, cidr) {
    const ipStr = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(host) ? host.split(':')[0] : host;
    const parts = ipStr.split('.');
    if (parts.length !== 4) return false;
    let ip = 0;
    for (let i = 0; i < 4; i++) {
        if (!/^\d{1,3}$/.test(parts[i])) return false;
        const n = parseInt(parts[i], 10);
        if (n > 255) return false;
        ip = ((ip << 8) | n) >>> 0;
    }
    const cp = cidr.split('/');
    if (cp.length !== 2) return false;
    const np = cp[0].split('.');
    const bits = parseInt(cp[1], 10);
    if (np.length !== 4 || !Number.isFinite(bits) || bits < 0 || bits > 32) return false;
    let net = 0;
    for (let j = 0; j < 4; j++) net = ((net << 8) | parseInt(np[j], 10)) >>> 0;
    const mask = bits === 0 ? 0 : ((~0 << (32 - bits)) >>> 0);
    return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}


function classifyPacket(pkt, ruleLines) {
    const host = String(pkt.host || '').replace(/^\[|\]$/g, '');
    const isV4 = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(host);
    const isV6 = !isV4 && host.indexOf(':') !== -1;
    for (let i = 0; i < ruleLines.length; i++) {
        const line = ruleLines[i];
        const parts = line.split(',');
        const type = parts[0];
        const val = parts[1];
        const target = parts[2] || parts[1];
        const action = target === 'DIRECT'
            ? 'DIRECT'
            : (target === 'REJECT' || target.indexOf('广告拦截') !== -1 ? 'REJECT' : 'WARP');
        if (type === 'GEOSITE') {
            if (val === 'private' && pkt.kind === 'private') return { action, rule: line };
            if (val === 'category-ads-all' && pkt.kind === 'ad') return { action, rule: line };
            if (val === 'geolocation-!cn' && pkt.kind === 'foreign') return { action, rule: line };
            if (val === 'cn' && pkt.kind === 'cn') return { action, rule: line };
        } else if (type === 'GEOIP') {
            if (val === 'CN' && pkt.kind === 'ip_cn') return { action, rule: line };
        } else if (type === 'IP-CIDR') {
            if (isV4 && matchIpv4Cidr(host, val)) return { action, rule: line };
        } else if (type === 'IP-CIDR6') {
            if (isV6) {
                var v6Expanded = (typeof expandIpv6 === 'function') ? expandIpv6(host) : null;
                if (val === '::1/128') {
                    if (v6Expanded ? v6Expanded.join(':') === '0000:0000:0000:0000:0000:0000:0000:0001' : (host === '::1' || host.indexOf('::1:') === 0)) {
                        return { action, rule: line };
                    }
                } else if (val === 'fc00::/7') {
                    if (v6Expanded ? /^f[cd][0-9a-f]{2}$/.test(v6Expanded[0]) : /^f[cd][0-9a-f]{2}:/i.test(host)) {
                        return { action, rule: line };
                    }
                } else if (val === 'fe80::/10') {
                    if (v6Expanded ? /^fe[89ab][0-9a-f]$/.test(v6Expanded[0]) : /^fe[89ab][0-9a-f]:/i.test(host)) {
                        return { action, rule: line };
                    }
                }
            } else if (pkt.kind === 'private' && !isV4) {
                return { action, rule: line };
            }
        } else if (type === 'MATCH') {
            return { action, rule: line };
        }
    }
    return { action: 'WARP', rule: 'MATCH,🚀 节点选择' };
}

/* ========================= Worker 入口 ========================= */

function normalizeAdminPath(raw) {
    let p = String(raw || DEFAULT_ADMIN_PATH).trim();
    if (!p.startsWith('/')) p = '/' + p;
    if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
    if (p === '/' || p === '/api' || p.startsWith('/api/') || p === '/sub' || p === '/health') {
        return DEFAULT_ADMIN_PATH;
    }
    return p;
}

export default {
    async fetch(request, env, ctx) {
        const reqId = makeReqId();
        const startedAt = Date.now();
        const cf = /** @type {any} */ (request).cf || {};
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;
        const adminPath = normalizeAdminPath(env.ADMIN_PATH);
        const isCustomAdminPath = adminPath !== DEFAULT_ADMIN_PATH;

        if (!env.KV) {
            return textResp('Misconfigured: Missing KV binding named "KV".', 500);
        }
        const adminPwd = String(env.ADMIN || '');
        if (adminPwd.length < MIN_ADMIN_LEN || WEAK_PASSWORDS.has(adminPwd.toLowerCase())) {
            return textResp(`Misconfigured: ADMIN secret must be at least ${MIN_ADMIN_LEN} chars and not a common weak password.`, 500);
        }

        try {
            // 1. 公开前台：PacketPulse 街机小游戏（零 KV 读取、零敏感信息泄露）
            if (path === '/' || path === '/index.html') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                const headers = {
                    'content-type': 'text/html; charset=utf-8',
                    'cache-control': 'no-cache',
                    'content-security-policy': HTML_CSP,
                    ...SEC_HEADERS,
                };
                if (method === 'HEAD') return new Response(null, { status: 200, headers });
                const publicSeed = 'zw-arc-' + Math.floor(Date.now() / ROTATE_BUCKET_MS);
                return new Response(buildGameHtml(publicSeed, isCustomAdminPath), { headers });
            }

            // 2. 隐藏后台管理面板（默认 /admin，可通过 env.ADMIN_PATH 自定义）
            if (path === adminPath || path === adminPath + '/') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                const headers = {
                    'content-type': 'text/html; charset=utf-8',
                    'cache-control': 'no-store',
                    'content-security-policy': HTML_CSP,
                    ...SEC_HEADERS,
                };
                if (method === 'HEAD') return new Response(null, { status: 200, headers });
                return new Response(buildAdminHtml(adminPath), { headers });
            }

            // 3. 存活探针
            if (path === '/health') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                if (method === 'HEAD') return new Response(null, { status: 200, headers: { 'cache-control': 'no-store', ...SEC_HEADERS } });
                const [wg, mq, cooldown] = await Promise.all([
                    env.KV.get(KV_KEYS.WG, 'json'),
                    env.KV.get(KV_KEYS.MASQUE, 'json'),
                    getRegCooldown(env),
                ]);
                return jsonResp({
                    ok: true,
                    app: APP_NAME,
                    version: APP_VERSION,
                    wgReady: isValidWgCred(wg),
                    masqueReady: isValidMasqueCred(mq),
                    emailReady: isEmailConfigured(env),
                    regCoolingDown: Boolean(cooldown?.cooling),
                    ...(cooldown?.cooling ? { regRetryAfterSec: cooldown.retryAfterSec } : {}),
                    ts: new Date().toISOString(),
                });
            }

            // 4. mihomo 订阅端点
            if (path === '/sub') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                return await handleSub(request, env, url, ctx);
            }

            // 5. 登录 / 登出
            if (path === '/api/login') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                return await handleLogin(request, env, ctx);
            }
            if (path === '/api/logout') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                const body = await safeJsonOptional(request);
                if (body?.all === true) {
                    const auth = await verifySession(request, env, ctx);
                    if (!auth.ok) {
                        return jsonResp({ error: auth.locked ? 'Too Many Requests' : 'Unauthorized' }, auth.locked ? 429 : 401);
                    }
                    await bumpSessionEpoch(env);
                    ctx.waitUntil(sendSecurityAlert(env, request, '已吊销全部后台会话', '管理员已触发全局下线，所有旧登录 Cookie 均已失效。'));
                }
                return jsonResp({ ok: true, revokedAll: body?.all === true }, 200, {
                    'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`,
                });
            }

            // 6. 受保护管理 API（Cookie + Bearer 双通道均带防爆破锁定）
            if (path.startsWith('/api/')) {
                const auth = await verifySession(request, env, ctx);
                if (!auth.ok) {
                    return jsonResp({ error: auth.locked ? 'Too Many Requests' : 'Unauthorized' }, auth.locked ? 429 : 401);
                }

                if (method === 'POST' && auth.mode === 'cookie' && !checkSameOrigin(request, url)) {
                    return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                }

                if (path === '/api/status' && method === 'GET') {
                    return await handleStatus(env, url, adminPath);
                }
                if (path === '/api/diag' && method === 'GET') {
                    return await handleDiag(request, env, url.hostname);
                }
                if (path === '/api/register' && method === 'POST') {
                    const body = await safeJson(request);
                    if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
                    const type = ['all', 'wg', 'masque'].includes(body?.type) ? body.type : 'all';
                    const force = body?.force === true;
                    const resp = await handleRegister(env, type, { force, reqId });
                    if (resp.status === 200) {
                        ctx.waitUntil(sendSecurityAlert(env, request, 'WARP 凭证重新注册', `已更新凭证类型：${type}`));
                    }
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
            logEvent('error', 'fetch_unhandled', {
                reqId,
                method,
                path,
                status: 500,
                latencyMs: Date.now() - startedAt,
                colo: cf.colo || '-',
                error: String(err?.message || err),
            });
            return jsonResp({ error: 'Internal Server Error', reqId }, 500, { 'x-request-id': reqId });
        }
    },

    // Cron 触发器：每日自检 + 缺失自动补注册 + 每 7 天自动邮件备份
    async scheduled(_event, env, ctx) {
        if (!env.KV) return;
        ctx.waitUntil((async () => {
            const notes = [];
            let hadError = false;
            try {
                const [wg, mq, cooldown] = await Promise.all([
                    env.KV.get(KV_KEYS.WG, 'json'),
                    env.KV.get(KV_KEYS.MASQUE, 'json'),
                    getRegCooldown(env),
                ]);
                const needWg = !isValidWgCred(wg);
                const needMq = !isValidMasqueCred(mq);
                if ((needWg || needMq) && cooldown?.cooling) {
                    logEvent('info', 'cron_reg_skipped_cooldown', {
                        retryAfterSec: cooldown.retryAfterSec,
                        fails: cooldown.fails,
                        needWg,
                        needMq,
                    });
                } else {
                    let anySuccess = false;
                    if (needWg) {
                        try {
                            await env.KV.put(KV_KEYS.WG, JSON.stringify(await registerWireGuard()));
                            notes.push('WireGuard 凭证缺失，已自动补注册成功。');
                            anySuccess = true;
                        } catch (e) {
                            hadError = true;
                            await recordRegFailure(env, e);
                            notes.push(`WireGuard 自动补注册失败：${e.message}`);
                            logEvent('error', 'cron_reg_wg_failed', { error: String(e?.message || e), rateLimited: isRateLimitError(e) });
                        }
                    }
                    if (needMq && !hadError) {
                        try {
                            await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(await registerMasque()));
                            notes.push('MASQUE 凭证缺失，已自动补注册成功。');
                            anySuccess = true;
                        } catch (e) {
                            hadError = true;
                            await recordRegFailure(env, e);
                            notes.push(`MASQUE 自动补注册失败：${e.message}`);
                            logEvent('error', 'cron_reg_masque_failed', { error: String(e?.message || e), rateLimited: isRateLimitError(e) });
                        }
                    }
                    if (anySuccess && !hadError) await clearRegCooldown(env);
                }

                if (notes.length && isEmailConfigured(env)) {
                    const shouldSend = !hadError || (await canSendCronAlert(env));
                    if (shouldSend) {
                        await sendMail(env, {
                            subject: `[${APP_NAME}] ${hadError ? '自检异常告警' : '凭证自愈通知'}`,
                            text: `${APP_NAME} v${APP_VERSION} 定时自检报告\n时间：${new Date().toISOString()}\n\n${notes.join('\n')}`,
                        }).catch((e) => logEvent('error', 'cron_mail_failed', { error: String(e?.message || e) }));
                        if (hadError) {
                            await env.KV.put(KV_KEYS.LAST_ALERT_MAIL, JSON.stringify({ ts: Date.now() }));
                        }
                    }
                }

                if (isEmailConfigured(env)) {
                    const last = await env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json');
                    const now = Date.now();
                    if (!last?.ts || now - last.ts >= BACKUP_INTERVAL_MS) {
                        await sendBackupEmail(env, '', '每周定时自动备份').catch((e) => logEvent('error', 'cron_backup_failed', { error: String(e?.message || e) }));
                    }
                }
            } catch (e) {
                logEvent('error', 'cron_unhandled', { error: String(e?.message || e) });
            }
        })());
    },

    // 入站邮件触发器（可选 Email Routing 规则：ops@yourdomain.com -> Send to Worker）
    async email(message, env, ctx) {
        if (!env.KV || !isEmailConfigured(env)) return;

        const autoSubmitted = (message.headers.get('auto-submitted') || '').toLowerCase();
        const precedence = (message.headers.get('precedence') || '').toLowerCase();
        if ((autoSubmitted && autoSubmitted !== 'no') || ['bulk', 'list', 'junk'].includes(precedence)) return;

        const from = String(message.from || '').trim().toLowerCase();
        const allowedFrom = String(env.ALERT_TO || '').trim().toLowerCase();
        const selfFrom = String(env.ALERT_FROM || '').trim().toLowerCase();
        if (!from || from !== allowedFrom || from === selfFrom) return;

        const authResults = String(message.headers.get('authentication-results') || '').toLowerCase();
        if (!/\bdmarc=pass\b/.test(authResults) && !(/\bspf=pass\b/.test(authResults) && /\bdkim=pass\b/.test(authResults))) {
            return;
        }

        const cmd = String(message.headers.get('subject') || '').trim().toLowerCase().split(/\s+/)[0] || '';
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
                            `去广告：${settings.adBlock ? '默认开启' : '关闭'} | 混淆：${settings.awgMode}`,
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
            } catch (e) {
                logEvent('error', 'email_cmd_failed', { cmd, error: String(e?.message || e) });
            }
        })());
    },
};

/* ========================= 邮件与自动备份 ========================= */

function isEmailConfigured(env) {
    return Boolean(env.EMAIL && typeof env.EMAIL.send === 'function' && env.ALERT_FROM && env.ALERT_TO);
}

function maskEmail(addr) {
    const s = String(addr || '');
    const idx = s.indexOf('@');
    if (idx <= 0) return '';
    const local = s.slice(0, idx);
    return `${local.length <= 2 ? local[0] : local.slice(0, 2)}***${s.slice(idx)}`;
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
            text: [`事件：${title}`, `详情：${detail}`, `时间：${new Date().toISOString()}`, `来源 IP：${ip}`, `User-Agent：${ua}`].join('\n'),
        });
    } catch (e) {
        logEvent('error', 'security_alert_failed', { title, error: String(e?.message || e) });
    }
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
    return { app: APP_NAME, version: 5, appVersion: APP_VERSION, exportedAt: new Date().toISOString(), wg, masque, settings, subToken };
}

async function sendBackupEmail(env, selfHost, reason) {
    const backup = await buildBackupObject(env, selfHost);
    const dateStr = new Date().toISOString().slice(0, 10);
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
            filename: `zerowarp-backup-${dateStr}.json`,
            type: 'application/json',
            disposition: 'attachment',
        }],
    });
    const sentAt = new Date().toISOString();
    await env.KV.put(KV_KEYS.LAST_BACKUP_MAIL, JSON.stringify({ ts: Date.now(), time: sentAt }));
    return { messageId: res?.messageId || '', sentAt };
}

/* ========================= 鉴权、CSRF、恒定时间比较与防爆破 ========================= */

function expandIpv6(raw) {
    const clean = String(raw || '').split('%')[0].toLowerCase();
    if (!clean.includes(':')) return null;
    const halves = clean.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    // 处理 ::ffff:192.0.2.1 等 IPv4 映射地址
    if (right.length && right[right.length - 1].includes('.')) {
        const v4 = right.pop().split('.').map((n) => parseInt(n, 10));
        if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        right.push(((v4[0] << 8) | v4[1]).toString(16), ((v4[2] << 8) | v4[3]).toString(16));
    }
    const missing = 8 - (left.length + right.length);
    if ((halves.length === 2 && missing < 1) || (halves.length === 1 && missing !== 0)) return null;
    const full = halves.length === 2
        ? left.concat(Array(missing).fill('0'), right)
        : left;
    if (full.length !== 8) return null;
    return full.map((seg) => seg.padStart(4, '0'));
}

function getRateLimitKey(request) {
    const raw = (request.headers.get('CF-Connecting-IP') || 'unknown').trim();
    if (raw.includes(':')) {
        const segs = expandIpv6(raw);
        if (segs) return KV_KEYS.FAIL_PREFIX + 'v6:' + segs.slice(0, 4).join(':');
        return KV_KEYS.FAIL_PREFIX + 'v6:' + raw.toLowerCase().split(':').slice(0, 4).join(':');
    }
    return KV_KEYS.FAIL_PREFIX + raw;
}

async function getSessionEpoch(env) {
    const raw = await env.KV.get(KV_KEYS.SESSION_EPOCH);
    const n = parseInt(raw || '1', 10);
    return Number.isFinite(n) && n >= 1 ? n : 1;
}

async function bumpSessionEpoch(env) {
    const next = (await getSessionEpoch(env)) + 1;
    await env.KV.put(KV_KEYS.SESSION_EPOCH, String(next));
    return next;
}

function checkSameOrigin(request, url) {
    const origin = request.headers.get('Origin');
    if (origin) return origin === url.origin;
    const referer = request.headers.get('Referer');
    if (referer) {
        try { return new URL(referer).origin === url.origin; } catch { return false; }
    }
    return false;
}

/**
 * 零长度泄露恒定时间比对：先经 SHA-256 归一定长为 32 字节
 * CF Workers 使用原生 crypto.subtle.timingSafeEqual；Node.js CI 使用定长 XOR 兜底
 * @param {string} a
 * @param {string} b
 */
async function timingSafeEqualStr(a, b) {
    const enc = new TextEncoder();
    const [ha, hb] = await Promise.all([
        crypto.subtle.digest('SHA-256', enc.encode(String(a))),
        crypto.subtle.digest('SHA-256', enc.encode(String(b))),
    ]);
    const ba = new Uint8Array(ha);
    const bb = new Uint8Array(hb);
    const subtle = /** @type {any} */ (crypto.subtle);
    if (typeof subtle.timingSafeEqual === 'function') {
        return subtle.timingSafeEqual(ba, bb);
    }
    let diff = 0;
    for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
    return diff === 0;
}

async function handleLogin(request, env, ctx) {
    const failKey = getRateLimitKey(request);
    const fails = parseInt((await env.KV.get(failKey)) || '0', 10);
    if (fails >= MAX_FAILS) return jsonResp({ error: '尝试次数过多，请 15 分钟后再试' }, 429);

    const body = await safeJson(request);
    if (body === null) return jsonResp({ error: '请求体无效' }, 400);

    if (!(await timingSafeEqualStr(String(body?.password || ''), String(env.ADMIN)))) {
        const nextFails = fails + 1;
        await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
        if (nextFails >= MAX_FAILS) {
            ctx.waitUntil(sendSecurityAlert(env, request, '后台触发防爆破锁定', `该 IP 段已连续输错密码 ${nextFails} 次，已锁定 15 分钟。`));
        }
        return jsonResp({ error: `密码错误（剩余尝试次数：${Math.max(0, MAX_FAILS - nextFails)}）` }, 401);
    }

    if (fails > 0) await env.KV.delete(failKey);
    const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
    const epoch = await getSessionEpoch(env);
    const sig = await hmacSign(`${exp}.${epoch}`, env.ADMIN);
    return jsonResp({ ok: true }, 200, {
        'set-cookie': `${COOKIE_NAME}=${exp}.${epoch}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}`,
    });
}

/**
 * @param {Request} request
 * @param {any} env
 * @param {any} ctx
 */
async function verifySession(request, env, ctx) {
    const authHeader = request.headers.get('Authorization') || '';
    if (authHeader.startsWith('Bearer ')) {
        const failKey = getRateLimitKey(request);
        const fails = parseInt((await env.KV.get(failKey)) || '0', 10);
        if (fails >= MAX_FAILS) return { ok: false, locked: true };
        if (await timingSafeEqualStr(authHeader.slice(7), String(env.ADMIN))) {
            if (fails > 0) await env.KV.delete(failKey);
            return { ok: true, mode: 'bearer' };
        }
        const nextFails = fails + 1;
        await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
        if (nextFails >= MAX_FAILS && ctx) {
            ctx.waitUntil(sendSecurityAlert(env, request, 'API Bearer 触发防爆破锁定', `该 IP 段连续失败 ${nextFails} 次，已锁定 15 分钟。`));
        }
        return { ok: false, locked: false };
    }
    const cookieHeader = request.headers.get('Cookie') || '';
    const m = cookieHeader.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
    if (!m) return { ok: false, locked: false };
    const parts = m[1].split('.');
    if (parts.length !== 3) return { ok: false, locked: false };
    const exp = parseInt(parts[0], 10);
    const cookieEpoch = parseInt(parts[1], 10);
    if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return { ok: false, locked: false };
    if (!Number.isFinite(cookieEpoch) || cookieEpoch < 1) return { ok: false, locked: false };
    const currentEpoch = await getSessionEpoch(env);
    if (cookieEpoch !== currentEpoch) return { ok: false, locked: false };
    return (await timingSafeEqualStr(parts[2], await hmacSign(`${parts[0]}.${parts[1]}`, env.ADMIN)))
        ? { ok: true, mode: 'cookie' }
        : { ok: false, locked: false };
}

async function hmacSign(message, secret) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(String(secret)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message))));
}

/* ========================= 状态、深度体检与设置 ========================= */

async function handleStatus(env, url, adminPath) {
    const [wg, masque, settings, subToken, audit, lastBackup, regCooldown] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'),
        env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, url.hostname),
        getOrCreateSubToken(env),
        env.KV.get(KV_KEYS.AUDIT, 'json'),
        env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json'),
        getRegCooldown(env),
    ]);
    const baseSub = `${url.origin}/sub?token=${subToken}`;
    return jsonResp({
        ok: true,
        app: APP_NAME,
        version: APP_VERSION,
        adminPath,
        wg: isValidWgCred(wg) ? { deviceId: String(wg.deviceId || '').slice(0, 8), ipv4: wg.ipv4, ipv6: wg.ipv6, updatedAt: wg.updatedAt } : null,
        masque: isValidMasqueCred(masque) ? { deviceId: String(masque.deviceId || '').slice(0, 8), ipv4: masque.ipv4, ipv6: masque.ipv6, updatedAt: masque.updatedAt } : null,
        settings,
        audit: audit || null,
        regCooldown,
        pools: {
            wgCidrs: WG_CIDRS.length,
            wgV6Prefixes: WG_V6_PREFIXES.length,
            masqueIps: MASQUE_IPS.length,
            masqueV6Ips: MASQUE_V6_IPS.length,
            masqueSnis: MASQUE_SNIS.length,
            regEndpoints: REG_ENDPOINTS.length,
        },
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
            sr: `${baseSub}&format=sr`,
            wg: `${baseSub}&format=wg`,
            uri: `${baseSub}&format=uri`,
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
            return hasCurve ? { ok: true, format: 'SEC1 + P-256 OID (最佳)' } : { ok: true, format: 'SEC1 (缺 OID，渲染时自动补齐)' };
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

    try {
        const t0 = Date.now();
        await Promise.all([generateX25519Pair(), generateP256Pair()]);
        checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: true, detail: `支持正常 (${Date.now() - t0} ms)` });
    } catch (e) {
        checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: false, detail: e.message });
    }

    try {
        const pingKey = 'obs:diag:ping';
        const val = String(Date.now());
        const t0 = Date.now();
        await env.KV.put(pingKey, val, { expirationTtl: 60 });
        const got = await env.KV.get(pingKey);
        checks.push({ name: 'KV 读写与延迟', ok: got === val, detail: got === val ? `读写一致 (${Date.now() - t0} ms)` : '读取值不一致' });
    } catch (e) {
        checks.push({ name: 'KV 读写与延迟', ok: false, detail: e.message });
    }

    const wg = await env.KV.get(KV_KEYS.WG, 'json');
    if (isValidWgCred(wg)) {
        const privLen = b64ToBytes(wg.privateKey).length;
        const pubLen = b64ToBytes(wg.peerPublicKey).length;
        const resOk = Array.isArray(wg.reserved) && wg.reserved.length === 3;
        checks.push({ name: 'WireGuard 凭证完整性', ok: privLen === 32 && pubLen === 32 && resOk, detail: `priv=${privLen}B, peerPub=${pubLen}B, reserved=${resOk ? '[' + wg.reserved.join(',') + ']' : '异常'}` });
    } else {
        checks.push({ name: 'WireGuard 凭证完整性', ok: false, detail: '未注册或字段缺失' });
    }

    const mq = await env.KV.get(KV_KEYS.MASQUE, 'json');
    if (isValidMasqueCred(mq)) {
        const fmt = inspectMasqueKeyFormat(mq.privateKey);
        checks.push({ name: 'MASQUE 私钥格式', ok: fmt.ok, detail: fmt.format });
    } else {
        checks.push({ name: 'MASQUE 私钥格式', ok: false, detail: '未注册或字段缺失' });
    }

    checks.push({
        name: '端点与 IP 池配置',
        ok: true,
        detail: `WG=${WG_CIDRS.length}v4/${WG_V6_PREFIXES.length}v6, MASQUE=${MASQUE_IPS.length}v4/${MASQUE_V6_IPS.length}v6/${MASQUE_SNIS.length}sni, REG=${REG_ENDPOINTS.length}`,
    });

    try {
        const ep = REG_ENDPOINTS[0];
        const t0 = Date.now();
        const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, { method: 'GET', headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer } }, 5000);
        const ms = Date.now() - t0;
        checks.push({ name: 'CF 注册接口连通性', ok: res.status !== 429 && res.status < 500, detail: res.status === 429 ? `触发限流 HTTP 429 (${ms} ms)` : `可达 · HTTP ${res.status} (${ms} ms)` });
    } catch (e) {
        checks.push({ name: 'CF 注册接口连通性', ok: false, detail: e.message });
    }

    const settings = await getSettings(env, selfHost);
    checks.push({ name: '策略与共享规则引擎', ok: true, detail: `WG=${settings.wgCount} (${settings.awgMode}), MASQUE=${settings.masqueCount}×2, 去广告=${settings.adBlock ? 'ON' : 'OFF'}` });

    const mailOk = isEmailConfigured(env);
    checks.push({ name: '邮件告警与自动备份', ok: mailOk, detail: mailOk ? 'EMAIL 绑定与收发地址已就绪' : '未配置（可选功能）' });

    return jsonResp({
        ok: true,
        allOk: checks.slice(0, 5).every((c) => c.ok),
        edge: { colo: cf.colo || '-', country: cf.country || '-', asn: cf.asn || '-', asOrganization: cf.asOrganization || '-', tlsVersion: cf.tlsVersion || '-', httpProtocol: cf.httpProtocol || '-' },
        checks,
        ts: new Date().toISOString(),
    });
}

async function handleImport(request, env, selfHost) {
    const body = await safeJson(request);
    if (body === null) return jsonResp({ error: '无效或过大的 JSON' }, 400);
    const data = body?.backup || body;
    if (!data || typeof data !== 'object') return jsonResp({ error: '无效的 JSON 对象' }, 400);
    const imported = [];
    if (data.wg !== undefined && data.wg !== null) {
        if (!isValidWgCred(data.wg)) return jsonResp({ error: 'WireGuard 凭证格式校验失败' }, 400);
        await env.KV.put(KV_KEYS.WG, JSON.stringify(data.wg));
        imported.push('wg');
    }
    if (data.masque !== undefined && data.masque !== null) {
        const cleanMq = { ...data.masque, privateKey: ensureSec1P256(data.masque.privateKey), peerPublicKey: normalizePemKey(data.masque.peerPublicKey) };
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
    return {
        wgCount: clampInt(body?.wgCount, 1, 32, 16),
        masqueCount: clampInt(body?.masqueCount, 1, 28, 8),
        protos,
        awgMode: VALID_AWG_MODES.includes(awgModeRaw) ? awgModeRaw : 'balanced',
        rulesMode: body?.rulesMode === 'minimal' ? 'minimal' : 'cn',
        adBlock: body?.adBlock !== false && body?.adBlock !== '0',
        enableIpv6: body?.enableIpv6 !== false && body?.enableIpv6 !== '0',
        probeUrl: sanitizeProbeUrl(String(body?.probeUrl || '').trim(), selfHost || ''),
        autoRotate: body?.autoRotate !== false && body?.autoRotate !== '0',
        seedEpoch: clampInt(body?.seedEpoch, 1, 999999999, 1),
    };
}

function normalizePemKey(k) {
    return String(k || '').replace(/-----BEGIN [A-Z ]+-----/g, '').replace(/-----END [A-Z ]+-----/g, '').replace(/\s+/g, '');
}

function isValidWgCred(c) {
    return Boolean(c && isValidB64(c.privateKey) && isValidB64(c.peerPublicKey) && typeof c.ipv4 === 'string' && c.ipv4.includes('.'));
}

function isValidDerSequence(keyB64) {
    const clean = normalizePemKey(keyB64);
    if (clean.length < 32) return false;
    try {
        const raw = b64ToBytes(clean);
        if (raw.length < 24 || raw[0] !== 0x30) return false;
        const outer = derReadTlv(raw, 0);
        return outer.tag === 0x30 && outer.end <= raw.length;
    } catch { return false; }
}

function isValidMasqueCred(c) {
    return Boolean(
        c &&
        typeof c.privateKey === 'string' && isValidDerSequence(c.privateKey) &&
        typeof c.peerPublicKey === 'string' && isValidDerSequence(c.peerPublicKey) &&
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
    const t = bytesToHex(crypto.getRandomValues(new Uint8Array(24)));
    await env.KV.put(KV_KEYS.SUB_TOKEN, t);
    return t;
}

async function getSettings(env, selfHost) {
    return sanitizeSettings((await env.KV.get(KV_KEYS.SETTINGS, 'json')) || {}, selfHost);
}

/* ========================= ASN.1 DER：PKCS#8 → SEC1 ========================= */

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
        const params = derWrap(0xa0, new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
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
    } catch { return clean; }
}

/* ========================= WARP 自动注册 ========================= */

function isRateLimitError(err) {
    const msg = String(err?.message || err || '');
    return Boolean(err?.rateLimited || err?.status === 429 || /\b429\b|\b1015\b/.test(msg));
}

async function getRegCooldown(env) {
    const raw = await env.KV.get(KV_KEYS.REG_COOLDOWN, 'json');
    if (!raw || typeof raw !== 'object') return null;
    const now = Date.now();
    const nextAllowedAt = Number(raw.nextAllowedAt || 0);
    const retryAfterSec = nextAllowedAt > now ? Math.ceil((nextAllowedAt - now) / 1000) : 0;
    return {
        cooling: retryAfterSec > 0,
        retryAfterSec,
        fails: Number(raw.fails || 0),
        nextAllowedAt: nextAllowedAt || null,
        lastError: String(raw.lastError || '').slice(0, 120),
    };
}

async function recordRegFailure(env, err) {
    const prev = await env.KV.get(KV_KEYS.REG_COOLDOWN, 'json');
    const fails = Math.min(20, (Number(prev?.fails) || 0) + 1);
    const rateLimited = isRateLimitError(err);
    const expSec = REG_COOLDOWN_BASE_SEC * Math.pow(2, Math.min(fails - 1, 6));
    const hintedSec = Number(err?.retryAfterSec || 0);
    const rawBackoff = rateLimited
        ? Math.max(REG_COOLDOWN_RATE_LIMIT_MIN_SEC, expSec, Number.isFinite(hintedSec) ? hintedSec : 0)
        : expSec;
    const backoffSec = Math.min(REG_COOLDOWN_MAX_SEC, rawBackoff);
    const now = Date.now();
    const payload = {
        fails,
        rateLimited,
        lastError: String(err?.message || err).slice(0, 120),
        lastAt: now,
        nextAllowedAt: now + backoffSec * 1000,
    };
    await env.KV.put(KV_KEYS.REG_COOLDOWN, JSON.stringify(payload), { expirationTtl: REG_COOLDOWN_TTL_SEC });
    logEvent('warn', 'reg_cooldown_set', { fails, backoffSec, rateLimited, error: payload.lastError });
    return { cooling: true, retryAfterSec: backoffSec, fails, nextAllowedAt: payload.nextAllowedAt, lastError: payload.lastError };
}

async function clearRegCooldown(env) {
    await env.KV.delete(KV_KEYS.REG_COOLDOWN);
}

async function handleRegister(env, type, opts = {}) {
    const force = opts?.force === true;
    const reqId = opts?.reqId || makeReqId();
    if (!force) {
        const cd = await getRegCooldown(env);
        if (cd?.cooling) {
            logEvent('warn', 'reg_blocked_cooldown', { reqId, type, retryAfterSec: cd.retryAfterSec, fails: cd.fails });
            return jsonResp(
                { error: `注册冷却中，请 ${cd.retryAfterSec} 秒后再试`, retryAfterSec: cd.retryAfterSec, cooldown: true, reqId },
                429,
                { 'retry-after': String(cd.retryAfterSec), 'x-request-id': reqId }
            );
        }
    }

    const result = {};
    try {
        if (type === 'all' || type === 'wg') {
            if (!PENDING.wg) PENDING.wg = registerWireGuard().finally(() => { PENDING.wg = null; });
            const wg = await PENDING.wg;
            await env.KV.put(KV_KEYS.WG, JSON.stringify(wg));
            result.wg = { deviceId: wg.deviceId.slice(0, 8), ipv4: wg.ipv4, ipv6: wg.ipv6 };
        }
        if (type === 'all' || type === 'masque') {
            if (!PENDING.masque) PENDING.masque = registerMasque().finally(() => { PENDING.masque = null; });
            const mq = await PENDING.masque;
            await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(mq));
            result.masque = { deviceId: mq.deviceId.slice(0, 8), ipv4: mq.ipv4, ipv6: mq.ipv6 };
        }
        await clearRegCooldown(env);
        logEvent('info', 'reg_success', { reqId, type });
        return jsonResp({ ok: true, result });
    } catch (err) {
        const cd = await recordRegFailure(env, err);
        const rateLimited = isRateLimitError(err);
        const hasPartial = Object.keys(result).length > 0;
        logEvent('error', 'reg_failed', { reqId, type, partial: hasPartial, rateLimited, retryAfterSec: cd.retryAfterSec, error: String(err?.message || err) });
        const errMsg = rateLimited ? '上游注册接口限流，已进入冷却退避' : 'WARP 注册失败，已进入冷却退避';
        if (hasPartial) {
            return jsonResp(
                { ok: true, partial: true, result, error: errMsg, retryAfterSec: cd.retryAfterSec, cooldown: true, reqId },
                200,
                { 'retry-after': String(cd.retryAfterSec), 'x-request-id': reqId }
            );
        }
        return jsonResp(
            {
                error: errMsg,
                retryAfterSec: cd.retryAfterSec,
                cooldown: true,
                reqId,
            },
            rateLimited ? 429 : 502,
            { 'retry-after': String(cd.retryAfterSec), 'x-request-id': reqId }
        );
    }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try { return await fetch(url, { ...options, signal: ctrl.signal }); } finally { clearTimeout(timer); }
}

async function generateX25519Pair() {
    try {
        const kp = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']));
        const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
        const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('raw', kp.publicKey));
        return { privateKey: bytesToB64(new Uint8Array(privBuf).slice(-32)), publicKey: bytesToB64(new Uint8Array(pubBuf)) };
    } catch (e) {
        throw new Error(`当前 Worker 运行时不支持 X25519，请将 compatibility_date 调至 2024-09-01 以上 (${e.message})`);
    }
}

async function generateP256Pair() {
    const kp = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']));
    const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('spki', kp.publicKey));
    return { privateKey: ensureSec1P256(bytesToB64(new Uint8Array(privBuf))), publicKey: bytesToB64(new Uint8Array(pubBuf)) };
}

async function cfRegPost(bodyObj) {
    const order = shuffle([...REG_ENDPOINTS]);
    let lastErr = '';
    let sawRateLimit = false;
    let maxRetryAfterSec = 0;
    for (const ep of order) {
        try {
            const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, {
                method: 'POST',
                headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer, 'Content-Type': 'application/json; charset=UTF-8' },
                body: JSON.stringify(bodyObj),
            });
            if (!res.ok) {
                if (res.status === 429) {
                    sawRateLimit = true;
                    const ra = parseInt(res.headers.get('Retry-After') || '0', 10);
                    if (Number.isFinite(ra) && ra > maxRetryAfterSec) maxRetryAfterSec = ra;
                }
                lastErr = `${ep.ver} HTTP ${res.status}`;
                continue;
            }
            const data = await res.json();
            const obj = data.result || data;
            if (obj?.id && obj?.token) return { obj, ep };
            lastErr = `${ep.ver} invalid response`;
        } catch (e) { lastErr = `${ep.ver} ${e.message}`; }
    }
    const err = new Error(`WARP 注册失败（可能触发 CF 1015 限流）：${lastErr}`);
    if (sawRateLimit) {
        err.status = 429;
        err.rateLimited = true;
        if (maxRetryAfterSec > 0) err.retryAfterSec = maxRetryAfterSec;
    }
    throw err;
}

async function registerWireGuard() {
    const keys = await generateX25519Pair();
    const { obj, ep } = await cfRegPost({
        key: keys.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard',
        fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '',
        serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString(),
    });
    if (obj.warp_enabled === false && obj.id && obj.token) {
        try {
            await fetchWithTimeout(`${ep.base}/${ep.ver}/reg/${obj.id}`, {
                method: 'PATCH',
                headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer, 'Content-Type': 'application/json; charset=UTF-8', Authorization: `Bearer ${obj.token}` },
                body: JSON.stringify({ warp_enabled: true }),
            });
        } catch (e) {
            logEvent('warn', 'wg_enable_patch_failed', { error: String(e?.message || e) });
        }
    }
    const peer = obj?.config?.peers?.[0] || {};
    const addrs = obj?.config?.interface?.addresses || {};
    const cred = {
        deviceId: obj.id, token: obj.token, privateKey: keys.privateKey, publicKey: keys.publicKey,
        peerPublicKey: peer.public_key || DEFAULT_WG_PEER_PUB,
        ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
        reserved: decodeReserved(obj?.config?.client_id || ''), updatedAt: new Date().toISOString(),
    };
    if (!isValidWgCred(cred)) throw new Error('注册返回的 WireGuard 凭证不完整');
    return cred;
}

async function registerMasque() {
    const dummyWg = await generateX25519Pair();
    const { obj, ep } = await cfRegPost({
        key: dummyWg.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard',
        fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '',
        serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString(),
    });
    const ec = await generateP256Pair();
    const patchUrl = `${ep.base}/${ep.ver}/reg/${obj.id}`;
    const patchInit = {
        method: 'PATCH',
        headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer, 'Content-Type': 'application/json; charset=UTF-8', Authorization: `Bearer ${obj.token}` },
        body: JSON.stringify({ key: ec.publicKey, key_type: 'secp256r1', tunnel_type: 'masque' }),
    };
    let patchRes = null;
    let lastPatchErr = null;
    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            patchRes = await fetchWithTimeout(patchUrl, patchInit);
            if (patchRes.ok || patchRes.status === 429 || patchRes.status < 500) break;
            lastPatchErr = new Error(`MASQUE 升级失败 HTTP ${patchRes.status}`);
            lastPatchErr.status = patchRes.status;
        } catch (e) {
            lastPatchErr = e;
        }
    }
    if (!patchRes) throw (lastPatchErr || new Error('MASQUE 升级请求失败'));
    if (!patchRes.ok) {
        const err = new Error(`MASQUE 升级失败 HTTP ${patchRes.status}`);
        err.status = patchRes.status;
        if (patchRes.status === 429) err.rateLimited = true;
        throw err;
    }
    const patchJson = await patchRes.json();
    const resObj = patchJson.result || patchJson;
    const peer = resObj?.config?.peers?.[0] || {};
    const addrs = resObj?.config?.interface?.addresses || {};
    const cred = {
        deviceId: obj.id, token: obj.token, privateKey: ec.privateKey,
        publicKey: normalizePemKey(ec.publicKey), peerPublicKey: normalizePemKey(peer.public_key || ''),
        ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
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

/* ========================= 订阅渲染（复用统一内核层） ========================= */

function etagMatches(ifNoneMatch, etag) {
    if (!ifNoneMatch) return false;
    return ifNoneMatch.split(',').some((raw) => {
        const token = raw.trim().replace(/^W\//i, '');
        return token === '*' || token === etag;
    });
}

function sanitizeProbeUrl(raw, selfHost) {
    if (!raw) return DEFAULT_PROBE_URL;
    try {
        const u = new URL(raw);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return DEFAULT_PROBE_URL;
        const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        const priv = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10'];
        if (
            h === 'localhost' ||
            (selfHost && h === selfHost.toLowerCase()) ||
            priv.some((c) => matchIpv4Cidr(h, c)) ||
            h === '::1' ||
            /^f[cd][0-9a-f]{2}:/i.test(h) ||
            /^fe[89ab][0-9a-f]:/i.test(h)
        ) {
            return DEFAULT_PROBE_URL;
        }
        return u.toString();
    } catch { return DEFAULT_PROBE_URL; }
}

async function handleSub(request, env, url, ctx) {
    const token = url.searchParams.get('token') || '';
    if (!/^[a-f0-9]{16,64}$/i.test(token)) return textResp('Not Found', 404);
    const storedToken = await env.KV.get(KV_KEYS.SUB_TOKEN);
    if (!storedToken || !(await timingSafeEqualStr(token, storedToken))) return textResp('Not Found', 404);

    const [wg, masque, settings] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'),
        env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, url.hostname),
    ]);

    const wgReady = isValidWgCred(wg);
    const mqReady = isValidMasqueCred(masque);
    if (!wgReady && !mqReady) return textResp('Service unavailable', 503);

    const forceRefresh = url.searchParams.get('refresh') === '1';
    const subFormat = normalizeSubFormat(url.searchParams.get('format'));
    const protoParam = url.searchParams.get('proto');
    const allowedProtos = new Set(protoParam ? protoParam.toLowerCase().split(',').map((s) => s.trim()).filter((s) => VALID_PROTOS.includes(s)) : settings.protos);
    if (subFormat === 'wg') {
        allowedProtos.delete('h2');
        allowedProtos.delete('h3');
    }
    const awgParam = (url.searchParams.get('awg') || '').toLowerCase();
    const awgMode = VALID_AWG_MODES.includes(awgParam) ? awgParam : settings.awgMode;
    const rulesParam = url.searchParams.get('rules');
    const rulesMode = rulesParam ? (rulesParam.toLowerCase() === 'minimal' ? 'minimal' : 'cn') : settings.rulesMode;
    const adsParam = url.searchParams.get('ads');
    const adBlock = adsParam !== null ? adsParam !== '0' : settings.adBlock;
    const ipv6Param = url.searchParams.get('ipv6');
    const enableIpv6 = ipv6Param !== null ? ipv6Param !== '0' : settings.enableIpv6;
    const maxNodes = url.searchParams.has('max') ? clampInt(url.searchParams.get('max'), 1, 96, 32) : 999;
    const priorityOnly = (url.searchParams.get('tier') || '').toLowerCase() === 'priority';
    const probeParam = url.searchParams.get('probe');
    const probeUrl = probeParam ? sanitizeProbeUrl(probeParam, url.hostname) : settings.probeUrl;

    const bucket = Math.floor(Date.now() / ROTATE_BUCKET_MS);
    const effectiveSeed = forceRefresh
        ? `${Date.now()}-${randInt(1, 999999)}`
        : (settings.autoRotate ? `e${settings.seedEpoch}:b${bucket}` : `e${settings.seedEpoch}:locked`);

    const wgV6Prefixes = enableIpv6 ? WG_V6_PREFIXES : [];
    const masqueV6Ips = enableIpv6 ? MASQUE_V6_IPS : [];

    let etag = null;
    if (!forceRefresh) {
        const etagInput = [
            APP_VERSION, effectiveSeed, subFormat,
            wgReady ? wg.updatedAt || wg.deviceId : '',
            mqReady ? masque.updatedAt || masque.deviceId : '',
            [...allowedProtos].sort().join(','), awgMode, rulesMode,
            adBlock ? '1' : '0', enableIpv6 ? '1' : '0',
            priorityOnly ? 'prio' : 'all',
            maxNodes, probeUrl, settings.wgCount, settings.masqueCount,
            WG_CIDRS.join(','), wgV6Prefixes.join(','),
            MASQUE_IPS.join(','), masqueV6Ips.join(','), MASQUE_SNIS.join(','), MASQUE_H2_SNIS.join(','),
            MASQUE_H2_PORTS_PRIORITY.join(','),
        ].join('|');
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(etagInput));
        etag = `"zw-${bytesToHex(new Uint8Array(hashBuf).slice(0, 12))}"`;
    }

    const isYaml = subFormat === 'mihomo';
    const fileMap = {
        mihomo: `${APP_NAME}.yaml`,
        sr: `${APP_NAME}-sr.txt`,
        wg: `${APP_NAME}-wg.txt`,
        uri: `${APP_NAME}-uri.txt`,
    };
    const subHeaders = {
        'content-type': isYaml ? 'text/yaml; charset=utf-8' : 'text/plain; charset=utf-8',
        'cache-control': forceRefresh ? 'no-store' : 'private, no-cache, must-revalidate',
        'profile-title': APP_NAME,
        'profile-update-interval': '6',
        'content-disposition': `attachment; filename="${fileMap[subFormat]}"`,
        ...(etag ? { etag } : {}),
        ...SEC_HEADERS,
    };

    if (etag && etagMatches(request.headers.get('If-None-Match'), etag)) return new Response(null, { status: 304, headers: subHeaders });
    if (request.method === 'HEAD') return new Response(null, { status: 200, headers: subHeaders });

    if (etag && SUB_CACHE.has(etag)) {
        return new Response(SUB_CACHE.get(etag), { headers: { ...subHeaders, 'x-cache': 'HIT' } });
    }

    ctx.waitUntil(recordAuditThrottled(env, request, url));

    const rng = forceRefresh ? null : mulberry32(fnv1a32(effectiveSeed));
    const wgNodes = wgReady && allowedProtos.has('awg') ? await buildWgNodes(wg, settings.wgCount, rng, awgMode, WG_CIDRS, wgV6Prefixes, priorityOnly) : [];
    const h2Nodes = mqReady && allowedProtos.has('h2') ? buildMasqueNodes(masque, 'h2', settings.masqueCount, rng, MASQUE_IPS, masqueV6Ips, MASQUE_SNIS, priorityOnly) : [];
    const h3Nodes = mqReady && allowedProtos.has('h3') ? buildMasqueNodes(masque, 'h3', settings.masqueCount, rng, MASQUE_IPS, masqueV6Ips, MASQUE_SNIS, priorityOnly) : [];
    // 先按协议与端口优先级交错排列再去重截断，避免 &max=N 饿死某一协议造成单协议孤立池
    const allWarp = dedupeNodes(interleaveProtocolNodes(wgNodes, h3Nodes, h2Nodes)).slice(0, maxNodes);
    if (!allWarp.length) return textResp('No nodes matched current query filters.', 400);

    const body = isYaml
        ? renderMihomoYaml(allWarp, probeUrl, rulesMode, enableIpv6, adBlock)
        : renderSubscriptionText(allWarp, subFormat, enableIpv6);
    if (etag) {
        if (SUB_CACHE.size >= SUB_CACHE_MAX_ENTRIES) SUB_CACHE.delete(SUB_CACHE.keys().next().value);
        SUB_CACHE.set(etag, body);
    }
    return new Response(body, { headers: { ...subHeaders, ...(etag ? { 'x-cache': 'MISS' } : {}) } });
}

async function recordAuditThrottled(env, request, url) {
    try {
        const prev = await env.KV.get(KV_KEYS.AUDIT, 'json');
        const now = Date.now();
        if (prev?.ts && now - prev.ts < AUDIT_THROTTLE_MS) return;
        const rawIp = request.headers.get('CF-Connecting-IP') || 'unknown';
        const ipMasked = rawIp.includes('.') ? rawIp.split('.').slice(0, 3).join('.') + '.*' : rawIp.split(':').slice(0, 3).join(':') + ':*';
        await env.KV.put(KV_KEYS.AUDIT, JSON.stringify({
            ts: now, time: new Date(now).toISOString(), ip: ipMasked,
            ua: String(request.headers.get('User-Agent') || '').slice(0, 80),
            query: url.search.replace(/token=[^&]+/, 'token=***'),
        }));
    } catch (e) {
        logEvent('error', 'audit_write_failed', { error: String(e?.message || e) });
    }
}

async function buildWgNodes(wg, targetCount, rng, awgMode, wgCidrs = WG_CIDRS, wgV6Prefixes = [], priorityOnly = false) {
    const secPorts = priorityOnly ? [] : WG_PORTS_SECONDARY;
    const slots = pickStratifiedWgSlots(wgCidrs, WG_PORTS_PRIORITY, secPorts, targetCount, rng);
    if (wgV6Prefixes.length) {
        const v6Count = Math.min(wgV6Prefixes.length, Math.max(1, Math.floor(targetCount / 8)));
        const prioPorts = shuffle(WG_PORTS_PRIORITY.slice(), rng);
        for (let i = 0; i < v6Count; i++) {
            const pfx = wgV6Prefixes[i % wgV6Prefixes.length];
            const mid = randInt(0, 0xffff, rng).toString(16);
            const tail = randInt(1, 0xfffe, rng).toString(16);
            const host = `${pfx}:${mid}::${tail}`;
            slots.push({ host, port: prioPorts[i % prioPorts.length], tier: 'priority', proto: 'AWG', v6: true, tail });
        }
    }
    const enc = new TextEncoder();
    const reserved = Array.isArray(wg.reserved) && wg.reserved.length === 3 ? wg.reserved : [0, 0, 0];
    return await Promise.all(slots.map(async (ep) => {
        const awgOpt = awgMode === 'off'
            ? null
            : computeAwgParams(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${wg.privateKey}|${ep.host}:${ep.port}|${awgMode}`))), awgMode);
        const name = ep.v6
            ? `AWG6-${ep.tail}-${ep.port}`
            : `AWG-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`;
        return {
            proto: 'awg', name,
            server: ep.host, port: ep.port, privateKey: wg.privateKey, peerPublicKey: wg.peerPublicKey,
            ipv4: wg.ipv4, ipv6: wg.ipv6, reserved, awgOpt,
        };
    }));
}

function buildMasqueNodes(mq, network, targetCount, rng, masqueIps = MASQUE_IPS, masqueV6Ips = [], masqueSnis = MASQUE_SNIS, priorityOnly = false) {
    const secPorts = priorityOnly ? [] : MASQUE_PORTS_SECONDARY;
    // H2 实测仅 443/8443 支持 TCP TLS + ALPN h2，且 162.159.198/199 两段避开 .0/.1/.255（使用 .2-.254）
    let slots;
    if (network === 'h2') {
        slots = pickStratifiedWgSlots(MASQUE_H2_CIDRS, MASQUE_H2_PORTS_PRIORITY, [], targetCount, rng)
            .map((ep) => {
                const parts = ep.host.split('.');
                const last = parseInt(parts[3], 10);
                const safeLast = (last <= 1 || last >= 255) ? randInt(2, 254, rng) : last;
                return { ...ep, host: `${parts[0]}.${parts[1]}.${parts[2]}.${safeLast}`, proto: 'MASQUE' };
            });
    } else {
        slots = pickStratifiedMasqueSlots(masqueIps, MASQUE_PORTS_PRIORITY, secPorts, targetCount, rng);
    }
    if (masqueV6Ips.length) {
        const v6Count = Math.min(masqueV6Ips.length, Math.max(1, Math.floor(targetCount / 4)));
        const v6BasePorts = network === 'h2' ? MASQUE_H2_PORTS_PRIORITY : MASQUE_PORTS_PRIORITY;
        const prioPorts = [v6BasePorts[0]].concat(shuffle(v6BasePorts.slice(1), rng));
        for (let i = 0; i < v6Count; i++) {
            const host = masqueV6Ips[i];
            slots.push({ host, port: prioPorts[i % prioPorts.length], tier: 'priority', proto: 'MASQUE', v6: true, idx: i + 1 });
        }
    }
    const prefix = network === 'h2' ? 'MASQUE_H2' : 'MASQUE_H3';
    const sniPool = network === 'h2' ? MASQUE_H2_SNIS : masqueSnis;
    const mqPriv = ensureSec1P256(mq.privateKey);
    const mqPub = normalizePemKey(mq.peerPublicKey);
    return slots.map((ep) => ({
        proto: network,
        name: ep.v6
            ? `${prefix}_V6-${ep.host.split(':').pop() || ep.idx}-${ep.port}`
            : `${prefix}-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`,
        server: ep.host, port: ep.port, privateKey: mqPriv, peerPublicKey: mqPub,
        ipv4: mq.ipv4, ipv6: mq.ipv6, uri: MASQUE_URI, sni: sniPool[randInt(0, sniPool.length - 1, rng)], network,
    }));
}

function nodePriorityRank(n) {
    if (n.proto === 'h2' && n.port === 443) return 0;
    if (n.proto === 'h3' && n.port === 443) return 0;
    if (n.proto === 'awg' && WG_PORTS_PRIORITY.includes(n.port)) return 0;
    if ((n.proto === 'h2' || n.proto === 'h3') && MASQUE_PORTS_PRIORITY.includes(n.port)) return 1;
    return 2;
}

function interleaveProtocolNodes(wgNodes, h3Nodes, h2Nodes) {
    const sortByRank = (list) => list.slice().sort((a, b) => nodePriorityRank(a) - nodePriorityRank(b));
    const buckets = [sortByRank(wgNodes), sortByRank(h3Nodes), sortByRank(h2Nodes)].filter((b) => b.length > 0);
    const out = [];
    let idx = 0;
    while (true) {
        let added = false;
        for (const b of buckets) {
            if (idx < b.length) {
                out.push(b[idx]);
                added = true;
            }
        }
        if (!added) break;
        idx++;
    }
    return out;
}

function dedupeNodes(nodes) {
    const seen = new Set();
    const out = [];
    for (const n of nodes) {
        if (!n || !n.server || !n.port) continue;
        const key = `${n.proto}|${String(n.server).toLowerCase()}|${n.port}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(n);
    }
    return out;
}

function normalizeSubFormat(raw) {
    const f = String(raw || 'mihomo').trim().toLowerCase();
    if (f === 'sr' || f === 'shadowrocket') return 'sr';
    if (f === 'wg' || f === 'wireguard') return 'wg';
    if (f === 'uri' || f === 'uris') return 'uri';
    return 'mihomo';
}

function formatHostPort(server, port) {
    const h = String(server || '').trim().replace(/^\[|\]$/g, '');
    return h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`;
}

function renderSubscriptionText(warpNodes, format, enableIpv6) {
    const nodes = dedupeNodes(warpNodes);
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

    const lines = [];
    for (const n of nodes) {
        const name = uniqueName(n.name);
        const hostPort = formatHostPort(n.server, n.port);
        if (n.proto === 'awg') {
            const bareV4 = String(n.ipv4 || '172.16.0.2').split('/')[0].trim() || '172.16.0.2';
            const bareV6 = enableIpv6 && n.ipv6 ? String(n.ipv6).split('/')[0].trim() : '';
            const address = bareV6 ? `${bareV4}/32,${bareV6}/128` : `${bareV4}/32`;
            const reserved = Array.isArray(n.reserved) && n.reserved.length === 3 ? n.reserved.join(',') : '0,0,0';
            lines.push(
                `wireguard://${encodeURIComponent(n.privateKey)}@${hostPort}?publicKey=${encodeURIComponent(n.peerPublicKey)}&address=${encodeURIComponent(address)}&mtu=1280&reserved=${encodeURIComponent(reserved)}&udp=1#${encodeURIComponent(name)}`
            );
        } else if (format !== 'wg') {
            const bareV4 = String(n.ipv4 || '172.16.0.2').split('/')[0].trim() || '172.16.0.2';
            const q = [
                `publicKey=${encodeURIComponent(n.peerPublicKey)}`,
                `privateKey=${encodeURIComponent(n.privateKey)}`,
                `ip=${encodeURIComponent(bareV4)}`,
                'mtu=1280',
                `dns=${encodeURIComponent('1.1.1.1,8.8.8.8')}`,
                'udp=1',
                'cc=bbr',
                `sni=${encodeURIComponent(n.sni)}`,
                `uri=${encodeURIComponent(n.uri || MASQUE_URI)}`,
            ];
            // Shadowrocket: 仅 H2 需要带 h2=1，H3（QUIC）不带
            if (n.network === 'h2') q.push('h2=1');
            lines.push(`masque://${hostPort}?${q.join('&')}#${encodeURIComponent(name)}`);
        }
    }
    const plain = lines.join('\n') + '\n';
    return format === 'uri' ? plain : bytesToB64(new TextEncoder().encode(plain));
}

function renderMihomoYaml(warpNodes, probeUrl, rulesMode, enableIpv6, adBlock) {
    warpNodes = dedupeNodes(warpNodes);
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

    const awgNodes = warpNodes.filter((n) => n.proto === 'awg');
    const h3Nodes = warpNodes.filter((n) => n.proto === 'h3');
    const h2Nodes = warpNodes.filter((n) => n.proto === 'h2');
    const awgNames = awgNodes.map((n) => n.name);
    const h3Names = h3Nodes.map((n) => n.name);
    const h2Names = h2Nodes.map((n) => n.name);
    const mqNames = [...h3Names, ...h2Names];
    // 故障转移与全部自动优先交错三协议，避免 UDP 被封锁时顺序耗尽所有 WG 节点才切到 TCP H2:443
    const balancedNames = interleaveProtocolNodes(awgNodes, h3Nodes, h2Nodes).map((n) => n.name);

    const proxyLines = [];
    for (const n of warpNodes) {
        if (n.proto === 'awg') {
            const wgAllowed = enableIpv6 ? `['0.0.0.0/0', '::/0']` : `['0.0.0.0/0']`;
            proxyLines.push(
                `  - name: ${yq(n.name)}`, `    type: wireguard`, `    server: ${yq(n.server)}`, `    port: ${n.port}`,
                `    ip: ${yq(n.ipv4)}`,
                ...(enableIpv6 && n.ipv6 ? [`    ipv6: ${yq(n.ipv6)}`] : []),
                `    public-key: ${yq(n.peerPublicKey)}`,
                `    private-key: ${yq(n.privateKey)}`, `    reserved: [${n.reserved.join(', ')}]`,
                `    allowed-ips: ${wgAllowed}`, `    udp: true`, `    mtu: 1280`,
                `    persistent-keepalive: 25`,
                `    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`,
                `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`,
            );
            if (n.awgOpt) {
                proxyLines.push(
                    `    amnezia-wg-option:`, `      jc: ${n.awgOpt.jc}`, `      jmin: ${n.awgOpt.jmin}`, `      jmax: ${n.awgOpt.jmax}`,
                    `      s1: 0`, `      s2: 0`, `      h1: 1`, `      h2: 2`, `      h3: 3`, `      h4: 4`,
                );
            }
        } else {
            const bareV4 = String(n.ipv4 || '172.16.0.2').split('/')[0].trim() || '172.16.0.2';
            const bareV6 = enableIpv6 && n.ipv6 ? String(n.ipv6).split('/')[0].trim() : '';
            proxyLines.push(
                `  - name: ${yq(n.name)}`, `    type: masque`, `    server: ${yq(n.server)}`, `    port: ${n.port}`,
                `    network: ${n.network === 'h3' ? 'quic' : n.network}`,
                `    uri: ${yq(n.uri || MASQUE_URI)}`,
                `    sni: ${yq(n.sni)}`,
                `    private-key: ${yq(n.privateKey)}`, `    public-key: ${yq(n.peerPublicKey)}`,
                `    ip: ${yq(bareV4)}`,
                ...(bareV6 ? [`    ipv6: ${yq(bareV6)}`] : []),
                `    congestion-controller: bbr`,
                ...(n.network === 'h3' ? [`    bbr-profile: standard`] : []),
                `    ip-stack:`, `      mode: auto`,
                `    handshake-timeout: 5`,
                `    mtu: 1280`, `    udp: true`,
                `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`,
            );
        }
    }

    const useCnRules = rulesMode !== 'minimal';
    const useAdBlock = useCnRules && adBlock;

    const groups = [];
    const mainRefs = ['⚡ 全部自动'];
    if (awgNames.length) mainRefs.push('⚡ AWG自动');
    if (h3Names.length) mainRefs.push('⚡ H3自动');
    if (h2Names.length) mainRefs.push('⚡ H2自动');
    if (h3Names.length && h2Names.length) mainRefs.push('⚡ MASQUE自动');
    mainRefs.push('🛟 故障转移');

    groups.push(`  - name: "🚀 节点选择"`, `    type: select`, `    proxies:`, ...[...mainRefs, ...balancedNames].map((x) => `      - ${yq(x)}`));
    groups.push(`  - name: "⚡ 全部自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 300`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: true`, `    proxies:`, ...balancedNames.map((x) => `      - ${yq(x)}`));
    if (awgNames.length) {
        groups.push(`  - name: "⚡ AWG自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 300`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: true`, `    proxies:`, ...awgNames.map((x) => `      - ${yq(x)}`));
    }
    if (h3Names.length) {
        groups.push(`  - name: "⚡ H3自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 300`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: true`, `    proxies:`, ...h3Names.map((x) => `      - ${yq(x)}`));
    }
    if (h2Names.length) {
        groups.push(`  - name: "⚡ H2自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 300`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: true`, `    proxies:`, ...h2Names.map((x) => `      - ${yq(x)}`));
    }
    if (h3Names.length && h2Names.length) {
        groups.push(`  - name: "⚡ MASQUE自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 300`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: true`, `    proxies:`, ...mqNames.map((x) => `      - ${yq(x)}`));
    }
    groups.push(`  - name: "🛟 故障转移"`, `    type: fallback`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 180`, `    timeout: 3500`, `    max-failed-times: 3`, `    lazy: true`, `    proxies:`, ...balancedNames.map((x) => `      - ${yq(x)}`));
    if (useAdBlock) {
        groups.push(`  - name: "🛡️ 广告拦截"`, `    type: select`, `    proxies:`, `      - REJECT`, `      - DIRECT`);
    }

    const rules = buildRuleSet(rulesMode, useAdBlock).map((line) => `  - ${line}`);
    const dnsPolicy = useCnRules ? [`  nameserver-policy:`, `    "geosite:private,cn":`, `      - https://223.5.5.5/dns-query`, `      - https://doh.pub/dns-query`] : [];

    return [
        `mixed-port: 7890`, `allow-lan: false`, `mode: rule`, `log-level: warning`, `ipv6: ${enableIpv6}`,
        `unified-delay: true`, `tcp-concurrent: true`, `keep-alive-idle: 600`, `keep-alive-interval: 30`, `find-process-mode: strict`,
        `profile:`, `  store-selected: true`, `  store-fake-ip: true`,
        `sniffer:`, `  enable: true`, `  parse-pure-ip: true`, `  override-destination: true`,
        `  sniff:`, `    HTTP:`, `      ports: [80, 8080-8880]`, `      override-destination: true`,
        `    TLS:`, `      ports: [443, 8443]`, `    QUIC:`, `      ports: [443, 8443]`,
        `  skip-domain:`, `    - "Mijia Cloud"`, `    - "+.push.apple.com"`,
        `  skip-dst-address:`,
        `    - 127.0.0.0/8`,
        `    - 10.0.0.0/8`,
        `    - 172.16.0.0/12`,
        `    - 192.168.0.0/16`,
        `    - 100.64.0.0/10`,
        `    - fc00::/7`,
        `    - fe80::/10`,
        `dns:`, `  enable: true`, `  ipv6: ${enableIpv6}`, `  cache-algorithm: arc`, `  enhanced-mode: fake-ip`,
        `  fake-ip-range: 198.18.0.1/16`,
        `  fake-ip-filter:`, `    - "*.lan"`, `    - "+.local"`, `    - "localhost.ptlogin2.qq.com"`,
        `    - "+.home.arpa"`, `    - "+.push.apple.com"`, `    - "+.stun.*.*"`,
        `    - "+.msftconnecttest.com"`, `    - "+.msftncsi.com"`,
        `    - "time.*.com"`, `    - "ntp.*.com"`, `    - "+.ntp.org"`, `    - "+.pool.ntp.org"`,
        ...(useCnRules ? [`    - "geosite:private"`] : []),
        `  respect-rules: true`,
        `  default-nameserver:`, `    - 223.5.5.5`, `    - 119.29.29.29`,
        `  proxy-server-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
        `  direct-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
        `  nameserver:`, `    - https://1.1.1.1/dns-query`, `    - https://8.8.8.8/dns-query`,
        ...dnsPolicy,
        `proxies:`, ...proxyLines, `proxy-groups:`, ...groups, `rules:`, ...rules, ``,
    ].join('\n');
}

/* ========================= 工具函数 ========================= */

function makeReqId() { return bytesToHex(crypto.getRandomValues(new Uint8Array(6))); }
function logEvent(level, event, fields = {}) {
    const line = JSON.stringify({ ts: new Date().toISOString(), app: APP_NAME, version: APP_VERSION, level, event, ...fields });
    if (level === 'error') console.error(line);
    else if (level === 'warn') console.warn(line);
    else console.log(line);
}
function yq(s) { return JSON.stringify(String(s ?? '')); }
function escHtml(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function clampInt(v, min, max, fallback) { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback; }
function bytesToHex(bytes) { return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''); }
function bytesToB64(bytes) { let bin = ''; for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }
function b64ToBytes(b64) { const bin = atob(b64); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
async function safeJson(req) {
    try {
        const cl = parseInt(req.headers.get('content-length') || '0', 10);
        if (cl > MAX_JSON_BYTES) return null;
        const text = await req.text();
        if (new TextEncoder().encode(text).byteLength > MAX_JSON_BYTES) return null;
        return JSON.parse(text);
    } catch { return null; }
}
async function safeJsonOptional(req) {
    try {
        const cl = parseInt(req.headers.get('content-length') || '0', 10);
        if (cl > MAX_JSON_BYTES) return null;
        const text = await req.text();
        if (!text.trim()) return {};
        if (new TextEncoder().encode(text).byteLength > MAX_JSON_BYTES) return null;
        return JSON.parse(text);
    } catch { return null; }
}
function textResp(body, status = 200) {
    return new Response(body, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS } });
}
function jsonResp(obj, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS, ...extraHeaders } });
}
/* ============================================================================
 *  前台公开页面：PacketPulse · 路由脉冲 v1.7.0（零门槛双难度 · 深度共享核心）
 * ============================================================================ */

function buildGameHtml(publicSeed, isCustomAdminPath) {
  const sharedEngineSrc = [
    fnv1a32.toString(),
    mulberry32.toString(),
    randInt.toString(),
    shuffle.toString(),
    pickStratifiedWgSlots.toString(),
    pickStratifiedMasqueSlots.toString(),
    computeAwgParams.toString(),
    buildRuleSet.toString(),
    matchIpv4Cidr.toString(),
    expandIpv6.toString(),
    classifyPacket.toString(),
  ].join('\n');

  const publicCfgJson = JSON.stringify({
    seed: publicSeed,
    version: APP_VERSION,
    wgCidrs: WG_CIDRS,
    wgV6Prefixes: WG_V6_PREFIXES,
    wgPrio: WG_PORTS_PRIORITY,
    wgSec: WG_PORTS_SECONDARY,
    mqIps: MASQUE_IPS,
    mqV6Ips: MASQUE_V6_IPS,
    mqPrio: MASQUE_PORTS_PRIORITY,
    mqSec: MASQUE_PORTS_SECONDARY,
    mqSnis: MASQUE_SNIS,
  });

  const defaultHintScript = isCustomAdminPath ? '' : `
(function(){
  var clicks = 0, clickT = null;
  $('verDot').addEventListener('click', function(){
    clicks += 1; clearTimeout(clickT); clickT = setTimeout(function(){ clicks = 0; }, 900);
    if (clicks >= 3) window.location.href = '/admin';
  });
  document.addEventListener('keydown', function(e){
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      window.location.href = '/admin';
    }
  });
})();`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>PacketPulse · 路由脉冲</title>
<style>
  :root{
    --bg:#050812;--panel:#0d1426;--line:rgba(148,163,184,0.16);--text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;
    --cyan:#38bdf8;--indigo:#818cf8;--purple:#c084fc;--green:#22c55e;--rose:#f43f5e;--amber:#f59e0b;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif;color:var(--text);background:radial-gradient(960px 540px at 14% -12%,rgba(56,189,248,0.15),transparent 60%),radial-gradient(800px 460px at 88% 0%,rgba(192,132,252,0.12),transparent 55%),var(--bg);transition:box-shadow .3s}
  body.overdrive{box-shadow:inset 0 0 90px rgba(192,132,252,0.24)}
  .wrap{max-width:1060px;margin:0 auto;padding:16px 14px 34px}
  .top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;flex-wrap:wrap}
  .brand{display:flex;align-items:center;gap:12px}
  .logo{width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--cyan),var(--purple));color:#04111d;box-shadow:0 8px 24px rgba(56,189,248,0.32)}
  .title{font-size:20px;font-weight:800;letter-spacing:-0.02em;margin:0}
  .sub{font-size:12px;color:var(--muted)}
  .top-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .pill{font-family:ui-monospace,monospace;font-size:11px;padding:4px 10px;border-radius:999px;background:rgba(13,20,38,0.88);border:1px solid var(--line);color:var(--muted)}
  .pill strong{color:var(--cyan)}
  .bar-row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap;align-items:center;justify-content:space-between}
  .seg{display:flex;gap:5px;flex:0 0 auto}
  .seg-btn{padding:7px 14px;font-size:12px;font-weight:700;border-radius:10px;background:rgba(13,20,38,0.82);color:var(--muted);border:1px solid var(--line);cursor:pointer;transition:all .15s;white-space:nowrap}
  .seg-btn.active{background:linear-gradient(135deg,rgba(56,189,248,0.22),rgba(129,140,248,0.22));color:#e0f2fe;border-color:rgba(56,189,248,0.55)}
  .seg-btn.hard.active{background:linear-gradient(135deg,rgba(245,158,11,0.22),rgba(244,63,94,0.22));color:#fde68a;border-color:rgba(245,158,11,0.55)}
  .grid{display:grid;grid-template-columns:1.6fr 1fr;gap:14px;align-items:start}
  .panel{background:linear-gradient(180deg,rgba(20,30,52,0.74),rgba(13,20,38,0.92));border:1px solid var(--line);border-radius:16px;padding:14px;box-shadow:0 16px 40px rgba(0,0,0,0.35)}
  .hud{display:grid;grid-template-columns:repeat(5,1fr);gap:7px;margin-bottom:8px}
  .kpi{background:rgba(5,8,18,0.62);border:1px solid var(--line);border-radius:10px;padding:7px 5px;text-align:center}
  .kpi .k{font-size:10px;color:var(--dim)}
  .kpi .v{font-family:ui-monospace,monospace;font-size:16px;font-weight:700;margin-top:1px}
  .fever-wrap{height:5px;border-radius:99px;background:rgba(148,163,184,0.14);overflow:hidden;margin-bottom:10px}
  .fever-fill{height:100%;width:0%;background:linear-gradient(90deg,var(--cyan),var(--indigo),var(--purple));transition:width .16s ease}
  .stage-box{position:relative;border-radius:14px;overflow:hidden;border:1px solid var(--line);background:#060a16;margin-bottom:10px;touch-action:none}
  canvas{display:block;width:100%;height:350px}
  .wave-banner{position:absolute;top:10px;left:50%;transform:translateX(-50%);padding:4px 12px;border-radius:999px;font-size:11px;font-weight:700;pointer-events:none;background:rgba(245,158,11,0.24);border:1px solid rgba(245,158,11,0.6);color:#fde68a}
  .overlay{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:22px;text-align:center;background:rgba(5,8,18,0.84);backdrop-filter:blur(5px)}
  .overlay h2{margin:0 0 8px;font-size:23px;background:linear-gradient(90deg,var(--cyan),var(--purple));-webkit-background-clip:text;background-clip:text;color:transparent}
  .overlay p{margin:0 0 12px;font-size:13px;color:var(--muted);max-width:420px;line-height:1.65}
  .guide-row{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-bottom:14px;font-size:12px}
  .g-chip{padding:4px 10px;border-radius:999px;border:1px solid var(--line);background:rgba(13,20,38,0.85)}
  .ov-stats{font-family:ui-monospace,monospace;font-size:12px;color:#cbd5e1;background:rgba(13,20,38,0.85);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin-bottom:14px;white-space:pre-line;line-height:1.65;max-width:390px;width:100%}
  .ov-btns{display:flex;gap:8px;flex-wrap:wrap;justify-content:center}
  .controls{display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:8px}
  button{border:0;border-radius:12px;padding:12px 8px;font-size:13px;font-weight:700;cursor:pointer;transition:transform .08s,filter .15s,box-shadow .2s;color:#05131f}
  button:hover:not(:disabled){filter:brightness(1.1)} button:active:not(:disabled){transform:translateY(1px)} button:disabled{opacity:0.35;cursor:not-allowed}
  button .subk{display:block;font-size:10px;font-weight:500;opacity:0.8;margin-top:2px}
  .btn-start{background:linear-gradient(135deg,var(--cyan),#0ea5e9);padding:12px 28px;font-size:14px}
  .btn-sec{background:rgba(51,65,85,0.75);color:var(--text);border:1px solid var(--line);padding:11px 16px;font-size:13px}
  .btn-icon{background:rgba(13,20,38,0.85);color:var(--text);border:1px solid var(--line);padding:5px 10px;border-radius:999px;font-size:12px}
  .btn-direct{background:rgba(34,197,94,0.16);color:#86efac;border:1.5px solid rgba(34,197,94,0.45)}
  .btn-warp{background:rgba(56,189,248,0.16);color:#7dd3fc;border:1.5px solid rgba(56,189,248,0.45)}
  .btn-reject{background:rgba(244,63,94,0.16);color:#fda4af;border:1.5px solid rgba(244,63,94,0.45)}
  .btn-shield{background:rgba(245,158,11,0.16);color:#fcd34d;border:1.5px solid rgba(245,158,11,0.45)}
  @keyframes pulseHint{0%,100%{transform:scale(1);box-shadow:0 0 0 0 rgba(255,255,255,0.45)}50%{transform:scale(1.04);box-shadow:0 0 0 7px rgba(255,255,255,0)}}
  button.guide{animation:pulseHint 0.9s infinite;filter:brightness(1.28)}
  .feed{font-family:ui-monospace,monospace;font-size:12px;margin-top:9px;padding:8px 11px;border-radius:10px;background:rgba(5,8,18,0.58);border:1px solid var(--line);min-height:36px;color:var(--muted)}
  .side-title{font-size:12px;font-weight:700;margin:0 0 7px;display:flex;align-items:center;justify-content:space-between;color:var(--text)}
  .rule-list{list-style:none;padding:0;margin:0 0 12px;display:flex;flex-direction:column;gap:4px}
  .rule-item{font-family:ui-monospace,monospace;font-size:10.5px;padding:4px 8px;border-radius:7px;background:rgba(5,8,18,0.55);border:1px solid var(--line);color:var(--muted);transition:all .14s}
  .rule-item.hit{border-color:var(--cyan);background:rgba(56,189,248,0.16);color:#e0f2fe}
  .node-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:12px}
  .node{font-family:ui-monospace,monospace;font-size:10px;padding:6px 7px;border-radius:8px;background:rgba(5,8,18,0.55);border:1px solid var(--line);color:var(--muted);transition:all .16s;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .node.prio{border-color:rgba(56,189,248,0.34)}
  .node.v6{border-color:rgba(192,132,252,0.42)}
  .node.active{border-color:var(--cyan);background:rgba(56,189,248,0.22);color:#fff;transform:scale(1.03)}
  .node-bar{height:3px;border-radius:99px;background:rgba(148,163,184,0.16);margin-top:4px;overflow:hidden}
  .node-bar i{display:block;height:100%;background:linear-gradient(90deg,var(--green),var(--cyan));width:10%;transition:width .2s}
  .ach-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:5px;margin-bottom:10px}
  .ach{font-size:10px;text-align:center;padding:5px 3px;border-radius:8px;border:1px solid var(--line);background:rgba(5,8,18,0.5);color:var(--dim)}
  .ach.on{border-color:rgba(245,158,11,0.55);background:rgba(245,158,11,0.14);color:#fde68a}
  .engine-tag{font-family:ui-monospace,monospace;font-size:10px;color:var(--dim);padding:6px 8px;border-radius:8px;background:rgba(5,8,18,0.5);border:1px dashed var(--line)}
  .footer{margin-top:14px;text-align:center;font-size:11px;color:var(--dim);user-select:none}
  .hide{display:none!important}
  @media (max-width:860px){.grid{grid-template-columns:1fr}.controls{grid-template-columns:1fr 1fr}canvas{height:300px}.hud{grid-template-columns:repeat(3,1fr)}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></div>
      <div>
        <h1 class="title">PacketPulse · 路由脉冲</h1>
        <div class="sub">直连 ZeroWARP 双栈路由内核 · 11 个核心算法实时同步驱动</div>
      </div>
    </div>
    <div class="top-right">
      <span class="pill">SEED: <strong id="seedLabel">-</strong></span>
      <button id="btnSound" class="btn-icon" onclick="toggleSound()">🔊 音效开</button>
    </div>
  </header>

  <div class="grid">
    <section class="panel">
      <div class="bar-row">
        <span class="pill">⚡ 街机闯关 · 唯一模式</span>
        <div class="seg">
          <button id="diffEasy" class="seg-btn active" onclick="setDiff('easy')">🐣 轻松图标</button>
          <button id="diffHard" class="seg-btn hard" onclick="setDiff('hard')">🧠 硬核 ×1.5</button>
        </div>
      </div>

      <div class="hud">
        <div class="kpi"><div class="k">得分</div><div class="v" id="hScore" style="color:var(--cyan)">0</div></div>
        <div class="kpi"><div class="k">最高</div><div class="v" id="hBest">0</div></div>
        <div class="kpi"><div class="k">连击</div><div class="v" id="hCombo" style="color:var(--green)">0</div></div>
        <div class="kpi"><div class="k">干扰盾</div><div class="v" id="hShield" style="color:var(--amber)">0</div></div>
        <div class="kpi"><div class="k">生命</div><div class="v" id="hLives" style="color:var(--rose)">♥♥♥♥</div></div>
      </div>
      <div class="fever-wrap"><div id="feverBar" class="fever-fill"></div></div>

      <div class="stage-box" id="stageBox">
        <canvas id="cv" width="620" height="350"></canvas>
        <div id="waveBanner" class="wave-banner hide">干扰波来袭！</div>
        <div id="overlay" class="overlay">
          <h2 id="ovTitle">PacketPulse · 路由闯关</h2>
          <p id="ovDesc">把掉下来的信号卡片送进对应出口，实时体验真实 IPv4/IPv6 分流规则：</p>
          <div class="guide-row">
            <span class="g-chip" style="border-color:rgba(34,197,94,0.45);color:#86efac">🏠🇨🇳 局域网/国内 → 绿</span>
            <span class="g-chip" style="border-color:rgba(56,189,248,0.45);color:#7dd3fc">🌍 海外网站 → 蓝</span>
            <span class="g-chip" style="border-color:rgba(244,63,94,0.45);color:#fda4af">🚫 弹窗广告 → 红</span>
            <span class="g-chip" style="border-color:rgba(245,158,11,0.45);color:#fcd34d">⚡ 干扰波 → 黄盾</span>
          </div>
          <div id="ovStats" class="ov-stats hide"></div>
          <div class="ov-btns">
            <button id="ovBtn" class="btn-start" onclick="startGame()">开始游戏</button>
            <button id="shareBtn" class="btn-sec hide" onclick="copyShare()">复制战绩卡片</button>
          </div>
        </div>
      </div>

      <div class="controls">
        <button id="bDirect" class="btn-direct" onclick="fireGate('DIRECT')" disabled>🏠 放行回家<span class="subk">家里/国内 · A/←</span></button>
        <button id="bWarp" class="btn-warp" onclick="fireGate('WARP')" disabled>🚀 走快隧道<span class="subk">海外网站 · S/↓</span></button>
        <button id="bReject" class="btn-reject" onclick="fireGate('REJECT')" disabled>🗑️ 丢掉广告<span class="subk">广告追踪 · D/→</span></button>
        <button id="bShield" class="btn-shield" onclick="fireShield()" disabled>🛡️ 开盾弹飞<span class="subk">干扰波 · Space</span></button>
      </div>

      <div id="feed" class="feed">前 4 题有发光按钮提示，手机上也可以直接在画布上左 / 下 / 右 / 上滑动</div>
    </section>

    <aside class="panel">
      <div class="side-title"><span>底层真实分流规则</span><span id="stagePill" class="pill">Stage 1</span></div>
      <ul id="ruleList" class="rule-list"></ul>

      <div class="side-title"><span>双栈隧道节点池 (IPv4/v6)</span><span class="pill" id="awgPill">AWG -</span></div>
      <div id="nodeGrid" class="node-grid"></div>

      <div class="side-title"><span>成就徽章</span><span class="pill" id="achCount">0/6</span></div>
      <div id="achGrid" class="ach-grid"></div>

      <div id="engineTag" class="engine-tag">Kernel Sync: 11 pure functions active</div>
    </aside>
  </div>

  <div class="footer">PacketPulse <span id="verDot">v${APP_VERSION}</span> · Zero External Assets · Unified ZeroWARP Kernel</div>
</div>

<script>
// ===== 与 Worker 后端完全共享的 11 个纯函数（单一真相源） =====
${sharedEngineSrc}

var PUB = ${publicCfgJson};
var $ = function(id){ return document.getElementById(id); };
var cv = $('cv'), ctx = cv.getContext('2d');

var PKT_DICT = {
  lan: [
    ['客厅路由器', '192.168.1.1'],
    ['书房 NAS 网盘', '192.168.31.20'],
    ['智能家居中枢', '10.0.0.12'],
    ['局域网虚拟机', '172.16.8.15'],
    ['异地组网设备', '100.64.0.9'],
    ['本机本地服务', '127.0.0.1:7890'],
    ['IPv6 本地回环', '::1'],
    ['IPv6 私有网段', 'fc00::12'],
    ['IPv6 链路本地', 'fe80::1a2b']
  ],
  cn: [
    ['B站视频', 'bilibili.com'], ['淘宝购物', 'taobao.com'], ['京东商城', 'jd.com'],
    ['微信消息', 'weixin.qq.com'], ['百度搜索', 'baidu.com'], ['知乎问答', 'zhihu.com'],
    ['抖音视频', 'douyin.com'], ['阿里云盘', 'aliyun.com'], ['美团外卖', 'meituan.com']
  ],
  cnDns: ['223.5.5.5', '223.6.6.6', '119.29.29.29', '114.114.114.114'],
  fg: [
    ['GitHub 代码', 'github.com'], ['ChatGPT 助手', 'openai.com'], ['YouTube 视频', 'youtube.com'],
    ['Google 搜索', 'google.com'], ['X 动态', 'x.com'], ['Reddit 社区', 'reddit.com'],
    ['Discord 语音', 'discord.com'], ['维基百科', 'wikipedia.org'], ['Docker 镜像', 'docker.com']
  ],
  fgDns: ['1.1.1.1', '8.8.8.8', '9.9.9.9'],
  ad: [
    ['弹窗推广', 'doubleclick.net'], ['追踪信标', 'googlesyndication.com'],
    ['广告联盟', 'googleadservices.com'], ['统计脚本', 'adservice.google.com'],
    ['信息流广告', 'taboola.com'], ['横幅广告', 'criteo.com']
  ],
  sub: ['www', 'api', 'cdn', 'm', 'img', 'app', 'edge'],
  adSub: ['ads', 'track', 'pixel', 'beacon', 'stat']
};

var ACH_DEFS = [
  { id: 'first', icon: '🎯', name: '首战告捷' },
  { id: 'combo10', icon: '🔥', name: '十连斩' },
  { id: 'fever', icon: '⚡', name: '狂热模式' },
  { id: 'shield3', icon: '🛡️', name: '护盾大师' },
  { id: 'nohit3', icon: '💎', name: '零漏防线' },
  { id: 'hard', icon: '🧠', name: '硬核玩家' }
];

var store = { best: {}, ach: {}, totalOk: 0, sound: true, diff: 'easy' };
try {
  var saved = JSON.parse(localStorage.getItem('pp_state_v3') || '{}');
  if (saved && typeof saved === 'object') {
    store.best = saved.best || {}; store.ach = saved.ach || {};
    store.totalOk = saved.totalOk || 0;
    if (typeof saved.sound === 'boolean') store.sound = saved.sound;
    if (saved.diff === 'hard' || saved.diff === 'easy') store.diff = saved.diff;
  }
} catch(e) {}
function saveStore(){ try { localStorage.setItem('pp_state_v3', JSON.stringify(store)); } catch(e) {} }

var audioCtx = null;
function ensureAudio(){
  if (!store.sound) return null;
  if (!audioCtx) { var AC = window.AudioContext || window.webkitAudioContext; if (AC) audioCtx = new AC(); }
  if (audioCtx && audioCtx.state === 'suspended') audioCtx.resume();
  return audioCtx;
}
function beep(freq, dur, type, vol, endFreq){
  var ac = ensureAudio(); if (!ac) return;
  var now = ac.currentTime, osc = ac.createOscillator(), gain = ac.createGain();
  osc.type = type || 'sine'; osc.frequency.setValueAtTime(freq, now);
  if (endFreq) osc.frequency.exponentialRampToValueAtTime(endFreq, now + dur);
  gain.gain.setValueAtTime(vol || 0.08, now); gain.gain.exponentialRampToValueAtTime(0.001, now + dur);
  osc.connect(gain); gain.connect(ac.destination); osc.start(now); osc.stop(now + dur + 0.02);
}
function toggleSound(){ store.sound = !store.sound; saveStore(); $('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音'; }

var G = {
  diff: store.diff, running: false, score: 0, combo: 0, maxCombo: 0,
  lives: 4, shield: 0, maxShield: 5, baseShield: 5, overdrive: false, stage: 1,
  rulesMode: 'cn', adBlock: false, rules: [], rng: null,
  allSlots: [], slotLoad: [], pkt: null, pktBorn: 0, floodLeft: 0, tutLeft: 0, pauseUntil: 0,
  recent: [], okCount: 0, missCount: 0, reactSum: 0, deflectCount: 0, errByKind: {},
  beams: [], parts: [], texts: [], lastTs: 0, raf: 0, flashRule: '', shake: 0, lastShare: ''
};

function rRect(x, y, w, h, r){
  ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
}

function setDiff(d){
  if (G.running) return; G.diff = d; store.diff = d; saveStore();
  $('diffEasy').classList.toggle('active', d === 'easy');
  $('diffHard').classList.toggle('active', d === 'hard');
  initEngine(); draw();
}

function bestKey(){ return 'arcade_' + G.diff; }

function genPacket(allowedKinds, rng){
  for (var a = 0; a < 8; a++) {
    var kind = allowedKinds[randInt(0, allowedKinds.length - 1, rng)];
    var pkt = null;
    if (kind === 'private') {
      var item = PKT_DICT.lan[randInt(0, PKT_DICT.lan.length - 1, rng)];
      var h = item[1];
      if (h === '192.168.1.1') h = '192.168.' + randInt(0, 1, rng) + '.' + randInt(1, 254, rng);
      else if (h === '10.0.0.12') h = '10.' + randInt(0, 20, rng) + '.0.' + randInt(1, 254, rng);
      else if (h === '172.16.8.15') h = '172.' + randInt(16, 31, rng) + '.' + randInt(1, 50, rng) + '.' + randInt(1, 254, rng);
      else if (h === '100.64.0.9') h = '100.' + randInt(64, 127, rng) + '.0.' + randInt(1, 254, rng);
      pkt = { kind: 'private', friendly: item[0], icon: '🏠', host: h, proto: h.indexOf(':') !== -1 ? 'IPv6 LAN' : 'LAN' };
    } else if (kind === 'cn') {
      var cn = PKT_DICT.cn[randInt(0, PKT_DICT.cn.length - 1, rng)];
      var cs = PKT_DICT.sub[randInt(0, PKT_DICT.sub.length - 1, rng)];
      pkt = { kind: 'cn', friendly: cn[0], icon: '🇨🇳', host: cs + '.' + cn[1], proto: 'CN' };
    } else if (kind === 'ip_cn') {
      pkt = { kind: 'ip_cn', friendly: '国内公共 DNS', icon: '🇨🇳', host: PKT_DICT.cnDns[randInt(0, PKT_DICT.cnDns.length - 1, rng)] + ':53', proto: 'DNS' };
    } else if (kind === 'ad') {
      var ad = PKT_DICT.ad[randInt(0, PKT_DICT.ad.length - 1, rng)];
      var as = PKT_DICT.adSub[randInt(0, PKT_DICT.adSub.length - 1, rng)];
      pkt = { kind: 'ad', friendly: ad[0], icon: '🚫', host: as + '-' + randInt(1, 9, rng) + '.' + ad[1], proto: 'AD' };
    } else {
      var r = randInt(0, 9, rng);
      if (r === 0 && G.diff === 'hard') {
        pkt = { kind: 'foreign', friendly: '海外公网 IP', icon: '🌍', host: '172.' + (randInt(0, 1, rng) ? '32' : '15') + '.' + randInt(1, 250, rng) + '.' + randInt(1, 250, rng), proto: 'TRAP' };
      } else if (r === 1 && G.diff === 'hard') {
        pkt = { kind: 'foreign', friendly: '海外公网 IP', icon: '🌍', host: '100.' + (randInt(0, 1, rng) ? '128' : '63') + '.' + randInt(1, 250, rng) + '.' + randInt(1, 250, rng), proto: 'TRAP' };
      } else if (r === 2) {
        pkt = { kind: 'foreign', friendly: '海外加密 DNS', icon: '🌍', host: PKT_DICT.fgDns[randInt(0, PKT_DICT.fgDns.length - 1, rng)] + ':53', proto: 'DNS' };
      } else if (r === 3 && PUB.mqV6Ips && PUB.mqV6Ips.length) {
        pkt = { kind: 'foreign', friendly: '海外 IPv6 站点', icon: '🌍', host: PUB.mqV6Ips[randInt(0, PUB.mqV6Ips.length - 1, rng)], proto: 'IPv6' };
      } else {
        var fg = PKT_DICT.fg[randInt(0, PKT_DICT.fg.length - 1, rng)];
        var fs = PKT_DICT.sub[randInt(0, PKT_DICT.sub.length - 1, rng)];
        pkt = { kind: 'foreign', friendly: fg[0], icon: '🌍', host: fs + '.' + fg[1], proto: 'INTL' };
      }
    }
    if (G.recent.indexOf(pkt.friendly) === -1 || a === 7) {
      G.recent.push(pkt.friendly);
      if (G.recent.length > 4) G.recent.shift();
      return pkt;
    }
  }
}

function clearGuides(){
  ['bDirect','bWarp','bReject','bShield'].forEach(function(id){ $(id).classList.remove('guide'); });
}

function applyGuideForCurrent(){
  clearGuides();
  if (!G.running || !G.pkt || G.diff !== 'easy' || G.tutLeft <= 0) return;
  if (G.pkt.dpi) $('bShield').classList.add('guide');
  else {
    var exp = classifyPacket(G.pkt, G.rules);
    if (exp.action === 'DIRECT') $('bDirect').classList.add('guide');
    else if (exp.action === 'WARP') $('bWarp').classList.add('guide');
    else $('bReject').classList.add('guide');
  }
}

function initEngine(){
  var h = fnv1a32(PUB.seed);
  G.rng = mulberry32(h);
  var wgSlots = pickStratifiedWgSlots(PUB.wgCidrs, PUB.wgPrio, PUB.wgSec, 3, G.rng);
  var mqSlots = pickStratifiedMasqueSlots(PUB.mqIps, PUB.mqPrio, PUB.mqSec, 3, G.rng);
  var v6Wg = PUB.wgV6Prefixes.length ? [{
    host: PUB.wgV6Prefixes[0] + ':' + randInt(0, 65535, G.rng).toString(16) + '::' + randInt(1, 65534, G.rng).toString(16),
    port: PUB.wgPrio[0], tier: 'priority', proto: 'AWG6', v6: true
  }] : [];
  var v6Mq = PUB.mqV6Ips.length ? [{
    host: PUB.mqV6Ips[randInt(0, PUB.mqV6Ips.length - 1, G.rng)],
    port: PUB.mqPrio[0], tier: 'priority', proto: 'MQ6', v6: true
  }] : [];
  G.allSlots = wgSlots.concat(v6Wg, mqSlots, v6Mq);
  G.slotLoad = G.allSlots.map(function(_, i){ return 15 + (h >>> (i * 2)) % 25; });
  var awg = computeAwgParams([h & 255, (h >>> 8) & 255, (h >>> 16) & 255], 'balanced');
  G.baseShield = awg ? awg.jc : 4;
  G.maxShield = G.baseShield; G.shield = G.baseShield;
  $('seedLabel').textContent = PUB.seed.slice(-6) + ' · ' + h.toString(16).slice(0, 6);
  $('awgPill').textContent = awg ? ('jc=' + awg.jc + ' ' + awg.jmin + '-' + awg.jmax) : 'AWG off';
  $('diffEasy').classList.toggle('active', G.diff === 'easy');
  $('diffHard').classList.toggle('active', G.diff === 'hard');
  renderSlots(-1); renderAch();
  applyStageRules(1);
  updateHud();
}

function unlockAch(id){
  if (store.ach[id]) return;
  store.ach[id] = true; saveStore(); renderAch();
  var found = ACH_DEFS.filter(function(a){ return a.id === id; })[0];
  if (found) addFloat(cv.width / 2, 70, '🏆 ' + found.name, '#fde68a');
}

function renderAch(){
  var box = $('achGrid'); box.textContent = ''; var cnt = 0;
  for (var i = 0; i < ACH_DEFS.length; i++) {
    var a = ACH_DEFS[i], on = !!store.ach[a.id]; if (on) cnt++;
    var d = document.createElement('div'); d.className = 'ach' + (on ? ' on' : '');
    d.title = a.name; d.textContent = a.icon + ' ' + a.name.slice(0, 2);
    box.appendChild(d);
  }
  $('achCount').textContent = cnt + '/' + ACH_DEFS.length;
}

function applyStageRules(st){
  G.stage = st;
  if (st === 1) { G.rulesMode = 'cn'; G.adBlock = false; $('stagePill').textContent = 'Stage 1 · 放行与隧道'; }
  else if (st === 2) { G.rulesMode = 'cn'; G.adBlock = true; $('stagePill').textContent = 'Stage 2 · 解锁拦广告'; }
  else { G.rulesMode = 'cn'; G.adBlock = true; $('stagePill').textContent = 'Stage ' + st + ' · 完整防御'; }
  G.rules = buildRuleSet(G.rulesMode, G.adBlock);
  var ul = $('ruleList'); ul.textContent = '';
  for (var i = 0; i < G.rules.length; i++) {
    var line = G.rules[i];
    if (line.indexOf('IP-CIDR') === 0 && line !== 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve' && line !== 'IP-CIDR6,fc00::/7,DIRECT,no-resolve') continue;
    var li = document.createElement('li');
    li.className = 'rule-item' + (line === G.flashRule ? ' hit' : '');
    li.textContent = line.replace('🚀 节点选择', 'TUNNEL').replace('🛡️ 广告拦截', 'BLOCK');
    ul.appendChild(li);
  }
}

function renderSlots(activeIdx){
  var box = $('nodeGrid'); box.textContent = '';
  for (var i = 0; i < G.allSlots.length; i++) {
    var s = G.allSlots[i];
    var d = document.createElement('div');
    d.className = 'node' + (s.tier === 'priority' ? ' prio' : '') + (s.v6 ? ' v6' : '') + (i === activeIdx ? ' active' : '');
    var t1 = document.createElement('div');
    var label = s.v6
      ? ((s.proto === 'AWG6' ? 'WG6 ' : 'MQ6 ') + s.host.split(':').pop() + ':' + s.port)
      : ((s.proto === 'AWG' ? 'AWG ' : 'MQ ') + s.host.split('.').slice(-2).join('.') + ':' + s.port);
    t1.textContent = (s.tier === 'priority' ? '⚡ ' : '• ') + label;
    t1.title = s.host + ':' + s.port + (PUB.mqSnis && s.proto.indexOf('MQ') === 0 ? ' (SNI: ' + PUB.mqSnis[0] + ')' : '');
    var bar = document.createElement('div'); bar.className = 'node-bar';
    var fill = document.createElement('i'); fill.style.width = Math.min(100, G.slotLoad[i] || 15) + '%';
    bar.appendChild(fill); d.appendChild(t1); d.appendChild(bar); box.appendChild(d);
  }
}

function setFeed(msg, col){ var f = $('feed'); f.textContent = msg; f.style.color = col || 'var(--muted)'; }

function updateHud(){
  $('hScore').textContent = String(G.score);
  $('hBest').textContent = String(store.best[bestKey()] || 0);
  $('hCombo').textContent = G.overdrive ? (G.combo + ' ×2') : String(G.combo);
  $('hShield').textContent = G.shield + '/' + G.maxShield;
  $('hLives').textContent = G.lives > 0 ? Array(G.lives + 1).join('♥') : '0';
  $('feverBar').style.width = Math.min(100, G.combo * 10) + '%';
  document.body.classList.toggle('overdrive', G.overdrive);
}

function spawnPkt(){
  if (G.floodLeft > 0) {
    G.floodLeft -= 1;
    $('waveBanner').textContent = '干扰波来袭！剩余 ' + (G.floodLeft + 1);
    $('waveBanner').classList.remove('hide');
    G.pkt = { kind: 'dpi', friendly: '干扰探测波', icon: '⚡', host: 'FLOOD PROBE', proto: 'WAVE', dpi: true, gold: false, y: 30, speed: 68 + Math.min(48, G.combo * 2) };
    G.pktBorn = performance.now(); applyGuideForCurrent(); return;
  }
  $('waveBanner').classList.add('hide');
  var isDpi = G.stage >= 3 && G.rng() < 0.16;
  var base = (G.diff === 'easy' ? 38 : 54) + (G.stage - 1) * 9 + Math.min(60, G.combo * 2.4);
  if (G.tutLeft > 0 && G.diff === 'easy') base = 32;
  if (isDpi) {
    G.pkt = { kind: 'dpi', friendly: '干扰探测波', icon: '⚡', host: 'SCANNER PROBE', proto: 'ALERT', dpi: true, gold: false, y: 30, speed: base };
  } else {
    var kinds = G.stage === 1 ? ['private', 'cn', 'foreign'] : ['private', 'cn', 'ip_cn', 'foreign', 'ad'];
    var pick = genPacket(kinds, G.rng);
    var gold = G.rng() < 0.12;
    G.pkt = { kind: pick.kind, friendly: pick.friendly, icon: pick.icon, host: pick.host, proto: pick.proto, dpi: false, gold: gold, y: 30, speed: gold ? base * 1.1 : base };
  }
  G.pktBorn = performance.now();
  applyGuideForCurrent();
}

function burst(x, y, col, count){
  for (var i = 0; i < count; i++) {
    var ang = Math.random() * Math.PI * 2, spd = 40 + Math.random() * 140;
    G.parts.push({ x: x, y: y, vx: Math.cos(ang) * spd, vy: Math.sin(ang) * spd, col: col, life: 1, r: 2 + Math.random() * 3 });
  }
}
function addFloat(x, y, txt, col){ G.texts.push({ x: x, y: y, txt: txt, col: col, life: 1 }); }
function spawnBeam(tx, col){ G.beams.push({ x1: cv.width / 2, y1: cv.height - 56, x2: tx, y2: cv.height - 10, color: col, life: 1 }); }

function startGame(){
  ensureAudio(); initEngine();
  G.running = true; G.score = 0; G.combo = 0; G.maxCombo = 0; G.lives = 4;
  G.overdrive = false; G.floodLeft = 0; G.tutLeft = (G.diff === 'easy') ? 4 : 0;
  G.pauseUntil = 0; G.recent = [];
  G.okCount = 0; G.missCount = 0; G.reactSum = 0; G.deflectCount = 0; G.errByKind = {};
  G.beams = []; G.parts = []; G.texts = []; G.flashRule = ''; G.shake = 0;
  if (G.diff === 'hard') unlockAch('hard');
  $('overlay').classList.add('hide'); $('ovStats').classList.add('hide'); $('shareBtn').classList.add('hide');
  ['bDirect','bWarp','bReject','bShield'].forEach(function(id){ $(id).disabled = false; });
  updateHud(); spawnPkt(); beep(440, 0.08, 'sine', 0.06, 660);
  setFeed(G.diff === 'easy' ? '跟着发光按钮或看卡片图标点就好！' : '硬核模式：纯地址挑战（含 IPv6），得分 ×1.5', 'var(--cyan)');
  G.lastTs = performance.now(); cancelAnimationFrame(G.raf); G.raf = requestAnimationFrame(loop);
}

function addScore(pts){
  G.score += pts;
  var bk = bestKey();
  if (G.score > (store.best[bk] || 0)) { store.best[bk] = G.score; saveStore(); }
  var tgt = G.score >= 150 ? 3 : (G.score >= 60 ? 2 : 1);
  if (tgt !== G.stage) {
    applyStageRules(tgt); beep(523, 0.14, 'triangle', 0.07, 784);
    addFloat(cv.width / 2, 105, tgt === 2 ? '新关卡：解锁丢广告 🗑️' : '新关卡：解锁干扰波 🛡️', '#f59e0b');
  }
}

function friendlyAction(a){ return a === 'DIRECT' ? '绿(放行回家)' : (a === 'WARP' ? '蓝(走快隧道)' : '红(丢掉广告)'); }

function handleMiss(reason, kind){
  G.combo = 0; G.overdrive = false; G.maxShield = G.baseShield; if (G.shield > G.maxShield) G.shield = G.maxShield;
  G.missCount += 1; G.shake = 10; clearGuides();
  if (kind) G.errByKind[kind] = (G.errByKind[kind] || 0) + 1;
  beep(200, 0.16, 'sawtooth', 0.06, 95);
  burst(cv.width / 2, G.pkt ? G.pkt.y : 160, '#f43f5e', 12);
  setFeed('✗ ' + reason, 'var(--rose)');
  G.pkt = null; G.pauseUntil = performance.now() + 620;
  G.lives -= 1; updateHud();
  if (G.lives <= 0) endGame();
}

function onSuccess(label, col, bonusPts, idxForSlot){
  var react = Math.round(performance.now() - G.pktBorn);
  G.reactSum += react; G.okCount += 1; store.totalOk += 1; G.combo += 1;
  if (G.tutLeft > 0) G.tutLeft -= 1;
  if (G.combo > G.maxCombo) G.maxCombo = G.combo;
  if (G.combo >= 10 && !G.overdrive) {
    G.overdrive = true; G.maxShield = G.baseShield + 2; G.shield = Math.min(G.maxShield, G.shield + 1);
    beep(523, 0.25, 'triangle', 0.09, 1046); addFloat(cv.width / 2, 95, '狂热双倍 ×2!', '#c084fc'); unlockAch('fever');
  }
  if (G.combo >= 10) unlockAch('combo10');
  if (G.stage >= 3 && G.missCount === 0) unlockAch('nohit3');
  if (G.combo % 5 === 0 && G.shield < G.maxShield) { G.shield += 1; addFloat(cv.width / 2, 148, '+1 干扰盾', '#fcd34d'); }

  var mult = (G.overdrive ? 2 : 1) * (G.diff === 'hard' ? 1.5 : 1);
  var pts = Math.round((10 + Math.min(20, G.combo * 2) + bonusPts) * mult);
  addScore(pts);
  var pitch = 360 + Math.min(480, G.combo * 24);
  beep(pitch, 0.08, 'sine', 0.06, pitch * 1.18);
  burst(cv.width / 2, G.pkt ? G.pkt.y : 160, col, G.pkt && G.pkt.gold ? 20 : 10);
  addFloat(cv.width / 2, G.pkt ? G.pkt.y - 16 : 120, '+' + pts, col);
  if (typeof idxForSlot === 'number') { G.slotLoad[idxForSlot] = Math.min(100, (G.slotLoad[idxForSlot] || 15) + 18); renderSlots(idxForSlot); }
  saveStore(); updateHud();
  if (G.okCount > 0 && G.okCount % 16 === 0 && G.stage >= 3 && G.floodLeft === 0) {
    G.floodLeft = 3; addFloat(cv.width / 2, 120, '干扰波突袭!', '#f59e0b');
  }
  setFeed('✓ ' + label, col);
  spawnPkt();
}

function fireGate(choice){
  if (!G.running || !G.pkt) return;
  if (G.pkt.dpi) { handleMiss('这是橙色干扰波，按 [空格 / 开盾弹飞]！', 'dpi'); return; }
  var isV6 = G.pkt.host.indexOf(':') !== -1 && !/^\d{1,3}(\.\d{1,3}){3}:/.test(G.pkt.host);
  var v6Norm = isV6 ? expandIpv6(G.pkt.host) : null;
  var res = classifyPacket(G.pkt, G.rules);
  G.flashRule = res.rule; applyStageRules(G.stage);
  var tx = choice === 'DIRECT' ? cv.width * 0.2 : (choice === 'WARP' ? cv.width * 0.5 : cv.width * 0.8);
  var col = choice === 'DIRECT' ? '#22c55e' : (choice === 'WARP' ? '#38bdf8' : '#f43f5e');
  spawnBeam(tx, col);
  if (choice === res.action) {
    var bonus = G.pkt.gold ? 15 : 0;
    var slotIdx = null;
    if (choice === 'WARP') { slotIdx = randInt(0, G.allSlots.length - 1, G.rng); if (G.allSlots[slotIdx].tier === 'priority') bonus += 5; }
    var kernelNote = v6Norm
      ? ('expandIpv6() [' + v6Norm.slice(0, 2).join(':') + '::] + classifyPacket()')
      : (/^\d/.test(G.pkt.host) ? 'matchIpv4Cidr() + classifyPacket()' : 'classifyPacket()');
    $('engineTag').textContent = '内核执行：' + kernelNote + (choice === 'WARP' ? ' + pickStratified()' : '');
    onSuccess(G.pkt.friendly + ' → ' + res.rule.replace('🚀 节点选择', 'TUNNEL'), col, bonus, slotIdx);
  } else {
    handleMiss(G.pkt.friendly + '（' + G.pkt.host + '）应该点 ' + friendlyAction(res.action), G.pkt.kind);
  }
}

function fireShield(){
  if (!G.running || !G.pkt) return;
  if (G.shield <= 0) { setFeed('干扰盾用完了，连击 5 次可自动补充', 'var(--amber)'); beep(160, 0.08, 'square', 0.04); return; }
  G.shield -= 1;
  if (G.pkt.dpi) {
    G.deflectCount += 1; if (G.deflectCount >= 3) unlockAch('shield3');
    spawnBeam(cv.width * 0.5, '#f59e0b'); beep(620, 0.16, 'triangle', 0.08, 280);
    $('engineTag').textContent = '内核执行：computeAwgParams() 释放干扰包';
    if (G.floodLeft === 0 && G.stage >= 3 && G.lives < 5) G.lives = Math.min(5, G.lives + 1);
    onSuccess('成功弹飞干扰波！', '#f59e0b', 20, null);
  } else {
    beep(300, 0.07, 'triangle', 0.04, 180); setFeed('释放了一次空盾（只有橙色干扰波才需要开盾）', 'var(--muted)'); updateHud();
  }
}

function endGame(){
  G.running = false; cancelAnimationFrame(G.raf); clearGuides();
  $('waveBanner').classList.add('hide');
  ['bDirect','bWarp','bReject','bShield'].forEach(function(id){ $(id).disabled = true; });
  unlockAch('first');
  var total = G.okCount + G.missCount;
  var acc = total ? Math.round((G.okCount / total) * 100) : 0;
  var avg = G.okCount ? Math.round(G.reactSum / G.okCount) : 0;
  var names = { private: '家里设备', cn: '国内网站', ip_cn: '国内DNS', foreign: '海外网站', ad: '弹窗广告', dpi: '干扰波' };
  var worst = '无', maxE = 0;
  Object.keys(G.errByKind).forEach(function(k){ if (G.errByKind[k] > maxE) { maxE = G.errByKind[k]; worst = names[k] || k; } });

  $('ovTitle').textContent = '防线休息一下 · 本局结束';
  $('ovDesc').textContent = (G.diff === 'easy' ? '轻松图标' : '硬核纯地址') + ' · 街机闯关 Stage ' + G.stage;
  $('ovStats').textContent = '得分: ' + G.score + '  |  最高: ' + (store.best[bestKey()] || 0) + '\\n准确率: ' + acc + '%  |  最高连击: ' + G.maxCombo + '  |  平均反应: ' + avg + 'ms\\n最容易点错: ' + worst;
  $('ovStats').classList.remove('hide'); $('ovBtn').textContent = '再来一局';
  G.lastShare = 'PacketPulse [' + G.diff.toUpperCase() + ' Stage ' + G.stage + '] ' + G.score + '分 · ' + acc + '% · ' + G.maxCombo + '连击';
  $('shareBtn').classList.remove('hide'); $('overlay').classList.remove('hide');
}

async function copyShare(){
  try { await navigator.clipboard.writeText(G.lastShare); $('shareBtn').textContent = '已复制 ✓'; setTimeout(function(){ $('shareBtn').textContent = '复制战绩卡片'; }, 1800); }
  catch(e) { setFeed(G.lastShare, 'var(--cyan)'); }
}

function loop(ts){
  if (!G.running) return;
  var dt = Math.min(0.05, (ts - G.lastTs) / 1000); G.lastTs = ts;
  for (var li = 0; li < G.slotLoad.length; li++) G.slotLoad[li] = Math.max(8, G.slotLoad[li] - 12 * dt);
  if (G.pauseUntil > 0 && ts >= G.pauseUntil) { G.pauseUntil = 0; spawnPkt(); }
  if (G.pkt) {
    G.pkt.y += G.pkt.speed * dt;
    if (G.pkt.y >= cv.height - 68) {
      if (G.pkt.dpi) handleMiss('干扰波撞上防线了！下次按空格开盾', 'dpi');
      else handleMiss('漏接了 ' + G.pkt.friendly + '（' + G.pkt.host + '）', G.pkt.kind);
    }
  }
  for (var pi = G.parts.length - 1; pi >= 0; pi--) {
    var pt = G.parts[pi]; pt.x += pt.vx * dt; pt.y += pt.vy * dt; pt.life -= 2.2 * dt;
    if (pt.life <= 0) G.parts.splice(pi, 1);
  }
  for (var ti = G.texts.length - 1; ti >= 0; ti--) {
    var tx = G.texts[ti]; tx.y -= 38 * dt; tx.life -= 1.4 * dt;
    if (tx.life <= 0) G.texts.splice(ti, 1);
  }
  draw();
  if (G.running) G.raf = requestAnimationFrame(loop);
}

function colorForPkt(p){
  if (p.dpi) return '#f59e0b';
  if (G.diff === 'hard') return p.gold ? '#fde047' : '#38bdf8';
  if (p.kind === 'private' || p.kind === 'cn' || p.kind === 'ip_cn') return '#22c55e';
  if (p.kind === 'ad') return '#f43f5e';
  return '#38bdf8';
}

function draw(){
  var w = cv.width, h = cv.height;
  ctx.save();
  if (G.shake > 0) { ctx.translate((Math.random() - 0.5) * G.shake, (Math.random() - 0.5) * G.shake); G.shake *= 0.8; if (G.shake < 0.4) G.shake = 0; }
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = G.overdrive ? 'rgba(192,132,252,0.12)' : 'rgba(148,163,184,0.07)'; ctx.lineWidth = 1;
  for (var x = 0; x < w; x += 40) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
  for (var y = 0; y < h; y += 40) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }

  ctx.strokeStyle = G.overdrive ? 'rgba(192,132,252,0.42)' : 'rgba(56,189,248,0.28)'; ctx.lineWidth = 3; ctx.setLineDash([8, 8]);
  ctx.beginPath(); ctx.moveTo(w / 2, 0); ctx.lineTo(w / 2, h - 56); ctx.stroke(); ctx.setLineDash([]);

  var gates = [
    { x: w * 0.2, label: '🏠 放行', col: '#22c55e' },
    { x: w * 0.5, label: '🚀 隧道', col: '#38bdf8' },
    { x: w * 0.8, label: '🗑️ 丢弃', col: '#f43f5e' }
  ];
  for (var i = 0; i < gates.length; i++) {
    var g = gates[i]; ctx.strokeStyle = g.col; ctx.fillStyle = 'rgba(13,20,38,0.92)'; ctx.lineWidth = 2;
    rRect(g.x - 56, h - 42, 112, 30, 8); ctx.fill(); ctx.stroke();
    ctx.fillStyle = g.col; ctx.font = 'bold 12px system-ui,sans-serif'; ctx.textAlign = 'center'; ctx.fillText(g.label, g.x, h - 22);
  }

  for (var bi = G.beams.length - 1; bi >= 0; bi--) {
    var bm = G.beams[bi]; ctx.strokeStyle = bm.color; ctx.globalAlpha = bm.life; ctx.lineWidth = 4 * bm.life;
    ctx.beginPath(); ctx.moveTo(bm.x1, bm.y1); ctx.lineTo(bm.x2, bm.y2); ctx.stroke();
    ctx.globalAlpha = 1; bm.life -= 0.08; if (bm.life <= 0) G.beams.splice(bi, 1);
  }
  for (var pi = 0; pi < G.parts.length; pi++) {
    var pt = G.parts[pi]; ctx.globalAlpha = Math.max(0, pt.life); ctx.fillStyle = pt.col;
    ctx.beginPath(); ctx.arc(pt.x, pt.y, pt.r, 0, Math.PI * 2); ctx.fill();
  }
  ctx.globalAlpha = 1;

  if (G.pkt) {
    var p = G.pkt, stroke = colorForPkt(p);
    var easy = G.diff === 'easy';
    var topText = easy ? (p.icon + ' ' + p.friendly) : (p.gold ? '★ PRIORITY BONUS ★' : p.proto);
    var mainText = p.host;
    var bw = Math.min(380, Math.max(200, Math.max(topText.length * 14, mainText.length * 9) + 46));
    var bh = easy ? 56 : 46;
    ctx.fillStyle = p.dpi ? 'rgba(245,158,11,0.22)' : 'rgba(13,20,38,0.96)';
    ctx.strokeStyle = stroke; ctx.lineWidth = (p.dpi || p.gold || easy) ? 2.6 : 1.8;
    rRect(w / 2 - bw / 2, p.y - bh / 2, bw, bh, 14); ctx.fill(); ctx.stroke();
    ctx.textAlign = 'center';
    if (easy) {
      ctx.fillStyle = '#f8fafc'; ctx.font = 'bold 17px system-ui,sans-serif'; ctx.fillText(topText, w / 2, p.y - 4);
      ctx.fillStyle = '#94a3b8'; ctx.font = '11px ui-monospace,monospace'; ctx.fillText(mainText, w / 2, p.y + 16);
    } else {
      ctx.fillStyle = p.dpi ? '#fcd34d' : (p.gold ? '#fef08a' : '#7dd3fc'); ctx.font = 'bold 10px ui-monospace,monospace'; ctx.fillText(topText, w / 2, p.y - 6);
      ctx.fillStyle = '#f8fafc'; ctx.font = 'bold 14px ui-monospace,monospace'; ctx.fillText(mainText, w / 2, p.y + 13);
    }
  }

  for (var ti = 0; ti < G.texts.length; ti++) {
    var tx = G.texts[ti]; ctx.globalAlpha = Math.max(0, tx.life); ctx.fillStyle = tx.col;
    ctx.font = 'bold 14px system-ui,sans-serif'; ctx.textAlign = 'center'; ctx.fillText(tx.txt, tx.x, tx.y);
  }
  ctx.globalAlpha = 1; ctx.restore();
}

var touchStart = null;
$('stageBox').addEventListener('touchstart', function(e){
  if (!G.running || !e.touches.length) return;
  touchStart = { x: e.touches[0].clientX, y: e.touches[0].clientY };
}, { passive: true });
$('stageBox').addEventListener('touchend', function(e){
  if (!G.running || !touchStart || !e.changedTouches.length) return;
  var dx = e.changedTouches[0].clientX - touchStart.x, dy = e.changedTouches[0].clientY - touchStart.y;
  touchStart = null;
  if (Math.abs(dx) < 28 && Math.abs(dy) < 28) return;
  if (Math.abs(dx) > Math.abs(dy)) fireGate(dx < 0 ? 'DIRECT' : 'REJECT');
  else if (dy > 0) fireGate('WARP');
  else fireShield();
}, { passive: true });

document.addEventListener('keydown', function(e){
  if (!G.running) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); startGame(); }
    return;
  }
  var k = e.key.toLowerCase();
  if (k === '1' || k === 'a' || e.key === 'ArrowLeft') fireGate('DIRECT');
  else if (k === '2' || k === 's' || e.key === 'ArrowDown') fireGate('WARP');
  else if (k === '3' || k === 'd' || e.key === 'ArrowRight') fireGate('REJECT');
  else if (e.key === ' ' || e.key === 'ArrowUp') { e.preventDefault(); fireShield(); }
});
${defaultHintScript}

$('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音';
initEngine(); draw();
</script>
</body>
</html>`;
}

/* ============================================================================
 *  隐藏后台管理面板（/admin 或 env.ADMIN_PATH）
 * ============================================================================ */

function buildAdminHtml(adminPath) {
    return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZeroWARP · 管理控制台</title>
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
    background:radial-gradient(900px 480px at 15% -10%,rgba(56,189,248,0.14),transparent 60%),radial-gradient(760px 420px at 88% 0%,rgba(129,140,248,0.12),transparent 55%),var(--bg);
    color:var(--text);line-height:1.5;padding:24px 16px 48px;-webkit-font-smoothing:antialiased;
  }
  .wrap{max-width:920px;margin:0 auto} .hide{display:none!important}
  .login-wrap{min-height:calc(100vh - 96px);display:flex;align-items:center;justify-content:center}
  .login-card{width:100%;max-width:400px;background:linear-gradient(180deg,rgba(22,32,54,0.92),rgba(15,23,42,0.96));border:1px solid var(--line-strong);border-radius:18px;padding:32px 28px;box-shadow:var(--shadow)}
  .brand-mark{width:44px;height:44px;border-radius:12px;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#061322;margin-bottom:14px;box-shadow:0 8px 24px rgba(56,189,248,0.28)}
  .brand-mark.sm{width:34px;height:34px;border-radius:10px;margin-bottom:0}
  .login-card h1{font-size:20px;margin:0 0 6px} .login-card p{margin:0 0 22px;color:var(--muted);font-size:13px}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px 20px;flex-wrap:wrap}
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
          <h1>ZeroWARP <span class="ver-tag">v${APP_VERSION}</span></h1>
          <div class="sub-brand">前台街机 · 默认去广告 · 统一引擎 · 全量加固 · 原生邮件运维</div>
        </div>
      </div>
      <div class="row">
        <a class="btn-link sec" href="/">返回前台小游戏</a>
        <button class="sec" onclick="logout(true)">下线全部设备</button>
        <button class="sec" onclick="logout(false)">退出登录</button>
      </div>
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
      <div class="field-label">主订阅链接 <span class="tag">默认开启 🛡️ 广告拦截（可切换放行）</span> · 支持 ETag / 304</div>
      <div class="input-group">
        <input id="subUrl" type="text" readonly aria-label="主订阅链接">
        <button id="copySub" onclick="copyUrl('subUrl','copySub')">复制链接</button>
      </div>
      <div class="row" style="margin-bottom:12px">
        <a id="openClash" class="btn-link" href="#">一键导入 Clash / Mihomo</a>
        <a id="openClashMeta" class="btn-link sec" href="#">唤起 Clash Meta (安卓)</a>
      </div>
      <div class="field-label">离线极简备用链接 · <code>&amp;rules=minimal</code></div>
      <div class="input-group" style="margin-bottom:10px">
        <input id="subMinimal" type="text" readonly aria-label="极简订阅链接">
        <button id="copyMin" class="sec" onclick="copyUrl('subMinimal','copyMin')">复制备用</button>
      </div>
      <div class="field-label">Shadowrocket / 通用 URI 订阅 · <code>&amp;format=sr</code>（v2rayN 纯 WG 可换 <code>&amp;format=wg</code>）</div>
      <div class="input-group" style="margin-bottom:4px">
        <input id="subSr" type="text" readonly aria-label="Shadowrocket 订阅链接">
        <button id="copySr" class="sec" onclick="copyUrl('subSr','copySr')">复制 SR</button>
      </div>
      <div class="chips"><span class="chip">&amp;format=sr|wg|uri</span><span class="chip">&amp;tier=priority</span><span class="chip">&amp;ads=0|1</span><span class="chip">&amp;proto=awg,h3</span><span class="chip">&amp;awg=off|balanced|strong</span><span class="chip">&amp;ipv6=0</span><span class="chip">&amp;refresh=1</span></div>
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
          <div class="field-label">功能开关</div>
          <div class="check-row">
            <label class="check-item"><input id="adBlock" type="checkbox">默认去广告</label>
            <label class="check-item"><input id="enableIpv6" type="checkbox">IPv6 双栈</label>
            <label class="check-item"><input id="autoRotate" type="checkbox">6h 自动换 IP</label>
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
      <textarea id="backupJson" placeholder="点击“读取到文本框”查看备份，或在此粘贴导出的 JSON 进行恢复（兼容 v2–v5 备份）"></textarea>
    </section>

    <div class="footer">ZeroWARP v${APP_VERSION} · 管理入口 ${escHtml(adminPath)} · 凭证仅存于私有 KV</div>
  </div>
</div>

<div id="toast" role="status" aria-live="polite"></div>

<script>
var $ = function(id){ return document.getElementById(id); };
var toastTimer = null;

function toast(msg, kind){
  var el = $('toast'); el.textContent = msg; el.className = 'show' + (kind ? ' ' + kind : '');
  clearTimeout(toastTimer); toastTimer = setTimeout(function(){ el.className = ''; }, 3200);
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
  var rawW = parseInt($('wgCount').value, 10);
  var rawM = parseInt($('masqueCount').value, 10);
  var w = Number.isFinite(rawW) ? Math.max(1, Math.min(32, rawW)) : 16;
  var m = Number.isFinite(rawM) ? Math.max(1, Math.min(28, rawM)) : 8;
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
    $('subUrl').value = mainUrl; $('subMinimal').value = d.urls.minimal; $('subSr').value = d.urls.sr;
    $('openClash').href = 'clash://install-config?url=' + encodeURIComponent(mainUrl) + '&name=ZeroWARP';
    $('openClashMeta').href = 'clashmeta://install-config?url=' + encodeURIComponent(mainUrl) + '&name=ZeroWARP';
    var s = d.settings || {}; var ps = Array.isArray(s.protos) ? s.protos : ['awg','h2','h3'];
    $('protoAwg').checked = ps.indexOf('awg') !== -1;
    $('protoH2').checked = ps.indexOf('h2') !== -1;
    $('protoH3').checked = ps.indexOf('h3') !== -1;
    $('awgMode').value = (s.awgMode === 'strong' || s.awgMode === 'off') ? s.awgMode : 'balanced';
    $('rulesMode').value = s.rulesMode === 'minimal' ? 'minimal' : 'cn';
    $('adBlock').checked = s.adBlock !== false;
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
async function logout(all){
  if (all && !confirm('确定吊销全部已登录设备的后台会话吗？')) return;
  try { await api('/api/logout', { method: 'POST', body: JSON.stringify({ all: !!all }) }); toast(all ? '已下线全部设备' : '已退出登录', 'ok'); } catch(e) { toast(e.message, 'err'); }
  await loadStatus();
}
async function reg(type){
  var map = { all: 'btnRegAll', wg: 'btnRegWg', masque: 'btnRegMq' }; var btn = $(map[type]);
  ['btnRegAll','btnRegWg','btnRegMq'].forEach(function(id){ if(id !== map[type]) $(id).disabled = true; });
  setBusy(btn, true, '注册中...');
  try {
    var d = await api('/api/register', { method: 'POST', body: JSON.stringify({ type: type }) });
    if (d.partial) toast('部分成功（已保留已完成凭证）：' + (d.error || '另一项失败'), 'err');
    else toast('注册完成并已写入 KV', 'ok');
    await loadStatus();
  }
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
        protos: protos, awgMode: $('awgMode').value, rulesMode: $('rulesMode').value,
        adBlock: $('adBlock').checked, enableIpv6: $('enableIpv6').checked, autoRotate: $('autoRotate').checked,
        probeUrl: $('probeUrl').value.trim(), wgCount: $('wgCount').value, masqueCount: $('masqueCount').value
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
  } catch (e) { setBadge($('diagBadge'), false, '检测失败'); toast('体检失败：' + e.message, 'err'); }
  finally { setBusy(btn, false); }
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
}