// 无限书库账号后端：Cloudflare Worker
// 注册（邮箱验证码 + 用户名 + 密码）/ 用户名或邮箱+密码登录 / 邮箱验证码登录（备用、找回密码）
// Brevo 发信 + 长期 session + 用户数据（最近看过/收藏/进度）
// Bindings: KV = CODES, D1 = DB
// Secrets/env: BREVO_API_KEY, MAIL_FROM（已在 Brevo 验证的发件邮箱，如 mloyve@vip.qq.com）

const ALLOWED_ORIGINS = new Set([
  "https://book.whiimy.dpdns.org",
]);

function isAllowedOrigin(origin) {
  if (!origin) return false;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  // 本地测试源：localhost / 127.0.0.1 任意端口
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
  if (isAllowedOrigin(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function json(request, body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(request),
    },
  });
}

function err(request, status, code, message) {
  return json(request, { ok: false, error: code, message }, status);
}

async function readJson(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : null;
  } catch {
    return null;
  }
}

function normalizeEmail(raw) {
  if (typeof raw !== "string") return null;
  const email = raw.trim().toLowerCase();
  if (email.length > 254) return null;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) ? email : null;
}

function normalizeUsername(raw) {
  if (typeof raw !== "string") return null;
  const name = raw.trim();
  // 3-20 位，中文/字母/数字/下划线
  return /^[\p{Script=Han}A-Za-z0-9_]{3,20}$/u.test(name) ? name : null;
}

function validPassword(raw) {
  return typeof raw === "string" && raw.length >= 8 && raw.length <= 128;
}

const enc = new TextEncoder();

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

function randomCode() {
  const n = crypto.getRandomValues(new Uint32Array(1))[0] % 1000000;
  return String(n).padStart(6, "0");
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---------- 密码哈希：PBKDF2-SHA256，迭代 100000，加盐，只存 salt+hash ----------
const PBKDF2_ITERATIONS = 100000;

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

async function hashPassword(password, saltHex) {
  const salt = saltHex ? hexToBytes(saltHex)
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key, 256);
  return { salt: toHex(salt.buffer ?? salt), hash: toHex(bits) };
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyPassword(password, saltHex, expectedHash) {
  if (!saltHex || !expectedHash) return false;
  const { hash } = await hashPassword(password, saltHex);
  return timingSafeEqual(hash, expectedHash);
}

// 中国时区日期串，用于“每天上限”
function chinaDateStr(now = Date.now()) {
  return new Date(now + 8 * 3600 * 1000).toISOString().slice(0, 10);
}

function mailConfigured(env) {
  return Boolean(env.BREVO_API_KEY && env.MAIL_FROM);
}

// Brevo Transactional Email 发信 https://developers.brevo.com/reference/sendtransacemail
async function sendCodeEmail(env, email, code) {
  const resp = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": env.BREVO_API_KEY,
      "Content-Type": "application/json",
      "Accept": "application/json",
    },
    body: JSON.stringify({
      sender: { name: "Wuxian Shuku", email: env.MAIL_FROM },
      to: [{ email }],
      subject: `【无限书库】验证码 ${code}`,
      textContent: `您好，\n\n您正在注册/登录无限书库，验证码是：${code}\n验证码 5 分钟内有效，请勿泄露给他人。\n\n如果不是您本人操作，请忽略这封邮件。\n\n无限书库`,
      htmlContent: `<div style="font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;color:#1d1d1f;line-height:1.7"><p>您好，</p><p>您正在注册/登录无限书库，验证码是：</p><p style="font-size:32px;font-weight:700;letter-spacing:6px;margin:16px 0">${code}</p><p>验证码 5 分钟内有效，请勿泄露给他人。</p><p style="color:#6e6e73">如果不是您本人操作，请忽略这封邮件。</p><p>无限书库</p></div>`,
    }),
  });
  let data = null;
  try { data = await resp.json(); } catch { /* 非 JSON 按失败处理 */ }
  if (!resp.ok) {
    throw new Error(`brevo http ${resp.status}: ${data && (data.message || data.code) || ""}`);
  }
  return data;
}

// ---------- 限频（KV 计数，发送成功后才计数） ----------
const LIMITS = {
  cooldownSec: 60,      // 同邮箱 60 秒内只能发 1 条
  emailPerDay: 10,      // 同邮箱每天上限
  ipPerHour: 20,        // 同 IP 每小时上限
  ipPerDay: 50,         // 同 IP 每天上限
  codeTtlSec: 300,      // 验证码 5 分钟
  maxAttempts: 5,       // 验证码最多试 5 次
};

async function kvCount(env, key) {
  const v = await env.CODES.get(key);
  return v ? parseInt(v, 10) || 0 : 0;
}

async function handleSendCode(request, env) {
  const body = await readJson(request);
  const email = body && normalizeEmail(body.email);
  if (!email) return err(request, 400, "invalid_email", "邮箱格式不正确");

  if (!mailConfigured(env)) {
    return err(request, 503, "mail_not_configured",
      "邮件服务尚未配置（缺 BREVO_API_KEY / MAIL_FROM），验证码未发送");
  }

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const today = chinaDateStr();
  const hourKey = `ip:${ip}:${today}:${new Date(Date.now() + 8 * 3600e3).getUTCHours()}`;
  const ipDayKey = `ipday:${ip}:${today}`;
  const emailDayKey = `emailday:${email}:${today}`;

  if (await env.CODES.get(`cd:${email}`)) {
    return err(request, 429, "too_frequent", "发送太频繁，请 60 秒后再试");
  }
  if ((await kvCount(env, emailDayKey)) >= LIMITS.emailPerDay) {
    return err(request, 429, "email_daily_limit", "该邮箱今日验证码次数已达上限");
  }
  if ((await kvCount(env, hourKey)) >= LIMITS.ipPerHour ||
      (await kvCount(env, ipDayKey)) >= LIMITS.ipPerDay) {
    return err(request, 429, "ip_limit", "请求太频繁，请稍后再试");
  }

  const code = randomCode();
  try {
    await sendCodeEmail(env, email, code);
  } catch (e) {
    console.error("send mail failed", e && e.message);
    return err(request, 502, "mail_send_failed", `验证码邮件发送失败，请稍后再试（${e && e.message || e}）`);
  }

  // 发送成功后才写验证码与计数，避免失败占用额度
  const codeHash = await sha256Hex(`${email}:${code}`);
  await Promise.all([
    env.CODES.put(`code:${email}`,
      JSON.stringify({ hash: codeHash, attempts: 0, exp: Date.now() + LIMITS.codeTtlSec * 1000 }),
      { expirationTtl: LIMITS.codeTtlSec }),
    env.CODES.put(`cd:${email}`, "1", { expirationTtl: LIMITS.cooldownSec }),
    env.CODES.put(emailDayKey, String((await kvCount(env, emailDayKey)) + 1),
      { expirationTtl: 2 * 86400 }),
    env.CODES.put(hourKey, String((await kvCount(env, hourKey)) + 1),
      { expirationTtl: 2 * 3600 }),
    env.CODES.put(ipDayKey, String((await kvCount(env, ipDayKey)) + 1),
      { expirationTtl: 2 * 86400 }),
  ]);

  return json(request, { ok: true, message: "验证码已发送到邮箱", expiresIn: LIMITS.codeTtlSec });
}

// ---------- 用户数据 ----------
function emptyData() {
  return { recent: [], favorites: [], progress: {} };
}

function sanitizeData(raw) {
  if (!raw || typeof raw !== "object") return null;
  const idList = (v) => {
    if (!Array.isArray(v)) return null;
    const out = [];
    for (const x of v.slice(0, 200)) {
      const n = Number(x);
      if (Number.isInteger(n) && n > 0 && !out.includes(n)) out.push(n);
    }
    return out;
  };
  const recent = idList(raw.recent ?? []);
  const favorites = idList(raw.favorites ?? []);
  if (recent === null || favorites === null) return null;
  const progress = {};
  if (raw.progress != null) {
    if (typeof raw.progress !== "object" || Array.isArray(raw.progress)) return null;
    for (const [k, v] of Object.entries(raw.progress).slice(0, 500)) {
      const id = Number(k);
      const pct = Number(v);
      if (Number.isInteger(id) && id > 0 && Number.isFinite(pct)) {
        progress[String(id)] = Math.max(0, Math.min(100, Math.round(pct * 10) / 10));
      }
    }
  }
  return { recent, favorites, progress };
}

async function getUserData(env, userId) {
  const row = await env.DB.prepare(
    "SELECT data FROM user_data WHERE user_id = ?",
  ).bind(userId).first();
  if (!row) return emptyData();
  try {
    return sanitizeData(JSON.parse(row.data)) || emptyData();
  } catch {
    return emptyData();
  }
}

async function putUserData(env, userId, data) {
  await env.DB.prepare(
    `INSERT INTO user_data (user_id, data, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
  ).bind(userId, JSON.stringify(data), Date.now()).run();
}

// ---------- session ----------
const SESSION_TTL_MS = 90 * 86400 * 1000; // 90 天

async function createSession(env, userId) {
  const token = randomToken();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
  ).bind(await sha256Hex(token), userId, now, now + SESSION_TTL_MS, now).run();
  return { token, expiresAt: now + SESSION_TTL_MS };
}

// 校验 Bearer token；临近过期（30 天内）自动续期到 90 天，免重复登录
async function authUser(request, env) {
  const header = request.headers.get("Authorization") || "";
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const tokenHash = await sha256Hex(m[1].trim());
  const row = await env.DB.prepare(
    `SELECT s.expires_at AS expires_at, u.id AS id, u.email AS email,
            u.username AS username, u.created_at AS created_at
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`,
  ).bind(tokenHash).first();
  if (!row) return null;
  const now = Date.now();
  if (row.expires_at <= now) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }
  let expiresAt = row.expires_at;
  if (expiresAt - now < 30 * 86400 * 1000) {
    expiresAt = now + SESSION_TTL_MS;
    await env.DB.prepare(
      "UPDATE sessions SET expires_at = ?, last_seen_at = ? WHERE token_hash = ?",
    ).bind(expiresAt, now, tokenHash).run();
  } else {
    await env.DB.prepare(
      "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
    ).bind(now, tokenHash).run();
  }
  return {
    user: publicUser(row),
    expiresAt,
    tokenHash,
  };
}

function publicUser(row) {
  return {
    id: row.id,
    email: row.email,
    username: row.username || null,
    createdAt: row.created_at,
  };
}

async function loginResponse(request, env, user) {
  const session = await createSession(env, user.id);
  const data = await getUserData(env, user.id);
  return json(request, {
    ok: true,
    token: session.token,
    expiresAt: session.expiresAt,
    user: publicUser(user),
    data,
  });
}

// 校验邮箱验证码；成功返回 null 并消费验证码，失败返回 {status, code, message}
async function verifyEmailCode(env, email, code) {
  const raw = await env.CODES.get(`code:${email}`);
  if (!raw) return { status: 401, code: "code_expired", message: "验证码已过期，请重新获取" };
  let saved;
  try { saved = JSON.parse(raw); } catch { saved = null; }
  if (!saved || saved.exp <= Date.now()) {
    await env.CODES.delete(`code:${email}`);
    return { status: 401, code: "code_expired", message: "验证码已过期，请重新获取" };
  }
  if (saved.attempts >= LIMITS.maxAttempts) {
    await env.CODES.delete(`code:${email}`);
    return { status: 429, code: "too_many_attempts", message: "尝试次数过多，请重新获取验证码" };
  }
  const hash = await sha256Hex(`${email}:${code}`);
  if (hash !== saved.hash) {
    saved.attempts += 1;
    const ttl = Math.max(60, Math.ceil((saved.exp - Date.now()) / 1000));
    if (saved.attempts >= LIMITS.maxAttempts) {
      await env.CODES.delete(`code:${email}`);
    } else {
      await env.CODES.put(`code:${email}`, JSON.stringify(saved), { expirationTtl: ttl });
    }
    return { status: 401, code: "wrong_code", message: "验证码不正确" };
  }
  await env.CODES.delete(`code:${email}`); // 一次性使用
  return null;
}

function parseEmailCode(body) {
  const email = body && normalizeEmail(body.email);
  const code = body && typeof body.code === "string" ? body.code.trim() : "";
  return { email, code };
}

// 注册：邮箱验证码 + 用户名 + 密码
async function handleRegister(request, env) {
  const body = await readJson(request);
  const { email, code } = parseEmailCode(body);
  const username = body && normalizeUsername(body.username);
  const password = body && body.password;
  if (!email) return err(request, 400, "invalid_email", "邮箱格式不正确");
  if (!/^\d{6}$/.test(code)) return err(request, 400, "invalid_code", "验证码应为 6 位数字");
  if (!username) {
    return err(request, 400, "invalid_username",
      "用户名应为 3-20 位中文、字母、数字或下划线");
  }
  if (!validPassword(password)) {
    return err(request, 400, "invalid_password", "密码至少 8 位");
  }

  // 先查重再消费验证码，重复时验证码还能改完再用
  const dup = await env.DB.prepare(
    `SELECT email, username FROM users
     WHERE email = ? OR username = ? COLLATE NOCASE LIMIT 1`,
  ).bind(email, username).first();
  if (dup) {
    if (dup.email === email) {
      return err(request, 409, "email_taken", "该邮箱已注册，请直接登录");
    }
    return err(request, 409, "username_taken", "该用户名已被占用，换一个试试");
  }

  const codeErr = await verifyEmailCode(env, email, code);
  if (codeErr) return err(request, codeErr.status, codeErr.code, codeErr.message);

  const { salt, hash } = await hashPassword(password);
  const now = Date.now();
  try {
    await env.DB.prepare(
      `INSERT INTO users (email, username, password_hash, password_salt, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).bind(email, username, hash, salt, now).run();
  } catch (e) {
    // 并发下唯一约束兜底
    if (String(e && e.message).includes("UNIQUE")) {
      return err(request, 409, "conflict", "邮箱或用户名已被注册，请直接登录");
    }
    throw e;
  }
  const user = await env.DB.prepare(
    "SELECT id, email, username, created_at FROM users WHERE email = ?",
  ).bind(email).first();
  return loginResponse(request, env, user);
}

// 邮箱验证码登录（备用/找回密码）；未注册不自动建号
async function handleLogin(request, env) {
  const body = await readJson(request);
  const { email, code } = parseEmailCode(body);
  if (!email) return err(request, 400, "invalid_email", "邮箱格式不正确");
  if (!/^\d{6}$/.test(code)) return err(request, 400, "invalid_code", "验证码应为 6 位数字");

  const user = await env.DB.prepare(
    "SELECT id, email, username, created_at FROM users WHERE email = ?",
  ).bind(email).first();
  if (!user) {
    return err(request, 404, "not_registered", "该邮箱尚未注册，请先注册");
  }

  const codeErr = await verifyEmailCode(env, email, code);
  if (codeErr) return err(request, codeErr.status, codeErr.code, codeErr.message);
  return loginResponse(request, env, user);
}

// 用户名或邮箱 + 密码登录
async function handleLoginPassword(request, env) {
  const body = await readJson(request);
  const account = body && typeof (body.account ?? body.username ?? body.email) === "string"
    ? (body.account ?? body.username ?? body.email).trim() : "";
  const password = body && body.password;
  if (!account) return err(request, 400, "invalid_account", "请输入用户名或邮箱");
  if (typeof password !== "string" || !password) {
    return err(request, 400, "invalid_password", "请输入密码");
  }

  // 密码失败限频：同账号+IP 15 分钟内最多失败 10 次
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const failKey = `pwfail:${account.toLowerCase()}:${ip}`;
  if ((await kvCount(env, failKey)) >= 10) {
    return err(request, 429, "too_many_attempts", "密码错误次数过多，请 15 分钟后再试");
  }

  const email = normalizeEmail(account);
  const user = email
    ? await env.DB.prepare(
        `SELECT id, email, username, password_hash, password_salt, created_at
         FROM users WHERE email = ?`).bind(email).first()
    : await env.DB.prepare(
        `SELECT id, email, username, password_hash, password_salt, created_at
         FROM users WHERE username = ? COLLATE NOCASE`).bind(account).first();

  const ok = user && await verifyPassword(password, user.password_salt, user.password_hash);
  if (!ok) {
    await env.CODES.put(failKey, String((await kvCount(env, failKey)) + 1),
      { expirationTtl: 900 });
    return err(request, 401, "invalid_credentials", "账号或密码不正确");
  }
  await env.CODES.delete(failKey);
  return loginResponse(request, env, user);
}

// 设置/重置密码（需登录；验证码登录后可用它找回密码）
async function handleSetPassword(request, env) {
  const auth = await authUser(request, env);
  if (!auth) return err(request, 401, "unauthorized", "未登录或登录已过期");
  const body = await readJson(request);
  const password = body && body.password;
  if (!validPassword(password)) {
    return err(request, 400, "invalid_password", "密码至少 8 位");
  }
  const { salt, hash } = await hashPassword(password);
  await env.DB.prepare(
    "UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?",
  ).bind(hash, salt, auth.user.id).run();
  // 改密后注销其他设备的 session，保留当前
  await env.DB.prepare(
    "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
  ).bind(auth.user.id, auth.tokenHash).run();
  return json(request, { ok: true, message: "密码已设置" });
}

async function handleGetData(request, env) {
  const auth = await authUser(request, env);
  if (!auth) return err(request, 401, "unauthorized", "未登录或登录已过期");
  return json(request, {
    ok: true,
    user: auth.user,
    expiresAt: auth.expiresAt,
    data: await getUserData(env, auth.user.id),
  });
}

async function handlePutData(request, env) {
  const auth = await authUser(request, env);
  if (!auth) return err(request, 401, "unauthorized", "未登录或登录已过期");
  const body = await readJson(request);
  const data = sanitizeData(body && (body.data ?? body));
  if (!data) return err(request, 400, "invalid_data", "数据格式不正确");
  await putUserData(env, auth.user.id, data);
  return json(request, { ok: true, data, expiresAt: auth.expiresAt });
}

async function handleLogout(request, env) {
  const auth = await authUser(request, env);
  if (auth) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(auth.tokenHash).run();
  }
  return json(request, { ok: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      if (!isAllowedOrigin(request.headers.get("Origin") || "")) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    try {
      if (path === "/" && request.method === "GET") {
        return json(request, {
          ok: true, service: "bookshelf-auth",
          mailConfigured: mailConfigured(env),
        });
      }
      if (path === "/api/send-code" && request.method === "POST") {
        return await handleSendCode(request, env);
      }
      if (path === "/api/register" && request.method === "POST") {
        return await handleRegister(request, env);
      }
      if (path === "/api/login" && request.method === "POST") {
        return await handleLogin(request, env);
      }
      if (path === "/api/login-password" && request.method === "POST") {
        return await handleLoginPassword(request, env);
      }
      if (path === "/api/set-password" && request.method === "POST") {
        return await handleSetPassword(request, env);
      }
      if (path === "/api/data" && request.method === "GET") {
        return await handleGetData(request, env);
      }
      if (path === "/api/data" && request.method === "PUT") {
        return await handlePutData(request, env);
      }
      if (path === "/api/logout" && request.method === "POST") {
        return await handleLogout(request, env);
      }
      return err(request, 404, "not_found", "接口不存在");
    } catch (e) {
      console.error("worker error", e && e.stack || e);
      return err(request, 500, "server_error", "服务器错误，请稍后再试");
    }
  },
};
