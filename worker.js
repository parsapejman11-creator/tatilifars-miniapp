const CITIES = [
  { id: "shiraz", name: "شیراز", lat: 29.5918, lon: 52.5837 },
  { id: "sepidan", name: "سپیدان", lat: 30.2606, lon: 51.9839 },
  { id: "marvdasht", name: "مرودشت", lat: 29.8742, lon: 52.8025 },
  { id: "fasa", name: "فسا", lat: 28.9383, lon: 53.6482 },
  { id: "jahrom", name: "جهرم", lat: 28.5, lon: 53.5605 },
  { id: "kazerun", name: "کازرون", lat: 29.6195, lon: 51.6541 },
  { id: "abadeh", name: "آباده", lat: 31.1608, lon: 52.6506 },
  { id: "darab", name: "داراب", lat: 28.7519, lon: 54.5444 },
  { id: "lar", name: "لار", lat: 27.6835, lon: 54.3414 },
];

const CHANNEL_USERNAME = "TatiliFars";
const memRateMap = new Map();

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function bufToHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Raw(keyData, message) {
  const rawKey = typeof keyData === "string" ? new TextEncoder().encode(keyData) : keyData;
  const cryptoKey = await crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(message));
}

async function createPageToken(secret, ip) {
  const exp = Date.now() + 10 * 60 * 1000;
  const sig = bufToHex(await hmacSha256Raw(secret, `${ip}:${exp}`)).slice(0, 32);
  return `${exp}.${sig}`;
}

async function verifyPageToken(secret, ip, token) {
  if (!token || !token.includes(".")) return false;
  const [expStr, sig] = token.split(".");
  const exp = Number(expStr);
  if (!exp || Date.now() > exp) return false;
  const expected = bufToHex(await hmacSha256Raw(secret, `${ip}:${exp}`)).slice(0, 32);
  return timingSafeEqual(sig, expected);
}

async function verifyTelegramInitData(initData, botToken) {
  if (!initData || !botToken) return { valid: false };
  try {
    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    const authDate = Number(params.get("auth_date") || "0");
    if (!hash || !authDate) return { valid: false };
    if (Math.abs(Math.floor(Date.now() / 1000) - authDate) > 7200) return { valid: false };

    params.delete("hash");
    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");

    const secretKey = await hmacSha256Raw("WebAppData", botToken);
    const computedHash = bufToHex(await hmacSha256Raw(secretKey, dataCheckString));
    if (!timingSafeEqual(computedHash, hash)) return { valid: false };

    let user = null;
    try { user = JSON.parse(params.get("user") || "null"); } catch {}
    return { valid: true, user };
  } catch {
    return { valid: false };
  }
}

async function checkRateLimit(env, key, maxPerMin = 25) {
  const now = Date.now();
  if (env.BOT_KV) {
    try {
      const k = `rl:${key}`;
      const count = Number((await env.BOT_KV.get(k)) || "0") + 1;
      if (count > maxPerMin) return false;
      await env.BOT_KV.put(k, String(count), { expirationTtl: 60 });
      return true;
    } catch {}
  }
  const rec = memRateMap.get(key) || { count: 0, ts: now };
  if (now - rec.ts > 60000) {
    rec.count = 1;
    rec.ts = now;
  } else {
    rec.count += 1;
  }
  memRateMap.set(key, rec);
  return rec.count <= maxPerMin;
}

function securityHeaders(extra = {}) {
  return {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy":
      "default-src 'self' https://telegram.org https://fonts.googleapis.com https://fonts.gstatic.com; " +
      "script-src 'self' 'unsafe-inline' https://telegram.org; " +
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
      "font-src https://fonts.gstatic.com; " +
      "connect-src 'self'; " +
      "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org;",
    ...extra,
  };
}

function decodeHtmlEntities(str) {
  return (str || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#039;/g, "'")
    .replace(/&nbsp;/g, " ");
}

function getConfig(env) {
  return {
    BOT_TOKEN: env.BOT_TOKEN || "",
    ADMIN_ID: String(env.ADMIN_ID || ""),
    WEBHOOK_SECRET: String(env.WEBHOOK_SECRET || env.BOT_TOKEN || ""),
  };
}

async function tg(token, method, body) {
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await res.json();
  } catch {
    return { ok: false };
  }
}

async function fetchClosureStatus() {
  try {
    const res = await fetch(`https://t.me/s/${CHANNEL_USERNAME}`, {
      headers: { "User-Agent": "Mozilla/5.0" },
    });
    if (!res.ok) return { badge: "در حال بررسی", badgeType: "wait", summary: "در حال دریافت آخرین اطلاعیه از کانال..." };
    const html = await res.text();
    const blocks = html.split("tgme_widget_message_wrap").slice(1);
    const todayKey = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Tehran" }).format(new Date());

    const recentPosts = [];
    for (const block of blocks.slice(-10)) {
      const timeM = block.match(/datetime="([^"]+)"/);
      const textM = block.match(/<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/);
      if (!textM) continue;
      const raw = decodeHtmlEntities(textM[1].replace(/<br\s*\/?>/gi, "\n").replace(/<[^>]+>/g, ""))
        .replace(/🌐\s*تعطیلی مدارس شیراز و فارس[\s\S]*/g, "")
        .trim();
      if (raw.length < 15) continue;
      const postDateKey = timeM
        ? new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Tehran" }).format(new Date(timeM[1]))
        : "";
      recentPosts.push({ text: raw.slice(0, 320), isToday: postDateKey === todayKey });
    }

    const latest = recentPosts[recentPosts.length - 1];
    if (!latest) {
      return {
        badge: "اطلاعیه جدیدی نیست",
        badgeType: "normal",
        summary: "تا این لحظه اطلاعیه جدیدی در کانال ثبت نشده است.",
      };
    }

    const t = latest.text;
    if (/تکذیب|جعلی|صحت ندارد/.test(t)) {
      return { badge: "🛡 تکذیب شایعه", badgeType: "normal", summary: t };
    }
    if (/غیرحضوری|تعطیل/.test(t) && !/هیچ اطلاعیه|صادر نشده|حضوری و طبق روال/.test(t)) {
      return { badge: "🔴 اطلاعیه تعطیلی / غیرحضوری", badgeType: "closed", summary: t };
    }
    if (/حضوری و طبق روال/.test(t)) {
      return { badge: "🟢 مدارس حضوری است", badgeType: "open", summary: t };
    }
    return {
      badge: latest.isToday ? "📢 آخرین اطلاعیه امروز" : "📌 آخرین وضعیت ثبت‌شده",
      badgeType: "wait",
      summary: t,
    };
  } catch {
    return {
      badge: "📌 وضعیت مدارس فارس",
      badgeType: "wait",
      summary: "برای مشاهده آخرین اطلاعیه‌ها وارد کانال @TatiliFars شوید.",
    };
  }
}

async function getWeatherAndAqiPayload(env, { forceRefresh = false } = {}) {
  if (!forceRefresh && env.BOT_KV) {
    try {
      const cached = await env.BOT_KV.get("miniapp_data_v2");
      if (cached) {
        const parsed = JSON.parse(cached);
        if (Date.now() - parsed.ts < 5 * 60 * 1000) return parsed.data;
      }
    } catch {}
  }

  const lats = CITIES.map((c) => c.lat).join(",");
  const lons = CITIES.map((c) => c.lon).join(",");

  const [wRes, aRes, closure] = await Promise.all([
    fetch(
      `https://api.open-meteo.com/v1/forecast?latitude=${lats}&longitude=${lons}&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,weather_code,wind_speed_10m&hourly=temperature_2m,weather_code,precipitation_probability,is_day&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max&timezone=Asia%2FTehran&forecast_days=4`
    ),
    fetch(
      `https://air-quality-api.open-meteo.com/v1/air-quality?latitude=${lats}&longitude=${lons}&current=us_aqi,pm2_5,pm10&timezone=Asia%2FTehran`
    ),
    fetchClosureStatus(),
  ]);

  const wRaw = await wRes.json();
  const aRaw = await aRes.json();
  const wList = Array.isArray(wRaw) ? wRaw : [wRaw];
  const aList = Array.isArray(aRaw) ? aRaw : [aRaw];

  const nowHourIso = new Intl.DateTimeFormat("sv-SE", {
    timeZone: "Asia/Tehran",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    hour12: false,
  })
    .format(new Date())
    .replace(" ", "T")
    .slice(0, 13);

  const citiesData = CITIES.map((c, idx) => {
    const w = wList[idx] || {};
    const a = aList[idx] || {};
    const cur = w.current || {};
    const daily = w.daily || {};
    const hourly = w.hourly || {};

    let startIdx = 0;
    if (Array.isArray(hourly.time)) {
      const found = hourly.time.findIndex((t) => t.startsWith(nowHourIso));
      if (found >= 0) startIdx = found;
    }

    const nextHours = [];
    for (let i = startIdx; i < Math.min(startIdx + 12, (hourly.time || []).length); i++) {
      nextHours.push({
        time: (hourly.time[i] || "").slice(11, 16),
        temp: Math.round(hourly.temperature_2m?.[i] ?? 0),
        code: hourly.weather_code?.[i] ?? 0,
        pop: hourly.precipitation_probability?.[i] ?? 0,
        isDay: hourly.is_day?.[i] ?? 1,
      });
    }

    const nextDays = [];
    for (let d = 0; d < Math.min(4, (daily.time || []).length); d++) {
      const dateObj = new Date(`${daily.time[d]}T12:00:00Z`);
      const dayLabel =
        d === 0
          ? "امروز"
          : d === 1
            ? "فردا"
            : new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
                weekday: "long",
                timeZone: "Asia/Tehran",
              }).format(dateObj);
      nextDays.push({
        day: dayLabel,
        code: daily.weather_code?.[d] ?? 0,
        min: Math.round(daily.temperature_2m_min?.[d] ?? 0),
        max: Math.round(daily.temperature_2m_max?.[d] ?? 0),
        pop: daily.precipitation_probability_max?.[d] ?? 0,
      });
    }

    return {
      id: c.id,
      name: c.name,
      temp: Math.round(cur.temperature_2m ?? 0),
      feelsLike: Math.round(cur.apparent_temperature ?? cur.temperature_2m ?? 0),
      humidity: Math.round(cur.relative_humidity_2m ?? 0),
      wind: Math.round(cur.wind_speed_10m ?? 0),
      isDay: cur.is_day ?? 1,
      code: cur.weather_code ?? 0,
      min: Math.round(daily.temperature_2m_min?.[0] ?? 0),
      max: Math.round(daily.temperature_2m_max?.[0] ?? 0),
      aqi: Math.round(a.current?.us_aqi ?? 45),
      pm25: Math.round(a.current?.pm2_5 ?? 10),
      hourly: nextHours,
      daily: nextDays,
    };
  });

  const payload = {
    updatedAt: new Intl.DateTimeFormat("fa-IR", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      timeZone: "Asia/Tehran",
    }).format(new Date()),
    dateFa: new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
      weekday: "long",
      day: "numeric",
      month: "long",
      timeZone: "Asia/Tehran",
    }).format(new Date()),
    closure,
    cities: citiesData,
  };

  if (env.BOT_KV) {
    try {
      await env.BOT_KV.put("miniapp_data_v2", JSON.stringify({ ts: Date.now(), data: payload }), {
        expirationTtl: 1800,
      });
    } catch {}
  }

  return payload;
}

function renderMiniAppHtml(pageToken) {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"/>
<title>هواشناسی و وضعیت مدارس فارس</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;600;700;900&display=swap" rel="stylesheet">
<style>
:root{
  --bg1:#1e62b5;--bg2:#4ea3f1;--bg3:#89c4f8;
  --glass:rgba(255,255,255,0.16);
  --glass-border:rgba(255,255,255,0.28);
  --text:#ffffff;--muted:rgba(255,255,255,0.8);
}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
body{
  font-family:'Vazirmatn',sans-serif;color:var(--text);
  min-height:100vh;overflow-x:hidden;position:relative;
  background:linear-gradient(170deg,var(--bg1) 0%,var(--bg2) 55%,var(--bg3) 100%);
  transition:background 1.1s ease;
}

body.theme-clear-day{--bg1:#165ab8;--bg2:#3b8eea;--bg3:#7cc0fb}
body.theme-clear-night{--bg1:#060c1f;--bg2:#101f44;--bg3:#1e356b}
body.theme-partly-day{--bg1:#2964a8;--bg2:#5793cf;--bg3:#96bfe6}
body.theme-partly-night{--bg1:#0c152b;--bg2:#1b2c52;--bg3:#2f4778}
body.theme-cloudy{--bg1:#3b4b61;--bg2:#5b6e87;--bg3:#8396ad}
body.theme-rain{--bg1:#1b2838;--bg2:#2d4057;--bg3:#435a75}
body.theme-storm{--bg1:#111622;--bg2:#222b3d;--bg3:#374259}
body.theme-snow{--bg1:#3c5875;--bg2:#6889ab;--bg3:#9ebad6}
body.theme-fog{--bg1:#4d5763;--bg2:#727e8c;--bg3:#9da8b5}
body.theme-dust{--bg1:#6b5235;--bg2:#96754d;--bg3:#bfa078}

#sky-canvas{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:0}
.sun-glow{
  position:fixed;top:-70px;left:-60px;width:280px;height:280px;border-radius:50%;
  background:radial-gradient(circle,rgba(255,244,184,0.65) 0%,rgba(255,215,100,0.18) 45%,transparent 72%);
  pointer-events:none;z-index:0;opacity:0;transition:opacity 0.9s ease;
  animation:pulseSun 6s ease-in-out infinite;
}
body.theme-clear-day .sun-glow,body.theme-partly-day .sun-glow{opacity:1}
@keyframes pulseSun{0%,100%{transform:scale(1)}50%{transform:scale(1.08)}}

.app{
  position:relative;z-index:2;max-width:480px;margin:0 auto;
  padding:16px 16px 34px;display:flex;flex-direction:column;gap:14px;
}

.city-bar{display:flex;gap:8px;overflow-x:auto;padding:2px 0 6px;scrollbar-width:none}
.city-bar::-webkit-scrollbar{display:none}
.city-chip{
  flex-shrink:0;background:rgba(255,255,255,0.14);
  border:1px solid rgba(255,255,255,0.22);color:#fff;
  padding:7px 15px;border-radius:999px;font-family:inherit;
  font-size:13px;font-weight:600;cursor:pointer;
  backdrop-filter:blur(14px);transition:all 0.2s;
}
.city-chip.active{background:#fff;color:#0f172a;font-weight:800;box-shadow:0 6px 18px rgba(0,0,0,0.18)}

.hero{text-align:center;padding:14px 8px 6px}
.city-title{font-size:28px;font-weight:800;letter-spacing:-0.3px}
.date-sub{font-size:12.5px;color:var(--muted);margin-top:2px}
.temp-main{font-size:84px;font-weight:300;line-height:1.05;margin:8px 0 4px;letter-spacing:-2px;text-shadow:0 8px 26px rgba(0,0,0,0.16)}
.cond-line{font-size:17px;font-weight:700}
.minmax-line{font-size:13.5px;color:var(--muted);margin-top:4px}

.card{
  background:var(--glass);backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px);
  border:1px solid var(--glass-border);border-radius:24px;
  padding:15px 16px;box-shadow:0 12px 32px rgba(0,0,0,0.12);
}
.card-head{
  display:flex;justify-content:space-between;align-items:center;
  font-size:12.5px;font-weight:700;color:var(--muted);
  margin-bottom:10px;padding-bottom:8px;
  border-bottom:1px solid rgba(255,255,255,0.14);
}

.status-pill{display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:800;background:rgba(255,255,255,0.22)}
.status-pill.closed{background:#ef4444;color:#fff}
.status-pill.open{background:#10b981;color:#fff}
.closure-text{font-size:13.5px;line-height:1.75;white-space:pre-line}

.hourly-row{display:flex;gap:14px;overflow-x:auto;padding:4px 2px;scrollbar-width:none}
.hourly-row::-webkit-scrollbar{display:none}
.h-item{flex-shrink:0;min-width:54px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:6px}
.h-time{font-size:12px;color:var(--muted);font-weight:600}
.h-ico{font-size:21px}
.h-pop{font-size:10.5px;color:#bae6fd;font-weight:700;min-height:14px}
.h-temp{font-size:15px;font-weight:800}

.daily-list{display:flex;flex-direction:column;gap:11px}
.d-row{display:grid;grid-template-columns:1.2fr 0.7fr 1.3fr;align-items:center;font-size:14px;font-weight:600}
.d-mid{display:flex;align-items:center;gap:6px;justify-content:center;font-size:18px}
.d-pop{font-size:11px;color:#bae6fd;font-weight:700}
.d-temps{display:flex;align-items:center;justify-content:flex-end;gap:8px;font-size:13.5px}
.bar-wrap{width:54px;height:5px;border-radius:99px;background:rgba(255,255,255,0.2);overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#7dd3fc,#fde047)}

.metrics{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.m-box{background:rgba(255,255,255,0.12);border:1px solid rgba(255,255,255,0.2);border-radius:20px;padding:13px 14px;backdrop-filter:blur(18px)}
.m-lbl{font-size:12px;color:var(--muted);margin-bottom:5px}
.m-val{font-size:22px;font-weight:800}
.m-sub{font-size:11.5px;color:var(--muted);margin-top:3px}

.footer-bar{display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);padding:4px 4px 0}
.ch-btn{background:rgba(255,255,255,0.22);border:1px solid rgba(255,255,255,0.32);color:#fff;text-decoration:none;padding:8px 16px;border-radius:999px;font-weight:700;font-size:12.5px}
.sim-bar{display:none;gap:6px;flex-wrap:wrap;justify-content:center;margin-top:4px}
.sim-btn{background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.18);color:rgba(255,255,255,0.85);font-family:inherit;font-size:11px;padding:5px 10px;border-radius:999px;cursor:pointer}
</style>
</head>
<body class="theme-clear-day">
<div class="sun-glow"></div>
<canvas id="sky-canvas"></canvas>

<div class="app">
  <div class="city-bar" id="city-bar"></div>

  <div class="hero">
    <div class="city-title" id="city-name">شیراز</div>
    <div class="date-sub" id="date-sub">در حال بارگذاری...</div>
    <div class="temp-main" id="temp-main">--°</div>
    <div class="cond-line" id="cond-line">☀️ در حال دریافت وضعیت</div>
    <div class="minmax-line" id="minmax-line">بیشینه --° • کمینه --°</div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>🏫 وضعیت مدارس فارس</span>
      <span class="status-pill" id="closure-badge">در حال بررسی</span>
    </div>
    <div class="closure-text" id="closure-text">در حال دریافت آخرین اطلاعیه رسمی...</div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>🕒 پیش‌بینی ساعتی</span>
      <span id="upd-time">به‌روزرسانی زنده</span>
    </div>
    <div class="hourly-row" id="hourly-row"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>📅 پیش‌بینی روزهای آینده</span>
      <span>احتمال بارش</span>
    </div>
    <div class="daily-list" id="daily-list"></div>
  </div>

  <div class="metrics">
    <div class="m-box">
      <div class="m-lbl">🌫 شاخص آلودگی هوا (AQI)</div>
      <div class="m-val" id="m-aqi">--</div>
      <div class="m-sub" id="m-aqi-sub">در حال بررسی</div>
    </div>
    <div class="m-box">
      <div class="m-lbl">🌡 دمای حسی</div>
      <div class="m-val" id="m-feels">--°</div>
      <div class="m-sub">حس واقعی دما</div>
    </div>
    <div class="m-box">
      <div class="m-lbl">💧 رطوبت هوا</div>
      <div class="m-val" id="m-hum">--٪</div>
      <div class="m-sub">رطوبت نسبی</div>
    </div>
    <div class="m-box">
      <div class="m-lbl">💨 سرعت باد</div>
      <div class="m-val" id="m-wind">--</div>
      <div class="m-sub">کیلومتر بر ساعت</div>
    </div>
  </div>

  <div class="footer-bar">
    <span>🛡 محافظت‌شده • @TatiliFars</span>
    <a class="ch-btn" href="https://t.me/TatiliFars" target="_blank">📢 ورود به کانال تعطیلی فارس</a>
  </div>

  <div class="sim-bar" id="admin-sim-bar" title="پنل تست ویژه ادمین">
    <button class="sim-btn" onclick="setScene('clear',1)">☀️ آفتابی</button>
    <button class="sim-btn" onclick="setScene('clear',0)">🌙 شب صاف</button>
    <button class="sim-btn" onclick="setScene('cloudy',1)">☁️ ابری</button>
    <button class="sim-btn" onclick="setScene('rain',1)">🌧 بارانی</button>
    <button class="sim-btn" onclick="setScene('storm',0)">⛈ رعدوبرق</button>
    <button class="sim-btn" onclick="setScene('snow',1)">❄️ برفی</button>
    <button class="sim-btn" onclick="setScene('fog',1)">🌫 مه/غبار</button>
  </div>
</div>

<script>
const PAGE_TOKEN = ${JSON.stringify(pageToken)};
const tgApp = window.Telegram?.WebApp;
if (tgApp) { tgApp.ready(); tgApp.expand(); }

let appData = null;
let selectedCityId = "shiraz";

function decodeWeather(code, isDay, aqi) {
  if ([95, 96, 99].includes(code)) return { label: "رعدوبرق و رگبار", icon: "⛈", scene: "storm" };
  if ([71, 73, 75, 77, 85, 86].includes(code)) return { label: "برفی", icon: "❄️", scene: "snow" };
  if ([51, 53, 55, 56, 57, 61, 63, 65, 66, 67, 80, 81, 82].includes(code)) {
    return { label: [51,53,55].includes(code) ? "نم‌نم باران" : "بارانی", icon: "🌧", scene: "rain" };
  }
  if ([45, 48].includes(code)) return { label: "مه‌آلود", icon: "🌫", scene: "fog" };
  if (aqi >= 150) return { label: "غبارآلود و ناسالم", icon: "😷", scene: "dust" };
  if (code === 3) return { label: "تمام ابری", icon: "☁️", scene: "cloudy" };
  if (code === 1 || code === 2) {
    return { label: "نیمه‌ابری", icon: isDay ? "🌤" : "☁️", scene: "partly" };
  }
  return { label: isDay ? "صاف و آفتابی" : "صاف و پرستاره", icon: isDay ? "☀️" : "🌙", scene: "clear" };
}

function aqiInfo(aqi) {
  if (aqi <= 50) return "🟢 هوای پاک";
  if (aqi <= 100) return "🟡 قابل قبول";
  if (aqi <= 150) return "🟠 ناسالم (گروه‌های حساس)";
  if (aqi <= 200) return "🔴 ناسالم برای همه";
  return "🟣 بسیار ناسالم و خطرناک";
}

const canvas = document.getElementById("sky-canvas");
const ctx = canvas.getContext("2d");
let W = 0, H = 0, currentScene = "clear", currentIsDay = 1;
let particles = [], clouds = [], stars = [], flashAlpha = 0;

function resizeCanvas() {
  W = canvas.width = window.innerWidth;
  H = canvas.height = window.innerHeight;
}
window.addEventListener("resize", resizeCanvas);
resizeCanvas();

function initParticles() {
  particles = []; clouds = []; stars = [];
  if (!currentIsDay && ["clear", "partly"].includes(currentScene)) {
    for (let i = 0; i < 65; i++) {
      stars.push({
        x: Math.random() * W, y: Math.random() * H * 0.65,
        r: Math.random() * 1.6 + 0.4, a: Math.random(),
        da: (Math.random() * 0.02 + 0.005) * (Math.random() < 0.5 ? 1 : -1),
      });
    }
  }
  if (["partly", "cloudy", "rain", "storm", "fog", "dust"].includes(currentScene)) {
    const count = currentScene === "partly" ? 4 : 7;
    for (let i = 0; i < count; i++) {
      clouds.push({
        x: Math.random() * W, y: Math.random() * (H * 0.42),
        r: 70 + Math.random() * 90,
        vx: (0.15 + Math.random() * 0.25) * (currentScene === "storm" ? 2.2 : 1),
        alpha: currentScene === "fog" || currentScene === "dust" ? 0.16 : 0.11,
      });
    }
  }
  if (currentScene === "rain" || currentScene === "storm") {
    const drops = currentScene === "storm" ? 130 : 85;
    for (let i = 0; i < drops; i++) {
      particles.push({ x: Math.random() * W, y: Math.random() * H, len: 14 + Math.random() * 16, vy: 11 + Math.random() * 8, vx: -1.8 });
    }
  } else if (currentScene === "snow") {
    for (let i = 0; i < 75; i++) {
      particles.push({ x: Math.random() * W, y: Math.random() * H, r: 1.8 + Math.random() * 3.2, vy: 0.9 + Math.random() * 1.4, drift: Math.random() * Math.PI * 2 });
    }
  }
}

function setScene(scene, isDay) {
  currentScene = scene; currentIsDay = isDay;
  document.body.className = "";
  if (scene === "clear") document.body.classList.add(isDay ? "theme-clear-day" : "theme-clear-night");
  else if (scene === "partly") document.body.classList.add(isDay ? "theme-partly-day" : "theme-partly-night");
  else document.body.classList.add("theme-" + scene);
  initParticles();
}

function animateSky() {
  ctx.clearRect(0, 0, W, H);
  for (const s of stars) {
    s.a += s.da;
    if (s.a > 1 || s.a < 0.15) s.da *= -1;
    ctx.fillStyle = "rgba(255,255,255," + s.a.toFixed(2) + ")";
    ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2); ctx.fill();
  }
  for (const c of clouds) {
    c.x += c.vx;
    if (c.x - c.r * 2 > W) c.x = -c.r * 2;
    const grad = ctx.createRadialGradient(c.x, c.y, c.r * 0.15, c.x, c.y, c.r * 1.6);
    const rgb = currentScene === "dust" ? "235,195,140" : "255,255,255";
    grad.addColorStop(0, "rgba(" + rgb + "," + c.alpha + ")");
    grad.addColorStop(1, "rgba(" + rgb + ",0)");
    ctx.fillStyle = grad;
    ctx.beginPath(); ctx.arc(c.x, c.y, c.r * 1.6, 0, Math.PI * 2); ctx.fill();
  }
  if (currentScene === "rain" || currentScene === "storm") {
    ctx.strokeStyle = "rgba(210,235,255,0.48)";
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    for (const p of particles) {
      ctx.moveTo(p.x, p.y); ctx.lineTo(p.x + p.vx, p.y + p.len);
      p.x += p.vx; p.y += p.vy;
      if (p.y > H) { p.y = -20; p.x = Math.random() * W; }
      if (p.x < 0) p.x = W;
    }
    ctx.stroke();
    if (currentScene === "storm") {
      if (Math.random() < 0.008) flashAlpha = 0.55;
      if (flashAlpha > 0) {
        ctx.fillStyle = "rgba(235,245,255," + flashAlpha.toFixed(2) + ")";
        ctx.fillRect(0, 0, W, H);
        flashAlpha -= 0.05;
      }
    }
  }
  if (currentScene === "snow") {
    ctx.fillStyle = "rgba(255,255,255,0.82)";
    for (const p of particles) {
      p.drift += 0.02; p.x += Math.sin(p.drift) * 0.6; p.y += p.vy;
      if (p.y > H) { p.y = -10; p.x = Math.random() * W; }
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
  }
  requestAnimationFrame(animateSky);
}
animateSky();

function renderCity(cityId) {
  selectedCityId = cityId;
  if (!appData) return;
  const c = appData.cities.find((x) => x.id === cityId) || appData.cities[0];

  document.querySelectorAll(".city-chip").forEach((el) => {
    el.classList.toggle("active", el.dataset.id === c.id);
  });

  const info = decodeWeather(c.code, c.isDay, c.aqi);
  setScene(info.scene, c.isDay);

  document.getElementById("city-name").textContent = c.name;
  document.getElementById("date-sub").textContent = appData.dateFa;
  document.getElementById("temp-main").textContent = c.temp + "°";
  document.getElementById("cond-line").textContent = info.icon + " " + info.label;
  document.getElementById("minmax-line").textContent = "بیشینه " + c.max + "° • کمینه " + c.min + "°";

  document.getElementById("m-aqi").textContent = c.aqi;
  document.getElementById("m-aqi-sub").textContent = aqiInfo(c.aqi);
  document.getElementById("m-feels").textContent = c.feelsLike + "°";
  document.getElementById("m-hum").textContent = c.humidity + "٪";
  document.getElementById("m-wind").textContent = c.wind;

  const hRow = document.getElementById("hourly-row");
  hRow.innerHTML = "";
  c.hourly.forEach((h, idx) => {
    const hInfo = decodeWeather(h.code, h.isDay, 40);
    const div = document.createElement("div");
    div.className = "h-item";
    div.innerHTML =
      '<div class="h-time">' + (idx === 0 ? "اکنون" : h.time) + '</div>' +
      '<div class="h-ico">' + hInfo.icon + '</div>' +
      '<div class="h-pop">' + (h.pop >= 15 ? h.pop + "٪" : "") + '</div>' +
      '<div class="h-temp">' + h.temp + '°</div>';
    hRow.appendChild(div);
  });

  const dList = document.getElementById("daily-list");
  dList.innerHTML = "";
  c.daily.forEach((d) => {
    const dInfo = decodeWeather(d.code, 1, 40);
    const row = document.createElement("div");
    row.className = "d-row";
    row.innerHTML =
      '<div>' + d.day + '</div>' +
      '<div class="d-mid"><span>' + dInfo.icon + '</span><span class="d-pop">' + (d.pop >= 15 ? d.pop + "٪" : "") + '</span></div>' +
      '<div class="d-temps"><span style="opacity:0.75">' + d.min + '°</span><div class="bar-wrap"><div class="bar-fill"></div></div><span>' + d.max + '°</span></div>';
    dList.appendChild(row);
  });
}

async function loadAllData() {
  try {
    const res = await fetch("/api/data", {
      headers: {
        "X-Page-Token": PAGE_TOKEN,
        "X-Tg-Init-Data": tgApp?.initData || "",
      },
    });
    if (!res.ok) throw new Error("خطای امنیتی " + res.status);
    appData = await res.json();

    if (appData.isAdmin) {
      document.getElementById("admin-sim-bar").style.display = "flex";
    }

    const bar = document.getElementById("city-bar");
    bar.innerHTML = "";
    appData.cities.forEach((c) => {
      const btn = document.createElement("button");
      btn.className = "city-chip";
      btn.dataset.id = c.id;
      btn.textContent = c.name;
      btn.onclick = () => renderCity(c.id);
      bar.appendChild(btn);
    });

    const badge = document.getElementById("closure-badge");
    badge.textContent = appData.closure.badge;
    badge.className = "status-pill " + (appData.closure.badgeType || "");
    document.getElementById("closure-text").textContent = appData.closure.summary;
    document.getElementById("upd-time").textContent = "ساعت " + appData.updatedAt;

    renderCity(selectedCityId);
  } catch (e) {
    document.getElementById("cond-line").textContent = "⚠️ خطا در دریافت اطلاعات";
  }
}

loadAllData();
setInterval(loadAllData, 5 * 60 * 1000);
</script>
</body>
</html>`;
}

async function handleBotUpdate(env, update, appUrl) {
  const cfg = getConfig(env);
  if (!cfg.BOT_TOKEN) return;

  if (update.my_chat_member) {
    const mcm = update.my_chat_member;
    const chat = mcm.chat;
    const st = mcm.new_chat_member?.status;
    if (chat && ["member", "administrator"].includes(st)) {
      await tg(cfg.BOT_TOKEN, "leaveChat", { chat_id: chat.id });
      if (cfg.ADMIN_ID) {
        await tg(cfg.BOT_TOKEN, "sendMessage", {
          chat_id: cfg.ADMIN_ID,
          text: `🚨 [حفاظت امنیتی مینی‌اپ]\nربات به چت ناشناس «${chat.title || chat.id}» اضافه شد و بلافاصله خارج شد.`,
        });
      }
    }
    return;
  }

  const msg = update.message;
  if (!msg || !msg.chat || msg.chat.type !== "private") return;

  const uid = String(msg.from?.id || msg.chat.id);
  if (!(await checkRateLimit(env, `tg:${uid}`, 10))) return;

  const text = (msg.text || "").trim();
  if (text.startsWith("/start") || text === "/app" || text === "/hava") {
    await tg(cfg.BOT_TOKEN, "sendMessage", {
      chat_id: msg.chat.id,
      text: "🌤 <b>هواشناسی زنده و وضعیت تعطیلی مدارس فارس</b>\n\nبرای مشاهده وضعیت لحظه‌ای هوای شهرهای فارس (با انیمیشن زنده باران، برف، ابر و آفتاب) و آخرین اطلاعیه تعطیلی مدارس، روی دکمه زیر بزن:",
      parse_mode: "HTML",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🌤 باز کردن اپلیکیشن هواشناسی و تعطیلی", web_app: { url: appUrl } }],
          [{ text: "📢 عضویت در کانال تعطیلی فارس", url: "https://t.me/TatiliFars" }],
        ],
      },
    });
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const cfg = getConfig(env);
    const clientIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";

    if (request.method !== "GET" && request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405, headers: securityHeaders() });
    }

    if (request.method === "GET") {
      if (!(await checkRateLimit(env, `ip:${clientIp}`, 35))) {
        return new Response("Too Many Requests", { status: 429, headers: securityHeaders() });
      }

      if (url.pathname === "/api/data") {
        const pageTok = request.headers.get("X-Page-Token") || "";
        const initData = request.headers.get("X-Tg-Init-Data") || "";
        const validPage = await verifyPageToken(cfg.WEBHOOK_SECRET, clientIp, pageTok);
        const tgCheck = initData ? await verifyTelegramInitData(initData, cfg.BOT_TOKEN) : { valid: false };

        if (!validPage && !tgCheck.valid) {
          return new Response(JSON.stringify({ error: "Forbidden" }), {
            status: 403,
            headers: securityHeaders({ "Content-Type": "application/json; charset=utf-8" }),
          });
        }

        const isAdmin = Boolean(
          tgCheck.valid && tgCheck.user && cfg.ADMIN_ID && String(tgCheck.user.id) === cfg.ADMIN_ID
        );

        const data = await getWeatherAndAqiPayload(env);
        return new Response(JSON.stringify({ ...data, isAdmin }), {
          headers: securityHeaders({
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "private, max-age=120",
          }),
        });
      }

      const pageToken = await createPageToken(cfg.WEBHOOK_SECRET, clientIp);
      return new Response(renderMiniAppHtml(pageToken), {
        headers: securityHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    }

    if (request.method === "POST") {
      const cl = Number(request.headers.get("content-length") || "0");
      if (cl > 15360) {
        return new Response("Payload Too Large", { status: 413, headers: securityHeaders() });
      }

      const headerToken = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
      if (!cfg.WEBHOOK_SECRET || !timingSafeEqual(headerToken, cfg.WEBHOOK_SECRET)) {
        return new Response("Unauthorized", { status: 403, headers: securityHeaders() });
      }

      let update;
      try {
        update = await request.json();
      } catch {
        return new Response("Bad Request", { status: 400, headers: securityHeaders() });
      }

      ctx.waitUntil(handleBotUpdate(env, update, `${url.origin}/`).catch((e) => console.error(e)));
      return new Response("OK", { headers: securityHeaders() });
    }

    return new Response("OK", { headers: securityHeaders() });
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(getWeatherAndAqiPayload(env, { forceRefresh: true }).catch((e) => console.error(e)));
  },
};
