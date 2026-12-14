const CITIES = [
  { id: "shiraz", name: "شیراز", lat: 29.5918, lon: 52.5837, icao: "OISS" },
  { id: "sepidan", name: "سپیدان", lat: 30.2606, lon: 51.9839, icao: "OISS" },
  { id: "marvdasht", name: "مرودشت", lat: 29.8742, lon: 52.8025, icao: "OISS" },
  { id: "fasa", name: "فسا", lat: 28.9383, lon: 53.6482, icao: "OISF" },
  { id: "jahrom", name: "جهرم", lat: 28.5, lon: 53.5605, icao: "OISJ" },
  { id: "kazerun", name: "کازرون", lat: 29.6195, lon: 51.6541, icao: "OISS" },
  { id: "abadeh", name: "آباده", lat: 31.1608, lon: 52.6506, icao: "OISA" },
  { id: "darab", name: "داراب", lat: 28.7519, lon: 54.5444, icao: "OISD" },
  { id: "lar", name: "لار", lat: 27.6835, lon: 54.3414, icao: "OISL" },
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

async function createPageToken(secret) {
  const exp = Date.now() + 30 * 60 * 1000;
  const sig = bufToHex(await hmacSha256Raw(secret, `miniapp:${exp}`)).slice(0, 32);
  return `${exp}.${sig}`;
}

async function verifyPageToken(secret, token) {
  if (!token || !token.includes(".")) return false;
  const [expStr, sig] = token.split(".");
  const exp = Number(expStr);
  if (!exp || Date.now() > exp) return false;
  const expected = bufToHex(await hmacSha256Raw(secret, `miniapp:${exp}`)).slice(0, 32);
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

async function checkRateLimit(env, key, maxPerMin = 35) {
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
      "default-src 'self' https://telegram.org https://tapi.bale.ai https://fonts.googleapis.com https://fonts.gstatic.com; " +
      "script-src 'self' 'unsafe-inline' https://telegram.org https://tapi.bale.ai; " +
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
      "font-src https://fonts.gstatic.com; " +
      "connect-src 'self'; " +
      "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org https://web.bale.ai https://*.bale.ai https://*.ble.ir;",
    ...extra,
  };
}

function decodeHtmlEntities(str) {
  return (str || "")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(Number(dec)))
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, " ");
}

function getConfig(env) {
  return {
    BOT_TOKEN: env.BOT_TOKEN || "",
    BALE_TOKEN: env.BALE_TOKEN || "",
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

async function baleApi(token, method, body) {
  try {
    const res = await fetch(`https://tapi.bale.ai/bot${token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await res.json();
  } catch {
    return { ok: false };
  }
}

async function fetchLiveMetarMap() {
  const map = {};
  try {
    const res = await fetch(
      "https://aviationweather.gov/api/data/metar?ids=OISS,OISF,OISJ,OISA,OISD,OISL&format=json",
      { headers: { "User-Agent": "TatiliFarsWeather/1.0" } }
    );
    if (!res.ok) return map;
    const list = await res.json();
    if (!Array.isArray(list)) return map;
    for (const item of list) {
      const id = item.icaoId;
      const wx = String(item.wxString || "");
      const raw = String(item.rawOb || "");
      let overrideCode = null;
      if (/TS/.test(wx) || /\bTS/.test(raw)) overrideCode = 95;
      else if (/SN/.test(wx) || /\b(-|\+)?SN/.test(raw)) overrideCode = 71;
      else if (/DZ/.test(wx) || /\b(-|\+)?DZ/.test(raw)) overrideCode = 51;
      else if (/RA|SH/.test(wx) || /\b(-|\+)?(SH)?RA/.test(raw)) overrideCode = 61;
      else if (/FG|BR/.test(wx) || /\b(FG|BR)\b/.test(raw)) overrideCode = 45;
      else if (/DU|SA|HZ/.test(wx) || /\b(DU|SA|HZ)\b/.test(raw)) overrideCode = 48;
      map[id] = {
        temp: typeof item.temp === "number" ? Math.round(item.temp) : null,
        overrideCode,
      };
    }
  } catch {}
  return map;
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
      return { badge: "تکذیب شایعه", badgeType: "normal", summary: t };
    }
    if (/غیرحضوری|تعطیل/.test(t) && !/هیچ اطلاعیه|صادر نشده|حضوری و طبق روال/.test(t)) {
      return { badge: "اطلاعیه تعطیلی / غیرحضوری", badgeType: "closed", summary: t };
    }
    if (/حضوری و طبق روال/.test(t)) {
      return { badge: "مدارس حضوری است", badgeType: "open", summary: t };
    }
    return {
      badge: latest.isToday ? "آخرین اطلاعیه امروز" : "آخرین وضعیت ثبت‌شده",
      badgeType: "wait",
      summary: t,
    };
  } catch {
    return {
      badge: "وضعیت مدارس فارس",
      badgeType: "wait",
      summary: "برای مشاهده آخرین اطلاعیه‌ها وارد کانال @TatiliFars شوید.",
    };
  }
}

async function getWeatherAndAqiPayload(env, { forceRefresh = false } = {}) {
  if (!forceRefresh && env.BOT_KV) {
    try {
      const cached = await env.BOT_KV.get("miniapp_data_v4");
      if (cached) {
        const parsed = JSON.parse(cached);
        if (Date.now() - parsed.ts < 3 * 60 * 1000) return parsed.data;
      }
    } catch {}
  }

  const lats = CITIES.map((c) => c.lat).join(",");
  const lons = CITIES.map((c) => c.lon).join(",");

  const [wRes, aRes, closure, metarMap] = await Promise.all([
    fetch(
      `https://api.open-meteo.com/v1/forecast?latitude=${lats}&longitude=${lons}&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,precipitation,rain,showers,snowfall,weather_code,wind_speed_10m&hourly=temperature_2m,weather_code,precipitation_probability,precipitation,is_day&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max&timezone=Asia%2FTehran&forecast_days=4`
    ),
    fetch(
      `https://air-quality-api.open-meteo.com/v1/air-quality?latitude=${lats}&longitude=${lons}&current=us_aqi,pm2_5,pm10&timezone=Asia%2FTehran`
    ),
    fetchClosureStatus(),
    fetchLiveMetarMap(),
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
    const metar = metarMap[c.icao] || {};

    let startIdx = 0;
    if (Array.isArray(hourly.time)) {
      const found = hourly.time.findIndex((t) => t.startsWith(nowHourIso));
      if (found >= 0) startIdx = found;
    }

    const nextHours = [];
    for (let i = startIdx; i < Math.min(startIdx + 12, (hourly.time || []).length); i++) {
      let hCode = hourly.weather_code?.[i] ?? 0;
      const hPrecip = hourly.precipitation?.[i] ?? 0;
      const hPop = hourly.precipitation_probability?.[i] ?? 0;
      if (hCode <= 3 && (hPrecip > 0.05 || hPop >= 75)) hCode = 61;
      nextHours.push({
        time: (hourly.time[i] || "").slice(11, 16),
        temp: Math.round(hourly.temperature_2m?.[i] ?? 0),
        code: hCode,
        pop: hPop,
        isDay: hourly.is_day?.[i] ?? 1,
      });
    }

    let liveCode = cur.weather_code ?? 0;
    const curRain = (cur.rain ?? 0) + (cur.showers ?? 0) + (cur.precipitation ?? 0);
    const curSnow = cur.snowfall ?? 0;
    const nowPop = nextHours[0]?.pop ?? 0;
    const nowHourlyPrecip = hourly.precipitation?.[startIdx] ?? 0;

    if (metar.overrideCode !== null && metar.overrideCode !== undefined) {
      liveCode = metar.overrideCode;
    } else if (curSnow > 0) {
      liveCode = 71;
    } else if (curRain > 0 || nowHourlyPrecip > 0.05) {
      liveCode = curRain >= 1.5 ? 63 : 51;
    } else if (liveCode <= 3 && nowPop >= 70) {
      liveCode = 51;
    }

    if (nextHours[0]) {
      nextHours[0].code = liveCode;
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

    const finalTemp =
      c.id === "shiraz" && typeof metar.temp === "number"
        ? metar.temp
        : Math.round(cur.temperature_2m ?? 0);

    return {
      id: c.id,
      name: c.name,
      temp: finalTemp,
      feelsLike: Math.round(cur.apparent_temperature ?? finalTemp),
      humidity: Math.round(cur.relative_humidity_2m ?? 0),
      wind: Math.round(cur.wind_speed_10m ?? 0),
      isDay: cur.is_day ?? 1,
      code: liveCode,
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
      await env.BOT_KV.put("miniapp_data_v4", JSON.stringify({ ts: Date.now(), data: payload }), {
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
<script src="https://tapi.bale.ai/js/bale-web-app.js"></script>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<style>
:root{
  --bg1:#165ab8;--bg2:#3b8eea;--bg3:#7cc0fb;
  --glass:rgba(255,255,255,0.14);
  --glass-top:rgba(255,255,255,0.38);
  --glass-border:rgba(255,255,255,0.24);
  --text:#ffffff;--muted:rgba(255,255,255,0.78);
}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
body{
  font-family:'Vazirmatn',sans-serif;color:var(--text);
  min-height:100vh;overflow-x:hidden;position:relative;
  background:linear-gradient(175deg,var(--bg1) 0%,var(--bg2) 52%,var(--bg3) 100%);
  transition:background 1.2s ease;
}

body.theme-clear-day{--bg1:#1354b0;--bg2:#3485e3;--bg3:#72baf7}
body.theme-clear-night{--bg1:#050a18;--bg2:#0e1b3d;--bg3:#1c3163}
body.theme-partly-day{--bg1:#245c9e;--bg2:#4f8bc7;--bg3:#8bb7e0}
body.theme-partly-night{--bg1:#0a1224;--bg2:#17274a;--bg3:#293f6e}
body.theme-cloudy{--bg1:#344357;--bg2:#51647d;--bg3:#778ba3}
body.theme-rain{--bg1:#162230;--bg2:#26384d;--bg3:#3a5069}
body.theme-storm{--bg1:#0d111a;--bg2:#1b2333;--bg3:#2e384d}
body.theme-snow{--bg1:#36506b;--bg2:#5e7f9e;--bg3:#92b0cc}
body.theme-fog{--bg1:#454f59;--bg2:#687482;--bg3:#919ca8}
body.theme-dust{--bg1:#634b30;--bg2:#8c6c46;--bg3:#b5956d}

#sky-canvas{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:1}
.sun-glow{
  position:fixed;top:-80px;left:-70px;width:300px;height:300px;border-radius:50%;
  background:radial-gradient(circle,rgba(255,244,184,0.6) 0%,rgba(255,215,100,0.16) 45%,transparent 72%);
  pointer-events:none;z-index:0;opacity:0;transition:opacity 0.9s ease;
  animation:pulseSun 6s ease-in-out infinite;
}
body.theme-clear-day .sun-glow,body.theme-partly-day .sun-glow{opacity:1}
@keyframes pulseSun{0%,100%{transform:scale(1)}50%{transform:scale(1.07)}}

.app{
  position:relative;z-index:2;max-width:480px;margin:0 auto;
  padding:14px 16px 32px;display:flex;flex-direction:column;gap:14px;
}

.city-bar{display:flex;gap:8px;overflow-x:auto;padding:2px 0 6px;scrollbar-width:none}
.city-bar::-webkit-scrollbar{display:none}
.city-chip{
  flex-shrink:0;background:rgba(255,255,255,0.13);
  border:1px solid rgba(255,255,255,0.2);color:#fff;
  padding:7px 15px;border-radius:999px;font-family:inherit;
  font-size:13px;font-weight:600;cursor:pointer;
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);transition:all 0.2s;
}
.city-chip.active{background:#fff;color:#0f172a;font-weight:800;box-shadow:0 6px 18px rgba(0,0,0,0.18)}

.hero{text-align:center;padding:8px 8px 4px}
.city-title{font-size:28px;font-weight:800;letter-spacing:-0.3px}
.date-sub{font-size:12.5px;color:var(--muted);margin-top:2px}
.hero-temp-wrap{display:flex;align-items:center;justify-content:center;gap:10px;margin:6px 0 2px}
.hero-svg{width:64px;height:64px;filter:drop-shadow(0 8px 18px rgba(0,0,0,0.22))}
.temp-main{font-size:80px;font-weight:300;line-height:1;letter-spacing:-2px;text-shadow:0 8px 26px rgba(0,0,0,0.16)}
.cond-line{font-size:16.5px;font-weight:700}
.minmax-line{font-size:13px;color:var(--muted);margin-top:4px}

.card{
  background:var(--glass);backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px);
  border:1px solid var(--glass-border);
  border-top:1.5px solid var(--glass-top);
  border-radius:24px;padding:15px 16px;
  box-shadow:0 12px 32px rgba(0,0,0,0.12),inset 0 1px 0 rgba(255,255,255,0.25);
  position:relative;
}
.card-head{
  display:flex;justify-content:space-between;align-items:center;
  font-size:12.5px;font-weight:700;color:var(--muted);
  margin-bottom:10px;padding-bottom:8px;
  border-bottom:1px solid rgba(255,255,255,0.13);
}
.head-title{display:flex;align-items:center;gap:6px}

.status-pill{display:inline-flex;align-items:center;gap:5px;padding:4px 12px;border-radius:999px;font-size:11.5px;font-weight:800;background:rgba(255,255,255,0.2)}
.status-pill.closed{background:#ef4444;color:#fff}
.status-pill.open{background:#10b981;color:#fff}
.closure-text{font-size:13.5px;line-height:1.8;white-space:pre-line}

.hourly-row{display:flex;gap:14px;overflow-x:auto;padding:4px 2px;scrollbar-width:none}
.hourly-row::-webkit-scrollbar{display:none}
.h-item{flex-shrink:0;min-width:56px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:6px}
.h-time{font-size:12px;color:var(--muted);font-weight:600}
.h-svg{width:34px;height:34px;filter:drop-shadow(0 4px 8px rgba(0,0,0,0.18))}
.h-pop{font-size:10.5px;color:#bae6fd;font-weight:700;min-height:14px}
.h-temp{font-size:15px;font-weight:800}

.daily-list{display:flex;flex-direction:column;gap:11px}
.d-row{display:grid;grid-template-columns:1.15fr 0.8fr 1.35fr;align-items:center;font-size:14px;font-weight:600}
.d-mid{display:flex;align-items:center;gap:6px;justify-content:center}
.d-svg{width:30px;height:30px;filter:drop-shadow(0 3px 6px rgba(0,0,0,0.16))}
.d-pop{font-size:11px;color:#bae6fd;font-weight:700;min-width:28px}
.d-temps{display:flex;align-items:center;justify-content:flex-end;gap:8px;font-size:13.5px}
.bar-wrap{width:54px;height:5px;border-radius:99px;background:rgba(255,255,255,0.2);overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#7dd3fc,#fde047)}

.metrics{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.m-box{
  background:rgba(255,255,255,0.12);border:1px solid rgba(255,255,255,0.2);
  border-top:1.5px solid rgba(255,255,255,0.34);
  border-radius:20px;padding:13px 14px;backdrop-filter:blur(20px);
  box-shadow:inset 0 1px 0 rgba(255,255,255,0.2);
}
.m-lbl{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);margin-bottom:5px}
.m-val{font-size:22px;font-weight:800}
.m-sub{font-size:11.5px;color:var(--muted);margin-top:3px}

.footer-bar{display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);padding:4px 4px 0}
.ch-btn{
  display:inline-flex;align-items:center;gap:6px;
  background:rgba(255,255,255,0.2);border:1px solid rgba(255,255,255,0.32);
  color:#fff;text-decoration:none;padding:8px 16px;border-radius:999px;
  font-weight:700;font-size:12.5px;backdrop-filter:blur(14px);
}
.ui-ico{width:16px;height:16px;flex-shrink:0}
</style>
</head>
<body class="theme-clear-day">
<div class="sun-glow"></div>
<canvas id="sky-canvas"></canvas>

<svg width="0" height="0" style="position:absolute">
  <defs>
    <radialGradient id="g-sun" cx="35%" cy="35%" r="65%">
      <stop offset="0%" stop-color="#FFF7AD"/>
      <stop offset="55%" stop-color="#FDB813"/>
      <stop offset="100%" stop-color="#F57F17"/>
    </radialGradient>
    <radialGradient id="g-moon" cx="30%" cy="30%" r="70%">
      <stop offset="0%" stop-color="#FEF9C3"/>
      <stop offset="65%" stop-color="#FDE047"/>
      <stop offset="100%" stop-color="#CA8A04"/>
    </radialGradient>
    <linearGradient id="g-cloud-light" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FFFFFF"/>
      <stop offset="65%" stop-color="#E2E8F0"/>
      <stop offset="100%" stop-color="#CBD5E1"/>
    </linearGradient>
    <linearGradient id="g-cloud-dark" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#CBD5E1"/>
      <stop offset="60%" stop-color="#94A3B8"/>
      <stop offset="100%" stop-color="#64748B"/>
    </linearGradient>
    <linearGradient id="g-rain" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#7DD3FC"/>
      <stop offset="100%" stop-color="#0284C7"/>
    </linearGradient>
    <linearGradient id="g-bolt" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FEF08A"/>
      <stop offset="100%" stop-color="#F59E0B"/>
    </linearGradient>
  </defs>
</svg>

<div class="app">
  <div class="city-bar" id="city-bar"></div>

  <div class="hero">
    <div class="city-title" id="city-name">شیراز</div>
    <div class="date-sub" id="date-sub">در حال بارگذاری...</div>
    <div class="hero-temp-wrap">
      <div id="hero-icon-box"></div>
      <div class="temp-main" id="temp-main">--°</div>
    </div>
    <div class="cond-line" id="cond-line">در حال دریافت وضعیت</div>
    <div class="minmax-line" id="minmax-line">بیشینه --° • کمینه --°</div>
  </div>

  <div class="card weather-surface">
    <div class="card-head">
      <span class="head-title">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 21h18M5 21V7l7-4 7 4v14M9 21v-6h6v6"/></svg>
        وضعیت مدارس فارس
      </span>
      <span class="status-pill" id="closure-badge">در حال بررسی</span>
    </div>
    <div class="closure-text" id="closure-text">در حال دریافت آخرین اطلاعیه رسمی...</div>
  </div>

  <div class="card weather-surface">
    <div class="card-head">
      <span class="head-title">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>
        پیش‌بینی ساعتی
      </span>
      <span id="upd-time">به‌روزرسانی زنده</span>
    </div>
    <div class="hourly-row" id="hourly-row"></div>
  </div>

  <div class="card weather-surface">
    <div class="card-head">
      <span class="head-title">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="18" rx="3"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>
        پیش‌بینی روزهای آینده
      </span>
      <span>احتمال بارش</span>
    </div>
    <div class="daily-list" id="daily-list"></div>
  </div>

  <div class="metrics">
    <div class="m-box weather-surface">
      <div class="m-lbl">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9.59 4.59A2 2 0 1 1 11 8H2m10.59 11.41A2 2 0 1 0 14 16H2m15.73-8.27A2.5 2.5 0 1 1 19.5 12H2"/></svg>
        شاخص آلودگی (AQI)
      </div>
      <div class="m-val" id="m-aqi">--</div>
      <div class="m-sub" id="m-aqi-sub">در حال بررسی</div>
    </div>
    <div class="m-box weather-surface">
      <div class="m-lbl">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z"/></svg>
        دمای حسی
      </div>
      <div class="m-val" id="m-feels">--°</div>
      <div class="m-sub">حس واقعی دما</div>
    </div>
    <div class="m-box weather-surface">
      <div class="m-lbl">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z"/></svg>
        رطوبت هوا
      </div>
      <div class="m-val" id="m-hum">--٪</div>
      <div class="m-sub">رطوبت نسبی</div>
    </div>
    <div class="m-box weather-surface">
      <div class="m-lbl">
        <svg class="ui-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17.7 7.7a2.5 2.5 0 1 1 1.8 4.3H2M9.6 4.6A2 2 0 1 1 11 8H2m10.6 11.4A2 2 0 1 0 14 16H2"/></svg>
        سرعت باد
      </div>
      <div class="m-val" id="m-wind">--</div>
      <div class="m-sub">کیلومتر بر ساعت</div>
    </div>
  </div>

  <div class="footer-bar">
    <span>@TatiliFars</span>
    <a class="ch-btn" id="ch-link" href="https://t.me/TatiliFars" target="_blank">
      <svg class="ui-ico" viewBox="0 0 24 24" fill="currentColor"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></svg>
      ورود به کانال تعطیلی فارس
    </a>
  </div>
</div>

<script>
const PAGE_TOKEN = ${JSON.stringify(pageToken)};
const tgApp = window.Telegram?.WebApp;
const baleApp = window.Bale?.WebApp;
if (tgApp) { tgApp.ready(); tgApp.expand(); }
if (baleApp) {
  baleApp.ready();
  baleApp.expand();
  const chLink = document.getElementById("ch-link");
  if (chLink) chLink.href = "https://ble.ir/TatiliFars";
}

let appData = null;
let selectedCityId = "shiraz";

function get3DWeatherSvg(type, cls) {
  const cloudBase = '<path d="M18 38h26a10 10 0 0 0 1.4-19.9A14 14 0 0 0 18.5 15 11.5 11.5 0 0 0 18 38z" fill="url(#g-cloud-light)"/>';
  const cloudDark = '<path d="M18 38h26a10 10 0 0 0 1.4-19.9A14 14 0 0 0 18.5 15 11.5 11.5 0 0 0 18 38z" fill="url(#g-cloud-dark)"/>';
  const sunOrb = '<circle cx="32" cy="32" r="14" fill="url(#g-sun)"/><g stroke="#FDE047" stroke-width="3" stroke-linecap="round"><line x1="32" y1="8" x2="32" y2="13"/><line x1="32" y1="51" x2="32" y2="56"/><line x1="8" y1="32" x2="13" y2="32"/><line x1="51" y1="32" x2="56" y2="32"/><line x1="15" y1="15" x2="18.5" y2="18.5"/><line x1="45.5" y1="45.5" x2="49" y2="49"/><line x1="49" y1="15" x2="45.5" y2="18.5"/><line x1="18.5" y1="45.5" x2="15" y2="49"/></g>';
  const moonOrb = '<path d="M38 14a16 16 0 1 0 14 23.6A13 13 0 0 1 38 14z" fill="url(#g-moon)"/><circle cx="47" cy="17" r="1.6" fill="#FEF9C3"/><circle cx="52" cy="24" r="1.2" fill="#FEF9C3"/>';
  const sunCorner = '<circle cx="43" cy="20" r="10" fill="url(#g-sun)"/>';
  const moonCorner = '<path d="M45 11a10 10 0 1 0 9 14.5A8.5 8.5 0 0 1 45 11z" fill="url(#g-moon)"/>';

  const svgs = {
    "clear-day": sunOrb,
    "clear-night": moonOrb,
    "partly-day": sunCorner + cloudBase,
    "partly-night": moonCorner + cloudBase,
    "cloudy": '<path d="M25 32h21a8 8 0 0 0 1-15.9A11 11 0 0 0 26 14a9 9 0 0 0-1 18z" fill="url(#g-cloud-dark)" opacity="0.7"/>' + cloudBase,
    "drizzle": sunCorner + cloudBase + '<g stroke="url(#g-rain)" stroke-width="2.6" stroke-linecap="round"><line x1="24" y1="43" x2="21" y2="50"/><line x1="34" y1="43" x2="31" y2="50"/><line x1="44" y1="43" x2="41" y2="50"/></g>',
    "rain": cloudDark + '<g stroke="url(#g-rain)" stroke-width="2.8" stroke-linecap="round"><line x1="22" y1="43" x2="18" y2="53"/><line x1="31" y1="43" x2="27" y2="55"/><line x1="40" y1="43" x2="36" y2="53"/><line x1="48" y1="43" x2="44" y2="51"/></g>',
    "storm": cloudDark + '<polygon points="33,37 25,49 32,49 29,59 41,45 34,45" fill="url(#g-bolt)"/><line x1="20" y1="43" x2="17" y2="51" stroke="url(#g-rain)" stroke-width="2.5" stroke-linecap="round"/><line x1="45" y1="43" x2="42" y2="51" stroke="url(#g-rain)" stroke-width="2.5" stroke-linecap="round"/>',
    "snow": cloudBase + '<g fill="#FFFFFF"><circle cx="23" cy="46" r="2.6"/><circle cx="33" cy="51" r="2.8"/><circle cx="43" cy="46" r="2.6"/><circle cx="28" cy="55" r="2.2"/><circle cx="39" cy="55" r="2.2"/></g>',
    "fog": cloudBase + '<g stroke="#E2E8F0" stroke-width="3" stroke-linecap="round" opacity="0.85"><line x1="16" y1="44" x2="48" y2="44"/><line x1="20" y1="50" x2="44" y2="50"/><line x1="18" y1="56" x2="46" y2="56"/></g>',
    "dust": '<g stroke="#FCD34D" stroke-width="3.2" stroke-linecap="round" opacity="0.9"><path d="M14 24h28a4 4 0 1 0-4-4"/><path d="M12 33h36a4 4 0 1 1-4 4"/><path d="M18 42h22a3.5 3.5 0 1 1-3.5 3.5"/></g>',
  };
  return '<svg class="' + cls + '" viewBox="0 0 64 64" fill="none">' + (svgs[type] || svgs["clear-day"]) + '</svg>';
}

function decodeWeather(code, isDay, aqi) {
  if ([95, 96, 99].includes(code)) return { label: "رعدوبرق و رگبار", iconType: "storm", scene: "storm" };
  if ([71, 73, 75, 77, 85, 86].includes(code)) return { label: "برفی", iconType: "snow", scene: "snow" };
  if ([51, 53, 55, 56, 57].includes(code)) return { label: "نم‌نم باران", iconType: "drizzle", scene: "rain" };
  if ([61, 63, 65, 66, 67, 80, 81, 82].includes(code)) return { label: "بارانی", iconType: "rain", scene: "rain" };
  if ([45, 48].includes(code)) return { label: "مه‌آلود", iconType: "fog", scene: "fog" };
  if (aqi >= 150) return { label: "غبارآلود و ناسالم", iconType: "dust", scene: "dust" };
  if (code === 3) return { label: "تمام ابری", iconType: "cloudy", scene: "cloudy" };
  if (code === 1 || code === 2) {
    return { label: "نیمه‌ابری", iconType: isDay ? "partly-day" : "partly-night", scene: "partly" };
  }
  return { label: isDay ? "صاف و آفتابی" : "صاف و پرستاره", iconType: isDay ? "clear-day" : "clear-night", scene: "clear" };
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
let particles = [], splashes = [], snowCaps = [], clouds = [], stars = [], flashAlpha = 0;
let cardSurfaces = [];
let lastTime = performance.now();

function updateCardSurfaces() {
  const els = document.querySelectorAll(".weather-surface");
  const list = [];
  els.forEach((el) => {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && r.bottom > 0 && r.top < H) {
      list.push({ left: r.left + 12, right: r.right - 12, top: r.top });
    }
  });
  cardSurfaces = list;
}

function resizeCanvas() {
  W = canvas.width = window.innerWidth;
  H = canvas.height = window.innerHeight;
  updateCardSurfaces();
}
window.addEventListener("resize", resizeCanvas);
window.addEventListener("scroll", updateCardSurfaces, { passive: true });
resizeCanvas();

function initParticles() {
  particles = []; splashes = []; snowCaps = []; clouds = []; stars = [];
  updateCardSurfaces();

  if (!currentIsDay && ["clear", "partly"].includes(currentScene)) {
    for (let i = 0; i < 60; i++) {
      stars.push({
        x: Math.random() * W, y: Math.random() * H * 0.65,
        r: Math.random() * 1.5 + 0.4, a: Math.random(),
        da: (Math.random() * 0.8 + 0.3) * (Math.random() < 0.5 ? 1 : -1),
      });
    }
  }
  if (["partly", "cloudy", "rain", "storm", "fog", "dust"].includes(currentScene)) {
    const count = currentScene === "partly" ? 4 : 6;
    for (let i = 0; i < count; i++) {
      clouds.push({
        x: Math.random() * W, y: Math.random() * (H * 0.4),
        r: 75 + Math.random() * 85,
        vx: (12 + Math.random() * 16) * (currentScene === "storm" ? 2.2 : 1),
        alpha: currentScene === "fog" || currentScene === "dust" ? 0.15 : 0.1,
      });
    }
  }
  if (currentScene === "rain" || currentScene === "storm") {
    const drops = currentScene === "storm" ? 95 : 65;
    for (let i = 0; i < drops; i++) {
      particles.push({
        x: Math.random() * W,
        y: Math.random() * H,
        len: 14 + Math.random() * 14,
        vy: 620 + Math.random() * 280,
        vx: -85,
        hitCooldown: 0,
      });
    }
  } else if (currentScene === "snow") {
    for (let i = 0; i < 65; i++) {
      particles.push({
        x: Math.random() * W,
        y: Math.random() * H,
        r: 1.8 + Math.random() * 2.6,
        vy: 55 + Math.random() * 55,
        drift: Math.random() * Math.PI * 2,
      });
    }
  }
}

function setScene(scene, isDay) {
  const changed = currentScene !== scene || currentIsDay !== isDay;
  currentScene = scene; currentIsDay = isDay;
  document.body.className = "";
  if (scene === "clear") document.body.classList.add(isDay ? "theme-clear-day" : "theme-clear-night");
  else if (scene === "partly") document.body.classList.add(isDay ? "theme-partly-day" : "theme-partly-night");
  else document.body.classList.add("theme-" + scene);
  if (changed) initParticles();
}

function animateSky(now) {
  const dt = Math.min((now - lastTime) / 1000, 0.05);
  lastTime = now;
  ctx.clearRect(0, 0, W, H);

  for (const s of stars) {
    s.a += s.da * dt;
    if (s.a > 1 || s.a < 0.15) s.da *= -1;
    ctx.fillStyle = "rgba(255,255,255," + Math.max(0.1, Math.min(1, s.a)).toFixed(2) + ")";
    ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2); ctx.fill();
  }

  for (const c of clouds) {
    c.x += c.vx * dt;
    if (c.x - c.r * 2 > W) c.x = -c.r * 2;
    const grad = ctx.createRadialGradient(c.x, c.y, c.r * 0.15, c.x, c.y, c.r * 1.6);
    const rgb = currentScene === "dust" ? "235,195,140" : "255,255,255";
    grad.addColorStop(0, "rgba(" + rgb + "," + c.alpha + ")");
    grad.addColorStop(1, "rgba(" + rgb + ",0)");
    ctx.fillStyle = grad;
    ctx.beginPath(); ctx.arc(c.x, c.y, c.r * 1.6, 0, Math.PI * 2); ctx.fill();
  }

  if (currentScene === "rain" || currentScene === "storm") {
    ctx.strokeStyle = "rgba(215,238,255,0.52)";
    ctx.lineWidth = 1.35;
    ctx.beginPath();
    for (const p of particles) {
      const prevY = p.y;
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      if (p.hitCooldown > 0) p.hitCooldown -= dt;

      let hitCard = false;
      if (p.hitCooldown <= 0 && Math.random() < 0.55) {
        for (const s of cardSurfaces) {
          if (p.x >= s.left && p.x <= s.right && prevY <= s.top && p.y >= s.top) {
            hitCard = true;
            splashes.push({ x: p.x, y: s.top, vx: -28, vy: -55, life: 0.28 });
            splashes.push({ x: p.x, y: s.top, vx: 26, vy: -48, life: 0.28 });
            break;
          }
        }
      }

      if (hitCard || p.y > H) {
        p.y = -20 - Math.random() * 60;
        p.x = Math.random() * (W + 60);
        p.hitCooldown = 0.08;
      } else {
        if (p.x < 0) p.x += W;
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(p.x + p.vx * 0.024, p.y + p.len);
      }
    }
    ctx.stroke();

    ctx.fillStyle = "rgba(225,245,255,0.75)";
    for (let i = splashes.length - 1; i >= 0; i--) {
      const sp = splashes[i];
      sp.x += sp.vx * dt;
      sp.y += sp.vy * dt;
      sp.vy += 260 * dt;
      sp.life -= dt;
      if (sp.life <= 0) {
        splashes.splice(i, 1);
      } else {
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, 1.3, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    if (currentScene === "storm") {
      if (Math.random() < 0.45 * dt) flashAlpha = 0.5;
      if (flashAlpha > 0) {
        ctx.fillStyle = "rgba(235,245,255," + flashAlpha.toFixed(2) + ")";
        ctx.fillRect(0, 0, W, H);
        flashAlpha -= 2.4 * dt;
      }
    }
  }

  if (currentScene === "snow") {
    ctx.fillStyle = "rgba(255,255,255,0.86)";
    for (const p of particles) {
      const prevY = p.y;
      p.drift += 1.6 * dt;
      p.x += Math.sin(p.drift) * 24 * dt;
      p.y += p.vy * dt;

      let landed = false;
      for (const s of cardSurfaces) {
        if (p.x >= s.left && p.x <= s.right && prevY <= s.top && p.y >= s.top) {
          landed = true;
          if (snowCaps.length < 140) {
            snowCaps.push({ x: p.x, offsetY: s.top, r: p.r * 1.15, life: 4.5 });
          }
          break;
        }
      }

      if (landed || p.y > H) {
        p.y = -15 - Math.random() * 40;
        p.x = Math.random() * W;
      } else {
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    for (let i = snowCaps.length - 1; i >= 0; i--) {
      const sc = snowCaps[i];
      sc.life -= dt;
      if (sc.life <= 0) {
        snowCaps.splice(i, 1);
      } else {
        ctx.fillStyle = "rgba(255,255,255," + Math.min(0.85, sc.life * 0.35).toFixed(2) + ")";
        ctx.beginPath();
        ctx.ellipse(sc.x, sc.offsetY, sc.r * 1.5, sc.r * 0.75, 0, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  requestAnimationFrame(animateSky);
}
requestAnimationFrame(animateSky);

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
  document.getElementById("hero-icon-box").innerHTML = get3DWeatherSvg(info.iconType, "hero-svg");
  document.getElementById("temp-main").textContent = c.temp + "°";
  document.getElementById("cond-line").textContent = info.label;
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
      get3DWeatherSvg(hInfo.iconType, "h-svg") +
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
      '<div class="d-mid">' + get3DWeatherSvg(dInfo.iconType, "d-svg") + '<span class="d-pop">' + (d.pop >= 15 ? d.pop + "٪" : "") + '</span></div>' +
      '<div class="d-temps"><span style="opacity:0.75">' + d.min + '°</span><div class="bar-wrap"><div class="bar-fill"></div></div><span>' + d.max + '°</span></div>';
    dList.appendChild(row);
  });

  setTimeout(updateCardSurfaces, 100);
}

async function loadAllData() {
  try {
    const res = await fetch("/api/data", {
      headers: {
        "X-Page-Token": PAGE_TOKEN,
        "X-Tg-Init-Data": tgApp?.initData || baleApp?.initData || "",
      },
    });
    if (!res.ok) throw new Error("خطای امنیتی " + res.status);
    appData = await res.json();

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
setInterval(loadAllData, 3 * 60 * 1000);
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
      text: "🌤 <b>هواشناسی زنده و وضعیت تعطیلی مدارس فارس</b>\n\nبرای مشاهده وضعیت لحظه‌ای هوای شهرهای فارس و آخرین اطلاعیه تعطیلی مدارس، روی دکمه زیر بزن:",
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

async function handleBaleUpdate(env, update, appUrl) {
  const cfg = getConfig(env);
  if (!cfg.BALE_TOKEN) return;

  const msg = update.message;
  if (!msg || !msg.chat || msg.chat.type !== "private") return;

  const uid = String(msg.from?.id || msg.chat.id);
  if (!(await checkRateLimit(env, `bale:${uid}`, 10))) return;

  const text = (msg.text || "").trim();
  if (text.startsWith("/start") || text === "/app" || text === "/hava") {
    await baleApi(cfg.BALE_TOKEN, "sendMessage", {
      chat_id: msg.chat.id,
      text: "🌤 هواشناسی زنده و وضعیت تعطیلی مدارس فارس\n\nبرای مشاهده وضعیت لحظه‌ای هوای شهرهای فارس و آخرین اطلاعیه تعطیلی مدارس، روی دکمه زیر بزنید:",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🌤 باز کردن اپلیکیشن هواشناسی و تعطیلی", web_app: { url: appUrl } }],
          [{ text: "📢 عضویت در کانال تعطیلی فارس", url: "https://ble.ir/TatiliFars" }],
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
        const validPage = await verifyPageToken(cfg.WEBHOOK_SECRET, pageTok);
        const tgCheck = initData ? await verifyTelegramInitData(initData, cfg.BOT_TOKEN) : { valid: false };

        if (!validPage && !tgCheck.valid) {
          return new Response(JSON.stringify({ error: "Forbidden" }), {
            status: 403,
            headers: securityHeaders({ "Content-Type": "application/json; charset=utf-8" }),
          });
        }

        const data = await getWeatherAndAqiPayload(env);
        return new Response(JSON.stringify(data), {
          headers: securityHeaders({
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "private, max-age=120",
          }),
        });
      }

      const pageToken = await createPageToken(cfg.WEBHOOK_SECRET);
      return new Response(renderMiniAppHtml(pageToken), {
        headers: securityHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    }

    if (request.method === "POST") {
      const cl = Number(request.headers.get("content-length") || "0");
      if (cl > 15360) {
        return new Response("Payload Too Large", { status: 413, headers: securityHeaders() });
      }

      // مسیر وب‌هوک بازوی بله
      if (url.pathname === "/bale") {
        let update;
        try {
          update = await request.json();
        } catch {
          return new Response("Bad Request", { status: 400, headers: securityHeaders() });
        }
        ctx.waitUntil(handleBaleUpdate(env, update, `${url.origin}/`).catch((e) => console.error(e)));
        return new Response("OK", { headers: securityHeaders() });
      }

      // مسیر وب‌هوک ربات تلگرام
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
