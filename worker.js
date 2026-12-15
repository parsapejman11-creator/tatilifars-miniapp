const CITIES = [
  { id: "shiraz", name: "شیراز", lat: 29.5918, lon: 52.5837, icao: "OISS" },
  { id: "marvdasht", name: "مرودشت", lat: 29.8742, lon: 52.8025, icao: "OISS" },
  { id: "jahrom", name: "جهرم", lat: 28.5, lon: 53.5605, icao: "OISJ" },
  { id: "fasa", name: "فسا", lat: 28.9383, lon: 53.6482, icao: "OISF" },
  { id: "kazerun", name: "کازرون", lat: 29.6195, lon: 51.6541, icao: "OISS" },
  { id: "darab", name: "داراب", lat: 28.7519, lon: 54.5444, icao: "OISD" },
  { id: "firuzabad", name: "فیروزآباد", lat: 28.8438, lon: 52.5707, icao: "OISS" },
  { id: "lar", name: "لار", lat: 27.6835, lon: 54.3414, icao: "OISL" },
  { id: "abadeh", name: "آباده", lat: 31.1608, lon: 52.6506, icao: "OISA" },
  { id: "nurabad", name: "نورآباد", lat: 30.1141, lon: 51.5217, icao: "OISS" },
  { id: "neyriz", name: "نی‌ریز", lat: 29.1988, lon: 54.3278, icao: "OISD" },
  { id: "eqlid", name: "اقلید", lat: 30.892, lon: 52.6844, icao: "OISA" },
  { id: "estahban", name: "استهبان", lat: 29.1265, lon: 54.0419, icao: "OISF" },
  { id: "gerash", name: "گراش", lat: 27.6652, lon: 54.1371, icao: "OISL" },
  { id: "lamerd", name: "لامرد", lat: 27.3339, lon: 53.1789, icao: "OISR" },
  { id: "sepidan", name: "سپیدان", lat: 30.2606, lon: 51.9839, icao: "OISS" },
];

const CACHE_TTL_MS = 5 * 60 * 60 * 1000; // آپدیت هر ۵ ساعت یک‌بار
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
  const exp = Date.now() + 60 * 60 * 1000;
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

    return { valid: true };
  } catch {
    return { valid: false };
  }
}

/* محدودیت درخواست فقط در رم (مصرف KV = صفر) */
async function checkRateLimit(env, key, maxPerMin = 30) {
  const now = Date.now();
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
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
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

function getConfig(env) {
  return {
    BOT_TOKEN: env.BOT_TOKEN || "",
    BALE_TOKEN: env.BALE_TOKEN || "",
    ADMIN_ID: String(env.ADMIN_ID || ""),
    WEBHOOK_SECRET: String(env.WEBHOOK_SECRET || env.BOT_TOKEN || "tatilifars_fallback_secret"),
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
      "https://aviationweather.gov/api/data/metar?ids=OISS,OISF,OISJ,OISA,OISD,OISL,OISR&format=json",
      {
        headers: { "User-Agent": "TatiliFarsWeather/4.3" },
        signal: AbortSignal.timeout(2000),
      }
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

/* کش ۵ ساعته برای حداقل مصرف KV */
async function getWeatherAndAqiPayload(env) {
  let staleCache = null;
  if (env.BOT_KV) {
    try {
      const cached = await env.BOT_KV.get("miniapp_data_v9");
      if (cached) {
        const parsed = JSON.parse(cached);
        staleCache = parsed.data;
        if (Date.now() - parsed.ts < CACHE_TTL_MS) return parsed.data;
      }
    } catch {}
  }

  try {
    const lats = CITIES.map((c) => c.lat).join(",");
    const lons = CITIES.map((c) => c.lon).join(",");

    const [wRes, aRes, metarMap] = await Promise.all([
      fetch(
        `https://api.open-meteo.com/v1/forecast?latitude=${lats}&longitude=${lons}&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,precipitation,rain,showers,snowfall,weather_code,wind_speed_10m,wind_direction_10m&hourly=temperature_2m,weather_code,precipitation_probability,precipitation,is_day&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,sunrise,sunset&timezone=Asia%2FTehran&forecast_days=4`,
        { signal: AbortSignal.timeout(4500) }
      ),
      fetch(
        `https://air-quality-api.open-meteo.com/v1/air-quality?latitude=${lats}&longitude=${lons}&current=us_aqi&timezone=Asia%2FTehran`,
        { signal: AbortSignal.timeout(4500) }
      ),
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
          t: (hourly.time[i] || "").slice(11, 16),
          tmp: Math.round(hourly.temperature_2m?.[i] ?? 0),
          c: hCode,
          p: hPop,
          d: hourly.is_day?.[i] ?? 1,
        });
      }

      let liveCode = cur.weather_code ?? 0;
      const curRain = (cur.rain ?? 0) + (cur.showers ?? 0) + (cur.precipitation ?? 0);
      const curSnow = cur.snowfall ?? 0;
      const nowPop = nextHours[0]?.p ?? 0;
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

      if (nextHours[0]) nextHours[0].c = liveCode;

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
          c: daily.weather_code?.[d] ?? 0,
          min: Math.round(daily.temperature_2m_min?.[d] ?? 0),
          max: Math.round(daily.temperature_2m_max?.[d] ?? 0),
          p: daily.precipitation_probability_max?.[d] ?? 0,
        });
      }

      const isAirportCity = ["shiraz", "fasa", "jahrom", "abadeh", "darab", "lar", "lamerd"].includes(c.id);
      const finalTemp =
        isAirportCity && typeof metar.temp === "number"
          ? metar.temp
          : Math.round(cur.temperature_2m ?? 0);

      return {
        id: c.id,
        name: c.name,
        temp: finalTemp,
        feels: Math.round(cur.apparent_temperature ?? finalTemp),
        hum: Math.round(cur.relative_humidity_2m ?? 0),
        wind: Math.round(cur.wind_speed_10m ?? 0),
        wdir: Math.round(cur.wind_direction_10m ?? 0),
        sr: (daily.sunrise?.[0] || "").slice(11, 16) || "--:--",
        ss: (daily.sunset?.[0] || "").slice(11, 16) || "--:--",
        day: cur.is_day ?? 1,
        code: liveCode,
        min: Math.round(daily.temperature_2m_min?.[0] ?? 0),
        max: Math.round(daily.temperature_2m_max?.[0] ?? 0),
        aqi: Math.round(a.current?.us_aqi ?? 45),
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
      cities: citiesData,
    };

    if (env.BOT_KV) {
      try {
        await env.BOT_KV.put("miniapp_data_v9", JSON.stringify({ ts: Date.now(), data: payload }), {
          expirationTtl: 86400,
        });
      } catch {}
    }

    return payload;
  } catch (err) {
    if (staleCache) return staleCache;
    throw err;
  }
}

function renderMiniAppHtml(pageToken, initialData, isBaleClient) {
  const sdkScript = isBaleClient
    ? `<script async src="https://tapi.bale.ai/js/bale-web-app.js" onload="initHostApp()"></script>`
    : `<script async src="https://telegram.org/js/telegram-web-app.js" onload="initHostApp()"></script>
<script async src="https://tapi.bale.ai/js/bale-web-app.js" onload="initHostApp()"></script>`;

  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"/>
<meta name="theme-color" id="meta-theme" content="#1150ab"/>
<title>هواشناسی زنده فارس</title>
${sdkScript}
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;600;700;800&display=swap" rel="stylesheet" media="print" onload="this.media='all'">
<style>
:root{
  --bg1:#1150ab;--bg2:#2f80e0;--bg3:#6db5f5;
  --card-bg:linear-gradient(155deg,rgba(255,255,255,0.20) 0%,rgba(255,255,255,0.08) 100%);
  --card-border:rgba(255,255,255,0.22);
  --card-top:rgba(255,255,255,0.42);
  --chip-bg:rgba(255,255,255,0.14);
  --chip-active-bg:#ffffff;--chip-active-text:#0f172a;
  --text:#ffffff;--muted:rgba(255,255,255,0.78);
  --pop:#bae6fd;--divider:rgba(255,255,255,0.14);
}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent;user-select:none;-webkit-user-select:none}
body{
  font-family:'Vazirmatn',system-ui,-apple-system,Tahoma,sans-serif;color:var(--text);
  min-height:100vh;overflow-x:hidden;position:relative;
  background:linear-gradient(175deg,var(--bg1) 0%,var(--bg2) 52%,var(--bg3) 100%);
}
body.theme-clear-day{--bg1:#1150ab;--bg2:#2f80e0;--bg3:#6db5f5}
body.theme-clear-night{--bg1:#050a18;--bg2:#0e1b3d;--bg3:#1c3163}
body.theme-partly-day{--bg1:#225899;--bg2:#4c87c4;--bg3:#86b3de}
body.theme-partly-night{--bg1:#0a1224;--bg2:#17274a;--bg3:#293f6e}
body.theme-cloudy{--bg1:#314054;--bg2:#4d6078;--bg3:#73879e}
body.theme-rain{--bg1:#121e2b;--bg2:#213347;--bg3:#354b63}
body.theme-storm{--bg1:#0b0f17;--bg2:#192130;--bg3:#2b354a}
body.theme-snow{--bg1:#334d68;--bg2:#597a99;--bg3:#8cabca}
body.theme-fog{--bg1:#434d57;--bg2:#64707d;--bg3:#8c98a3}
body.theme-dust{--bg1:#5e472d;--bg2:#876742;--bg3:#b09068}
body.mode-dark{
  --bg1:#05070a;--bg2:#0c1017;--bg3:#121822;
  --card-bg:linear-gradient(155deg,rgba(255,255,255,0.08) 0%,rgba(255,255,255,0.03) 100%);
  --card-border:rgba(255,255,255,0.10);--card-top:rgba(255,255,255,0.20);
  --chip-bg:rgba(255,255,255,0.07);--chip-active-bg:#ffffff;--chip-active-text:#090d16;
  --text:#f8fafc;--muted:#94a3b8;--pop:#7dd3fc;--divider:rgba(255,255,255,0.08);
}
body.mode-light{
  --bg1:#f1f5f9;--bg2:#f8fafc;--bg3:#ffffff;
  --card-bg:linear-gradient(155deg,rgba(255,255,255,0.96) 0%,rgba(241,245,249,0.92) 100%);
  --card-border:rgba(15,23,42,0.09);--card-top:#ffffff;
  --chip-bg:rgba(15,23,42,0.06);--chip-active-bg:#0f172a;--chip-active-text:#ffffff;
  --text:#0f172a;--muted:#475569;--pop:#0284c7;--divider:rgba(15,23,42,0.08);
}
.app{max-width:480px;margin:0 auto;padding:12px 15px 24px;display:flex;flex-direction:column;gap:12px}
.top-row{display:flex;align-items:center;gap:6px}
.city-bar{display:flex;gap:7px;overflow-x:auto;padding:2px 0;scrollbar-width:none;flex:1}
.city-bar::-webkit-scrollbar{display:none}
.city-chip{
  flex-shrink:0;background:var(--chip-bg);border:1px solid var(--card-border);color:var(--text);
  padding:6px 13px;border-radius:999px;font-family:inherit;font-size:12.5px;font-weight:600;cursor:pointer;
}
.city-chip.active{background:var(--chip-active-bg);color:var(--chip-active-text);font-weight:800;border-color:transparent}
.ico-btn{
  flex-shrink:0;display:inline-flex;align-items:center;justify-content:center;
  width:33px;height:33px;border-radius:50%;background:var(--chip-bg);
  border:1px solid var(--card-border);color:var(--text);cursor:pointer;font-size:14px;
}
.ico-btn.active{background:var(--chip-active-bg);color:var(--chip-active-text);border-color:transparent}
.cmp-card{display:none;flex-direction:column;gap:10px}
.cmp-card.open{display:flex}
.cmp-select{background:var(--chip-bg);color:var(--text);border:1px solid var(--card-border);border-radius:10px;padding:4px 8px;font-family:inherit;font-size:12px;font-weight:700}
.cmp-select option{background:#0f172a;color:#fff}
.cmp-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.cmp-col{background:rgba(0,0,0,0.08);border:1px solid var(--divider);border-radius:14px;padding:10px;text-align:center}
body.mode-light .cmp-col{background:rgba(15,23,42,0.04)}
.cmp-name{font-size:13.5px;font-weight:800;margin-bottom:4px}
.cmp-temp{font-size:28px;font-weight:300;line-height:1.1}
.cmp-meta{font-size:11px;color:var(--muted);margin-top:4px;line-height:1.6}
.hero{text-align:center;padding:4px 8px 2px}
.city-title{font-size:27px;font-weight:800}
.date-sub{font-size:12px;color:var(--muted);margin-top:2px}
.hero-temp-wrap{display:flex;align-items:center;justify-content:center;gap:10px;margin:6px 0 2px}
.hero-svg{width:62px;height:62px}
.temp-main{font-size:76px;font-weight:300;line-height:1;letter-spacing:-2px}
.cond-line{font-size:16px;font-weight:700}
.minmax-line{font-size:12.5px;color:var(--muted);margin-top:3px}
.pills-wrap{display:flex;flex-wrap:wrap;justify-content:center;gap:6px;margin-top:8px}
.tip-pill{display:inline-flex;align-items:center;padding:4px 11px;border-radius:999px;background:var(--chip-bg);border:1px solid var(--card-border);font-size:11.5px}
.report-btn{display:inline-flex;align-items:center;padding:4px 12px;border-radius:999px;background:var(--chip-active-bg);color:var(--chip-active-text);border:none;font-family:inherit;font-size:11.5px;font-weight:700;cursor:pointer}
.card{background:var(--card-bg);border:1px solid var(--card-border);border-top:1.5px solid var(--card-top);border-radius:20px;padding:13px 15px}
.card-head{display:flex;justify-content:space-between;align-items:center;font-size:12px;font-weight:700;color:var(--muted);margin-bottom:9px;padding-bottom:7px;border-bottom:1px solid var(--divider)}
.hourly-row{display:flex;gap:14px;overflow-x:auto;padding:3px 2px;scrollbar-width:none}
.hourly-row::-webkit-scrollbar{display:none}
.h-item{flex-shrink:0;min-width:52px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:5px}
.h-time{font-size:11.5px;color:var(--muted);font-weight:600}
.h-svg{width:32px;height:32px}
.h-pop{font-size:10.5px;color:var(--pop);font-weight:700;min-height:14px}
.h-temp{font-size:14.5px;font-weight:800}
.daily-list{display:flex;flex-direction:column;gap:10px}
.d-row{display:grid;grid-template-columns:1.15fr 0.8fr 1.35fr;align-items:center;font-size:13.5px;font-weight:600}
.d-mid{display:flex;align-items:center;gap:6px;justify-content:center}
.d-svg{width:28px;height:28px}
.d-pop{font-size:11px;color:var(--pop);font-weight:700;min-width:26px}
.d-temps{display:flex;align-items:center;justify-content:flex-end;gap:8px;font-size:13px}
.bar-wrap{width:52px;height:5px;border-radius:99px;background:var(--divider);overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#38bdf8,#facc15)}
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:9px}
.m-box{background:var(--card-bg);border:1px solid var(--card-border);border-top:1.5px solid var(--card-top);border-radius:18px;padding:11px 13px}
.m-lbl{font-size:11.5px;color:var(--muted);margin-bottom:4px}
.m-val{font-size:20px;font-weight:800;display:flex;align-items:center;gap:6px}
.m-sub{font-size:11px;color:var(--muted);margin-top:2px}
.wind-arrow{display:inline-block;font-size:15px}
.sun-strip{display:flex;justify-content:space-around;align-items:center;padding:10px 14px;border-radius:18px;background:var(--card-bg);border:1px solid var(--card-border);font-size:12.5px;font-weight:700}
.sun-lbl{font-size:11.5px;color:var(--muted);font-weight:600}
.footer-bar{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 2px 0}
.footer-btns{display:flex;align-items:center;gap:6px}
.mini-btn{
  display:inline-flex;align-items:center;gap:5px;
  background:transparent;border:1px solid var(--card-border);
  color:var(--muted);padding:5px 10px;border-radius:999px;
  font-family:inherit;font-size:11px;font-weight:600;cursor:pointer;
}
.safe-dot{
  width:6px;height:6px;border-radius:50%;background:#10b981;
  box-shadow:0 0 6px #10b981;display:inline-block;
}
.ch-btn{display:inline-flex;align-items:center;background:var(--chip-bg);border:1px solid var(--card-border);color:var(--text);text-decoration:none;padding:6px 13px;border-radius:999px;font-weight:700;font-size:11.5px}
.copyright{text-align:center;font-size:10.5px;color:var(--muted);opacity:0.8;padding-top:4px;line-height:1.6}

.modal-bg{
  position:fixed;inset:0;z-index:50;background:rgba(0,0,0,0.65);
  display:none;align-items:center;justify-content:center;padding:16px;
}
.modal-bg.open{display:flex}
.modal-box{
  width:100%;max-width:410px;background:#0f172a;color:#f8fafc;
  border:1px solid rgba(255,255,255,0.16);border-radius:22px;padding:18px;
  box-shadow:0 20px 45px rgba(0,0,0,0.45);
}
body.mode-light .modal-box{background:#ffffff;color:#0f172a;border-color:rgba(15,23,42,0.12)}
.modal-title{font-size:14.5px;font-weight:800;margin-bottom:8px;display:flex;align-items:center;gap:8px}
.shield-badge{
  display:inline-flex;align-items:center;justify-content:center;
  width:28px;height:28px;border-radius:50%;
  background:rgba(16,185,129,0.16);color:#10b981;font-size:14px;
}
.modal-intro{font-size:12px;line-height:1.7;opacity:0.86;margin-bottom:10px}
.modal-list{list-style:none;display:flex;flex-direction:column;gap:7px;font-size:12px;line-height:1.72;opacity:0.94}
.modal-close{
  margin-top:14px;width:100%;padding:9px;border-radius:12px;border:none;
  background:#2563eb;color:#fff;font-family:inherit;font-size:13px;font-weight:700;cursor:pointer;
}
</style>
</head>
<body class="theme-clear-day">
<svg width="0" height="0" style="position:absolute">
  <defs>
    <radialGradient id="g-sun" cx="35%" cy="35%" r="65%"><stop offset="0%" stop-color="#FFF9C4"/><stop offset="55%" stop-color="#FDB813"/><stop offset="100%" stop-color="#EA580C"/></radialGradient>
    <radialGradient id="g-moon" cx="30%" cy="30%" r="70%"><stop offset="0%" stop-color="#FEF9C3"/><stop offset="65%" stop-color="#FDE047"/><stop offset="100%" stop-color="#CA8A04"/></radialGradient>
    <linearGradient id="g-cl-l" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#FFFFFF"/><stop offset="100%" stop-color="#CBD5E1"/></linearGradient>
    <linearGradient id="g-cl-d" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#CBD5E1"/><stop offset="100%" stop-color="#64748B"/></linearGradient>
    <linearGradient id="g-rn" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#7DD3FC"/><stop offset="100%" stop-color="#0284C7"/></linearGradient>
    <linearGradient id="g-bt" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#FEF08A"/><stop offset="100%" stop-color="#F59E0B"/></linearGradient>
  </defs>
</svg>

<div class="app">
  <div class="top-row">
    <div class="city-bar" id="city-bar"></div>
    <button class="ico-btn" id="cmp-btn" type="button" title="مقایسه دو شهر">⚖️</button>
    <button class="ico-btn" id="mode-btn" type="button" title="حالت شب و روز">🌤</button>
  </div>

  <div class="card cmp-card" id="cmp-card">
    <div class="card-head" style="margin-bottom:0;padding-bottom:6px">
      <span>⚖️ مقایسه دو شهر فارس</span>
      <select class="cmp-select" id="cmp-select"></select>
    </div>
    <div class="cmp-grid" id="cmp-grid"></div>
  </div>

  <div class="hero">
    <div class="city-title" id="city-name">شیراز</div>
    <div class="date-sub" id="date-sub">...</div>
    <div class="hero-temp-wrap">
      <div id="hero-icon-box"></div>
      <div class="temp-main" id="temp-main">--°</div>
    </div>
    <div class="cond-line" id="cond-line">در حال دریافت...</div>
    <div class="minmax-line" id="minmax-line">بیشینه --° • کمینه --°</div>
    <div class="pills-wrap">
      <span class="tip-pill" id="wear-pill">👕 ...</span>
      <button class="report-btn" id="quick-report-btn" type="button">📤 کپی گزارش هوا</button>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>⏱ پیش‌بینی ساعتی</span>
      <span id="upd-time">آپدیت ۵ ساعته</span>
    </div>
    <div class="hourly-row" id="hourly-row"></div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>📅 روزهای آینده</span>
      <span>احتمال بارش</span>
    </div>
    <div class="daily-list" id="daily-list"></div>
  </div>

  <div class="metrics">
    <div class="m-box"><div class="m-lbl">🌫 آلودگی (AQI)</div><div class="m-val" id="m-aqi">--</div><div class="m-sub" id="m-aqi-sub">...</div></div>
    <div class="m-box"><div class="m-lbl">🌡 دمای حسی</div><div class="m-val" id="m-feels">--°</div><div class="m-sub">حس واقعی دما</div></div>
    <div class="m-box"><div class="m-lbl">💧 رطوبت</div><div class="m-val" id="m-hum">--٪</div><div class="m-sub">رطوبت نسبی</div></div>
    <div class="m-box"><div class="m-lbl">💨 باد</div><div class="m-val"><span id="m-wind">--</span> <span class="wind-arrow" id="m-warrow">↑</span></div><div class="m-sub" id="m-wdir">کیلومتر/ساعت</div></div>
  </div>

  <div class="sun-strip">
    <div>🌅 <span class="sun-lbl">طلوع:</span> <span id="m-sr">--:--</span></div>
    <div>🌇 <span class="sun-lbl">غروب:</span> <span id="m-ss">--:--</span></div>
  </div>

  <div class="footer-bar">
    <div class="footer-btns">
      <button class="mini-btn" id="privacy-btn" type="button"><span class="safe-dot"></span> حریم خصوصی</button>
    </div>
    <a class="ch-btn" id="ch-link" href="https://t.me/TatiliFars" target="_blank">کانال تعطیلی فارس</a>
  </div>

  <div class="copyright">
    © All rights reserved by <b>Parsa Juju</b>
  </div>
</div>

<!-- بیانیه رسمی حریم خصوصی و امنیت کاربران -->
<div class="modal-bg" id="privacy-modal">
  <div class="modal-box">
    <div class="modal-title"><span class="shield-badge">🔒</span> بیانیه حریم خصوصی و امنیت کاربران</div>
    <div class="modal-intro">حفظ حریم خصوصی و امنیت داده‌های شما اولویت اصلی ماست. فعالیت این سامانه بر پایه اصول شفافیت و حداقل دسترسی طراحی شده است:</div>
    <ul class="modal-list">
      <li>• <b>عدم دسترسی به سخت‌افزار:</b> هیچ دسترسی به دوربین، میکروفون، مخاطبین، پیام‌ها، گالری یا موقعیت مکانی دقیق (GPS) شما نداریم و هیچ صدا یا تصویری ضبط نمی‌شود.</li>
      <li>• <b>عدم جمع‌آوری و فروش داده:</b> هیچ اطلاعات هویتی، شماره تلفن یا تاریخچه فعالیت شما در سرور ذخیره یا به شخص ثالث منتقل نمی‌شود.</li>
      <li>• <b>ذخیره‌سازی محلی:</b> تنها شهر انتخابی و تم نمایش (شب/روز) برای راحتی شما روی حافظه خود گوشی نگهداری می‌شود.</li>
      <li>• <b>ارتباط رمزنگاری‌شده:</b> تمامی ارتباطات از طریق پروتکل امن HTTPS و بدون کوکی یا ردیاب تبلیغاتی انجام می‌گیرد.</li>
    </ul>
    <button class="modal-close" id="privacy-close" type="button">متوجه شدم و ادامه</button>
  </div>
</div>

<script>
const PAGE_TOKEN = ${JSON.stringify(pageToken)};
const INITIAL_DATA = ${JSON.stringify(initialData || null)};

const HEADER_COLORS = {
  "theme-clear-day": "#1150ab",
  "theme-clear-night": "#050a18",
  "theme-partly-day": "#225899",
  "theme-partly-night": "#0a1224",
  "theme-cloudy": "#314054",
  "theme-rain": "#121e2b",
  "theme-storm": "#0b0f17",
  "theme-snow": "#334d68",
  "theme-fog": "#434d57",
  "theme-dust": "#5e472d",
  "mode-dark": "#05070a",
  "mode-light": "#f1f5f9",
};

function syncTopColor(themeCls) {
  const color = displayMode === "dark" ? HEADER_COLORS["mode-dark"]
    : displayMode === "light" ? HEADER_COLORS["mode-light"]
    : (HEADER_COLORS[themeCls] || "#1150ab");
  const meta = document.getElementById("meta-theme");
  if (meta) meta.setAttribute("content", color);
  try {
    if (window.Telegram?.WebApp?.setHeaderColor) window.Telegram.WebApp.setHeaderColor(color);
    if (window.Telegram?.WebApp?.setBackgroundColor) window.Telegram.WebApp.setBackgroundColor(color);
  } catch {}
}

function initHostApp() {
  if (window.Telegram?.WebApp) { window.Telegram.WebApp.ready(); window.Telegram.WebApp.expand(); }
  if (window.Bale?.WebApp) {
    window.Bale.WebApp.ready(); window.Bale.WebApp.expand();
    const chLink = document.getElementById("ch-link");
    if (chLink) chLink.href = "https://ble.ir/TatiliFars";
  }
}
initHostApp();

let appData = INITIAL_DATA;
let selectedCityId = localStorage.getItem("tf_city") || "shiraz";
let compareCityId = localStorage.getItem("tf_cmp_city") || "marvdasht";
let displayMode = localStorage.getItem("tf_mode") || "sky";
let lastThemeCls = "theme-clear-day";

function applyDisplayMode() {
  document.body.classList.remove("mode-dark", "mode-light");
  const btn = document.getElementById("mode-btn");
  if (displayMode === "dark") { document.body.classList.add("mode-dark"); btn.textContent = "🌙"; }
  else if (displayMode === "light") { document.body.classList.add("mode-light"); btn.textContent = "☀️"; }
  else { btn.textContent = "🌤"; }
  syncTopColor(lastThemeCls);
}
applyDisplayMode();

document.getElementById("mode-btn").addEventListener("click", () => {
  displayMode = displayMode === "sky" ? "dark" : displayMode === "dark" ? "light" : "sky";
  try { localStorage.setItem("tf_mode", displayMode); } catch {}
  applyDisplayMode();
});

function windDirFa(deg) {
  const dirs = ["شمالی", "شمال‌شرقی", "شرقی", "جنوب‌شرقی", "جنوبی", "جنوب‌غربی", "غربی", "شمال‌غربی"];
  return dirs[Math.round(((deg % 360) / 45)) % 8];
}

function getClothingTip(c, scene) {
  if (scene === "rain" || scene === "storm") return "☔ بارانی و چتر همراه داشته باشید";
  if (scene === "snow" || c.feels <= 4) return "🧥 کاپشن و لباس گرم بپوشید";
  if (c.feels <= 12) return "🧥 ژاکت یا هودی گرم مناسب است";
  if (c.feels <= 20) return "👕 لباس آستین‌بلند سبک";
  if (c.feels <= 28) return "👕 لباس نخی و خنک";
  return "🕶️ لباس خنک و عینک آفتابی";
}

function get3DWeatherSvg(type, cls) {
  const cl = '<path d="M18 39h27a10 10 0 0 0 1.3-19.9A14 14 0 0 0 19 16 11.5 11.5 0 0 0 18 39z" fill="url(#g-cl-l)"/>';
  const cd = '<path d="M18 39h27a10 10 0 0 0 1.3-19.9A14 14 0 0 0 19 16 11.5 11.5 0 0 0 18 39z" fill="url(#g-cl-d)"/>';
  const sun = '<circle cx="32" cy="32" r="14" fill="url(#g-sun)"/>';
  const moon = '<path d="M38 14a16 16 0 1 0 14 23.6A13 13 0 0 1 38 14z" fill="url(#g-moon)"/>';
  const sunC = '<circle cx="43" cy="21" r="10.5" fill="url(#g-sun)"/>';
  const moonC = '<path d="M45 11a10 10 0 1 0 9 14.5A8.5 8.5 0 0 1 45 11z" fill="url(#g-moon)"/>';
  const svgs = {
    "clear-day": sun, "clear-night": moon, "partly-day": sunC + cl, "partly-night": moonC + cl,
    "cloudy": cl, "drizzle": sunC + cl + '<g stroke="url(#g-rn)" stroke-width="2.6" stroke-linecap="round"><line x1="24" y1="44" x2="21" y2="51"/><line x1="34" y1="44" x2="31" y2="51"/><line x1="44" y1="44" x2="41" y2="51"/></g>',
    "rain": cd + '<g stroke="url(#g-rn)" stroke-width="2.8" stroke-linecap="round"><line x1="22" y1="44" x2="18" y2="54"/><line x1="32" y1="44" x2="28" y2="56"/><line x1="42" y1="44" x2="38" y2="54"/></g>',
    "storm": cd + '<polygon points="33,38 25,50 32,50 29,59 41,46 34,46" fill="url(#g-bt)"/>',
    "snow": cl + '<g fill="#CBD5E1"><circle cx="23" cy="47" r="2.5"/><circle cx="33" cy="52" r="2.7"/><circle cx="43" cy="47" r="2.5"/></g>',
    "fog": cl + '<g stroke="#94A3B8" stroke-width="2.8" stroke-linecap="round"><line x1="16" y1="45" x2="48" y2="45"/><line x1="20" y1="51" x2="44" y2="51"/></g>',
    "dust": '<g stroke="#F59E0B" stroke-width="3" stroke-linecap="round"><path d="M14 25h28"/><path d="M12 34h36"/><path d="M18 43h22"/></g>',
  };
  return '<svg class="' + cls + '" viewBox="0 0 64 64" fill="none">' + (svgs[type] || svgs["clear-day"]) + '</svg>';
}

function decodeWeather(code, isDay, aqi) {
  if ([95, 96, 99].includes(code)) return { label: "رعدوبرق و رگبار", iconType: "storm", scene: "storm" };
  if ([71, 73, 75, 77, 85, 86].includes(code)) return { label: "برفی", iconType: "snow", scene: "snow" };
  if ([51, 53, 55, 56, 57].includes(code)) return { label: "نم‌نم باران", iconType: "drizzle", scene: "rain" };
  if ([61, 63, 65, 66, 67, 80, 81, 82].includes(code)) return { label: "بارانی", iconType: "rain", scene: "rain" };
  if ([45, 48].includes(code)) return { label: "مه‌آلود", iconType: "fog", scene: "fog" };
  if (aqi >= 150) return { label: "غبارآلود", iconType: "dust", scene: "dust" };
  if (code === 3) return { label: "تمام ابری", iconType: "cloudy", scene: "cloudy" };
  if (code === 1 || code === 2) return { label: "نیمه‌ابری", iconType: isDay ? "partly-day" : "partly-night", scene: "partly" };
  return { label: isDay ? "صاف و آفتابی" : "صاف و پرستاره", iconType: isDay ? "clear-day" : "clear-night", scene: "clear" };
}

function aqiInfo(aqi) {
  if (aqi <= 50) return "🟢 پاک";
  if (aqi <= 100) return "🟡 قابل قبول";
  if (aqi <= 150) return "🟠 ناسالم (حساس)";
  if (aqi <= 200) return "🔴 ناسالم";
  return "🟣 بسیار ناسالم";
}

function renderCompare() {
  if (!appData) return;
  const c1 = appData.cities.find((x) => x.id === selectedCityId) || appData.cities[0];
  const c2 = appData.cities.find((x) => x.id === compareCityId) || appData.cities[1] || appData.cities[0];
  const i1 = decodeWeather(c1.code, c1.day, c1.aqi);
  const i2 = decodeWeather(c2.code, c2.day, c2.aqi);
  document.getElementById("cmp-grid").innerHTML = [{ c: c1, i: i1 }, { c: c2, i: i2 }].map(({ c, i }) =>
    '<div class="cmp-col"><div class="cmp-name">' + c.name + '</div><div class="cmp-temp">' + c.temp + '°</div>' +
    '<div class="cmp-meta">' + i.label + '<br>کمینه ' + c.min + '° • بیشینه ' + c.max + '°<br>باد ' + c.wind + ' • AQI ' + c.aqi + '</div></div>'
  ).join("");
}

document.getElementById("cmp-btn").addEventListener("click", () => {
  const open = document.getElementById("cmp-card").classList.toggle("open");
  document.getElementById("cmp-btn").classList.toggle("active", open);
  if (open) renderCompare();
});
document.getElementById("cmp-select").addEventListener("change", (e) => {
  compareCityId = e.target.value;
  try { localStorage.setItem("tf_cmp_city", compareCityId); } catch {}
  renderCompare();
});

function renderCity(cityId) {
  selectedCityId = cityId;
  try { localStorage.setItem("tf_city", cityId); } catch {}
  if (!appData) return;
  const c = appData.cities.find((x) => x.id === cityId) || appData.cities[0];
  document.querySelectorAll(".city-chip").forEach((el) => el.classList.toggle("active", el.dataset.id === c.id));

  const info = decodeWeather(c.code, c.day, c.aqi);
  lastThemeCls = info.scene === "clear" ? (c.day ? "theme-clear-day" : "theme-clear-night")
    : info.scene === "partly" ? (c.day ? "theme-partly-day" : "theme-partly-night")
    : "theme-" + info.scene;
  document.body.className = lastThemeCls + (displayMode === "dark" ? " mode-dark" : displayMode === "light" ? " mode-light" : "");
  syncTopColor(lastThemeCls);

  document.getElementById("city-name").textContent = c.name;
  document.getElementById("date-sub").textContent = appData.dateFa;
  document.getElementById("hero-icon-box").innerHTML = get3DWeatherSvg(info.iconType, "hero-svg");
  document.getElementById("temp-main").textContent = c.temp + "°";
  document.getElementById("cond-line").textContent = info.label;
  document.getElementById("minmax-line").textContent = "بیشینه " + c.max + "° • کمینه " + c.min + "°";
  document.getElementById("wear-pill").textContent = getClothingTip(c, info.scene);

  document.getElementById("m-aqi").textContent = c.aqi;
  document.getElementById("m-aqi-sub").textContent = aqiInfo(c.aqi);
  document.getElementById("m-feels").textContent = c.feels + "°";
  document.getElementById("m-hum").textContent = c.hum + "٪";
  document.getElementById("m-wind").textContent = c.wind;
  document.getElementById("m-warrow").style.transform = "rotate(" + (c.wdir || 0) + "deg)";
  document.getElementById("m-wdir").textContent = "کیلومتر/ساعت • " + windDirFa(c.wdir || 0);
  document.getElementById("m-sr").textContent = c.sr || "--:--";
  document.getElementById("m-ss").textContent = c.ss || "--:--";

  document.getElementById("hourly-row").innerHTML = c.hourly.map((h, idx) => {
    const hInfo = decodeWeather(h.c, h.d, 40);
    return '<div class="h-item"><div class="h-time">' + (idx === 0 ? "اکنون" : h.t) + '</div>' +
      get3DWeatherSvg(hInfo.iconType, "h-svg") +
      '<div class="h-pop">' + (h.p >= 15 ? h.p + "٪" : "") + '</div><div class="h-temp">' + h.tmp + '°</div></div>';
  }).join("");

  document.getElementById("daily-list").innerHTML = c.daily.map((d) => {
    const dInfo = decodeWeather(d.c, 1, 40);
    return '<div class="d-row"><div>' + d.day + '</div><div class="d-mid">' +
      get3DWeatherSvg(dInfo.iconType, "d-svg") + '<span class="d-pop">' + (d.p >= 15 ? d.p + "٪" : "") + '</span></div>' +
      '<div class="d-temps"><span style="opacity:0.75">' + d.min + '°</span><div class="bar-wrap"><div class="bar-fill"></div></div><span>' + d.max + '°</span></div></div>';
  }).join("");

  if (document.getElementById("cmp-card").classList.contains("open")) renderCompare();
}

function buildCityBar() {
  const bar = document.getElementById("city-bar");
  const sel = document.getElementById("cmp-select");
  bar.innerHTML = ""; sel.innerHTML = "";
  appData.cities.forEach((c) => {
    const btn = document.createElement("button");
    btn.className = "city-chip"; btn.dataset.id = c.id; btn.textContent = c.name;
    btn.onclick = () => renderCity(c.id);
    bar.appendChild(btn);
    const opt = document.createElement("option");
    opt.value = c.id; opt.textContent = c.name;
    if (c.id === compareCityId) opt.selected = true;
    sel.appendChild(opt);
  });
}

document.getElementById("quick-report-btn").addEventListener("click", async () => {
  if (!appData) return;
  const c = appData.cities.find((x) => x.id === selectedCityId) || appData.cities[0];
  const info = decodeWeather(c.code, c.day, c.aqi);
  const text = "🌤 هوای " + c.name + " (" + appData.updatedAt + ")\\n🌡 دما: " + c.temp + "° | " + info.label + "\\n📉 کمینه " + c.min + "° • بیشینه " + c.max + "°\\n📢 @TatiliFars";
  try {
    await navigator.clipboard.writeText(text);
    const btn = document.getElementById("quick-report-btn");
    btn.textContent = "✓ کپی شد";
    setTimeout(() => (btn.textContent = "📤 کپی گزارش هوا"), 1500);
  } catch {}
});

const pModal = document.getElementById("privacy-modal");
function closePrivacy() {
  pModal.classList.remove("open");
  try { localStorage.setItem("tf_privacy_v2", "1"); } catch {}
}
document.getElementById("privacy-btn").addEventListener("click", () => pModal.classList.add("open"));
document.getElementById("privacy-close").addEventListener("click", closePrivacy);
pModal.addEventListener("click", (e) => { if (e.target === pModal) closePrivacy(); });

try {
  if (!localStorage.getItem("tf_privacy_v2")) {
    setTimeout(() => pModal.classList.add("open"), 400);
  }
} catch {}

if (appData && Array.isArray(appData.cities)) {
  try { localStorage.setItem("tf_cache", JSON.stringify(appData)); } catch {}
  buildCityBar();
  document.getElementById("upd-time").textContent = "آپدیت " + appData.updatedAt;
  renderCity(selectedCityId);
}
</script>
</body>
</html>`;
}

async function handleBotUpdate(env, update, appUrl) {
  const cfg = getConfig(env);
  if (!cfg.BOT_TOKEN) return;

  if (update.my_chat_member) {
    const chat = update.my_chat_member.chat;
    const st = update.my_chat_member.new_chat_member?.status;
    if (chat && ["member", "administrator"].includes(st)) {
      await tg(cfg.BOT_TOKEN, "leaveChat", { chat_id: chat.id });
    }
    return;
  }

  const msg = update.message;
  if (!msg || !msg.chat || msg.chat.type !== "private") return;
  const uid = String(msg.from?.id || msg.chat.id);
  if (!(await checkRateLimit(env, `tg:${uid}`, 8))) return;

  const text = (msg.text || "").trim();
  if (text.startsWith("/start") || text === "/app" || text === "/hava") {
    await tg(cfg.BOT_TOKEN, "sendMessage", {
      chat_id: msg.chat.id,
      text:
        "🌤 <b>هواشناسی زنده شهرهای فارس</b>\n\n" +
        "برای مشاهده دمای لحظه‌ای، پیش‌بینی ساعتی، مقایسه شهرها و شاخص آلودگی هوا، روی دکمه زیر بزنید.\n\n" +
        "🔒 <b>بیانیه حریم خصوصی و امنیت شما:</b>\n" +
        "• هیچ دسترسی به دوربین، میکروفون، مخاطبین یا موقعیت مکانی (GPS) شما نداریم.\n" +
        "• هیچ صدا، تصویر یا اطلاعات هویتی از شما ضبط و ذخیره نمی‌شود.\n" +
        "• ارتباطات کاملاً رمزنگاری‌شده (HTTPS) و بدون ردیاب است.\n\n" +
        "© All rights reserved by <b>Parsa Juju</b>",
      parse_mode: "HTML",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🌤 باز کردن اپلیکیشن هواشناسی", web_app: { url: appUrl } }],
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
  if (!(await checkRateLimit(env, `bale:${uid}`, 8))) return;

  const text = (msg.text || "").trim();
  if (text.startsWith("/start") || text === "/app" || text === "/hava") {
    await baleApi(cfg.BALE_TOKEN, "sendMessage", {
      chat_id: msg.chat.id,
      text:
        "🌤 هواشناسی زنده شهرهای فارس\n\n" +
        "برای مشاهده دمای لحظه‌ای، پیش‌بینی ساعتی، مقایسه شهرها و شاخص آلودگی هوا، روی دکمه زیر بزنید.\n\n" +
        "🔒 بیانیه حریم خصوصی و امنیت شما:\n" +
        "• هیچ دسترسی به دوربین، میکروفون، مخاطبین یا موقعیت مکانی (GPS) شما نداریم.\n" +
        "• هیچ صدا، تصویر یا اطلاعات هویتی از شما ضبط و ذخیره نمی‌شود.\n" +
        "• ارتباطات کاملاً رمزنگاری‌شده (HTTPS) و بدون ردیاب است.\n\n" +
        "© All rights reserved by Parsa Juju",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🌤 باز کردن اپلیکیشن هواشناسی", web_app: { url: appUrl } }],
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
      if (!(await checkRateLimit(env, `ip:${clientIp}`, 30))) {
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
            "Cache-Control": "private, max-age=3600",
          }),
        });
      }

      const ua = (request.headers.get("User-Agent") || "").toLowerCase();
      const ref = (request.headers.get("Referer") || "").toLowerCase();
      const isBaleClient = ua.includes("bale") || ref.includes("bale.ai") || ref.includes("ble.ir");

      const [pageToken, initialData] = await Promise.all([
        createPageToken(cfg.WEBHOOK_SECRET),
        getWeatherAndAqiPayload(env).catch(() => null),
      ]);

      return new Response(renderMiniAppHtml(pageToken, initialData, isBaleClient), {
        headers: securityHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      });
    }

    if (request.method === "POST") {
      const cl = Number(request.headers.get("content-length") || "0");
      if (cl > 15360) return new Response("Payload Too Large", { status: 413, headers: securityHeaders() });

      if (url.pathname === "/bale") {
        let update;
        try { update = await request.json(); } catch { return new Response("Bad Request", { status: 400 }); }
        ctx.waitUntil(handleBaleUpdate(env, update, `${url.origin}/`).catch(() => {}));
        return new Response("OK", { headers: securityHeaders() });
      }

      const headerToken = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
      if (!cfg.WEBHOOK_SECRET || !timingSafeEqual(headerToken, cfg.WEBHOOK_SECRET)) {
        return new Response("Unauthorized", { status: 403, headers: securityHeaders() });
      }

      let update;
      try { update = await request.json(); } catch { return new Response("Bad Request", { status: 400 }); }
      ctx.waitUntil(handleBotUpdate(env, update, `${url.origin}/`).catch(() => {}));
      return new Response("OK", { headers: securityHeaders() });
    }

    return new Response("OK", { headers: securityHeaders() });
  },

  /* تایمر خودکار غیرفعال شد تا مصرف اضافی نداشته باشد */
  async scheduled(event, env, ctx) {},
};
