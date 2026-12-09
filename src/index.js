const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store, max-age=0",
  "x-content-type-options": "nosniff"
};

const OTP_TTL_SECONDS = 300;
const RESEND_WAIT_SECONDS = 60;
const MAX_SENDS_PER_PHONE_PER_DAY = 10;
const MAX_SENDS_PER_IP_PER_DAY = 20;
const MAX_VERIFY_ATTEMPTS = 5;
// Cloudflare Workers enforces a 100,000-iteration PBKDF2 ceiling.
const PASSWORD_HASH_ITERATIONS = 100000;
// Sliding 30-day persistent session; browser cookie remains HttpOnly, Secure and SameSite=Lax.
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const SESSION_COOKIE_NAME = "mosaferan_session_v2";
const LEGACY_SESSION_COOKIE_NAME = "mosaferan_session";
const SESSION_COOKIE_DOMAIN = ".mosaferan365.ir";
const SUPPORT_EMAIL = "info@mosaferan365.ir";
const SUPPORT_SENDER = "Mosaferan <info@mosaferan365.ir>";
const SUPPORT_COOLDOWN_SECONDS = 60;
const MAX_SUPPORT_MESSAGES_PER_IP_PER_DAY = 5;
const MAX_AVATAR_BYTES = 128 * 1024;
const AVATAR_PRESETS = new Set(["leaf", "mountain", "flower", "wave", "sunrise", "sparkle"]);
const MAX_HOST_DOCUMENT_BYTES = 5 * 1024 * 1024;
const MAX_HOST_DOCUMENT_CHUNK_BYTES = 128 * 1024;
const MAX_HOST_DOCUMENT_CHUNK_COUNT = Math.ceil(MAX_HOST_DOCUMENT_BYTES / MAX_HOST_DOCUMENT_CHUNK_BYTES);
const MAX_HOST_ONBOARDING_REQUEST_BYTES = 15 * 1024 * 1024;
const MAX_HOST_PHOTO_BYTES = 2 * 1024 * 1024;
const MAX_HOST_PHOTO_CHUNK_BYTES = 128 * 1024;
const MAX_HOST_PHOTO_CHUNK_COUNT = Math.ceil(MAX_HOST_PHOTO_BYTES / MAX_HOST_PHOTO_CHUNK_BYTES);
const MAX_HOST_PHOTO_COUNT = 30;
const HOST_ACCOMMODATION_TYPES = new Set([
  "villa", "apartment", "cabin", "house", "suite", "hotel_apartment",
  "hostel", "guesthouse", "traditional_hotel", "pension", "eco_lodge",
  "rural_nomadic"
]);
const HOST_RENTAL_TYPES = new Set(["entire", "semi_private", "shared"]);
const HOST_PHOTO_AREAS = new Set([
  "exterior", "living_room", "bedroom", "kitchen", "bathroom", "toilet",
  "terrace", "balcony", "pool", "yard", "view", "parking", "other"
]);


function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders }
  });
}

function normaliseDigits(value) {
  return String(value ?? "")
    .replace(/[۰-۹]/g, digit => String("۰۱۲۳۴۵۶۷۸۹".indexOf(digit)))
    .replace(/[٠-٩]/g, digit => String("٠١٢٣٤٥٦٧٨٩".indexOf(digit)));
}

function normaliseIranianPhone(value) {
  let phone = normaliseDigits(value).replace(/\D/g, "");
  if (phone.startsWith("0098")) phone = "0" + phone.slice(4);
  else if (phone.startsWith("98")) phone = "0" + phone.slice(2);
  else if (/^9\d{9}$/.test(phone)) phone = "0" + phone;
  return /^09\d{9}$/.test(phone) ? phone : null;
}

function maskPhone(phone) {
  return phone.slice(0, 4) + "*****" + phone.slice(-2);
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function hmacOtp(secret, phone, code) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode("mosaferan-otp-v1:" + phone + ":" + code)
  );
  return [...new Uint8Array(signature)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function hashProfilePassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PASSWORD_HASH_ITERATIONS },
    key,
    256
  );
  const toHex = bytes => [...new Uint8Array(bytes)]
    .map(byte => byte.toString(16).padStart(2, "0")).join("");
  return {
    algorithm: "PBKDF2-SHA-256",
    iterations: PASSWORD_HASH_ITERATIONS,
    salt: toHex(salt),
    hash: toHex(derived)
  };
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

function newOtp() {
  const values = new Uint32Array(1);
  crypto.getRandomValues(values);
  return String(values[0] % 1000000).padStart(6, "0");
}

function newSessionToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 4096) return null;
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

function missingConfiguration(env) {
  const missing = [];
  if (!env.KV_BINDING) missing.push("اتصال فضای ذخیره‌سازی KV");
  if (!env.KAVENEGAR_API_KEY) missing.push("کلید API کاوه‌نگار");
  if (!env.KAVENEGAR_TEMPLATE) missing.push("نام الگوی پیامک تأیید");
  if (!env.OTP_HMAC_SECRET || String(env.OTP_HMAC_SECRET).length < 32) {
    missing.push("کلید امنیتی OTP (حداقل ۳۲ نویسه)");
  }
  return missing;
}

async function sendOtp(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "درخواست نامعتبر است." }, 405);
  const body = await readJson(request);
  if (!body) return json({ ok: false, message: "اطلاعات ارسالی معتبر نیست." }, 400);

  const phone = normaliseIranianPhone(body.phone);
  const role = body.type === "host" ? "host" : "guest";
  const name = String(body.name || "").trim().slice(0, 80);

  if (!phone) return json({ ok: false, message: "شماره موبایل معتبر نیست. شماره را با ۰۹ وارد کنید." }, 400);
  const missingSettings = missingConfiguration(env);
  if (missingSettings.length) {
    return json({
      ok: false,
      message: "برای فعال‌شدن ورود پیامکی، این تنظیمات در Cloudflare کامل نیست: " + missingSettings.join("، ") + ".",
      missingSettings
    }, 503);
  }

  const kv = env.KV_BINDING;
  const now = Date.now();
  const day = new Date(now).toISOString().slice(0, 10);
  const cooldownKey = "otp:cooldown:" + phone;
  const lockKey = "otp:lock:" + phone;
  const otpKey = "otp:code:" + phone;
  const phoneDayKey = "otp:phone-day:" + phone + ":" + day;
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256Hex(ip);
  const ipDayKey = "otp:ip-day:" + ipHash + ":" + day;

  if (await kv.get(cooldownKey) || await kv.get(lockKey)) {
    return json({ ok: false, message: "برای ارسال دوباره کد، کمی صبر کنید.", retryAfter: RESEND_WAIT_SECONDS }, 429);
  }

  const phoneCount = Number(await kv.get(phoneDayKey) || 0);
  const ipCount = Number(await kv.get(ipDayKey) || 0);
  if (phoneCount >= MAX_SENDS_PER_PHONE_PER_DAY) {
    return json({ ok: false, message: "سقف ارسال کد برای این شماره امروز تکمیل شده است." }, 429);
  }
  if (ipCount >= MAX_SENDS_PER_IP_PER_DAY) {
    return json({ ok: false, message: "تعداد درخواست‌ها زیاد است. بعداً دوباره تلاش کنید." }, 429);
  }

  await kv.put(lockKey, "1", { expirationTtl: RESEND_WAIT_SECONDS });

  const code = newOtp();
  const record = {
    hash: await hmacOtp(env.OTP_HMAC_SECRET, phone, code),
    expiresAt: now + OTP_TTL_SECONDS * 1000,
    attempts: 0,
    role,
    name,
    createdAt: now
  };

  // Save the OTP before contacting the SMS provider. This prevents a delivered
  // SMS from being followed by a failed KV write that leaves the browser on
  // the phone-number step with no usable verification code.
  try {
    await kv.put(otpKey, JSON.stringify(record), { expirationTtl: OTP_TTL_SECONDS });
  } catch (error) {
    await Promise.allSettled([kv.delete(lockKey)]);
    console.error("OTP storage failed before SMS delivery", {
      errorName: String(error?.name || "Error")
    });
    return json({
      ok: false,
      message: "ذخیره امن کد تأیید انجام نشد؛ پیامک ارسال نشده است. لطفاً کمی بعد دوباره تلاش کنید."
    }, 503);
  }

  const endpoint = new URL(
    "https://api.kavenegar.com/v1/" +
    encodeURIComponent(env.KAVENEGAR_API_KEY) +
    "/verify/lookup.json"
  );
  endpoint.searchParams.set("receptor", phone);
  endpoint.searchParams.set("token", code);
  endpoint.searchParams.set("template", env.KAVENEGAR_TEMPLATE);
  endpoint.searchParams.set("type", "sms");

  let providerResponse;
  let providerData;
  const providerController = new AbortController();
  const providerTimeoutId = setTimeout(() => providerController.abort(), 12000);
  try {
    providerResponse = await fetch(endpoint.toString(), {
      method: "GET",
      signal: providerController.signal
    });
    providerData = await providerResponse.json().catch(() => null);
  } catch (error) {
    await Promise.allSettled([kv.delete(otpKey), kv.delete(lockKey)]);
    const timedOut = error?.name === "AbortError";
    console.error("Kavenegar VerifyLookup network error", {
      errorName: String(error?.name || "Error"),
      timedOut
    });
    return json({
      ok: false,
      message: timedOut
        ? "کاوه‌نگار در مهلت ۱۲ ثانیه پاسخ نداد؛ پیامک ارسال نشد. اتصال سرویس پیامک را بررسی کنید."
        : "ارتباط با سامانه پیامک برقرار نشد. دوباره تلاش کنید."
    }, 502);
  } finally {
    clearTimeout(providerTimeoutId);
  }

  const providerStatus = Number(providerData?.return?.status);
  if (!providerResponse.ok || !providerData || providerStatus !== 200) {
    // Safe diagnostics: never log the API-key URL, recipient number, or OTP.
    const apiMessage = String(providerData?.return?.message || "پیام خطای قابل‌خواندن از کاوه‌نگار دریافت نشد.")
      .replace(/\s+/g, " ")
      .slice(0, 160);
    const safeApiStatus = Number.isFinite(providerStatus) ? providerStatus : null;
    console.error("Kavenegar VerifyLookup rejected request", {
      httpStatus: providerResponse.status,
      apiStatus: safeApiStatus,
      apiMessage
    });
    await Promise.allSettled([kv.delete(otpKey), kv.delete(lockKey)]);
    return json({
      ok: false,
      message: "کاوه‌نگار درخواست پیامک را نپذیرفت. " +
        (safeApiStatus !== null ? "کد خطا: " + safeApiStatus + ". " : "") +
        apiMessage,
      providerError: {
        httpStatus: providerResponse.status,
        apiStatus: safeApiStatus
      }
    }, 502);
  }

  // The OTP is already safely stored. Rate-limit bookkeeping is secondary:
  // a transient failure here must not hide the code-entry step after SMS delivery.
  const bookkeeping = await Promise.allSettled([
    kv.put(cooldownKey, "1", { expirationTtl: RESEND_WAIT_SECONDS }),
    kv.put(phoneDayKey, String(phoneCount + 1), { expirationTtl: 86400 }),
    kv.put(ipDayKey, String(ipCount + 1), { expirationTtl: 86400 }),
    kv.delete(lockKey)
  ]);
  const bookkeepingFailures = bookkeeping.filter(result => result.status === "rejected").length;
  if (bookkeepingFailures) {
    console.error("OTP sent; rate-limit bookkeeping incomplete", {
      failedOperations: bookkeepingFailures
    });
  }

  return json({
    ok: true,
    message: "کد تأیید پیامک شد.",
    phone: maskPhone(phone),
    expiresIn: OTP_TTL_SECONDS,
    resendAfter: RESEND_WAIT_SECONDS
  });
}

async function sendSupportEmail(request, env) {
  if (request.method !== "POST") {
    return json({ ok: false, message: "درخواست نامعتبر است." }, 405);
  }

  const body = await readJson(request);
  if (!body) {
    return json({ ok: false, message: "اطلاعات ارسالی معتبر نیست." }, 400);
  }

  // Honeypot: silently accept automated form submissions without sending mail.
  if (String(body.website || "").trim()) {
    return json({ ok: true, message: "پیام شما دریافت شد." });
  }

  const name = String(body.name || "").trim();
  const email = String(body.email || "").trim().toLowerCase();
  const subject = String(body.subject || "").replace(/[\r\n]+/g, " ").trim();
  const message = String(body.message || "").trim();

  if (!name || name.length > 80) {
    return json({ ok: false, message: "نام را وارد کنید (حداکثر ۸۰ نویسه)." }, 400);
  }
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return json({ ok: false, message: "آدرس ایمیل معتبر نیست." }, 400);
  }
  if (!subject || subject.length > 120) {
    return json({ ok: false, message: "موضوع پیام را وارد کنید (حداکثر ۱۲۰ نویسه)." }, 400);
  }
  if (!message || message.length > 3000) {
    return json({ ok: false, message: "متن پیام باید بین ۱ تا ۳۰۰۰ نویسه باشد." }, 400);
  }
  if (!env.RESEND_API_KEY) {
    return json({ ok: false, message: "سرویس ایمیل هنوز در تنظیمات سایت فعال نشده است." }, 503);
  }
  if (!env.KV_BINDING) {
    return json({ ok: false, message: "سرویس موقتاً در دسترس نیست. بعداً دوباره تلاش کنید." }, 503);
  }

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256Hex(ip);
  const day = new Date().toISOString().slice(0, 10);
  const countKey = "support:count:" + ipHash + ":" + day;
  const cooldownKey = "support:cooldown:" + ipHash;

  if (await env.KV_BINDING.get(cooldownKey)) {
    return json({ ok: false, message: "برای ارسال پیام بعدی کمی صبر کنید." }, 429);
  }

  const sentCount = Number(await env.KV_BINDING.get(countKey) || 0);
  if (sentCount >= MAX_SUPPORT_MESSAGES_PER_IP_PER_DAY) {
    return json({ ok: false, message: "سقف ارسال پیام امروز تکمیل شده است." }, 429);
  }

  await env.KV_BINDING.put(cooldownKey, "1", {
    expirationTtl: SUPPORT_COOLDOWN_SECONDS
  });

  const textBody = [
    "پیام جدید از فرم پشتیبانی وب‌سایت مسافران",
    "",
    "نام: " + name,
    "ایمیل: " + email,
    "موضوع: " + subject,
    "",
    "متن پیام:",
    message
  ].join("\n");

  try {
    const providerResponse = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: SUPPORT_SENDER,
        to: [SUPPORT_EMAIL],
        reply_to: email,
        subject: "پیام پشتیبانی مسافران: " + subject,
        text: textBody
      })
    });

    const providerData = await providerResponse.json().catch(() => null);
    if (!providerResponse.ok || !providerData || !providerData.id) {
      await env.KV_BINDING.delete(cooldownKey);
      return json({ ok: false, message: "ارسال ایمیل انجام نشد. کمی بعد دوباره تلاش کنید." }, 502);
    }

    await env.KV_BINDING.put(countKey, String(sentCount + 1), {
      expirationTtl: 86400
    });

    return json({
      ok: true,
      message: "پیام شما با موفقیت برای پشتیبانی مسافران ارسال شد."
    });
  } catch {
    await env.KV_BINDING.delete(cooldownKey);
    return json({ ok: false, message: "ارتباط با سرویس ایمیل برقرار نشد. دوباره تلاش کنید." }, 502);
  }
}

async function sendKavenegarWelcomeSms(env, phone) {
  if (!env.KAVENEGAR_WELCOME_TEMPLATE) return false;

  const endpoint = new URL(
    "https://api.kavenegar.com/v1/" +
    encodeURIComponent(env.KAVENEGAR_API_KEY) +
    "/verify/lookup.json"
  );
  endpoint.searchParams.set("receptor", phone);
  endpoint.searchParams.set("token", "خوش آمدید");
  endpoint.searchParams.set("template", env.KAVENEGAR_WELCOME_TEMPLATE);
  endpoint.searchParams.set("type", "sms");

  try {
    const response = await fetch(endpoint.toString(), { method: "GET" });
    const data = await response.json().catch(() => null);
    const status = Number(data?.return?.status);
    if (!response.ok || !data || status !== 200) {
      console.error("Kavenegar welcome SMS rejected", {
        httpStatus: response.status,
        apiStatus: Number.isFinite(status) ? status : null
      });
      return false;
    }
    return true;
  } catch (error) {
    console.error("Kavenegar welcome SMS network error", {
      errorName: String(error?.name || "Error")
    });
    return false;
  }
}

async function verifyOtp(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "درخواست نامعتبر است." }, 405);
  const body = await readJson(request);
  if (!body) return json({ ok: false, message: "اطلاعات ارسالی معتبر نیست." }, 400);

  const phone = normaliseIranianPhone(body.phone);
  const code = normaliseDigits(body.code).replace(/\D/g, "");
  if (!phone || !/^\d{6}$/.test(code)) {
    return json({ ok: false, message: "شماره موبایل یا کد شش‌رقمی معتبر نیست." }, 400);
  }
  const missingSettings = missingConfiguration(env);
  if (missingSettings.length) {
    return json({
      ok: false,
      message: "برای تأیید ورود پیامکی، این تنظیمات در Cloudflare کامل نیست: " + missingSettings.join("، ") + ".",
      missingSettings
    }, 503);
  }

  const kv = env.KV_BINDING;
  const otpKey = "otp:code:" + phone;
  const raw = await kv.get(otpKey);
  if (!raw) return json({ ok: false, message: "کد فعال پیدا نشد. دوباره کد درخواست کنید." }, 404);

  let record;
  try {
    record = JSON.parse(raw);
  } catch {
    await kv.delete(otpKey);
    return json({ ok: false, message: "کد معتبر نیست. دوباره درخواست کنید." }, 400);
  }

  const now = Date.now();
  if (!record.expiresAt || record.expiresAt < now) {
    await kv.delete(otpKey);
    return json({ ok: false, message: "مهلت کد تمام شده است. کد تازه درخواست کنید." }, 410);
  }
  if ((record.attempts || 0) >= MAX_VERIFY_ATTEMPTS) {
    await kv.delete(otpKey);
    return json({ ok: false, message: "تعداد تلاش‌ها بیش از حد مجاز است. کد تازه درخواست کنید." }, 429);
  }

  const suppliedHash = await hmacOtp(env.OTP_HMAC_SECRET, phone, code);
  if (!safeEqual(suppliedHash, record.hash)) {
    record.attempts = (record.attempts || 0) + 1;
    const remaining = Math.max(1, Math.ceil((record.expiresAt - now) / 1000));
    if (record.attempts >= MAX_VERIFY_ATTEMPTS) await kv.delete(otpKey);
    else await kv.put(otpKey, JSON.stringify(record), { expirationTtl: remaining });
    return json({ ok: false, message: "کد واردشده صحیح نیست." }, 400);
  }

  await kv.delete(otpKey);
  const sessionToken = newSessionToken();
  const session = {
    phone,
    role: record.role === "host" ? "host" : "guest",
    name: record.name || "",
    createdAt: now
  };
  await kv.put("session:" + sessionToken, JSON.stringify(session), {
    expirationTtl: SESSION_TTL_SECONDS
  });

  let savedProfile = null;
  try {
    const rawProfile = await kv.get("user:profile:" + phone);
    savedProfile = rawProfile ? JSON.parse(rawProfile) : null;
  } catch (error) {
    savedProfile = null;
  }
  const profileComplete = !!(savedProfile?.firstName && savedProfile?.lastName);
  if (profileComplete) {
    session.name = savedProfile.firstName + " " + savedProfile.lastName;
    try {
      await kv.put("session:" + sessionToken, JSON.stringify(session), {
        expirationTtl: SESSION_TTL_SECONDS
      });
    } catch (error) {
      console.error("Session profile refresh failed", {
        errorName: String(error?.name || "Error")
      });
    }
  }

  // Send a one-time welcome SMS only after a successful OTP verification.
  // SMS delivery failure must never prevent the user from entering the site.
  const welcomeSentKey = "user:welcome-sms-sent:" + phone;
  const welcomeAttemptKey = "user:welcome-sms-attempt:" + phone;
  try {
    if (env.KAVENEGAR_WELCOME_TEMPLATE &&
        !(await kv.get(welcomeSentKey)) &&
        !(await kv.get(welcomeAttemptKey))) {
      await kv.put(welcomeAttemptKey, "1", { expirationTtl: 900 });
      const welcomeAccepted = await sendKavenegarWelcomeSms(env, phone);
      if (welcomeAccepted) {
        await kv.put(welcomeSentKey, String(now));
        await kv.delete(welcomeAttemptKey);
      }
    }
  } catch (error) {
    console.error("Welcome SMS bookkeeping failed", {
      errorName: String(error?.name || "Error")
    });
  }

  const response = json({
    ok: true,
    message: "شماره موبایل تأیید شد.",
    phone: maskPhone(phone),
    role: session.role,
    nextStep: profileComplete ? "account" : "profile",
    profileComplete,
    firstName: savedProfile?.firstName || "",
    lastName: savedProfile?.lastName || "",
    name: profileComplete ? session.name : (session.name || "")
  }, 200, { "set-cookie": createSessionCookie(sessionToken, request) });
  return expireLegacySessionCookies(response, request);
}

function readCookieValues(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const values = [];
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const key = part.slice(0, separator).trim();
    if (key !== name) continue;
    const value = part.slice(separator + 1).trim();
    if (/^[a-f0-9]{64}$/i.test(value) && !values.includes(value)) {
      values.push(value);
    }
  }
  return values;
}

function sessionCookieDomainFor(request) {
  const hostname = new URL(request.url).hostname.toLowerCase();
  return hostname === "mosaferan365.ir" || hostname.endsWith(".mosaferan365.ir")
    ? SESSION_COOKIE_DOMAIN
    : "";
}

function createSessionCookie(token, request) {
  const expires = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toUTCString();
  const domain = sessionCookieDomainFor(request);
  return SESSION_COOKIE_NAME + "=" + token +
    (domain ? "; Domain=" + domain : "") +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" +
    SESSION_TTL_SECONDS + "; Expires=" + expires;
}

function expireLegacySessionCookies(response, request) {
  const domain = sessionCookieDomainFor(request);
  response.headers.append(
    "Set-Cookie",
    LEGACY_SESSION_COOKIE_NAME + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
  );
  if (domain) {
    response.headers.append(
      "Set-Cookie",
      LEGACY_SESSION_COOKIE_NAME + "=; Domain=" + domain +
        "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    );
  }
  return response;
}

async function resolveSession(request, env) {
  if (!env.KV_BINDING) return null;
  // Check duplicate current/legacy cookie candidates concurrently instead of
  // waiting for each KV lookup in sequence.
  const candidates = [
    ...readCookieValues(request, SESSION_COOKIE_NAME),
    ...readCookieValues(request, LEGACY_SESSION_COOKIE_NAME)
  ];
  const matches = await Promise.all(candidates.map(async token => {
    try {
      const raw = await env.KV_BINDING.get("session:" + token);
      if (!raw) return null;
      const session = JSON.parse(raw);
      if (!session || !/^09\d{9}$/.test(String(session.phone || "")) ||
          (session.role !== "host" && session.role !== "guest")) return null;
      return { token, session };
    } catch {
      return null;
    }
  }));
  return matches.filter(Boolean).sort((a,b)=>
    (Number(b.session.createdAt)||0)-(Number(a.session.createdAt)||0)
  )[0] || null;
}


async function getSession(request, env) {
  const resolved = await resolveSession(request, env);
  return resolved?.session || null;
}

async function getAdminSession(request, env) {
  const configuredPhone = normaliseIranianPhone(env.ADMIN_PHONE);
  if (!configuredPhone) {
    return {
      session: null,
      response: json({ ok: false, message: "شماره مدیر در تنظیمات امن سایت تعریف نشده است." }, 503)
    };
  }
  const session = await getSession(request, env);
  if (!session) {
    return {
      session: null,
      response: json({ ok: false, message: "برای ورود به پنل مدیریت ابتدا وارد حساب مسافران شوید." }, 401)
    };
  }
  if (session.phone !== configuredPhone) {
    return {
      session: null,
      response: json({ ok: false, message: "این حساب اجازه دسترسی به پنل مدیریت را ندارد." }, 403)
    };
  }
  return { session, response: null };
}

async function notifyAdminPhotoUpload(env, record, meta) {
  if (!env.RESEND_API_KEY || !record?.mimeType) return { sent: false, reason: "email_not_configured" };
  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: SUPPORT_SENDER,
        to: [SUPPORT_EMAIL],
        subject: "عکس جدید برای بررسی مدیر مسافران",
        text: [
          "یک عکس جدید از طرف میزبان در مسافران بارگذاری شده است.",
          "",
          "نام فایل: " + String(record.name || "photo"),
          "بخش اقامتگاه: " + String(record.area || "other"),
          "شماره میزبان: " + maskPhone(meta.hostPhone),
          "وضعیت: در انتظار بررسی مدیر",
          "",
          "فایل در فضای خصوصی ذخیره شده و به ایمیل پیوست نشده است.",
          "برای مشاهده و بررسی عکس وارد پنل خصوصی مدیر شوید:",
          "https://mosaferan365.ir/admin-review.html"
        ].join("\n")
      })
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.id) {
      console.error("Admin photo email notification rejected", { httpStatus: response.status });
      return { sent: false, reason: "provider_rejected" };
    }
    return { sent: true, emailId: data.id };
  } catch (error) {
    console.error("Admin photo email notification failed", { errorName: String(error?.name || "Error") });
    return { sent: false, reason: "network_error" };
  }
}

async function readAvatarJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 190000) return null;
  try {
    const raw = await request.text();
    if (raw.length > 190000) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function updateProfileAvatar(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "درخواست نامعتبر است." }, 405);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای تغییر تصویر، ابتدا وارد حساب خود شوید." }, 401);

  const body = await readAvatarJson(request);
  if (!body) return json({ ok: false, message: "تصویر ارسالی معتبر نیست یا حجم آن زیاد است." }, 400);

  let avatarRecord;
  if (typeof body.avatarId === "string") {
    if (!AVATAR_PRESETS.has(body.avatarId)) {
      return json({ ok: false, message: "آواتار انتخاب‌شده معتبر نیست." }, 400);
    }
    avatarRecord = { kind: "preset", id: body.avatarId, updatedAt: Date.now() };
  } else if (typeof body.dataUrl === "string") {
    const match = /^data:image\/jpeg;base64,([A-Za-z0-9+/]+={0,2})$/.exec(body.dataUrl);
    if (!match || match[1].length > Math.ceil(MAX_AVATAR_BYTES / 3) * 4 + 4) {
      return json({ ok: false, message: "عکس باید JPG معتبر و حداکثر ۱۲۸ کیلوبایت باشد." }, 400);
    }
    let decoded;
    try {
      decoded = atob(match[1]);
    } catch {
      return json({ ok: false, message: "خواندن فایل تصویر ممکن نشد." }, 400);
    }
    if (decoded.length > MAX_AVATAR_BYTES ||
        decoded.length < 4 ||
        decoded.charCodeAt(0) !== 0xff ||
        decoded.charCodeAt(1) !== 0xd8 ||
        decoded.charCodeAt(2) !== 0xff) {
      return json({ ok: false, message: "عکس JPG معتبر و حداکثر ۱۲۸ کیلوبایت انتخاب کنید." }, 400);
    }
    avatarRecord = { kind: "photo", dataUrl: body.dataUrl, updatedAt: Date.now() };
  } else {
    return json({ ok: false, message: "یک آواتار انتخاب یا عکس شخصی بارگذاری کنید." }, 400);
  }

  try {
    await env.KV_BINDING.put("user:avatar:" + session.phone, JSON.stringify(avatarRecord));
    return json({
      ok: true,
      message: "تصویر پروفایل ذخیره شد.",
      avatar: avatarRecord
    });
  } catch (error) {
    console.error("Profile avatar save failed", {
      errorName: String(error?.name || "Error"),
      errorMessage: String(error?.message || "No details").slice(0, 160)
    });
    return json({ ok: false, message: "ذخیره تصویر انجام نشد. دوباره تلاش کنید." }, 503);
  }
}

async function completeProfile(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "درخواست نامعتبر است." }, 405);
  const resolvedSession = await resolveSession(request, env);
  const session = resolvedSession?.session || null;
  if (!session) return json({ ok: false, message: "نشست ورود معتبر نیست. دوباره با پیامک وارد شوید." }, 401);

  const body = await readJson(request);
  if (!body) return json({ ok: false, message: "اطلاعات ارسالی معتبر نیست." }, 400);

  const normaliseProfileName = value => String(value || "")
    .normalize("NFC")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 60);
  const firstName = normaliseProfileName(body.firstName);
  const lastName = normaliseProfileName(body.lastName);
  const persianNamePattern = /^[\p{Script=Arabic}\p{M}]+(?:[ \u00A0\u200c.'’ʼ-][\p{Script=Arabic}\p{M}]+)*$/u;
  const englishNamePattern = /^[\p{Script=Latin}\p{M}]+(?:[ \u00A0.'’ʼ-][\p{Script=Latin}\p{M}]+)*$/u;
  const bothPersian = persianNamePattern.test(firstName) && persianNamePattern.test(lastName);
  const bothEnglish = englishNamePattern.test(firstName) && englishNamePattern.test(lastName);
  const password = String(body.password || "");
  const passwordConfirm = String(body.passwordConfirm || "");

  if (firstName.length < 2 || lastName.length < 2 || (!bothPersian && !bothEnglish)) {
    return json({ ok: false, message: "نام و نام خانوادگی را هر دو به فارسی یا هر دو به انگلیسی وارد کنید؛ ترکیب دو زبان مجاز نیست." }, 400);
  }
  if (password.length < 8 || password.length > 128) {
    return json({ ok: false, message: "رمز عبور باید حداقل ۸ و حداکثر ۱۲۸ نویسه باشد." }, 400);
  }
  if (!/[A-Z]/.test(password)) {
    return json({ ok: false, message: "رمز عبور باید حداقل یک حرف بزرگ انگلیسی (A تا Z) داشته باشد." }, 400);
  }
  if (!/[0-9]/.test(password)) {
    return json({ ok: false, message: "رمز عبور باید حداقل یک عدد انگلیسی (۰ تا ۹) داشته باشد." }, 400);
  }
  if (password !== passwordConfirm) {
    return json({ ok: false, message: "رمز عبور و تکرار آن یکسان نیستند." }, 400);
  }

  let stage = "password-hash";
  try {
    const passwordRecord = await hashProfilePassword(password);
    const now = Date.now();
    const profile = {
      firstName,
      lastName,
      password: passwordRecord,
      createdAt: now,
      updatedAt: now
    };

    stage = "profile-kv-write";
    await env.KV_BINDING.put("user:profile:" + session.phone, JSON.stringify(profile));

    session.name = firstName + " " + lastName;
    const sessionToken = resolvedSession.token;
    if (!sessionToken) {
      console.error("Profile completion missing session cookie");
      return json({ ok: false, message: "نشست ورود منقضی شده است. دوباره با پیامک وارد شوید." }, 401);
    }

    stage = "session-kv-write";
    await env.KV_BINDING.put("session:" + sessionToken, JSON.stringify(session), {
      expirationTtl: SESSION_TTL_SECONDS
    });

    return json({
      ok: true,
      message: "اطلاعات حساب شما با موفقیت ثبت شد.",
      firstName,
      lastName,
      name: session.name,
      profileComplete: true
    });
  } catch (error) {
    console.error("Profile completion failed", {
      stage,
      errorName: String(error?.name || "Error"),
      errorMessage: String(error?.message || "No details").slice(0, 180)
    });
    return json({
      ok: false,
      message: "ثبت اطلاعات انجام نشد. خطای داخلی در مرحله " +
        (stage === "password-hash" ? "رمزنگاری رمز" : stage === "profile-kv-write" ? "ذخیره مشخصات" : "ثبت نشست ورود") +
        ". لطفاً دوباره تلاش کنید."
    }, 503);
  }
}


function safeStoredFileName(value, fallback = "file") {
  return String(value || fallback).replace(/[\\/\u0000-\u001f\u007f]/g, "_").slice(0, 120) || fallback;
}

async function readBoundedUpload(request, maxBytes) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (declaredLength > maxBytes) return { bytes: null, error: "too_large" };
  try {
    const buffer = await request.arrayBuffer();
    if (buffer.byteLength > maxBytes) return { bytes: null, error: "too_large" };
    if (!buffer.byteLength) return { bytes: null, error: "empty" };
    return { bytes: new Uint8Array(buffer), error: null };
  } catch {
    return { bytes: null, error: "read_failed" };
  }
}

function isValidStoredFileContent(bytes, mimeType) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 4) return false;
  const first12 = String.fromCharCode(...bytes.subarray(0, Math.min(12, bytes.length)));
  if (mimeType === "application/pdf") return first12.startsWith("%PDF-");
  if (mimeType === "image/jpeg") return bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  if (mimeType === "image/png") {
    return bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e &&
      bytes[3] === 0x47 && bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a;
  }
  if (mimeType === "image/webp") return bytes.length >= 12 && first12.slice(0, 4) === "RIFF" && first12.slice(8, 12) === "WEBP";
  return false;
}


const SAKOO_S3_ENDPOINT = "https://s3.sakoostorage.ir";
const SAKOO_S3_REGION = "ir-thr-1";
const SAKOO_S3_BUCKET = "mosaferan-photos";

function awsUriEncode(value) {
  return encodeURIComponent(String(value)).replace(/[!'()*]/g, character =>
    "%" + character.charCodeAt(0).toString(16).toUpperCase()
  );
}

function bytesToHex(bytes) {
  return [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256HexBytes(value) {
  const digest = await crypto.subtle.digest("SHA-256", value);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256Bytes(keyBytes, value) {
  const rawKey = keyBytes instanceof Uint8Array
    ? keyBytes
    : new TextEncoder().encode(String(keyBytes));
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(value)
  ));
}

async function sakooSigningKey(secretKey, dateStamp) {
  const dateKey = await hmacSha256Bytes("AWS4" + secretKey, dateStamp);
  const regionKey = await hmacSha256Bytes(dateKey, SAKOO_S3_REGION);
  const serviceKey = await hmacSha256Bytes(regionKey, "s3");
  return hmacSha256Bytes(serviceKey, "aws4_request");
}

function sakooObjectPath(objectKey) {
  const parts = String(objectKey || "").split("/");
  if (!parts.length || parts.some(part => !part || !/^[A-Za-z0-9._-]+$/.test(part))) {
    throw new Error("مسیر فایل در فضای ذخیره‌سازی معتبر نیست.");
  }
  return "/" + SAKOO_S3_BUCKET + "/" + parts.map(awsUriEncode).join("/");
}

function sakooCredentials(env) {
  const accessKey = String(env.SAKOO_S3_ACCESS_KEY || "");
  const secretKey = String(env.SAKOO_S3_SECRET_KEY || "");
  if (!accessKey || !secretKey) {
    throw new Error("کلیدهای اتصال سکو کلود در تنظیمات Worker کامل نیستند.");
  }
  return { accessKey, secretKey };
}

async function sakooS3Request(env, method, objectKey, bodyBytes = null, mimeType = "") {
  const credentials = sakooCredentials(env);
  const canonicalUri = sakooObjectPath(objectKey);
  const url = new URL(SAKOO_S3_ENDPOINT + canonicalUri);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadBytes = bodyBytes || new Uint8Array();
  const payloadHash = await sha256HexBytes(payloadBytes);
  const canonicalHeaders =
    "host:" + url.host + "\n" +
    "x-amz-content-sha256:" + payloadHash + "\n" +
    "x-amz-date:" + amzDate + "\n";
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalRequest = [
    method,
    canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");
  const credentialScope = dateStamp + "/" + SAKOO_S3_REGION + "/s3/aws4_request";
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256HexBytes(new TextEncoder().encode(canonicalRequest))
  ].join("\n");
  const signingKey = await sakooSigningKey(credentials.secretKey, dateStamp);
  const signature = bytesToHex(await hmacSha256Bytes(signingKey, stringToSign));
  const headers = {
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    "Authorization": "AWS4-HMAC-SHA256 Credential=" + credentials.accessKey + "/" +
      credentialScope + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature
  };
  if (mimeType) headers["Content-Type"] = mimeType;
  const requestInit = { method, headers };
  if (method === "PUT") {
    requestInit.body = payloadBytes.buffer.slice(
      payloadBytes.byteOffset,
      payloadBytes.byteOffset + payloadBytes.byteLength
    );
  }
  return fetch(url.toString(), requestInit);
}

async function sakooPresignedPutUrl(env, objectKey, expiresIn = 600) {
  const credentials = sakooCredentials(env);
  const canonicalUri = sakooObjectPath(objectKey);
  const url = new URL(SAKOO_S3_ENDPOINT + canonicalUri);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = dateStamp + "/" + SAKOO_S3_REGION + "/s3/aws4_request";
  const query = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", credentials.accessKey + "/" + credentialScope],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(expiresIn)],
    ["X-Amz-SignedHeaders", "host"]
  ];
  const canonicalQuery = query
    .map(([key, value]) => awsUriEncode(key) + "=" + awsUriEncode(value))
    .sort()
    .join("&");
  const canonicalRequest = [
    "PUT",
    canonicalUri,
    canonicalQuery,
    "host:" + url.host + "\n",
    "host",
    "UNSIGNED-PAYLOAD"
  ].join("\n");
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256HexBytes(new TextEncoder().encode(canonicalRequest))
  ].join("\n");
  const signingKey = await sakooSigningKey(credentials.secretKey, dateStamp);
  const signature = bytesToHex(await hmacSha256Bytes(signingKey, stringToSign));
  return url.toString() + "?" + canonicalQuery + "&X-Amz-Signature=" + signature;
}

function photoExtension(mimeType) {
  if (mimeType === "image/jpeg") return "jpg";
  if (mimeType === "image/png") return "png";
  if (mimeType === "image/webp") return "webp";
  throw new Error("فرمت عکس برای ذخیره‌سازی معتبر نیست.");
}

function photoDataUrlBytes(record) {
  const prefix = "data:" + record.mimeType + ";base64,";
  if (typeof record.dataUrl !== "string" || !record.dataUrl.startsWith(prefix)) {
    throw new Error("محتوای عکس برای ذخیره‌سازی معتبر نیست.");
  }
  const binary = atob(record.dataUrl.slice(prefix.length));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

async function privateStoredFileResponse(env, record) {
  if (!record || typeof record.mimeType !== "string") return null;
  let body = null;
  let size = Number(record.size) || 0;
  if (typeof record.storageKey === "string" && record.storageKey) {
    if (record.storageProvider === "sakoo") {
      let storedResponse;
      try {
        storedResponse = await sakooS3Request(env, "GET", record.storageKey);
      } catch (error) {
        console.error("Sakoo photo read setup failed", { errorName: String(error?.name || "Error") });
        return json({ ok: false, message: "اتصال به فضای ذخیره‌سازی عکس‌ها برقرار نشد." }, 503);
      }
      if (storedResponse.status === 404) return null;
      if (!storedResponse.ok) {
        console.error("Sakoo photo read failed", { httpStatus: storedResponse.status });
        return json({ ok: false, message: "دریافت عکس از فضای ذخیره‌سازی انجام نشد." }, 503);
      }
      body = storedResponse.body;
      size = Number(storedResponse.headers.get("content-length")) || size;
    } else {
      if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی خصوصی فایل‌ها در دسترس نیست." }, 503);
      const storedBytes = await env.KV_BINDING.get(record.storageKey, "arrayBuffer");
      if (!storedBytes) return null;
      body = storedBytes;
      size = Number(storedBytes.byteLength) || size;
    }
  } else if (typeof record.dataUrl === "string") {
    const prefix = "data:" + record.mimeType + ";base64,";
    if (!record.dataUrl.startsWith(prefix)) return null;
    let binary;
    try { binary = atob(record.dataUrl.slice(prefix.length)); } catch { return null; }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    body = bytes;
    size = bytes.length;
  } else return null;
  const headers = {
    "Content-Type": record.mimeType,
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": "inline; filename*=UTF-8''" + encodeURIComponent(safeStoredFileName(record.name, "file"))
  };
  if (size > 0) headers["Content-Length"] = String(size);
  return new Response(body, { status: 200, headers });
}

async function readHostOnboardingJson(request) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (declaredLength > MAX_HOST_ONBOARDING_REQUEST_BYTES) return null;
  try {
    const raw = await request.text();
    if (raw.length > MAX_HOST_ONBOARDING_REQUEST_BYTES) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function validateHostDocument(file) {
  if (file == null) return { record: null, error: null };
  if (!file || typeof file !== "object" || typeof file.dataUrl !== "string") {
    return { record: null, error: "فایل ارسالی معتبر نیست." };
  }

  const mimeType = String(file.mimeType || "");
  const allowedTypes = new Set([
    "application/pdf", "image/jpeg", "image/png", "image/webp"
  ]);
  if (!allowedTypes.has(mimeType)) {
    return { record: null, error: "فرمت مدرک باید PDF، JPG، PNG یا WebP باشد." };
  }

  const prefix = "data:" + mimeType + ";base64,";
  if (!file.dataUrl.startsWith(prefix)) {
    return { record: null, error: "محتوای فایل با فرمت اعلام‌شده مطابقت ندارد." };
  }
  const encoded = file.dataUrl.slice(prefix.length);
  if (!encoded || encoded.length > Math.ceil(MAX_HOST_DOCUMENT_BYTES / 3) * 4 + 4 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    return { record: null, error: "حجم مدرک بیش از ۵ مگابایت است یا فایل معتبر نیست." };
  }

  let decoded;
  try {
    decoded = atob(encoded);
  } catch {
    return { record: null, error: "خواندن فایل ارسالی ممکن نشد." };
  }
  if (!decoded.length || decoded.length > MAX_HOST_DOCUMENT_BYTES) {
    return { record: null, error: "حجم هر مدرک باید حداکثر ۵ مگابایت باشد." };
  }

  let signatureIsValid = false;
  if (mimeType === "application/pdf") {
    signatureIsValid = decoded.startsWith("%PDF-");
  } else if (mimeType === "image/jpeg") {
    signatureIsValid = decoded.length >= 3 &&
      decoded.charCodeAt(0) === 0xff &&
      decoded.charCodeAt(1) === 0xd8 &&
      decoded.charCodeAt(2) === 0xff;
  } else if (mimeType === "image/png") {
    signatureIsValid = decoded.length >= 8 &&
      decoded.slice(0, 8) === "\x89PNG\r\n\x1a\n";
  } else if (mimeType === "image/webp") {
    signatureIsValid = decoded.length >= 12 &&
      decoded.slice(0, 4) === "RIFF" &&
      decoded.slice(8, 12) === "WEBP";
  }
  if (!signatureIsValid) {
    return { record: null, error: "محتوای فایل با نوع فایل انتخاب‌شده مطابقت ندارد." };
  }

  const safeName = String(file.name || "document")
    .replace(/[\\/\u0000-\u001f\u007f]/g, "_")
    .slice(0, 120);
  return {
    record: {
      name: safeName,
      mimeType,
      size: decoded.length,
      dataUrl: file.dataUrl,
      uploadedAt: Date.now()
    },
    error: null
  };
}

function publicHostDocumentMeta(record) {
  if (!record || typeof record.name !== "string") return null;
  return {
    name: record.name,
    mimeType: record.mimeType,
    size: Number(record.size) || 0,
    uploadedAt: Number(record.uploadedAt) || null
  };
}

async function handleHostDocumentUpload(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!sameOrigin(request)) return json({ ok: false, message: "مبدأ درخواست معتبر نیست." }, 403);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی خصوصی فایل‌ها در دسترس نیست." }, 503);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای بارگذاری مدرک ابتدا وارد حساب شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);
  const url = new URL(request.url);
  const documentType = String(url.searchParams.get("type") || "");
  if (!["property", "tourism"].includes(documentType)) return json({ ok: false, message: "نوع مدرک معتبر نیست." }, 400);
  const mimeType = String(request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (!["application/pdf", "image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
    return json({ ok: false, message: "فرمت مدرک باید PDF، JPG، PNG یا WebP باشد." }, 400);
  }
  const upload = await readBoundedUpload(request, MAX_HOST_DOCUMENT_BYTES);
  if (upload.error === "too_large") return json({ ok: false, message: "حجم هر مدرک باید حداکثر ۵ مگابایت باشد." }, 413);
  if (upload.error || !upload.bytes) return json({ ok: false, message: "خواندن فایل ارسالی ممکن نشد." }, 400);
  if (!isValidStoredFileContent(upload.bytes, mimeType)) return json({ ok: false, message: "محتوای فایل با فرمت اعلام‌شده مطابقت ندارد." }, 400);

  const name = safeStoredFileName(url.searchParams.get("name"), "document");
  const storageKey = "host:file:document:" + session.phone + ":" + documentType + ":" + crypto.randomUUID();
  const record = { name, mimeType, size: upload.bytes.byteLength, storageKey, uploadedAt: Date.now() };
  const kvKey = "host:document:" + documentType + ":" + session.phone;
  try {
    const previousRaw = await env.KV_BINDING.get(kvKey);
    let previousRecord = null;
    try { previousRecord = previousRaw ? JSON.parse(previousRaw) : null; } catch {}
    await env.KV_BINDING.put(storageKey, upload.bytes.buffer.slice(upload.bytes.byteOffset, upload.bytes.byteOffset + upload.bytes.byteLength));
    await env.KV_BINDING.put(kvKey, JSON.stringify(record));
    if (previousRecord?.storageKey && previousRecord.storageKey !== storageKey) {
      try { await env.KV_BINDING.delete(previousRecord.storageKey); }
      catch (cleanupError) {
        console.error("Previous host document cleanup failed", {
          errorName: String(cleanupError?.name || "Error")
        });
      }
    }
    return json({
      ok: true,
      message: documentType === "property" ? "مدرک مالکیت یا اجاره‌نامه در فضای خصوصی ذخیره شد." : "مجوز گردشگری در فضای خصوصی ذخیره شد.",
      document: publicHostDocumentMeta(record)
    });
  } catch (error) {
    await Promise.allSettled([env.KV_BINDING.delete(storageKey)]);
    console.error("Host document KV upload failed", { errorName: String(error?.name || "Error"), errorMessage: String(error?.message || "No details").slice(0, 160) });
    return json({ ok: false, message: "ذخیره مدرک در فضای خصوصی انجام نشد. دوباره تلاش کنید." }, 503);
  }
}

async function handleHostDocumentChunk(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!sameOrigin(request)) return json({ ok: false, message: "مبدأ درخواست معتبر نیست." }, 403);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی خصوصی فایل‌ها در دسترس نیست." }, 503);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای بارگذاری مدرک ابتدا وارد حساب میزبان شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const body = await readHostOnboardingJson(request);
  if (!body || typeof body !== "object") return json({ ok: false, message: "درخواست بارگذاری معتبر نیست." }, 400);
  const action = String(body.action || "");
  const uploadId = String(body.uploadId || "");
  if (!/^[0-9a-f-]{36}$/i.test(uploadId)) return json({ ok: false, message: "شناسه بارگذاری معتبر نیست." }, 400);

  const kv = env.KV_BINDING;
  const baseKey = "host:document:upload:" + session.phone + ":" + uploadId;
  const metaKey = baseKey + ":meta";

  if (action === "start") {
    const documentType = String(body.type || "");
    const mimeType = String(body.mimeType || "").toLowerCase();
    const size = Number(body.size);
    const totalChunks = Number(body.totalChunks);
    if (!["property", "tourism"].includes(documentType)) return json({ ok: false, message: "نوع مدرک معتبر نیست." }, 400);
    if (!["application/pdf", "image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
      return json({ ok: false, message: "فرمت مدرک باید PDF، JPG، PNG یا WebP باشد." }, 400);
    }
    if (!Number.isInteger(size) || size <= 0 || size > MAX_HOST_DOCUMENT_BYTES) {
      return json({ ok: false, message: "حجم هر مدرک باید حداکثر ۵ مگابایت باشد." }, 413);
    }
    const expectedChunks = Math.ceil(size / MAX_HOST_DOCUMENT_CHUNK_BYTES);
    if (!Number.isInteger(totalChunks) || totalChunks !== expectedChunks ||
        totalChunks < 1 || totalChunks > MAX_HOST_DOCUMENT_CHUNK_COUNT) {
      return json({ ok: false, message: "تعداد بخش‌های فایل با حجم آن مطابقت ندارد." }, 400);
    }
    const meta = {
      uploadId,
      type: documentType,
      name: safeStoredFileName(body.name, "document"),
      mimeType,
      size,
      totalChunks,
      chunkBytes: MAX_HOST_DOCUMENT_CHUNK_BYTES,
      startedAt: Date.now()
    };
    try {
      await kv.put(metaKey, JSON.stringify(meta), { expirationTtl: 3600 });
      return json({ ok: true, uploadId, totalChunks, chunkBytes: MAX_HOST_DOCUMENT_CHUNK_BYTES });
    } catch (error) {
      console.error("Host document chunk start failed", { errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "شروع بارگذاری مدرک انجام نشد. دوباره تلاش کنید." }, 503);
    }
  }

  let meta = null;
  try {
    const raw = await kv.get(metaKey);
    meta = raw ? JSON.parse(raw) : null;
  } catch {}
  if (!meta || meta.uploadId !== uploadId || !["property", "tourism"].includes(meta.type)) {
    return json({ ok: false, message: "نشست بارگذاری منقضی شده است. فایل را دوباره انتخاب کنید." }, 404);
  }

  if (action === "chunk") {
    const index = Number(body.index);
    const encoded = String(body.chunkBase64 || "");
    if (!Number.isInteger(index) || index < 0 || index >= meta.totalChunks) {
      return json({ ok: false, message: "شماره بخش فایل معتبر نیست." }, 400);
    }
    const maxEncodedLength = Math.ceil(MAX_HOST_DOCUMENT_CHUNK_BYTES / 3) * 4 + 4;
    if (!encoded || encoded.length > maxEncodedLength || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
      return json({ ok: false, message: "داده بخش فایل معتبر نیست." }, 400);
    }
    let binary;
    try { binary = atob(encoded); }
    catch { return json({ ok: false, message: "خواندن بخش فایل انجام نشد." }, 400); }
    const expectedSize = index === meta.totalChunks - 1
      ? meta.size - index * MAX_HOST_DOCUMENT_CHUNK_BYTES
      : MAX_HOST_DOCUMENT_CHUNK_BYTES;
    if (!binary.length || binary.length !== expectedSize || binary.length > MAX_HOST_DOCUMENT_CHUNK_BYTES) {
      return json({ ok: false, message: "حجم یکی از بخش‌های فایل با اندازه اصلی مطابقت ندارد." }, 400);
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const chunkKey = baseKey + ":chunk:" + index;
    try {
      // Re-sending the same numbered chunk is safe: the browser retries with
      // the identical bytes and waits over one second between attempts.
      await kv.put(chunkKey, bytes.buffer, { expirationTtl: 3600 });
      return json({ ok: true, index, receivedBytes: bytes.length });
    } catch (error) {
      console.error("Host document chunk write failed", { index, errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "ذخیره موقت یکی از بخش‌های مدرک انجام نشد. همان بخش را دوباره ارسال کنید." }, 503);
    }
  }

  if (action === "complete") {
    try {
      const fileBytes = new Uint8Array(meta.size);
      let offset = 0;
      for (let index = 0; index < meta.totalChunks; index++) {
        const chunkKey = baseKey + ":chunk:" + index;
        let stored = null;
        for (let attempt = 0; attempt < 6 && !stored; attempt++) {
          stored = await kv.get(chunkKey, "arrayBuffer");
          if (!stored && attempt < 5) await new Promise(resolve => setTimeout(resolve, 180));
        }
        if (!stored) {
          return json({ ok: false, message: "بخشی از مدرک هنوز به فضای ذخیره‌سازی نرسیده است. دوباره ثبت را بزنید." }, 503);
        }
        const chunk = new Uint8Array(stored);
        fileBytes.set(chunk, offset);
        offset += chunk.length;
      }
      if (offset !== meta.size || !isValidStoredFileContent(fileBytes, meta.mimeType)) {
        return json({ ok: false, message: "محتوای فایل با فرمت اعلام‌شده مطابقت ندارد؛ فایل را دوباره انتخاب کنید." }, 400);
      }

      const documentKey = "host:document:" + meta.type + ":" + session.phone;
      const previousRaw = await kv.get(documentKey);
      let previousRecord = null;
      try { previousRecord = previousRaw ? JSON.parse(previousRaw) : null; } catch {}
      const storageKey = "host:file:document:" + session.phone + ":" + meta.type + ":" + crypto.randomUUID();
      const record = {
        name: meta.name,
        mimeType: meta.mimeType,
        size: fileBytes.byteLength,
        storageKey,
        uploadedAt: Date.now()
      };
      await kv.put(storageKey, fileBytes.buffer.slice(fileBytes.byteOffset, fileBytes.byteOffset + fileBytes.byteLength));
      try {
        await kv.put(documentKey, JSON.stringify(record));
      } catch (error) {
        await Promise.allSettled([kv.delete(storageKey)]);
        throw error;
      }
      if (previousRecord?.storageKey && previousRecord.storageKey !== storageKey) {
        try { await kv.delete(previousRecord.storageKey); }
        catch (cleanupError) {
          console.error("Previous chunk-upload document cleanup failed", { errorName: String(cleanupError?.name || "Error") });
        }
      }
      // Temporary chunks expire automatically after one hour. Delete only
      // the manifest here to avoid a burst of unnecessary KV delete writes.
      await Promise.allSettled([kv.delete(metaKey)]);
      return json({
        ok: true,
        message: meta.type === "property" ? "مدرک مالکیت یا اجاره‌نامه در فضای خصوصی ذخیره شد." : "مجوز گردشگری در فضای خصوصی ذخیره شد.",
        document: publicHostDocumentMeta(record)
      });
    } catch (error) {
      console.error("Host document chunk assembly failed", {
        errorName: String(error?.name || "Error"),
        errorMessage: String(error?.message || "No details").slice(0, 120)
      });
      return json({ ok: false, message: "تجمیع و ذخیره نهایی مدرک انجام نشد. دوباره تلاش کنید." }, 503);
    }
  }

  return json({ ok: false, message: "عملیات بارگذاری شناخته نشد." }, 400);
}

async function handleHostOnboarding(request, env) {
  if (!env.KV_BINDING) {
    return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  }
  const session = await getSession(request, env);
  if (!session) {
    return json({ ok: false, message: "برای تکمیل پرونده میزبانی ابتدا وارد حساب شوید." }, 401);
  }
  if (session.role !== "host") {
    return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);
  }

  const kv = env.KV_BINDING;
  const onboardingKey = "host:onboarding:" + session.phone;
  const propertyDocumentKey = "host:document:property:" + session.phone;
  const tourismPermitKey = "host:document:tourism:" + session.phone;

  if (request.method === "GET") {
    try {
      const [raw, propertyRaw, permitRaw] = await Promise.all([
        kv.get(onboardingKey), kv.get(propertyDocumentKey), kv.get(tourismPermitKey)
      ]);
      const onboarding = raw ? JSON.parse(raw) : null;
      let propertyDocument = null;
      let tourismPermit = null;
      try { propertyDocument = propertyRaw ? JSON.parse(propertyRaw) : null; } catch {}
      try { tourismPermit = permitRaw ? JSON.parse(permitRaw) : null; } catch {}
      propertyDocument = propertyDocument || onboarding?.propertyDocument || null;
      tourismPermit = tourismPermit || onboarding?.tourismPermit || null;
      return json({
        ok: true,
        onboarding: onboarding || propertyDocument || tourismPermit ? {
          accommodationType: onboarding?.accommodationType || "",
          rentalType: onboarding?.rentalType || "",
          status: onboarding?.status || "draft",
          submittedAt: onboarding?.submittedAt || null,
          propertyDocument: publicHostDocumentMeta(propertyDocument),
          tourismPermit: publicHostDocumentMeta(tourismPermit)
        } : null
      });
    } catch {
      return json({ ok: false, message: "خواندن اطلاعات پرونده میزبانی انجام نشد." }, 503);
    }
  }

  if (request.method !== "POST") {
    return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  }
  const body = await readHostOnboardingJson(request);
  if (!body) {
    return json({
      ok: false,
      message: "اطلاعات یا حجم فایل‌های ارسالی معتبر نیست. حجم هر فایل باید حداکثر ۵ مگابایت باشد."
    }, 400);
  }

  const accommodationType = String(body.accommodationType || "");
  if (!HOST_ACCOMMODATION_TYPES.has(accommodationType)) {
    return json({ ok: false, message: "لطفاً نوع اقامتگاه را انتخاب کنید." }, 400);
  }
  const rentalType = String(body.rentalType || "");
  if (!HOST_RENTAL_TYPES.has(rentalType)) {
    return json({ ok: false, message: "لطفاً نوع اجاره اقامتگاه را انتخاب کنید." }, 400);
  }

  const propertyValidation = validateHostDocument(body.propertyDocument);
  if (propertyValidation.error) {
    return json({ ok: false, message: "مدرک مالکیت یا اجاره‌نامه: " + propertyValidation.error }, 400);
  }
  const permitValidation = validateHostDocument(body.tourismPermit);
  if (permitValidation.error) {
    return json({ ok: false, message: "مجوز گردشگری: " + permitValidation.error }, 400);
  }

  try {
    const existingRaw = await kv.get(onboardingKey);
    let existing = null;
    try {
      existing = existingRaw ? JSON.parse(existingRaw) : null;
    } catch {
      existing = null;
    }

    let existingProperty = null;
    let existingPermit = null;
    const [storedPropertyRaw, storedPermitRaw] = await Promise.all([
      kv.get(propertyDocumentKey), kv.get(tourismPermitKey)
    ]);
    try { existingProperty = storedPropertyRaw ? JSON.parse(storedPropertyRaw) : null; } catch {}
    try { existingPermit = storedPermitRaw ? JSON.parse(storedPermitRaw) : null; } catch {}
    existingProperty = existingProperty || existing?.propertyDocument || null;
    existingPermit = existingPermit || existing?.tourismPermit || null;

    const propertyDocument = propertyValidation.record || existingProperty;
    const tourismPermit = permitValidation.record || existingPermit;
    if (!propertyDocument) {
      return json({ ok: false, message: "بارگذاری سند ملک یا اجاره‌نامه الزامی است." }, 400);
    }

    if (propertyValidation.record) {
      await kv.put(propertyDocumentKey, JSON.stringify(propertyValidation.record));
      if (existingProperty?.storageKey && existingProperty.storageKey !== propertyValidation.record.storageKey) {
        try { await kv.delete(existingProperty.storageKey); }
        catch (cleanupError) {
          console.error("Previous property document cleanup failed", {
            errorName: String(cleanupError?.name || "Error")
          });
        }
      }
    }
    if (permitValidation.record) {
      await kv.put(tourismPermitKey, JSON.stringify(permitValidation.record));
      if (existingPermit?.storageKey && existingPermit.storageKey !== permitValidation.record.storageKey) {
        try { await kv.delete(existingPermit.storageKey); }
        catch (cleanupError) {
          console.error("Previous tourism permit cleanup failed", {
            errorName: String(cleanupError?.name || "Error")
          });
        }
      }
    }

    const onboarding = {
      accommodationType,
      rentalType,
      propertyDocument: publicHostDocumentMeta(propertyDocument),
      tourismPermit: publicHostDocumentMeta(tourismPermit),
      status: "submitted",
      submittedAt: Date.now()
    };
    await kv.put(onboardingKey, JSON.stringify(onboarding));

    return json({
      ok: true,
      message: "اطلاعات اقامتگاه و مدارک شما با موفقیت ذخیره شد.",
      onboarding
    });
  } catch (error) {
    console.error("Host onboarding storage failed", {
      errorName: String(error?.name || "Error"),
      errorMessage: String(error?.message || "No details").slice(0, 160)
    });
    return json({
      ok: false,
      message: "ذخیره پرونده میزبانی انجام نشد. دوباره تلاش کنید."
    }, 503);
  }
}


async function handleHostDocumentFile(request, env, documentType) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  const session = await getSession(request, env);
  if (!session || session.role !== "host") return json({ ok: false, message: "برای مشاهده مدرک باید با حساب میزبان وارد شوید." }, 401);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  try {
    const raw = await env.KV_BINDING.get("host:document:" + documentType + ":" + session.phone);
    if (!raw) return json({ ok: false, message: "مدرک پیدا نشد." }, 404);
    const response = await privateStoredFileResponse(env, JSON.parse(raw));
    return response || json({ ok: false, message: "فایل مدرک پیدا نشد." }, 404);
  } catch (error) {
    console.error("Host document read failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "نمایش مدرک انجام نشد." }, 503);
  }
}

async function handleAdminHostDocumentFile(request, env, documentType) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  const hostPhone = normaliseIranianPhone(new URL(request.url).searchParams.get("phone"));
  if (!hostPhone || !env.KV_BINDING) return json({ ok: false, message: "مدرک پیدا نشد." }, 404);
  try {
    const raw = await env.KV_BINDING.get("host:document:" + documentType + ":" + hostPhone);
    if (!raw) return json({ ok: false, message: "مدرک پیدا نشد." }, 404);
    const response = await privateStoredFileResponse(env, JSON.parse(raw));
    return response || json({ ok: false, message: "فایل مدرک پیدا نشد." }, 404);
  } catch (error) {
    console.error("Admin host document read failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "نمایش مدرک انجام نشد." }, 503);
  }
}

async function handleAdminHostDocuments(request, env) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  const hostPhone = normaliseIranianPhone(new URL(request.url).searchParams.get("phone"));
  if (!hostPhone) return json({ ok: false, message: "شماره موبایل میزبان معتبر نیست." }, 400);
  try {
    const [propertyRaw, tourismRaw, onboardingRaw] = await Promise.all([
      env.KV_BINDING.get("host:document:property:" + hostPhone),
      env.KV_BINDING.get("host:document:tourism:" + hostPhone),
      env.KV_BINDING.get("host:onboarding:" + hostPhone)
    ]);
    let propertyDocument = null;
    let tourismPermit = null;
    let onboarding = null;
    try { propertyDocument = propertyRaw ? JSON.parse(propertyRaw) : null; } catch {}
    try { tourismPermit = tourismRaw ? JSON.parse(tourismRaw) : null; } catch {}
    try { onboarding = onboardingRaw ? JSON.parse(onboardingRaw) : null; } catch {}
    propertyDocument = propertyDocument || onboarding?.propertyDocument || null;
    tourismPermit = tourismPermit || onboarding?.tourismPermit || null;
    return json({
      ok: true,
      phoneMasked: maskPhone(hostPhone),
      propertyDocument: publicHostDocumentMeta(propertyDocument),
      tourismPermit: publicHostDocumentMeta(tourismPermit)
    });
  } catch (error) {
    console.error("Admin host documents list failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "دریافت مدارک میزبان انجام نشد." }, 503);
  }
}

async function notifyAdminPhotoRemovalRequest(env, meta) {
  if (!env.RESEND_API_KEY) return false;
  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: SUPPORT_SENDER,
        to: [SUPPORT_EMAIL],
        subject: "درخواست خروج عکس از گالری مسافران",
        text: [
          "یک میزبان درخواست خارج‌کردن عکس از مجموعه فعال را ثبت کرده است.",
          "",
          "نام فایل: " + String(meta.name || "photo"),
          "بخش اقامتگاه: " + String(meta.area || "other"),
          "شماره میزبان: " + maskPhone(meta.hostPhone),
          "",
          "عکس حذف نشده است. برای تأیید یا رد درخواست وارد پنل مدیر شوید:",
          "https://mosaferan365.ir/admin-review.html"
        ].join("\n")
      })
    });
    const data = await response.json().catch(() => null);
    return response.ok && !!data?.id;
  } catch (error) {
    console.error("Admin removal request email failed", {
      errorName: String(error?.name || "Error")
    });
    return false;
  }
}

async function handleHostAddress(request, env) {
  if (!env.KV_BINDING) {
    return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  }
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای ثبت نشانی ابتدا وارد حساب شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const key = "host:address:" + session.phone;
  if (request.method === "GET") {
    try {
      const raw = await env.KV_BINDING.get(key);
      const address = raw ? JSON.parse(raw) : null;
      return json({
        ok: true,
        address: address ? {
          countryCode: String(address.countryCode || ""),
          country: String(address.country || ""),
          province: String(address.province || ""),
          county: String(address.county || ""),
          city: String(address.city || ""),
          locality: String(address.locality || ""),
          addressLine: String(address.addressLine || address.fullAddress || ""),
          fullAddress: String(address.fullAddress || address.addressLine || ""),
          postalCode: String(address.postalCode || ""),
          latitude: address.latitude === null || address.latitude === undefined ? null : Number(address.latitude),
          longitude: address.longitude === null || address.longitude === undefined ? null : Number(address.longitude),
          updatedAt: Number(address.updatedAt) || null
        } : null
      });
    } catch {
      return json({ ok: false, message: "دریافت نشانی اقامتگاه انجام نشد." }, 503);
    }
  }
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);

  const body = await readJson(request);
  if (!body) return json({ ok: false, message: "اطلاعات نشانی معتبر نیست." }, 400);
  const countryCode = String(body.countryCode || "").trim().slice(0, 2).toUpperCase();
  const country = String(body.country || "").trim().slice(0, 80);
  const province = String(body.province || "").trim().slice(0, 120);
  const county = String(body.county || "").trim().slice(0, 120);
  const city = String(body.city || "").trim().slice(0, 120);
  const locality = String(body.locality || "").trim().slice(0, 160);
  const addressLine = String(body.addressLine || body.fullAddress || "").trim().slice(0, 1000);
  const postalCode = String(body.postalCode || "").trim().slice(0, 30);
  const latitudeValue = body.latitude;
  const longitudeValue = body.longitude;
  if (latitudeValue === null || latitudeValue === undefined || String(latitudeValue).trim() === "" ||
      longitudeValue === null || longitudeValue === undefined || String(longitudeValue).trim() === "") {
    return json({ ok: false, message: "ثبت موقعیت دقیق اقامتگاه روی نقشه الزامی است." }, 400);
  }
  const latitude = Number(latitudeValue);
  const longitude = Number(longitudeValue);
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude) ||
      latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) {
    return json({ ok: false, message: "مختصات جغرافیایی معتبر نیست." }, 400);
  }
  if (!country) return json({ ok: false, message: "لطفاً کشور اقامتگاه را مشخص کنید." }, 400);
  const hasHierarchy = !!(province || county || city || locality);
  if (hasHierarchy && country === "ایران" && (!province || !county || !city)) {
    return json({ ok: false, message: "برای نشانی ایران، استان، شهرستان و شهر یا روستا را کامل کنید." }, 400);
  }
  if (hasHierarchy && country !== "ایران" && (!province || !city)) {
    return json({ ok: false, message: "برای نشانی خارج از ایران، استان یا ایالت و شهر را مشخص کنید." }, 400);
  }
  if (!addressLine || addressLine.length < 8) {
    return json({ ok: false, message: "لطفاً نشانی دقیق، شامل خیابان، کوچه یا پلاک را وارد کنید." }, 400);
  }
  const fullAddress = [province, county, city, locality, addressLine].filter(Boolean).join("، ");
  try {
    const address = {
      countryCode, country, province, county, city, locality, addressLine,
      fullAddress, postalCode, latitude, longitude, updatedAt: Date.now()
    };
    await env.KV_BINDING.put(key, JSON.stringify(address));
    return json({ ok: true, message: "نشانی اقامتگاه با موفقیت ذخیره شد.", address });
  } catch (error) {
    console.error("Host address save failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "ذخیره نشانی انجام نشد. دوباره تلاش کنید." }, 503);
  }
}

async function readHostPhotoJson(request) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  const maxRequestBytes = Math.ceil(MAX_HOST_PHOTO_BYTES / 3) * 4 + 64 * 1024;
  if (declaredLength > maxRequestBytes) return null;
  try {
    const raw = await request.text();
    if (raw.length > maxRequestBytes) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function validateHostPhoto(file) {
  if (!file || typeof file !== "object" || typeof file.dataUrl !== "string") {
    return { record: null, error: "لطفاً یک عکس معتبر انتخاب کنید." };
  }
  const mimeType = String(file.mimeType || "");
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
    return { record: null, error: "فرمت عکس باید JPG، PNG یا WebP باشد." };
  }
  const prefix = "data:" + mimeType + ";base64,";
  if (!file.dataUrl.startsWith(prefix)) {
    return { record: null, error: "محتوای عکس با فرمت اعلام‌شده مطابقت ندارد." };
  }
  const encoded = file.dataUrl.slice(prefix.length);
  if (!encoded || encoded.length > Math.ceil(MAX_HOST_PHOTO_BYTES / 3) * 4 + 4 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    return { record: null, error: "حجم عکس بیش از ۲ مگابایت است یا فایل معتبر نیست." };
  }
  let decoded;
  try {
    decoded = atob(encoded);
  } catch {
    return { record: null, error: "خواندن عکس ارسالی ممکن نشد." };
  }
  if (!decoded.length || decoded.length > MAX_HOST_PHOTO_BYTES) {
    return { record: null, error: "حجم هر عکس باید حداکثر ۲ مگابایت باشد." };
  }

  let signatureIsValid = false;
  if (mimeType === "image/jpeg") {
    signatureIsValid = decoded.length >= 3 &&
      decoded.charCodeAt(0) === 0xff &&
      decoded.charCodeAt(1) === 0xd8 &&
      decoded.charCodeAt(2) === 0xff;
  } else if (mimeType === "image/png") {
    signatureIsValid = decoded.length >= 8 &&
      decoded.slice(0, 8) === "\x89PNG\r\n\x1a\n";
  } else if (mimeType === "image/webp") {
    signatureIsValid = decoded.length >= 12 &&
      decoded.slice(0, 4) === "RIFF" &&
      decoded.slice(8, 12) === "WEBP";
  }
  if (!signatureIsValid) {
    return { record: null, error: "محتوای فایل با نوع عکس انتخاب‌شده مطابقت ندارد." };
  }

  const area = HOST_PHOTO_AREAS.has(String(file.area || "other"))
    ? String(file.area || "other") : "other";
  const safeName = String(file.name || "photo")
    .replace(/[\\/\u0000-\u001f\u007f]/g, "_")
    .slice(0, 120);
  return {
    record: {
      name: safeName,
      mimeType,
      size: decoded.length,
      dataUrl: file.dataUrl,
      area,
      uploadedAt: Date.now()
    },
    error: null
  };
}

async function handleHostPhotoChunk(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!sameOrigin(request)) return json({ ok: false, message: "مبدأ درخواست معتبر نیست." }, 403);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره عکس در دسترس نیست." }, 503);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای بارگذاری عکس ابتدا وارد حساب میزبان شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const body = await readHostOnboardingJson(request);
  if (!body || typeof body !== "object") return json({ ok: false, message: "درخواست بارگذاری عکس معتبر نیست." }, 400);
  const action = String(body.action || "");
  const uploadId = String(body.uploadId || "");
  if (!/^[0-9a-f-]{36}$/i.test(uploadId)) return json({ ok: false, message: "شناسه بارگذاری عکس معتبر نیست." }, 400);

  const kv = env.KV_BINDING;
  const baseKey = "host:photo:upload:" + session.phone + ":" + uploadId;
  const metaKey = baseKey + ":meta";

  if (action === "start") {
    const mimeType = String(body.mimeType || "").toLowerCase();
    const size = Number(body.size);
    const totalChunks = Number(body.totalChunks);
    const area = String(body.area || "other");
    if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
      return json({ ok: false, message: "فرمت عکس باید JPG، PNG یا WebP باشد." }, 400);
    }
    if (!Number.isInteger(size) || size <= 0 || size > MAX_HOST_PHOTO_BYTES) {
      return json({ ok: false, message: "حجم عکس پس از کم‌حجم‌سازی باید حداکثر ۲ مگابایت باشد." }, 413);
    }
    const expectedChunks = Math.ceil(size / MAX_HOST_PHOTO_CHUNK_BYTES);
    if (!Number.isInteger(totalChunks) || totalChunks !== expectedChunks ||
        totalChunks < 1 || totalChunks > MAX_HOST_PHOTO_CHUNK_COUNT) {
      return json({ ok: false, message: "تعداد بخش‌های عکس با حجم آن مطابقت ندارد." }, 400);
    }
    const meta = {
      uploadId,
      name: safeStoredFileName(body.name, "photo"),
      mimeType,
      size,
      area: HOST_PHOTO_AREAS.has(area) ? area : "other",
      totalChunks,
      startedAt: Date.now()
    };
    try {
      await kv.put(metaKey, JSON.stringify(meta), { expirationTtl: 3600 });
      return json({ ok: true, uploadId, totalChunks, chunkBytes: MAX_HOST_PHOTO_CHUNK_BYTES });
    } catch (error) {
      console.error("Host photo chunk start failed", { errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "شروع بارگذاری عکس انجام نشد. دوباره تلاش کنید." }, 503);
    }
  }

  let meta = null;
  try {
    const raw = await kv.get(metaKey);
    meta = raw ? JSON.parse(raw) : null;
  } catch {}
  if (!meta || meta.uploadId !== uploadId || !["image/jpeg", "image/png", "image/webp"].includes(meta.mimeType)) {
    return json({ ok: false, message: "نشست بارگذاری عکس منقضی شده است. عکس را دوباره انتخاب کنید." }, 404);
  }

  if (action === "chunk") {
    const index = Number(body.index);
    const encoded = String(body.chunkBase64 || "");
    if (!Number.isInteger(index) || index < 0 || index >= meta.totalChunks) {
      return json({ ok: false, message: "شماره بخش عکس معتبر نیست." }, 400);
    }
    const maxEncodedLength = Math.ceil(MAX_HOST_PHOTO_CHUNK_BYTES / 3) * 4 + 4;
    if (!encoded || encoded.length > maxEncodedLength || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
      return json({ ok: false, message: "داده بخش عکس معتبر نیست." }, 400);
    }
    let binary;
    try { binary = atob(encoded); }
    catch { return json({ ok: false, message: "خواندن بخش عکس انجام نشد." }, 400); }
    const expectedSize = index === meta.totalChunks - 1
      ? meta.size - index * MAX_HOST_PHOTO_CHUNK_BYTES
      : MAX_HOST_PHOTO_CHUNK_BYTES;
    if (!binary.length || binary.length !== expectedSize || binary.length > MAX_HOST_PHOTO_CHUNK_BYTES) {
      return json({ ok: false, message: "حجم یکی از بخش‌های عکس با اندازه اصلی مطابقت ندارد." }, 400);
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    try {
      await kv.put(baseKey + ":chunk:" + index, bytes.buffer, { expirationTtl: 3600 });
      return json({ ok: true, index, receivedBytes: bytes.length });
    } catch (error) {
      console.error("Host photo chunk write failed", { index, errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "ذخیره موقت یکی از بخش‌های عکس انجام نشد. همان بخش را دوباره ارسال کنید." }, 503);
    }
  }

  if (action === "complete") {
    try {
      const fileBytes = new Uint8Array(meta.size);
      let offset = 0;
      for (let index = 0; index < meta.totalChunks; index++) {
        const chunkKey = baseKey + ":chunk:" + index;
        let stored = null;
        for (let attempt = 0; attempt < 6 && !stored; attempt++) {
          stored = await kv.get(chunkKey, "arrayBuffer");
          if (!stored && attempt < 5) await new Promise(resolve => setTimeout(resolve, 180));
        }
        if (!stored) {
          return json({ ok: false, message: "بخشی از عکس هنوز به فضای ذخیره‌سازی نرسیده است. دوباره ثبت را بزنید." }, 503);
        }
        const chunk = new Uint8Array(stored);
        fileBytes.set(chunk, offset);
        offset += chunk.length;
      }
      if (offset !== meta.size || !isValidStoredFileContent(fileBytes, meta.mimeType)) {
        return json({ ok: false, message: "محتوای عکس معتبر نیست؛ عکس را دوباره انتخاب کنید." }, 400);
      }

      const uploadUrl = new URL(request.url);
      uploadUrl.pathname = "/host-upload/photos";
      uploadUrl.search = "";
      uploadUrl.searchParams.set("area", meta.area);
      uploadUrl.searchParams.set("name", meta.name);
      uploadUrl.searchParams.set("uploadId", uploadId);
      const uploadRequest = new Request(uploadUrl.toString(), {
        method: "POST",
        headers: {
          "Content-Type": meta.mimeType,
          "Origin": uploadUrl.origin
        },
        body: fileBytes
      });
      const photoListKey = "host:photos:list:" + session.phone;
      const readList = async () => {
        const raw = await kv.get(photoListKey);
        if (!raw) return [];
        try {
          const parsed = JSON.parse(raw);
          return Array.isArray(parsed) ? parsed.filter(item =>
            item && typeof item.id === "string" && typeof item.name === "string"
          ) : [];
        } catch {
          return [];
        }
      };
      return await handleHostPhotoUpload(uploadRequest, env, session, kv, photoListKey, readList);
    } catch (error) {
      console.error("Host photo chunk completion failed", { errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "بازسازی یا ذخیره نهایی عکس انجام نشد. دوباره تلاش کنید." }, 503);
    }
  }

  return json({ ok: false, message: "عملیات بارگذاری عکس شناخته نشد." }, 400);
}


async function handleHostPhotoUploadUrl(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ثبت اطلاعات عکس در دسترس نیست." }, 503);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای بارگذاری عکس ابتدا وارد حساب شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const body = await readJson(request);
  if (!body) return json({ ok: false, message: "اطلاعات بارگذاری عکس معتبر نیست." }, 400);
  const uploadId = String(body.uploadId || "");
  const mimeType = String(body.mimeType || "").toLowerCase();
  const size = Number(body.size);
  const areaValue = String(body.area || "other");
  const area = HOST_PHOTO_AREAS.has(areaValue) ? areaValue : "other";
  const name = safeStoredFileName(body.name, "photo");
  if (!/^[0-9a-f-]{36}$/i.test(uploadId)) return json({ ok: false, message: "شناسه بارگذاری عکس معتبر نیست." }, 400);
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
    return json({ ok: false, message: "فرمت عکس باید JPG، PNG یا WebP باشد." }, 400);
  }
  if (!Number.isInteger(size) || size <= 0 || size > MAX_HOST_PHOTO_BYTES) {
    return json({ ok: false, message: "حجم عکس پس از کم‌حجم‌سازی باید حداکثر ۲ مگابایت باشد." }, 413);
  }

  const kv = env.KV_BINDING;
  const listKey = "host:photos:list:" + session.phone;
  const pendingKey = "host:photo:pending-upload:" + session.phone + ":" + uploadId;
  try {
    let photos = [];
    const rawList = await kv.get(listKey);
    if (rawList) {
      try {
        const parsed = JSON.parse(rawList);
        photos = Array.isArray(parsed) ? parsed.filter(item =>
          item && typeof item.id === "string" && typeof item.name === "string"
        ) : [];
      } catch {}
    }
    const existing = photos.find(photo => photo.uploadId === uploadId);
    if (existing) {
      return json({ ok: true, duplicate: true, photo: existing, photos, emailNotificationSent: Boolean(existing.adminNotified) });
    }
    const activeCount = photos.filter(photo => !["rejected", "removal_requested", "archived"].includes(photo.reviewStatus)).length;
    if (activeCount >= MAX_HOST_PHOTO_COUNT) {
      return json({ ok: false, message: "حداکثر ۳۰ عکس فعال برای هر اقامتگاه مجاز است. ابتدا درخواست خروج عکس‌های قدیمی را برای مدیر ثبت کنید." }, 400);
    }

    let pending = null;
    const pendingRaw = await kv.get(pendingKey);
    if (pendingRaw) {
      try { pending = JSON.parse(pendingRaw); } catch {}
    }
    if (pending && (pending.mimeType !== mimeType || pending.size !== size || pending.name !== name || pending.area !== area)) {
      return json({ ok: false, message: "این شناسه بارگذاری قبلاً برای مشخصات دیگری استفاده شده است." }, 409);
    }
    if (!pending) {
      pending = {
        id: crypto.randomUUID(),
        uploadId,
        hostPhone: session.phone,
        name,
        mimeType,
        size,
        area,
        storageKey: "host-photos/" + crypto.randomUUID() + "." + photoExtension(mimeType),
        startedAt: Date.now()
      };
      await kv.put(pendingKey, JSON.stringify(pending), { expirationTtl: 3600 });
    }

    const uploadUrl = await sakooPresignedPutUrl(env, pending.storageKey, 600);
    return json({
      ok: true,
      uploadId,
      photoId: pending.id,
      uploadUrl,
      expiresIn: 600,
      requiredHeaders: { "Content-Type": mimeType }
    });
  } catch (error) {
    console.error("Sakoo photo presign failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "آماده‌سازی اتصال امن به فضای عکس‌ها انجام نشد. دوباره تلاش کنید." }, 503);
  }
}

async function handleHostPhotoUploadComplete(request, env) {
  if (request.method !== "POST") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ثبت اطلاعات عکس در دسترس نیست." }, 503);
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای تکمیل بارگذاری ابتدا وارد حساب شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const body = await readJson(request);
  const uploadId = String(body?.uploadId || "");
  if (!/^[0-9a-f-]{36}$/i.test(uploadId)) return json({ ok: false, message: "شناسه بارگذاری عکس معتبر نیست." }, 400);

  const kv = env.KV_BINDING;
  const listKey = "host:photos:list:" + session.phone;
  const pendingKey = "host:photo:pending-upload:" + session.phone + ":" + uploadId;
  const metaKeyPrefix = "host:photo:meta:";
  try {
    let photos = [];
    const rawList = await kv.get(listKey);
    if (rawList) {
      try {
        const parsed = JSON.parse(rawList);
        photos = Array.isArray(parsed) ? parsed.filter(item =>
          item && typeof item.id === "string" && typeof item.name === "string"
        ) : [];
      } catch {}
    }
    const existing = photos.find(photo => photo.uploadId === uploadId);
    if (existing) {
      await Promise.allSettled([kv.delete(pendingKey)]);
      return json({ ok: true, duplicate: true, photo: existing, photos, emailNotificationSent: Boolean(existing.adminNotified) });
    }

    const pendingRaw = await kv.get(pendingKey);
    if (!pendingRaw) return json({ ok: false, message: "نشست بارگذاری عکس منقضی شده است. عکس را دوباره انتخاب کنید." }, 404);
    const pending = JSON.parse(pendingRaw);
    if (pending.hostPhone !== session.phone || pending.uploadId !== uploadId ||
        !/^[0-9a-f-]{36}$/i.test(String(pending.id || ""))) {
      return json({ ok: false, message: "اطلاعات نشست بارگذاری عکس معتبر نیست." }, 403);
    }

    const objectResponse = await sakooS3Request(env, "HEAD", pending.storageKey);
    if (objectResponse.status === 404) {
      return json({ ok: false, message: "فایل هنوز به فضای ذخیره‌سازی نرسیده است. بارگذاری عکس را دوباره امتحان کنید." }, 409);
    }
    if (!objectResponse.ok) {
      console.error("Sakoo photo upload verification failed", { httpStatus: objectResponse.status });
      return json({ ok: false, message: "بررسی فایل بارگذاری‌شده در سکو کلود انجام نشد." }, 502);
    }
    const storedLength = Number(objectResponse.headers.get("content-length"));
    if (Number.isFinite(storedLength) && storedLength > 0 && storedLength !== Number(pending.size)) {
      return json({ ok: false, message: "حجم فایل ذخیره‌شده با فایل انتخاب‌شده مطابقت ندارد." }, 409);
    }

    const metaKey = metaKeyPrefix + pending.id;
    let globalMeta = null;
    const existingMetaRaw = await kv.get(metaKey);
    if (existingMetaRaw) {
      try { globalMeta = JSON.parse(existingMetaRaw); } catch {}
    }
    if (!globalMeta || globalMeta.hostPhone !== session.phone || globalMeta.storageKey !== pending.storageKey) {
      const uploadedAt = Date.now();
      globalMeta = {
        id: pending.id,
        uploadId,
        hostPhone: session.phone,
        name: pending.name,
        mimeType: pending.mimeType,
        size: pending.size,
        area: pending.area,
        uploadedAt,
        reviewStatus: "pending",
        reviewedAt: null,
        reviewNote: "",
        adminNotified: false,
        storageKey: pending.storageKey,
        storageProvider: "sakoo",
        storageStatus: "stored"
      };
    }

    const listEntry = {
      id: globalMeta.id,
      uploadId: globalMeta.uploadId || uploadId,
      name: globalMeta.name,
      mimeType: globalMeta.mimeType,
      size: Number(globalMeta.size) || Number(pending.size),
      area: globalMeta.area,
      uploadedAt: Number(globalMeta.uploadedAt) || Date.now(),
      reviewStatus: globalMeta.reviewStatus || "pending",
      reviewedAt: globalMeta.reviewedAt || null,
      reviewNote: String(globalMeta.reviewNote || ""),
      adminNotified: !!globalMeta.adminNotified
    };
    const listIndex = photos.findIndex(photo => photo.id === pending.id);
    if (listIndex >= 0) photos[listIndex] = { ...photos[listIndex], ...listEntry };
    else photos.push(listEntry);

    await kv.put(metaKey, JSON.stringify(globalMeta));
    await kv.put(listKey, JSON.stringify(photos));
    await kv.delete(pendingKey);

    let notificationSent = Boolean(globalMeta.adminNotified);
    if (!notificationSent) {
      const notification = await notifyAdminPhotoUpload(env, listEntry, globalMeta);
      notificationSent = notification.sent;
      if (notification.sent) {
        globalMeta.adminNotified = true;
        globalMeta.adminEmailId = notification.emailId;
        listEntry.adminNotified = true;
        const updatedIndex = photos.findIndex(photo => photo.id === pending.id);
        if (updatedIndex >= 0) photos[updatedIndex] = listEntry;
        await Promise.all([
          kv.put(metaKey, JSON.stringify(globalMeta)),
          kv.put(listKey, JSON.stringify(photos))
        ]);
      }
    }

    return json({
      ok: true,
      message: notificationSent
        ? "عکس مستقیماً در فضای خصوصی سکو کلود ذخیره و برای بررسی مدیر ثبت شد؛ اطلاعیه ایمیلی هم ارسال شد."
        : "عکس مستقیماً در فضای خصوصی سکو کلود ذخیره و برای بررسی مدیر ثبت شد.",
      photo: listEntry,
      photos,
      emailNotificationSent: notificationSent
    });
  } catch (error) {
    console.error("Sakoo photo upload completion failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "ثبت نهایی عکس انجام نشد. فایل انتخاب‌شده باقی مانده است؛ دوباره تلاش کنید." }, 503);
  }
}

async function handleHostPhotoUpload(request, env, session, kv, listKey, readList) {
  if (!sameOrigin(request)) return json({ ok: false, message: "مبدأ درخواست معتبر نیست." }, 403);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره عکس در دسترس نیست." }, 503);
  const mimeType = String(request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
    return json({ ok: false, message: "فرمت عکس باید JPG، PNG یا WebP باشد." }, 400);
  }
  const upload = await readBoundedUpload(request, MAX_HOST_PHOTO_BYTES);
  if (upload.error === "too_large") return json({ ok: false, message: "حجم هر عکس باید حداکثر ۲ مگابایت باشد." }, 413);
  if (upload.error || !upload.bytes) return json({ ok: false, message: "خواندن عکس ارسالی ممکن نشد." }, 400);
  if (!isValidStoredFileContent(upload.bytes, mimeType)) {
    return json({ ok: false, message: "محتوای فایل با نوع عکس انتخاب‌شده مطابقت ندارد." }, 400);
  }

  const url = new URL(request.url);
  const areaValue = String(url.searchParams.get("area") || "other");
  const area = HOST_PHOTO_AREAS.has(areaValue) ? areaValue : "other";
  const name = safeStoredFileName(url.searchParams.get("name"), "photo");
  const uploadId = String(url.searchParams.get("uploadId") || "").slice(0, 64);
  try {
    const photos = await readList();
    if (uploadId) {
      const existing = photos.find(photo => photo.uploadId === uploadId);
      if (existing) return json({ ok: true, message: "این عکس قبلاً ذخیره شده است.", photo: existing, photos, emailNotificationSent: Boolean(existing.adminNotified), duplicate: true });
    }
    const activeCount = photos.filter(photo => !["rejected", "removal_requested", "archived"].includes(photo.reviewStatus)).length;
    if (activeCount >= MAX_HOST_PHOTO_COUNT) {
      return json({
        ok: false,
        message: "حداکثر ۳۰ عکس فعال در انتظار بررسی یا تأییدشده برای هر اقامتگاه می‌توانید داشته باشید. ابتدا برای عکس‌های قدیمی درخواست خروج از مجموعه بدهید تا پس از بررسی مدیر، عکس‌های جایگزین اضافه کنید."
      }, 400);
    }

    const id = crypto.randomUUID();
    const storageKey = "host-photos/" + id + "." + photoExtension(mimeType);
    const uploadedAt = Date.now();
    const meta = {
      id, uploadId: uploadId || null, name, mimeType, size: upload.bytes.byteLength, area, uploadedAt,
      reviewStatus: "pending", reviewedAt: null, reviewNote: "", adminNotified: false
    };
    const globalMeta = {
      ...meta,
      hostPhone: session.phone,
      storageKey,
      storageProvider: "sakoo",
      storageStatus: "stored"
    };

    const storageResponse = await sakooS3Request(env, "PUT", storageKey, upload.bytes, mimeType);
    if (!storageResponse.ok) {
      console.error("Sakoo photo upload rejected", { httpStatus: storageResponse.status });
      return json({ ok: false, message: "ذخیره عکس در فضای سکو کلود انجام نشد. دوباره تلاش کنید." }, 502);
    }
    try {
      await kv.put("host:photo:meta:" + id, JSON.stringify(globalMeta));
      photos.push(meta);
      await kv.put(listKey, JSON.stringify(photos));
    } catch (error) {
      await Promise.allSettled([kv.delete("host:photo:meta:" + id)]);
      throw error;
    }

    const record = { name, mimeType, size: upload.bytes.byteLength, area, uploadedAt };
    const notification = await notifyAdminPhotoUpload(env, record, globalMeta);
    if (notification.sent) {
      meta.adminNotified = true;
      globalMeta.adminNotified = true;
      globalMeta.adminEmailId = notification.emailId;
      photos[photos.length - 1] = meta;
      try {
        await Promise.all([
          kv.put("host:photo:meta:" + id, JSON.stringify(globalMeta)),
          kv.put(listKey, JSON.stringify(photos))
        ]);
      } catch (error) {
        console.error("Photo upload succeeded but notification metadata update failed", {
          errorName: String(error?.name || "Error")
        });
      }
    }

    return json({
      ok: true,
      message: notification.sent
        ? "عکس در فضای خصوصی ذخیره شد، برای بررسی مدیر ثبت شد و اطلاعیه ایمیلی ارسال شد."
        : "عکس در فضای خصوصی ذخیره و برای بررسی مدیر ثبت شد؛ ارسال اطلاعیه ایمیلی انجام نشد.",
      photo: meta,
      photos,
      emailNotificationSent: notification.sent
    });
  } catch (error) {
    console.error("Host photo KV upload failed", {
      errorName: String(error?.name || "Error"),
      errorMessage: String(error?.message || "No details").slice(0, 160)
    });
    return json({ ok: false, message: "ذخیره عکس در فضای خصوصی انجام نشد. دوباره تلاش کنید." }, 503);
  }
}

async function handleHostPhotos(request, env) {
  if (!env.KV_BINDING) {
    return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  }
  const session = await getSession(request, env);
  if (!session) return json({ ok: false, message: "برای بارگذاری عکس‌ها ابتدا وارد حساب شوید." }, 401);
  if (session.role !== "host") return json({ ok: false, message: "این بخش فقط برای حساب‌های میزبان فعال است." }, 403);

  const kv = env.KV_BINDING;
  const listKey = "host:photos:list:" + session.phone;
  const readList = async () => {
    const raw = await kv.get(listKey);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.filter(item =>
        item && typeof item.id === "string" && typeof item.name === "string"
      ) : [];
    } catch {
      return [];
    }
  };

  if (request.method === "GET") {
    try {
      return json({ ok: true, photos: await readList(), maxActivePhotos: MAX_HOST_PHOTO_COUNT });
    } catch {
      return json({ ok: false, message: "دریافت عکس‌های ثبت‌شده انجام نشد." }, 503);
    }
  }

  if (request.method === "POST") {
    const contentType = String(request.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      return handleHostPhotoUpload(request, env, session, kv, listKey, readList);
    }
    const body = await readHostPhotoJson(request);
    if (!body) return json({ ok: false, message: "فایل یا درخواست ارسالی معتبر نیست." }, 400);

    if (body.action === "request_removal") {
      const id = String(body.id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ ok: false, message: "شناسه عکس معتبر نیست." }, 400);
      try {
        const photos = await readList();
        const index = photos.findIndex(photo => photo.id === id);
        if (index < 0) return json({ ok: false, message: "عکس موردنظر در پرونده شما پیدا نشد." }, 404);
        const photo = photos[index];
        if (photo.reviewStatus === "archived") {
          return json({ ok: false, message: "این عکس قبلاً با تأیید مدیر از مجموعه فعال خارج شده است." }, 409);
        }
        if (photo.reviewStatus === "removal_requested") {
          return json({ ok: true, message: "درخواست خروج این عکس قبلاً برای مدیر ارسال شده است.", photos });
        }
        const requestedAt = Date.now();
        const previousReviewStatus = ["approved", "pending", "rejected"].includes(photo.reviewStatus)
          ? photo.reviewStatus : "pending";
        const nextPhoto = {
          ...photo,
          reviewStatus: "removal_requested",
          previousReviewStatus,
          removalRequestedAt: requestedAt
        };
        photos[index] = nextPhoto;
        const metaKey = "host:photo:meta:" + id;
        const rawMeta = await kv.get(metaKey);
        const oldMeta = rawMeta ? JSON.parse(rawMeta) : {};
        await kv.put(metaKey, JSON.stringify({
          ...oldMeta,
          ...nextPhoto,
          hostPhone: session.phone,
          storageStatus: "stored"
        }));
        await kv.put(listKey, JSON.stringify(photos));
        const removalEmailSent = await notifyAdminPhotoRemovalRequest(env, {
          ...nextPhoto,
          hostPhone: session.phone
        });
        if (removalEmailSent) {
          nextPhoto.adminRemovalNotified = true;
          photos[index] = nextPhoto;
          await Promise.all([
            kv.put(metaKey, JSON.stringify({ ...oldMeta, ...nextPhoto, hostPhone: session.phone, storageStatus: "stored" })),
            kv.put(listKey, JSON.stringify(photos))
          ]);
        }
        await kv.put("host:photo:review:" + id + ":" + requestedAt, JSON.stringify({
          photoId: id,
          hostPhone: session.phone,
          decision: "removal_requested",
          note: String(body.note || "").trim().slice(0, 500),
          reviewedAt: requestedAt,
          reviewedBy: session.phone
        }));
        return json({
          ok: true,
          message: "درخواست حذف برای مدیر ارسال شد. عکس تا زمان بررسی مدیر نگهداری می‌شود و شما نمی‌توانید آن را شخصاً حذف کنید.",
          photos
        });
      } catch (error) {
        console.error("Host photo removal request failed", { errorName: String(error?.name || "Error") });
        return json({ ok: false, message: "ثبت درخواست حذف انجام نشد." }, 503);
      }
    }

    if (!sameOrigin(request)) return json({ ok: false, message: "مبدأ درخواست معتبر نیست." }, 403);
    const validation = validateHostPhoto(body.photo);
    if (validation.error) return json({ ok: false, message: validation.error }, 400);
    try {
      const photos = await readList();
      const uploadId = String(body.uploadId || "").slice(0, 64);
      if (uploadId) {
        const existing = photos.find(photo => photo.uploadId === uploadId);
        if (existing) return json({ ok: true, message: "این عکس قبلاً ذخیره شده است.", photo: existing, photos, emailNotificationSent: Boolean(existing.adminNotified), duplicate: true });
      }
      const activeCount = photos.filter(photo =>
        !["rejected", "removal_requested", "archived"].includes(photo.reviewStatus)
      ).length;
      if (activeCount >= MAX_HOST_PHOTO_COUNT) {
        return json({
          ok: false,
          message: "حداکثر ۳۰ عکس فعال در انتظار بررسی یا تأییدشده برای هر اقامتگاه می‌توانید داشته باشید. ابتدا برای عکس‌های قدیمی درخواست خروج از مجموعه بدهید تا پس از بررسی مدیر، عکس‌های جایگزین اضافه کنید."
        }, 400);
      }

      const id = crypto.randomUUID();
      const globalMetaKey = "host:photo:meta:" + id;
      const record = validation.record;
      const storageKey = "host-photos/" + id + "." + photoExtension(record.mimeType);
      const meta = {
        id,
        uploadId: uploadId || null,
        name: record.name,
        mimeType: record.mimeType,
        size: record.size,
        area: record.area,
        uploadedAt: record.uploadedAt,
        reviewStatus: "pending",
        reviewedAt: null,
        reviewNote: "",
        adminNotified: false
      };
      const globalMeta = {
        ...meta,
        hostPhone: session.phone,
        storageKey,
        storageProvider: "sakoo",
        storageStatus: "stored"
      };

      const imageBytes = photoDataUrlBytes(record);
      const storageResponse = await sakooS3Request(env, "PUT", storageKey, imageBytes, record.mimeType);
      if (!storageResponse.ok) {
        console.error("Sakoo legacy-path photo upload rejected", { httpStatus: storageResponse.status });
        return json({ ok: false, message: "ذخیره عکس در فضای سکو کلود انجام نشد. دوباره تلاش کنید." }, 502);
      }
      await kv.put(globalMetaKey, JSON.stringify(globalMeta));
      photos.push(meta);
      await kv.put(listKey, JSON.stringify(photos));

      const notification = await notifyAdminPhotoUpload(env, record, globalMeta);
      if (notification.sent) {
        meta.adminNotified = true;
        globalMeta.adminNotified = true;
        globalMeta.adminEmailId = notification.emailId;
        photos[photos.length - 1] = meta;
        await Promise.all([
          kv.put(globalMetaKey, JSON.stringify(globalMeta)),
          kv.put(listKey, JSON.stringify(photos))
        ]);
      }

      return json({
        ok: true,
        message: notification.sent
          ? "عکس در فضای خصوصی ذخیره شد، نسخه‌ای برای مدیر ایمیل شد و در انتظار بررسی است."
          : "عکس در فضای خصوصی ذخیره و در صف بررسی مدیر ثبت شد؛ ارسال ایمیل مدیر انجام نشد.",
        photo: meta,
        photos,
        emailNotificationSent: notification.sent
      });
    } catch (error) {
      console.error("Host photo upload failed", {
        errorName: String(error?.name || "Error"),
        errorMessage: String(error?.message || "No details").slice(0, 160)
      });
      return json({ ok: false, message: "ذخیره عکس انجام نشد. پیش از ارسال دوباره، فهرست عکس‌های ثبت‌شده را بررسی کنید." }, 503);
    }
  }

  if (request.method === "DELETE") {
    return json({ ok: false, message: "حذف مستقیم عکس توسط میزبان مجاز نیست؛ فقط می‌توانید درخواست حذف برای بررسی مدیر ثبت کنید." }, 403);
  }
  return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
}



async function handleAdminHostPhotos(request, env) {
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  const adminSession = access.session;
  const kv = env.KV_BINDING;
  const url = new URL(request.url);

  if (request.method === "GET") {
    const status = url.searchParams.get("status") || "pending";
    if (!["pending", "approved", "rejected", "removal_requested", "archived", "all"].includes(status)) {
      return json({ ok: false, message: "فیلتر وضعیت معتبر نیست." }, 400);
    }
    const cursor = url.searchParams.get("cursor") || undefined;
    try {
      const listed = await kv.list({ prefix: "host:photo:meta:", limit: 50, ...(cursor ? { cursor } : {}) });
      const entries = await Promise.all((listed.keys || []).map(async key => {
        const raw = await kv.get(key.name);
        if (!raw) return null;
        try {
          const meta = JSON.parse(raw);
          if (!meta || meta.storageStatus !== "stored" ||
              !/^[0-9a-f-]{36}$/i.test(String(meta.id || "")) ||
              !/^09\d{9}$/.test(String(meta.hostPhone || ""))) return null;
          const reviewStatus = meta.reviewStatus || "pending";
          if (status !== "all" && reviewStatus !== status) return null;
          const profileRaw = await kv.get("user:profile:" + meta.hostPhone);
          let hostName = "";
          if (profileRaw) {
            try {
              const profile = JSON.parse(profileRaw);
              hostName = [profile.firstName, profile.lastName].filter(Boolean).join(" ");
            } catch {}
          }
          let hostAddress = null;
          const addressRaw = await kv.get("host:address:" + meta.hostPhone);
          if (addressRaw) {
            try {
              const address = JSON.parse(addressRaw);
              hostAddress = {
                country: String(address.country || ""),
                fullAddress: String(address.fullAddress || ""),
                postalCode: String(address.postalCode || "")
              };
            } catch {}
          }
          return {
            id: meta.id,
            hostPhone: meta.hostPhone,
            hostPhoneMasked: maskPhone(meta.hostPhone),
            hostName,
            hostAddress,
            name: meta.name,
            mimeType: meta.mimeType,
            size: Number(meta.size) || 0,
            area: HOST_PHOTO_AREAS.has(meta.area) ? meta.area : "other",
            uploadedAt: Number(meta.uploadedAt) || null,
            reviewStatus,
            reviewedAt: Number(meta.reviewedAt) || null,
            reviewNote: String(meta.reviewNote || ""),
            previousReviewStatus: String(meta.previousReviewStatus || ""),
            removalRequestedAt: Number(meta.removalRequestedAt) || null,
            adminNotified: !!meta.adminNotified
          };
        } catch { return null; }
      }));
      entries.sort((a, b) => Number(b?.uploadedAt || 0) - Number(a?.uploadedAt || 0));
      return json({
        ok: true,
        photos: entries.filter(Boolean),
        nextCursor: listed.list_complete ? null : (listed.cursor || null)
      });
    } catch (error) {
      console.error("Admin photo queue read failed", { errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "دریافت صف بررسی عکس‌ها انجام نشد." }, 503);
    }
  }

  if (request.method === "POST") {
    const body = await readJson(request);
    const id = String(body?.id || "");
    const hostPhone = normaliseIranianPhone(body?.hostPhone);
    const decision = String(body?.decision || "");
    const note = String(body?.note || "").trim().slice(0, 500);
    if (!/^[0-9a-f-]{36}$/i.test(id) || !hostPhone ||
        !["approved", "rejected", "approve_removal", "deny_removal"].includes(decision)) {
      return json({ ok: false, message: "اطلاعات بررسی عکس معتبر نیست." }, 400);
    }

    try {
      const metaKey = "host:photo:meta:" + id;
      const rawMeta = await kv.get(metaKey);
      if (!rawMeta) return json({ ok: false, message: "عکس موردنظر پیدا نشد." }, 404);
      const meta = JSON.parse(rawMeta);
      if (meta.hostPhone !== hostPhone || meta.storageStatus !== "stored") {
        return json({ ok: false, message: "عکس موردنظر پیدا نشد." }, 404);
      }

      let nextStatus=decision;
      let previousReviewStatus=meta.previousReviewStatus;
      let message="";
      if(decision==="approve_removal"){
        if(meta.reviewStatus!=="removal_requested")return json({ok:false,message:"این عکس درخواست حذف در انتظار تأیید ندارد."},409);
        nextStatus="archived";
        message="عکس از مجموعه فعال خارج شد؛ نسخه اصلی و سوابق آن همچنان محفوظ است.";
      }else if(decision==="deny_removal"){
        if(meta.reviewStatus!=="removal_requested")return json({ok:false,message:"این عکس درخواست حذف در انتظار تأیید ندارد."},409);
        nextStatus=["approved","pending","rejected"].includes(meta.previousReviewStatus)?meta.previousReviewStatus:"pending";
        message="درخواست حذف پذیرفته نشد؛ عکس در پرونده میزبان باقی ماند.";
      }else{
        if(meta.reviewStatus!=="pending")return json({ok:false,message:"فقط عکس‌های در انتظار بررسی را می‌توان تأیید یا رد کرد."},409);
        message=decision==="approved"?"عکس تأیید شد.":"عکس رد شد؛ نسخهٔ آن همچنان محفوظ است.";
      }

      const reviewedAt=Date.now();
      const nextMeta={
        ...meta,
        reviewStatus:nextStatus,
        reviewedAt,
        reviewedBy:adminSession.phone,
        reviewNote:note || (decision==="approve_removal"?"درخواست حذف با تأیید مدیر انجام شد.":meta.reviewNote||""),
        ...(decision==="approve_removal"?{archivedAt:reviewedAt,archivedBy:adminSession.phone}:{}),
        ...(decision==="deny_removal"?{removalDeniedAt:reviewedAt}:{}),
        ...(decision==="approve_removal"||decision==="deny_removal"?{previousReviewStatus:""}:{})
      };
      await kv.put(metaKey,JSON.stringify(nextMeta));

      const hostListKey="host:photos:list:"+hostPhone;
      const rawList=await kv.get(hostListKey);
      if(rawList){
        let photos=[];
        try{photos=JSON.parse(rawList)||[];}catch{}
        const index=Array.isArray(photos)?photos.findIndex(photo=>photo?.id===id):-1;
        if(index>=0){
          photos[index]={
            ...photos[index],
            reviewStatus:nextStatus,
            reviewedAt,
            reviewNote:nextMeta.reviewNote,
            previousReviewStatus:nextMeta.previousReviewStatus||"",
            ...(decision==="approve_removal"?{archivedAt:reviewedAt}:{}),
            ...(decision==="deny_removal"?{removalDeniedAt:reviewedAt}:{})
          };
          await kv.put(hostListKey,JSON.stringify(photos));
        }
      }

      await kv.put("host:photo:review:"+id+":"+reviewedAt,JSON.stringify({
        photoId:id,hostPhone,decision,note,reviewedAt,reviewedBy:adminSession.phone,
        resultingStatus:nextStatus
      }));

      return json({
        ok:true,
        message,
        photo:{id,reviewStatus:nextStatus,reviewedAt,reviewNote:nextMeta.reviewNote}
      });
    } catch (error) {
      console.error("Admin photo review update failed", { errorName: String(error?.name || "Error") });
      return json({ ok: false, message: "ثبت نتیجه بررسی انجام نشد." }, 503);
    }
  }
  return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
}



async function handleAdminHostAddresses(request, env) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!env.KV_BINDING) return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  const kv = env.KV_BINDING;
  const cursor = new URL(request.url).searchParams.get("cursor") || undefined;
  try {
    const listed = await kv.list({
      prefix: "host:address:",
      limit: 50,
      ...(cursor ? { cursor } : {})
    });
    const addresses = await Promise.all((listed.keys || []).map(async key => {
      const hostPhone = normaliseIranianPhone(key.name.slice("host:address:".length));
      if (!hostPhone) return null;
      const raw = await kv.get(key.name);
      if (!raw) return null;
      try {
        const address = JSON.parse(raw);
        if (!address || !String(address.fullAddress || "").trim()) return null;
        let hostName = "";
        const profileRaw = await kv.get("user:profile:" + hostPhone);
        if (profileRaw) {
          try {
            const profile = JSON.parse(profileRaw);
            hostName = [profile.firstName, profile.lastName].filter(Boolean).join(" ");
          } catch {}
        }
        return {
          hostPhoneMasked: maskPhone(hostPhone),
          hostName,
          country: String(address.country || ""),
          fullAddress: String(address.fullAddress || ""),
          postalCode: String(address.postalCode || ""),
          latitude: address.latitude === null || address.latitude === undefined ? null : Number(address.latitude),
          longitude: address.longitude === null || address.longitude === undefined ? null : Number(address.longitude),
          updatedAt: Number(address.updatedAt) || null
        };
      } catch {
        return null;
      }
    }));
    return json({
      ok: true,
      addresses: addresses.filter(Boolean),
      nextCursor: listed.list_complete ? null : (listed.cursor || null)
    });
  } catch (error) {
    console.error("Admin host address list failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "دریافت نشانی اقامتگاه‌ها انجام نشد." }, 503);
  }
}

async function handleAdminPhotoMigration(request, env) {
  if (request.method !== "POST") {
    return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  }
  if (!env.KV_BINDING) {
    return json({ ok: false, message: "فضای ذخیره‌سازی در دسترس نیست." }, 503);
  }
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  const kv = env.KV_BINDING;
  const url = new URL(request.url);
  const cursor = url.searchParams.get("cursor") || undefined;
  const prefix = "host:photos:list:";

  try {
    const listed = await kv.list({
      prefix,
      limit: 25,
      ...(cursor ? { cursor } : {})
    });
    let migrated = 0;
    for (const key of listed.keys || []) {
      const hostPhone = normaliseIranianPhone(key.name.slice(prefix.length));
      if (!hostPhone) continue;
      const rawList = await kv.get(key.name);
      if (!rawList) continue;
      let photos = [];
      try { photos = JSON.parse(rawList) || []; } catch { continue; }
      if (!Array.isArray(photos)) continue;

      for (const photo of photos) {
        const id = String(photo?.id || "");
        if (!/^[0-9a-f-]{36}$/i.test(id)) continue;
        const metaKey = "host:photo:meta:" + id;
        if (await kv.get(metaKey)) continue;
        const imageRaw = await kv.get("host:photo:" + hostPhone + ":" + id);
        if (!imageRaw) continue;
        let record;
        try { record = JSON.parse(imageRaw); } catch { continue; }
        if (!record || typeof record.dataUrl !== "string" ||
            !["image/jpeg", "image/png", "image/webp"].includes(record.mimeType)) continue;

        const meta = {
          id,
          hostPhone,
          name: String(photo.name || record.name || "photo").slice(0, 120),
          mimeType: record.mimeType,
          size: Number(photo.size || record.size) || 0,
          area: HOST_PHOTO_AREAS.has(photo.area || record.area) ? (photo.area || record.area) : "other",
          uploadedAt: Number(photo.uploadedAt || record.uploadedAt) || Date.now(),
          reviewStatus: ["pending", "approved", "rejected", "removal_requested", "archived"].includes(photo.reviewStatus)
            ? photo.reviewStatus : "pending",
          reviewedAt: Number(photo.reviewedAt) || null,
          reviewNote: String(photo.reviewNote || "").slice(0, 500),
          previousReviewStatus: String(photo.previousReviewStatus || ""),
          removalRequestedAt: Number(photo.removalRequestedAt) || null,
          adminNotified: false,
          storageStatus: "stored"
        };
        await kv.put(metaKey, JSON.stringify(meta));
        migrated++;
      }
    }
    return json({
      ok: true,
      migrated,
      nextCursor: listed.list_complete ? null : (listed.cursor || null)
    });
  } catch (error) {
    console.error("Legacy photo metadata migration failed", {
      errorName: String(error?.name || "Error")
    });
    return json({ ok: false, message: "آماده‌سازی عکس‌های قبلی انجام نشد." }, 503);
  }
}

async function handleAdminHostPhotoFile(request, env, photoId) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  const access = await getAdminSession(request, env);
  if (access.response) return access.response;
  const hostPhone = normaliseIranianPhone(new URL(request.url).searchParams.get("phone"));
  if (!hostPhone || !/^[0-9a-f-]{36}$/i.test(photoId) || !env.KV_BINDING) {
    return json({ ok: false, message: "عکس پیدا نشد." }, 404);
  }
  try {
    const metaRaw = await env.KV_BINDING.get("host:photo:meta:" + photoId);
    if (metaRaw) {
      const meta = JSON.parse(metaRaw);
      if (meta?.hostPhone === hostPhone && meta?.storageKey) {
        const response = await privateStoredFileResponse(env, meta);
        if (response) return response;
      }
    }
    const raw = await env.KV_BINDING.get("host:photo:" + hostPhone + ":" + photoId);
    if (!raw) return json({ ok: false, message: "عکس پیدا نشد." }, 404);
    const response = await privateStoredFileResponse(env, JSON.parse(raw));
    return response || json({ ok: false, message: "فایل عکس معتبر نیست." }, 404);
  } catch (error) {
    console.error("Admin photo read failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "نمایش عکس انجام نشد." }, 503);
  }
}

async function handleHostPhotoFile(request, env, photoId) {
  if (request.method !== "GET") return json({ ok: false, message: "روش درخواست معتبر نیست." }, 405);
  if (!/^[0-9a-f-]{36}$/i.test(photoId) || !env.KV_BINDING) return json({ ok: false, message: "عکس پیدا نشد." }, 404);
  const session = await getSession(request, env);
  if (!session || session.role !== "host") return json({ ok: false, message: "برای مشاهده عکس باید با حساب میزبان وارد شوید." }, 401);
  try {
    const metaRaw = await env.KV_BINDING.get("host:photo:meta:" + photoId);
    if (metaRaw) {
      const meta = JSON.parse(metaRaw);
      if (meta?.hostPhone === session.phone && meta?.storageKey) {
        const response = await privateStoredFileResponse(env, meta);
        if (response) return response;
      }
    }
    const raw = await env.KV_BINDING.get("host:photo:" + session.phone + ":" + photoId);
    if (!raw) return json({ ok: false, message: "عکس پیدا نشد." }, 404);
    const response = await privateStoredFileResponse(env, JSON.parse(raw));
    return response || json({ ok: false, message: "فایل عکس معتبر نیست." }, 404);
  } catch (error) {
    console.error("Host photo read failed", { errorName: String(error?.name || "Error") });
    return json({ ok: false, message: "نمایش عکس انجام نشد." }, 503);
  }
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  if (!sameOrigin(request)) return json({ ok: false, message: "درخواست از مبدأ نامعتبر پذیرفته نمی‌شود." }, 403);

  if (url.pathname === "/api/health" && request.method === "GET") {
    const probeStartedAt = Date.now();
    let probeTimer = null;
    try {
      if (!env.KV_BINDING) throw new Error("KV binding unavailable");
      await Promise.race([
        env.KV_BINDING.get("mosaferan:health:probe"),
        new Promise((_, reject) => {
          probeTimer = setTimeout(() => reject(new Error("KV health probe timed out")), 3000);
        })
      ]);
      return json({
        ok: true,
        service: "mosaferan-api",
        status: "healthy",
        dependencies: { kv: "ok" },
        kvLatencyMs: Date.now() - probeStartedAt,
        timestamp: Date.now()
      }, 200, { "cache-control": "no-store" });
    } catch (error) {
      console.error("Health KV probe failed", {
        errorName: String(error?.name || "Error")
      });
      return json({
        ok: false,
        service: "mosaferan-api",
        status: "degraded",
        dependencies: { kv: "unavailable" },
        timestamp: Date.now()
      }, 503, { "cache-control": "no-store" });
    } finally {
      if (probeTimer !== null) clearTimeout(probeTimer);
    }
  }
  if (url.pathname === "/api/otp/send") return sendOtp(request, env);
  if (url.pathname === "/api/contact") return sendSupportEmail(request, env);
  if (url.pathname === "/api/otp/verify") return verifyOtp(request, env);
  if (url.pathname === "/api/profile/complete") return completeProfile(request, env);
  if (url.pathname === "/api/profile/avatar") return updateProfileAvatar(request, env);
  if (url.pathname === "/api/admin/host-documents") return handleAdminHostDocuments(request, env);
  if (url.pathname === "/api/host/documents") return handleHostDocumentUpload(request, env);
  if (url.pathname === "/api/host/documents/chunk") return handleHostDocumentChunk(request, env);
  const hostDocumentMatch = /^\/api\/host\/documents\/(property|tourism)\/file$/i.exec(url.pathname);
  if (hostDocumentMatch) return handleHostDocumentFile(request, env, hostDocumentMatch[1].toLowerCase());
  if (url.pathname === "/api/host/onboarding") return handleHostOnboarding(request, env);
  if (url.pathname === "/api/host/address") return handleHostAddress(request, env);
  if (url.pathname === "/api/host/photos/upload-url") return handleHostPhotoUploadUrl(request, env);
  if (url.pathname === "/api/host/photos/complete") return handleHostPhotoUploadComplete(request, env);
  if (url.pathname === "/api/host/photos") return handleHostPhotos(request, env);
  if (url.pathname === "/api/admin/host-addresses") return handleAdminHostAddresses(request, env);
  if (url.pathname === "/api/admin/host-photos/migrate") return handleAdminPhotoMigration(request, env);
  if (url.pathname === "/api/admin/host-photos") return handleAdminHostPhotos(request, env);
  const adminDocumentFileMatch = /^\/api\/admin\/host-documents\/(property|tourism)\/file$/i.exec(url.pathname);
  if (adminDocumentFileMatch) return handleAdminHostDocumentFile(request, env, adminDocumentFileMatch[1].toLowerCase());
  const adminPhotoFileMatch = /^\/api\/admin\/host-photos\/([0-9a-f-]{36})\/file$/i.exec(url.pathname);
  if (adminPhotoFileMatch) return handleAdminHostPhotoFile(request, env, adminPhotoFileMatch[1]);
  const hostPhotoMatch = /^\/api\/host\/photos\/([0-9a-f-]{36})$/i.exec(url.pathname);
  if (hostPhotoMatch) return handleHostPhotoFile(request, env, hostPhotoMatch[1]);

  if (url.pathname === "/api/auth/me" && request.method === "GET") {
    const resolvedSession = await resolveSession(request, env);
    if (!resolvedSession) return json({ ok: true, authenticated: false });
    const sessionToken = resolvedSession.token;
    const session = resolvedSession.session;

    // The host onboarding page needs only the authenticated state and role.
    // Return this minimal response before reading optional profile/avatar data.
    // This avoids making the onboarding gate wait for large avatar payloads or
    // extra KV operations on slower mobile connections.
    if (url.searchParams.get("minimal") === "1") {
      return json({
        ok: true,
        authenticated: true,
        phone: maskPhone(session.phone),
        role: session.role
      });
    }

    // Renew the session and read profile/avatar in parallel. None of these
    // independent KV operations needs to wait for another one to finish.
    const [renewalResult, profileResult, avatarResult] = await Promise.allSettled([
      env.KV_BINDING.put("session:" + sessionToken, JSON.stringify(session), {
        expirationTtl: SESSION_TTL_SECONDS
      }),
      env.KV_BINDING.get("user:profile:" + session.phone),
      env.KV_BINDING.get("user:avatar:" + session.phone)
    ]);
    if (renewalResult.status === "rejected") {
      console.error("Session renewal failed", {
        errorName: String(renewalResult.reason?.name || "Error")
      });
    }

    let profile = null;
    if (profileResult.status === "fulfilled" && profileResult.value) {
      try { profile = JSON.parse(profileResult.value); } catch { profile = null; }
    }
    const profileComplete = !!(profile?.firstName && profile?.lastName);
    let avatar = null;
    if (avatarResult.status === "fulfilled" && avatarResult.value) {
      try { avatar = JSON.parse(avatarResult.value); } catch { avatar = null; }
      if (avatar?.kind === "photo" &&
          (typeof avatar.dataUrl !== "string" || !/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(avatar.dataUrl))) {
        avatar = null;
      }
    }
    const response = json({
      ok: true,
      authenticated: true,
      phone: maskPhone(session.phone),
      role: session.role,
      name: profileComplete ? profile.firstName + " " + profile.lastName : (session.name || ""),
      firstName: profile?.firstName || "",
      lastName: profile?.lastName || "",
      avatar,
      profileComplete
    }, 200, { "set-cookie": createSessionCookie(sessionToken, request) });
    return expireLegacySessionCookies(response, request);
  }

  if (url.pathname === "/api/auth/logout" && request.method === "POST") {
    const tokens = [...new Set([
      ...readCookieValues(request, SESSION_COOKIE_NAME),
      ...readCookieValues(request, LEGACY_SESSION_COOKIE_NAME)
    ])];
    if (env.KV_BINDING) {
      await Promise.all(tokens.map(token => env.KV_BINDING.delete("session:" + token)));
    }
    const response = json({ ok: true }, 200, {
      "set-cookie": SESSION_COOKIE_NAME + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    });
    const domain = sessionCookieDomainFor(request);
    if (domain) {
      response.headers.append("Set-Cookie",
        SESSION_COOKIE_NAME + "=; Domain=" + domain +
          "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    }
    response.headers.append("Set-Cookie",
      LEGACY_SESSION_COOKIE_NAME + "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    if (domain) {
      response.headers.append("Set-Cookie",
        LEGACY_SESSION_COOKIE_NAME + "=; Domain=" + domain +
          "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    }
    return response;
  }

  return json({ ok: false, message: "مسیر API پیدا نشد." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/host-upload/documents/chunk") return handleHostDocumentChunk(request, env);
    if (url.pathname === "/host-upload/photos/chunk") return handleHostPhotoChunk(request, env);
    if (url.pathname === "/host-upload/photos") return handleHostPhotos(request, env);
    if (url.pathname.startsWith("/api/")) return handleApi(request, env);
    return env.ASSETS.fetch(request);
  }
};
