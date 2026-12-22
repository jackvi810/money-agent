// Money Agent: Worker phục vụ API (/api/*); trang web tĩnh nằm trong thư mục public/.
// Khóa bằng mã PIN: PIN và khóa ký phiên nằm trong bí mật của Cloudflare (APP_PIN, SESSION_SECRET), không nằm trong mã.

const SESSION_DAYS = 7;
const enc = new TextEncoder();

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function hmac(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}

// So sánh chuỗi không để lộ thông tin qua thời gian xử lý.
async function safeEqual(a, b) {
  const [x, y] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(a)), crypto.subtle.digest("SHA-256", enc.encode(b))]);
  return crypto.subtle.timingSafeEqual(x, y);
}

async function makeSession(env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400;
  return `${exp}.${await hmac(env.SESSION_SECRET, `session:${exp}`)}`;
}

async function isLoggedIn(request, env) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|; )session=(\d+)\.([0-9a-f]{64})/);
  if (!m || Number(m[1]) < Date.now() / 1000) return false;
  return safeEqual(m[2], await hmac(env.SESSION_SECRET, `session:${m[1]}`));
}

const cookie = (value, maxAge) => `session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (!path.startsWith("/api/")) return env.ASSETS.fetch(request);

    if (path === "/api/health") return Response.json({ ok: true, app: "money-agent" });

    // Chặn ghi từ trang web khác.
    if (request.method !== "GET" && request.headers.get("origin") && request.headers.get("origin") !== url.origin) {
      return Response.json({ ok: false, error: "Nguồn không hợp lệ" }, { status: 403 });
    }

    if (path === "/api/login" && request.method === "POST") {
      if (!env.APP_PIN || !env.SESSION_SECRET) return Response.json({ ok: false, error: "App chưa cài mã PIN" }, { status: 503 });
      const { pin } = await request.json().catch(() => ({}));
      if (typeof pin !== "string" || pin.length > 64 || !(await safeEqual(pin, env.APP_PIN))) {
        return Response.json({ ok: false, error: "Mã PIN không đúng" }, { status: 401 });
      }
      return Response.json({ ok: true }, { headers: { "set-cookie": cookie(await makeSession(env), SESSION_DAYS * 86400) } });
    }

    if (path === "/api/logout" && request.method === "POST") {
      return Response.json({ ok: true }, { headers: { "set-cookie": cookie("", 0) } });
    }

    if (path === "/api/session") return Response.json({ ok: true, authenticated: await isLoggedIn(request, env) });

    // Từ đây trở xuống: mọi API đều cần đăng nhập.
    if (!(await isLoggedIn(request, env))) return Response.json({ ok: false, error: "Chưa đăng nhập" }, { status: 401 });

    if (path === "/api/me") return Response.json({ ok: true, message: "Đã vào được khu vực riêng tư" });

    return Response.json({ ok: false, error: "Không tìm thấy" }, { status: 404 });
  },
};
