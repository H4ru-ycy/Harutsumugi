// はるつむぎ 公式サイト：ページの表示と、編集内容の保存を受け持つ Worker
// 文章データ（イベント・頒布物・お知らせなど）は D1「harutsumugi-db」の versions に、1回の更新＝1行で保存する。
// 一番新しい行が公開中の内容。画像とログイン試行の記録は Durable Object に置く
// 編集用パスワードは Cloudflare の「変数とシークレット」に ADMIN_PASSWORD として登録する（ここには書かない）
import { DurableObject } from "cloudflare:workers";

const COOKIE = "hrtm_edit";
const LOGIN_DAYS = 30;          // 一度ログインした端末で入力を省ける日数
const KEEP = 30;                // 残しておく公開履歴の数
const MAX_IMAGE = 1_900_000;    // 画像1枚の上限（バイト）
const MAX_DATA = 1_500_000;     // 文章データの上限（バイト）
const TRY_LIMIT = 8, TRY_WINDOW = 15 * 60_000;
const HIDDEN = new Set(["/worker.js", "/wrangler.jsonc"]);

/* ---------- 保存場所（文章：D1） ---------- */
const store = {
  async insert(db, base, json, label) {
    // base が最新の版と違うときは保存しない（別の端末の更新を消さないため）
    const row = await db.prepare(`INSERT INTO versions(ts,label,json) SELECT ?,?,?
      WHERE (SELECT COALESCE(MAX(id),0) FROM versions)=? RETURNING id AS version, json`).bind(Date.now(), label, json, base).first();
    return row && read(row);
  },
  async current(db) {
    const row = await db.prepare("SELECT id AS version, json FROM versions ORDER BY id DESC LIMIT 1").first();
    return row && read(row);
  },
  async history(db) {
    return (await db.prepare("SELECT id AS version, ts, label FROM versions ORDER BY id DESC LIMIT ?").bind(KEEP).all()).results;
  },
  async restore(db, base, id) {
    const row = await db.prepare("SELECT json FROM versions WHERE id=?").bind(id).first();
    return row && this.insert(db, base, row.json, "以前の内容に戻しました");
  },
  async tidy(db, site) {
    await db.prepare("DELETE FROM versions WHERE id NOT IN (SELECT id FROM versions ORDER BY id DESC LIMIT ?)").bind(KEEP).run();
    const { results } = await db.prepare("SELECT json FROM versions").all();
    await site.sweepImages([...new Set(results.flatMap(v => [...v.json.matchAll(/\/img\/([0-9a-f]{32})/g)].map(m => m[1])))]);
  },
};
const read = row => ({ version: row.version, data: clean(JSON.parse(row.json)) });

// 公開中の内容。D1 が空なら、最初の1回だけ index.html の内容（または前の保存場所の内容）を移す
async function current(request, env, site) {
  const cur = await store.current(env.DB);
  if (cur) return cur;
  const html = await (await env.ASSETS.fetch(new URL("/", request.url))).text();
  const first = JSON.stringify(clean(await site.firstData(html)));
  return await store.insert(env.DB, 0, first, "はじめの内容") ?? store.current(env.DB);
}

/* ---------- 保存場所（画像・ログイン試行：Durable Object） ---------- */
export class SiteStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, label TEXT, json TEXT);
      CREATE TABLE IF NOT EXISTS images(id TEXT PRIMARY KEY, type TEXT, body BLOB, ts INTEGER);
      CREATE TABLE IF NOT EXISTS tries(ip TEXT, ts INTEGER);`);
  }
  async firstData(html) {
    const old = this.sql.exec("SELECT json FROM versions ORDER BY id DESC LIMIT 1").toArray()[0];
    if (old) return JSON.parse(old.json);
    const d = JSON.parse(html.match(/id="site-data"[^>]*>([\s\S]*?)<\/script>/)[1]);
    const move = async v => {
      if (!v?.startsWith("data:")) return v;
      const b = Uint8Array.from(atob(v.slice(v.indexOf(",") + 1)), c => c.charCodeAt(0));
      const key = await imageKey(b);
      this.putImage(key, imageType(b), b);
      return "/img/" + key;
    };
    d.profile.avatar = await move(d.profile.avatar);
    for (const w of [...d.works, ...(d.originals ?? [])]) w.cover = await move(w.cover);
    return d;
  }
  // 使われなくなって1日以上たった画像を消す
  sweepImages(used) {
    used = new Set(used);
    const old = this.sql.exec("SELECT id FROM images WHERE ts < ?", Date.now() - 86_400_000).toArray();
    for (const { id } of old) if (!used.has(id)) this.sql.exec("DELETE FROM images WHERE id=?", id);
  }
  putImage(id, type, body) {
    this.sql.exec("INSERT INTO images VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET ts=excluded.ts", id, type, body, Date.now());
  }
  getImage(id) {
    return this.sql.exec("SELECT type, body FROM images WHERE id=?", id).toArray()[0] ?? null;
  }
  // 試行を先に数えてから照合する（同時に大量に送られても上限を超えないように）
  tryLogin(ip) {
    this.sql.exec("DELETE FROM tries WHERE ts < ?", Date.now() - TRY_WINDOW);
    if (this.sql.exec("SELECT COUNT(*) AS n FROM tries WHERE ip=?", ip).one().n >= TRY_LIMIT) return false;
    this.sql.exec("INSERT INTO tries VALUES(?,?)", ip, Date.now());
    return true;
  }
  clearTries(ip) { this.sql.exec("DELETE FROM tries WHERE ip=?", ip); }
}

/* ---------- 小道具 ---------- */
const enc = new TextEncoder();
const json = (data, status = 200, headers = {}) =>
  Response.json(data, { status, headers: { "Cache-Control": "no-store", ...headers } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const unhex = s => new Uint8Array((s.match(/../g) ?? []).map(h => parseInt(h, 16)));
const hmacKey = pw => crypto.subtle.importKey("raw", enc.encode(pw), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);

async function samePassword(a, b) {
  const [x, y] = await Promise.all([a, b].map(s => crypto.subtle.digest("SHA-256", enc.encode(s))));
  return crypto.subtle.timingSafeEqual(x, y);
}
async function makeToken(pw) {
  const exp = String(Date.now() + LOGIN_DAYS * 86_400_000);
  return exp + "." + hex(await crypto.subtle.sign("HMAC", await hmacKey(pw), enc.encode("edit:" + exp)));
}
async function loggedIn(request, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const m = (request.headers.get("Cookie") ?? "").match(/(?:^|;\s*)hrtm_edit=(\d+)\.([0-9a-f]{64})(?:;|$)/);
  if (!m || Number(m[1]) < Date.now()) return false;
  return crypto.subtle.verify("HMAC", await hmacKey(env.ADMIN_PASSWORD), unhex(m[2]), enc.encode("edit:" + m[1]));
}

/* 決まった項目だけを、文字列として保存する */
const str = (v, max = 5000) => String(v ?? "").slice(0, max);
const image = v => { v = str(v, 2000); return /^(\/img\/[0-9a-f]{32}|https?:\/\/.+)$/.test(v) ? v : ""; };
const id = v => { v = str(v, 40); return /^[\w-]+$/.test(v) ? v : crypto.randomUUID().slice(0, 8); };
const rows = (v, fn) => (Array.isArray(v) ? v : []).slice(0, 500).map(x => ({ id: id(x?.id), ...fn(x ?? {}) }));
function clean(d) {
  const out = {
    contactEmail: str(d.contactEmail, 300), newsletter: str(d.newsletter, 500),
    profile: { name: str(d.profile?.name, 100), handle: str(d.profile?.handle, 50), bio: str(d.profile?.bio), avatar: image(d.profile?.avatar) },
    events: rows(d.events, e => ({ date: str(e.date, 10), name: str(e.name, 300), place: str(e.place, 300), space: str(e.space, 100), note: str(e.note), url: str(e.url, 1000), x: str(e.x, 1000) })),
    works: rows(d.works, w => ({ title: str(w.title, 300), summary: str(w.summary, 20000), cover: image(w.cover) })),
    originals: rows(d.originals, w => ({ title: str(w.title, 300), summary: str(w.summary, 20000), cover: image(w.cover), pages: Number.isSafeInteger(w.pages) && w.pages > 0 ? w.pages : "" })),
    news: rows(d.news, n => ({ date: str(n.date, 10), body: str(n.body, 20000) })),
  };
  if (d.texts) out.texts = { lead: str(d.texts.lead), originalTitle: str(d.texts.originalTitle, 300), originalBody: str(d.texts.originalBody, 20000) };
  return out;
}
const imageKey = async b => hex(await crypto.subtle.digest("SHA-256", b)).slice(0, 32);
function imageType(b) {
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "image/png";
  return null;
}

/* ---------- ページ：保存済みの内容を埋め込んで返す ---------- */
async function page(request, env, site) {
  const url = new URL(request.url);
  const admin = url.pathname === "/admin";
  const res = await env.ASSETS.fetch(new URL("/", url));
  const headers = new Headers(res.headers);
  headers.delete("ETag");
  headers.set("Cache-Control", "no-cache");
  if (admin) headers.set("X-Robots-Tag", "noindex");
  const out = new Response(res.body, { status: res.status, headers });
  let cur = null;
  try { cur = await current(request, env, site); } catch (e) { console.error("保存データを読めませんでした", e); }
  if (!cur) return out;       // 保存先が使えないとき → index.html に入っている内容を表示
  return new HTMLRewriter().on("#site-data", {
    element(el) {
      el.setAttribute("data-version", String(cur.version));
      el.setInnerContent(JSON.stringify(cur.data).replace(/</g, "\\u003c"), { html: true });
    },
  }).transform(out);
}

/* ---------- 編集用の窓口 ---------- */
async function api(request, env, ctx, site, path) {
  const method = request.method;
  if (method === "GET" && path === "/api/me")
    return json({ ok: await loggedIn(request, env), ready: !!env.ADMIN_PASSWORD });

  const origin = request.headers.get("Origin");
  if (method !== "GET" && origin && origin !== new URL(request.url).origin) return json({ error: "origin" }, 403);

  if (method === "POST" && path === "/api/login") {
    if (!env.ADMIN_PASSWORD) return json({ error: "not_ready" }, 503);
    const ip = request.headers.get("CF-Connecting-IP") ?? "local";
    if (!await site.tryLogin(ip)) return json({ error: "too_many" }, 429);
    const { password } = await request.json().catch(() => ({}));
    if (typeof password !== "string" || !await samePassword(password, env.ADMIN_PASSWORD)) return json({ error: "wrong" }, 401);
    await site.clearTries(ip);
    return json({ ok: true }, 200, {
      "Set-Cookie": `${COOKIE}=${await makeToken(env.ADMIN_PASSWORD)}; Path=/; Max-Age=${LOGIN_DAYS * 86400}; HttpOnly; Secure; SameSite=Strict`,
    });
  }
  if (!await loggedIn(request, env)) return json({ error: "login" }, 401);

  if (method === "GET" && path === "/api/data") return json(await current(request, env, site));
  if (method === "GET" && path === "/api/history") return json(await store.history(env.DB));

  if (method === "PUT" && path === "/api/data") {
    const b = await request.json().catch(() => null);
    if (!b?.data || !Number.isInteger(b.version)) return json({ error: "bad" }, 400);
    const text = JSON.stringify(clean(b.data));
    if (enc.encode(text).length > MAX_DATA) return json({ error: "too_big" }, 413);
    const cur = await store.insert(env.DB, b.version, text, str(b.label, 200));
    if (cur) ctx.waitUntil(store.tidy(env.DB, site));
    return cur ? json(cur) : json({ error: "conflict" }, 409);
  }
  if (method === "POST" && path === "/api/restore") {
    const b = await request.json().catch(() => null);
    if (!Number.isInteger(b?.version) || !Number.isInteger(b?.id)) return json({ error: "bad" }, 400);
    const cur = await store.restore(env.DB, b.version, b.id);
    return cur ? json(cur) : json({ error: "conflict" }, 409);
  }
  if (method === "POST" && path === "/api/image") {
    if (Number(request.headers.get("Content-Length")) > MAX_IMAGE) return json({ error: "too_big" }, 413);
    const buf = await request.arrayBuffer();
    if (buf.byteLength > MAX_IMAGE) return json({ error: "too_big" }, 413);
    const type = imageType(new Uint8Array(buf));
    if (!type) return json({ error: "bad" }, 400);
    const key = await imageKey(buf);
    await site.putImage(key, type, buf);
    return json({ url: "/img/" + key });
  }
  if (method === "POST" && path === "/api/logout")
    return json({ ok: true }, 200, { "Set-Cookie": `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict` });
  return json({ error: "not_found" }, 404);
}

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    const site = env.SITE.get(env.SITE.idFromName("harutsumugi"));
    if (pathname.startsWith("/api/")) return api(request, env, ctx, site, pathname);
    const img = pathname.match(/^\/img\/([0-9a-f]{32})$/);
    if (img) {
      const row = await site.getImage(img[1]);
      if (!row) return new Response("Not found", { status: 404 });
      return new Response(row.body, { headers: { "Content-Type": row.type, "Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff" } });
    }
    if (pathname === "/" || pathname === "/index.html" || pathname === "/admin") return page(request, env, site);
    if (HIDDEN.has(pathname) || pathname.startsWith("/.")) return new Response("Not found", { status: 404 });
    return env.ASSETS.fetch(request);
  },
};
