// ZEEK'S KEY SERVER - whitelist keys for the Lua script. No packages needed (Node 18+).
//   run:  ADMIN_PASSWORD=yourpassword node zeeks_relay.js
//
// ENV VARS (set them in Render -> your service -> Environment):
//   ADMIN_PASSWORD             required. You type this in the script's WHITELIST tab.
//   UPSTASH_REDIS_REST_URL     recommended. Keeps your keys forever (free at upstash.com).
//   UPSTASH_REDIS_REST_TOKEN   recommended. Without these the keys are saved in a local file,
//                              and Render's free plan WIPES local files when the server restarts.
//
// A key is locked to the first Roblox account (user id) that uses it. Another account can't use it
// until you press RESET (or delete the key) in the WHITELIST tab.
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");

const PORT = process.env.PORT || 8787;
const ADMIN = process.env.ADMIN_PASSWORD || "";
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const USE_REDIS = !!(REDIS_URL && REDIS_TOKEN);
const FILE = "zeeks_keys.json";
const REDIS_KEY = "zeeks_keys";

let keys = {}; // KEY -> {created, userId, name, boundAt}

async function redis(cmd) {
  const r = await fetch(REDIS_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + REDIS_TOKEN },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

async function load() {
  if (USE_REDIS) {
    const v = await redis(["GET", REDIS_KEY]);
    keys = v ? JSON.parse(v) : {};
  } else if (fs.existsSync(FILE)) {
    keys = JSON.parse(fs.readFileSync(FILE, "utf8"));
  }
}

async function persist(data) {
  if (USE_REDIS) await redis(["SET", REDIS_KEY, data]);
  else fs.writeFileSync(FILE, data);
}
let chain = Promise.resolve();
function save() {
  const data = JSON.stringify(keys);
  const p = chain.then(() => persist(data));
  chain = p.catch(() => {});
  return p;
}

function safeEqual(a, b) {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function makeKey() {
  const group = () => Array.from({ length: 4 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join("");
  return `ZEEK-${group()}-${group()}-${group()}`;
}

// very small brute-force guard: 12 failures per minute per address
const fails = new Map();
function blocked(ip) {
  const f = fails.get(ip);
  return f && Date.now() < f.reset && f.n >= 12;
}
function fail(ip) {
  let f = fails.get(ip);
  if (!f || Date.now() >= f.reset) f = { n: 0, reset: Date.now() + 60000 };
  f.n++;
  fails.set(ip, f);
}

const server = http.createServer((req, res) => {
  const send = (code, obj) => {
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify(obj));
  };
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();

  if (req.method === "GET") return send(200, { ok: true, service: "zeeks key server" }); // also wakes a sleeping server
  if (req.method !== "POST") return send(405, { error: "method not allowed" });

  let body = "";
  req.on("data", (c) => {
    body += c;
    if (body.length > 20000) req.destroy();
  });
  req.on("end", async () => {
    let m;
    try { m = JSON.parse(body); } catch { return send(400, { error: "bad request" }); }
    if (blocked(ip)) return send(429, { error: "too many tries - wait a minute" });

    try {
      if (req.url === "/verify") {
        const key = typeof m.key === "string" ? m.key.trim().toUpperCase() : "";
        const uid = Number(m.userId);
        if (!key || key.length > 40 || !Number.isInteger(uid) || uid <= 0) return send(400, { error: "bad request" });
        const rec = keys[key];
        if (!rec) { fail(ip); return send(403, { error: "invalid key" }); }
        if (rec.userId == null) {
          rec.userId = uid;
          rec.name = String(m.name || "").slice(0, 40);
          rec.boundAt = Date.now();
          try { await save(); } catch (e) { rec.userId = null; rec.name = null; rec.boundAt = null; return send(500, { error: "server could not save - try again" }); }
          return send(200, { ok: true });
        }
        if (rec.userId === uid) return send(200, { ok: true });
        fail(ip);
        return send(403, { error: "this key is locked to another account" });
      }

      if (req.url === "/admin") {
        if (!ADMIN) return send(503, { error: "ADMIN_PASSWORD is not set on the server" });
        if (typeof m.pass !== "string" || !safeEqual(m.pass, ADMIN)) { fail(ip); return send(403, { error: "wrong admin password" }); }

        if (m.action === "ping") return send(200, { ok: true });
        if (m.action === "list") {
          const list = Object.entries(keys)
            .map(([key, r]) => ({ key, userId: r.userId ?? null, name: r.name ?? null, created: r.created }))
            .sort((a, b) => b.created - a.created);
          return send(200, { keys: list });
        }
        if (m.action === "create") {
          let key;
          do { key = makeKey(); } while (keys[key]);
          keys[key] = { created: Date.now(), userId: null };
          try { await save(); } catch (e) { delete keys[key]; return send(500, { error: "could not save the key: " + e.message }); }
          return send(200, { key });
        }
        const key = typeof m.key === "string" ? m.key.trim().toUpperCase() : "";
        if (m.action === "delete" && keys[key]) {
          const old = keys[key];
          delete keys[key];
          try { await save(); } catch (e) { keys[key] = old; return send(500, { error: "could not save" }); }
          return send(200, { ok: true });
        }
        if (m.action === "unbind" && keys[key]) {
          const old = { ...keys[key] };
          keys[key].userId = null; keys[key].name = null; keys[key].boundAt = null;
          try { await save(); } catch (e) { keys[key] = old; return send(500, { error: "could not save" }); }
          return send(200, { ok: true });
        }
        return send(400, { error: "unknown action or key" });
      }
      send(404, { error: "not found" });
    } catch (e) {
      console.error(e);
      send(500, { error: "server error" });
    }
  });
});

load()
  .then(() => {
    if (!USE_REDIS) console.warn("WARNING: no Upstash Redis set - keys are kept in a local file and can be lost on restart.");
    if (!ADMIN) console.warn("WARNING: ADMIN_PASSWORD is not set - the WHITELIST tab will not work.");
    server.listen(PORT, () => console.log("zeeks key server listening on port " + PORT));
  })
  .catch((e) => {
    console.error("could not load keys, refusing to start (so nothing gets overwritten):", e.message);
    process.exit(1);
  });
