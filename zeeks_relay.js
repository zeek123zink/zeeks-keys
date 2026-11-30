// ZEEK'S KEY SERVER v2 - whitelist keys, bans and kill switch for the Lua script. No packages (Node 18+).
//   run:  ADMIN_PASSWORD=yourpassword node zeeks_relay.js
//
// ENV VARS (Render -> your service -> Environment):
//   ADMIN_PASSWORD             required. You type it in the script's popup / WHITELIST tab.
//   UPSTASH_REDIS_REST_URL     recommended. Keeps everything forever (free at upstash.com).
//   UPSTASH_REDIS_REST_TOKEN   recommended. Without them data lives in a local file that Render's free plan wipes on restart.
//   DISCORD_WEBHOOK            optional. A Discord message when a key is used for the first time / on a new account.
//
// Keys: label, duration (1d / 7d / 30d / forever - the timer starts at first use), how many accounts may use
// it (default 1), pause, add time, reset (frees the accounts), delete. Bans block one Roblox account even
// with a valid key. Kill switch / minimum build lock out old or all copies of the script.
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");

const PORT = process.env.PORT || 8787;
const ADMIN = process.env.ADMIN_PASSWORD || "";
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const USE_REDIS = !!(REDIS_URL && REDIS_TOKEN);
const HOOK = process.env.DISCORD_WEBHOOK || "";
const FILE = "zeeks_keys.json";
const REDIS_KEY = "zeeks_keys";
const DAY = 86400000;

let db = { version: 2, keys: {}, bans: {}, settings: { killed: false, minBuild: 0, message: "", discord: "https://discord.gg/4UJ8SCk9kh" }, stats: { runs: 0, users: {}, days: {} } };

function normalize(raw) {
  // accepts the old format (just a map of keys) and the new one
  let out;
  if (raw && typeof raw === "object" && raw.version === 2) out = raw;
  else out = { version: 2, keys: raw && typeof raw === "object" ? raw : {}, bans: {}, settings: {} };
  out.keys = out.keys || {};
  out.bans = out.bans || {};
  out.settings = Object.assign({ killed: false, minBuild: 0, message: "", discord: "https://discord.gg/4UJ8SCk9kh" }, out.settings || {});
  out.stats = Object.assign({ runs: 0, users: {}, days: {} }, out.stats || {});
  for (const rec of Object.values(out.keys)) {
    if (!Array.isArray(rec.accounts)) {
      rec.accounts = rec.userId != null
        ? [{ userId: rec.userId, name: rec.name || "", boundAt: rec.boundAt || Date.now(), lastSeen: rec.boundAt || Date.now() }]
        : [];
      delete rec.userId; delete rec.name; delete rec.boundAt;
    }
    if (rec.label == null) rec.label = "";
    if (rec.maxAccounts == null) rec.maxAccounts = 1;
    if (rec.durationMs === undefined) rec.durationMs = null;
    if (rec.expiresAt === undefined) rec.expiresAt = null;
    if (rec.activatedAt === undefined) rec.activatedAt = rec.accounts.length ? Date.now() : null;
    if (rec.paused == null) rec.paused = false;
  }
  return out;
}

async function redis(cmd) {
  const r = await fetch(REDIS_URL, { method: "POST", headers: { Authorization: "Bearer " + REDIS_TOKEN }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
async function load() {
  let raw = null;
  if (USE_REDIS) { const v = await redis(["GET", REDIS_KEY]); raw = v ? JSON.parse(v) : null; }
  else if (fs.existsSync(FILE)) raw = JSON.parse(fs.readFileSync(FILE, "utf8"));
  db = normalize(raw);
}
async function persist(data) {
  if (USE_REDIS) await redis(["SET", REDIS_KEY, data]);
  else fs.writeFileSync(FILE, data);
}
let chain = Promise.resolve();
function save() {
  const data = JSON.stringify(db);
  const p = chain.then(() => persist(data));
  chain = p.catch(() => {});
  return p;
}

function hook(text) {
  if (!HOOK) return;
  fetch(HOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ content: text.slice(0, 1800) }) }).catch(() => {});
}
function safeEqual(a, b) {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function makeKey() {
  const g = () => Array.from({ length: 4 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join("");
  return `ZEEK-${g()}-${g()}-${g()}`;
}
// execution counter (only the owner can read it, through the WHITELIST tab)
function recordRun(uid, name, now) {
  const st = db.stats;
  st.runs++;
  const u = st.users[uid] || (st.users[uid] = { first: now, runs: 0 });
  u.last = now; u.runs++; u.name = name;
  const day = new Date(now).toISOString().slice(0, 10);
  st.days[day] = (st.days[day] || 0) + 1;
  const keep = Object.keys(st.days).sort().slice(-60);
  for (const d of Object.keys(st.days)) if (!keep.includes(d)) delete st.days[d];
}
function usageSummary(now) {
  const st = db.stats, users = Object.values(st.users);
  const dayKey = (t) => new Date(t).toISOString().slice(0, 10);
  let runs7d = 0;
  for (let i = 0; i < 7; i++) runs7d += st.days[dayKey(now - i * DAY)] || 0;
  return {
    totalRuns: st.runs, uniqueUsers: users.length, runsToday: st.days[dayKey(now)] || 0, runs7d,
    active24h: users.filter((u) => u.last > now - DAY).length,
    active7d: users.filter((u) => u.last > now - 7 * DAY).length,
  };
}

function statusOf(rec, now) {
  if (rec.paused) return "paused";
  if (rec.expiresAt && rec.expiresAt <= now) return "expired";
  if (!rec.accounts.length) return "unused";
  return "active";
}

// small brute-force guard: 12 failures per minute per address
const fails = new Map();
const blocked = (ip) => { const f = fails.get(ip); return f && Date.now() < f.reset && f.n >= 12; };
function fail(ip) {
  let f = fails.get(ip);
  if (!f || Date.now() >= f.reset) f = { n: 0, reset: Date.now() + 60000 };
  f.n++; fails.set(ip, f);
}

const server = http.createServer((req, res) => {
  const send = (code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (req.method === "GET") return send(200, { ok: true, service: "zeeks key server" }); // also wakes a sleeping server
  if (req.method !== "POST") return send(405, { error: "method not allowed" });

  let body = "";
  req.on("data", (c) => { body += c; if (body.length > 20000) req.destroy(); });
  req.on("end", async () => {
    let m;
    try { m = JSON.parse(body); } catch { return send(400, { error: "bad request" }); }
    if (blocked(ip)) return send(429, { error: "too many tries - wait a minute" });
    const now = Date.now();

    try {
      // ---------------------------------------------------------------- public: link shown on the key popup
      if (req.url === "/info") return send(200, { discord: db.settings.discord || "" });

      // ---------------------------------------------------------------- script users
      if (req.url === "/verify") {
        const key = typeof m.key === "string" ? m.key.trim().toUpperCase() : "";
        const uid = Number(m.userId);
        const build = Number(m.build) || 0;
        if (!key || key.length > 40 || !Number.isInteger(uid) || uid <= 0) return send(400, { error: "bad request" });

        const s = db.settings;
        if (s.killed) return send(403, { error: s.message || "the script is switched off by the owner", code: "killed" });
        if (build < (s.minBuild || 0)) return send(403, { error: s.message || "update required - get the newest script", code: "outdated" });
        if (db.bans[uid]) { fail(ip); return send(403, { error: "this account is banned", code: "banned" }); }

        const rec = db.keys[key];
        if (!rec) { fail(ip); return send(403, { error: "invalid key" }); }
        if (rec.paused) return send(403, { error: "this key is paused", code: "paused" });
        if (rec.expiresAt && rec.expiresAt <= now) return send(403, { error: "this key has expired", code: "expired" });

        let acc = rec.accounts.find((a) => a.userId === uid);
        const snapshot = JSON.stringify(rec);
        const statsBefore = JSON.stringify(db.stats);
        let firstUse = false, newAccount = false;
        if (!acc) {
          if (rec.accounts.length >= rec.maxAccounts) {
            fail(ip);
            return send(403, { error: rec.maxAccounts === 1 ? "this key is locked to another account" : "this key is already used on the maximum number of accounts" });
          }
          acc = { userId: uid, name: String(m.name || "").slice(0, 40), boundAt: now, lastSeen: now };
          rec.accounts.push(acc);
          newAccount = true;
        }
        if (!rec.activatedAt) {
          rec.activatedAt = now;
          if (rec.durationMs) rec.expiresAt = now + rec.durationMs;
          firstUse = true;
        }
        acc.lastSeen = now;
        if (m.start === true) recordRun(uid, acc.name, now);   // a real start of the script (not the 10-minute re-check)
        try { await save(); }
        catch (e) { db.keys[key] = JSON.parse(snapshot); db.stats = JSON.parse(statsBefore); return send(500, { error: "server could not save - try again" }); }

        if (firstUse || newAccount) hook(`key ${key}${rec.label ? " (" + rec.label + ")" : ""} ${firstUse ? "used for the first time" : "used on a new account"} by ${acc.name} (${uid})`);
        return send(200, { ok: true, label: rec.label, expiresAt: rec.expiresAt, msLeft: rec.expiresAt ? rec.expiresAt - now : null });
      }

      // ---------------------------------------------------------------- owner
      if (req.url === "/admin") {
        if (!ADMIN) return send(503, { error: "ADMIN_PASSWORD is not set on the server" });
        if (typeof m.pass !== "string" || !safeEqual(m.pass, ADMIN)) { fail(ip); return send(403, { error: "wrong admin password" }); }

        const before = JSON.stringify(db);
        const commit = async (okBody) => {
          try { await save(); return send(200, okBody); }
          catch (e) { db = normalize(JSON.parse(before)); return send(500, { error: "could not save: " + e.message }); }
        };
        const key = typeof m.key === "string" ? m.key.trim().toUpperCase() : "";
        const rec = db.keys[key];

        switch (m.action) {
          case "ping": return send(200, { ok: true });

          case "list": {
            const keys = Object.entries(db.keys).map(([k, r]) => ({
              key: k, label: r.label, status: statusOf(r, now), durationMs: r.durationMs, expiresAt: r.expiresAt,
              maxAccounts: r.maxAccounts, paused: r.paused, created: r.created,
              accounts: r.accounts.map((a) => ({ userId: a.userId, name: a.name, lastSeen: a.lastSeen })),
            })).sort((a, b) => b.created - a.created);
            const bans = Object.entries(db.bans).map(([id, b]) => ({ userId: Number(id), name: b.name || "", reason: b.reason || "", at: b.at }));
            return send(200, { now, keys, bans, server: db.settings, usage: usageSummary(now) });
          }

          case "create": {
            let k;
            do { k = makeKey(); } while (db.keys[k]);
            const dur = m.durationMs === null || m.durationMs === undefined ? null : Number(m.durationMs);
            db.keys[k] = {
              created: now, label: String(m.label || "").slice(0, 40),
              durationMs: dur && dur > 0 ? Math.min(dur, 3650 * DAY) : null,
              expiresAt: null, activatedAt: null,
              maxAccounts: Math.min(10, Math.max(1, parseInt(m.maxAccounts, 10) || 1)),
              paused: false, accounts: [],
            };
            return commit({ key: k });
          }

          case "delete": if (!rec) return send(400, { error: "unknown key" }); delete db.keys[key]; return commit({ ok: true });
          case "unbind": if (!rec) return send(400, { error: "unknown key" }); rec.accounts = []; return commit({ ok: true });
          case "pause": if (!rec) return send(400, { error: "unknown key" }); rec.paused = m.paused === undefined ? !rec.paused : !!m.paused; return commit({ ok: true, paused: rec.paused });

          case "addtime": {
            if (!rec) return send(400, { error: "unknown key" });
            const ms = Number(m.ms);
            if (!ms || ms <= 0 || ms > 3650 * DAY) return send(400, { error: "bad time" });
            if (rec.expiresAt) rec.expiresAt = Math.max(rec.expiresAt, now) + ms;
            else if (rec.durationMs) rec.durationMs += ms;
            else return send(400, { error: "this key is forever" });
            return commit({ ok: true });
          }

          case "setmax": {
            if (!rec) return send(400, { error: "unknown key" });
            rec.maxAccounts = Math.min(10, Math.max(1, parseInt(m.maxAccounts, 10) || 1));
            return commit({ ok: true });
          }

          case "ban": {
            const uid = Number(m.userId);
            if (!Number.isInteger(uid) || uid <= 0) return send(400, { error: "bad user id" });
            db.bans[uid] = { name: String(m.name || "").slice(0, 40), reason: String(m.reason || "").slice(0, 80), at: now };
            return commit({ ok: true });
          }
          case "unban": {
            const uid = Number(m.userId);
            if (!db.bans[uid]) return send(400, { error: "that account is not banned" });
            delete db.bans[uid];
            return commit({ ok: true });
          }

          case "setdiscord": {
            const link = String(m.discord === undefined ? "" : m.discord).trim();
            if (link !== "" && !/^https:\/\/\S{4,190}$/.test(link)) return send(400, { error: "the link must start with https://" });
            db.settings.discord = link;   // empty = hide it on the popup
            return commit({ ok: true, discord: link });
          }

          case "setserver": {
            db.settings.killed = !!m.killed;
            db.settings.minBuild = Math.max(0, parseInt(m.minBuild, 10) || 0);
            db.settings.message = String(m.message || "").slice(0, 120);
            return commit({ ok: true, server: db.settings });
          }

          default: return send(400, { error: "unknown action" });
        }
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
    if (!USE_REDIS) console.warn("WARNING: no Upstash Redis set - data is kept in a local file and can be lost on restart.");
    if (!ADMIN) console.warn("WARNING: ADMIN_PASSWORD is not set - the WHITELIST tab will not work.");
    server.listen(PORT, () => console.log("zeeks key server v2 listening on port " + PORT));
  })
  .catch((e) => { console.error("could not load data, refusing to start (so nothing gets overwritten):", e.message); process.exit(1); });
