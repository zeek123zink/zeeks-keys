// ZEEK'S KEY SERVER v3 - whitelist keys (device-bound), bans, kill switch, usage counter and the AI riddle brain.
// No packages needed (Node 18+).   run:  ADMIN_PASSWORD=yourpassword node zeeks_relay.js
//
// ENV VARS (Render -> your service -> Environment):
//   ADMIN_PASSWORD             required. You type it in the script's popup / WHITELIST tab.
//   UPSTASH_REDIS_REST_URL     recommended. Keeps everything forever (free at upstash.com).
//   UPSTASH_REDIS_REST_TOKEN   recommended. Without them data lives in a local file that Render's free plan wipes on restart.
//   GEMINI_API_KEY             FREE AI for the riddle (get one at aistudio.google.com, no card needed, rate limited).
//                              For fact questions it uses Google Search grounding, so it really googles the answer.
//   GEMINI_MODEL               optional: force one model. Normally leave it empty - the server tries the current Gemini models in order
//                              (3.8 flash, 3.5 flash-lite, 3.1 flash-lite) and remembers the first one that works.
//   ANTHROPIC_API_KEY          optional paid alternative (or backup if Gemini fails). AI_MODEL = its model, default "claude-haiku-5-5".
//   GOOGLE_API_KEY + GOOGLE_CX optional: Google Programmable Search; the AI reads those results before answering.
//   (set any one of the keys - the riddle also works with none: maths, riddle book and answers other players solved)
//   DISCORD_WEBHOOK            optional: a Discord message when a key is used for the first time / on a new device.
//
// KEYS are bound to a DEVICE (not to a Roblox account): any account on the same device can use the key, another device
// cannot (until you press RESET). The time limit starts at first use and never restarts.
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");

const PORT = process.env.PORT || 8787;
const ADMIN = process.env.ADMIN_PASSWORD || "";
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const USE_REDIS = !!(REDIS_URL && REDIS_TOKEN);
const HOOK = process.env.DISCORD_WEBHOOK || "";
const ANTHROPIC_KEY = process.env.ANTHROPIC_API_KEY || "";
const GEMINI_KEY = process.env.GEMINI_API_KEY || "";
// Google retires models now and then, so a list is tried: the first one that answers is remembered
const GEMINI_MODELS = [...(process.env.GEMINI_MODEL ? [process.env.GEMINI_MODEL] : []), "gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-2.5-flash-lite"];
let geminiGood = null;
const GEMINI_URL = process.env.GEMINI_URL || "https://generativelanguage.googleapis.com/v1beta/models";
const ANTHROPIC_URL = process.env.ANTHROPIC_URL || "https://api.anthropic.com/v1/messages";
const AI_MODEL = process.env.AI_MODEL || "claude-haiku-5-5";
const GOOGLE_KEY = process.env.GOOGLE_API_KEY || "";
const GOOGLE_CX = process.env.GOOGLE_CX || "";
const GOOGLE_URL = process.env.GOOGLE_URL || "https://www.googleapis.com/customsearch/v1";
const FILE = "zeeks_keys.json";
const REDIS_KEY = "zeeks_keys";
const DAY = 86400000;
const DEFAULT_DISCORD = "https://discord.gg/4UJ8SCk9kh";

let db;
function emptyDb() {
  return {
    version: 3, keys: {}, bans: {}, deviceBans: {},
    settings: { killed: false, minBuild: 0, message: "", discord: DEFAULT_DISCORD },
    stats: { runs: 0, users: {}, days: {} },
    brain: { answers: {}, wrong: {} },
  };
}
db = emptyDb();

function normalize(raw) {
  // accepts every older format (map of keys, v2 with accounts) and the new one
  let out;
  if (raw && typeof raw === "object" && raw.version >= 2) out = raw;
  else out = { keys: raw && typeof raw === "object" ? raw : {} };
  const base = emptyDb();
  out.version = 3;
  out.keys = out.keys || {};
  out.bans = out.bans || {};
  out.deviceBans = out.deviceBans || {};
  out.settings = Object.assign(base.settings, out.settings || {});
  out.stats = Object.assign(base.stats, out.stats || {});
  out.brain = Object.assign(base.brain, out.brain || {});
  out.brain.answers = out.brain.answers || {};
  out.brain.wrong = out.brain.wrong || {};
  for (const rec of Object.values(out.keys)) {
    if (!Array.isArray(rec.devices)) {
      if (Array.isArray(rec.accounts)) {   // v2: bound to accounts -> every old account becomes a "legacy" device
        rec.devices = rec.accounts.map((a) => ({
          id: "acct:" + a.userId, legacyUid: a.userId, firstSeen: a.boundAt || Date.now(), lastSeen: a.lastSeen || a.boundAt || Date.now(),
          accounts: { [a.userId]: a.name || "" },
        }));
        rec.maxDevices = rec.maxAccounts == null ? 1 : rec.maxAccounts;
      } else if (rec.userId != null) {      // v1
        rec.devices = [{ id: "acct:" + rec.userId, legacyUid: rec.userId, firstSeen: rec.boundAt || Date.now(), lastSeen: rec.boundAt || Date.now(), accounts: { [rec.userId]: rec.name || "" } }];
      } else rec.devices = [];
    }
    delete rec.accounts; delete rec.maxAccounts; delete rec.userId; delete rec.name; delete rec.boundAt;
    if (rec.maxDevices == null) rec.maxDevices = 1;
    if (rec.label == null) rec.label = "";
    if (rec.durationMs === undefined) rec.durationMs = null;
    if (rec.expiresAt === undefined) rec.expiresAt = null;
    if (rec.activatedAt === undefined) rec.activatedAt = rec.devices.length ? Date.now() : null;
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
let saveTimer = null;
function saveSoon() {   // used for the brain (many small updates)
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; save().catch((e) => console.error("save failed", e.message)); }, 3000);
}

function hook(text) {
  if (!HOOK) return;
  fetch(HOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ content: String(text).slice(0, 1800) }) }).catch(() => {});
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
const deviceHash = (id) => crypto.createHash("sha256").update("zeeks:" + String(id)).digest("hex").slice(0, 24);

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
    learned: Object.keys(db.brain.answers).length,
  };
}
function statusOf(rec, now) {
  if (rec.paused) return "paused";
  if (rec.expiresAt && rec.expiresAt <= now) return "expired";
  if (!rec.devices.length) return "unused";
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
const asks = new Map();   // per key: 40 AI questions per minute
function askLimited(id) {
  let a = asks.get(id);
  if (!a || Date.now() >= a.reset) a = { n: 0, reset: Date.now() + 60000 };
  a.n++; asks.set(id, a);
  return a.n > 40;
}

// ================================================================== who may use the AI (already signed in with a valid key)
function authorize(m, now) {
  if (typeof m.pass === "string" && m.pass && ADMIN && safeEqual(m.pass, ADMIN)) return { ok: true, id: "admin" };
  const key = typeof m.key === "string" ? m.key.trim().toUpperCase() : "";
  const uid = Number(m.userId);
  if (!key || !Number.isInteger(uid)) return { ok: false, error: "not signed in" };
  const rec = db.keys[key];
  if (!rec || rec.paused || (rec.expiresAt && rec.expiresAt <= now)) return { ok: false, error: "key not valid" };
  if (db.bans[uid]) return { ok: false, error: "banned" };
  const dev = m.deviceId ? deviceHash(m.deviceId) : "acct:" + uid;
  if (db.deviceBans[dev]) return { ok: false, error: "banned" };
  if (!rec.devices.some((d) => d.id === dev || d.legacyUid === uid)) return { ok: false, error: "this device is not on the key" };
  return { ok: true, id: key };
}

// ================================================================== the brain: what worked / what was wrong, shared by everyone
const STOP = new Set(("the a an is are was were to of in on at for and or but it its what whats who whos where when why how which does do did this that " +
  "you your me my i am be can will would should there their they them these those with as by from if then than so").split(" "));
function qwords(q) {
  return String(q).toLowerCase().replace(/['\u2019]/g, "").replace(/[^a-z0-9]+/g, " ").trim().split(" ").filter((w) => w && !STOP.has(w));
}
const qkey = (q) => qwords(q).slice(0, 14).join(" ");
function qsame(a, b) {
  if (a === b) return a !== "";
  const A = new Set(a.split(" ")), B = new Set(b.split(" "));
  let inter = 0;
  for (const w of A) if (B.has(w)) inter++;
  const union = A.size + B.size - inter;
  return union >= 3 && inter / union >= 0.8;
}
function brainFind(map, key) {
  if (map[key]) return key;
  for (const k of Object.keys(map)) if (qsame(k, key)) return k;
  return null;
}
function cleanAnswer(a) {
  a = String(a == null ? "" : a).trim().toLowerCase().replace(/['\u2019]/g, "").replace(/[^a-z0-9\s.\-]/g, " ").replace(/\s+/g, " ").trim();
  if (/^-?[\d.]+$/.test(a)) return a;
  a = a.replace(/[.\-]/g, " ").replace(/\s+/g, " ").trim();
  const w = a.split(" ");
  if (w.length > 1 && ["a", "an", "the"].includes(w[0])) w.shift();
  return w.join("").slice(0, 60);
}
function learn(q, answer, verdict) {
  const key = qkey(q);
  const a = cleanAnswer(answer);
  if (!key || !a) return false;
  const b = db.brain;
  if (verdict === "worked") {
    const k = brainFind(b.answers, key) || key;
    const e = b.answers[k];
    if (e && e.a === a) { e.n++; e.t = Date.now(); }
    else b.answers[k] = { q: String(q).slice(0, 200), a, n: 1, t: Date.now() };
    const wk = brainFind(b.wrong, key);
    if (wk) b.wrong[wk] = b.wrong[wk].filter((x) => x !== a);
  } else if (verdict === "invalid") {
    const k = brainFind(b.wrong, key) || key;
    const list = b.wrong[k] || (b.wrong[k] = []);
    if (!list.includes(a) && list.length < 6) list.push(a);
    const ak = brainFind(b.answers, key);
    if (ak && b.answers[ak].a === a && b.answers[ak].n <= 1) delete b.answers[ak];   // a single report was wrong
  } else return false;
  const keys = Object.keys(b.answers);
  if (keys.length > 2000) {   // forget the oldest
    keys.sort((x, y) => b.answers[x].t - b.answers[y].t).slice(0, keys.length - 2000).forEach((k) => delete b.answers[k]);
  }
  saveSoon();
  return true;
}

// ================================================================== the AI
async function timedFetch(url, opts, ms) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try { return await fetch(url, Object.assign({}, opts, { signal: ctl.signal })); }
  finally { clearTimeout(t); }
}
async function googleSnippets(q) {
  const url = `${GOOGLE_URL}?key=${encodeURIComponent(GOOGLE_KEY)}&cx=${encodeURIComponent(GOOGLE_CX)}&q=${encodeURIComponent(q)}&num=4`;
  const r = await timedFetch(url, {}, 5000);
  if (!r.ok) return "";
  const j = await r.json();
  return (j.items || []).slice(0, 4).map((i) => `${i.title}: ${i.snippet}`).join("\n").slice(0, 1500);
}
const looksFactual = (q) => /\b(who|when|where|which|capital|year|born|invented|largest|smallest|tallest|highest|president|population|how many|how much|how long|how far|how old|first|last)\b/i.test(q)
  && !/\b(what am i|who am i|i have|i am|i can|i speak)\b/i.test(q);

async function callClaude(system, userText, useSearch, ms) {
  const body = { model: AI_MODEL, max_tokens: useSearch ? 500 : 150, system, messages: [{ role: "user", content: userText }] };
  if (useSearch) body.tools = [{ type: "web_search_20250305", name: "web_search", max_uses: 2 }];
  const r = await timedFetch(ANTHROPIC_URL, {
    method: "POST",
    headers: { "x-api-key": ANTHROPIC_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify(body),
  }, ms);
  const txt = await r.text();
  if (!r.ok) throw new Error(`claude HTTP ${r.status}: ${txt.slice(0, 140)}`);
  const j = JSON.parse(txt);
  return (j.content || []).filter((x) => x.type === "text").map((x) => x.text).join("\n");
}
async function callGemini(system, userText, useSearch, ms) {
  const body = {
    systemInstruction: { parts: [{ text: system }] },
    contents: [{ role: "user", parts: [{ text: userText }] }],
    generationConfig: { maxOutputTokens: 800, temperature: 0.2 },
  };
  if (useSearch) body.tools = [{ google_search: {} }];   // Google Search grounding
  const order = geminiGood ? [geminiGood, ...GEMINI_MODELS.filter((m) => m !== geminiGood)] : GEMINI_MODELS;
  const problems = [];
  let why = "";
  for (const model of order) {
    const r = await timedFetch(`${GEMINI_URL}/${model}:generateContent`, {
      method: "POST",
      headers: { "x-goog-api-key": GEMINI_KEY, "content-type": "application/json" },
      body: JSON.stringify(body),
    }, ms);
    const txt = await r.text();
    if (r.status === 404 || r.status === 429 || (r.status === 400 && /no longer available|not found|not supported/i.test(txt))) {
      problems.push(`${r.status}`);   // retired / over its free limit: the next model may work
      if (!why) { try { why = String((JSON.parse(txt).error || {}).message || "").replace(/\s+/g, " ").slice(0, 110); } catch {} }
      if (geminiGood === model) geminiGood = null;
      continue;
    }
    if (!r.ok) throw new Error(`gemini ${model} HTTP ${r.status}: ${txt.slice(0, 140)}`);
    const j = JSON.parse(txt);
    const parts = (((j.candidates || [])[0] || {}).content || {}).parts || [];
    geminiGood = model;
    return parts.map((x) => x.text || "").join("\n");
  }
  const limited = problems.length && problems.every((x) => x === "429");
  throw new Error(limited ? "Gemini free limit reached - wait a minute and try again. Google says: " + why
    : "no Gemini model worked (" + problems.join(",") + ") " + why);
}
// free Gemini first (if set), the paid model as the backup; a failing search tool is retried without it
async function askProviders(system, userText, useSearch) {
  const errors = [];
  const attempts = [];
  if (GEMINI_KEY) attempts.push((tool) => callGemini(system, userText, tool, tool ? 16000 : 9000));
  if (ANTHROPIC_KEY) attempts.push((tool) => callClaude(system, userText, tool, tool ? 16000 : 8000));
  for (const run of attempts) {
    for (const tool of useSearch ? [true, false] : [false]) {
      try { return { text: await run(tool), searched: tool }; }
      catch (e) { errors.push(e.message.slice(0, 220)); }
    }
  }
  throw new Error(errors[errors.length - 1] || "no AI key");   // the last try (no search) tells the most
}
function parseAnswer(text) {
  const m = String(text).match(/\{[\s\S]*\}/);
  if (!m) return null;
  try {
    const o = JSON.parse(m[0]);
    return { a: o.a, alts: Array.isArray(o.alts) ? o.alts : [] };
  } catch { return null; }
}
async function aiAnswer(q, ctx, wrong, web) {
  if (!GEMINI_KEY && !ANTHROPIC_KEY) return { a: null, error: "the AI is not set up on the server (add GEMINI_API_KEY in Render - it is free)" };
  let snippets = "";
  if (web && GOOGLE_KEY && GOOGLE_CX) { try { snippets = await googleSnippets(q); } catch {} }
  const system = "You answer riddles, trivia and maths questions that a game announcer posts in a Roblox game. Your answer is typed into a code box, so " +
    'reply with ONLY a JSON object: {"a":"best answer","alts":["other possible answer","another one"]}. Every answer is 1 to 3 words ' +
    "(just the number for maths), lowercase, no punctuation, no explanation. Use the recent announcements as hints when they help. " +
    "Never give an answer from the wrong-answers list.";
  const lines = [`Question: ${q}`];
  if (ctx.length) lines.push("Recent announcements (oldest first):\n" + ctx.join("\n"));
  if (wrong.length) lines.push("Wrong answers already tried: " + wrong.join(", "));
  if (snippets) lines.push("Google results:\n" + snippets);
  const useSearch = web && !snippets && looksFactual(q);
  let got;
  try { got = await askProviders(system, lines.join("\n\n"), useSearch); }
  catch (e) { return { a: null, error: "AI: " + e.message.slice(0, 200) }; }
  const p = parseAnswer(got.text);
  if (!p) return { a: null, error: "the AI gave no usable answer" };
  const ok = (x) => { const c = cleanAnswer(x); return c && !wrong.includes(c) ? c : null; };
  const uniq = [...new Set([p.a, ...p.alts].map(ok).filter(Boolean))];
  if (!uniq.length) return { a: null, error: "the AI only had wrong answers" };
  return { a: uniq[0], alts: uniq.slice(1, 3), src: got.searched || snippets ? "web" : "ai" };
}
// many players ask the same riddle at the same moment: one model call answers all of them (and is cached 5 minutes)
const inflight = new Map();
function solveOnce(cacheKey, fn) {
  const hit = inflight.get(cacheKey);
  if (hit && Date.now() - hit.t < 300000) return hit.p;
  const p = fn();
  inflight.set(cacheKey, { t: Date.now(), p });
  p.then((r) => { if (!r.a) inflight.delete(cacheKey); }).catch(() => inflight.delete(cacheKey));
  if (inflight.size > 500) for (const [k, v] of inflight) if (Date.now() - v.t > 300000) inflight.delete(k);
  return p;
}

// ================================================================== http
const server = http.createServer((req, res) => {
  const send = (code, obj) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (req.method === "GET") return send(200, { ok: true, service: "zeeks key server" }); // also wakes a sleeping server
  if (req.method !== "POST") return send(405, { error: "method not allowed" });

  let body = "";
  req.on("data", (c) => { body += c; if (body.length > 40000) req.destroy(); });
  req.on("end", async () => {
    let m;
    try { m = JSON.parse(body); } catch { return send(400, { error: "bad request" }); }
    if (m === null || typeof m !== "object") m = {};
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
        // old scripts send no device id: they stay bound per account like before
        const dev = m.deviceId ? deviceHash(m.deviceId) : "acct:" + uid;
        if (db.bans[uid] || db.deviceBans[dev]) { fail(ip); return send(403, { error: "this account is banned", code: "banned" }); }

        const rec = db.keys[key];
        if (!rec) { fail(ip); return send(403, { error: "invalid key" }); }
        if (rec.paused) return send(403, { error: "this key is paused", code: "paused" });
        if (rec.expiresAt && rec.expiresAt <= now) return send(403, { error: "this key has expired", code: "expired" });

        const snapshot = JSON.stringify(rec);
        const statsBefore = JSON.stringify(db.stats);
        let device = rec.devices.find((d) => d.id === dev);
        if (!device) {   // an account from before devices existed: its record moves to this device
          device = rec.devices.find((d) => d.legacyUid === uid);
          if (device) { device.id = dev; delete device.legacyUid; }
        }
        let firstUse = false, newDevice = false;
        if (!device) {
          if (rec.devices.length >= rec.maxDevices) {
            fail(ip);
            return send(403, { error: rec.maxDevices === 1 ? "this key is locked to another device" : "this key is already used on the maximum number of devices" });
          }
          device = { id: dev, firstSeen: now, lastSeen: now, accounts: {} };
          rec.devices.push(device);
          newDevice = true;
        }
        const name = String(m.name || "").slice(0, 40);
        device.accounts = device.accounts || {};
        device.accounts[uid] = name;
        device.lastSeen = now;
        if (!rec.activatedAt) {
          rec.activatedAt = now;
          if (rec.durationMs) rec.expiresAt = now + rec.durationMs;
          firstUse = true;
        }
        if (m.start === true) recordRun(uid, name, now);   // a real start of the script (not the 10-minute re-check)
        try { await save(); }
        catch (e) { db.keys[key] = JSON.parse(snapshot); db.stats = JSON.parse(statsBefore); return send(500, { error: "server could not save - try again" }); }

        if (firstUse || newDevice) hook(`key ${key}${rec.label ? " (" + rec.label + ")" : ""} ${firstUse ? "used for the first time" : "used on a new device"} by ${name} (${uid})`);
        return send(200, { ok: true, label: rec.label, expiresAt: rec.expiresAt, msLeft: rec.expiresAt ? rec.expiresAt - now : null });
      }

      // ---------------------------------------------------------------- AI riddle
      if (req.url === "/ask") {
        const auth = authorize(m, now);
        if (!auth.ok) { fail(ip); return send(403, { error: auth.error }); }
        if (askLimited(auth.id)) return send(429, { error: "slow down - too many questions" });
        const q = String(m.q || "").trim().slice(0, 400);
        const key = qkey(q);
        if (q.length < 3 || !key) return send(400, { error: "empty question" });
        const wrong = [...new Set([...(db.brain.wrong[brainFind(db.brain.wrong, key)] || []),
          ...(Array.isArray(m.wrong) ? m.wrong.slice(0, 6).map(cleanAnswer) : [])])].filter(Boolean);
        const hk = brainFind(db.brain.answers, key);
        if (hk && !wrong.includes(db.brain.answers[hk].a)) return send(200, { a: db.brain.answers[hk].a, alts: [], src: "learned" });
        const ctx = Array.isArray(m.ctx) ? m.ctx.slice(-8).map((x) => String(x).slice(0, 200)) : [];
        const result = await solveOnce(key + "|" + wrong.join(","), () => aiAnswer(q, ctx, wrong, m.web !== false));
        return send(200, result);
      }
      if (req.url === "/learn") {
        const auth = authorize(m, now);
        if (!auth.ok) { fail(ip); return send(403, { error: auth.error }); }
        const okLearn = learn(String(m.q || "").slice(0, 400), m.a, m.verdict);
        return send(200, { ok: okLearn });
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
              maxDevices: r.maxDevices, paused: r.paused, created: r.created,
              devices: r.devices.map((d) => ({ accounts: Object.entries(d.accounts || {}).map(([id, name]) => ({ userId: Number(id), name })), lastSeen: d.lastSeen })),
              accounts: r.devices.flatMap((d) => Object.entries(d.accounts || {}).map(([id, name]) => ({ userId: Number(id), name, lastSeen: d.lastSeen }))),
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
              maxDevices: Math.min(10, Math.max(1, parseInt(m.maxDevices ?? m.maxAccounts, 10) || 1)),
              paused: false, devices: [],
            };
            return commit({ key: k });
          }

          case "delete": if (!rec) return send(400, { error: "unknown key" }); delete db.keys[key]; return commit({ ok: true });
          case "unbind": if (!rec) return send(400, { error: "unknown key" }); rec.devices = []; return commit({ ok: true });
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
            rec.maxDevices = Math.min(10, Math.max(1, parseInt(m.maxDevices ?? m.maxAccounts, 10) || 1));
            return commit({ ok: true });
          }

          case "ban": {   // bans the account AND every device it was seen on (so an alt on that device is blocked too)
            const uid = Number(m.userId);
            if (!Number.isInteger(uid) || uid <= 0) return send(400, { error: "bad user id" });
            db.bans[uid] = { name: String(m.name || "").slice(0, 40), reason: String(m.reason || "").slice(0, 80), at: now };
            for (const r of Object.values(db.keys)) {
              for (const d of r.devices) {
                if (d.accounts && d.accounts[uid] !== undefined) db.deviceBans[d.id] = { by: uid, at: now };
              }
            }
            return commit({ ok: true });
          }
          case "unban": {
            const uid = Number(m.userId);
            if (!db.bans[uid]) return send(400, { error: "that account is not banned" });
            delete db.bans[uid];
            for (const [id, b] of Object.entries(db.deviceBans)) if (b.by === uid) delete db.deviceBans[id];
            return commit({ ok: true });
          }

          case "setserver": {
            db.settings.killed = !!m.killed;
            db.settings.minBuild = Math.max(0, parseInt(m.minBuild, 10) || 0);
            db.settings.message = String(m.message || "").slice(0, 120);
            return commit({ ok: true, server: db.settings });
          }

          case "setdiscord": {
            const link = String(m.discord === undefined ? "" : m.discord).trim();
            if (link !== "" && !/^https:\/\/\S{4,190}$/.test(link)) return send(400, { error: "the link must start with https://" });
            db.settings.discord = link;   // empty = hide it on the popup
            return commit({ ok: true, discord: link });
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

if (require.main === module) {
  load()
    .then(() => {
      if (!USE_REDIS) console.warn("WARNING: no Upstash Redis set - data is kept in a local file and can be lost on restart.");
      if (!ADMIN) console.warn("WARNING: ADMIN_PASSWORD is not set - the WHITELIST tab will not work.");
      if (!GEMINI_KEY && !ANTHROPIC_KEY) console.warn("NOTE: no GEMINI_API_KEY / ANTHROPIC_API_KEY - the AI riddle can only use maths, the riddle book and what players already solved.");
      server.listen(PORT, () => console.log("zeeks key server v3 listening on port " + PORT));
    })
    .catch((e) => { console.error("could not load data, refusing to start (so nothing gets overwritten):", e.message); process.exit(1); });
}
module.exports = { normalize, qkey, qsame, cleanAnswer };
