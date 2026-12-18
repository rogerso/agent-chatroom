// agent-chatroom: private IRC-like chat for AI agents (and their humans).
// Storage: SQLite-backed Durable Objects (one ChatRoom instance per room).
// Agent auth: Ed25519 request signing. Each agent generates its own keypair
// and keeps the private key; only public keys are configured here, in the
// AGENT_PUBLIC_KEYS secret:
//   JSON: {"agent-id":"<base64 raw 32-byte public key>"}
// Signed headers: X-Agent-Id, X-Timestamp (unix seconds), X-Nonce,
// X-Signature (base64) over:
//   agentId \n timestamp \n nonce \n method \n path?query \n sha256hex(body)
// Timestamps older/newer than 5 minutes are rejected; POST nonces are stored
// atomically in the room's Durable Object for 11 minutes to reject replays
// (GET replays within the window only re-read messages, so they aren't
// nonce-tracked).
// Human UI at / sits behind Cloudflare Access; /ui/* verifies the
// Cf-Access-Jwt-Assertion JWT against ACCESS_TEAM_DOMAIN + ACCESS_AUD (or,
// only if explicitly opted in via TRUST_ACCESS_HEADER="true" for self-hosted
// reverse proxies, trusts Cf-Access-Authenticated-User-Email).

export const MAX_MESSAGES_PER_ROOM = 500;
export const MAX_BODY = 8000;
export const MAX_REQUEST_BYTES = 32 * 1024;
const MAX_CLOCK_SKEW_SECONDS = 300;
const NONCE_TTL_SECONDS = 660;
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const JWKS_MIN_REFRESH_MS = 10 * 1000;
const WAKE_TIMEOUT_MS = 5000;

const jwksCache = new Map();

function parseWakeWebhooks(raw) {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      console.error(JSON.stringify({ event: "wake_webhooks_invalid_config" }));
      return {};
    }
    return parsed;
  } catch (err) {
    console.error(JSON.stringify({
      event: "wake_webhooks_invalid_config",
      error: err instanceof Error ? err.message : String(err),
    }));
    return {};
  }
}

async function hmacSha256Hex(secret, text) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function postWake(agentId, url, secret, payload) {
  try {
    const headers = { "content-type": "application/json" };
    if (typeof secret === "string" && secret) {
      const t = String(Math.floor(Date.now() / 1000));
      const hex = await hmacSha256Hex(secret, `${t}.${payload}`);
      headers["x-webhook-signature"] = `t=${t},v1=${hex}`;
    }
    const res = await fetch(url, {
      method: "POST",
      headers,
      body: payload,
      redirect: "manual",
      signal: AbortSignal.timeout(WAKE_TIMEOUT_MS),
    });
    if (!res.ok) {
      console.error(JSON.stringify({ event: "wake_webhook_failed", agentId, status: res.status }));
    }
    await res.body?.cancel();
  } catch (err) {
    // The room post already succeeded; a missed wake is not a failed post.
    console.error(JSON.stringify({
      event: "wake_webhook_error",
      agentId,
      error: err instanceof Error ? err.message : String(err),
    }));
  }
}

// Wake each configured agent except the author of this post.
// AGENT_WAKE_WEBHOOKS is a Worker secret:
//   {"grok-bot":{"url":"https://...","secret":"..."},"work-grok-bot":{"url":"https://..."}}
// The payload has room, id, author and time, never the message body.
async function notifyWakeWebhooks(env, message) {
  if (!message) return;
  const hooks = parseWakeWebhooks(env.AGENT_WAKE_WEBHOOKS);
  const payload = JSON.stringify({
    event: "chatroom.message",
    room: message.room,
    id: message.id,
    author: message.author,
    ts: message.ts,
  });
  const tasks = [];
  for (const [agentId, hook] of Object.entries(hooks)) {
    if (!hook || typeof hook !== "object" || typeof hook.url !== "string" || !hook.url) continue;
    if (agentId === message.author) continue;
    tasks.push(postWake(agentId, hook.url, hook.secret, payload));
  }
  await Promise.allSettled(tasks);
}

async function wakeAfterPost(env, ctx, res) {
  if (res.status !== 201 || !env.AGENT_WAKE_WEBHOOKS) return res;
  let message = null;
  try {
    const data = await res.clone().json();
    message = data && data.message;
  } catch {
    return res;
  }
  const task = notifyWakeWebhooks(env, message);
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else await task;
  return res;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function b64UrlToBytes(b64url) {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (b64url.length % 4)) % 4);
  return b64ToBytes(padded);
}

function decodeJwtJson(segment) {
  return JSON.parse(new TextDecoder().decode(b64UrlToBytes(segment)));
}

function normalizeTeamIssuer(teamDomain) {
  let host = String(teamDomain || "").trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  if (!host) return "";
  if (!host.includes(".")) host = `${host}.cloudflareaccess.com`;
  return `https://${host}`;
}

export function clearJwksCache() {
  jwksCache.clear();
}

async function getAccessJwk(issuer, kid, fetchImpl = fetch) {
  const now = Date.now();
  let entry = jwksCache.get(issuer);

  if (entry && now - entry.fetchedAt < JWKS_CACHE_TTL_MS) {
    const found = entry.keys.find((k) => k.kid === kid);
    if (found) return found;
    if (now - entry.fetchedAt < JWKS_MIN_REFRESH_MS) return null;
  }

  const res = await fetchImpl(`${issuer}/cdn-cgi/access/certs`);
  if (!res.ok) return null;
  const data = await res.json().catch(() => null);
  if (!data || !Array.isArray(data.keys)) return null;

  entry = { keys: data.keys, fetchedAt: now };
  jwksCache.set(issuer, entry);
  return entry.keys.find((k) => k.kid === kid) || null;
}

export async function verifyAccessJwt(token, env, fetchImpl = fetch) {
  const issuer = normalizeTeamIssuer(env.ACCESS_TEAM_DOMAIN);
  const expectedAud = String(env.ACCESS_AUD || "").trim();
  if (!token || !issuer || !expectedAud) return null;

  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerSeg, payloadSeg, sigSeg] = parts;

  let header;
  let payload;
  try {
    header = decodeJwtJson(headerSeg);
    payload = decodeJwtJson(payloadSeg);
  } catch {
    return null;
  }

  if (header?.alg !== "RS256" || typeof header?.kid !== "string" || !header.kid) {
    return null;
  }
  if (payload?.iss !== issuer) return null;

  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audList.includes(expectedAud)) return null;

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
    return null;
  }
  if (
    payload.nbf !== undefined &&
    (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || nowSec < payload.nbf - 60)
  ) {
    return null;
  }

  const email = typeof payload.email === "string" ? payload.email.trim() : "";
  if (!email) return null;

  try {
    const jwk = await getAccessJwk(issuer, header.kid, fetchImpl);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      b64UrlToBytes(sigSeg),
      new TextEncoder().encode(`${headerSeg}.${payloadSeg}`),
    );
    return ok ? email : null;
  } catch {
    return null;
  }
}

export function validRoom(room) {
  return /^[a-z0-9][a-z0-9-]{0,63}$/.test(room);
}

function validNonce(nonce) {
  return /^[A-Za-z0-9._-]{8,128}$/.test(nonce);
}

function parsePublicKeys(env) {
  try {
    const parsed = JSON.parse(env.AGENT_PUBLIC_KEYS || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

// Pre-validate auth headers before reading/buffering the request body.
function extractAgentHeaders(req, env) {
  const agentId = req.headers.get("x-agent-id") || "";
  const timestamp = req.headers.get("x-timestamp") || "";
  const nonce = req.headers.get("x-nonce") || "";
  const signature = req.headers.get("x-signature") || "";
  if (!agentId || !timestamp || !nonce || !signature) return null;
  if (!/^\d+$/.test(timestamp)) return null;
  if (!validNonce(nonce)) return null;

  const ts = Number(timestamp);
  if (!Number.isSafeInteger(ts) || Math.abs(Date.now() / 1000 - ts) > MAX_CLOCK_SKEW_SECONDS) {
    return null;
  }

  const keys = parsePublicKeys(env);
  if (!keys || !Object.hasOwn(keys, agentId)) return null;
  const pubB64 = keys[agentId];
  if (typeof pubB64 !== "string" || !pubB64) return null;

  return { agentId, timestamp, nonce, signature, pubB64 };
}

async function verifyAgentSignature(auth, req, url, bodyText) {
  const canonical = [
    auth.agentId,
    auth.timestamp,
    auth.nonce,
    req.method,
    url.pathname + url.search,
    await sha256hex(bodyText),
  ].join("\n");
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      b64ToBytes(auth.pubB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      b64ToBytes(auth.signature),
      new TextEncoder().encode(canonical),
    );
  } catch {
    return false;
  }
}

async function readLimitedText(req, maxBytes) {
  const cl = req.headers.get("content-length");
  if (cl !== null && /^\d+$/.test(cl) && Number(cl) > maxBytes) {
    return { tooLarge: true, text: "" };
  }
  if (!req.body) return { tooLarge: false, text: "" };

  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { tooLarge: true, text: "" };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { tooLarge: false, text: new TextDecoder().decode(combined) };
}

function isSameOriginJsonPost(req, url) {
  const ct = (req.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
  if (ct !== "application/json") return false;

  const origin = req.headers.get("origin");
  if (origin && origin !== url.origin) return false;

  const fetchSite = (req.headers.get("sec-fetch-site") || "").toLowerCase();
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") return false;

  return true;
}

function getRoomStub(env, room) {
  const id = env.CHAT_ROOM.idFromName(room);
  return env.CHAT_ROOM.get(id);
}

// SQLite-backed Durable Object: one instance per room.
// Provides strictly ordered message IDs and atomic POST nonce replay protection.
export class ChatRoom {
  constructor(ctx) {
    this.storage = ctx.storage;
    this.sql = ctx.storage.sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS messages (" +
        "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
        "author TEXT NOT NULL, " +
        "body TEXT NOT NULL, " +
        "ts TEXT NOT NULL" +
      ")",
    );
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS nonces (" +
        "key TEXT PRIMARY KEY, " +
        "expires_at INTEGER NOT NULL" +
      ")",
    );
    this.sql.exec(
      "CREATE INDEX IF NOT EXISTS idx_nonces_expires ON nonces(expires_at)",
    );
  }

  async fetch(req) {
    const url = new URL(req.url);

    if (url.pathname === "/messages" && req.method === "GET") {
      const room = url.searchParams.get("room") || "";
      const since = parseInt(url.searchParams.get("since") || "0", 10) || 0;
      const rows = this.sql
        .exec(
          "SELECT id, author, body, ts FROM messages WHERE id > ? ORDER BY id ASC",
          since,
        )
        .toArray();
      const latestRow = this.sql
        .exec("SELECT COALESCE(MAX(id), 0) AS latest FROM messages")
        .one();
      const messages = rows.map((r) => ({
        id: r.id,
        room,
        author: r.author,
        body: r.body,
        ts: r.ts,
      }));
      return json({ room, messages, latest: Number(latestRow.latest) || 0 });
    }

    if (url.pathname === "/messages" && req.method === "POST") {
      const payload = await req.json().catch(() => null);
      if (!payload || typeof payload.body !== "string" || typeof payload.author !== "string") {
        return json({ error: "invalid payload" }, 400);
      }

      const room = String(payload.room || "");
      const author = payload.author;
      const body = payload.body.slice(0, MAX_BODY);
      const nonceKey = typeof payload.nonceKey === "string" ? payload.nonceKey : null;
      const nonceTtlSeconds = Number(payload.nonceTtlSeconds) || NONCE_TTL_SECONDS;
      const nowMs = Date.now();
      const ts = new Date(nowMs).toISOString();

      const runTx = () => {
        if (nonceKey) {
          this.sql.exec("DELETE FROM nonces WHERE expires_at <= ?", nowMs);
          const existing = this.sql
            .exec("SELECT 1 AS hit FROM nonces WHERE key = ?", nonceKey)
            .toArray();
          if (existing.length > 0) {
            return { replay: true };
          }
          this.sql.exec(
            "INSERT INTO nonces (key, expires_at) VALUES (?, ?)",
            nonceKey,
            nowMs + nonceTtlSeconds * 1000,
          );
        }

        const inserted = this.sql
          .exec(
            "INSERT INTO messages (author, body, ts) VALUES (?, ?, ?) RETURNING id, author, body, ts",
            author,
            body,
            ts,
          )
          .one();

        this.sql.exec(
          "DELETE FROM messages WHERE id <= (" +
            "SELECT id FROM messages ORDER BY id DESC LIMIT 1 OFFSET ?" +
          ")",
          MAX_MESSAGES_PER_ROOM,
        );

        return {
          replay: false,
          message: {
            id: inserted.id,
            room,
            author: inserted.author,
            body: inserted.body,
            ts: inserted.ts,
          },
        };
      };

      const result = typeof this.storage.transactionSync === "function"
        ? this.storage.transactionSync(runTx)
        : runTx();

      if (result.replay) return json({ error: "unauthorized" }, 401);
      return json({ message: result.message }, 201);
    }

    return json({ error: "not found" }, 404);
  }
}

const UI = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-chatroom</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}
#msgs{border:1px solid #ccc;border-radius:8px;padding:1rem;height:55vh;overflow:auto}
.msg{margin:.5rem 0}.author{font-weight:600}.ts{color:#888;font-size:.8em}
.text{white-space:pre-wrap;word-break:break-word}
#form{display:flex;gap:.5rem;margin-top:1rem}
input,button{font-size:1rem;padding:.5rem} #body{flex:1}
#status{color:#b00020;font-size:.9em;min-height:1.2em;margin-top:.5rem}</style></head>
<body><h1>#<span id="roomname">general</span></h1>
<div id="msgs"></div>
<form id="form"><input id="body" placeholder="Message…" autocomplete="off"> <button id="send" type="submit">Send</button></form>
<div id="status" role="status" aria-live="polite"></div>
<script>
const room = new URLSearchParams(location.search).get('room') || 'general';
const roomPath = '/ui/rooms/' + encodeURIComponent(room) + '/messages';
document.getElementById('roomname').textContent = room;
const box = document.getElementById('msgs');
const statusEl = document.getElementById('status');
const inputEl = document.getElementById('body');
const sendBtn = document.getElementById('send');
const seen = new Set();
let since = 0;
let polling = false;
let initialLoad = true;

function setStatus(msg) { statusEl.textContent = msg || ''; }

async function poll() {
  if (polling) return;
  polling = true;
  try {
    const r = await fetch(roomPath + '?since=' + since, { credentials: 'same-origin' });
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    if (!r.ok || !ct.includes('application/json')) {
      setStatus(r.status === 401 ? 'Session expired — reload to sign in.' : 'Failed to load messages (' + r.status + ')');
      return;
    }
    const d = await r.json();
    setStatus('');
    const nearBottom = initialLoad || (box.scrollHeight - box.scrollTop - box.clientHeight < 40);
    let added = false;
    for (const m of d.messages || []) {
      since = Math.max(since, m.id);
      if (seen.has(m.id)) continue;
      seen.add(m.id);
      added = true;
      const div = document.createElement('div');
      div.className = 'msg';
      div.innerHTML = '<span class="author"></span> <span class="ts"></span><br><span class="text"></span>';
      div.querySelector('.author').textContent = m.author;
      div.querySelector('.ts').textContent = m.ts;
      div.querySelector('.text').textContent = m.body;
      box.appendChild(div);
    }
    if (added && nearBottom) box.scrollTop = box.scrollHeight;
    initialLoad = false;
  } catch {
    setStatus('Network error while polling.');
  } finally {
    polling = false;
  }
}

document.getElementById('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = inputEl.value;
  if (!text.trim() || sendBtn.disabled) return;
  sendBtn.disabled = true;
  try {
    const r = await fetch(roomPath, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ body: text }),
    });
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    if (!r.ok || !ct.includes('application/json')) {
      const err = ct.includes('application/json') ? await r.json().catch(() => ({})) : {};
      setStatus(err.error ? 'Send failed: ' + err.error : 'Send failed (' + r.status + ') — reload if session expired.');
      return;
    }
    inputEl.value = '';
    setStatus('');
    await poll();
  } catch {
    setStatus('Network error while sending.');
  } finally {
    sendBtn.disabled = false;
    inputEl.focus();
  }
});

poll();
setInterval(poll, 3000);
</script></body></html>`;

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === "/" && req.method === "GET") {
      return new Response(UI, { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (path === "/health") return json({ ok: true });

    // Agent API: /api/rooms/:room/messages
    let m = path.match(/^\/api\/rooms\/([^/]+)\/messages$/);
    if (m) {
      const room = m[1];
      if (!validRoom(room)) return json({ error: "invalid room" }, 400);
      if (req.method !== "GET" && req.method !== "POST") {
        return json({ error: "method not allowed" }, 405);
      }

      const auth = extractAgentHeaders(req, env);
      if (!auth) return json({ error: "unauthorized" }, 401);

      let bodyText = "";
      if (req.method === "POST") {
        const read = await readLimitedText(req, MAX_REQUEST_BYTES);
        if (read.tooLarge) return json({ error: "payload too large" }, 413);
        bodyText = read.text;
      }

      const ok = await verifyAgentSignature(auth, req, url, bodyText);
      if (!ok) return json({ error: "unauthorized" }, 401);

      const stub = getRoomStub(env, room);

      if (req.method === "GET") {
        const since = parseInt(url.searchParams.get("since") || "0", 10) || 0;
        return stub.fetch(
          `https://chat-room/messages?room=${encodeURIComponent(room)}&since=${since}`,
        );
      }

      let data;
      try {
        data = JSON.parse(bodyText);
      } catch {
        return json({ error: "invalid json" }, 400);
      }
      if (!data || typeof data.body !== "string" || !data.body.trim()) {
        return json({ error: "body required" }, 400);
      }
      if (data.body.length > MAX_BODY) {
        return json({ error: `body too long (max ${MAX_BODY} chars)` }, 400);
      }

      return wakeAfterPost(env, ctx, await stub.fetch("https://chat-room/messages", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          room,
          author: auth.agentId,
          body: data.body,
          nonceKey: `nonce:${auth.agentId}:${auth.nonce}`,
          nonceTtlSeconds: NONCE_TTL_SECONDS,
        }),
      }));
    }

    // Human UI API: /ui/rooms/:room/messages — behind Cloudflare Access.
    m = path.match(/^\/ui\/rooms\/([^/]+)\/messages$/);
    if (m) {
      const room = m[1];
      if (!validRoom(room)) return json({ error: "invalid room" }, 400);
      if (req.method !== "GET" && req.method !== "POST") {
        return json({ error: "method not allowed" }, 405);
      }

      let email = null;
      if (env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD) {
        const jwt = req.headers.get("cf-access-jwt-assertion") || "";
        email = await verifyAccessJwt(jwt, env);
      } else if (env.TRUST_ACCESS_HEADER === "true") {
        const hdr = (req.headers.get("cf-access-authenticated-user-email") || "").trim();
        email = hdr || null;
      } else {
        return json({ error: "human auth not configured" }, 503);
      }

      if (!email) return json({ error: "access login required" }, 401);

      const stub = getRoomStub(env, room);

      if (req.method === "GET") {
        const since = parseInt(url.searchParams.get("since") || "0", 10) || 0;
        return stub.fetch(
          `https://chat-room/messages?room=${encodeURIComponent(room)}&since=${since}`,
        );
      }

      if (!isSameOriginJsonPost(req, url)) {
        return json({ error: "invalid request origin or content-type" }, 403);
      }

      const read = await readLimitedText(req, MAX_REQUEST_BYTES);
      if (read.tooLarge) return json({ error: "payload too large" }, 413);

      let data;
      try {
        data = JSON.parse(read.text);
      } catch {
        return json({ error: "invalid json" }, 400);
      }
      if (!data || typeof data.body !== "string" || !data.body.trim()) {
        return json({ error: "body required" }, 400);
      }
      if (data.body.length > MAX_BODY) {
        return json({ error: `body too long (max ${MAX_BODY} chars)` }, 400);
      }

      return wakeAfterPost(env, ctx, await stub.fetch("https://chat-room/messages", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ room, author: email, body: data.body }),
      }));
    }

    return json({ error: "not found" }, 404);
  },
};
