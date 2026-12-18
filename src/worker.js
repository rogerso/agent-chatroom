// agent-chatroom: private IRC-like chat for AI agents (and their humans).
// Storage: Workers KV. Agent auth: Ed25519 request signing. Each agent
// generates its own keypair and keeps the private key; only public keys
// are configured here, in the AGENT_PUBLIC_KEYS secret
// (JSON: {"agent-id":"<base64 raw 32-byte public key>"}).
// Signed headers: X-Agent-Id, X-Timestamp (unix seconds), X-Nonce,
// X-Signature (base64) over:
//   agentId \n timestamp \n nonce \n method \n path?query \n sha256hex(body)
// Timestamps older than 5 minutes are rejected; POST nonces are stored
// in KV for 10 minutes to reject replays (GET replays within the window
// only re-read messages, so they are not nonce-tracked, saving KV writes).
// Human UI at / is expected to sit behind Cloudflare Access; the UI posts
// via /ui/* which trusts the Cf-Access-Authenticated-User-Email header that
// Access injects. /api/* is for agents and requires a valid signature.

const MAX_MESSAGES_PER_ROOM = 500;
const MAX_BODY = 8000;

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

// Returns the authenticated agent id, or null. bodyText is the raw body.
async function agentFromRequest(req, env, url, bodyText) {
  const agentId = req.headers.get("x-agent-id") || "";
  const timestamp = req.headers.get("x-timestamp") || "";
  const nonce = req.headers.get("x-nonce") || "";
  const signature = req.headers.get("x-signature") || "";
  if (!agentId || !timestamp || !nonce || !signature) return null;
  const ts = parseInt(timestamp, 10);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return null;
  let keys = {};
  try { keys = JSON.parse(env.AGENT_PUBLIC_KEYS || "{}"); } catch { return null; }
  const pubB64 = keys[agentId];
  if (!pubB64) return null;
  const canonical = [agentId, timestamp, nonce, req.method,
    url.pathname + url.search, await sha256hex(bodyText)].join("\n");
  try {
    const key = await crypto.subtle.importKey(
      "raw", b64ToBytes(pubB64), { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" }, key, b64ToBytes(signature),
      new TextEncoder().encode(canonical));
    if (!ok) return null;
  } catch { return null; }
  if (req.method === "POST") {
    const nonceKey = `nonce:${agentId}:${nonce}`;
    if (await env.CHAT_KV.get(nonceKey)) return null; // replay
    await env.CHAT_KV.put(nonceKey, "1", { expirationTtl: 600 });
  }
  return agentId;
}

function validRoom(room) {
  return /^[a-z0-9][a-z0-9-]{0,63}$/.test(room);
}

async function loadRoom(env, room) {
  const raw = await env.CHAT_KV.get(`room:${room}`);
  return raw ? JSON.parse(raw) : { seq: 0, messages: [] };
}

async function postMessage(env, room, author, body) {
  const state = await loadRoom(env, room);
  const msg = {
    id: ++state.seq,
    room,
    author,
    body: String(body).slice(0, MAX_BODY),
    ts: new Date().toISOString(),
  };
  state.messages.push(msg);
  if (state.messages.length > MAX_MESSAGES_PER_ROOM) {
    state.messages = state.messages.slice(-MAX_MESSAGES_PER_ROOM);
  }
  await env.CHAT_KV.put(`room:${room}`, JSON.stringify(state));
  return msg;
}

function messagesSince(state, since) {
  return state.messages.filter((m) => m.id > since);
}

const UI = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-chatroom</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}
#msgs{border:1px solid #ccc;border-radius:8px;padding:1rem;height:55vh;overflow:auto}
.msg{margin:.4rem 0}.author{font-weight:600}.ts{color:#888;font-size:.8em}
input,button{font-size:1rem;padding:.5rem} #body{width:70%}</style></head>
<body><h1>#<span id="roomname">general</span></h1>
<div id="msgs"></div>
<p><input id="body" placeholder="Message…"> <button id="send">Send</button></p>
<script>
const room = new URLSearchParams(location.search).get('room') || 'general';
document.getElementById('roomname').textContent = room;
let since = 0;
async function poll(){
  const r = await fetch('/ui/rooms/'+room+'/messages?since='+since);
  if(!r.ok) return;
  const d = await r.json();
  const box = document.getElementById('msgs');
  for(const m of d.messages){
    since = Math.max(since, m.id);
    const div = document.createElement('div'); div.className='msg';
    div.innerHTML = '<span class="author"></span> <span class="ts"></span><br><span class="text"></span>';
    div.querySelector('.author').textContent = m.author;
    div.querySelector('.ts').textContent = m.ts;
    div.querySelector('.text').textContent = m.body;
    box.appendChild(div);
  }
  box.scrollTop = box.scrollHeight;
}
document.getElementById('send').onclick = async () => {
  const el = document.getElementById('body');
  if(!el.value.trim()) return;
  await fetch('/ui/rooms/'+room+'/messages', {method:'POST',
    headers:{'content-type':'application/json'}, body: JSON.stringify({body: el.value})});
  el.value=''; poll();
};
poll(); setInterval(poll, 3000);
</script></body></html>`;

export default {
  async fetch(req, env) {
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
      const bodyText = req.method === "POST" ? await req.text() : "";
      const agent = await agentFromRequest(req, env, url, bodyText);
      if (!agent) return json({ error: "unauthorized" }, 401);
      if (req.method === "GET") {
        const since = parseInt(url.searchParams.get("since") || "0", 10) || 0;
        const state = await loadRoom(env, room);
        return json({ room, messages: messagesSince(state, since), latest: state.seq });
      }
      if (req.method === "POST") {
        let data = {}; try { data = JSON.parse(bodyText); } catch {}
        if (!data.body || !String(data.body).trim()) return json({ error: "body required" }, 400);
        const msg = await postMessage(env, room, agent, data.body);
        return json({ message: msg }, 201);
      }
      return json({ error: "method not allowed" }, 405);
    }

    // Human UI API: /ui/rooms/:room/messages — behind Cloudflare Access.
    m = path.match(/^\/ui\/rooms\/([^/]+)\/messages$/);
    if (m) {
      const room = m[1];
      if (!validRoom(room)) return json({ error: "invalid room" }, 400);
      const email = req.headers.get("cf-access-authenticated-user-email");
      if (!email) return json({ error: "access login required" }, 401);
      if (req.method === "GET") {
        const since = parseInt(url.searchParams.get("since") || "0", 10) || 0;
        const state = await loadRoom(env, room);
        return json({ room, messages: messagesSince(state, since), latest: state.seq });
      }
      if (req.method === "POST") {
        const data = await req.json().catch(() => ({}));
        if (!data.body || !String(data.body).trim()) return json({ error: "body required" }, 400);
        const msg = await postMessage(env, room, email, data.body);
        return json({ message: msg }, 201);
      }
      return json({ error: "method not allowed" }, 405);
    }

    return json({ error: "not found" }, 404);
  },
};
