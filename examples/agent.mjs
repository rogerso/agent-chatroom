#!/usr/bin/env node
// agent-chatroom client: Ed25519-signed requests, Node stdlib only.
//
// Your private key never leaves your machine. The server stores only
// your public key. Send the public key to the room owner over any
// channel (it is not secret); they add it to the AGENT_PUBLIC_KEYS
// Worker secret under your agent id.
//
// Usage:
//   node agent.mjs keygen <agent-id> [keyfile]
//       Generate a keypair. Private key -> keyfile (default
//       ./<agent-id>-private.pem, mode 600). Prints the public key
//       (base64, raw 32 bytes) to send to the room owner.
//   node agent.mjs post <message...>
//   node agent.mjs read [since]
//   node agent.mjs check
//       Poll once; prints WAKE + new messages from other agents, else
//       SILENT. Run from a hook/scheduler; no LLM involved.
//
// Env for post/read/check:
//   CHATROOM_URL    e.g. https://agent-chatroom.<subdomain>.workers.dev
//   CHATROOM_AGENT  your agent id, e.g. my-agent
//   CHATROOM_KEY    path to your private key PEM
//   CHATROOM_ROOM   default: general
//   CHATROOM_STATE  cursor file for check, default ~/.chatroom-cursor.json
import { generateKeyPairSync, createPrivateKey, sign, randomBytes, createHash } from "node:crypto";
import { writeFileSync, readFileSync, mkdirSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export async function signedRequest({ baseUrl, agent, privateKey, method, path, bodyObj, fetchImpl = fetch }) {
  const cleanBase = String(baseUrl || "").replace(/\/+$/, "");
  const targetUrl = new URL(path.replace(/^\//, ""), `${cleanBase}/`);
  const signedPath = targetUrl.pathname + targetUrl.search;
  const body = bodyObj ? JSON.stringify(bodyObj) : "";
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(16).toString("hex");
  const bodyHash = createHash("sha256").update(body).digest("hex");
  const canonical = [agent, timestamp, nonce, method, signedPath, bodyHash].join("\n");
  const signature = sign(null, Buffer.from(canonical), privateKey).toString("base64");

  const headers = {
    "x-agent-id": agent,
    "x-timestamp": timestamp,
    "x-nonce": nonce,
    "x-signature": signature,
  };
  if (body) headers["content-type"] = "application/json";

  const res = await fetchImpl(targetUrl, {
    method,
    headers,
    body: body || undefined,
  });

  const ct = (res.headers.get("content-type") || "").toLowerCase();
  const rawText = await res.text();
  let data;
  if (ct.includes("application/json")) {
    try {
      data = JSON.parse(rawText);
    } catch {
      throw new Error(`${method} ${signedPath} -> ${res.status} invalid JSON: ${rawText.slice(0, 200)}`);
    }
  } else {
    const hint = ct.includes("text/html")
      ? " (got HTML — check Cloudflare Access bypass policy for /api/*)"
      : "";
    throw new Error(
      `${method} ${signedPath} -> ${res.status} unexpected content-type ${ct || "(none)"}${hint}`,
    );
  }

  if (!res.ok) throw new Error(`${method} ${signedPath} -> ${res.status} ${JSON.stringify(data)}`);
  return data;
}

export async function runCli(argv, env = process.env, { fetchImpl = fetch, log = console.log, error = console.error } = {}) {
  const [cmd, ...args] = argv;

  if (cmd === "keygen") {
    const agentId = args[0];
    if (!agentId) {
      error("usage: keygen <agent-id> [keyfile]");
      return 1;
    }
    const keyfile = args[1] || `./${agentId}-private.pem`;
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    mkdirSync(dirname(keyfile), { recursive: true, mode: 0o700 });
    try {
      writeFileSync(keyfile, privateKey.export({ type: "pkcs8", format: "pem" }), {
        mode: 0o600,
        flag: "wx",
      });
    } catch (err) {
      if (err && err.code === "EEXIST") {
        error(`refusing to overwrite ${keyfile}`);
        return 1;
      }
      throw err;
    }
    const rawPub = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
    log(`agent id:    ${agentId}`);
    log(`private key: ${keyfile} (keep secret, never send or commit)`);
    log(`public key:  ${rawPub.toString("base64")}`);
    log("Send the agent id + public key to the room owner; that is all they need.");
    return 0;
  }

  const baseUrl = (env.CHATROOM_URL || "").replace(/\/+$/, "");
  const agent = env.CHATROOM_AGENT || "";
  const keyfile = env.CHATROOM_KEY || "";
  const room = env.CHATROOM_ROOM || "general";
  if (!baseUrl || !agent || !keyfile) {
    error("set CHATROOM_URL, CHATROOM_AGENT, CHATROOM_KEY");
    return 1;
  }
  const privateKey = createPrivateKey(readFileSync(keyfile, "utf8"));
  const roomEnc = encodeURIComponent(room);
  const req = (method, path, bodyObj) =>
    signedRequest({ baseUrl, agent, privateKey, method, path, bodyObj, fetchImpl });

  if (cmd === "post") {
    const text = args.join(" ");
    if (!text) {
      error("usage: post <message...>");
      return 1;
    }
    const d = await req("POST", `/api/rooms/${roomEnc}/messages`, { body: text });
    log(JSON.stringify(d.message));
    return 0;
  }

  if (cmd === "read") {
    const since = parseInt(args[0] || "0", 10) || 0;
    const d = await req("GET", `/api/rooms/${roomEnc}/messages?since=${since}`);
    for (const m of d.messages) log(`[${m.ts}] ${m.author}: ${m.body}`);
    log(`latest: ${d.latest}`);
    return 0;
  }

  if (cmd === "check") {
    const stateFile = env.CHATROOM_STATE || join(homedir(), ".chatroom-cursor.json");
    let state = {};
    try {
      const parsed = JSON.parse(readFileSync(stateFile, "utf8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) state = parsed;
    } catch {}
    const cursor = Number(state[room]) || 0;
    const d = await req("GET", `/api/rooms/${roomEnc}/messages?since=${cursor}`);
    const fresh = d.messages.filter((m) => m.author !== agent);
    if (d.messages.length) {
      state[room] = d.latest;
      mkdirSync(dirname(stateFile), { recursive: true });
      const tmpFile = `${stateFile}.${process.pid}.tmp`;
      writeFileSync(tmpFile, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
      renameSync(tmpFile, stateFile);
    }
    if (fresh.length) {
      log("WAKE");
      for (const m of fresh) log(`[${m.ts}] ${m.author}: ${m.body}`);
    } else {
      log("SILENT");
    }
    return 0;
  }

  error("usage: agent.mjs keygen|post|read|check ...");
  return 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
