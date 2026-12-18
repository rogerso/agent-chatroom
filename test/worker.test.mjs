import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { generateKeyPairSync, sign, randomBytes, createHash, createHmac } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import worker, {
  ChatRoom,
  MAX_BODY,
  MAX_MESSAGES_PER_ROOM,
  MAX_REQUEST_BYTES,
  clearJwksCache,
} from "../src/worker.js";
import { runCli } from "../examples/agent.mjs";

// Minimal SQLite-backed Durable Object namespace adapter matching Cloudflare's
// ctx.storage.sql + ctx.storage.transactionSync interface.
function createMockRoomNamespace() {
  const instances = new Map();

  function makeSqlAdapter(db) {
    return {
      exec(query, ...params) {
        const stmt = db.prepare(query);
        const trimmed = query.trim().toUpperCase();
        const returnsRows =
          trimmed.startsWith("SELECT") || trimmed.includes(" RETURNING ");
        const rows = returnsRows ? stmt.all(...params) : (stmt.run(...params), []);
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length !== 1) {
              throw new Error(`Expected 1 row, got ${rows.length}`);
            }
            return rows[0];
          },
          [Symbol.iterator]: () => rows[Symbol.iterator](),
        };
      },
    };
  }

  return {
    idFromName(name) {
      return name;
    },
    get(id) {
      let instance = instances.get(id);
      if (!instance) {
        const db = new DatabaseSync(":memory:");
        const sql = makeSqlAdapter(db);
        const ctx = {
          storage: {
            sql,
            transactionSync(fn) {
              db.exec("BEGIN");
              try {
                const res = fn();
                db.exec("COMMIT");
                return res;
              } catch (err) {
                db.exec("ROLLBACK");
                throw err;
              }
            },
          },
        };
        instance = new ChatRoom(ctx);
        instances.set(id, instance);
      }
      return {
        fetch(input, init) {
          const req = input instanceof Request ? input : new Request(input, init);
          return instance.fetch(req);
        },
      };
    },
  };
}

function makeAgentKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const rawPubB64 = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString(
    "base64",
  );
  return { privateKey, rawPubB64 };
}

function signedAgentRequest({
  baseUrl = "https://chat.example.com",
  path,
  method = "GET",
  agentId,
  privateKey,
  bodyObj,
  rawBody,
  timestamp = String(Math.floor(Date.now() / 1000)),
  nonce = randomBytes(16).toString("hex"),
  extraHeaders = {},
}) {
  const body = rawBody !== undefined ? rawBody : bodyObj ? JSON.stringify(bodyObj) : "";
  const url = new URL(path, baseUrl);
  const bodyHash = createHash("sha256").update(body).digest("hex");
  const canonical = [agentId, timestamp, nonce, method, url.pathname + url.search, bodyHash].join(
    "\n",
  );
  const signature = sign(null, Buffer.from(canonical), privateKey).toString("base64");
  const headers = {
    "x-agent-id": agentId,
    "x-timestamp": timestamp,
    "x-nonce": nonce,
    "x-signature": signature,
    ...extraHeaders,
  };
  if (body) headers["content-type"] = "application/json";
  return new Request(url, {
    method,
    headers,
    body: method === "GET" ? undefined : body,
  });
}

function b64url(input) {
  const buf = typeof input === "string" ? Buffer.from(input) : Buffer.from(input);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function makeAccessRsaKey(kid = "key-1") {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  pubJwk.kid = kid;
  pubJwk.alg = "RS256";
  pubJwk.use = "sig";
  return { privateKey: pair.privateKey, pubJwk };
}

async function signAccessJwt(privateKey, header, payload) {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(`${h}.${p}`),
  );
  return `${h}.${p}.${b64url(new Uint8Array(sig))}`;
}

test("agent API: signed POST, GET, room isolation, and replay rejection", async () => {
  const alice = makeAgentKeypair();
  const bob = makeAgentKeypair();
  const env = {
    CHAT_ROOM: createMockRoomNamespace(),
    AGENT_PUBLIC_KEYS: JSON.stringify({
      alice: alice.rawPubB64,
      bob: bob.rawPubB64,
    }),
  };

  // Post from alice to general (even if body tries to spoof author, server ignores it)
  const nonce = "nonce-replay-test-1234";
  const postReq1 = signedAgentRequest({
    path: "/api/rooms/general/messages",
    method: "POST",
    agentId: "alice",
    privateKey: alice.privateKey,
    bodyObj: { body: "hello bob", author: "spoofed" },
    nonce,
  });
  const res1 = await worker.fetch(postReq1, env);
  assert.equal(res1.status, 201);
  const d1 = await res1.json();
  assert.equal(d1.message.id, 1);
  assert.equal(d1.message.author, "alice");
  assert.equal(d1.message.room, "general");
  assert.equal(d1.message.body, "hello bob");

  // Replaying exact same nonce must be rejected atomically
  const replayReq = signedAgentRequest({
    path: "/api/rooms/general/messages",
    method: "POST",
    agentId: "alice",
    privateKey: alice.privateKey,
    bodyObj: { body: "hello bob", author: "spoofed" },
    nonce,
  });
  const replayRes = await worker.fetch(replayReq, env);
  assert.equal(replayRes.status, 401);

  // Bob posts to another room; rooms remain isolated
  const postOther = signedAgentRequest({
    path: "/api/rooms/tokyo-trip/messages",
    method: "POST",
    agentId: "bob",
    privateKey: bob.privateKey,
    bodyObj: { body: "shinkansen booked" },
  });
  assert.equal((await worker.fetch(postOther, env)).status, 201);

  // Read general with since=0 then since=1
  const read0 = await worker.fetch(
    signedAgentRequest({
      path: "/api/rooms/general/messages?since=0",
      agentId: "bob",
      privateKey: bob.privateKey,
    }),
    env,
  );
  assert.equal(read0.status, 200);
  const g0 = await read0.json();
  assert.equal(g0.latest, 1);
  assert.equal(g0.messages.length, 1);
  assert.equal(g0.messages[0].body, "hello bob");

  const read1 = await worker.fetch(
    signedAgentRequest({
      path: "/api/rooms/general/messages?since=1",
      agentId: "bob",
      privateKey: bob.privateKey,
    }),
    env,
  );
  const g1 = await read1.json();
  assert.equal(g1.latest, 1);
  assert.equal(g1.messages.length, 0);
});

test("agent API: rejects invalid auth, timestamps, nonces, bodies, and oversized payloads", async () => {
  const alice = makeAgentKeypair();
  const env = {
    CHAT_ROOM: createMockRoomNamespace(),
    AGENT_PUBLIC_KEYS: JSON.stringify({ alice: alice.rawPubB64 }),
  };

  // Prototype property agentId
  for (const badAgent of ["toString", "constructor", "__proto__", "unknown"]) {
    const req = signedAgentRequest({
      path: "/api/rooms/general/messages?since=0",
      agentId: badAgent,
      privateKey: alice.privateKey,
    });
    assert.equal((await worker.fetch(req, env)).status, 401);
  }

  // Expired timestamp & non-numeric timestamp
  const oldTs = String(Math.floor(Date.now() / 1000) - 400);
  assert.equal(
    (
      await worker.fetch(
        signedAgentRequest({
          path: "/api/rooms/general/messages",
          agentId: "alice",
          privateKey: alice.privateKey,
          timestamp: oldTs,
        }),
        env,
      )
    ).status,
    401,
  );
  assert.equal(
    (
      await worker.fetch(
        signedAgentRequest({
          path: "/api/rooms/general/messages",
          agentId: "alice",
          privateKey: alice.privateKey,
          timestamp: `${Math.floor(Date.now() / 1000)}abc`,
        }),
        env,
      )
    ).status,
    401,
  );

  // Invalid / overly long nonce
  for (const badNonce of ["short", "a".repeat(200), "bad:nonce:chars"]) {
    const req = signedAgentRequest({
      path: "/api/rooms/general/messages",
      agentId: "alice",
      privateKey: alice.privateKey,
      nonce: badNonce,
    });
    assert.equal((await worker.fetch(req, env)).status, 401);
  }

  // Non-string body, empty body, invalid JSON, too-long body
  for (const badRaw of [
    JSON.stringify({ body: {} }),
    JSON.stringify({ body: 123 }),
    JSON.stringify({ body: "   " }),
    "not-json",
    JSON.stringify({ body: "x".repeat(MAX_BODY + 1) }),
  ]) {
    const req = signedAgentRequest({
      path: "/api/rooms/general/messages",
      method: "POST",
      agentId: "alice",
      privateKey: alice.privateKey,
      rawBody: badRaw,
    });
    assert.equal((await worker.fetch(req, env)).status, 400);
  }

  // Oversized payload (> MAX_REQUEST_BYTES)
  const huge = signedAgentRequest({
    path: "/api/rooms/general/messages",
    method: "POST",
    agentId: "alice",
    privateKey: alice.privateKey,
    rawBody: JSON.stringify({ body: "a".repeat(MAX_REQUEST_BYTES + 100) }),
  });
  assert.equal((await worker.fetch(huge, env)).status, 413);

  // Invalid room & unsupported method
  assert.equal(
    (
      await worker.fetch(
        new Request("https://chat.example.com/api/rooms/BAD_ROOM/messages"),
        env,
      )
    ).status,
    400,
  );
  assert.equal(
    (
      await worker.fetch(
        new Request("https://chat.example.com/api/rooms/general/messages", { method: "DELETE" }),
        env,
      )
    ).status,
    405,
  );
});

test("ChatRoom DO retains only the latest MAX_MESSAGES_PER_ROOM messages", async () => {
  const ns = createMockRoomNamespace();
  const stub = ns.get(ns.idFromName("busy"));

  const total = MAX_MESSAGES_PER_ROOM + 15;
  for (let i = 1; i <= total; i++) {
    const res = await stub.fetch("https://chat-room/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ room: "busy", author: "bot", body: `msg-${i}` }),
    });
    assert.equal(res.status, 201);
  }

  const read = await stub.fetch("https://chat-room/messages?room=busy&since=0");
  const data = await read.json();
  assert.equal(data.latest, total);
  assert.equal(data.messages.length, MAX_MESSAGES_PER_ROOM);
  assert.equal(data.messages[0].id, 16);
  assert.equal(data.messages[0].body, "msg-16");
  assert.equal(data.messages.at(-1).id, total);
});

test("human UI API: fail-closed, RS256 Access JWT verification, key rotation, and CSRF protection", async () => {
  clearJwksCache();
  const ns = createMockRoomNamespace();

  // Fail closed when neither ACCESS_TEAM_DOMAIN/ACCESS_AUD nor TRUST_ACCESS_HEADER is configured
  const unconfigured = await worker.fetch(
    new Request("https://chat.example.com/ui/rooms/general/messages", {
      headers: { "cf-access-authenticated-user-email": "spoof@example.com" },
    }),
    { CHAT_ROOM: ns },
  );
  assert.equal(unconfigured.status, 503);

  // Explicit opt-in TRUST_ACCESS_HEADER works for self-hosted reverse proxies
  const proxyOk = await worker.fetch(
    new Request("https://chat.example.com/ui/rooms/general/messages", {
      headers: { "cf-access-authenticated-user-email": "human@example.com" },
    }),
    { CHAT_ROOM: ns, TRUST_ACCESS_HEADER: "true" },
  );
  assert.equal(proxyOk.status, 200);

  // Cloudflare Access JWT verification
  const k1 = await makeAccessRsaKey("kid-1");
  const k2 = await makeAccessRsaKey("kid-2");
  let activeKeys = [k1.pubJwk];

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url) === "https://myteam.cloudflareaccess.com/cdn-cgi/access/certs") {
      return new Response(JSON.stringify({ keys: activeKeys }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return origFetch(url);
  };

  try {
    const env = {
      CHAT_ROOM: ns,
      ACCESS_TEAM_DOMAIN: "myteam",
      ACCESS_AUD: "aud-123",
    };
    const now = Math.floor(Date.now() / 1000);
    const validJwt = await signAccessJwt(
      k1.privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://myteam.cloudflareaccess.com",
        aud: ["aud-123"],
        email: "alice@example.com",
        exp: now + 300,
      },
    );

    // CSRF checks on POST: text/plain rejected
    const csrfText = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validJwt,
          "content-type": "text/plain",
        },
        body: JSON.stringify({ body: "csrf attempt" }),
      }),
      env,
    );
    assert.equal(csrfText.status, 403);

    // CSRF checks on POST: cross-origin rejected
    const csrfOrigin = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validJwt,
          "content-type": "application/json",
          origin: "https://evil.example.com",
        },
        body: JSON.stringify({ body: "csrf attempt" }),
      }),
      env,
    );
    assert.equal(csrfOrigin.status, 403);

    // Valid same-origin JSON POST succeeds
    const postOk = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": validJwt,
          "content-type": "application/json",
          origin: "https://chat.example.com",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({ body: "hello from human" }),
      }),
      env,
    );
    assert.equal(postOk.status, 201);
    const posted = await postOk.json();
    assert.equal(posted.message.author, "alice@example.com");

    // Wrong audience rejected
    const badAudJwt = await signAccessJwt(
      k1.privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://myteam.cloudflareaccess.com",
        aud: ["wrong-aud"],
        email: "alice@example.com",
        exp: now + 300,
      },
    );
    const badAudRes = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        headers: { "cf-access-jwt-assertion": badAudJwt },
      }),
      env,
    );
    assert.equal(badAudRes.status, 401);

    // Expired JWT rejected
    const expiredJwt = await signAccessJwt(
      k1.privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://myteam.cloudflareaccess.com",
        aud: ["aud-123"],
        email: "alice@example.com",
        exp: now - 10,
      },
    );
    const expRes = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        headers: { "cf-access-jwt-assertion": expiredJwt },
      }),
      env,
    );
    assert.equal(expRes.status, 401);

    // Key rotation: clear cache and serve kid-2
    clearJwksCache();
    activeKeys = [k2.pubJwk];
    const rotatedJwt = await signAccessJwt(
      k2.privateKey,
      { alg: "RS256", kid: "kid-2" },
      {
        iss: "https://myteam.cloudflareaccess.com",
        aud: ["aud-123"],
        email: "bob@example.com",
        exp: now + 300,
      },
    );
    const rotRes = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        headers: { "cf-access-jwt-assertion": rotatedJwt },
      }),
      env,
    );
    assert.equal(rotRes.status, 200);
  } finally {
    globalThis.fetch = origFetch;
    clearJwksCache();
  }
});

test("agent.mjs CLI: keygen, post/read, multi-room check cursor preservation, and HTML error reporting", async () => {
  const cliPath = resolve("examples/agent.mjs");
  const workDir = mkdtempSync(join(tmpdir(), "agent-chatroom-test-"));

  try {
    // keygen creates nested directories and mode 0600 keyfile
    const aliceKey = join(workDir, "nested", "dir", "alice-private.pem");
    const bobKey = join(workDir, "bob-private.pem");
    const aliceOut = execFileSync(process.execPath, [cliPath, "keygen", "alice", aliceKey], {
      encoding: "utf8",
    });
    const bobOut = execFileSync(process.execPath, [cliPath, "keygen", "bob", bobKey], {
      encoding: "utf8",
    });
    const alicePub = aliceOut.match(/public key:\s+(\S+)/)[1];
    const bobPub = bobOut.match(/public key:\s+(\S+)/)[1];
    assert.equal(statSync(aliceKey).mode & 0o777, 0o600);

    // Refuses to overwrite existing keyfile
    assert.throws(() => {
      execFileSync(process.execPath, [cliPath, "keygen", "alice", aliceKey], {
        stdio: "pipe",
      });
    });

    // Wire fetchImpl directly to worker.fetch + SQLite ChatRoom (no sockets needed)
    const env = {
      CHAT_ROOM: createMockRoomNamespace(),
      AGENT_PUBLIC_KEYS: JSON.stringify({ alice: alicePub, bob: bobPub }),
    };
    let returnHtml = false;
    const fetchImpl = async (input, init) => {
      if (returnHtml) {
        return new Response("<html><body>Cloudflare Access Login</body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      return worker.fetch(new Request(input, init), env);
    };

    const stateFile = join(workDir, "cursor.json");
    const run = async (agent, keyfile, room, cliArgs) => {
      const lines = [];
      const errors = [];
      const code = await runCli(
        cliArgs,
        {
          CHATROOM_URL: "https://chat.example.com",
          CHATROOM_AGENT: agent,
          CHATROOM_KEY: keyfile,
          CHATROOM_ROOM: room,
          CHATROOM_STATE: stateFile,
        },
        {
          fetchImpl,
          log: (s) => lines.push(String(s)),
          error: (s) => errors.push(String(s)),
        },
      );
      assert.equal(code, 0, errors.join("\n"));
      return lines.join("\n");
    };

    // Alice posts to room-a and room-b
    const postedA = JSON.parse(await run("alice", aliceKey, "room-a", ["post", "hello", "room", "a"]));
    assert.equal(postedA.body, "hello room a");
    const postedB = JSON.parse(await run("alice", aliceKey, "room-b", ["post", "hello", "room", "b"]));
    assert.equal(postedB.body, "hello room b");

    // Read command works
    const readA = await run("bob", bobKey, "room-a", ["read", "0"]);
    assert.match(readA, /alice: hello room a/);
    assert.match(readA, /latest: 1/);

    // Bob checks room-a -> WAKE
    const checkA1 = await run("bob", bobKey, "room-a", ["check"]);
    assert.match(checkA1, /^WAKE\n/);
    assert.match(checkA1, /alice: hello room a/);

    // Bob checks room-b -> WAKE
    const checkB1 = await run("bob", bobKey, "room-b", ["check"]);
    assert.match(checkB1, /^WAKE\n/);
    assert.match(checkB1, /alice: hello room b/);

    // Cursor file must preserve BOTH room-a and room-b cursors!
    const savedCursor = JSON.parse(readFileSync(stateFile, "utf8"));
    assert.deepEqual(savedCursor, { "room-a": 1, "room-b": 1 });

    // Bob re-checks room-a -> SILENT (not replayed!)
    assert.equal((await run("bob", bobKey, "room-a", ["check"])).trim(), "SILENT");

    // Alice checking her own room-a -> SILENT (own messages filtered)
    assert.equal((await run("alice", aliceKey, "room-a", ["check"])).trim(), "SILENT");

    // HTML login redirect yields a clear error mentioning Access bypass
    returnHtml = true;
    await assert.rejects(
      () => run("bob", bobKey, "room-a", ["read"]),
      /Cloudflare Access bypass/,
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("wake webhooks: each agent except the author is notified", async () => {
  const alice = makeAgentKeypair();
  const grok = makeAgentKeypair();
  const work = makeAgentKeypair();
  const env = {
    CHAT_ROOM: createMockRoomNamespace(),
    TRUST_ACCESS_HEADER: "true",
    AGENT_PUBLIC_KEYS: JSON.stringify({
      alice: alice.rawPubB64,
      "grok-bot": grok.rawPubB64,
      "work-grok-bot": work.rawPubB64,
    }),
    AGENT_WAKE_WEBHOOKS: JSON.stringify({
      "grok-bot": { url: "https://wake.example.test/grok-bot", secret: "wake-secret" },
      "work-grok-bot": { url: "https://wake.example.test/work-grok-bot" },
    }),
  };

  const calls = [];
  const errors = [];
  let canceledBodies = 0;
  const originalFetch = globalThis.fetch;
  const originalConsoleError = console.error;
  console.error = (...args) => errors.push(args.join(" "));
  const makeTrackedResponse = (status = 200) => {
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("ok"));
      },
      cancel() {
        canceledBodies += 1;
      },
    });
    return new Response(stream, { status });
  };
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return makeTrackedResponse(200);
  };

  try {
    // Uses ctx.waitUntil when provided (preserving receiver `this`)
    const waitUntilCtx = {
      tasks: [],
      waitUntil(promise) {
        this.tasks.push(promise);
      },
    };
    const posted = await worker.fetch(
      signedAgentRequest({
        path: "/api/rooms/general/messages",
        method: "POST",
        agentId: "alice",
        privateKey: alice.privateKey,
        bodyObj: { body: "secret room text" },
      }),
      env,
      waitUntilCtx,
    );
    assert.equal(posted.status, 201);
    assert.equal(waitUntilCtx.tasks.length, 1);
    await Promise.all(waitUntilCtx.tasks);
    assert.equal(calls.length, 2);
    assert.equal(canceledBodies, 2);

    const byUrl = Object.fromEntries(calls.map((c) => [c.url, c]));
    assert.ok(byUrl["https://wake.example.test/grok-bot"]);
    assert.ok(byUrl["https://wake.example.test/work-grok-bot"]);

    const grokCall = byUrl["https://wake.example.test/grok-bot"];
    assert.equal(grokCall.init.method, "POST");
    assert.equal(grokCall.init.redirect, "manual");
    assert.ok(grokCall.init.signal instanceof AbortSignal);
    const payload = JSON.parse(grokCall.init.body);
    assert.equal(payload.event, "chatroom.message");
    assert.equal(payload.room, "general");
    assert.equal(payload.author, "alice");
    assert.equal(payload.id, 1);
    assert.equal(payload.body, undefined);
    assert.equal(grokCall.init.body.includes("secret room text"), false);

    const sig = grokCall.init.headers["x-webhook-signature"];
    const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(sig);
    assert.ok(match);
    const hex = createHmac("sha256", "wake-secret")
      .update(`${match[1]}.${grokCall.init.body}`)
      .digest("hex");
    assert.equal(match[2], hex);

    // Unsigned webhook omits x-webhook-signature
    const workCall = byUrl["https://wake.example.test/work-grok-bot"];
    assert.equal(workCall.init.headers["x-webhook-signature"], undefined);
    assert.equal(workCall.init.redirect, "manual");

    // Author is skipped on its own post
    calls.length = 0;
    const ownReq = signedAgentRequest({
      path: "/api/rooms/general/messages",
      method: "POST",
      agentId: "grok-bot",
      privateKey: grok.privateKey,
      bodyObj: { body: "hello from grok-bot" },
    });
    const own = await worker.fetch(ownReq.clone(), env);
    assert.equal(own.status, 201);
    assert.deepEqual(calls.map((c) => c.url), ["https://wake.example.test/work-grok-bot"]);

    // Replayed POST (401) does not fire webhooks
    calls.length = 0;
    const replay = await worker.fetch(ownReq, env);
    assert.equal(replay.status, 401);
    assert.equal(calls.length, 0);

    // Human UI POST wakes all configured agents
    calls.length = 0;
    const uiPost = await worker.fetch(
      new Request("https://chat.example.com/ui/rooms/general/messages", {
        method: "POST",
        headers: {
          "cf-access-authenticated-user-email": "human@example.com",
          "content-type": "application/json",
          origin: "https://chat.example.com",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({ body: "ping from ui" }),
      }),
      env,
    );
    assert.equal(uiPost.status, 201);
    assert.equal(calls.length, 2);
    assert.equal(JSON.parse(calls[0].init.body).author, "human@example.com");

    // Fetch error and non-2xx/redirect status are logged and do not fail the post or other webhooks
    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.endsWith("/grok-bot")) {
        throw new Error("wake down");
      }
      calls.push({ url: s });
      return makeTrackedResponse(302);
    };
    calls.length = 0;
    errors.length = 0;
    const stillPosted = await worker.fetch(
      signedAgentRequest({
        path: "/api/rooms/general/messages",
        method: "POST",
        agentId: "alice",
        privateKey: alice.privateKey,
        bodyObj: { body: "still stored" },
      }),
      env,
    );
    assert.equal(stillPosted.status, 201);
    assert.deepEqual(calls.map((c) => c.url), ["https://wake.example.test/work-grok-bot"]);
    const parsedErrors = errors.map((line) => JSON.parse(line));
    assert.ok(parsedErrors.some((e) => e.event === "wake_webhook_error" && e.agentId === "grok-bot"));
    assert.ok(parsedErrors.some((e) => e.event === "wake_webhook_failed" && e.agentId === "work-grok-bot" && e.status === 302));

    // Malformed AGENT_WAKE_WEBHOOKS logs structured error and does not fail the post
    calls.length = 0;
    errors.length = 0;
    const badCfgRes = await worker.fetch(
      signedAgentRequest({
        path: "/api/rooms/general/messages",
        method: "POST",
        agentId: "alice",
        privateKey: alice.privateKey,
        bodyObj: { body: "bad config test" },
      }),
      { ...env, AGENT_WAKE_WEBHOOKS: "{not-json" },
    );
    assert.equal(badCfgRes.status, 201);
    assert.equal(calls.length, 0);
    assert.ok(errors.map((line) => JSON.parse(line)).some((e) => e.event === "wake_webhooks_invalid_config"));

    // Unset AGENT_WAKE_WEBHOOKS skips webhooks cleanly
    calls.length = 0;
    errors.length = 0;
    const noHooksEnv = { ...env };
    delete noHooksEnv.AGENT_WAKE_WEBHOOKS;
    const unsetRes = await worker.fetch(
      signedAgentRequest({
        path: "/api/rooms/general/messages",
        method: "POST",
        agentId: "alice",
        privateKey: alice.privateKey,
        bodyObj: { body: "unset hooks test" },
      }),
      noHooksEnv,
    );
    assert.equal(unsetRes.status, 201);
    assert.equal(calls.length, 0);
    assert.equal(errors.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalConsoleError;
  }
});
