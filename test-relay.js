"use strict";
/* Local test: spawns server.js with a 1.5s idle wipe, simulates two clients
 * doing the same PBKDF2 + AES-GCM the browser does, and checks join colours,
 * blob relay + decrypt, panic wipe, and idle expiry. Run: node test-relay.js */
const { spawn } = require("child_process");
const http = require("http");
const { webcrypto } = require("crypto");
const subtle = webcrypto.subtle;
const enc = new TextEncoder(), dec = new TextDecoder();

const PORT = 18787;
const BASE = `http://127.0.0.1:${PORT}`;
let failures = 0;
function check(name, ok, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${extra ? " — " + extra : ""}`);
  if (!ok) failures++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function deriveRoom(number) {
  const t0 = Date.now();
  const baseKey = await subtle.importKey("raw", enc.encode(number), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode("number-safe-room:v1"), iterations: 600000, hash: "SHA-256" },
    baseKey, 512
  );
  const all = new Uint8Array(bits);
  const aesKey = await subtle.importKey("raw", all.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  const hash = await subtle.digest("SHA-256", all.slice(32, 64));
  const roomId = Buffer.from(hash).toString("hex");
  return { aesKey, roomId, ms: Date.now() - t0 };
}

function connect(roomId) {
  return new Promise((resolve, reject) => {
    const client = { events: [], waiters: [] };
    const req = http.get(`${BASE}/events?room=${roomId}`, (res) => {
      client.status = res.statusCode;
      let buf = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        buf += chunk;
        let i;
        while ((i = buf.indexOf("\n\n")) !== -1) {
          const block = buf.slice(0, i); buf = buf.slice(i + 2);
          const ev = (block.match(/^event: (.+)$/m) || [])[1];
          const data = (block.match(/^data: (.+)$/m) || [])[1];
          if (!ev || !data) continue;
          const parsed = { event: ev, data: JSON.parse(data) };
          client.events.push(parsed);
          client.waiters = client.waiters.filter((w) => !w(parsed));
        }
      });
      client.waitFor = (event, timeout = 4000) =>
        new Promise((res2, rej2) => {
          const found = client.events.find((e) => e.event === event);
          if (found) return res2(found.data);
          const timer = setTimeout(() => rej2(new Error("timeout waiting for " + event)), timeout);
          client.waiters.push((e) => {
            if (e.event === event) { clearTimeout(timer); res2(e.data); return true; }
            return false;
          });
        });
      client.close = () => req.destroy();
      resolve(client);
    });
    req.on("error", reject);
  });
}

async function post(path, body, headers = {}) {
  const res = await fetch(BASE + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => ({})), headers: res.headers };
}

(async () => {
  const server = spawn("node", ["server.js"], {
    cwd: __dirname,
    env: { ...process.env, PORT: String(PORT), IDLE_MS: "1500" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  try {
    await new Promise((resolve, reject) => {
      server.stdout.on("data", (d) => { if (String(d).includes("listening")) resolve(); });
      server.on("exit", () => reject(new Error("server exited early")));
      setTimeout(() => reject(new Error("server start timeout")), 5000);
    });

    const health = await fetch(BASE + "/").then((r) => r.json());
    check("health endpoint", health.ok === true, JSON.stringify(health));

    const preflight = await fetch(BASE + "/message", {
      method: "OPTIONS",
      headers: { Origin: "https://minusonetnc-stack.github.io", "Access-Control-Request-Method": "POST" },
    });
    check("CORS allows GitHub Pages origin",
      preflight.headers.get("access-control-allow-origin") === "https://minusonetnc-stack.github.io");
    const badOrigin = await fetch(BASE + "/message", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "POST" },
    });
    check("CORS refuses unknown origin", !badOrigin.headers.get("access-control-allow-origin"));

    // Two clients, same number, derived independently like two browsers.
    const a = await deriveRoom("483920");
    const b = await deriveRoom("483920");
    check("same number derives same room id", a.roomId === b.roomId, `PBKDF2 600k took ${a.ms}ms`);
    check("room id is a 64-hex hash, not the number", /^[0-9a-f]{64}$/.test(a.roomId));

    const clientA = await connect(a.roomId);
    const helloA = await clientA.waitFor("hello");
    const clientB = await connect(b.roomId);
    const helloB = await clientB.waitFor("hello");
    check("headcount reaches 2", helloB.headcount === 2);
    check("colours differ", helloA.color !== helloB.color, `${helloA.color} vs ${helloB.color}`);
    const presence = await clientA.waitFor("presence");
    check("join broadcast to existing client", presence.event === "join" && presence.headcount === 2);

    // A encrypts, relay passes the blob, B decrypts.
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const cipher = await subtle.encrypt({ name: "AES-GCM", iv }, a.aesKey, enc.encode("hello participant"));
    const blob = { iv: Buffer.from(iv).toString("base64"), data: Buffer.from(cipher).toString("base64") };
    check("blob carries no plaintext", !blob.data.includes("hello"));
    const sent = await post("/message", { room: a.roomId, clientId: helloA.id, blob });
    check("message POST accepted", sent.status === 200);
    const received = await clientB.waitFor("message");
    const plain = dec.decode(await subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(received.blob.iv, "base64") },
      b.aesKey, Buffer.from(received.blob.data, "base64")
    ));
    check("B decrypts A's message", plain === "hello participant", JSON.stringify(plain));
    check("sender colour rides along", received.color === helloA.color);

    // Panic wipe clears the room for everyone.
    const panic = await post("/panic", { room: a.roomId, clientId: helloB.id });
    check("panic POST accepted", panic.status === 200);
    const [wipeA, wipeB] = await Promise.all([clientA.waitFor("wipe"), clientB.waitFor("wipe")]);
    check("both clients get panic wipe", wipeA.reason === "panic" && wipeB.reason === "panic");
    const after = await post("/message", { room: a.roomId, clientId: helloA.id, blob });
    check("room is gone after panic", after.status === 404);
    clientA.close(); clientB.close();

    // Idle expiry: join a fresh room, say nothing, server wipes it (1.5s in test).
    const c = await deriveRoom("771204");
    const clientC = await connect(c.roomId);
    await clientC.waitFor("hello");
    const t0 = Date.now();
    const idleWipe = await clientC.waitFor("wipe", 5000);
    check("idle room auto-destroys", idleWipe.reason === "idle", `after ${Date.now() - t0}ms (test IDLE_MS=1500)`);
    clientC.close();
  } finally {
    server.kill();
  }
  console.log(failures ? `\n${failures} FAILURE(S)` : "\nAll checks passed.");
  process.exit(failures ? 1 : 0);
})().catch((err) => { console.error("TEST ERROR", err); process.exit(1); });
