"use strict";
/*
 * Number Safe Room relay — zero dependencies (Node built-ins only).
 *
 * Transport: Server-Sent Events (server -> client) + POST (client -> server).
 * The server only ever sees:
 *   - a hashed room id (64 hex chars; the room number never leaves the browser)
 *   - opaque encrypted blobs (AES-GCM ciphertext made in the browser)
 *   - connection metadata any host sees (IP, timing, sizes)
 * Rooms live in RAM only. Nothing is written to disk, and message content
 * (even the ciphertext) is never logged.
 */

const http = require("http");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "0.0.0.0";
const IDLE_MS = Number(process.env.IDLE_MS || 10 * 60 * 1000); // 10 quiet minutes
const MAX_BODY = 32 * 1024; // an encrypted 500-char message is ~1 KB; this is generous
const MAX_CLIENTS_PER_ROOM = 64;
const HEARTBEAT_MS = 25 * 1000;

const ALLOWED_ORIGINS = new Set(
  (process.env.ALLOWED_ORIGINS ||
    "https://minusonetnc-stack.github.io,http://localhost:8787,http://127.0.0.1:8787,http://localhost:8000,http://127.0.0.1:8000")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
);

const PALETTE = [
  "#e8a33d", "#4caf7d", "#5b9bd5", "#c77dbb",
  "#e0342b", "#3fc1c9", "#f2ede3", "#9bc53d",
  "#f2795c", "#7d8fe0", "#d5c05b", "#5bd58a",
];

/** roomId -> { clients: Map<clientId, {res, color}>, lastMessageAt, idleTimer } */
const rooms = new Map();

function pickColor(room) {
  const used = new Set([...room.clients.values()].map((c) => c.color));
  for (const color of PALETTE) if (!used.has(color)) return color;
  // Palette exhausted: golden-angle hues stay distinct well past 12 people.
  const hue = Math.round((room.clients.size * 137.508) % 360);
  return `hsl(${hue} 70% 65%)`;
}

function participants(room) {
  return [...room.clients.entries()].map(([id, c]) => ({ id, color: c.color }));
}

function sendEvent(res, event, data) {
  try {
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  } catch {
    /* socket already gone; close handler cleans up */
  }
}

function broadcast(room, event, data, exceptId) {
  for (const [id, client] of room.clients) {
    if (id !== exceptId) sendEvent(client.res, event, data);
  }
}

function destroyRoom(roomId, reason) {
  const room = rooms.get(roomId);
  if (!room) return;
  rooms.delete(roomId);
  clearTimeout(room.idleTimer);
  for (const client of room.clients.values()) {
    sendEvent(client.res, "wipe", { reason });
    try { client.res.end(); } catch { /* already closed */ }
  }
  room.clients.clear();
}

function armIdleTimer(roomId, room) {
  clearTimeout(room.idleTimer);
  room.idleTimer = setTimeout(() => destroyRoom(roomId, "idle"), IDLE_MS);
  if (room.idleTimer.unref) room.idleTimer.unref();
}

function getOrCreateRoom(roomId) {
  let room = rooms.get(roomId);
  if (!room) {
    room = { clients: new Map(), lastMessageAt: Date.now(), idleTimer: null };
    rooms.set(roomId, room);
    armIdleTimer(roomId, room);
  }
  return room;
}

function removeClient(roomId, clientId, announce) {
  const room = rooms.get(roomId);
  if (!room || !room.clients.has(clientId)) return;
  const { color } = room.clients.get(clientId);
  room.clients.delete(clientId);
  if (room.clients.size === 0) {
    clearTimeout(room.idleTimer);
    rooms.delete(roomId);
    return;
  }
  if (announce) {
    broadcast(room, "presence", {
      event: "leave",
      participant: { id: clientId, color },
      participants: participants(room),
      headcount: room.clients.size,
    });
  }
}

function corsHeaders(req) {
  const origin = req.headers.origin;
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function json(res, status, obj, req) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...corsHeaders(req),
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(Object.assign(new Error("invalid JSON"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

const ROOM_ID_RE = /^[0-9a-f]{64}$/;

function requireMember(body) {
  const roomId = String(body.room || "");
  const clientId = String(body.clientId || "");
  if (!ROOM_ID_RE.test(roomId)) return { error: [400, "bad room id"] };
  const room = rooms.get(roomId);
  if (!room) return { error: [404, "room not found"] };
  if (!room.clients.has(clientId)) return { error: [403, "not in room"] };
  return { roomId, clientId, room };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://relay.invalid");

  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders(req));
    res.end();
    return;
  }

  // Health check (also what Render pings).
  if (req.method === "GET" && url.pathname === "/") {
    json(res, 200, { ok: true, service: "number-room-relay" }, req);
    return;
  }

  // Join a room and hold the event stream open.
  if (req.method === "GET" && url.pathname === "/events") {
    const roomId = url.searchParams.get("room") || "";
    if (!ROOM_ID_RE.test(roomId)) {
      json(res, 400, { error: "bad room id" }, req);
      return;
    }
    const room = getOrCreateRoom(roomId);
    if (room.clients.size >= MAX_CLIENTS_PER_ROOM) {
      json(res, 429, { error: "room full" }, req);
      return;
    }
    const clientId = crypto.randomUUID();
    const color = pickColor(room);
    room.clients.set(clientId, { res, color });

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
      ...corsHeaders(req),
    });
    res.write("retry: 3000\n\n");
    sendEvent(res, "hello", {
      id: clientId,
      color,
      participants: participants(room),
      headcount: room.clients.size,
      idleMs: IDLE_MS,
    });
    broadcast(
      room,
      "presence",
      {
        event: "join",
        participant: { id: clientId, color },
        participants: participants(room),
        headcount: room.clients.size,
      },
      clientId
    );

    const heartbeat = setInterval(() => {
      try { res.write(": ping\n\n"); } catch { /* closed */ }
    }, HEARTBEAT_MS);
    if (heartbeat.unref) heartbeat.unref();

    req.on("close", () => {
      clearInterval(heartbeat);
      removeClient(roomId, clientId, true);
    });
    return;
  }

  if (req.method === "POST" && ["/message", "/typing", "/panic", "/leave"].includes(url.pathname)) {
    let body;
    try {
      body = await readBody(req);
    } catch (err) {
      json(res, err.status || 400, { error: err.message }, req);
      return;
    }
    const { roomId, clientId, room, error } = requireMember(body);
    if (error) {
      json(res, error[0], { error: error[1] }, req);
      return;
    }
    const me = room.clients.get(clientId);

    if (url.pathname === "/message") {
      const blob = body.blob;
      // Opaque ciphertext only: { iv: base64, data: base64 }. Never inspected.
      if (
        !blob || typeof blob !== "object" ||
        typeof blob.iv !== "string" || typeof blob.data !== "string" ||
        blob.iv.length > 64 || blob.data.length > 16384
      ) {
        json(res, 400, { error: "bad blob" }, req);
        return;
      }
      room.lastMessageAt = Date.now();
      armIdleTimer(roomId, room);
      broadcast(
        room,
        "message",
        { from: clientId, color: me.color, blob },
        clientId
      );
      json(res, 200, { ok: true, headcount: room.clients.size }, req);
      return;
    }

    if (url.pathname === "/typing") {
      broadcast(room, "typing", { from: clientId, color: me.color }, clientId);
      json(res, 200, { ok: true }, req);
      return;
    }

    if (url.pathname === "/panic") {
      json(res, 200, { ok: true }, req);
      destroyRoom(roomId, "panic");
      return;
    }

    // /leave
    json(res, 200, { ok: true }, req);
    try { me.res.end(); } catch { /* already closed */ }
    removeClient(roomId, clientId, true);
    return;
  }

  json(res, 404, { error: "not found" }, req);
});

server.listen(PORT, HOST, () => {
  console.log(`number-room-relay listening on ${HOST}:${PORT} (idle wipe ${IDLE_MS}ms)`);
});
