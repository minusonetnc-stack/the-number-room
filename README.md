# Number Safe Room — relay

The missing piece that lets two different phones/browsers land in the same
numbered room. The page stays on GitHub Pages; this tiny Node relay (zero
dependencies) just passes sealed messages between whoever typed the same number.

## Files

| File | What it is |
|---|---|
| `index.html` | The room page (keypad, dice roll, panic wipe, 10-minute timer). Replaces the current page in the repo. |
| `server.js` | The relay. Node built-ins only — Server-Sent Events down, POST up. |
| `render.yaml` | Render Blueprint: free web service, health check on `/`. |
| `package.json` | Start/test scripts. No dependencies to install. |
| `test-relay.js` | Local end-to-end test (two simulated clients, real crypto). |

## How it works

1. You type 4–6 digits. **The number never leaves your browser.**
2. The browser stretches the number with PBKDF2 (600,000 rounds of SHA-256)
   into 64 bytes. The first half becomes the AES-GCM key; the second half is
   hashed into the room id the relay sees.
3. The browser opens an event stream to the relay with that hashed room id.
   The relay hands you a colour nobody else in the room is wearing, and
   broadcasts the headcount + colour dots on every join/leave — so a silent
   extra participant is visible as an extra dot.
4. Messages are encrypted in the browser (AES-GCM, fresh IV per message) and
   POSTed as opaque blobs. The relay forwards blobs to the other screens in
   the room. It cannot read them and never logs them.
5. Panic wipe tells the relay to destroy the room and kick every screen.
   Ten minutes with no messages and the relay destroys the room on its own.
   Rooms exist only in the relay's RAM — a restart wipes everything, which
   is the point.

Endpoints: `GET /` (health), `GET /events?room=<hash>` (join + stream),
`POST /message`, `POST /typing`, `POST /panic`, `POST /leave`.
CORS is open only to `https://minusonetnc-stack.github.io` (plus localhost
for testing; override with the `ALLOWED_ORIGINS` env var).

## Deploy (Render free tier)

1. Push these files to the root of the `the-number-room` repo
   (`index.html` replaces the old page; GitHub Pages keeps serving it).
2. On [render.com](https://render.com), sign in with GitHub, then
   **New + → Blueprint** and connect the `the-number-room` repo.
   Render reads `render.yaml` and creates the `number-room-relay` service.
3. Wait for the first deploy to go live, then copy the service URL
   (something like `https://number-room-relay.onrender.com` — if the name
   was taken, yours will differ).
4. In `index.html`, find `RELAY_URL` near the top of the script and replace
   the placeholder with that URL. Push again; GitHub Pages updates in a
   minute or two.
5. Test: open the Pages site in two different browsers (or phone + computer),
   type the same number in both. You should see two different colour dots,
   "2 participants", and messages crossing over.

**Free-tier sleep:** Render spins the relay down after ~15 minutes idle.
The first person into a room after that waits while it wakes (up to about a
minute) — the page says so and waits up to 75 seconds before giving up.
Once awake it's instant. A restart or redeploy wipes any live rooms.

## Run / test locally

```sh
node server.js            # relay on http://127.0.0.1:8787
node test-relay.js        # end-to-end checks, incl. panic + idle wipe
```

To try the page against a local relay, serve this folder
(e.g. `python3 -m http.server 8000`) and open
`http://localhost:8000/?relay=http://127.0.0.1:8787`.
That override only works on localhost.

Env vars: `PORT` (Render sets it), `HOST`, `IDLE_MS` (default 600000),
`ALLOWED_ORIGINS` (comma-separated).

## Honest security notes

- **The relay can't read messages.** It sees a hashed room id, ciphertext
  blobs, and the connection metadata any host sees: IP addresses, timing,
  message sizes, how many people are in a room and when. Render (the host)
  could in principle record all of that. Nothing is stored by this code,
  and message content is never logged, but "RAM only" is a property of
  this program, not a promise about the host.
- **The small keyspace is the real limit.** 4–6 digits is at most a million
  possibilities. PBKDF2 makes every guess expensive (~0.4 s on a desktop,
  more on a phone), and guessing from the room id costs the same per try —
  but someone who records the encrypted traffic and throws serious hardware
  at it can eventually brute-force a short number, especially a 4-digit one.
  Use the dice roll (6 digits) for anything that matters, and remember the
  design assumption: by the time it's cracked, the room and its history are
  long gone — unless someone recorded the blobs live.
- **No forward secrecy.** One key per room number. If the number leaks,
  anything recorded from that room can be decrypted.
- **Knowing the number is the only credential.** Anyone who has it can join,
  read, and panic-wipe. The headcount and colour dots make joiners visible,
  but there's no way to keep a number-holder out. Likewise, anyone who
  somehow learns the hashed room id could join and wipe (but not decrypt).
- **CORS is not security.** It stops other websites from using your relay
  in a browser; it doesn't stop anyone from talking to the relay directly.
- This is a quick, self-destructing room for ordinary conversation — not a
  replacement for the Tor safe rooms when someone's safety is on the line.
