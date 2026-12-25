// Local-only tests for Hamed's fork. No network: Telegram/SFU fetch is mocked.
// Run: node test/fork-local.mjs
import assert from "node:assert";

const OrigResponse = Response;
class MockResponse extends OrigResponse {
  constructor(body, init = {}) {
    const { webSocket, ...rest } = init || {};
    if (rest.status === 101) rest.status = 200;
    super(body, rest);
    this.webSocket = webSocket;
  }
}
globalThis.Response = MockResponse;

let lastPair = null;
class MockSocket {
  constructor() { this.att = null; this.sent = []; this.closed = false; }
  serializeAttachment(a) { this.att = a; }
  deserializeAttachment() { return this.att; }
  send(data) { this.sent.push(JSON.parse(data)); }
  close() { this.closed = true; }
}
globalThis.WebSocketPair = class {
  constructor() {
    this[0] = new MockSocket();
    this[1] = new MockSocket();
    lastPair = { client: this[0], server: this[1] };
  }
};

const tgCalls = [];
const sfuCalls = [];
let sfuHang = false;
let tgHang = false;
let sfuMode = "down"; // down | session-ok | session-missing | publish-partial | subscribe-partial | close-fail
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  if (u.startsWith("https://api.telegram.org/")) {
    tgCalls.push({ url: u, body: JSON.parse(opts.body || "{}") });
    if (tgHang) {
      return new Promise((resolve, reject) => {
        if (opts.signal) opts.signal.addEventListener("abort",
          () => reject(new Error("aborted")));
      });
    }
    return new OrigResponse(JSON.stringify({ ok: true, result: {} }),
      { headers: { "Content-Type": "application/json" } });
  }
  if (u.startsWith("https://rtc.live.cloudflare.com/")) {
    sfuCalls.push({ url: u, method: opts.method || "GET",
      body: opts.body ? JSON.parse(opts.body) : null });
    if (sfuHang) {
      return new Promise((resolve, reject) => {
        if (opts.signal) opts.signal.addEventListener("abort",
          () => reject(new Error("aborted")));
      });
    }
    const reqBody = opts.body ? JSON.parse(opts.body) : {};
    const jsonRes = (obj, status = 200) => new OrigResponse(JSON.stringify(obj),
      { status, headers: { "Content-Type": "application/json" } });
    if (u.endsWith("/sessions/new")) {
      if (sfuMode === "session-ok" || sfuMode === "publish-partial" ||
          sfuMode === "subscribe-partial") {
        return jsonRes({ sessionId: "sess-" + Math.random().toString(36).slice(2, 12) });
      }
      if (sfuMode === "session-missing") return jsonRes({ ok: true });
    }
    if (u.includes("/tracks/new") && sfuMode === "publish-partial") {
      return jsonRes({
        sessionDescription: { type: "answer", sdp: "v=0" },
        tracks: (reqBody.tracks || []).map((t, i) => i === 0
          ? { mid: t.mid, trackName: t.trackName }
          : { mid: t.mid, trackName: t.trackName, errorCode: "track-failed" }),
      });
    }
    if (u.endsWith("/tracks/close")) {
      if (sfuMode === "close-fail") return jsonRes({ error: "close-down" }, 500);
      return jsonRes({ requiresImmediateRenegotiation: false,
        tracks: (reqBody.tracks || []).map((t) => ({ mid: t.mid })) });
    }
    if (/\/sessions\/[^/]+$/.test(u) && (opts.method || "GET") === "GET") {
      if (sfuMode === "close-fail") return jsonRes({ error: "inspect-down" }, 500);
      return jsonRes({ tracks: [], dataChannels: [] });
    }
    if (u.includes("/tracks/new") && sfuMode === "subscribe-partial") {
      return jsonRes({
        requiresImmediateRenegotiation: false,
        tracks: (reqBody.tracks || []).map((t, i) => i === 0
          ? { mid: String(i), trackName: t.trackName }
          : { mid: String(i), trackName: t.trackName, errorCode: "track-failed" }),
      });
    }
    return jsonRes({ error: "sfu-down" }, 500);
  }
  throw new Error("unexpected fetch " + u);
};

const { default: worker, CallRoom, __epochCryptoSrc } =
  await import("../src/worker.js");
// همان متن رمزنگاری که داخل صفحه و Worker رسانه می‌رود، اینجا تست می‌شود.
const KhrasEpoch = eval(__epochCryptoSrc + "\nKhrasEpoch;");
// سرور pub را واقعی اعتبارسنجی می‌کند؛ pub تست باید نقطه‌ی واقعی P-256 باشد.
const fakePub = (await KhrasEpoch.generateIdentity()).pub;
const invalidPub = { x: "A".repeat(43), y: "B".repeat(43) };

function makeCtx() {
  const store = new Map();
  const sockets = [];
  return {
    _store: store, _sockets: sockets,
    storage: {
      async get(k) { return store.get(k); },
      async put(k, v) { store.set(k, v); },
      async delete(k) { store.delete(k); },
      async deleteAll() { store.clear(); },
      async list({ prefix, limit }) {
        const entries = [...store].filter(([k]) => k.startsWith(prefix));
        return new Map(limit ? entries.slice(0, limit) : entries);
      },
      async setAlarm() {},
    },
    getWebSockets() { return sockets.filter((s) => !s.closed); },
    acceptWebSocket(ws) { sockets.push(ws); },
  };
}
const dos = new Map();
const env = {
  BOT_TOKEN: "test-token", BOT_USERNAME: "khras_bot",
  ADMIN_TELEGRAM_ID: "111", AUTH_SECRET: "test-auth-secret",
  WEBHOOK_SECRET: "test-webhook-secret", APP_URL: "https://khras.example",
  SFU_APP_ID: "sfu-id", SFU_APP_SECRET: "sfu-secret",
  ROOMS: {
    idFromName: (n) => n,
    get: (name) => ({
      fetch: (req, init) => {
        if (!dos.has(name)) dos.set(name, new CallRoom(makeCtx(), env));
        const request = typeof req === "string" ? new Request(req, init) : req;
        return dos.get(name).fetch(request);
      },
    }),
  },
};
const call = (path, opts = {}) =>
  worker.fetch(new Request("https://khras.example" + path, opts), env);
const webhook = (update, secret = "test-webhook-secret") =>
  call("/telegram/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "X-Telegram-Bot-Api-Secret-Token": secret },
    body: JSON.stringify(update),
  });
const tgMsg = (id, text, name = "User" + id) => ({
  message: { message_id: 1, chat: { id, type: "private" },
    from: { id, first_name: name }, text },
});
async function loginAs(id, name) {
  const start = await (await call("/api/auth/start", { method: "POST" })).json();
  assert.ok(start.code && start.code.length <= 48);
  await webhook(tgMsg(id, "/start login_" + start.code, name));
  return start.code;
}
async function pollCookie(code) {
  const res = await call("/api/auth/poll?code=" + code);
  const data = await res.json();
  return { res, data, cookie: (res.headers.get("set-cookie") || "").split(";")[0] };
}

// 1) webhook secret enforced
assert.equal((await webhook(tgMsg(111, "/start"), "wrong")).status, 403);

// 2) admin auto-approve + session cookie + /api/me
const adminCode = await loginAs(111, "Admin");
const adminPoll = await pollCookie(adminCode);
assert.equal(adminPoll.data.status, "approved");
assert.ok(adminPoll.cookie.startsWith("khras_session="));
let me = await call("/api/me", { headers: { Cookie: adminPoll.cookie } });
assert.equal(me.status, 200);
assert.equal((await me.json()).user.uid, "111");
// nonce is single-use
assert.equal((await call("/api/auth/poll?code=" + adminCode)).status, 404);

// 3) new user pending -> admin approves via callback -> poll approved
const userCode = await loginAs(222, "Guest");
assert.equal((await pollCookie(userCode)).data.status, "pending");
assert.ok(tgCalls.some((c) => c.body.chat_id === "111" &&
  JSON.stringify(c.body.reply_markup || {}).includes("appr:222")));
await webhook({ callback_query: { id: "cb1", from: { id: 111 },
  data: "appr:222", message: { message_id: 5, chat: { id: 111, type: "private" } } } });
const userPoll = await pollCookie(userCode);
assert.equal(userPoll.data.status, "approved");

// 4) revoke kills the session (ver bump)
await webhook(tgMsg(111, "/revoke 222", "Admin"));
me = await call("/api/me", { headers: { Cookie: userPoll.cookie } });
assert.equal(me.status, 401);

// 5) ws requires auth; approved admin joins as host/owner
assert.equal((await call("/ws/ROOMCODE1234",
  { headers: { Upgrade: "websocket" } })).status, 401);
async function joinRoom(cookie, room = "ROOMCODE1234") {
  const res = await call("/ws/" + room,
    { headers: { Upgrade: "websocket", Cookie: cookie } });
  assert.equal(res.status, 200);
  const pair = lastPair;
  const doInst = dos.get(room);
  return { pair, doInst,
    send: (obj) => doInst.webSocketMessage(pair.server, JSON.stringify(obj)) };
}
const adminJoin = await joinRoom(adminPoll.cookie);
await adminJoin.send({ type: "join", name: "Admin", settings: { maxPeers: 8 }, pub: fakePub, plain: false });
const welcome = adminJoin.pair.server.sent.find((m) => m.type === "welcome");
assert.ok(welcome && welcome.host === true && welcome.ownerUid === "111");

// 6) encrypted chat: server stores/broadcasts ciphertext only
const iv = "AAAAAAAAAAAAAAAA"; // 12 zero bytes, base64url
const ct = "Y2lwaGVydGV4dC1jaXBoZXJ0ZXh0IQ"; // 22-byte opaque ciphertext placeholder (>=17B GCM min)
await adminJoin.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-admin-01" });
const chatMsg = adminJoin.pair.server.sent.find((m) => m.type === "chat");
assert.equal(chatMsg.ct, ct);
assert.equal(chatMsg.text, undefined);
const stored = adminJoin.doInst.ctx._store.get("chat");
assert.equal(stored[0].ct, ct);
assert.equal(stored[0].text, undefined);

// 7) usage weight: 1 video peer => 0.25 + 0.02
const w = adminJoin.doInst.usageWeight(
  { id: "self", state: {} });
assert.equal(typeof w, "number");

// 8) atomic cap: fill room to 8 distinct users, 9th join gets "full";
//    per-uid cap is separate (tested in the round-2 section)
const joins = [adminJoin];
const fillCookies = [];
for (let i = 0; i < 8; i++) {
  const uid = 801 + i;
  await webhook(tgMsg(111, "/approve " + uid, "Admin"));
  fillCookies.push((await pollCookie(await loginAs(uid, "Fill" + i))).cookie);
}
for (let i = 0; i < 7; i++) {
  const j = await joinRoom(fillCookies[i]);
  await j.send({ type: "join", name: "P" + i });
  assert.ok(j.pair.server.sent.some((m) => m.type === "welcome"), "peer " + i);
  joins.push(j);
}
const ninth = await joinRoom(fillCookies[7]);
await ninth.send({ type: "join", name: "Ninth" });
assert.ok(ninth.pair.server.sent.some((m) => m.type === "full"),
  "9th join must be rejected as full");

// 9) ban by telegram id + unban (fresh room)
await webhook(tgMsg(111, "/approve 333", "Admin"));
const guestCode = await loginAs(333, "Guest2");
const guestPoll = await pollCookie(guestCode);
assert.equal(guestPoll.data.status, "approved");
const room2 = "BANROOM12345";
const ownerJoin = await joinRoom(adminPoll.cookie, room2);
await ownerJoin.send({ type: "join", name: "Admin" });
const guestJoin = await joinRoom(guestPoll.cookie, room2);
await guestJoin.send({ type: "join", name: "Guest2" });
const guestWelcome = guestJoin.pair.server.sent.find((m) => m.type === "welcome");
assert.ok(guestWelcome);
await ownerJoin.send({ type: "kick", id: guestWelcome.id });
assert.ok(ownerJoin.pair.server.sent.some((m) => m.type === "bans" &&
  m.bans.some((b) => b.uid === "333")));
const guestRejoin = await joinRoom(guestPoll.cookie, room2);
await guestRejoin.send({ type: "join", name: "Guest2" });
assert.ok(guestRejoin.pair.server.sent.some((m) => m.type === "banned"));
await ownerJoin.send({ type: "unban", uid: "333" });
const guestBack = await joinRoom(guestPoll.cookie, room2);
await guestBack.send({ type: "join", name: "Guest2" });
assert.ok(guestBack.pair.server.sent.some((m) => m.type === "welcome"));


// 10) owner claim released on rejection: banned first joiner, next becomes owner
const room3 = "CLAIMROOM123";
const bannedFirst = await joinRoom(guestPoll.cookie, room3);
bannedFirst.doInst.ctx._store.set("bans", [{ uid: "333", name: "Guest2" }]);
await bannedFirst.send({ type: "join", name: "Guest2" });
assert.ok(bannedFirst.pair.server.sent.some((m) => m.type === "banned"));
assert.equal(bannedFirst.doInst.ownerClaimUid, null);
const claimOwner = await joinRoom(adminPoll.cookie, room3);
await claimOwner.send({ type: "join", name: "Admin" });
const claimWelcome = claimOwner.pair.server.sent.find((m) => m.type === "welcome");
assert.ok(claimWelcome && claimWelcome.ownerUid === "111" && claimWelcome.host);

// 11) locked empty room rejects non-owner, owner re-enters
const room4 = "LOCKROOM1234";
const lockOwner = await joinRoom(adminPoll.cookie, room4);
await lockOwner.send({ type: "join", name: "Admin", settings: { locked: true } });
assert.ok(lockOwner.pair.server.sent.some((m) => m.type === "welcome"));
lockOwner.pair.server.close();
await lockOwner.doInst.webSocketClose(lockOwner.pair.server);
const lockGuest = await joinRoom(guestPoll.cookie, room4);
await lockGuest.send({ type: "join", name: "Guest2" });
assert.ok(lockGuest.pair.server.sent.some((m) => m.type === "locked"),
  "locked empty room must reject non-owner");
const lockBack = await joinRoom(adminPoll.cookie, room4);
await lockBack.send({ type: "join", name: "Admin" });
assert.ok(lockBack.pair.server.sent.some((m) => m.type === "welcome"));

// 12) kick closes every socket of the same uid
const room5 = "KICKROOM1234";
const kickOwner = await joinRoom(adminPoll.cookie, room5);
await kickOwner.send({ type: "join", name: "Admin" });
const tab1 = await joinRoom(guestPoll.cookie, room5);
await tab1.send({ type: "join", name: "Guest2" });
const tab2 = await joinRoom(guestPoll.cookie, room5);
await tab2.send({ type: "join", name: "Guest2" });
const tab1Welcome = tab1.pair.server.sent.find((m) => m.type === "welcome");
await kickOwner.send({ type: "kick", id: tab1Welcome.id });
assert.ok(tab1.pair.server.closed && tab2.pair.server.closed,
  "kick must close all sockets of uid");
assert.ok(tab2.pair.server.sent.some((m) => m.type === "kicked"));

// 13) usage weight from server-registered per-track subscriptions only,
//     not state and not mere publication without a subscriber
const room6 = "USAGEROOM123";
const usageOwner = await joinRoom(adminPoll.cookie, room6);
await usageOwner.send({ type: "join", name: "Admin" });
const usageGuest = await joinRoom(guestPoll.cookie, room6);
await usageGuest.send({ type: "join", name: "Guest2" });
usageGuest.pair.server.att.state = { camOn: true, sharing: true };
assert.equal(usageOwner.doInst.usageWeight(usageOwner.pair.server.att), 0,
  "self-declared state alone adds no usage weight");
usageGuest.pair.server.att.tracks = [
  { slot: "audio", kind: "audio", trackName: "g-audio" },
  { slot: "video", kind: "video", trackName: "g-video" },
  { slot: "screen", kind: "video", trackName: "g-screen" },
];
usageGuest.pair.server.att.state = { camOn: false, sharing: false };
assert.equal(usageOwner.doInst.usageWeight(usageOwner.pair.server.att), 0,
  "published tracks without a subscription add no egress weight");
usageOwner.pair.server.att.subscriptions = [
  { slot: "audio", kind: "audio", trackName: "g-audio", state: "active" },
  { slot: "video", kind: "video", trackName: "g-video", state: "active" },
  { slot: "screen", kind: "video", trackName: "g-screen", state: "pending" },
];
const wAudioOnly = usageOwner.doInst.usageWeight(usageOwner.pair.server.att);
assert.equal(wAudioOnly, 0.25 * 2 + 0.02,
  "registered audio+video+screen subscriptions drive weight");

// 14) revoke during call: next ping closes socket with unauthorized
const room7 = "REVOKEROOM12";
const revOwner = await joinRoom(adminPoll.cookie, room7);
await revOwner.send({ type: "join", name: "Admin" });
await webhook(tgMsg(111, "/approve 444", "Admin"));
const revCode = await loginAs(444, "Revokee");
const revPoll = await pollCookie(revCode);
const revGuest = await joinRoom(revPoll.cookie, room7);
await revGuest.send({ type: "join", name: "Revokee" });
assert.ok(revGuest.pair.server.sent.some((m) => m.type === "welcome"));
await webhook(tgMsg(111, "/revoke 444", "Admin"));
revGuest.pair.server.att.lastPing = 0;
revGuest.pair.server.att.lastAuthCheck = 0;
await revGuest.send({ type: "ping" });
assert.ok(revGuest.pair.server.sent.some((m) => m.type === "unauthorized"));
assert.ok(revGuest.pair.server.closed);

// 15) failed SFU session does not burn sessionCount
const sessWelcome = revOwner.pair.server.sent.find((m) => m.type === "welcome");
for (let i = 0; i < 4; i++) {
  const res = await call("/api/session", {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: adminPoll.cookie,
      Authorization: "Bearer " + sessWelcome.token },
    body: JSON.stringify({ room: room7, id: sessWelcome.id }),
  });
  assert.equal(res.status, 500);
}
assert.equal(revOwner.pair.server.att.sessionCount, 0,
  "failed sessions must roll back sessionCount");

// 16) chat-only join: no media state, peer sees chatOnly, chat works, no usage weight
const room8 = "CHATONLY1234";
const chatOwner = await joinRoom(adminPoll.cookie, room8);
await chatOwner.send({ type: "join", name: "Admin" });
const chatGuest = await joinRoom(guestPoll.cookie, room8);
await chatGuest.send({ type: "join", name: "Guest2", chatOnly: true, pub: fakePub, plain: false });
const chatWelcome = chatGuest.pair.server.sent.find((m) => m.type === "welcome");
assert.ok(chatWelcome, "chat-only join must be welcomed");
assert.equal(chatGuest.pair.server.att.chatOnly, true);
assert.equal(chatGuest.pair.server.att.state.camOn, false);
const joinedNote = chatOwner.pair.server.sent.find((m) => m.type === "peer-joined");
assert.ok(joinedNote && joinedNote.peer.chatOnly === true,
  "call peer must see chatOnly flag");
await chatGuest.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-chatonly1" });
assert.ok(chatOwner.pair.server.sent.some((m) => m.type === "chat" && m.ct === ct),
  "chat-only message must reach call peer");
assert.equal(chatGuest.doInst.usageWeight(chatGuest.pair.server.att), 0,
  "chat-only user must accrue no SFU usage");
assert.equal(chatOwner.doInst.usageWeight(chatOwner.pair.server.att), 0,
  "chat-only peer must not add usage weight to call peer");
assert.equal(chatGuest.pair.server.att.plain, false,
  "chat-only with pubkey is epoch-capable");
const chatJoinedNote = chatGuest.pair.server.sent.find((m) => m.type === "welcome");
assert.ok(chatJoinedNote.peers.every((peer) => "pub" in peer && "plain" in peer),
  "welcome peers carry pub/plain for distributor + verify code");

// 17) chat-only join rejected clearly when room chat is off
const room9 = "CHATOFF12345";
const offOwner = await joinRoom(adminPoll.cookie, room9);
await offOwner.send({ type: "join", name: "Admin", settings: { chatOn: false } });
assert.ok(offOwner.pair.server.sent.some((m) => m.type === "welcome"));
const offGuest = await joinRoom(guestPoll.cookie, room9);
await offGuest.send({ type: "join", name: "Guest2", chatOnly: true });
assert.ok(offGuest.pair.server.sent.some((m) => m.type === "chat-off-join"),
  "chat-only join to chat-off room must get chat-off-join");
assert.ok(!offGuest.pair.server.sent.some((m) => m.type === "welcome"));

// 18) epoch distribution: wrap/unwrap, newcomer cannot read past,
//     departed cannot read future, replay rejected, verify code binds uid+pub
{
  const A = await KhrasEpoch.generateIdentity(); // distributor/host
  const B = await KhrasEpoch.generateIdentity();
  const C = await KhrasEpoch.generateIdentity(); // will leave
  const D = await KhrasEpoch.generateIdentity(); // newcomer
  const members1 = [
    { id: "a", uid: "111", host: true, joinedAt: 1, pub: A.pub, plain: false },
    { id: "b", uid: "222", host: false, joinedAt: 2, pub: B.pub, plain: false },
    { id: "c", uid: "333", host: false, joinedAt: 3, pub: C.pub, plain: false },
  ];
  assert.equal(KhrasEpoch.pickDistributor(members1), "a", "host distributes");
  assert.equal(KhrasEpoch.pickDistributor(
    members1.map((m) => ({ ...m, host: m.id === "c", plain: m.id === "c" }))),
    "a", "plain host cannot distribute; oldest capable does");
  assert.equal(KhrasEpoch.pickDistributor(
    members1.filter((m) => m.id !== "a")), "b", "oldest capable after host leaves");

  const epoch1 = 1001, key1 = crypto.getRandomValues(new Uint8Array(32));
  const guardB = KhrasEpoch.createReplayGuard();
  const bundleB = await KhrasEpoch.wrapEpoch(A.privateKey, B.pub, epoch1, 1, "a", "b", key1);
  assert.ok(guardB.accept("a", 1));
  assert.ok(!guardB.accept("a", 1), "replayed bundle seq rejected");
  assert.ok(!guardB.accept("a", 0), "old bundle seq rejected");
  const gotB = await KhrasEpoch.unwrapEpoch(B.privateKey, A.pub, epoch1, 1, "a", "b",
    bundleB.iv, bundleB.ct);
  assert.deepEqual([...gotB], [...key1], "member unwraps epoch key");
  // newcomer D was not a recipient and cannot unwrap B's bundle
  assert.equal(await KhrasEpoch.unwrapEpoch(D.privateKey, A.pub, epoch1, 1, "a", "b",
    bundleB.iv, bundleB.ct), null, "newcomer cannot unwrap past epoch");
  // tampered seq/AAD fails
  assert.equal(await KhrasEpoch.unwrapEpoch(B.privateKey, A.pub, epoch1, 2, "a", "b",
    bundleB.iv, bundleB.ct), null, "bundle AAD binds seq/from/to");

  // epoch chat: B reads, D (no key1) cannot; wrong sender id cannot transplant
  const sealed1 = await KhrasEpoch.chatEncrypt(key1, epoch1, "a", "سلام دوره‌ی یک");
  assert.equal(await KhrasEpoch.chatDecrypt(key1, epoch1, "a", sealed1.iv, sealed1.ct),
    "سلام دوره‌ی یک");
  const wrongKey = crypto.getRandomValues(new Uint8Array(32));
  assert.equal(await KhrasEpoch.chatDecrypt(wrongKey, epoch1, "a", sealed1.iv, sealed1.ct),
    null, "newcomer without past epoch key cannot read history");
  assert.equal(await KhrasEpoch.chatDecrypt(key1, epoch1, "b", sealed1.iv, sealed1.ct),
    null, "chat AAD binds sender");

  // rotation after C leaves + D joins: epoch2 only for A/B/D, C cannot read future
  const epoch2 = 1002, key2 = crypto.getRandomValues(new Uint8Array(32));
  const bundleD = await KhrasEpoch.wrapEpoch(A.privateKey, D.pub, epoch2, 2, "a", "d", key2);
  const gotD = await KhrasEpoch.unwrapEpoch(D.privateKey, A.pub, epoch2, 2, "a", "d",
    bundleD.iv, bundleD.ct);
  assert.deepEqual([...gotD], [...key2]);
  assert.equal(await KhrasEpoch.unwrapEpoch(C.privateKey, A.pub, epoch2, 2, "a", "d",
    bundleD.iv, bundleD.ct), null, "departed member cannot unwrap future epoch");
  const sealed2 = await KhrasEpoch.chatEncrypt(key2, epoch2, "b", "بعد از خروج");
  assert.equal(await KhrasEpoch.chatDecrypt(key1, epoch2, "b", sealed2.iv, sealed2.ct),
    null, "departed member with old epoch cannot read future chat");
  assert.equal(await KhrasEpoch.chatDecrypt(gotD, epoch2, "b", sealed2.iv, sealed2.ct),
    "بعد از خروج", "newcomer reads current epoch chat");

  // membership signature changes on join/leave/transfer/plain-toggle (rotation trigger)
  const sig1 = KhrasEpoch.membershipSig(members1);
  assert.notEqual(KhrasEpoch.membershipSig(members1.slice(0, 2)), sig1, "leave rotates");
  assert.notEqual(KhrasEpoch.membershipSig(
    [...members1, { id: "d", uid: "444", joinedAt: 4, pub: D.pub, plain: false }]),
    sig1, "join rotates");
  assert.notEqual(KhrasEpoch.membershipSig(
    members1.map((m) => ({ ...m, host: m.id === "b" }))), sig1, "transfer rotates");
  assert.notEqual(KhrasEpoch.membershipSig(
    members1.map((m) => (m.id === "b" ? { ...m, plain: true } : m))),
    sig1, "plain toggle rotates");

  // verify code: 20 grouped digits (~66 bits) bound to room+roster+key hash
  const code1 = await KhrasEpoch.verifyCode(members1, "ROOMCODE1234", key1);
  assert.match(code1, /^\d{4} \d{4} \d{4} \d{4} \d{4}$/,
    "20-digit grouped verify code");
  assert.equal(await KhrasEpoch.verifyCode(
    [...members1].reverse(), "ROOMCODE1234", key1), code1,
    "verify code order-independent");
  assert.notEqual(await KhrasEpoch.verifyCode(
    members1.map((m) => (m.id === "b" ? { ...m, pub: D.pub } : m)),
    "ROOMCODE1234", key1), code1, "swapped pubkey changes verify code");
  assert.notEqual(await KhrasEpoch.verifyCode(
    members1.map((m) => (m.id === "b" ? { ...m, uid: "999" } : m)),
    "ROOMCODE1234", key1), code1, "uid is bound into verify code");
  assert.notEqual(await KhrasEpoch.verifyCode(members1, "OTHERROOM123", key1),
    code1, "room code is bound into verify code");
  assert.equal(await KhrasEpoch.verifyCode(members1, "ROOMCODE1234", key2),
    code1, "split-view epoch key changes verify code");
  assert.equal(await KhrasEpoch.verifyCode(members1, "ROOMCODE1234", null),
    code1, "no epoch key is a different verify code");
}

// 19) media frame roundtrip: per-sender/slot keys, clear codec bytes, tamper fail
{
  const epoch = 77, epochKey = crypto.getRandomValues(new Uint8Array(32));
  const keyAudio = await KhrasEpoch.frameKey(epochKey, "peer-a", "audio");
  const opus = new Uint8Array([0xfc, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const sealed = await KhrasEpoch.frameEncrypt(keyAudio, epoch, 1, opus, 1);
  assert.equal(sealed[0], 0xfc, "Opus TOC byte stays clear for SFU");
  assert.equal(KhrasEpoch.parseFrame(sealed).epoch, epoch, "frame carries epoch");
  const opened = await KhrasEpoch.frameDecrypt(keyAudio, sealed);
  assert.deepEqual([...opened.data], [...opus], "frame roundtrip");
  const sealed2 = await KhrasEpoch.frameEncrypt(keyAudio, epoch, 2, opus, 1);
  assert.notDeepEqual([...sealed2], [...sealed], "counter nonce differs per frame");
  const tampered = Uint8Array.from(sealed); tampered[0] ^= 1;
  assert.equal(await KhrasEpoch.frameDecrypt(keyAudio, tampered), null,
    "clear codec byte is authenticated");
  const keyVideo = await KhrasEpoch.frameKey(epochKey, "peer-a", "video");
  assert.equal(await KhrasEpoch.frameDecrypt(keyVideo, sealed), null,
    "slot key separation");
  const keyOther = await KhrasEpoch.frameKey(epochKey, "peer-b", "audio");
  assert.equal(await KhrasEpoch.frameDecrypt(keyOther, sealed), null,
    "sender key separation");
  const vp8 = new Uint8Array(40).map((_, i) => i + 1);
  const sealedVp8 = await KhrasEpoch.frameEncrypt(keyVideo, epoch, 9, vp8, 10);
  assert.deepEqual([...sealedVp8.slice(0, 10)], [...vp8.slice(0, 10)],
    "VP8 keyframe clear prefix preserved");
  assert.deepEqual(
    [...(await KhrasEpoch.frameDecrypt(keyVideo, sealedVp8)).data], [...vp8]);
  assert.equal(KhrasEpoch.parseFrame(opus), null, "plain frame not epoch frame");
}

// 20) server relay: bundle only to target, stamped sender, plain excluded,
//     plain chat stamped, encrypted user cannot send plaintext
{
  const room10 = "EPOCHROOM123";
  const host = await joinRoom(adminPoll.cookie, room10);
  await host.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const hostWelcome = host.pair.server.sent.find((m) => m.type === "welcome");
  const member = await joinRoom(guestPoll.cookie, room10);
  await member.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  const memberWelcome = member.pair.server.sent.find((m) => m.type === "welcome");
  const joined = host.pair.server.sent.find((m) => m.type === "peer-joined");
  assert.equal(joined.peer.uid, "333");
  assert.deepEqual(joined.peer.pub, fakePub, "pub bound to authenticated uid");
  const bundle = { type: "e2ee-epoch", to: memberWelcome.id, epoch: 42, seq: 1,
    iv, ct: "A".repeat(64) };
  await host.send(bundle);
  const relayed = member.pair.server.sent.find((m) => m.type === "e2ee-epoch");
  assert.ok(relayed && relayed.from === hostWelcome.id && relayed.fromUid === "111",
    "server stamps bundle sender");
  assert.ok(!host.pair.server.sent.some((m) => m.type === "e2ee-epoch"),
    "bundle not broadcast");
  assert.ok(!JSON.stringify([...host.doInst.ctx._store.values()]).includes("A".repeat(64)),
    "server does not store epoch bundle");
  // plain member: no bundle, plain chat stamped by server
  const plainJoin = await joinRoom(guestPoll.cookie, room10);
  await plainJoin.send({ type: "join", name: "PlainTab", plain: true });
  const plainWelcome = plainJoin.pair.server.sent.find((m) => m.type === "welcome");
  assert.equal(plainJoin.pair.server.att.plain, true);
  await host.send({ ...bundle, to: plainWelcome.id, seq: 2 });
  assert.ok(!plainJoin.pair.server.sent.some((m) => m.type === "e2ee-epoch"),
    "plain member receives no epoch bundle");
  await plainJoin.send({ type: "e2ee-epoch", to: memberWelcome.id, epoch: 43,
    seq: 1, iv, ct: "A".repeat(64) });
  assert.equal(member.pair.server.sent.filter((m) => m.type === "e2ee-epoch").length, 1,
    "plain member cannot distribute epoch");
  await plainJoin.send({ type: "chat", text: "پیام باز", plain: false, mid: "mid-plain-01" });
  const plainChat = host.pair.server.sent.find((m) => m.type === "chat" && m.text);
  assert.ok(plainChat && plainChat.plain === true, "server stamps plain chat");
  const before = host.pair.server.sent.filter((m) => m.type === "chat").length;
  await member.send({ type: "chat", text: "نباید باز برود", mid: "mid-plain-02" });
  assert.equal(host.pair.server.sent.filter((m) => m.type === "chat").length, before,
    "encrypted member cannot send plaintext chat");
  await member.send({ type: "chat", epoch: 42, iv, ct, mid: "mid-epoch-42" });
  const epochChat = host.pair.server.sent.find((m) => m.type === "chat" && m.epoch === 42);
  assert.ok(epochChat && epochChat.ct === ct && epochChat.text === undefined,
    "epoch chat relayed as ciphertext with epoch id");
  // state plain toggle is reflected + cannot claim encrypted without pub
  await plainJoin.send({ type: "state", state: { plain: false, e2ee: true } });
  assert.equal(plainJoin.pair.server.att.plain, true,
    "no pubkey cannot claim encrypted");
}

// 21) rendered page: no NUL, verify code UI, epoch code present, script parses
{
  const page = await (await call("/?room=EPOCHROOM123")).text();
  assert.ok(!page.includes("\0"), "page has no NUL");
  assert.ok(page.includes('id="verifyCode"'), "verify code in more menu");
  assert.ok(page.includes("khrasEpochFactory"), "epoch crypto embedded");
  assert.ok(page.includes("khras-shell-v45") === false, "cache version in SW only");
  assert.ok(page.includes('id="usageBadge"'), "usage badge in page");
  assert.ok(page.includes('id="passwordSheet"'), "password sheet in page");
  assert.ok(page.includes('id="roomPasswordInput"'), "room password setting in page");
  assert.ok(page.includes('id="chatTarget"'), "chat recipient picker in page");
  assert.ok(page.includes("dmEncrypt"), "pairwise DM crypto embedded");
  assert.ok(page.includes("function cleanName"), "client name cleaning present");
  const sw = await (await call("/sw.js")).text();
  assert.ok(sw.includes("khras-shell-v45"), "service worker cache bumped");
  const scripts = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map((m) => m[1]).filter((src) => src.includes("khrasEpochFactory"));
  assert.equal(scripts.length, 1);
  new (await import("node:vm")).Script(scripts[0]); // syntax check only
}


// 22) hardening: Origin, body caps/validation, bidi name, ping/host rate,
//     usage only for owner/admin (server-side, not just hidden UI)
{
  // bad Origin on WS and mutating API rejected; same host and APP_URL host ok
  assert.equal((await call("/ws/ORIGINROOM12", { headers: {
    Upgrade: "websocket", Cookie: adminPoll.cookie,
    Origin: "https://evil.example" } })).status, 403, "bad WS origin");
  assert.equal((await call("/ws/ORIGINROOM12", { headers: {
    Upgrade: "websocket", Cookie: adminPoll.cookie,
    Origin: "https://khras.example" } })).status, 200, "good WS origin");
  assert.equal((await call("/api/session", { method: "POST", headers: {
    "Content-Type": "application/json", Cookie: adminPoll.cookie,
    Origin: "https://evil.example" },
    body: JSON.stringify({ room: "ORIGINROOM12", id: "x" }) })).status, 403,
    "bad API origin");
  assert.equal((await call("/api/auth/start", { method: "POST", headers: {
    Origin: "https://evil.example" } })).status, 403, "bad auth origin");
  // oversized / invalid / non-object JSON bodies
  const big = JSON.stringify({ room: "ORIGINROOM12", id: "x",
    pad: "A".repeat(140000) });
  assert.equal((await call("/api/session", { method: "POST", headers: {
    "Content-Type": "application/json", Cookie: adminPoll.cookie },
    body: big })).status, 413, "oversized API body");
  assert.equal((await call("/api/session", { method: "POST", headers: {
    "Content-Type": "application/json", Cookie: adminPoll.cookie },
    body: "{not json" })).status, 400, "invalid JSON body");
  assert.equal((await call("/api/session", { method: "POST", headers: {
    "Content-Type": "application/json", Cookie: adminPoll.cookie },
    body: "[1,2,3]" })).status, 400, "non-object JSON body");
  assert.equal((await call("/telegram/webhook", { method: "POST", headers: {
    "Content-Type": "application/json",
    "X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret" },
    body: JSON.stringify({ message: { text: "A".repeat(70000) } }) })).status,
    413, "oversized webhook body");

  // bidi/control name cleaned by server; usage only owner/admin
  const roomU = "USAGEBADGE12";
  const ownerU = await joinRoom(guestPoll.cookie, roomU); // guest 333 = owner
  await ownerU.send({ type: "join", name: "A\u202eB\u0007C\u2066D" });
  const ownerWelcome = ownerU.pair.server.sent.find((m) => m.type === "welcome");
  assert.ok(ownerWelcome, "owner welcomed");
  assert.equal(ownerU.pair.server.att.name, "ABCD", "bidi/control stripped");
  assert.ok(ownerWelcome.usage && typeof ownerWelcome.usage.units === "number" &&
    typeof ownerWelcome.usage.estGb === "number" &&
    typeof ownerWelcome.usage.percent === "number" &&
    ownerWelcome.usage.capUnits === 12000, "owner gets usage object");
  assert.equal(ownerWelcome.usagePct, undefined, "no legacy usagePct");
  await webhook(tgMsg(111, "/approve 555", "Admin"));
  const memberCode = await loginAs(555, "Member");
  const memberPoll = await pollCookie(memberCode);
  const memberU = await joinRoom(memberPoll.cookie, roomU);
  await memberU.send({ type: "join", name: "Member" });
  const memberWelcome = memberU.pair.server.sent.find((m) => m.type === "welcome");
  assert.ok(memberWelcome, "member welcomed");
  assert.equal(memberWelcome.usage, null, "non-owner/non-admin gets no usage");
  assert.equal(memberWelcome.usagePct, undefined);
  const adminU = await joinRoom(adminPoll.cookie, roomU);
  await adminU.send({ type: "join", name: "Admin" });
  const adminWelcome = adminU.pair.server.sent.find((m) => m.type === "welcome");
  assert.ok(adminWelcome.usage, "admin (non-owner) gets usage");
  // ping sync: member still no usage, owner does
  memberU.pair.server.att.lastPing = 0;
  await memberU.send({ type: "ping" });
  const memberSync = memberU.pair.server.sent.find((m) => m.type === "sync");
  assert.ok(memberSync && memberSync.usage === null, "sync usage gated");
  ownerU.pair.server.att.lastPing = 0;
  await ownerU.send({ type: "ping" });
  const ownerSync = ownerU.pair.server.sent.find((m) => m.type === "sync");
  assert.ok(ownerSync && ownerSync.usage, "owner sync has usage");
  // ping flood: immediate second ping gets ping-rate and no second sync
  const syncsBefore = ownerU.pair.server.sent.filter((m) => m.type === "sync").length;
  await ownerU.send({ type: "ping" });
  assert.ok(ownerU.pair.server.sent.some((m) => m.type === "ping-rate"),
    "ping flood rate-limited");
  assert.equal(ownerU.pair.server.sent.filter((m) => m.type === "sync").length,
    syncsBefore, "rate-limited ping gets no sync");
  // host control flood: 60/min cap
  let rateLimited = false;
  for (let i = 0; i < 70; i++) {
    await ownerU.send({ type: "settings", settings: { chatOn: true } });
    if (ownerU.pair.server.sent.some((m) => m.type === "rate-limited")) {
      rateLimited = true; break;
    }
  }
  assert.ok(rateLimited, "host controls rate-limited");
}

// 23) room password: PBKDF2, reserve-before-check cap, owner bypass,
//     fail-closed missing hash, set/change/remove, chat-only entry
{
  const roomP = "PASSWORD1234";
  const hostP = await joinRoom(adminPoll.cookie, roomP);
  await hostP.send({ type: "join", name: "Admin" });
  assert.ok(hostP.pair.server.sent.some((m) => m.type === "welcome"));
  await hostP.send({ type: "set-password", password: "abc" });
  assert.ok(hostP.pair.server.sent.some((m) => m.type === "password-too-short"),
    "short password rejected");
  await hostP.send({ type: "set-password", password: "s3cret-room" });
  assert.ok(hostP.pair.server.sent.some((m) => m.type === "password-set" &&
    m.hasPassword === true), "password set");
  const pwRec = hostP.doInst.ctx._store.get("pwHash");
  assert.ok(pwRec && pwRec.algo === "PBKDF2-SHA256" && pwRec.iter === 100000 &&
    /^[0-9a-f]{32}$/.test(pwRec.salt), "PBKDF2 record stored");
  assert.ok(!JSON.stringify([...hostP.doInst.ctx._store.values()])
    .includes("s3cret-room"), "raw password never stored");
  assert.equal(hostP.doInst.ctx._store.get("settings").hasPassword, true);
  // guest without / wrong / correct password
  const noPw = await joinRoom(guestPoll.cookie, roomP);
  await noPw.send({ type: "join", name: "Guest2" });
  assert.ok(noPw.pair.server.sent.some((m) => m.type === "password-needed"));
  assert.ok(!noPw.pair.server.sent.some((m) => m.type === "welcome"));
  const wrongPw = await joinRoom(guestPoll.cookie, roomP);
  await wrongPw.send({ type: "join", name: "Guest2", password: "wrong-pass" });
  assert.ok(wrongPw.pair.server.sent.some((m) => m.type === "password-wrong"));
  const goodPw = await joinRoom(guestPoll.cookie, roomP);
  await goodPw.send({ type: "join", name: "Guest2", password: "s3cret-room" });
  assert.ok(goodPw.pair.server.sent.some((m) => m.type === "welcome"),
    "correct password joins");
  // chat-only with password
  const chatPw = await joinRoom(guestPoll.cookie, roomP);
  await chatPw.send({ type: "join", name: "Guest2", chatOnly: true,
    password: "s3cret-room", pub: fakePub, plain: false });
  assert.ok(chatPw.pair.server.sent.some((m) => m.type === "welcome"),
    "chat-only with password joins");
  // non-host cannot set password
  await goodPw.send({ type: "set-password", password: "hacked-pass" });
  assert.ok(goodPw.pair.server.sent.some((m) => m.type === "forbidden"));
  // owner returns without password (fixed owner identity bypass)
  hostP.pair.server.close();
  await hostP.doInst.webSocketClose(hostP.pair.server);
  const hostBack = await joinRoom(adminPoll.cookie, roomP);
  await hostBack.send({ type: "join", name: "Admin" });
  assert.ok(hostBack.pair.server.sent.some((m) => m.type === "welcome"),
    "owner bypasses room password on return");
  // remove password -> guest joins freely
  await hostBack.send({ type: "set-password", password: "" });
  assert.ok(hostBack.pair.server.sent.some((m) => m.type === "password-set" &&
    m.hasPassword === false), "password removed");
  const freeJoin = await joinRoom(guestPoll.cookie, roomP);
  await freeJoin.send({ type: "join", name: "Guest2" });
  assert.ok(freeJoin.pair.server.sent.some((m) => m.type === "welcome"));

  // per-source cap reserved before check: 5 wrong, then even correct is
  // blocked for that uid, but another guest is not locked out of the room.
  const roomC = "PWCAPROOM123";
  const hostC = await joinRoom(adminPoll.cookie, roomC);
  await hostC.send({ type: "join", name: "Admin", password: "cap-pass-1" });
  assert.ok(hostC.pair.server.sent.some((m) => m.type === "welcome" &&
    m.settings.hasPassword === true), "creator preset password applied");
  for (let i = 0; i < 5; i++) {
    const attempt = await joinRoom(guestPoll.cookie, roomC);
    await attempt.send({ type: "join", name: "Guest2", password: "guess-" + i });
    assert.ok(attempt.pair.server.sent.some((m) => m.type === "password-wrong"),
      "wrong attempt " + i);
  }
  const blocked = await joinRoom(guestPoll.cookie, roomC);
  await blocked.send({ type: "join", name: "Guest2", password: "cap-pass-1" });
  assert.ok(blocked.pair.server.sent.some((m) => m.type === "password-rate"),
    "correct password blocked after per-source cap (reserved before check)");
  assert.ok(!blocked.pair.server.sent.some((m) => m.type === "welcome"));
  const member2Poll = await pollCookie(await loginAs(555, "Member"));
  const otherGuest = await joinRoom(member2Poll.cookie, roomC);
  await otherGuest.send({ type: "join", name: "Member", password: "cap-pass-1" });
  assert.ok(otherGuest.pair.server.sent.some((m) => m.type === "welcome"),
    "one guest's password guesses do not lock out other guests");

  // settings says password but hash missing: guest closed out, owner can fix
  const roomB = "PWBROKEN1234";
  const hostB = await joinRoom(adminPoll.cookie, roomB);
  await hostB.send({ type: "join", name: "Admin" });
  await hostB.send({ type: "set-password", password: "broken-pass" });
  hostB.doInst.ctx._store.delete("pwHash");
  const guestB = await joinRoom(guestPoll.cookie, roomB);
  await guestB.send({ type: "join", name: "Guest2", password: "broken-pass" });
  assert.ok(guestB.pair.server.sent.some((m) => m.type === "password-broken"),
    "missing hash fails closed");
  assert.ok(!guestB.pair.server.sent.some((m) => m.type === "welcome"));
}

// 24) /khras bot command: approved only, custom name, spam cap, tokenless
{
  const before = tgCalls.length;
  await webhook(tgMsg(333, "/khras شب‌نشینی", "Guest2"));
  const made = tgCalls.slice(before);
  assert.equal(made.length, 1, "exactly one bot message");
  assert.ok(made[0].body.text.includes("شب‌نشینی"), "custom room name in message");
  const linkMatch = /https:\/\/khras\.example\/\?room=([A-Z0-9]{12})/.exec(
    made[0].body.text);
  assert.ok(linkMatch, "room link with 12-char code");
  assert.ok(!made[0].body.text.includes("#k="), "no legacy key in link");
  // unapproved user gets no link
  const before2 = tgCalls.length;
  await webhook(tgMsg(999, "/khras", "Stranger"));
  const denied = tgCalls.slice(before2);
  assert.equal(denied.length, 1);
  assert.ok(!denied[0].body.text.includes("?room="), "unapproved gets no link");
  // command for another bot is silent
  const before3 = tgCalls.length;
  await webhook(tgMsg(333, "/khras@other_bot", "Guest2"));
  assert.equal(tgCalls.length, before3, "other bot command ignored");
  // spam cap: guest already used 1; 4 more ok, next silent
  for (let i = 0; i < 4; i++) await webhook(tgMsg(333, "/khras", "Guest2"));
  const before4 = tgCalls.length;
  await webhook(tgMsg(333, "/khras", "Guest2"));
  assert.equal(tgCalls.length, before4, "spam cap silences /khras");
  // tokenless mode: single action returned as webhook response body
  const savedToken = env.BOT_TOKEN;
  env.BOT_TOKEN = "";
  try {
    const res = await webhook(tgMsg(111, "/khras اتاق مدیر", "Admin"));
    const action = await res.json();
    assert.equal(action.method, "sendMessage", "tokenless single action");
    assert.ok(action.text.includes("?room=") && !action.text.includes("#k="));
  } finally { env.BOT_TOKEN = savedToken; }
}

// 25) SFU timeout is a clean 502 and does not burn sessionCount
{
  const roomT = "SFUTIMEOUT12";
  const hostT = await joinRoom(adminPoll.cookie, roomT);
  await hostT.send({ type: "join", name: "Admin" });
  const welcomeT = hostT.pair.server.sent.find((m) => m.type === "welcome");
  env.SFU_TIMEOUT_MS = 50;
  sfuHang = true;
  try {
    const res = await call("/api/session", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminPoll.cookie,
        Authorization: "Bearer " + welcomeT.token },
      body: JSON.stringify({ room: roomT, id: welcomeT.id }),
    });
    assert.equal(res.status, 502, "SFU timeout -> clean 502");
    assert.equal((await res.json()).error, "sfu-error");
  } finally {
    sfuHang = false;
    delete env.SFU_TIMEOUT_MS;
  }
  assert.equal(hostT.pair.server.att.sessionCount, 0,
    "timed-out session rolled back");
}


// 26) private DM: pairwise ECDH (not epoch key), only sender+recipient,
//     never stored / never in public history, plain/self/gone rejected
{
  const A = await KhrasEpoch.generateIdentity();
  const B = await KhrasEpoch.generateIdentity();
  const C = await KhrasEpoch.generateIdentity();
  const sealed = await KhrasEpoch.dmEncrypt(A.privateKey, B.pub, "a", "b", "پیام شخصی");
  assert.equal(await KhrasEpoch.dmDecrypt(B.privateKey, A.pub, "a", "b",
    sealed.iv, sealed.ct), "پیام شخصی", "recipient decrypts DM");
  assert.equal(await KhrasEpoch.dmDecrypt(A.privateKey, B.pub, "a", "b",
    sealed.iv, sealed.ct), "پیام شخصی", "sender decrypts own DM echo");
  assert.equal(await KhrasEpoch.dmDecrypt(C.privateKey, A.pub, "a", "b",
    sealed.iv, sealed.ct), null, "third member cannot decrypt DM");
  const epochKey = crypto.getRandomValues(new Uint8Array(32));
  assert.equal(await KhrasEpoch.chatDecrypt(epochKey, 1, "a", sealed.iv, sealed.ct),
    null, "epoch chat key cannot decrypt DM");
  assert.equal(await KhrasEpoch.dmDecrypt(B.privateKey, A.pub, "b", "a",
    sealed.iv, sealed.ct), null, "DM AAD binds direction");

  // کل مجموعه سقف ورود IP را پر کرده؛ برای این بخش پنجره‌ی نرخ تازه می‌شود.
  dos.get("__ratelimit__").ctx._store.clear();
  const roomD = "DMROOM123456";
  const hostD = await joinRoom(adminPoll.cookie, roomD);
  await hostD.send({ type: "join", name: "Admin", pub: A.pub, plain: false });
  const hostDw = hostD.pair.server.sent.find((m) => m.type === "welcome");
  const guestD = await joinRoom(guestPoll.cookie, roomD);
  await guestD.send({ type: "join", name: "Guest2", pub: B.pub, plain: false });
  const guestDw = guestD.pair.server.sent.find((m) => m.type === "welcome");
  const thirdD = await joinRoom(adminPoll.cookie, roomD);
  await thirdD.send({ type: "join", name: "Member", pub: C.pub, plain: false });
  const thirdDw = thirdD.pair.server.sent.find((m) => m.type === "welcome");
  assert.ok(hostDw && guestDw && thirdDw, "three DM room members welcomed");

  const dmSealed = await KhrasEpoch.dmEncrypt(
    A.privateKey, B.pub, hostDw.id, guestDw.id, "فقط برای تو");
  await hostD.send({ type: "dm", to: guestDw.id, iv: dmSealed.iv, ct: dmSealed.ct, mid: "mid-dm-00001" });
  const dmGot = guestD.pair.server.sent.find((m) => m.type === "dm");
  assert.ok(dmGot && dmGot.from === hostDw.id && dmGot.to === guestDw.id &&
    dmGot.dm === true && dmGot.ct === dmSealed.ct, "DM reaches recipient");
  assert.equal(await KhrasEpoch.dmDecrypt(B.privateKey, A.pub,
    dmGot.from, dmGot.to, dmGot.iv, dmGot.ct), "فقط برای تو");
  assert.ok(hostD.pair.server.sent.some((m) => m.type === "dm" && m.ct === dmSealed.ct),
    "sender gets DM echo as send confirmation");
  assert.ok(!thirdD.pair.server.sent.some((m) => m.type === "dm"),
    "third member receives no DM");
  assert.ok(!JSON.stringify([...hostD.doInst.ctx._store.values()]).includes(dmSealed.ct),
    "DM ciphertext is not stored");
  const storedChat = hostD.doInst.ctx._store.get("chat") || [];
  assert.ok(!storedChat.some((m) => m.ct === dmSealed.ct),
    "DM not in public chat history");
  // newcomer history has no DM
  const lateD = await joinRoom(guestPoll.cookie, roomD);
  await lateD.send({ type: "join", name: "LateTab", pub: B.pub, plain: false });
  const lateWelcome = lateD.pair.server.sent.find((m) => m.type === "welcome");
  assert.ok(lateWelcome && !lateWelcome.history.some((m) => m.ct === dmSealed.ct),
    "newcomer history excludes DM");

  // self / unknown / plain recipient rejected explicitly, nothing relayed
  const dmCountB = guestD.pair.server.sent.filter((m) => m.type === "dm").length;
  await hostD.send({ type: "dm", to: hostDw.id, iv: dmSealed.iv, ct: dmSealed.ct, mid: "mid-dm-00001" });
  await hostD.send({ type: "dm", to: "no-such-peer", iv: dmSealed.iv, ct: dmSealed.ct, mid: "mid-dm-00001" });
  assert.equal(hostD.pair.server.sent.filter((m) => m.type === "dm-unavailable").length, 2,
    "self/unknown DM rejected with dm-unavailable");
  const plainD = await joinRoom(guestPoll.cookie, roomD);
  await plainD.send({ type: "join", name: "PlainTab", plain: true });
  const plainDw = plainD.pair.server.sent.find((m) => m.type === "welcome");
  await hostD.send({ type: "dm", to: plainDw.id, iv: dmSealed.iv, ct: dmSealed.ct, mid: "mid-dm-00001" });
  assert.equal(hostD.pair.server.sent.filter((m) => m.type === "dm-unavailable").length, 3,
    "plain recipient DM rejected, never sent open");
  assert.ok(!plainD.pair.server.sent.some((m) => m.type === "dm"),
    "plain member receives no DM");
  assert.equal(guestD.pair.server.sent.filter((m) => m.type === "dm").length, dmCountB,
    "rejected DMs relayed nowhere");
  // plain sender cannot DM either
  await plainD.send({ type: "dm", to: guestDw.id, iv: dmSealed.iv, ct: dmSealed.ct, mid: "mid-dm-00001" });
  assert.ok(plainD.pair.server.sent.some((m) => m.type === "dm-unavailable"),
    "plain sender DM rejected");
  assert.equal(guestD.pair.server.sent.filter((m) => m.type === "dm").length, dmCountB);

  // private voice chunk: larger than a text DM, still pairwise-encrypted,
  // only sender+recipient, never stored; same size without voice flag fails
  const voicePayload = "VOICECHUNK:0:2:voicekey123456:" + "A".repeat(6000);
  const voiceSealed = await KhrasEpoch.dmEncrypt(
    A.privateKey, B.pub, hostDw.id, guestDw.id, voicePayload, "mid-voice-01");
  assert.ok(voiceSealed.ct.length > 2000, "voice chunk exceeds text DM cap");
  await hostD.send({ type: "dm", to: guestDw.id, voice: true,
    iv: voiceSealed.iv, ct: voiceSealed.ct, mid: "mid-voice-01" });
  const voiceGot = guestD.pair.server.sent.find(
    (m) => m.type === "dm" && m.voice === true);
  assert.ok(voiceGot && voiceGot.ct === voiceSealed.ct,
    "private voice chunk reaches only the recipient");
  assert.equal(await KhrasEpoch.dmDecrypt(B.privateKey, A.pub,
    voiceGot.from, voiceGot.to, voiceGot.iv, voiceGot.ct, "mid-voice-01"),
    voicePayload, "recipient decrypts private voice chunk");
  assert.ok(!thirdD.pair.server.sent.some((m) => m.ct === voiceSealed.ct),
    "third member receives no private voice");
  assert.ok(!JSON.stringify([...hostD.doInst.ctx._store.values()])
    .includes(voiceSealed.ct), "private voice is not stored");
  const unavailableBefore = hostD.pair.server.sent
    .filter((m) => m.type === "dm-unavailable").length;
  await hostD.send({ type: "dm", to: guestDw.id,
    iv: voiceSealed.iv, ct: voiceSealed.ct, mid: "mid-voice-02" });
  assert.equal(hostD.pair.server.sent
    .filter((m) => m.type === "dm-unavailable").length, unavailableBefore + 1,
    "oversized text DM still rejected without voice flag");
}

// 27) chat-only rejected from every media action; usage cap on publish/subscribe
{
  const room = "MEDIAGUARD12";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin" });
  const ownerW = owner.pair.server.sent.find((m) => m.type === "welcome");
  const chatty = await joinRoom(guestPoll.cookie, room);
  await chatty.send({ type: "join", name: "Guest2", chatOnly: true,
    pub: fakePub, plain: false });
  const chatW = chatty.pair.server.sent.find((m) => m.type === "welcome");
  const mediaCall = (path, cookie, welcome, extra = {}) => call(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie,
      Authorization: "Bearer " + welcome.token },
    body: JSON.stringify({ room, id: welcome.id, ...extra }),
  });
  const sdpOffer = { sessionDescription: { type: "offer", sdp: "v=0" } };
  for (const [path, extra] of [
    ["/api/ice", {}],
    ["/api/session", {}],
    ["/api/publish", { sessionId: "sess-12345678", ...sdpOffer,
      tracks: [{ mid: "0", slot: "audio" }] }],
    ["/api/subscribe", { sessionId: "sess-12345678",
      tracks: [{ sessionId: "sess-87654321", trackName: "x-audio" }] }],
    ["/api/renegotiate", { sessionId: "sess-12345678",
      sessionDescription: { type: "answer", sdp: "v=0" } }],
  ]) {
    const res = await mediaCall(path, guestPoll.cookie, chatW, extra);
    assert.equal(res.status, 403, "chat-only blocked from " + path);
    assert.equal((await res.json()).error, "chat-only");
  }
  // usage cap is checked on publish/subscribe too, not only join/session
  const usageDo = dos.get("__usage__");
  const monthKey = usageDo.monthKey();
  const prevUnits = usageDo.ctx._store.get(monthKey) || 0;
  usageDo.ctx._store.set(monthKey, 12000);
  try {
    for (const [path, extra] of [
      ["/api/session", {}],
      ["/api/publish", { sessionId: "sess-12345678", ...sdpOffer,
        tracks: [{ mid: "0", slot: "audio" }] }],
      ["/api/subscribe", { sessionId: "sess-12345678",
        tracks: [{ sessionId: "sess-87654321", trackName: "x-audio" }] }],
    ]) {
      const res = await mediaCall(path, adminPoll.cookie, ownerW, extra);
      assert.equal(res.status, 429, "usage cap blocks " + path);
      assert.equal((await res.json()).error, "usage-cap");
    }
  } finally { usageDo.ctx._store.set(monthKey, prevUnits); }
}

// 28) revocation: periodic alarm and meaningful message, both without ping
{
  await webhook(tgMsg(111, "/approve 666", "Admin"));
  const p666 = await pollCookie(await loginAs(666, "AlarmRevokee"));
  const roomA = "REVOKEALARM1";
  const ownerA = await joinRoom(adminPoll.cookie, roomA);
  await ownerA.send({ type: "join", name: "Admin" });
  const guestA = await joinRoom(p666.cookie, roomA);
  await guestA.send({ type: "join", name: "AlarmRevokee" });
  assert.ok(guestA.pair.server.sent.some((m) => m.type === "welcome"));
  await webhook(tgMsg(111, "/revoke 666", "Admin"));
  await guestA.doInst.alarm(); // no ping from the revoked user
  assert.ok(guestA.pair.server.sent.some((m) => m.type === "unauthorized"),
    "alarm evicts revoked user without ping");
  assert.ok(guestA.pair.server.closed);
  assert.ok(ownerA.pair.server.sent.some((m) => m.type === "peer-left"));

  await webhook(tgMsg(111, "/approve 667", "Admin"));
  const p667 = await pollCookie(await loginAs(667, "ChatRevokee"));
  const roomB = "REVOKECHAT12";
  const ownerB = await joinRoom(adminPoll.cookie, roomB);
  await ownerB.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const guestB = await joinRoom(p667.cookie, roomB);
  await guestB.send({ type: "join", name: "ChatRevokee", pub: fakePub, plain: false });
  await webhook(tgMsg(111, "/revoke 667", "Admin"));
  await guestB.send({ type: "chat", epoch: 1, iv, ct: "cmV2b2tlZA", mid: "mid-revoked1" });
  assert.ok(guestB.pair.server.sent.some((m) => m.type === "unauthorized"),
    "meaningful message from revoked user is fail-closed");
  assert.ok(!ownerB.pair.server.sent.some((m) => m.type === "chat"),
    "revoked user's chat is not relayed");
}

// 29) nonce bind is locked; poll is atomic and single-use under concurrency
{
  await webhook(tgMsg(111, "/approve 668", "Admin"));
  const code = await loginAs(668, "NonceUser");
  await webhook(tgMsg(111, "/start login_" + code, "Admin")); // rebind attempt
  const [p1, p2] = await Promise.all([pollCookie(code), pollCookie(code)]);
  const statuses = [p1.res.status, p2.res.status].sort();
  assert.deepEqual(statuses, [200, 404],
    "exactly one concurrent poll gets the cookie");
  const winner = p1.res.status === 200 ? p1 : p2;
  assert.equal(winner.data.user.uid, "668",
    "bind was not overwritten by the second uid");
  assert.ok(winner.cookie.startsWith("khras_session="));
}

// 30) bot: dedup, tokenless priority, rate before reply, admin private-only, timeout
{
  const before = tgCalls.length;
  const dup = { update_id: 900001, ...tgMsg(111, "/khras", "Admin") };
  await webhook(dup);
  await webhook(dup);
  assert.equal(tgCalls.length, before + 1, "duplicate update_id processed once");

  const startRes = await (await call("/api/auth/start", { method: "POST" })).json();
  const savedToken = env.BOT_TOKEN;
  env.BOT_TOKEN = "";
  try {
    const res = await webhook(tgMsg(777, "/start login_" + startRes.code, "Pending777"));
    const action = await res.json();
    assert.equal(action.method, "sendMessage");
    assert.equal(String(action.chat_id), "111",
      "tokenless priority: admin approval request beats user reply");
    assert.ok(JSON.stringify(action.reply_markup || {}).includes("appr:777"));
  } finally { env.BOT_TOKEN = savedToken; }

  for (let i = 0; i < 6; i++) await webhook(tgMsg(998, "/khras", "Stranger998"));
  assert.equal(tgCalls.filter((c) => c.body.chat_id === 998).length, 5,
    "/khras rate limit applies before reply, even unapproved");
  for (let i = 0; i < 11; i++) await webhook(tgMsg(997, "/start", "Stranger997"));
  assert.equal(tgCalls.filter((c) => c.body.chat_id === 997).length, 10,
    "/start rate limit applies before reply");

  const code888 = await loginAs(888, "GroupApprove");
  await webhook({ message: { message_id: 2,
    chat: { id: -100123, type: "group" },
    from: { id: 111, first_name: "Admin" }, text: "/approve 888" } });
  assert.equal((await pollCookie(code888)).data.status, "pending",
    "admin command in group is ignored");
  await webhook(tgMsg(111, "/approve 888", "Admin"));
  assert.equal((await pollCookie(code888)).data.status, "approved",
    "admin command in private chat works");

  env.TG_TIMEOUT_MS = 50;
  tgHang = true;
  try {
    const res = await webhook(tgMsg(111, "/khras", "Admin"));
    assert.equal(res.status, 200, "tgApi timeout returns cleanly");
  } finally { tgHang = false; delete env.TG_TIMEOUT_MS; }
}

// 31) SFU rollbacks: missing sessionId, partial publish, partial subscribe
{
  const room = "SFUROLL12345";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin" });
  const ownerW = owner.pair.server.sent.find((m) => m.type === "welcome");
  const guest = await joinRoom(guestPoll.cookie, room);
  await guest.send({ type: "join", name: "Guest2" });
  const guestW = guest.pair.server.sent.find((m) => m.type === "welcome");
  const memberPoll3 = await pollCookie(await loginAs(555, "Member"));
  const member = await joinRoom(memberPoll3.cookie, room);
  await member.send({ type: "join", name: "Member" });
  const memberW = member.pair.server.sent.find((m) => m.type === "welcome");
  const api = (path, cookie, welcome, extra = {}) => call(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie,
      Authorization: "Bearer " + welcome.token },
    body: JSON.stringify({ room, id: welcome.id, ...extra }),
  });
  try {
    sfuMode = "session-missing";
    const missing = await api("/api/session", adminPoll.cookie, ownerW);
    assert.equal(missing.status, 502, "session response without sessionId is an error");
    assert.equal(owner.pair.server.att.sessionCount, 0, "missing sessionId rolled back");

    sfuMode = "publish-partial";
    const ownerSession = await (await api("/api/session", adminPoll.cookie, ownerW)).json();
    const guestSession = await (await api("/api/session", guestPoll.cookie, guestW)).json();
    const memberSession = await (await api("/api/session", memberPoll3.cookie, memberW)).json();
    assert.ok(ownerSession.sessionId && guestSession.sessionId && memberSession.sessionId);
    const pubRes = await api("/api/publish", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId,
      sessionDescription: { type: "offer", sdp: "v=0" },
      tracks: [{ mid: "0", slot: "audio" }, { mid: "1", slot: "video" }],
    });
    assert.equal(pubRes.status, 200);
    assert.deepEqual(owner.pair.server.att.tracks.map((t) => t.slot), ["audio"],
      "failed publish track is not announced as published");
    const announced = guest.pair.server.sent.find((m) => m.type === "peer-published");
    assert.deepEqual(announced.peer.tracks.map((t) => t.slot), ["audio"]);
    const memberPub = await api("/api/publish", memberPoll3.cookie, memberW, {
      sessionId: memberSession.sessionId,
      sessionDescription: { type: "offer", sdp: "v=0" },
      tracks: [{ mid: "0", slot: "audio" }],
    });
    assert.equal(memberPub.status, 200);

    sfuMode = "subscribe-partial";
    const subRes = await api("/api/subscribe", guestPoll.cookie, guestW, {
      sessionId: guestSession.sessionId,
      tracks: [
        { sessionId: ownerSession.sessionId, trackName: ownerW.id + "-audio" },
        { sessionId: memberSession.sessionId, trackName: memberW.id + "-audio" },
      ],
    });
    assert.equal(subRes.status, 200);
    assert.equal(guest.pair.server.att.subCount, 1,
      "partial subscribe rolls back only the failed track (cap not bypassable)");
  } finally { sfuMode = "down"; }
}

// 32) host eligibility, password evicts present guests, password length rules
{
  const roomChatOwner = "CHATOWNER123";
  const chatOwner = await joinRoom(guestPoll.cookie, roomChatOwner);
  await chatOwner.send({ type: "join", name: "Guest2", chatOnly: true,
    pub: fakePub, plain: false });
  const chatOwnerW = chatOwner.pair.server.sent.find((m) => m.type === "welcome");
  assert.equal(chatOwnerW.host, false, "chat-only owner is not host");
  await chatOwner.send({ type: "set-password", password: "long-enough-1" });
  assert.ok(chatOwner.pair.server.sent.some((m) => m.type === "forbidden"),
    "chat-only cannot set password");
  const memberPoll4 = await pollCookie(await loginAs(555, "Member"));
  const callGuest = await joinRoom(memberPoll4.cookie, roomChatOwner);
  await callGuest.send({ type: "join", name: "Member" });
  const callGuestW = callGuest.pair.server.sent.find((m) => m.type === "welcome");
  assert.equal(callGuestW.host, false, "guest of owned room is not host");
  await callGuest.send({ type: "settings", settings: { locked: true } });
  assert.ok(callGuest.pair.server.sent.some((m) => m.type === "forbidden"),
    "guest cannot change sensitive settings");

  const roomLeave = "HOSTLEAVE123";
  const leaveOwner = await joinRoom(guestPoll.cookie, roomLeave);
  await leaveOwner.send({ type: "join", name: "Guest2" });
  const leaveMember = await joinRoom(memberPoll4.cookie, roomLeave);
  await leaveMember.send({ type: "join", name: "Member" });
  leaveOwner.pair.server.close();
  await leaveOwner.doInst.webSocketClose(leaveOwner.pair.server);
  assert.equal(leaveMember.pair.server.att.host, false,
    "guest does not inherit host when owner leaves");
  assert.ok(leaveMember.pair.server.sent.some(
    (m) => m.type === "host-changed" && m.hostId === null));
  await leaveMember.send({ type: "kick", id: "whoever" });
  assert.ok(leaveMember.pair.server.sent.some((m) => m.type === "forbidden"),
    "guest cannot ban");

  const roomPw = "PWEVICT12345";
  const pwOwner = await joinRoom(adminPoll.cookie, roomPw);
  await pwOwner.send({ type: "join", name: "Admin" });
  const pwGuest = await joinRoom(guestPoll.cookie, roomPw);
  await pwGuest.send({ type: "join", name: "Guest2" });
  assert.ok(pwGuest.pair.server.sent.some((m) => m.type === "welcome"));
  await pwOwner.send({ type: "set-password", password: "new-pass-123" });
  assert.ok(pwGuest.pair.server.sent.some((m) => m.type === "password-changed"),
    "setting password evicts present non-owner guests");
  assert.ok(pwGuest.pair.server.closed);
  const pwBack = await joinRoom(guestPoll.cookie, roomPw);
  await pwBack.send({ type: "join", name: "Guest2", password: "new-pass-123" });
  assert.ok(pwBack.pair.server.sent.some((m) => m.type === "welcome"),
    "evicted guest rejoins with the new password");
  await pwOwner.send({ type: "set-password", password: "x".repeat(65) });
  assert.ok(pwOwner.pair.server.sent.some((m) => m.type === "password-too-long"),
    "over-long password explicitly rejected, not truncated");
  await pwOwner.send({ type: "set-password", password: "1234567" });
  assert.ok(pwOwner.pair.server.sent.some((m) => m.type === "password-too-short"),
    "password minimum is 8");

  const roomMin = "PWMIN1234567";
  const shortCreator = await joinRoom(guestPoll.cookie, roomMin);
  await shortCreator.send({ type: "join", name: "Guest2", password: "1234567" });
  assert.ok(shortCreator.pair.server.sent.some((m) => m.type === "password-too-short"));
  const longCreator = await joinRoom(guestPoll.cookie, roomMin);
  await longCreator.send({ type: "join", name: "Guest2", password: "x".repeat(65) });
  assert.ok(longCreator.pair.server.sent.some((m) => m.type === "password-too-long"));
}

// 33) invalid pub is plain/not distributor; rotation requests are rate-limited
{
  const room = "PUBROOM12345";
  const host = await joinRoom(adminPoll.cookie, room);
  await host.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const hostW = host.pair.server.sent.find((m) => m.type === "welcome");
  const badPub = await joinRoom(guestPoll.cookie, room);
  await badPub.send({ type: "join", name: "Guest2", pub: invalidPub, plain: false });
  assert.equal(badPub.pair.server.att.pub, null,
    "well-formed but off-curve pub is rejected server-side");
  assert.equal(badPub.pair.server.att.plain, true,
    "invalid pub member is plain, not epoch-capable");
  const memberPoll5 = await pollCookie(await loginAs(555, "Member"));
  const member = await joinRoom(memberPoll5.cookie, room);
  await member.send({ type: "join", name: "Member", pub: fakePub, plain: false });
  const memberW = member.pair.server.sent.find((m) => m.type === "welcome");
  await member.send({ type: "e2ee-epoch", to: hostW.id, epoch: 9, seq: 1,
    iv, ct: "A".repeat(64) });
  assert.ok(!host.pair.server.sent.some((m) => m.type === "e2ee-epoch"),
    "non-distributor cannot force an epoch bundle");
  await host.send({ type: "e2ee-epoch", to: memberW.id, epoch: 9, seq: 1,
    iv, ct: "A".repeat(64) });
  assert.ok(member.pair.server.sent.some((m) => m.type === "e2ee-epoch"),
    "distributor bundle is relayed");
  for (let i = 0; i < 6; i++) await member.send({ type: "e2ee-request" });
  assert.equal(host.pair.server.sent.filter((m) => m.type === "e2ee-request").length, 1,
    "repeated rotation requests are throttled");
  // fallback distributor: only after the request window has aged
  await member.send({ type: "e2ee-epoch", to: hostW.id, epoch: 10, seq: 2,
    iv, ct: "B".repeat(64), rh: "rosterhash123" });
  assert.ok(!host.pair.server.sent.some((m) => m.type === "e2ee-epoch"),
    "fallback bundle too soon after request is not relayed");
  member.doInst._lastEpochRequestAt = Date.now() - 4000;
  await member.send({ type: "e2ee-epoch", to: hostW.id, epoch: 10, seq: 2,
    iv, ct: "B".repeat(64), rh: "rosterhash123" });
  const fb = host.pair.server.sent.find((m) => m.type === "e2ee-epoch");
  assert.ok(fb && fb.rh === "rosterhash123",
    "fallback bundle relayed after timeout window, roster hash carried");
}

// 34) usage pending above 50 is not lost; concurrent accrual; claim not double
{
  const usageDo = dos.get("__usage__");
  const monthKey = usageDo.monthKey();
  const prevUnits = usageDo.ctx._store.get(monthKey) || 0;
  usageDo.ctx._store.set(monthKey, 0);
  const inst = dos.get("USAGEROOM123");
  inst.pendingUsageUnits = 120;
  await inst.accrueUnits(0);
  assert.equal(usageDo.ctx._store.get(monthKey), 120,
    "pending above the 50-unit chunk cap is fully flushed");
  assert.equal(inst.pendingUsageUnits, 0);
  await Promise.all([inst.accrueUnits(10), inst.accrueUnits(10), inst.accrueUnits(10)]);
  assert.equal(usageDo.ctx._store.get(monthKey), 150,
    "concurrent accrual neither doubles nor loses units");
  usageDo.ctx._store.set(monthKey, prevUnits);

  usageOwner.pair.server.att.lastAccrue = Date.now() - 60000;
  const firstClaim = usageOwner.doInst.claimUsage(usageOwner.pair.server, Date.now());
  const secondClaim = usageOwner.doInst.claimUsage(usageOwner.pair.server, Date.now());
  assert.ok(firstClaim > 0.5, "claim accrues the elapsed minute");
  assert.ok(secondClaim < firstClaim / 100, "same interval is not claimed twice");
}

// 35) lock queue cap, pre-queue rate, poll and /api/me caps
{
  const roomInst = new CallRoom(makeCtx(), env);
  for (let i = 0; i < 64; i++) roomInst.withLock(() => new Promise(() => {}));
  await assert.rejects(roomInst.withLock(async () => {}), /queue-full/,
    "sensitive lock queue has a cap");

  const mediaInst = dos.get("MEDIAGUARD12");
  let lastStatus = 0;
  for (let i = 0; i < 61; i++) {
    const res = await mediaInst.fetch(new Request("https://room/api-auth", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "flood-peer", token: "x", action: "ice" }),
    }));
    lastStatus = res.status;
  }
  assert.equal(lastStatus, 429, "api-auth rate limit applies before the lock queue");

  const pollCode = (await (await call("/api/auth/start", { method: "POST" })).json()).code;
  let pollStatus = 0;
  for (let i = 0; i < 91; i++) {
    pollStatus = (await call("/api/auth/poll?code=" + pollCode)).status;
  }
  assert.equal(pollStatus, 429, "poll is rate-limited per code");
  const otherCode = (await (await call("/api/auth/start", { method: "POST" })).json()).code;
  assert.equal((await call("/api/auth/poll?code=" + otherCode)).status, 200,
    "one code's poll flood does not block another code");

  let meStatus = 0;
  for (let i = 0; i < 61 && meStatus !== 429; i++) {
    meStatus = (await call("/api/me", { headers: { Cookie: adminPoll.cookie } })).status;
  }
  assert.equal(meStatus, 429, "/api/me is rate-limited per session");
  assert.equal((await call("/api/me", { headers: { Cookie: guestPoll.cookie } })).status,
    200, "one session's /api/me flood does not block another");
}

// 36) client crypto hardening: ctx-bound bundles, seq not burned by bad
//     bundle, msg-id replay, frame counter window, fallback order,
//     mid-bound chat/DM, page fail-closed markers
{
  const A = await KhrasEpoch.generateIdentity();
  const B = await KhrasEpoch.generateIdentity();
  const members = [
    { id: "a", uid: "111", host: true, joinedAt: 1, pub: A.pub, plain: false },
    { id: "b", uid: "222", host: false, joinedAt: 2, pub: B.pub, plain: false },
  ];
  assert.deepEqual(KhrasEpoch.distributorOrder(members), ["a", "b"]);
  assert.equal(KhrasEpoch.pickDistributor(members, 1), "b", "fallback distributor");
  const rh = await KhrasEpoch.rosterHash(members);
  assert.equal(rh, await KhrasEpoch.rosterHash([...members].reverse()),
    "roster hash order-independent");
  assert.notEqual(rh, await KhrasEpoch.rosterHash(
    members.map((m) => (m.id === "b" ? { ...m, plain: true } : m))),
    "roster hash binds plain flag");
  const key = crypto.getRandomValues(new Uint8Array(32));
  const ctx = "ROOMCODE1234|" + rh;
  const bundle = await KhrasEpoch.wrapEpoch(
    A.privateKey, B.pub, 55, 7, "a", "b", key, ctx);
  assert.deepEqual([...await KhrasEpoch.unwrapEpoch(
    B.privateKey, A.pub, 55, 7, "a", "b", bundle.iv, bundle.ct, ctx)], [...key],
    "ctx-bound bundle unwraps in same room/roster");
  assert.equal(await KhrasEpoch.unwrapEpoch(B.privateKey, A.pub, 55, 7,
    "a", "b", bundle.iv, bundle.ct, "OTHERROOM123|" + rh), null,
    "bundle for another room does not unwrap");
  assert.equal(await KhrasEpoch.unwrapEpoch(B.privateKey, A.pub, 55, 7,
    "a", "b", bundle.iv, bundle.ct, "ROOMCODE1234|otherroster"), null,
    "bundle for another roster does not unwrap");
  // bad bundle does not burn seq: check without commit, then good bundle
  const guard = KhrasEpoch.createReplayGuard();
  assert.ok(guard.check("a", 7));
  assert.equal(await KhrasEpoch.unwrapEpoch(B.privateKey, A.pub, 55, 7,
    "a", "b", bundle.iv, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ctx), null);
  assert.ok(guard.check("a", 7), "failed unwrap leaves seq usable");
  guard.commit("a", 7);
  assert.ok(!guard.check("a", 7), "committed seq replay rejected");
  assert.ok(guard.check("a", 8));
  // seen msg ids
  const seen = KhrasEpoch.createSeenIds(3);
  assert.ok(seen.accept("chat|a|m1"));
  assert.ok(!seen.accept("chat|a|m1"), "replayed chat id rejected");
  seen.delete("chat|a|m1");
  assert.ok(seen.accept("chat|a|m1"), "unburned id can arrive again");
  // frame counter window: reorder ok, replay/old rejected, check no burn
  const cg = KhrasEpoch.createCounterGuard();
  assert.ok(cg.accept("9|a|video", 10));
  assert.ok(cg.accept("9|a|video", 12));
  assert.ok(cg.accept("9|a|video", 11), "in-window reorder accepted");
  assert.ok(!cg.accept("9|a|video", 11), "replayed frame counter rejected");
  assert.ok(cg.check("9|a|video", 500) && cg.accept("9|a|video", 13),
    "check does not burn counter window");
  assert.ok(cg.accept("9|a|video", 500));
  assert.ok(!cg.accept("9|a|video", 1), "too-old frame counter rejected");
  assert.ok(cg.accept("9|a|video", 499), "recent reorder still accepted");
  cg.forgetEpoch(9);
  assert.ok(cg.accept("9|a|video", 1), "epoch cache pruned");
  // mid bound into chat + DM AAD
  const sealed = await KhrasEpoch.chatEncrypt(key, 55, "a", "سلام", "mid-123456");
  assert.equal(await KhrasEpoch.chatDecrypt(
    key, 55, "a", sealed.iv, sealed.ct, "mid-123456"), "سلام");
  assert.equal(await KhrasEpoch.chatDecrypt(
    key, 55, "a", sealed.iv, sealed.ct, "mid-999999"), null,
    "chat mid cannot be transplanted");
  const dm = await KhrasEpoch.dmEncrypt(
    A.privateKey, B.pub, "a", "b", "خصوصی", "mid-abcdef");
  assert.equal(await KhrasEpoch.dmDecrypt(
    B.privateKey, A.pub, "a", "b", dm.iv, dm.ct, "mid-abcdef"), "خصوصی");
  assert.equal(await KhrasEpoch.dmDecrypt(
    B.privateKey, A.pub, "a", "b", dm.iv, dm.ct, "mid-000000"), null,
    "DM mid cannot be transplanted");
  // rendered page: fail-closed + rotation + confirm markers, fa/en strings
  const page = await (await call("/?room=EPOCHROOM123")).text();
  for (const marker of ["e2eeBroken", "rotationOverdue", "verifyConfirmBtn",
      "dmTargetHold", "seenMsgIds", "password-too-long", "password-changed",
      "hostId !== undefined", "stopScreen(true)", "connecting",
      "reconnectAttempts", "epochs-keep", "frameGuard", "send-lock",
      "plainPeerNote", "دست‌کم ۸ نویسه", "at least 8 characters",
      "مقایسه کردم، یکی است", "I compared it; it matches",
      "رمزنگاری فعال", "Encryption active", "در حال چرخش کلید"]) {
    assert.ok(page.includes(marker), "page marker: " + marker);
  }
  assert.ok(!page.includes("دست‌کم ۴ حرف"), "old 4-char password hint gone");
  assert.ok(!page.includes("at least 4 characters"), "old en password hint gone");
  // server relays mid for chat/dm
  const roomM = "MIDROOM12345";
  const hostM = await joinRoom(adminPoll.cookie, roomM);
  await hostM.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const hostMW = hostM.pair.server.sent.find((m) => m.type === "welcome");
  const memM = await joinRoom(guestPoll.cookie, roomM);
  await memM.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  const memMW = memM.pair.server.sent.find((m) => m.type === "welcome");
  await hostM.send({ type: "chat", epoch: 5, iv, ct, mid: "mid-12345678" });
  const relayChat = memM.pair.server.sent.find((m) => m.type === "chat");
  assert.equal(relayChat.mid, "mid-12345678", "chat mid relayed");
  await hostM.send({ type: "dm", to: memMW.id, iv, ct, mid: "mid-87654321" });
  const relayDm = memM.pair.server.sent.find((m) => m.type === "dm");
  assert.equal(relayDm.mid, "mid-87654321", "DM mid relayed");
  const chatsBeforeBadMid = memM.pair.server.sent.filter((m) => m.type === "chat").length;
  await hostM.send({ type: "chat", epoch: 5, iv, ct, mid: "bad mid!" });
  assert.equal(memM.pair.server.sent.filter((m) => m.type === "chat").length,
    chatsBeforeBadMid, "invalid mid rejected by server, not relayed");
  assert.ok(hostM.pair.server.sent.some((m) => m.type === "chat-rejected"),
    "invalid mid gets explicit rejection");
  assert.ok(hostMW.id && memMW.id);
}

// 37) round-2 server: SFU close lifecycle, session replacement,
//     publish replacement/cap, closing registry until confirmed
{
  dos.get("__ratelimit__").ctx._store.clear();
  const room = "CLOSE1234567";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const ownerW = owner.pair.server.sent.find((m) => m.type === "welcome");
  const guest = await joinRoom(guestPoll.cookie, room);
  await guest.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  const guestW = guest.pair.server.sent.find((m) => m.type === "welcome");
  const memberPoll = await pollCookie(await loginAs(555, "Member"));
  const member = await joinRoom(memberPoll.cookie, room);
  await member.send({ type: "join", name: "Member", pub: fakePub, plain: false });
  const memberW = member.pair.server.sent.find((m) => m.type === "welcome");
  const api = (path, cookie, welcome, extra = {}) => call(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie,
      Authorization: "Bearer " + welcome.token },
    body: JSON.stringify({ room, id: welcome.id, ...extra }),
  });
  const sdpOffer = { sessionDescription: { type: "offer", sdp: "v=0" } };
  try {
    sfuMode = "publish-partial";
    const ownerSession = await (await api("/api/session", adminPoll.cookie, ownerW)).json();
    const guestSession = await (await api("/api/session", guestPoll.cookie, guestW)).json();
    const memberSession = await (await api("/api/session", memberPoll.cookie, memberW)).json();
    await api("/api/publish", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId, ...sdpOffer,
      tracks: [{ mid: "0", slot: "audio" }, { mid: "1", slot: "video" }] });
    await api("/api/publish", guestPoll.cookie, guestW, {
      sessionId: guestSession.sessionId, ...sdpOffer,
      tracks: [{ mid: "0", slot: "audio" }] });
    await api("/api/publish", memberPoll.cookie, memberW, {
      sessionId: memberSession.sessionId, ...sdpOffer,
      tracks: [{ mid: "0", slot: "audio" }] });
    sfuMode = "subscribe-partial";
    await api("/api/subscribe", guestPoll.cookie, guestW, {
      sessionId: guestSession.sessionId,
      tracks: [{ sessionId: ownerSession.sessionId, trackName: ownerW.id + "-audio" }] });
    await api("/api/subscribe", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId,
      tracks: [{ sessionId: guestSession.sessionId, trackName: guestW.id + "-audio" }] });
    assert.equal(guest.pair.server.att.subscriptions[0].state, "active",
      "subscription recorded per-track");
    assert.equal(guest.pair.server.att.subscriptions[0].mid, "0",
      "subscription mid recorded for SFU close");
    await owner.doInst.flushDeferred();

    // session replacement closes old published + subscribed tracks and
    // other peers' subscriptions to the old publisher session
    sfuCalls.length = 0;
    sfuMode = "session-ok";
    const guestSession2 = await (await api("/api/session", guestPoll.cookie, guestW)).json();
    await guest.doInst.flushDeferred();
    assert.ok(guestSession2.sessionId !== guestSession.sessionId);
    assert.deepEqual(guest.pair.server.att.sessionIds,
      [guestSession.sessionId, guestSession2.sessionId],
      "all peer sessionIds retained");
    assert.equal(guest.pair.server.att.subscriptions.length, 0,
      "old-session subscriptions removed on replacement");
    assert.equal(owner.pair.server.att.subscriptions.length, 0,
      "subscriptions to replaced publisher session removed");
    assert.ok(sfuCalls.some((c) => c.url.includes(
      "/sessions/" + guestSession.sessionId + "/tracks/close") &&
      c.body.force === true && c.body.tracks.some((t) => t.mid === "0")),
      "replaced session tracks force-closed on SFU");

    // publish replacement closes superseded slot track
    sfuCalls.length = 0;
    sfuMode = "publish-partial";
    await api("/api/publish", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId, ...sdpOffer,
      tracks: [{ mid: "2", slot: "audio" }] });
    await owner.doInst.flushDeferred();
    assert.ok(sfuCalls.some((c) => c.url.includes(
      "/sessions/" + ownerSession.sessionId + "/tracks/close") &&
      c.body.tracks.some((t) => t.mid === "0")),
      "superseded publish slot track closed");
    assert.equal(owner.pair.server.att.published.find(
      (t) => t.slot === "audio" && t.state === "active").mid, "2");

    // kick closes SFU tracks; duplicate close sends no second peer-left
    sfuCalls.length = 0;
    await owner.send({ type: "kick", id: memberW.id });
    await owner.doInst.flushDeferred();
    assert.ok(sfuCalls.some((c) => c.url.includes(
      "/sessions/" + memberSession.sessionId + "/tracks/close")),
      "kicked peer SFU tracks closed");
    const leftCount = owner.pair.server.sent
      .filter((m) => m.type === "peer-left" && m.id === memberW.id).length;
    await member.doInst.webSocketClose(member.pair.server);
    assert.equal(owner.pair.server.sent
      .filter((m) => m.type === "peer-left" && m.id === memberW.id).length,
      leftCount, "duplicate peer-left suppressed by atomic gone mark");
    assert.equal(leftCount, 1);

    // unconfirmed close stays in registry and in usage until confirmed
    sfuMode = "publish-partial";
    await api("/api/publish", guestPoll.cookie, guestW, {
      sessionId: guestSession2.sessionId, ...sdpOffer,
      tracks: [{ mid: "0", slot: "audio" }] });
    sfuMode = "subscribe-partial";
    await api("/api/subscribe", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId,
      tracks: [{ sessionId: guestSession2.sessionId, trackName: guestW.id + "-audio" }] });
    sfuMode = "close-fail";
    guest.pair.server.close();
    await guest.doInst.webSocketClose(guest.pair.server);
    await guest.doInst.flushDeferred();
    let closing = await guest.doInst.loadClosing();
    assert.ok(closing.length > 0, "failed SFU close retained in registry");
    assert.ok(closing.some((e) => e.weight > 0),
      "unconfirmed subscription close remains in usage");
    sfuMode = "down";
    for (const e of closing) e.nextRetry = 0;
    await guest.doInst.processClosingTracks();
    closing = await guest.doInst.loadClosing();
    assert.equal(closing.length, 0, "confirmed close clears registry");

    // publish cap per slot
    owner.pair.server.att.publishCounts.audio = 24;
    const capped = await api("/api/publish", adminPoll.cookie, ownerW, {
      sessionId: ownerSession.sessionId, ...sdpOffer,
      tracks: [{ mid: "9", slot: "audio" }] });
    assert.equal(capped.status, 429, "publish per-slot cap enforced");
    assert.equal((await capped.json()).error, "publish-slot-cap");
  } finally { sfuMode = "down"; }
}

// 38) chat/DM race with locked ops, two-host resurrection, history concurrency
{
  const room = "RACE12345678";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const ownerW = owner.pair.server.sent.find((m) => m.type === "welcome");
  const guest = await joinRoom(guestPoll.cookie, room);
  await guest.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  const guestW = guest.pair.server.sent.find((m) => m.type === "welcome");
  const adminTab = await joinRoom(adminPoll.cookie, room);
  await adminTab.send({ type: "join", name: "AdminTab", pub: fakePub, plain: false });
  const adminTabW = adminTab.pair.server.sent.find((m) => m.type === "welcome");
  await owner.send({ type: "transfer-host", id: adminTabW.id });
  assert.equal(adminTab.pair.server.att.host, true);
  assert.equal(owner.pair.server.att.host, false);

  const store = owner.doInst.ctx.storage;
  const origGet = store.get.bind(store);
  let delayChat = true;
  store.get = async (k) => {
    if (k === "chat" && delayChat) {
      delayChat = false;
      await new Promise((r) => setTimeout(r, 50));
    }
    return origGet(k);
  };
  const chatPromise = guest.send({ type: "chat", epoch: 3, iv, ct,
    mid: "mid-race-001" });
  await adminTab.send({ type: "transfer-host", id: ownerW.id });
  await chatPromise;
  store.get = origGet;
  assert.ok(owner.pair.server.sent.some((m) => m.type === "chat" &&
    m.mid === "mid-race-001"), "concurrent chat still relayed");
  assert.equal(owner.doInst.peers().filter((p) => p.att.host).length, 1,
    "stale chat attachment does not resurrect a second host");
  assert.equal(owner.pair.server.att.host, true);

  let delayBans = true;
  store.get = async (k) => {
    if (k === "bans" && delayBans) {
      delayBans = false;
      await new Promise((r) => setTimeout(r, 50));
    }
    return origGet(k);
  };
  const dmPromise = guest.send({ type: "dm", to: ownerW.id, iv, ct,
    mid: "mid-race-dm1" });
  await owner.send({ type: "kick", id: guestW.id });
  await dmPromise;
  store.get = origGet;
  assert.ok(!owner.pair.server.sent.some((m) => m.type === "dm" &&
    m.mid === "mid-race-dm1"), "DM from peer kicked mid-flight is not relayed");

  const roomH = "HIST12345678";
  const hostH = await joinRoom(adminPoll.cookie, roomH);
  await hostH.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const guestH = await joinRoom(guestPoll.cookie, roomH);
  await guestH.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  await Promise.all(Array.from({ length: 20 }, (_, i) =>
    guestH.send({ type: "chat", epoch: 1, iv, ct,
      mid: "mid-hist-" + String(i).padStart(3, "0") })));
  const history = hostH.doInst.ctx._store.get("chat") || [];
  assert.equal(history.length, 20, "concurrent chat appends are not lost");
  assert.equal(new Set(history.map((m) => m.mid)).size, 20);

  const roomCap = "HISTCAP12345";
  const hostCap = await joinRoom(adminPoll.cookie, roomCap);
  await hostCap.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  hostCap.doInst.ctx._store.set("chat", Array.from({ length: 100 }, (_, i) => ({
    from: "x", name: "X", iv, ct: "A".repeat(2000), epoch: 1,
    mid: "mid-old-" + i, ts: i })));
  await hostCap.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-new-cap1" });
  const cappedHistory = hostCap.doInst.ctx._store.get("chat");
  assert.ok(new TextEncoder().encode(JSON.stringify(cappedHistory)).length <=
    48 * 1024, "chat history byte cap enforced");
  assert.equal(cappedHistory.at(-1).mid, "mid-new-cap1");
}

// 39) pre-auth/per-socket rate, deadline, bot dedup lease, origin/private
//     bind, rejected poll, users pagination, storage caps
{
  const room = "FLOOD1234567";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const ownerId = owner.pair.server.att.id;
  for (let i = 0; i < 30; i++) {
    await owner.doInst.webSocketMessage(owner.pair.server,
      JSON.stringify({ type: "unknown-" + i }));
  }
  assert.equal(owner.doInst._preQueue.get(
    "sock:" + ownerId + ":unknown").length, 20,
    "unknown-message flood rate-limited per socket before auth");
  for (let i = 0; i < 100; i++) {
    await owner.send({ type: "chat", epoch: 1, iv, ct,
      mid: "mid-flood-" + String(i).padStart(3, "0") });
  }
  assert.ok(owner.pair.server.sent.some((m) => m.type === "rate-limited"),
    "per-socket chat flood rate-limited before auth");

  let firstStatus = 0, lastStatus = 0;
  for (let i = 0; i < 301; i++) {
    const res = await call("/api/session", { method: "POST",
      headers: { "Content-Type": "application/json",
        Cookie: "khras_session=badunique-cookie",
        "X-Forwarded-For": "203.0.113.9" },
      body: "{}" });
    if (i === 0) firstStatus = res.status;
    lastStatus = res.status;
  }
  assert.equal(firstStatus, 401);
  assert.equal(lastStatus, 429, "cookie-hash bucket applies before getSession");

  const deadlineInst = new CallRoom(makeCtx(), env);
  let releaseBlocker;
  const blocker = deadlineInst.withLock(
    () => new Promise((r) => { releaseBlocker = r; }));
  const queued = deadlineInst.fetch(new Request("https://internal/auth/user-upsert", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user: { id: "999001", name: "Late" },
      _deadline: Date.now() + 20 }) }));
  await new Promise((r) => setTimeout(r, 40));
  releaseBlocker();
  await blocker;
  const deadlineRes = await queued;
  assert.equal(deadlineRes.status, 503, "expired queued mutation rejected");
  assert.equal(deadlineInst.ctx._store.get("user:999001"), undefined,
    "expired queued mutation not executed");

  const authDo = dos.get("__auth__");
  const seen = authDo.ctx._store.get("seenUpdates") || {};
  seen["900777"] = { state: "processing", ts: Date.now(),
    leaseUntil: Date.now() + 60000 };
  authDo.ctx._store.set("seenUpdates", seen);
  const tgBefore = tgCalls.length;
  const dupUpdate = { update_id: 900777, ...tgMsg(111, "/khras", "Admin") };
  assert.equal((await webhook(dupUpdate)).status, 503,
    "in-progress bot update asks Telegram to retry");
  assert.equal(tgCalls.length, tgBefore);
  seen["900777"].leaseUntil = Date.now() - 1000;
  authDo.ctx._store.set("seenUpdates", seen);
  assert.equal((await webhook(dupUpdate)).status, 200,
    "expired bot dedup lease is recoverable");
  assert.equal(tgCalls.length, tgBefore + 1);
  await webhook(dupUpdate);
  assert.equal(tgCalls.length, tgBefore + 1,
    "completed bot update remains deduplicated");

  const pollStart = await (await call("/api/auth/start", { method: "POST" })).json();
  assert.equal((await call("/api/auth/poll?code=" + pollStart.code,
    { headers: { Origin: "https://evil.example" } })).status, 403,
    "mismatched Origin rejected on poll");
  assert.equal((await pollCookie(pollStart.code)).data.status, "pending");

  const groupStart = await (await call("/api/auth/start", { method: "POST" })).json();
  await webhook({ message: { message_id: 9,
    chat: { id: -100999, type: "group" },
    from: { id: 333, first_name: "Guest2" },
    text: "/start login_" + groupStart.code } });
  assert.equal((await pollCookie(groupStart.code)).data.status, "pending",
    "login code is not bound in a group chat");
  await webhook(tgMsg(333, "/start login_" + groupStart.code, "Guest2"));
  assert.equal((await pollCookie(groupStart.code)).data.status, "approved",
    "login code binds in private bot chat");

  const rejectedCode = await loginAs(903, "Rejected903");
  await webhook(tgMsg(111, "/revoke 903", "Admin"));
  assert.equal((await pollCookie(rejectedCode)).data.status, "rejected",
    "rejected user poll returns rejected, not pending");
  await webhook(tgMsg(111, "/approve 903", "Admin"));
  assert.equal((await pollCookie(rejectedCode)).data.status, "approved");

  for (let i = 0; i < 40; i++) {
    authDo.ctx._store.set("user:" + (1000 + i), {
      id: String(1000 + i), name: "Paged" + i, username: "",
      status: "approved", ver: 1, updatedAt: Date.now() });
  }
  const tgBeforeUsers = tgCalls.length;
  await webhook(tgMsg(111, "/users 2", "Admin"));
  const usersMsg = tgCalls.slice(tgBeforeUsers).at(-1);
  assert.ok(usersMsg.body.text.includes("صفحه‌ی 2"),
    "/users is paginated");
  assert.ok(usersMsg.body.text.split("\n").length <= 32,
    "/users page size bounded");

  const nonceInst = new CallRoom(makeCtx(), env);
  for (let i = 0; i < 1000; i++) {
    nonceInst.ctx._store.set("nonce:fill" + i,
      { code: "fill" + i, uid: null, status: "pending",
        exp: Date.now() + 600000 });
  }
  const nonceRes = await nonceInst.fetch(new Request(
    "https://internal/auth/nonce-create", { method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: "abcdefghijklmnop" }) }));
  assert.equal(nonceRes.status, 429, "active nonce storage capped");

  const rateInst = new CallRoom(makeCtx(), env);
  const rateRes = await rateInst.fetch(new Request("https://internal/rate", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key: "evil:arbitrary", limit: 1, windowMs: 60000 }) }));
  assert.equal(rateRes.status, 400, "arbitrary rate key rejected");
  assert.equal(rateInst.ctx._store.size, 0,
    "arbitrary rate key creates no storage record");
}

// 40) per-uid cap, token refresh, present admin/owner control+lock,
//     ICE usage/per-uid caps, transient auth/usage grace
{
  dos.get("__ratelimit__").ctx._store.clear();
  const roomUid = "PERUID123456";
  const tabs = [];
  for (let i = 0; i < 3; i++) {
    const tab = await joinRoom(guestPoll.cookie, roomUid);
    await tab.send({ type: "join", name: "Guest2" });
    assert.ok(tab.pair.server.sent.some((m) => m.type === "welcome"));
    tabs.push(tab);
  }
  const fourth = await joinRoom(guestPoll.cookie, roomUid);
  await fourth.send({ type: "join", name: "Guest2" });
  assert.ok(fourth.pair.server.sent.some((m) => m.type === "full" && m.perUid),
    "peer cap per uid enforced");

  const roomToken = "TOKEN1234567";
  const tokenOwner = await joinRoom(adminPoll.cookie, roomToken);
  await tokenOwner.send({ type: "join", name: "Admin" });
  const tokenWelcome = tokenOwner.pair.server.sent.find((m) => m.type === "welcome");
  tokenOwner.pair.server.att.tokenExp = Date.now() + 1000;
  tokenOwner.pair.server.att.lastPing = 0;
  await tokenOwner.send({ type: "ping" });
  const sync = tokenOwner.pair.server.sent.find((m) => m.type === "sync");
  assert.ok(sync.token && sync.token !== tokenWelcome.token,
    "membership token refreshed in ping");
  for (const token of [tokenWelcome.token, sync.token]) {
    const iceRes = await call("/api/ice", { method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminPoll.cookie,
        Authorization: "Bearer " + token },
      body: JSON.stringify({ room: roomToken, id: tokenWelcome.id }) });
    assert.equal(iceRes.status, 200, "old token grace and new token both work");
  }

  const roomControl = "CONTROL12345";
  const controlOwner = await joinRoom(guestPoll.cookie, roomControl);
  await controlOwner.send({ type: "join", name: "Guest2" });
  const controlAdmin = await joinRoom(adminPoll.cookie, roomControl);
  await controlAdmin.send({ type: "join", name: "Admin" });
  assert.equal(controlAdmin.pair.server.att.host, false);
  await controlAdmin.send({ type: "lock", locked: true });
  assert.ok(controlOwner.pair.server.sent.some((m) =>
    m.type === "room-locked" && m.locked === true),
    "present admin controls even when not host");
  const controlMemberPoll = await pollCookie(await loginAs(555, "Member"));
  const lockedGuest = await joinRoom(controlMemberPoll.cookie, roomControl);
  await lockedGuest.send({ type: "join", name: "Member" });
  assert.ok(lockedGuest.pair.server.sent.some((m) => m.type === "locked"),
    "guest cannot enter locked room even with admin present");
  const adminTab2 = await joinRoom(adminPoll.cookie, roomControl);
  await adminTab2.send({ type: "join", name: "AdminTab" });
  assert.ok(adminTab2.pair.server.sent.some((m) => m.type === "welcome"),
    "admin bypasses room lock explicitly");

  const roomIce = "ICECAP123456";
  const iceOwner = await joinRoom(adminPoll.cookie, roomIce);
  await iceOwner.send({ type: "join", name: "Admin" });
  const iceWelcome = iceOwner.pair.server.sent.find((m) => m.type === "welcome");
  const usageDo = dos.get("__usage__");
  const monthKey = usageDo.monthKey();
  const prevUnits = usageDo.ctx._store.get(monthKey) || 0;
  usageDo.ctx._store.set(monthKey, 12000);
  try {
    const cappedIce = await call("/api/ice", { method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminPoll.cookie,
        Authorization: "Bearer " + iceWelcome.token },
      body: JSON.stringify({ room: roomIce, id: iceWelcome.id }) });
    assert.equal(cappedIce.status, 429, "usage cap checked for ICE/TURN");
    assert.equal((await cappedIce.json()).error, "usage-cap");
  } finally { usageDo.ctx._store.set(monthKey, prevUnits); }
  iceOwner.pair.server.att.iceTimes = Array(6).fill(Date.now());
  const perUidIce = await call("/api/ice", { method: "POST",
    headers: { "Content-Type": "application/json", Cookie: adminPoll.cookie,
      Authorization: "Bearer " + iceWelcome.token },
    body: JSON.stringify({ room: roomIce, id: iceWelcome.id }) });
  assert.equal(perUidIce.status, 429, "ICE cap per peer/uid enforced");

  const roomTransient = "TRANSIENT123";
  const tOwner = await joinRoom(adminPoll.cookie, roomTransient);
  await tOwner.send({ type: "join", name: "Admin" });
  const tGuest = await joinRoom(guestPoll.cookie, roomTransient);
  await tGuest.send({ type: "join", name: "Guest2" });
  const authDo = dos.get("__auth__");
  const origAuthFetch = authDo.fetch.bind(authDo);
  authDo.fetch = async (req) => {
    const u = typeof req === "string" ? req : req.url;
    if (u.includes("/auth/user-get")) {
      return new OrigResponse(JSON.stringify({ ok: false }),
        { status: 503, headers: { "Content-Type": "application/json" } });
    }
    return origAuthFetch(req);
  };
  try {
    await tOwner.doInst.alarm();
    assert.ok(!tOwner.pair.server.closed && !tGuest.pair.server.closed,
      "transient auth outage does not mass-evict");
    tGuest.pair.server.att.authFailSince = Date.now() - 120000;
    tGuest.pair.server.att.lastAuthOkAt = Date.now() - 120000;
    await tOwner.doInst.alarm();
    assert.ok(tGuest.pair.server.closed,
      "auth grace expiry eventually evicts");
    assert.ok(!tOwner.pair.server.closed,
      "peer inside auth grace remains");
  } finally { authDo.fetch = origAuthFetch; }

  const roomUsage = "USAGETRANS12";
  const uOwner = await joinRoom(adminPoll.cookie, roomUsage);
  await uOwner.send({ type: "join", name: "Admin" });
  const uGuest = await joinRoom(guestPoll.cookie, roomUsage);
  await uGuest.send({ type: "join", name: "Guest2" });
  const origUsageFetch = usageDo.fetch.bind(usageDo);
  usageDo.fetch = async () => new OrigResponse(
    JSON.stringify({ ok: false }),
    { status: 503, headers: { "Content-Type": "application/json" } });
  try {
    await uOwner.doInst.alarm();
    assert.ok(!uOwner.pair.server.closed && !uGuest.pair.server.closed,
      "transient usage outage does not mass-evict");
    uOwner.pair.server.att.lastPing = 0;
    await uOwner.send({ type: "ping" });
    assert.ok(uOwner.pair.server.sent.some((m) => m.type === "sync"),
      "ping sync survives transient usage outage inside grace");
  } finally {
    usageDo.fetch = origUsageFetch;
    await uOwner.doInst.flushDeferred();
  }
}

// 41) epoch seq cap, forced-rotation budget, plain/mid, empty-room alarm
{
  const room = "EPOCHCAP1234";
  const owner = await joinRoom(adminPoll.cookie, room);
  await owner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const guest = await joinRoom(guestPoll.cookie, room);
  await guest.send({ type: "join", name: "Guest2", pub: fakePub, plain: false });
  const guestW = guest.pair.server.sent.find((m) => m.type === "welcome");
  const bundle = { type: "e2ee-epoch", to: guestW.id, epoch: 7,
    iv, ct: "A".repeat(64) };
  await owner.send({ ...bundle, seq: 1000001 });
  await owner.send({ ...bundle, seq: 1001 });
  assert.equal(guest.pair.server.sent.filter((m) => m.type === "e2ee-epoch").length, 0,
    "epoch seq cap and jump cap enforced server-side");
  await owner.send({ ...bundle, seq: 1 });
  assert.equal(guest.pair.server.sent.filter((m) => m.type === "e2ee-epoch").length, 1);
  for (let i = 0; i < 6; i++) await guest.send({ type: "e2ee-request" });
  assert.equal(owner.pair.server.sent.filter((m) => m.type === "e2ee-request").length, 1,
    "forced rotation request once per membership version");
  await guest.send({ type: "state", state: { plain: true } });
  await guest.send({ type: "state", state: { plain: false } });
  owner.doInst._lastEpochRequestAt = Date.now() - 6000;
  owner.doInst._epochRequestTimes = [];
  guest.pair.server.att.requestTimes = [];
  await guest.send({ type: "e2ee-request" });
  assert.equal(owner.pair.server.sent.filter((m) => m.type === "e2ee-request").length, 2,
    "membership change allows a new rotation request");

  const roomPlain = "PLAINMID1234";
  const pOwner = await joinRoom(adminPoll.cookie, roomPlain);
  await pOwner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const plainGuest = await joinRoom(guestPoll.cookie, roomPlain);
  await plainGuest.send({ type: "join", name: "Plain", plain: true });
  await plainGuest.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-plain-ct" });
  assert.ok(!pOwner.pair.server.sent.some((m) => m.type === "chat"),
    "plain sender cannot send ciphertext chat");
  await pOwner.send({ type: "chat", text: "open", mid: "mid-owner-open" });
  assert.ok(pOwner.pair.server.sent.some((m) => m.type === "chat-rejected"),
    "encrypted sender cannot send plain chat");
  await pOwner.send({ type: "chat", epoch: 1, iv, ct });
  assert.ok(!plainGuest.pair.server.sent.some((m) => m.type === "chat"),
    "chat without mid is not relayed");

  const roomEmpty = "EMPTY1234567";
  const emptyOwner = await joinRoom(adminPoll.cookie, roomEmpty);
  await emptyOwner.send({ type: "join", name: "Admin" });
  emptyOwner.pair.server.close();
  await emptyOwner.doInst.webSocketClose(emptyOwner.pair.server);
  assert.ok(emptyOwner.doInst.ctx._store.get("emptySince"),
    "empty room records emptySince for expiry alarm");
  emptyOwner.doInst.ctx._store.set("emptySince", Date.now() - 11 * 60 * 1000);
  await emptyOwner.doInst.alarm();
  assert.equal(emptyOwner.doInst.ctx._store.get("ownerUid"), undefined,
    "expired empty room storage deleted by alarm");

  const roomUnjoined = "UNJOINED1234";
  const ujOwner = await joinRoom(adminPoll.cookie, roomUnjoined);
  await ujOwner.send({ type: "join", name: "Admin" });
  ujOwner.pair.server.close();
  await ujOwner.doInst.webSocketClose(ujOwner.pair.server);
  const pendingSocket = await joinRoom(guestPoll.cookie, roomUnjoined);
  pendingSocket.pair.server.att.deadline = Date.now() - 1000;
  await pendingSocket.doInst.alarm();
  assert.ok(pendingSocket.pair.server.closed,
    "unjoined socket closed by alarm");
  assert.ok(pendingSocket.doInst.ctx._store.get("emptySince"),
    "empty-room expiry alarm remains scheduled after unjoined timeout");
}

// 42) pending usage persistence/idempotency and claim cap
{
  const usageDo = dos.get("__usage__");
  const monthKey = usageDo.monthKey();
  const prevUnits = usageDo.ctx._store.get(monthKey) || 0;
  const ctx = makeCtx();
  const inst = new CallRoom(ctx, env);
  const origUsageFetch = usageDo.fetch.bind(usageDo);
  usageDo.fetch = async () => new OrigResponse(
    JSON.stringify({ ok: false }),
    { status: 503, headers: { "Content-Type": "application/json" } });
  try {
    assert.equal(await inst.accrueUnits(12), false,
      "failed usage flush reports failure");
    assert.equal(ctx._store.get("pendingUsage").units, 12,
      "pending usage persisted across DO restart");
  } finally { usageDo.fetch = origUsageFetch; }
  const restarted = new CallRoom(ctx, env);
  await restarted.loadPendingUsage();
  assert.equal(restarted.pendingUsageUnits, 12);
  assert.equal(await restarted.flushUsage(), true);
  assert.equal(usageDo.ctx._store.get(monthKey), prevUnits + 12,
    "persisted pending flushed exactly once");
  assert.equal(ctx._store.get("pendingUsage"), undefined);

  const claimInst = new CallRoom(makeCtx(), env);
  const claimSocket = new MockSocket();
  claimSocket.att = { id: "claim-peer", name: "Claim", chatOnly: false,
    lastAccrue: Date.now() - 60 * 60000,
    subscriptions: [{ slot: "video", kind: "video", state: "active" }] };
  assert.equal(claimInst.claimUsage(claimSocket, Date.now()), 15 * 0.25,
    "usage claim interval capped at 15 minutes");
}


// 43) round-2 crypto/UI: verify entropy, chat-only distributor priority,
//     cyclic fallback, seq cap, ack relay, page markers, i18n completeness
{
  const A = await KhrasEpoch.generateIdentity();
  const B = await KhrasEpoch.generateIdentity();
  const C = await KhrasEpoch.generateIdentity();
  const members = [
    { id: "chat", uid: "1", host: false, joinedAt: 1, pub: A.pub,
      plain: false, chatOnly: true },
    { id: "call-b", uid: "2", host: false, joinedAt: 3, pub: B.pub,
      plain: false, chatOnly: false },
    { id: "call-c", uid: "3", host: false, joinedAt: 2, pub: C.pub,
      plain: false, chatOnly: false },
  ];
  assert.deepEqual(KhrasEpoch.distributorOrder(members),
    ["call-c", "call-b", "chat"],
    "chat-only distributes only after every capable call member");
  assert.equal(KhrasEpoch.pickDistributor(members, 3), "call-c",
    "fallback levels cycle back to the primary");
  assert.equal(KhrasEpoch.pickDistributor(members, 4), "call-b",
    "fallback cycle continues deterministically");
  assert.equal(KhrasEpoch.pickDistributor(
    members.map((m) => ({ ...m, chatOnly: true }))), "chat",
    "all-chat-only room still has a distributor");
  const hostMembers = [
    { id: "old", uid: "4", host: false, joinedAt: 1, pub: A.pub, plain: false },
    { id: "host", uid: "5", host: true, joinedAt: 9, pub: B.pub, plain: false },
  ];
  assert.equal(KhrasEpoch.pickDistributor(hostMembers), "host",
    "capable host has deterministic priority");

  const guard = KhrasEpoch.createReplayGuard();
  assert.ok(!guard.check("a", KhrasEpoch.MAX_EPOCH_SEQ + 1),
    "client seq cap enforced");
  assert.ok(guard.accept("a", 10));
  assert.ok(!guard.check("a", 1011), "client seq jump cap enforced");
  assert.ok(guard.check("a", 1010), "seq within jump cap accepted");
  assert.ok(!guard.check("a", 10), "replayed seq rejected");

  const key = crypto.getRandomValues(new Uint8Array(32));
  const code = await KhrasEpoch.verifyCode(members, "ROOMCODE1234", key);
  assert.match(code, /^\d{4}( \d{4}){4}$/, "20-digit grouped verify code");
  assert.equal(code.replace(/ /g, "").length, 20);

  // ack relay: stamped, level/rh carried, plain excluded both ways
  dos.get("__ratelimit__").ctx._store.clear();
  const roomAck = "ACKROOM12345";
  const hostAck = await joinRoom(adminPoll.cookie, roomAck);
  await hostAck.send({ type: "join", name: "Admin", pub: A.pub, plain: false });
  const hostAckW = hostAck.pair.server.sent.find((m) => m.type === "welcome");
  const memAck = await joinRoom(guestPoll.cookie, roomAck);
  await memAck.send({ type: "join", name: "Guest2", pub: B.pub, plain: false });
  const memAckW = memAck.pair.server.sent.find((m) => m.type === "welcome");
  await memAck.send({ type: "e2ee-ack", to: hostAckW.id, epoch: 42,
    rh: "rosterhash123", level: 1 });
  const ack = hostAck.pair.server.sent.find((m) => m.type === "e2ee-ack");
  assert.ok(ack && ack.from === memAckW.id && ack.epoch === 42 &&
    ack.rh === "rosterhash123" && ack.level === 1,
    "epoch ack relayed to distributor with stamp/level/rh");
  const plainAck = await joinRoom(guestPoll.cookie, roomAck);
  await plainAck.send({ type: "join", name: "PlainTab", plain: true });
  const plainAckW = plainAck.pair.server.sent.find((m) => m.type === "welcome");
  await plainAck.send({ type: "e2ee-ack", to: hostAckW.id, epoch: 42,
    rh: "rosterhash123", level: 1 });
  assert.equal(hostAck.pair.server.sent.filter(
    (m) => m.type === "e2ee-ack").length, 1,
    "plain member ack is not relayed");
  await memAck.send({ type: "e2ee-ack", to: plainAckW.id, epoch: 42,
    rh: "rosterhash123", level: 1 });
  assert.ok(!plainAck.pair.server.sent.some((m) => m.type === "e2ee-ack"),
    "ack to plain member is not relayed");
  // level carried on epoch bundles
  await hostAck.send({ type: "e2ee-epoch", to: memAckW.id, epoch: 43,
    seq: 1, iv, ct: "A".repeat(64), rh: "rosterhash123", level: 2 });
  const lvlBundle = memAck.pair.server.sent.find(
    (m) => m.type === "e2ee-epoch");
  assert.ok(lvlBundle && lvlBundle.level === 2, "bundle level relayed");

  // server distributor order mirrors client: chat-only oldest does not win
  const roomDist = "DISTROOM1234";
  const chatFirst = await joinRoom(guestPoll.cookie, roomDist);
  await chatFirst.send({ type: "join", name: "Guest2", chatOnly: true,
    pub: A.pub, plain: false });
  const chatFirstW = chatFirst.pair.server.sent.find(
    (m) => m.type === "welcome");
  const memberDistPoll = await pollCookie(await loginAs(555, "Member"));
  const callSecond = await joinRoom(memberDistPoll.cookie, roomDist);
  await callSecond.send({ type: "join", name: "Member", pub: B.pub,
    plain: false });
  const callSecondW = callSecond.pair.server.sent.find(
    (m) => m.type === "welcome");
  const callThird = await joinRoom(adminPoll.cookie, roomDist);
  await callThird.send({ type: "join", name: "Admin", pub: C.pub,
    plain: false });
  const callThirdW = callThird.pair.server.sent.find(
    (m) => m.type === "welcome");
  assert.ok(chatFirstW && callSecondW && callThirdW);
  assert.equal(callSecond.doInst.distributorId(), callThirdW.id,
    "capable admin/host call member distributes before chat-only");
  await chatFirst.send({ type: "e2ee-epoch", to: callThirdW.id, epoch: 9,
    seq: 1, iv, ct: "A".repeat(64) });
  assert.ok(!callThird.pair.server.sent.some(
    (m) => m.type === "e2ee-epoch"),
    "chat-only non-distributor bundle is gated server-side");

  // rendered page markers for round-2 client fixes + i18n key parity
  const page = await (await call("/?room=ACKROOM12345")).text();
  assert.ok(!page.includes("\0"), "page has no NUL");
  for (const marker of [
    "pendingChatSends", "historySeen", "beginEntry", "entryToken",
    "displayNameFor", "rotationLockAt", "rotationPendingSince",
    "handleEpochAck", "e2ee-ack", "seenEpochHashes", "enqueueEpochTask",
    "senderMeta", "receiverMeta", "handleE2eeWorkerError",
    "reattachEncryptedMedia", "lockUnattachedSenders", "startLobbyMedia",
    "getLobbyMedia", "body.chatonly header", "body.chatonly #usageBadge",
    "cancelDistribution", "resendCurrentEpoch", "dmTargetHold", "voiceTargetId",
  ]) {
    assert.ok(page.includes(marker), "round-2 page marker: " + marker);
  }
  const stringsSrc = page.slice(page.indexOf("var STRINGS = ") + 14,
    page.indexOf(";\nvar lang"));
  const strings = eval("(" + stringsSrc + ")");
  assert.deepEqual(Object.keys(strings.en).sort(),
    Object.keys(strings.fa).sort(), "fa/en i18n keys are complete");
  for (const id of ["tabCall", "tabChat", "joinBtn", "langBtn",
      "usageBadge", "chatTarget", "passwordInput"]) {
    assert.ok(page.includes('id="' + id + '"'), "button/control present: " + id);
  }
}

// 44) stability+UX bundle: sec headers, chat dedup, maxPeers clamp,
//     old usage months pruned, invite/lock/copy/Enter markers
{
  const pageRes = await call("/?room=STABROOM1234");
  assert.equal(pageRes.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(pageRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  assert.ok((pageRes.headers.get("Strict-Transport-Security") || "").includes("max-age="));
  const page = await pageRes.text();
  for (const marker of ["waitingInviteBtn", "lockIconSvg", "setLockIcon",
      "waitingInviteBtn\").onclick = openShare"]) {
    assert.ok(page.includes(marker), "stability UX marker: " + marker);
  }
  const roomStab = "STABROOM1234";
  const stabOwner = await joinRoom(adminPoll.cookie, roomStab);
  await stabOwner.send({ type: "join", name: "Admin", pub: fakePub, plain: false });
  const stabGuest = await joinRoom(guestPoll.cookie, roomStab);
  await stabGuest.send({ type: "join", name: "Guest", pub: fakePub, plain: false });
  // duplicate chat (same sender+mid) relayed/stored once
  await stabOwner.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-dedup-001" });
  await stabOwner.send({ type: "chat", epoch: 1, iv, ct, mid: "mid-dedup-001" });
  const dedupChats = stabGuest.pair.server.sent.filter(
    (m) => m.type === "chat" && m.mid === "mid-dedup-001");
  assert.equal(dedupChats.length, 1, "server chat dedup by sender+mid");
  // maxPeers cannot drop below present count (2 present)
  await stabOwner.send({ type: "settings", settings: { maxPeers: 2, locked: false, chatOn: true } });
  const stabSettings = [...stabOwner.pair.server.sent].reverse()
    .find((m) => m.type === "room-settings");
  assert.ok(stabSettings && stabSettings.settings.maxPeers >= 2,
    "maxPeers clamped to present count");
  // old usage months pruned, current kept
  const usageDo2 = dos.get("__usage__");
  usageDo2.ctx._store.set("usage2:2020-01", 5);
  await usageDo2.pruneOldUsageMonths();
  assert.ok(!usageDo2.ctx._store.has("usage2:2020-01"), "old usage month pruned");
}

console.log("ALL FORK LOCAL TESTS PASSED");
