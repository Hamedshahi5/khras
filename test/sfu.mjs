// تست زنده‌ی نسخه‌ی SFU: صفحه، حضور در اتاق، و endpointهای پروکسی SFU.
// صدا/تصویر واقعی فقط با گوشی واقعی تست می‌شود؛ اینجا تا مرز SDP جعلی جلو می‌رویم.
const base = process.argv[2] || "https://tamas.example.workers.dev";
const room = "TEST" + Math.random().toString(36).slice(2, 10).toUpperCase();
const wsBase = base.replace(/^http/, "ws");
const timeout = setTimeout(() => { console.error("TIMEOUT"); process.exit(1); }, 90000);

const page = await fetch(base + "/?room=" + room);
const html = await page.text();
console.log("page status:", page.status, "| persian title:", html.includes("اتاق تماس گروهی"));

function client(name) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`${wsBase}/ws/${room}`);
    const inbox = [], waiters = [];
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      inbox.push(msg);
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].pred(msg)) { waiters[i].resolve(msg); waiters.splice(i, 1); }
      }
    };
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: "join", name }));
      resolve({
        ws, inbox,
        waitFor: (pred) => inbox.find(pred)
          ? Promise.resolve(inbox.find(pred))
          : new Promise((r) => waiters.push({ pred, resolve: r })),
      });
    };
  });
}

async function api(path, body) {
  const { token, ...rest } = body;
  const res = await fetch(base + path, {
    method: "POST",
    headers: { "Content-Type": "application/json",
               ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: JSON.stringify(rest),
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { status: res.status, data };
}

const a = await client("الف");
const welcomeA = await a.waitFor((m) => m.type === "welcome");
console.log("A welcome, peers:", welcomeA.peers.length, "| token issued:", !!welcomeA.token);
const b = await client("ب");
const welcomeB = await b.waitFor((m) => m.type === "welcome");
console.log("B welcome, peers:", welcomeB.peers.map((p) => p.name).join(","));
const joined = await a.waitFor((m) => m.type === "peer-joined");
console.log("A saw peer-joined:", joined.peer.name);

const authA = { room, id: welcomeA.id, token: welcomeA.token };
const bad = await api("/api/session", { room, id: welcomeA.id, token: "wrong" });
console.log("unauthorized api/session status (expect 403):", bad.status);

const ice = await api("/api/ice", authA);
const schemes = (ice.data?.iceServers || []).flatMap((s) =>
  (Array.isArray(s.urls) ? s.urls : [s.urls]).map((u) => String(u).split(":")[0]));
console.log("ice status:", ice.status, "| servers:", schemes.join(","));

const session = await api("/api/session", authA);
console.log("sfu session status:", session.status, "| sessionId received:", !!session.data?.sessionId);

const pub = await api("/api/publish", {
  ...authA,
  sessionId: session.data?.sessionId,
  sessionDescription: { type: "offer", sdp: "v=0\r\nfake-sdp\r\n" },
  tracks: [{ mid: "0", slot: "audio" }],
});
console.log("publish fake SDP status (expect SFU error, not 500):", pub.status,
            "| errorCode:", pub.data?.errorCode || pub.data?.error || "-");

// پیام published جعلی از مرورگر نباید اعلام شود (نام track را سرور می‌سازد).
a.ws.send(JSON.stringify({
  type: "published",
  sessionId: "fakesession123",
  tracks: [{ trackName: "evil-audio", kind: "audio" }],
}));
await new Promise((r) => setTimeout(r, 800));
console.log("fake published ignored (expect true):",
  !b.inbox?.some((m) => m.type === "peer-published"));

const sub = await api("/api/subscribe", {
  room, id: welcomeB.id, token: welcomeB.token,
  sessionId: session.data?.sessionId,
  tracks: [{ sessionId: "nonexistent-session", trackName: "nope-audio" }],
});
console.log("subscribe fake track status (expect 403, session-locked):", sub.status,
            "| errorCode:", sub.data?.errorCode || sub.data?.error || "-");

b.ws.close();
const left = await a.waitFor((m) => m.type === "peer-left");
console.log("A saw peer-left:", left.id === welcomeB.id);
a.ws.close();
clearTimeout(timeout);
console.log("SFU TEST DONE");
