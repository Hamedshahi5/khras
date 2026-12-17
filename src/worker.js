// تماس (Tamas) — اتاق تماس صوتی/تصویری گروهی روی Cloudflare
// Worker صفحه و اجازه‌ی ورود را می‌دهد و با کلید محرمانه از طرف مرورگر با
// Cloudflare Realtime SFU حرف می‌زند؛ مرورگر کلید را هرگز نمی‌بیند.
// Durable Object هر اتاق: حضور، اسم‌ها و معرفی trackهای منتشرشده.

const MAX_PEERS = 8;
const ROOM_RE = /^[A-Za-z0-9-]{4,32}$/;
const SFU_BASE = "https://rtc.live.cloudflare.com/v1";

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

export class CallRoom {
  constructor(ctx) {
    this.ctx = ctx;
  }

  peers() {
    const list = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.id && att.name !== null) list.push({ ws, att });
    }
    return list;
  }

  send(ws, obj) {
    try { ws.send(JSON.stringify(obj)); } catch (e) { /* سوکت بسته شده */ }
  }

  publicPeer(att) {
    return {
      id: att.id,
      name: att.name,
      sessionId: att.sessionId || null,
      tracks: att.tracks || [],
    };
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/verify" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch (e) { return json({ ok: false }, 400); }
      const found = this.peers().some(
        (p) => p.att.id === body.id && p.att.token && p.att.token === body.token
      );
      return json({ ok: found }, found ? 200 : 403);
    }
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const id = crypto.randomUUID().slice(0, 8);
    server.serializeAttachment({ id, name: null, token: null, sessionId: null, tracks: [] });
    this.ctx.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > 16384) { ws.close(1009, "too big"); return; }
    let msg;
    try { msg = JSON.parse(raw); } catch (e) { return; }
    const att = ws.deserializeAttachment();
    if (!att) return;

    if (msg.type === "join" && att.name === null) {
      const others = this.peers();
      if (others.length >= MAX_PEERS) {
        this.send(ws, { type: "full", max: MAX_PEERS });
        ws.close(1013, "room full");
        return;
      }
      const name = String(msg.name || "Guest").slice(0, 24).trim() || "Guest";
      const token = crypto.randomUUID();
      const mine = { ...att, name, token };
      ws.serializeAttachment(mine);
      this.send(ws, {
        type: "welcome",
        id: att.id,
        token,
        peers: others.map((p) => this.publicPeer(p.att)),
      });
      for (const p of others) this.send(p.ws, { type: "peer-joined", peer: this.publicPeer(mine) });
      return;
    }

    if (msg.type === "published" && att.name !== null) {
      const sessionId = typeof msg.sessionId === "string" ? msg.sessionId.slice(0, 64) : null;
      const tracks = Array.isArray(msg.tracks)
        ? msg.tracks
            .filter((t) => t && typeof t.trackName === "string" && (t.kind === "audio" || t.kind === "video"))
            .slice(0, 4)
            .map((t) => ({ trackName: t.trackName.slice(0, 80), kind: t.kind }))
        : [];
      if (!sessionId || !tracks.length) return;
      const mine = { ...att, sessionId, tracks };
      ws.serializeAttachment(mine);
      for (const p of this.peers()) {
        if (p.att.id !== att.id) this.send(p.ws, { type: "peer-published", peer: this.publicPeer(mine) });
      }
    }
  }

  async webSocketClose(ws) {
    const att = ws.deserializeAttachment();
    if (!att || att.name === null) return;
    for (const p of this.peers()) {
      if (p.att.id !== att.id) this.send(p.ws, { type: "peer-left", id: att.id });
    }
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }
}

async function verifyPeer(env, room, id, token) {
  if (!ROOM_RE.test(room || "") || typeof id !== "string" || typeof token !== "string") return false;
  const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
  const res = await stub.fetch("https://room/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id, token }),
  });
  return res.ok;
}

async function sfuCall(env, path, method, body) {
  const res = await fetch(`${SFU_BASE}/apps/${env.SFU_APP_ID}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${env.SFU_APP_SECRET}`,
      "Content-Type": "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch (e) { /* پاسخ خالی */ }
  return { status: res.status, data };
}

async function handleApi(request, env, url) {
  if (request.method !== "POST") return json({ error: "method" }, 405);
  if (!env.SFU_APP_ID || !env.SFU_APP_SECRET) return json({ error: "sfu-not-configured" }, 503);
  let body;
  try { body = await request.json(); } catch (e) { return json({ error: "bad-json" }, 400); }
  if (!(await verifyPeer(env, body.room, body.id, body.token))) {
    return json({ error: "not-in-room" }, 403);
  }

  if (url.pathname === "/api/ice") {
    const iceServers = [{ urls: "stun:stun.cloudflare.com:3478" }];
    if (env.TURN_KEY_ID && env.TURN_KEY_SECRET) {
      try {
        const res = await fetch(
          `${SFU_BASE}/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${env.TURN_KEY_SECRET}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ ttl: 14400 }),
          }
        );
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data.iceServers)) iceServers.push(...data.iceServers);
        }
      } catch (e) { /* بدون TURN ادامه می‌دهیم */ }
    }
    return json({ iceServers });
  }

  if (url.pathname === "/api/session") {
    const r = await sfuCall(env, "/sessions/new", "POST"); // بدون body؛ {} خطای ۴۰۰ می‌دهد
    return json(r.data || { error: "sfu" }, r.status);
  }

  const sessionId = typeof body.sessionId === "string" ? body.sessionId : "";
  if (!/^[A-Za-z0-9-]{8,64}$/.test(sessionId)) return json({ error: "bad-session" }, 400);

  if (url.pathname === "/api/publish") {
    const tracks = Array.isArray(body.tracks) ? body.tracks.slice(0, 4) : [];
    const sdp = body.sessionDescription;
    if (!tracks.length || !sdp || sdp.type !== "offer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-publish" }, 400);
    }
    const r = await sfuCall(env, `/sessions/${sessionId}/tracks/new`, "POST", {
      sessionDescription: { type: "offer", sdp: sdp.sdp },
      tracks: tracks.map((t) => ({
        location: "local",
        mid: String(t.mid).slice(0, 8),
        trackName: String(t.trackName).slice(0, 80),
      })),
    });
    return json(r.data || { error: "sfu" }, r.status);
  }

  if (url.pathname === "/api/subscribe") {
    const tracks = Array.isArray(body.tracks) ? body.tracks.slice(0, 16) : [];
    if (!tracks.length) return json({ error: "bad-subscribe" }, 400);
    const r = await sfuCall(env, `/sessions/${sessionId}/tracks/new`, "POST", {
      tracks: tracks.map((t) => ({
        location: "remote",
        sessionId: String(t.sessionId).slice(0, 64),
        trackName: String(t.trackName).slice(0, 80),
      })),
    });
    return json(r.data || { error: "sfu" }, r.status);
  }

  if (url.pathname === "/api/renegotiate") {
    const sdp = body.sessionDescription;
    if (!sdp || sdp.type !== "answer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-answer" }, 400);
    }
    const r = await sfuCall(env, `/sessions/${sessionId}/renegotiate`, "PUT", {
      sessionDescription: { type: "answer", sdp: sdp.sdp },
    });
    return json(r.data || { ok: r.status < 300 }, r.status);
  }

  return json({ error: "not-found" }, 404);
}

// Vazirmatn (OFL-1.1) — self-hosted, served from /fonts/ with long cache.
const FONTS = {
  "/fonts/Vazirmatn-FD-Regular.woff2": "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",
  "/fonts/Vazirmatn-FD-Bold.woff2": "d09GMgABAAAAAMLMAA8AAAAB1LAAAMJvACEAxQAAAAAAAAAAAAAAAAAAAAAAAAAAGoI0G4GeZhy3BAZgAIdUEQgKhJIUg8NRATYCJAOpWAuUbgAEIAWMSgfoLAwHW/mhkQXWxjb+0DcFCeqbWG2EAWft9k9E4/C+Moytw1W+vKVjbHgN86zD0JtRBcjsD8/+/////39JMpExS67lkralWETQCbptr9uHUJvygBSeorlkqpLEiqZYrSNwh40gmUEKi0ysp2TKKaUbJBGrjC7ZVXLlrk9zEtduia6yiVOcAedFXQDRFGA2mDSuZXPZqPp1vuWIH9DukPjas0xUF181VQ7eCRuDVnwHDo3LcdmL5AHsweNqj5skWc+N0032/Ixv+IqP07iYytJVUiXAQz/xM+gLfuN2yLIUlQeX9KQY9CNUE8UUZSdOhCQ8C9XGsEU/FA+X/i9HoxpbFgMVLKEv/I7T6ntrCeawAzf0EMqIju+B5HfcjYq661mMFunZ52zq9eofa74eUqNVQhL/BqSC/lrz5uoHZ8gKyXi/sE16klPMHJ7xBstb9T6OMWq8GqHPtVaVh/tX7mpSfnf4P1qJaFJRgsaAOakp4ktAHLdyRGlLRGxHu9oYT+aLlmzrfbAojGMI1nkqXuZ7OZFPb/TEq/eq3ov+51W9mHqdL/pVbMywqbGprTFss7aq4Xm7vff/v+Eczt05Iy5kzLPPyhjrzoidhpKk0hYaShp2UtpaUtGSskZDhbasnbHiOMLFPaUws26QBP8f+z37tfY+9yGaGBJDE9NKSgwND8WzRY8ZQrYfRd/RXJkJHYb4AGhD8Ay1dcCurCzJVjh0rkbi/7Zlya6HushPMqblbalTAf7hcFpxOoysCbzVot5S0lP27Dc2d3ADQkzxYXbbNaWeMpJETVXVruvsNR789uP5dyeTzHmP7yfkomVQQKTr0HZVyDoSsrayjvGeyf371yt3glIllfBwfhuwTOk6236RK86defhaQqKDNrL8aO+K8QJpAGr0re8/gKR6/Zq4fanZ07PTTKzV5lOj0Tw+hGaSSE8lUc98b03kVBHPhGwR+1+u/877VCdAigskxKTNRsQWu5lfU9/zv5w8dto1bg6SkPihFenYTDUOfIjxmcux/zyg96GkxE0WSEKyxh5jq3WPdFZVtSRDdZVk79wDQJABpkANhgG0h7xAY7kT6S6zd7NDBMNB9E1QEKBw4t4faTi2Jj5Eo8670AJ6a+//dwEE8PzX7Wfn3Nf2+YEFFEOGieQawiYMhBnP3vcv0T+w7JqUyDTarTl/zyYkqphM3QRKKINf/Oe5/qJRgY41xSoAggIQSHZ0QjgHXlgN0XQ1SMshqUGLVZJUU414LaIbEa1Y2rSppJqKQiimRYoWK9DSK3BwiB4ieqJwRrnj/mNf1c0TvCQIrdqW7SH04c9wcO4QQHTCSnbRzal1WbItZxPe/gBo0ad9mFMTZ+6fN9Ws/R/DkQYU6SOk3TWdBUfqovZiq5XXIeXyiubj/RnM/PkYYoABSAJDSBSpQIDSLgElipRsDAjqBiBWpkjZp0CHmBlWe5TooLCJ2pOD1iEGnS+EvPaFkFu35YUQ2vaq8ooyFZ3PbWce4qcqvcf0CfwsYhFnsp2OszrWUtLNzJnVbmazDrTopIWn//3+V8UbapUSCVFTf2/fPzPvmyTwg/ttM1cQraari+YXEhoKKREKhNihUE+0R/huy6yZ0Xi+fq/TmQjzrztOJgEr3lKXVtKFwaIZLEIIjArB19gv/1vMDny6l2QSk8nDD7FEhEgoDMkkEQmZVPE/Z8/PNslf2j5zzlf3zhcKIRyTsjWHNZetCesrChQKYRkkRqIcKMnx+7k6szYsREoVjyRSfvv3D/sMSxC11NPJ2/CkbURKIOQIif+zmbba+fPf02ml9/RN0jpwlkk2FzVgt6Wrcm9Ac9bst2Lt8QpMrABXVvAgBHKAiiopSuAuBM+vdLr5b7ifA2HB2A1W7Sb5vbf3ctynMCkqlVUONDgsXKssZOcJ7TmRmn2U8qq7Lgv0gCg5WTVzgMb8CSMfKvf1ut1jUT4uhOfdBKMN2e/sxDf8yRnxfoWWYo4uhBCMMcIIoQkhTAhHKKHLfu9BuYzyqhU4sD84xLoDIQYxFhvaXPq9jFQ0ARcqzL7/cRhjxCIGMSxO/n32l+pHIDw2UQlJABtZ2H739o/jvobTS0smJh0RiPjaKP/8s86n/czmaaqb1mULCpYK2hNR2J2779RRNtToVO7kA++oOvTiO78MeVJ7Z3uHfASxiGCMGYwRgzGDEUJ7/BYidBOzFQJeMZm7H3n6Hy5pvVXls374gK8BnECDINgwTriRgBXPxFgBlbZy2myDdkmcDsdg3HHOhDuxq73ZMxgvDXVezQtDxpHNKXFYfOLZElKPNaSBrTGNWFNa2FrTirWln21A8YgNVD6XBq9asgf2ZK4N0tMpH9isVAzS7FwM7Wxm50HnwgcOwADIQAwCOAiGAGRQjDEw4vAOPhIYDBwrzAcdCZzSAASCAhgXYGKAiUGgRYMALdw2AzAAIwgxAyd0T5p7/lrGvcvOtvGis6r2omeu8yIKhAGg+AADYGAQFo8bBQEHMXs4AR4BSDvsuycOmP/A5vhYYJsEV937D3UO8Bei6+N/KGankCikGunEEuBnTAoGDL+mCQIZIYQRAaDJNpDFgigYFKJhH+B2YVEpRfR0YVpSx25rtSycdLbrnl5dXT1FZWjO4usseo+hLsPu9ACiQPiXHxI4FDiCZCNCgk4MgzgJkqSsI02GIiXKVKhSo06DJhYt2nTo0qPPAJshI8ZMmNrIjLloW6VIdcJJp5yW5oyz0p2T4bwLLrokU5ZsOXLlyVfgikJXXVPkulr1GjVr9cEnn33V4Zsffvnjrx59BgwZMWbCP9NmzVv0H8/aEA0ckEBDHorAAAcCiUJjsFTVNbV19Q2NTc0trSEOTyAUSx05cebC1cZbzZm/cNsXnUox9/7du0/OECFITysc8fAAzi9kq1p1g24vnVlgjblLhgMoa2h81p4dNmAhvDL2qXkNbL9nbH+3sP3INoiiXMGgpR5UA2AYc7DomrYf/YAkV7BCBvobm5s7nxCAkvIQt91rAzcAwSZDYF8uugCBHa1zjOYuS6sSiY5kMnJ7H76GzrBeh8mw+JkrLPQMZpwMzHgnWyABiXNQDVLkGrRsrFxPRngHxg5uQQ58m7byJOUFhhnkMww8gpChUbQz2FixMCn54/eGBSfOXHnw4s0Hh79AQYKF2jp/dGda+dt/kQceeqREmXLPvfDSK1VqAuuEfYf9hP1m5y7DRs4mDCQUoATlwngxkfVlOlPFwmDbsB/ZNtn9Nldu3RmLc7gwcdJaa/N506a3tIY4PIFYBoHh8ASirvFz7jr6BgAShUqjM5gsnkBoYkrRGf///LtlK9asXX/9+OTs4vr2PhiKJtKZbC5fLFfrjWar3RmNJ9Pta8vhEByKw3DaGmMYzfdQTMrh3VTzRihM0JmiMsNQhBGG1YRxE6bN+nJ6ddD9jVHv0evj0bbeFP90QwJdB0IbWSdRJpLKdorDwTpLwAid3XRxmDGOyYkLH37TnBkUMKMCZ1hw1pThSHXCSaecrjenyy233XFXcb0/Yx546JES5Z574aVX9c2MqvTWu1o1w2pWa4ejbrrUW4NGz7Ipo30mkilUOoPJYnO4PL5HJLl4liCF00EFHaMqoody1ZjRYNGmSx97NJnhsCcd6+POxQmX6gpv6EkZRtJFgmTXpjhLc6qWDj0GDBkzZc6KDbvwPFVqelTq01VvmrHq1evyaD3zajN6fZjh+qRsv+vITvmWP275S/lH+g0aNmrcpKlxpkZrLi1YsowXa60G/OFGYKG9ETlG08Fk+pnOOLP5oyhboTgdoXzU8GzCuIRpeL+wNAmHDvQYMGTMlDkrNux41i8zvjqmf8+fap6Oej/99TGPtqkp/umGBPpBFEZTymQmmE2bomyF4pSGchpXmnLUm2b9PlXNPlXvN6frY1Q+v61hoLsg4Vgj60EHBWsmGbui0FXXYrGEOk1adOiFQalW0zHboQ0PheC0EHRWsEAFZmBCCDp6aFgkhyApkUSmUOkMJovN4fLEV2SwrxyUFF5Uqhzi2Kr3PM/88Msfw0aNx1QHFxhACEExnCApkUSmUOkMJovN4fLEV2SEfRlNz/zwyx/DRo3H1G0c5FcaWL4gwiIFNehldPQbjMn5/G9NmjJIuugX5QIAAADbYjhBEapBVjMnfP4Rg68ZgtTAmRWsKmpKmFROzaQwEaKoaORjw476MLP1qTSAwEK7Q5orWR48p30mCXcuCCJIeeVzvPAyXpWgoKJX5lwIWfIUwquUeFdnkqqcbL3wKptO/TlITJ4FD16HRttMrs8zv9o5Ddqye7EREg9m6jq8mK9OE4jnM7JeRh85tma6d/0+A+uHn/FrUWBmOVN+GG1mkyZNLidhC0KgBE31cqzhFVODcJ1bZvtD+aD96rbxheBPmLS5BsWZCP50BRFFBKvvOFMuaBrFnpeOjoq0cXNvMlTMdZgLU3Rh6HVd4gYiyMaWwt5fEDBgwtiLG6aW//ybjH/DoSa1/NC2v86GHO0eTYGkzZEmBV2EX0oEUvU2sYXrk+c154UsnPnO/wwNs2OnxNH5sP6jpsi9qVYxVSk+X5djfQBxJgQyzBMMMOLocWyRI+teO76rVN/0u9kZT3ONvdYMTMdMxF1HZrRgd5dnfsHmpc+lCMw/68f5N8fmhjEqi6fXPj11UzGNg3FvbbA/BNzTk2uK1n1uEt1vcuUBjpDi82+OBwefsGiwqbriqTtvZ7gSQLyCODLcM6avtpLZtcpmSiGJ00XejXECzu4fChliW4xR7Ts4PTMyAzMyu9eH5ntFuOrV8m763gN5eD/mxryY1hmfIqKo82AaplcvNFpG3oTxZnY0599O5j1QRbyzqnD6JzMP7/o8mfPzal4CjIsyjyd96moxwrPscWp6lGYiHnmJeTMUqfqXRqrJ6hofpTaFKIal47wMQAwpqe4RV3mfDwY+IVFqfAbCthmtHR+qNcbgau0Z/Zj6gjdwm6uyqGnrc3dPIODvp2b8qnGvU50YuKeL9x6YkO/LBz3mavCGA5r7P6lqNDI/Tb52tN4zc2hazsSIztQi/jN0WczuMb0ZXmvoolX1ivPa7lzy8bfaKi3e80AMUp+ZmI75O0OAx1TSWiqcCNfNeTvv9Jfpn/Js/CHRjlRZrbD+jPxK9va19Yf8ra/y5ty2Hsa7u3IIDdiNO1r//IHKrqUq+lQHaGLw30Pc1MPIwgeRhY4gt7Rjz4ET1+Mbny8O3nSKkAEdTOaPx89Nt9x2x13F7h/v8OrI6mANsCZYC+w97COVtUU2hHqY6Rx9eEhgAir2CKhw4CaBmcEs4FaHQpqLFDAo8dFBT4mUPBwadfJKOSByAleJTN0GK25cWk/qaZUdFLE3sLcYVZHXxdLWyL7COij9Fnfuqu7Do91Na/YAKY3QCl8XlyRBkiiYqJgUISiRoYxGBUQVDhYSWgTRJkEPRJ84I0IYI2FiHVNSNqIyQ8acKDt47BFwwOCEiOvDjLgYx1B8EeAQE0iATeiCCRBSihSnIZwpzVkZcGTeA/vNz/+Ka0gUuWRuKobnfhkeKEGkrBjlXkGpIkA1AjUEqIVQB089hAZ4GiE0wdOMpgVDK5r3GD6g+YjhE5o2DJ9BvoJ0wNGJyDc4viPyA46fiPyC4zcif+DoQmR4H6ZFxf4rxaP3b3RYEpeCA945wTCFUkpQbk4wiBdBEBBFkARkEXQpzFIqKt2VGP1ShoY9loqmpczNs7TM2joIakcyeSrzVRCoLJQgEi+uexJJUmkyWW9L6EjKsSquJO689y2PvmGSfOerTZgUkzz5wq3v1WINvV2lbirulpVZ3zroUJxz4p2X4ILEFye7LNu3nd3bPZze+UHVcN2nB/fgwunvTfGtjQloG7wl3FmZL+eNyIows+5Fg+8U93WFVIEaps7SoLQRHUKPv60yWyP3lA/lwHMKLym8pnMEvAOqgRo+1NK6JNdAzYDTivWekQXjY2mv2HLdBgMnkYsA+KSDTCeffCPznZ0faD+L/Grldzt/Ot0HH/pRBvgwiDKJMg1mAZ8F0GARBIcExaHBcFhrw4ifeAJhAp4YQWIoJImSRiVJER5lCOoQWJj0IBhAMERhtJ3PC0prMuJBWJjnEBcFFBUUdo7iR4ZwszABr8FJ61yEOEJaXfCB6OrvCAUKIF4hLABCF+h/4x3cPcAjwCPAI0BACAgBIeeQL18GSCfId5CfIL9BukD+QugG6YHQC9IHoR9kAMIgLaAFU0tQKBQCg8Agn3eHmZhAjAE0GSjBRNjWV0U2ZCMXcpEP+WyIDVEIhQuBzQWfBNXVGrGGsy6HLNZDaay1WQ8ls9ZlPZTSWp/1UGJrNh9D6e382iK3yI1qOxlEewN1/Bic6ub4HUF3DKKnoWgfpIyw/AjeFQsjQgbSCiTGoDAYFHgMBoPBYDAYQoRGCtUxiCEuVo5J6O3ORA5Re4iIoEEepO+rNGMjEwOB15FgUNmz1dB6vdxA5jOfm1nMUpaykpXcyZ2sZS0b2cjd3O17XKt0J95dqrKXvT7g10j1QR4PQ64tzo9hRwHJyYs2EAJ9lhtNygDgZ+QY0DvUPCsDJQqFQs+QaaR3KHOnjLA+pyo4WpwIPAJ8EMQZUJkBZQlCYBCuHTaqHfqCaBioERCNAjUGonGgJkA0CaZ/IJpaAxXbM6zBibbnAE4L9WRJS1nWcnjiZU1rfyTjF+yfJo5kGHejp95/NZlFP/g/SpzSHGAlIaSkyKevQBEXNz3lpcwr4SpU2aLGnJ0Ww4aisDM/JlLty1rqwEeWPGEA5NAjsRUF6pUgSSQkkdILLngZJTbpMgsh2bJPbkrlmOo0yjvNOVJAXnyoJxd0P///BR8AQ139kEsNq6pQRXNnYd6h3+aX/fma7Gff5Dt832bffzxLRiTGNh4T/Zf7IfPNqZQmPRh+S6d6Q3pBYbL+dHI3u0KVUssrWmon2qAh5/LM/yYiQRZaJsle51wcYbnu+si3XiQ2+PVvxB+ubd+SOedjnmeOPyJklSkmMemMMSOXAjMYIjkpVF5VTYbQSQ8jxM9rGNPNSVlqrLFJshPe8e6K1umhZ5vajTSFtKWtjZpMylJoqYqnfJLNDDiQXy20VJ0THAC5Ci0VfspKTm8tMxw0Y4hUgxMcAAAcHwb5OK+UkY3ZYwNqkJ/rVDJYoKZSBidUmLKYO8YcyVVs1xiMcJVYOLFF7SmPcsgY9ZeKXM7yNhdZqoi5heZ2KmOOoefyr5gASYDCLUyFBstwVsrgHAZDgwcqqsXoCPyCDNIVOA6jrQCjQoVVZiHD1n12xerWss7ZafUwDnNwCjvhVXks9SuKqBQGmq391xTTkGIbW5d6bTLWEpzLXu3Rt00ugRU2trVtaeenmtuiVrQuEnyI5MPtfY4+u78j3OcBs4Rua7vUta3f7v7CJz1e+KrvN/ulyzkAaZPIJOp1Xg8Jg+yRldGw50+88/WfhhGFHkaYY4PNo3Db+Bkn230IeP7h8aSGeL04O4t8SqjiG/j9TQ200c3gBvdi3mAa/aAYdAG/MENljFzfui4dMHWJYrTz2m3tHuuLlaRKVIWpiixEO6w+1pK5uK5C1pQeH/ZO1yIry0K6r/0OVV5KxaFKXT4LUUQlhDoSpVQ00VUIsrCxn3Hkm2cglXkK8/X/8txD4MS5x8L72Zyh+5t3bxNIfhh9Zf19IO8DMv+Zxc83HBgfibmGY1I7Xm635fv0I8GwuNchHQs8fmPk9mFIvFY4SserZwxbSgX0pCWfDL89pBUsQcvOP/wlH2zXKygFNVv3GaKngKW1oBmgu6iR1OkIl12qiJ4AVu4w3gckulZJVIw6URKRf3eMhohyLlU0N0gmlBEVCcGfs9i2rO2+RZQuJKx0qTkInycdXiNBIm20OrVV6AqkFQoBxQFjwFrn2sOPlBDuB4g7iYtdiBLCK+ulks/CYTVQLGkOlC/6DItOTRXWoFY4SouSlPCKmMTWpKEq1Y4VSViPXDJ0Lp4cp+JRqKRBebC5iENU4XaRYuI2gJoGtcit+SK5whXcTMUsgVJcgyiHMKKZ8o6d/x4Hm9UhUMR55edxJOGSVWmTGemP9UQ8mmFvAmfobFNEUY7cLc9ZIKhY8yGh+OG61dJloChXIRpgZtTNYfWDzqPqPIb+uycvRVwhly933zo9fLNQvE+ELZWsWAIoZlDMmgzyzQhWE69pJRCsuHbwmijBUaRaoqwFioUcSeudiCwDwj7dfwwqaFYuy7BUz1uqzNbTVvNiJaDtXLEFGL5SpDV+4k1/bJoIeCjn6y8yZJGKSWjRADQf3AE0bKwEzaepeDayM4PzhwU42cRiUzY8PZ6VzX0s8VuTUnjJ930N191fy/vtF2gRgIMMlQQmhaLqvY0IoHqbV+9XVLTXNSAgYy0MhAhGmpo9EDGjFSOiirSpLed40GSPeSa0KBmVj0SkIpMcAPaEwQpcOXMBm7Wuu/rmOOOdG3pszyBIQELUY5pmqvoAC/0QpjVOOE3YyVNe8p1Q09gcQ5gIHuJF73r7BVEwTilKVaaylK0c5atYpZrSqtZa6bufkrxM9FULjjXWUcb7ld/6o+dCRCnhA0s0fQwWhodL+frGF00xilW8EpQhggpE1IxuaNNTvuNDn/iHeQHo8NXusEChg6PWJbq+MscPoQ73+r7PabHhZbUEImqkopSmdBWqSCUq04KW9EInDvCGt70bLlL441eMT4hveKkCFayIHFfazh0LOCyhYixAG0QB6gWF4dNMQmsQbEI5KQG40ZsWgioLThAlQAy2UQwvdWQZSumRyC0COI/1VAfodbEdc/0xFBf4VkjW+AZnJWBrQ9hO+cqCpaLEqgl2o7fxkHQNBkqRsqaueItPI3gS1TEBT8fglQirOsj5JnmlI/Mif2LMBwCOKzEPWp9PtGab4C3OMbWWg+IGbQrZtvcPxaNEi/B7zuAosg9gKt6PgrFd5lCH3+0AI1vhqNGcmkgTKLq9QIVk8sUqUanKNKUtKOKBsc2IhOIEycIhMTnlGxSL0d8G6BB/eJRwhc/m4BueEKkVVxVaGB9RCRM4kew3Vze16Md+ih+YgYTwKjcd+UYsvxU/EQJiZbFR1MCCL7qgcYrxbGARj0QkIxXpyOTSAKinlKuVikUf6njGz7CrfeCHEcY8HUEIq1VRAhP90LiBp5OhkWRF/YwACDgpowNkOqxBst3hQ8hPPx3BicR/RJAZ+RiHwhQJBWfhEUxw3fUU/cCLkXVu4vomtakRxwpjUJWEu//ZoOp3/+sFdbJdMeCDv0NXclRjo+yEJkbVKZ2Mmmc6G65OhzWu2Nt+AuPkzAlKjmsn7cM+Ut6WmiI2H0oDA8FwoEIKVFGvSHoZUkzpcRpKUkuMYo5UvWITVNzik497NAHPlW4/VxLW9/2V+JV9vLiM1mbdNirxSd3UzXrSH1Kykp+Sj2KxqUpD2jYr3fOcRzWDzxU4nz1+LMFn7HF6PPolr7OQFexIzMam5j6BNUZa7/kgz3KS892IW8pHamZcbL6FB4IRMWHsOVwIPE1AkSoSeVTR2vxXMMES2yWd8Gg4BmiCekxEv8gkgW57lMSPi6CVSbrIxxGsbFvIoZAyamiCRC9k5phgLg9lFncGYRHfgfTqvctusSv7/PtI84hDznjLBUusFdtFIFDwIAQMGRSBo4MBZiBA4oIXGEKq9uECPyRDoA8M6YV5VGxC8j5WmWKTLxlb0nwSHpXO2RP5Q3LauTN/t4hPm162fIooIb+s+d7CGljPb6OR5tgGo/bnpo8BhhlVRHjjWfayRNq2wFe3PStd0Q0y1fMX0DV2NPWiKxdEpRXVdfe89fKkG8/tRYj4LWc+/MVvQtErNQmUXtqka0kln2pa9l3JRIakZXZ2aAtdkIFKpMTl7G5geKx1WX4l6SQiFGnqVYfw2OTM6vxSE7d30Z/NL+lwTTvYtqfudoqDT2cGz6TZEDjWkGljr2EWMmycPHbJG9lsm51GVu7N3u/6g0eOf5xl/KM6e8yS/oLfDXTiZiUJfAPQTpfl5zExiXzM+/T04cbldjsuHLEn8Rvgdq5A8Qo6A+8XfjtY/vj+Q+/vHVP6elqrL8UU5tOsz16Tm/GOoOqwWxreNuv1y967o2jvFQvvvevpP9GwuThz6Qp1F5t5T5x21h5JfjjJ+PsrcrfkGrBZFHo/gSf6ikD8Eu4+ebVpuTTuP1L0IaFWDCELtd0iEQZwvaaviJj12nD1tbs1F8O2ExO9yknBhPrgDY1BxZNwYO0lXUvXkYtITNh6eK3LlxUtS/h8gt3GE8cvJ6aRgul5be44XDlCp72pd1nMv7F8c2E0PlGUufpUvVKy530p3/Wi7zeQAV+LqXT91hKLzKsitTynb4kEq7n9CkiiDWOv4F5/VNWA4qcDFqfT03DkZTNImNxwukDV9cxZX52B4E0pJ6+AaILO2xeaGo9R3l+cnPc8/Ez+WdF5e2uuXy9JtLs4rLuk8L3caL3Q7byoIgmdu/9nlUo1kJoT+PzZi3jqDm+utYpd4p3Ww/dNTGDt5LdmGughdluGyAsJPurPmt/eRhx5K8PVIvmiqsa40/2SPNE46W4ntLVgm5sv4QunXNUQkdnSejP4fnRJ+iQ5aK22Dv6751zJGt4jIbxdEtJ86yKVBmLX79Ls+V1kdqoElc+UohOR1f8V2bIpt0QqCCH2+7dHDKwPvj+GEV/HaFjuZkfxZ3u+2cET7xwNfidH6VvItVZ7q0/JmbtahUgk2bNP1yp2+ZV+6auDmyZe9L40KmSvIZZovuTB6kiPwdfZWTkH2h4qJn7tv9uj3xw9xeendLUfOOZuw8a9W3gK1FvEPiLTVF59qFjC8ien4czmhYfVqu8T6Pv/L+f7+65FgeX5lY1md4KS10562pl5/CapUDi5zht5AlqYd4N+o7eDodPngPAASMrWtL04+QNunYSQTE76UOJKl0RAhlD2tK7nBG5vdXtr0V8PNLQfBKRU1bOyg2PrPgIT2hSn9/F9g4naR/VT0oaHfN0Xy0X2tLcXuXw5e3q70la9kF9ufMwr6h/yj7FO7/QatlL7ttpPXDVlaY9HiQpVHFKAQKdd8Z4YeRHwoP8nUc0xiNkqBhFkXOIVDGEJCTaxSQ4huSn6YSRIPBKpSF1a0pn+jDzdmcqNLGXt+fbw0pb9PMnxB/1B51Xe50uWAdgKI2PUXYMPkXIh8fhI6QUYyKKMxg/yx4xv6YVeBX4wGGGODSjc8CGAsBY2vWVE/Uy15oMmntQ/tOdvm0U+JX9k/2hQRQNtdDP4CfpEMMYMC6ywwX0e8IwTzvno6QXI818CIzGH3MKlIAD6aVLIo4rWc3AFEyyxwwkP0AQRAX5rXm+CRNLpAoJvWPLLJv6uILf8p5lgxQEcFhkTn5SakT/532Gw5FFImDIqCldHA81EiNRFLzGGiDXWZAn2hSXlVbUNzZ258bPAlZRXrbah+Xats39H6qrjSySJZLeqnEZ61SjzbCoqt3ymAworqvhSywrYvgcanZieW9yoRbvQ6MT03OLK+n4X6FR/dGmxFvza9Exg0ElNfqrT2pWZzHJ2ExCneAQN8228I1vpfih9aHzoemh5pZ1nGksMQ/ZC8CqBO5s1GnaEcgi5OXSYq2Lh1akBTdmoh5pqT72oGahss5VRiSGtB6Vn9J3QcjH91gqoIc84oFmNiBoxIpdm/yys9XPvIJ5RZEZrRQHOvn8d6DtGfYrgu9nWBVG3cQ1jsETxwryJNK5x6r3VQTqxTRfuw3f5zBy+molb0FfFdFnYRgxrtg1LHf45GJ6aBY+66ruVDEIuN22h7Y63uAOAmKalggL3LW/xFRdvDRLvHtBG/znpg997s1/rWr/BJki39UDQTrvLzzFm8Qlf027pfPxtEcLVPJd1TyyP7UGzLut8QBFKG25VrLKFQIgK37S/vm+I2bHSqG2spyXVvEElErnzzI2NKf2iMPMYu7R4RGD2MP3cLJyylLGp8xo5/J5ui4VF1BfGk4KbW2u+eJI84jtEex4UDh0YISSUg/2UuoW9xYtdY0C/wqd/bDqXf+i9OxtWZ5/PEoH255q7lnasJDu6nusoZZf0MdGYm+2EPtbHtuq5zszyKmPeksea46s1J/eyHApJCct3vWDLarC+cdRCG1vyxHPKe/hTaVeiHZTuEIeqzVgQtEg3WeUqOrRvbHGgUtKpl2+UZ7OoUoG/RZ3PsQIOPzfg7fYUfUIu2hMqtvcGv3SWAnhtEvBqHOA3//OAlq2dodV1huhFixhbhPchrLSHu+2wjvtpbRi+keMOFwIFP/mlziFa+7qtHbzdqknGb3vHl6Qmi3Y/pV3asTd1aHaVeFLihMfSPM3k29534xR7luARwp9ga7pYFxIe8Me8W15bVSLiqy+w4gzMffWQga/uLp/iPZrI1alLQ58L6d6w0H+uXcZisszU1igOV5exdFPSqm5OdBLwYo0NnspaMJUBWrHEbYSwZQeYuuJUW0FE9JkvovsIhf339PEeIAVuXqa0z1ttw5O92yNoaOvnXvM+LQtcsQi5jTPHC7Cj5GOajMJWkYmvSMFz1I3/nezqV322lqob6ZLpkzEUaTT/4Op2YL+JxgxC1czLK48gFkrT5uhayI2PoHm3G1bFcifXPQJybO9tTVwjqNGIv1ndPg+DPyo2DZ07PWzr7/tt3blzzeaONX0Tl4ZH6PZL2Xmp+aE8urNlq/Iiv+jBrG/WUt3U3Jt1tf/NCxVulgtr77QEYGD04eszVr/GTb2ZXdmyqY9vw58xulVoxfXL+RBtKdMF7mopDKsZPtRfpf7maG3nhrbImgL5uzBUNOiunQ/MmkLnvhb1zppy/yPrc4Zb3Ct5/hHZsilXha9FZ6p3EABvDwZhplaoLqvP70e3ccAWtY+om/2Rbi08rLoO9LzM7IyFuzqJKYvlqRZVjdJ52kvm3i1GTAeps6C9m5by61Qd8uqamKNNFVEzeGIN6cqH+/jI3J6aAKj8JfnIuF5UdqcCsMev8ZMGXJ5E1JnASfj0Zm/+DO+icn1zYUDupX7rlbOSJP58McMzl+JH3+/fha6X/hh4ASgv/zKwNnizesEv3zXwhMOHmfhWkpaaiXj5278D+FpVg5mn2sFboKbZb9dFGvJVb6Jc7CbRK9Qaf5GKCQa2N3H2OSzZaRmyXFbkjoeeeumtOi3adPqt17BJc7E8QMpn+HF8NN8j3I0Q2rbZm7yqiYyfTOk51GhOWzbhljPje+65bGSJoe8pnZuy297oWBIsWnCzdVCerr7hlvQMbv5vY1u+0zXL0yYfF20JtjT/38wYVIsUto2sOXLnK1CYaDvES3RUqjMuyHHFDcVKlHmtSoP3oMvspdQvRt/arkxWXFUS3pJ7YU9U7BxKdwe0e0fQsXlDrY/cjPbH7piWaJUbaNPZDbtOhM3WNRTf5dTa802xu/wMn9CJ7GsrhfG2YFyBT/7sJ4u/J8RZY0qwfl/wzty4HNeiSOC9Wpr0nLppxsOAheVGOXPon6//wc7ph0GCgkGa+nrfNLPs6c7YvVqc1q0n8YK9W7Vbiyh4CulC+uyHAm1tBBx4CG//Hj4JIWgXz/UlATda31YWyFcwgWKjEApJ4Yw8rC1KCgvHYBssyDXaRITQYdzHOiyE5Ta3kwVtZ9cGqcw6eyS93s5aIqzH2tDV9SVIiaiejJILOIHaUBYVNgSjSpNmFycUFolF/Ha1UK4W0cVRFyVjct54ONLfq7snEtz/3vAdCaD0eyN3xoHnSaiavOH7wrZtAR+/L2LXTtD+b20YCn7+fzqJgu4/zTMCRl/tcDAFnqVpINjxw3t3QvyOfSJ3QHISqIKEwOQK/2SFCFT7q/Z4qP0jpRH2j/9jFG68xHV/0PqAnZFx0PGAPdo6uh+YWdv/oNhtkTDEFBwkLM2DC5eaQ+AOMO7mIAf0YBRdUYiaqiABl7LkvjIJwR0biZAnAI+IQJwYYZKEMgS/teH35fmOgpFlP3aKXPNptV3R3eGu91neaN4Y6nMbn/MckzDm6nM/n5sbR/v5+HFOPv/6+d/Po36gp/yb6A9TranpkjPtoXJfWWJ8cNd9xhdtUTvUpYB0XrOIacvuZP3mqfoUcsX0O8uE8yfcbR+JI6k1JuZOrtpAMIl/XRtLyV36yYHej32ag05KzXmWkF2fMu+OBRQWx87S2kbph0Gh8egcJ0f2zsn2XVqLHWLz6ghPENF4MoZelzfPzUwd7a0cbC2ctXQM9AGGUBzGG39UJlkkEcuMFPJc99XUd3onvtIyAgrVHbd7j3z4bGyeC0+9VPd5AnDPP8SRP1dY5hushQxSyla30pffihu37S+4hicUBKd5UilIVwZwx8sfmQsbu3HnwfMCAebHllz+AgQKukqg9Ma1AO578Wk/VuqJp55dEbBlhTcqvfXusoDsOg2atGi8j9p80a7T9xjvty7devUb5GhGjZs0ZcacBUuWrRrk/wcCqCsiGWtSTpSpM6tpaOnoGRiZmFlY2bC5fLHk/Vvy2Klzl67vl9Fcz+xZGOO5HXRL07rhyjfEyg0PXRtXkHHANfk5Dd+Kbc+XLeEZgafl+nV27LgO3grm8uBaiFBBVO24rF0KK96g1OGxiHfCOvZxgcz+3eYcI15jHrED8FtETnwSbsZV+ANuRK3gPXk0w9ZyUJ3WdZ0i1V6zzY3N5ehCagfiWcPd85rt1IsqCpivvwsq+rdhoVG9qGJgRmTqME2YFkwHpkepQWx0jgWHF4AGTPK1oZSqFx7qVvbOIE+JNRyANR82BJO270z1QAD4nLkFdk8gzEQdqp5m8GwnhxUpgIUUIOaI+BduljAQ54aHnqsyg1f4wEMjWcpDESrRhvb10QhCRhztZrybTPax3/pbQG9CoT2i2NyT6xcfvP6DggAIvIinjTFucIf7PCktTrtuzRo8wtAxadBjMvuDGMXuIEYjO7ib5yTEyEmBGD6pECMGgk3pIEYPBKN5KTwtgIWf2JE8QhQeCPL8LIjpS7HuQLhqZfywij8DrljLxwgJ54UL9DusNS+L3BMLz+trHh5/mxfm1G8f1iyscBk0nGVHijbLCEU+T7vpiAX2LA46t9G8KOWndOSlLE/2Xg6XqH1doBBvZZYrKqo/N4uXTmo8lTBUmp+Pblu97pPPCd4oOVceF2Kmj4WNzFr7tF2fvY7w3L9/avhwoSorpcCN/7/FE8TRRfGFKL0HVIqDmrRXkAN33Ny7xW3viXVqF/KliZ658csPmnitqOUrX3rpWSGbXn3+gn6q+OxfpHffrbSEM6r0SwTOAvrpCJha+7TOCLT0RktoqmW+0CJKY7SGhjkzDLx5XImUPn3RB/3rm5XDUzNH6PPY6NCuT1UlMSskpCHBSihmVufrDQQz1/nyq9a91u1ZD4uV+ks6tOjGOK14HJ4vLYp/1GOCq7GtkTC/hkyZNG50/GGrVvy3OP68NTzLlixcIlC23P8A5qAJhxZ9RNhMCe/v/09nxwmDCzfrePDFxBFEYbs9V5NWs4aCrOleZqnIWuas9rFrh505onOZPsNPwZVLq+nkBFuhZwB61SwvgsnFPhNKYJuF7fR+ciX+td7iTocBAFsalghfczzC8R0UZ9yCHAS3/KLSgp/PMw66J9I148zVTqzaDBqORLNzcEbic/A3kBcg7MzViEMuCaTH84/dLaPF8YuLSXkxgAmTQyh/swQD9nyCAKQxwUGhUwVDf6v1QxraMFOqiwxtmpbGQF9JKFgHfBoqh+PXb51KP2UpqxAwQUwUHoQQq7pg1aFfGhq0ehpXjIPpW1owyvmYxfDAYySMAjeCQAsnkd5IcdGfa7JlWf5kcfeO2fIRPJY6GJ15x1729WfmoAJBJ6BSCPLLO+F+hJThZsjDHvW4Jz3r677pW77tdW9558QxnMf+E83P/cIv/cYf/NmLXoHt/yiKElBBVASlhTeCEY4oDjjZ2Z642hUPvO3vYNAOxw8M/g4lgGDC7OtIIokixtccTbzjSIHgFMc7gUxyTHSBi13ONZe6mlzyqKDKGc6knl4GBoFgnPIGwFeqGKmzJIKCoCQoC75uzvI33ymjmfa8l73qTd/zno986td+50+e93+vsjEUKA4VQIVQ0XCH35URwxEXe+Nud7zwdSBBhBJhP+PAgSfOeY4hkWTS7e40J5HtWoqppZ+htjih+PPlw2AYv5KuCBQUzvbCzW544uMAAgkh3GhjT5yP7VzjSSCJVLu59U0kyzXkU/1hQyeCsAm1fgB8CO/hD1PJg3hceUPwrEqHYrkqRly4A5N0SnqttC7q4yu56IhO2tHlerrRXU8vei36Up5oAJscwoYhjAR5Gg5FKpZXvETVkzCBz4ishmRUCDugg+rRr30H0eeTqdFnz1+ErIhs5lhB2HYQrOTNCDvsfLXsFoJj2L5QsC6wvWJ7nl/B8zB5TgueXcYvY4u53PE3j4MXwrJDAyYMRdD1vY2F3oI4EZxYS/a6lmlmr2/ZlmuV1ijTstQxHa+Myqy8ugxCz0AP8rzMz7f5LuuyPpuyeckuuTKsjXVUSXWmzldu5cMjAAE6bTTvI8blo0EdDgroF5YnRyyzLlpK2MO/bsU8F4QkNe6fibQ7zrUe3ixMKC1i6LkxSrzrminuQeJBLHPudM13gAONNc54xzjVU56meoG94U1v+553vedDH/nEp37l137rd/7oaTtr//F6lQnDoQuoTmnaXOH+qIrhpCOuzuM0ByZe14g1Ctxt1XhzmCzSOEc7xvG+1rFIIYXfdPOF9TRUKA4loAKoICqEioU34pGMdC6lgijwxBBHPIn9Q+tnKEPtZpuUUJVRFdnFDXdVQPOO5Hqy33GN7mRUDeEq4THzzISz2QUmutTlvRT65haRjCDXqCie/R6v1zEh7tvjobLWsVGAW4g4Mo5S9nKUp7CKV6KSvYQWlymgZCAilKEOaMtWCN6AsIIU3BbOrQBOCEcrb6UqizZXKKR0ICTe/VYpG6dOOn327bx8FahQpSuHDvoQKRsIWTSoFjEOv8PuREJjRyxValnKI5G+J4H5HifHzc0K0oKkIC5cS0IQK+V3EN7plPHucJgSL9XM+0kJ9TtPkjB7fd8V9yQK3CXfZXf48t3uy3NbMtct/aDaTUBB7hqxNHStZai4ouW7JpzvqrBlCnuLlX58oVfoFjoFEm7m2ftY3M6vvmbHz0qoTSIjTOy9yv+oaeeK8G7wh0MGnSL10TEQ1H/6pJmM2pE28Y3e6p3ev+sfwwPUrOaW0NcuAZ2q/4sGhySC14Qu6lhgiRUIrLHBFjvsQdJAI00000Y7JLropodWOgcBq+8J4A99GTZFtX7o03G2RgxyMj03OADuVGsHwD1fDdCvEx2OPPjMSWSbPqCOCGCyTxfYJ4B/ov87BhDflWswYLXXAGAXN2AAkC1iSMMoo8Nh9JGtOjbjkwTPDgAQ4qhpKlaZWkXWR/GRdda0q+d8u38s4M+BKPo3ARF0w0Lw1OVewRVdnb28Luu+uMVvwiZv6mZszuZt6ZZv1dZs3bYuaQd2aMd3Zm/srd3evX22r/ew/aTzg4bDo+FIeCIcDcfBqfAsOAvugbfAt0P7ocPQGeh1MRoxTkQEAolIQKQjzMjJMFoYK4wDGY5cgIxGpiB5SCsyT8TWRsN4cRUuRaVmHYYt/P7bNxIMf/Vz98wqby3h8Nb4/NXhA8B0nqwiX1E8PnHZJXAD/j4bnEjGU/ABi3GDD2jyYF42ba5QiVvEHj73uQwp7Il7fKRDQwGUF/69cTw8GY6FU8A3CO280WnonCDSuVE5RAEzPuTJSYBEuZq26brM2+nqHeatmv/giysW/0+rTNmFtTD9Uztl83RuT94EjOcYDeJzf9YuV1pJhMLzzSf3nDLmzpUzJFs2ECxZMGVMPwp9x57PppNxr9Oom6oii0IJ/Mpypnz+Wy0mg151dH704miMr6erqcQyqKfDoOISHRo8vT16/fzJjcmveX7+JKfOhvc0Wh2u3/XVlRRF/Dc3NZTndWmgl1YUUUAuSgMA0eXhmm9HNe7srVQj3a2hT2smrfkfrSl/30zy/T7yuIDgeoAEo9Y/HktrC5JHMnSmDGVkuTCPkDQES32VeRCDNArI3JpvVAhL4ABf6kzPvhJ0XRAmgKe2XBmAjhbk5mVELRsFYaFytk77IsiptrKi+Ne4fez5tB5VxnIMXP/kpfJ9js9ycmKESrQQoqUNiNSUEgTI76LGUWo/3riJkzTZCYFz6ZwNOcQGRrEz99zzfGSSD0wkQpbdM/ySy9kE219imKUCZNiTqRIL8jCqYEacBqBoL4F5aPwxPEbUoRSiq9vYaeszcJEYBWYDmYwufkTg/QB5UQONhFrrOeBgn5ehhRgzsV47iPpElh+qvgkAA0pOJbNNgV6y2FCXA2ZA1FaTJGGN2x69YOzHEKOo4Kpyxh6nlptn8JVVFbZly8rQFRiSdaYyFoTARWQ3oTf89/U97Rzc+/YQqDrJ1VS0rt1e8bhh0NfffYc359IjsYEEZSSP5m9/srlcsJofmXcb2+0mfCEQkYOzWZU8LQgyB/KRv1Arr81KS3siSpd5WwpNI968dModjdXQOXAsUjik0OnmIImgczjXZZl88vHVFZ2f2u6xH4nr4RRa4KeKTGlarEh23udgEEj0TzSOIZfvTs5BhSTTsYw3X791sfdE16Mokh/Vd4UOZgrbSydMcMJ6GeSky+HN/RpGcxxlKJfJd9oYIZlagAQCQI9OP28STODMdQaerfwZlBO/wXJuVhfZyjfAjQB64koOPSXP7f6LquoFo6Ow23nLs8mwd8TPr+bJyXdv/PpNTh7IPCilNJWiUqooypS5N9UZN5ItCL3ymYQlZBHJc6THBKhDsQFKSXjMWb6btqEzE0QG663A6cto5gAF7cyhqgZ4NaYcOTJIpkmt2WK44x0BtACijdG23wL45jRHf7i4fb8no91AYmFc8YUHQNwHYhD76ti3jIGVOCCufX97uE/1f+T+yD1fXJnowL+V7SbX83RZWV9d67dQ+8nJxenQNVzd/pExKDPIktBAncwygI1RjjoyqLFRoemlgx0HW29Xe7wyAd65TPzZpuIRLUoZ5DIY09p6PbSYsjmbFrdq7yxuNBt6vEeys9xDtMDxQl+Ifz4m15vMIQo+HuTgWv7vV99PNOPYX2J7JjDSRHt+7juu/pf71+sEE3cdLW5zr+yMWBGE835xrbSP6tHsFkgQaMFTEFjm4vpSbg7RO0mQIbVKUiaMFMDGiNCiJHvo0l1CuZ+rW9oLpDGrdT1bm48slCjmStCSJGqYkXCJbAykYHzGmNoBCD1NKdRqZUKISSjHOUMXDqHYiSgEKjX9SiU9mu+2aTrwCDw09iyz8xhR/TTtaF4+7z8yq+4LlxE//fRjKMqBdvGgkFPczDtNSzXjSDt9klqZLCT8jKkUKdpscAv2CIPdTb/R0a0tu942ndYZRRGjRFoJbJnC/6maYkgx88J6aE5Br62XPBLkeIcDNcIQGtiMaczuieNRDsMztLDELWkZMwbghXlJ2OVjxAJq0wWeuRCFzNK5vTzlSwVhzf6F49wn4fOdPaFNe2g/Fzxp72JkfisX3SljKriE7D6JYxd20hYHyUeymqU+OnFfgeja7i1SB6YJLtEskbGSCaEkl+tJUyzV3wJu4TznYxdCKiKay0HTKQKF1BiVqtkUoRGakKqMULBiXttTiJ+PBtqGvJqwM2IMcZZIzgm/FnxOOFOVSnFJGwwcTZy/bxQHiX1fzuaJmFK743xTjtaGNFpRfCU6qhQtWg1+LSjlb3bH7lQMy5Y7jo9Y2YRqfkxqoIcZjyxYs/n6LDt/nwBlmrUHV3QZaRXtB7k4b+gnAA1B8NQQuMZ1xkAdEAr3LTTkKjHk0SOkr+F6ip2+7O7x/i4f7Ie9A6Yl5gSjcEz1znwJhoFyDRxkMOLEuUUd6KjTogO914QGhjb1sgfzXjaYuKKJaWQ0z0QVrBuOT6gXsY0hoBQ9MKzmr41goRMAkn3qERxN55xSUqaYKwQHJUpB/D7Yoe+fWu7jSbEomL49GD164zpd2CETSLvnH9oprDoQXCebq4TavvcybJ6MGQeBBoIagLjUmGcv+E8umvDlLaCZ2xs9aGE8toPEnFD90F0VDsGw7idc43o7yaX2tUUQn9B2cLOncbgS3d5Tyr5hDH0x18WuWIavG+u74keBEcpQEGfq0py8oHZD74N89y6oi9nPHI3KVMnr6xi93IatO7WPMLf56K70UjMBBG0sNDudgOLCokx2Su3j55vThFBHopoCvAJNJC5yEqmFlTUFDTx0fd1Gq8vURttdVa3utKBDf3jtjHYEJ1MLNL87ETTwiLEJZwcGISCNo+/QyRfHQRwSqOFaOYW2W3SH5Dhw0vTMVmB81mqjRd4SLxLEnRgt/gIdcKcEiBVG0LnKKqGIPirRynnfgmz7yacyewz1U0QdoV5R5VmLlbU0JZ2XP/EhE34IhBwWBFb6uaRg1SbJiiPIuUVGvS8ra7KrgSHEnORcldxD8K0lAQw7A2pQbC53o5wClzqOnmDNG3SJJ7Hl6R6HLrujP9uDpeq4NP0+zOm2e4wm0jgCoEAGrfal5poMtifkOO0bs+7vkR2Jym/6YFZvYlVn7D2HeNRO0SkNt55MUFGUIiY5p6SoKvhbnEHuHeVA12pCykPgfDsgxcCfPGXmElVqOcB4NXy370EDp0b6n+1gaxMh9kwMJqCeuGh5zsbmjxTA1yBCE6X61OPKhK5sB0sIgiS7551GVwg3KZkGS0skG+iQ+odvNNwh9cwVoUKJwa2Q61jRxaSQl3Tp8ZZDt82YVpa9x1mX4pmpdvf5zAiNDrdC8QRtAW6fltWMjdqVRPAlQGrD50HqoOd3+nZ7x/S2XSQ9TeDIz4PiJLyozayMgv+uFdqAsYQv1tYsiv2rSHEIjqtqXC8lQ/UzyM7UhL9HRop7UsRlm2N0N86IJWzeF+8yDxcnbtr3iawZceNsDAt5s6SkKaFPV5Mmojc8MM5/KJPFPDhGOOzloWLYhJNtxW9TihXfrfCCut1k98GTOrpWuMSe3SfM3enDr2P8mqkE0IkLfMnP4tupcWzcSVtrspq3Bxi38yC4ehF8AKJVAwj9X31dQmpFtQg9IgKK4TTJU9EccXYeylfdD2tfWxqM6imEbEOa7ul1DNr3MkxNtHCkDtXxA/Vpa/ZIqaQonQ5NEaCRGPSJxB6MSlIm5kvI/0hLpcZHQvj94KjC7SBcNT6bJGjOqaGvRiNZxRE3VMQerT55H+QaOeNQP7xLc3PKvUZUxP5iu0WxUD7UiHEJWB0BQaDFGMJgyzRP88NHAHjJ5QnsH6ZznDfmqUt/UTpM54YYYXLY3KmxFhlkuqGmn02uubsoU/RFE9csmYaSFFCFc9ErrrZx5GT8TlAo3QbmyKWYovRq6FCZZzw3VHQq1CqwWIOYQeJEGeYOX2FKYQa5FK6JGsYFU661xFihmEHu3HIf2eSjkv3EtDtAzhD2g/Uatqm3MqzJ9YXDLzh+1snCEXLRNoK08oG8BO4JtdqJoxkiB0SNh027umXXQUfoBB1nHVod1BvJrSNynpD7e20pfew9OUUdOVwS1T7mX2Mhdyiko+G6GTk93t5Q+NUUaXou/GQUuvzF4NLZwv28PjS64XWuWSrW964LsmvaPIsjrmMv61cke5iChcdhdl453fIuhi5z2zfdN3yZtl5bw8aN58RPZkoPHrkOAaqbD4SrFkojrRaf3Mq49akaGO1jcr+BacmQp4pOxM2n6Q1cxIBigts/SlOVNj6epbMK04B7jibnwYs875p4hcocdP7P/tscW54Id2LGPPVv5/tzDMPtGtUzytODmcYOlCGbeIDWWnLuFew/u79dBBZDzd8g4MI+DmWZK9GL++mkHW3kUh9ie8fnvizdVxMcWFfu1+1PaOY1+DbAwhXBEDGqj3EzDz3StBhRM/qDeZjOzxeOoVGGu6vXrVTWdawa5el2aTTUhubJ/xeM+zUpdDnJ3Omy9+dsw3Po5+3t1Z5MpSEDa63qypaGJ3nzXE9EmQRNa/ineG0qtorabzpT4/eskfQlRsKlvqwLgYcw/v7UdX+RoymbWvUUnS3n3JJidtVORP8jx5VxsLUWF1oTEx+vdCY//0k/wC1++fqdIi0thFbrrRABDHrJVH2eh0HCT9g278b2FP3K+oG4BdsUDVN1hvy2Y7PJvdfTcXigtw/0F9HWJMqVHdyonZ1OG5qN9rQFkLTnugxeSZ5LzS8w3azkbma3Y8/eSY17w0wFQxQZGkE1vHVNlkxtlrjj2gaQJOzxgELE7aD7+raol3A57fUta7Z2eB13h6HWjg7JkqpZb8/meqlVVfE4rm0B3kbninehHXRaTOg7M3RaUp+7VjDOuK4WwstuhZ+9D8INTKZglEpXmHpt1oRRn0l+t99uGfI8EJPeAPjFJO6hWNlf1twIdvDFyFThVriC/uJojomYnhmakACQvHkLW0xO0l2Jx8Ezoda5iB/GgnboWOM2f7I7PulRb7evLbcwdtobpt0znd7SN7SjCSsmJ6eo/ejNzvJx0DNq9rY1Ee+hWQcjrcKzYm43tNt3O569rrGsTpK9XXf+Ju2yxjnCG6VhM5n/5RhnJG4PCpSmgoA6Ub6D2IrNM+pwHVTI0a/xCUHZcYWY4Wy27v5bqmls4EPu0Tv/OJ04vYLujnlNbPTFkgPgKTsmfaUU0PpS0/pTmX00/sQ5wABPwc27B5/IdbdMtO2iV7YfFHuZO02zD7Fo827zqg5extzzDonUHV5RrL4BNB/aqbHNm7QO2oev5GC4/Jq18huicI/xCn8Fq75mKWIbrGx4vLVYtfhzm/OKotWCB+DxNlla4unbaPW8ttwuH/yJx7JDIbdTt/Ezah5DoFfRVCKFzO/ywfoS6rmNC5WWigi7RS1qCc9m+NHglQOOev1I+juidrYVb4/EnUIaelJqR/pRj2NmbsTYoPww1wzZIHx8HQOdadxmG/o7RllooI+cVQYydJHvDf+VOG9N/I+R9a67s6YaR8sw2Y2oxg+xLt6+kN2qZ/H84YJ09X/9bKeQ0o+IIhvwPeCLwO7dmsjxs7JGLF+e9JR6MvALug/Se4VjuBRGGOqcLCceFBG9HINg6xu9Zopb5se4QUPB5s2HStA+w6FxZ0MZ4ApXDwmaRVVrQkkbyfbxWpnu2NeXx9oe5GHlh3/UALD9/GuTYgsvs9N5XxpuTYOtNvWw77sdvQPbGV7fMXTFVNX2te3rFUXlzsDfO7bCP+736Ko3sA1Ainu0qbuN+I7sOFjjBNvItLeRjmrdSDjfjajHgrPgtGkCpCpcGWzrrrz6WxrIzFvmVRmDrM6e9jSAtm3rBaMhwxhzL8YVbqaJHMJDDg9uV8OxfdS+DidmCOz0hd3ZbNkUYWkQYCCo1C2JuUqAnqGZBXRNUJHQHvI0xyD3IrNlGoNcxWlexkG273TGv5CXR5Gxb2qzw0lD01p+LMgOJoorRSRD+kyRgAejq5JeZ2fVEnNyMEmAE5W+EgVmTJGASGCrIGEkf1mYHSi2mqaf60ixxz+Jc3XhFOFW4UQMnRCxodItjGilStY8dXY48HeQ0lPr6C9qZNNHLeooSnS7q+PzQIrkb+iDnWDplwENjGuraC7hEBJHNRZ1EGiog3fNkifZU1n0qXDCo3RM996w9KLfXXmB6ZAhYiKXeMkHUflLVE420tWsUllnKZ3HALtNOIZH53EJ0jWUdtBDWq2cD8MXFgYFt6PiT5ZUJV6bEzSaReRyuwyuqSmGwnV9fkdJ6NgFtwWtudeS9gXX3xljLYI5PpM23hWMwYWd+0NIjfOE4hkzb9k1pQmHAxhhyKGBayeOo+fD6ykP9N4urba7nTC+bHJ36VQOazZ3amXe/Vq6D91DtGmfBrMYLXM3BZdZ/pox41+uuXaclhOV9uYOo2b8A2z8hH0e1txzrtBE12qJcF39hQRyePwmvb2fEzWuf0zMypzDk5f9/VmlvMwHJwgVlyJHqiuGYXRKUxTUlb2Nm+cxJZ0SKKZV2bMLo41UJ+e69Eirly50chXFrfH6sTKVHa5b7LQKljcZ3KZaBO3XMTRFVqYyyc/cOmqQVg2wifMZJDi+HGKfFnJKx7Ad06SpVR/DLkHGZ2X/A+wjKiPcuM7PnZ+HuhI6Jy/Gys0ca35MancO7fsQ9WlIACEFXrFWOaldBbew7e5GsjBKRwhIBOAvD7Y5oVgOQLX2lU3VGNduK7pLcs/Q3qJK3HuYYmUZDYvyAAra3DkSF7OMJDbtvAWN52lSLig2lqTFCRmqLcaHexu00ryMM+ScoVGecp31PkHl5ljcMqjEQDa/DczOLJ3nFIa/AFTTm+T3/YoKQMHTnui4kKYxKaYNFvFP3y+HK1xB0Pi56Ow7zFTaRYFCV1IXPPj7wItJGMU6tI3aRSWFW4xAaHdRYi6ba2Vxk4oxxhVBV4p2eariFYK7wBYH7PpBQPmwgpVlOJzaDbXnE2XFgQANgzkLdDBF0gJKq+F1jN0wGxqw4/6nr9ZLrOjoVVhVnK2VKPLxfMfSFHLexjOrdDD8gFDOgqGX5eL1C2UZuXkPRxcDQ7SMQkUDDOXMgLO3dDVDX/GuOzYbOyhY4ew5QK+yOmYGyc/u8hv626DkYPkbi9JbEkTW+svUkjTSeJzbLTe4F6Tb+vFsp744/5L7c/dUt1MRBl97CllOUwdz6ZURXh/e4pvyPgr8gb/Wx+YrkrdUu3OFWMUnJPG+0iLDo9pLucJ8wFBtm182yKGiHfQVHGAXG/oPMMgp4FHtae574nOfZ1esdx/VuBTRhDeMwCPOvAxTKjysEkAr3adR4UrpOiywu7rrk8fPGFK4VKHuT1AIRaAZOWldk119j6X5mSt/sMIxpZwaOIxoCfQLvlTowV0C5QOdF5QcCOgWjEuBnzIAvQaF5deVQ5FZFct2iP0wGi/XuGsHlEzRNX1eETPFAc4SDdnZmZpS2UhAiKTIootRFpgEhv7i6IAQvPwbfg8kFEWb7Iz12/FOUiRAORCOaGUeaUUDIculXCeUyFaM7Y7ApLsWwPkqgZ5EjMbEArWfLK3sY/B9zpAjDZqvtTPq7aTPOqCGYciHq7rcmKyxNtC32cwhOUgBY8/bbTcSrKCGpmOzxFtzWjrNR623901LbzZJLPw2YgevfJ81rgEfoDq1D8xx3SF7dODIY+1KJ+O6s+AswP7AGzwo32ECD7lgsqsgj4/WeU+ggK6WYkiqc/TjHy7LFGnUqw1AgNVArM//vx9AY0at8iknjBiegQwlNVpX32c57cBeQlGHOdblJya0iiaoAsSNrps3AfCRQ4wiqPud286awKXxE2pFwi1/BwLWQejv3dAZc4JfSUsZb42CvVBJJDWOlLYGELs3r7zXq569I7jIUh0eQRAkWE1xRh/Ibu6EBnZv0ZO3UbF+z41EgSPkpaTGiMA3BnCy1C71oMJVG4qgtYZHlYpznihS6rwscyH0xOTKUKXtxujCXmXmhueOgDFieoDTLH/FXnNPAl+45PwdLG8KFECbl+L5BWzDcczqKuBLx1L8+idrNVnrBKvAygMC+vUgIZWnAbGoDA7grXg+9WzgT7jOK1B6atVlRXbp2tHNx9Mbz+9EgmCuHUYo0isTB6cEBXDs0HWBNVSaC5gzSYmL+aNKb++OLjlLeMaRVcmD7B7g+V8A6+3VcPyMS+lSyX/EMJVWl50Oe/DapjjaV54GaoYGvyTjd3mR8xn/u2VbJ/i/03b59O8+ujAWZG+N8MunV9Vdtbs7oQ5+Nja+6z3CAH0oYA97Bey2nnbt/cjEUyy//l3KnYIKuT06neWC/DglCsi43a+N58vnIZvvLv06196hp8zJyz9yEFktMwHMo6rrKc3Wc0fii+r6PuE/CPbPvVS3lgGbu85UaGqI3AKSL/O6ruye8qp5+gYLcnI9JDtOlLoglVSS38Z1wHiyI4lTHf3yzFkRsutrxRq/6ZC0NN6SiHb2FkqOW60I9iqGJ9ExZevgxhp0Ej1e092n2tcE+HtXBLmxHn6QQQP1XSe15Hxl8I+H4hw9fgJx4uZKu4haeGe1NtbAIi2smNxxK9uoJf0oM/sZFkjamHVwg4kqf16FU86iEKCq0yNPebc8OTTXChMzlTIMNsQaV9fxxIPiXHd/vayvL27RBT7fGGHIIcVV/S4dcFIDjTUlL9UTHZOCVUYNMlmmGe5TKvdHzb6iMUvLmLfN/PL+Chwqz+NYFJSOORAHXV0bryPT6zMCkF9wHPUT1frbbGg7lFzZ4dkoZfXx2cEjU4d0tU8KBtxGfTbk6SOvjXV2waeK0C96kRH6i+SIqdR8XdkJhuYwvm1Y9E/gFp5XhrUwTlN0kBuCVz1QJrmtn8ea13pAxRyGK6sPR4R7EC1VVsx2Tmn3eHfJMyFgDu9c3rVyU5ojSbxdsLiGTo5Z7e8tf0LqNidikDDeLurT1PnKFKPBrUsMMxJZ9ZIivh0tuuPKgB0bbck3rBE1Ve2jLH5yKw8luzdsgpXLvQ2rnxHSdgPmxGtRqhe8A6/gy24nY9AI2cbKiGxBFHUTRswCAJ/QoZc20LyFhgXb+Ux+4Db1o5IQtyKqRqlm/suTLAhkpcKJBrdCdQOTQ4VCmlA4EpRfLqx5w8oHfuuBSVDy8nqv4kDXjs9mKrUJRxeMvnP5A48wjEXweK18oDd1vVy2Jm7N3W817UY6epvUGBQ90t+sXnRnj47lKR8dd3pp+H+R3W+beavS7sry5+i7sIDiBolWLCqqYZ0+7ArjfE/FfpZ/A3lvaVz3QUudm2fh8aiOy8ufnO80A7bYSflSlW1QltOpwIFD7Uk3harEDz205s3jDb+FHs96fqtJvOkGO9q4Qotv9Bj6GTWJs0AnI1VldriTW5WXcOG7Cb2P9kbZ9xoeDPBtfLgtmuBsUBjkBSKhxlaHblW5FR2+izD08O4ox0rDSgTjCibpYgvUl1aal0qymJ2AltrKunELubaxmZwsqq/Hra9rJRufZpXHVy6yuE39vtSakK3Izc1UEESkLAUtO5oqZsWkdcM2cl1DMzlJ1DBweL/17eT529YaLAWVj5GTRMQTQn+IgGMX58GwW2W7wVHj8a3lPdGKXBV/ncO+g60x3A4P/Rr3/LKNqGwTA8hOiKSb/5mld2bq8eivBlyUhja1IzAPL1llZLCluSy21vSHc3iVvsSanaDMdiCMgF0KlAoVTYBjLSDe9pCJuo8rUERaU232XC1+4LTfhOHjmtzAwUlrAkV9nCZq4CHv31jdyxkkIq7B4cfW0zlM6PtONY5AgGwJ92bZy2WsBimjj9gu6zIPaiaFGc9w+WHqqYeNdHcYG8LHxCcEQHMt/gne+qm1yxMX66cg6QJUxYW/cDRfhYhjMvtDbgCDo9qzx2cguetqvoXHc1q4tTwW5DSDlcN7Yk5p90f0FVv9Vi43zzqsJYBrXG0/WtZtvbusGhQRL+jAgAGHve5ufEDdnXgQW29212wLooFTAfhnPOA29x/kGOxAidjZ6nLBwQYDu3ySO2xyXvyhDafU22/W5pwZXREeetZyqcjoVgOtkg9plLQcjQria1UgHDl3ir/auaCWNu9KVaMwhu3oJ5U2f+VY5egl/F7Jja1qMzymoh9oIszTR9GtBeRDlOGMT5Ouzj7yeFN2sztg+glbKLsFrxmReipZYZp6U85zOnZnupZRin6T4PaOQo+4RIN5MlSgfy+KIct4ESLBykHmox6HyXp8y2AdBjsTo5qLuEfmhQWQNVSj3V8qgyEFQEP+80/05joGszMc1SqKGwu9w3rA8WV5O377Ysbfo50ezWu1V1QFVVLEhLuA3tELOfqy4uN/6SOzzD0lWvv++xXaLL2TE78y888gFXIMmWn+Svn1wOO81y2FuVnAah7gyIu35Aa6NbdNt7s15PYzw5erHpcPT79/cvX59Gtgp/zj+T2AI2+/IQXQ3hqUAgtxxo8mLqmAhjzxJj8TeBp9MuT1e78wbp4TJDVqP3c/rNbm2DF543Ni2kPWAnE2V2NXXnXbhxPP08H3PaFl2NrJHPtA6pRsD8lSAA1ZLgaqTgU0ZCDNPUwG4MjBx7ef5D6Vpt97HJlf9MQ75UKtQrzDpFXn1YGb+6w2dJF4x5KvzxqPeoulzhRTUxmjlvPz7h2brgCiJPkaLybtrvdsZDcJt/ORjK4SeeY0yQGk+jClS2LF9rY8DnDw3j3gffzL9GmDPvfeqQm+vkb9p6bPIj/v3okpnn0pIrnfdlzU1LRfnF097fgKOV/BS1omupAvV83+z0kZB/k70O+gkmmXKSOqyWarXAG87/8yXc9WjtX+Pj/XDv/hoj3G29cUI5vURSBTyinwq+DxH/aiv0SfHzQW3oqDU5VBktTLnxe+xsbUOwqrvUAzI4WQIqxn1sR1yD6NzupN8faNX/g3tn6IzlolyHrX1NfXVOVB/BV+frm3V789Gr0B3f0Qdl+rB593OCmtuyWyFV9uA4g98puFZbnl6TfAxH9YbrG76OQXvr39D77opHtRfrEsLzuhvju7DIipD3NVoOZsR4ljRsk6op1kQF8mM0d/Z6X6/peV8zuzw/dLXPHDSiw7cyy35pS4CMNAvJLM/tsu5Nx5b/ipG39AD4/Rp933AL3jgFYN/7x3NeqPJg7lsOgpTcDp4/m5U79CFv/BG7MuBZMYAIs5XwTw+kUH1YDwrhoEJ8f/rSCTEKgAwMqVGkB4V3NQDPD6xWD3g6G75Lsnsvs7l/bBuceFj4E4D1jSe8uuBo6VBlqzzewFOx2sy7yGfk/9zDAWCQ1KvpyXAzdVrL/rWZhyzgG7K/WGK7ebFzrnjGUgU3cqoarQBpEFPGB8X4Z7q/vETCHRs/dqMCSaCtACqPTfGZcdl8wUenwUHed2QS530cohQ3bnZLZHlkCuUSKWA9aGnb8eWLECXNzwKiZl19PS8I81wrXhH5+Udmav+uNOgCRWYOfl1io1+pjlqChVzDJnHTBi5e5AT8zlX3PwXaaTgQFaQAOJFu29qu+aLUJ/FB3mdk1c5qoSckzZqyYqPbLYQr06aQUI59z9qTD9XakMKfHfY2Lj2VfYh/hRSHheLk7cpQcpqFa1uJ3AzJnh5WgJCqrkAS5eXvBcPmLrRqvP+N7NCRmLGdKUD8zhgzU+DzceAFtW7o7giaX8az7d+o+YAmh4Kgibr0PrjdeI51o9Su3hzzSQelqaPdl/Zeg5dd0qCs5RW07oMVz1OiEc2BnywLPdZV8BiSpgDqevsNBtXbp+0g8bDNPLFCwdcYAWCmgBoN1D6WtkEKSR5T53Yh/riFE5VHmSVsbX+OFdKuKxWNLorRtkK04IeDKskFsMRHhGAwsFcEBLAXUisufx9D3zPQlAgBYAWiAGaAGQUCulaahb/4slmCERztholW9fZZOowQm3ubo2zU0fjYqNYtU8AVPPqA1iuw8diVALgIR4Kd1w/JhBE8SQrnl1AGHPX2ejGqkZgY2G6kTAkD18IG7iRXF7x0lx3EQTd+OqmkQaU3SY2y1lOVojl9k0PtstXJuyAq0DTQdtwOb+pStvYT6fZopzndr0vv6HonnExBjMlGOo65vN9f5bdJo7z2scxzOQ2xczPTL5Ap02aSWwZg/f4ftxLi/Xo9csmCPqP4B7BPv3NUPXsXu22Hei9ttWuGqEwx+tlOV3ytxI3ArLcaCJoU9lNCLxdajhL0N1ghkypc28UtncBDAlq6Rm9AiGz91v72gx6fPX3HS/VrjmGr4RA8+VKNV8GQeL0WVXRHgivrQubguxlK9aRxXUbIWG7HQJneKMhyQKFQPISFCvzsiYNVEWrrwAX10cYfDi7pJ+040bDUxQJkBBi1VcYerYcnv2YBZ63UcjYktt1NZ/UB3AOaaz9mz1mQLPXR0eepcEnHDq4vnl+e3lGwU3eNnjqL9vTG9MX7BLUAF3ls6I+Zg5DhOSm4Q/477oDs9NwoQAzgqd9a61LnVB/DNJ85Ze9yoUhXyHKZ3RyYYsiVHMPXcZ6G0fHWX2UQ98PfLrpB8BSRuaDblSDfkGR4OveiPdlsumxXo1OCbrqXIlNTe4wek7w69iHLd5pNtO1aDf1fB0EyDWQQb4G/3UAgKCzybc4blyp7/LNp80S5zmr0hKtuSanSdZH+Xn93Fwmy97ObgtZP2mAcw/8++Aw6jxigCbrCmXy1xnmYLK5OaL71HMTT4qs+swYtCOmaOSMqEiIGQ8ru+shPhaZW6uVsWHNKrZo0GTxT9/oCbgNVT8qEW7DTSEOEN/XHqdzTVc7fImTzjP5e1wdTb386XDBoH5B+AuK7DzdOuGjDdeDSN2ekDZZSF74mIwsuHc55wHlzm1jfSikfZs68fJ2uPzFzPC/g4Ji6nOy5t+pgmivQsp42qIpeW5hcVl5qRDemjH4csWpKUV+cSKalUr8ligHXdI0XIRMf2rVtY1y6xx44L8L42grLbs3MLcfCVLwuExv0bXxdmYqqpjMa6LycmuCzP4qqrjeNcFYJax2C0mkLIAvxuegN/z02Rd81j3UFeT+c2zHrEEwCc5/I3yG5vUSUoBSmAOVYwILJz735Sp9zZsiY8B1lYKT0xOebWEkZbRTHbHrJTeD4jaFG9Q9dokM7DcPkxVy57Xno0XXI+3oI4eT6W3VJuLTaM14j0xa6UOArEbE4yqbmsUE8Ne9NzCgjn7HwdFGwbP8unhkHxW+D8xkoIMQhq7iQxouZ0JYi41S8Ql4EXcLKqY+6OquoibmSk2MxZzMjNFHOD8oDk8+NYaiCsvB3GLaxGszc0RwYvrYDe07L61zo8d15Tt/qa1Z88rsf6ulydBy9botbTr6b3n+W76+gt9beNoQ13L7H5/zL7Z/Za6sfrGWl+jQmdzLImsqXAs8dUZ5MBroQX1CqPCrfMlF7h2x+8LwrXFMSAcZjezf09mYWZTfp6Oykznx15pycr4PfmBWjkzVQ9eReSk9NQRvsXGtH3Prc1JUzYrRlAK5eh+Gg3nLtrz4VSMgo1UEgO3aNK6i4TDTxk+K3axSVUNnxTCY6sFuQI5d9VgVnpURfZ1pUguOX6aUQ5bdS2lNw+RS2cVN3b8zDMpoFIhEQWoxxxoH2wHROoRK35jAx+C6vjcRoGA663jQVADj+/ttyQKuHg8m0Mis3l4vIAHrtzqfm2O+w9n+4Ot53+e8mdOfE+AunHmluAuYUqcimpeUpCyJpGR/g2urYVY3poRoy1pKVO6jICd86dsV6obFfW7nuwhkXULB0e3mq1/KNqVBam/NeOQakSurxL8FkuVvEp1V2GGWHK2Mp7ASs4EtKiNW2raYThAv6QDLStKK5MlEKUOyvJ/YjowGpNebDq3gJs2DgX+B/SOzY/icXeu5eDuPEpolgeFM4ZalQDSqug0rRISaJUgjfZhb4JZoCk+lD5A26xikJCOYsIFU4EYzSDnutysbH10LaDL4rLZML3S1Dq1Um+zYWqluWV6pfeVjZuqVqdR1erFOlWtTqusBY8jUC2KUQelYgTV3JXWU0v4HhPb9i23jiEFOA/3tgMNzmPDixfS+DQq6JfiuMr/uxm+ywEdxrmmSpVCIeWy7cpJbmKTcuOPrDul3Xl354YLpzeqjpbZLhoI8HZvT1IgdjPddjL0O/KXEyRL+MWL12xVAQby3BzgPZ9dOVKZMB/YiGZHc+RP/fHUg1VF4BAlPUt1IyMLI0tNI73rzlrbyMTGxBZs4INWpJ8nz95JUqapsn+W+NHdvWDOoanvoZLz7LjeY5nPHD3Ms3RKPvQpYs/+sbhSpgRPlGDGXSsZcuKTqapNFR6b6EgWgxwOfohOvJxJIOL/6jx4CBODzz5zuHCYHdXjqK3sBVJZVoIYyet/p4/xN+zdWxMFMbokegwvMzkT0om0hswqweGXNw+sW6C56k8+RktwJWoRDZsl1PJ08iyXmAlXodhwEZWnVbKE2kJgfciVetragK0741p86+5kXdOf/i/tOnYynUhlFBJjwuxVa3acinajws62aWPA3hTtcVMDfWiqPyuoXbnJakxzx46RKsPP0cockBppkLkxjCMakWjahdagYmMmRc4BLMsObg/fqgwTesME5YtcvPXdVt9YkXOYXldWVR0TUp7mHr1l2zdLSYybL1d2Yk4lCMrXoy9c06IWDyup3BBU7j5bFjSdYTgUK3O71wJp8eocjSYnR63JyVZrc3I0av7ax5OPwyiuOGsZrMUal0qh2ae/MpK9pNn/lq953k9l3I2xw2GTfGTzuSuaA+/4mxf9KtrNfTmsRP+FiG369ZnMO5ND8lEBPIKoCc8SYHw8yfE4jgVD1wIT/ytdx7EXZ/ssrCe13c5wp/KFKNEgzGSPgaMgWSwnRd6VEBZdEKkpsonMMncE5WVRKvlYW9JMjOoh4WVu+spw4hLbPGp/8qISK1iY8HXKvIWGon/c5ySFTBcetyv2W6U9O1Xyr8rv/q//z4Pl1Y/ULyvmMEd21SevlFCytD8OCq6Mjs5cPC8xpHAr/vGUEqmIWM28XxL1Ok+lX9PlBO1lixVktwu7RLp6P6ngHvm95Xu594m9ifNm0m3z3EO49Hiwg8YtgWx2zBEKMD2faLFhtKEAWgCk8FSF/PzA6CriV0F14Bvc564P907NhwOThfPz7pwcqZZ7g3w5+MPLLVNcAEW1461ExTewgiy51lvOLgwP6LmX0t7d3Sm3lza3J6RNA4MhJ/k6SUPQnHRw8Me0ITbx9NrGqJRJoCvk2bpm8tBcosooZtox/7BCdWDMNWp2m9ydG+ZXPwD1vSVEOZMRXdwbUgD9rWFpx3m8UWApM2KMraqGmaw8XM3EWkWfmTXVN1MGxwSe/v6GoVUv65maAt7s4QOxE8fF7fHj1jR2NnvYxgWeTTI8bSllDkxeFl3SrnCEGB28b02MOWHLYOeyj9nWbX9RHDuBOPrh5NEGQUct0CkqaYfMwvXJy301cplVk6zgtySv8OE0GRH/bRdsNN4xMvlZ7vPjkcfQ6TekNwtQ0Lw+8mB3srz609LIUtuEefnMxkzb4nrqquj7mCsAZOEZiWwxLvKexLeG2gOegeA8RAg9fQrV0jtp6VvvDT3hiZFJquRiAoKm3+6YFvfuD7KgddM7N2cvWc/M5d1DLUGvCiUQmOfa5OksUt1umaaKtB0dCl1xbUmuQ+ldaLbUDZHQ1yoDDSorZbdJivx7yX9K29ZZKgugrrnLSxyB7JLOxk7b7OJyn7RxoCvL4xfVHIY4mXhb20abz/j9m3OXbGbG8z0wOYGW1fgAZNsv06f1Y35sgs/UgRsPdSL32MdeLwghLIs53RlxP1YqUYw6ozim+5hbXUPCnaiNW4xR6ORsJJywo3M/QxNU+zIcDnskZTVuWYRdvJ10iv1mWQVflApy/oZ17EKLtJrb4X6yyPRyV+QKGlPDxvHiSKrta08bJ3HKBC9r9p9rF5rkBgx4Hbjt9NrGiLRJ8Y9qXUOXrlUCKLVt82lB0m9VMk34T49KqkHXBOOTloZKpXvWE+1YMzpkOJnaIOjolnWAQKIKaHLPOm0orSs9YpXhAFydILPE/nL1G6MC75gi33QgafrnBmGmvblltp2wATeQSUQ0GaDz96ZKBUyWREClSiAWUwoBumw1VGOd1dpUp1Q2eazWRo9bkbJZRXVAXp5Cx2IodPDHpFJnFPJmm99cBSY/UD/928EYnrYOTZMnQymE2ElKnfTm2rV5PDpRnaJIxsYiAf/S/SN5wCivfUL+75k8KD2zDLNKREVWiF9kFklKzRW8mCGoiBeOrI+GDwEFM+0L4ojLZqlWfyKJYj48ZM22mGIoAkfJInMCM+cWAt3YZkYtgEq8fS/GIGA1/fwLAw/4MarjIuRDGiGVohFBfK0IXFisWMfOsE0KW4xQqiVmfb5+Q96HSGegHPNaIqc3DBFXMwSIEhPnbMap6Hk2lwMR5/7Xf1CK7Owul4Nn+wWqfwAM65C/PrDjkpDJ5e3rgJJNw83PCdHg2f8YnG8zOZGR9vXl9+x1f1P0bfKHZltQ+SjjAkY0PFcCEYL4zTkr7T/o4VqlX1+KADDxP4zk9twnVuds3V+VL+cJruHNnwMf0X7hcKkpqYiVG6uICnS65E78QOdZzvTBuSAHdV2GhbwQxBAn4KHU92+0SEjLuqD4ZZ6YeQV5gOVrQJEC8dgpKL+lSlNYJJ20F8pnCAc8saiCVGqLi1kIROGxRT/N7pWePfPYs355sNozc0N4LY97kUtd/jU6at+cj0t92FgsqLznG5WC4+dxCClUhoajMVA70Qs+8dtRTWq6mk0t+fDxwMqnMhTySPKy8okZT95C8+w9F8UiHq3X/RJ/y0bF3UUH+n00A7XedmsTjpYuPEPnLYbHaHMATyfDEiOvx+6KyLzPova4dJTGp1PALZBQ8H/sPRojh2anoxcuVWpAvv/1EUj4VwMa/C+AwwP7kVEwc4qRW/c/75XsqN0Ba37V37n2Rw2TBH1Kh4ti/Dd1cePfbs9Oimien1f1Q63UEibr6BN/tgO8uJ6zpQSNUrUexBHEYThwpfdoEkSzcnLdi28VJGZW/lZu/nmq/mXpmdodRuscpj/MBsxFbEBJ1PTXU6WPm7fd4I+hvhP2kiVJ73GKnHLg+RHo2kT9wQOuqMY+5Ggj8A7icRMKia+dYfkZF13RrMEO32UVPV6cbRgX8600+qOn0RUec5NFoaUqDHOnxZr/KMQ1mdpAU8ymZTjY5DDPXJvmvSGncP4+J2/u7RpClrsX6tUhWIAlGPM1V3YfqeFlKlm7hZbN+7SfGwtTTgaXjsUeuX3Pw/UlHDsoZDwniz8jsJRu0YDPyhZ978Llr0XykGK+TQvMmV+++8b0e8PL+0wYDqTOB5WMxR25c8/d9WUYRO8TmvlTTjIT+5Plb4aO8Fkpmx0kQrC7c9KgqPaukl8iZwKr8D/15NbzK+NZwXcq3YnjJHieXZX3zHJMlPW0lTfT+thEpgUvkDQbZNk5qocejJXMiEvQZMDJ7AnxBBrDkJqyAV4n0kITx/MvbjfvmYzdrx2DUNk7oVEnK5wSBoVMX6D+QuOI+f2Yv6E0bRZBznqa0PBZEfZhMkQTls41VmS1RFOmlQnYwez45XOCrdkLF1psW8XNpGKfqGWiNNAUIJQ36dHbwWJjCKGV+D/lsK+doTrsddfqdtLQQObC8PkvEB6DrHR/3RpdVDca6jxDCBLsrwxwk7zxHrQ1PgoPP9maPGtf4x9NEN2iRx+MJqZ9AWLqUsjP4OagLf+3bLarXiKkcgDHCxp0/W038wPFxCqHQY+aoj3T7t5Lu0uVyfVntgTFqTKVZMmEv09DRU+WHwRs6N3jThWN0X0Zt7+2ZTjXi+F+VZ/dJU3bZgx69uY7GIrW+Tv3Ku+l6iZDMzo94xs4MgqewozQxVK1SLC02DJenVUbpsFWVBhxwTbLxfLu3bn5+Pd7lWVmfTJrqHNZ93BUReOKiBgkfE1H4oaE3pZTeB5AUbfCJ0YjjqY9vlEB6Am3GveqTTaluE2UPDktBTZlNt1nTEGXCLHST15tFc02noZFath2JwRZTaLM0grMMAPS7vXVwDUfBMT3iEp+LSIvSQBqM+Fjo42ejqMCVKRQ19hIBBD6AoPecoBzvrRsDmRx9ZpWKWsf0VtzHh+ymUWUpi2fFnL4Ond4xNdBJQ8JK4jjgBplxMRIBOD+KsY7zfGNuIgYGTvLzCN/9hwGT89xSyNfpUhqE9JEbJeQ+K0Xi2piOHK5uG640jwFUMLzrYpLBPee4u4mKB4RnzBJv9rC4uNjAQt8mMMYR8t65mKzyFVuo8VHiVOkqTEh3dhrLja1Mq6ahIxUpspSAM2pu/JpJJzzpUWWfZ7TqsYIxDqoOTYnxLff5pNaln3cfnFXv+AWHxKVPCwsL44H4h2cjPiknYkN3l2M0dHTLXUNXC7VNN0cQDvGm83s6No/7Zh+ylvMgCr3cb+M2j9uJlqJeynWgC/8LR+7Sf733jpGfnTRMAP9bOOsQC95v/mDnsQVIq4BtSxZ9N+iN/5x/Mh55yDITipdyIoz6PhFWmEeRJjpnQIul/UZNWekUt0YbNghTkge3WEi8xsPTJHSJo7KITLIOUka4ANKtxlp8qiTVcWkpFqYkyJmFtr+Aw8j2rOR+qAgEyyogLqD8Uxb31myVr6PIy4HNSRVH89oF9HK2xDGHCcI2TIUQNQ//o+iyz8Yz7BtbWsXjmdUm1zqicv1sWsVgKf1TRf0srBjGqGrw4I4axfePQn4BF5NSlzUscqXIMWrvmrSbYBebJ04sLEtQSVlvp5wd1lPc9DGzVTv8i3JwA063zDWH51+CpGaR9u+nd8cAAkor6CQz88v5PEL8inLGfWHhXn+BuXV8fILXrv5eSDy16x3XJx/3gt0st89m/Jhbw1qFHgt6QzeKiB3a4Ff6Cv0VFxR8AnfufDlQfMXRiCAw6tzP/uLO0sDDnaQSAUXQR9F689jRvkC+BAtaju71Z+XLx1vL0ePDnl9JwbWXh7wtGV3wTruYPd/8XF/hcicG6ScoTRyp73fMmO9Z3uevb5iE9Z+UvE80ZxBCShnRVmFVSWUM4U4JtudSZZGA6oKW2+BFzCjzgQlaSRdvVuCat0G8YU6MqyMjJn6ZpPtiWqs2Px6trAPQnvxpPKGTz/6qyove68m8HICwb5+RIj24O2aVlvsRh/fNWtV2fpQ21HFo9i7YQ/ObKasf/KzvyAmhEKxeNld1Xr3pUuR1B2K5WWxkOxDCPo7JCZ3OxR3spybCvZPnz9dLSqIRKt5OWaD395klBFDwJlYExoM8kcZtveb06di1uT1/jMBdTjqIYZNzjUhh9DYv3PYKPgeMpsnrv/MRVSSSSxN3skxQnV1wq5PykHNpec4zlnoPoj+H1r2Sk0MiJKY7v47zCtnWyM/z2Pz5KVJ3sUVL635FoCl0spub85WjIv5Ttr3o6fGMqVfaWI5KsqoelIM7mO1i99bK5BhHpQ2mmTkltyh56re0hlYO9lr5hve4fjgyrWV93dXzKp588WVdDHfqkdULfmvVftf/FfTMIwEutZEZ9nkQwr7bnS8VwsY6oT8knVOSoqM4AOGN3+k9JzpG1o4kafNFlQ1jv9VweCISmdIrY2Xgamc46aivuMB27p8m5212cAi2GUiNX/6kqYvzSjNIhI9ujIfshE52PokKNeYixGdk7EjdbLw2CU0Ry/lJjABFO0LuheAfZYzyeaI0gp6vOUbdB0zQr64VlJU3FxYVacrVOMtRIVE2FKdQn1ZKb+gGL3Q4apK9EZ4t1XIKsxSYNQXqpjFQI1UTT8JE61OWRhk3QlE/Z2Kmho59Zt8X0Hp2ASiuM93XMuhukZB2uDbFyo6OhEqsPXVayE3JnmcbxOWHp2kTB96SBcZIuuET28oNCoTf5A3PEPWRnFhtmWlzLbRXP6wb8pTOfkTd02+N718Ru3qCHZAH4iLT7YqABFdLEn8bB9viB5odI/yP/B9lrb2FAZaOU6zii4UoaLkdfroTU3uMfK6qCRJVXFAR3ZUYxhfi+YHIysr2ZCwL/DBOiODlZWVJTFxBhMjU6hjYWUl2EafI0mdTCnbOn9Dm218YmrS8Ibp1UsGbiIzs4vyisLSUqGw7B6VpUvLrj/IWdrsQ6ezqBejht0kCVYJ8Zi4uJDYOHDv3Pz1R1PTbfw0hAyAL7/y+fPF59PT2o2q5bFl7Fbr/G5u7qtvUThXAO3re2yMc9puTJ3DstLdvd09l+PQxyzOxr4ZiwPwTz1d11a7msxEvOYZOtdUu5lN0Uy82aaHJp9FIkEQiL+SADgJpTK22cV4k1Q5nfz1sJ9IiY28usU3tU3RwVm0P72X/93xtZ/mf++jo+sUXqNIOmJqkNuRloiygnY9Len1Py5iABc/Ea3P29KyPhifN9Hy3Tn6eM3a2R2egEZ8y76GzVbjOjqbiBEis9Iagh07WJyVvLS479Xz+oQTW5M2knhBkzgRNtpOTA+/tZKS49GrNWf/JNcvhYy3YbLluCQ9rVWmgnIfOCo0qyWJzL/TEU837nKGjh/5GHV0/wBGvpuYdpgAwneT1R0r4GG/CbUFfNUmoLi6oFprmJaZAnyWUCW6+JqFQad1Jq7PYxUQjwU1huhe+/oZOdbQ0HAdOHZM0WzQ0K5+QSdCkPKS3QKwHNCX74Hr08m2nmGfiOk1BGk0FIsBvo8sjP3WkpQV6LP6YNFWeam9D1IwdkbACkP93hcJlxu/94iF1wATcNSDbhFrcXvlFh9tsYgau77NxYNrB1IYX2pJRXOzM8HR3OQq86WAQNxcaOseG9CQrIQKXne2vcnpHxPdDsKPboX2DnOX/bzERPqt+1gvtK8cQchS0PyYkORINhUSd9RaLugm2ttFlWQ0jRJC5+KLLUiRvD/3BfYOURWZhnaThQ6/vbB7vsmayFRQeVhmWUeW4qL6x2viY7oB8Z2mD0W29zRvNidvB/BMfVM3w5vVuxMYUh/K4yv7UnJRAAS5v4AbpYYn3oZ2iiamu7mCpkUlbT/vzYYyFQBeht3AQkk+doYN1jdT5e6rvoqqjIDETqR6Kwkog9YLUGOB/2J10+ZPWcUJwZ/yP1ebVttXG1cfygs+VHwo+3CzcbMdf8J3m9uTtojB7S03gRAgThdArwxoyFXndNsCJC8cDWhpEuVe7FqhYOpFJ+fbgRigXjkcDzgX4GRnJBdRKclOew4QoCHLa3ytoDFZ0R2QnEZyJnFF4wh/3kbjm+wxlYgR/nBH2paTxuX1VH2NhboaPs+S2b1lankhYarti5TwdfvXlTPhdaF1QKDWeb/btbyrDiXW5NGVFTr4I9ltsQ9YVB69ZqtYS4h9faffNWWgYXdP1St4SPz1QAarcQdFXNV76pGeip60PRV9jEMNb2nienTxIZvEz1O8wzL62gqZmhArbVrEK20C+rqygTZyGhOdPNfupm6T3Y3dwppf09RrpG839lFwsAX3NW1ppAYQ16+r9q/YCuD/+MLF/p/JP8jnux5tbeJA5kgH9L7xwqlms35SuzkSWsI2T9U571Zb2Fc2D0LfUb1ZyV0yNT4OHWZkAXDYZ0Xzp020Sw/XZUxdUaOXt3qUhLYbSKScmje4iRrQjff7zzUUrR9eAh9lAO0fCH7toVSKKDVkFL0e6BfrvZGEfDxVLHIgdlAs+ngyEXkS6KlOo0fq/6C/Ib+x9noNuXa+Ng/v/5KQuZf/SObLr+sMuxQFUc1OW10/WG+SeCpoeVNZaS05UdS4llxSVtEUckpKlUYg4BQkEQGvIOIxjHWPtoR7PYjEwZ18q3w5RUv/59smm1uQ7xRGEzq4u/q2v2J+skXW23R7YiHLNKvK0EZzy0lTxOMdQKZi94rYADuu2dwCxdY6j+Ktk2v1V9dPrjW3zKwlaAAa8hWBqgsrsKceF2+bOXJ16gatqcjP1aoatf96dje11GEZsBgtx5Q5+C5nnk+4CV/ZVLlaODyyqHW4eDg3GMS9PQxw7+bpcBkt4aJs6O2naijlGnfZkcMTYHj29vsnW1jRp29uMxk3oipaTs64fQz94QD7AKzACgx0wB2/jC77yrm/1u6baLz2SmXtjLO997Aw63ODEjBHL9KxMR3TYW8PFiw27OYWisb16gFxzCxSbE3kkaH9TFvzPEZk2iW3EhXcDJUecEF3Lhb9dphEepEX81sNT2nEm93M2SOkrzS5wzbc6xhKUNisyVt8Xa5iE+CRIAxri78jG1X8WMGVGQHaest7gXsHGeD7YYBmmwLQbIsD2n5gQhko9jyK+1Vjhca2xlJF8qsLYMjxNr1gh3OXeMy/TP4+wwG82cPXJ0+cljfih51bFsnZpIhbFpGdPZtOy1Mm6rhrUz6dlTVFH3Rr6ZezS5G29A+5VQ2clSV/4h3gzkkbSxS4ZHx3QkFcVGyCnVdWLhZJXWpyvzO8LFxL7o9QS0XlYn5ZvD02Ki6hgO92yQRe3yR4rHpzbWHUkhMa9EgtLpLBEqhuTCHf5z+e5z5qHFpRCzb3gIGebC1DyaQQ2d8G0AkQ3cP48ewobNMJORL2f2gnkEwyLDDKeP7yKEUCB2OMpwHjZ9lf9dlGwKBM4kQW/yhWT7Fx/kQn7JuuE1j0w5jL8vV3TozCvwHGfq6sQ3pDRxoU8OsaFGogOvGu7y7Yx8YduTp8qIEDQm+EROC147sD1u9HPPgR+SBi/7v9/ubQ2tD6KFD63Mev1cVv8fEnFEqb/pLPokvrNdiul6thoPA8ebq0lo565GYzE2pWw6ESTsvCys28+Zu0tTbV2WZXlhVJ2Noua0Eim3Mvlq2T3xUceTDDSyvNMmsktYwkiZQriuHsOkBUCGh28VnQQnJzde58fpcmeCDnHHbQKls/Hx06NkNR81HvIlOidN9MqhxsHOSu/1FIcR+bgcOp8zu7umSGKVZTOkDzGQpoZEh2U6WXOxz+k6wYF7PnV4i58ePRoVMTFDU/6V1kapzHUQTUVSiDX9WBUaOkFKdea/KYibBeXvlKqeLRxsPQMwOL3yEP7HVsQlbUAJvVn1c49OGH7dtNr3fEBQTWL5euq1+oj1g4ogB8HATEmKtxGlkheWqw8Q+CnLOn2tjwlOEw3oDFFt8MdZta1oSF+liOw1Odlc2Fo3pc0rHKogIJCB723wGJYgIpIWgUXI1MyVPhBVOoqcYh45l5EAFN5lDoUb9rjUnb/VYDR4JJONfAvH9LbPf5iu/XdpPAhR6BZZLKo1In1x5mU/fkSuIWhpIv5lL/J5mZ9tfr6Vc1LekxduTjaWDrv3P0gjpkhuIRQP5D6/6afF/0eHKSGUvCalTfu4cz45bK+EVDVL06ibcQJhi7zYKinB5vekAELC0hq9+B2H6gtbBkJ8EklOnBy/y/deXgoNjPxICJJGwsym1VaKazP1ZnirP4EL1alaBT5stzqmvmJ6k+qUFhorEr0YZVUMSrQpDeAmmpgXc1//iqjnO9IShIO5eTyWHLmZ6CEQcaUFYJWZi4YHudO2ZvZdIjjiqrGDkDZuLhzbRaWbtnGd2CaXLJpgcMaV73Z9IrxCDiacVNQIWZlhud9MBttjKmzN+0XO7JGUlYXxeuDH9jg42IaOjYmyWElv2aV2ZAN5FfYsH2Ogx6pJtwjy/slm6+tCYzriykiRJBnxpmTW/goROBht1f08/4CyVbNT+juMelXvM2Yh5CNqQ6LGw1Gknlmtmkp+bBNyC72knIUjQzfRZvZNwugUEWYM4MNNxj7Q9V3tjrkJ1e7nqSinKJpPwWVayoqCgQI28o9FFEAuavX9rxwQKu0ROtBydWTRbENd7c9m8S1RGEX9TTVWdE3OrMH2uSI/kebxHaD3Pg/+Aw8V+4WjdPfMSxa3BzHv5WwnERfhzsCC/b3IjQuXPfYwbIj55cU9AN/l79mtaDi5M2WZDW+HDbf0hUReJjbgCPjFuT9c1D2tyqwKcuou4EER6PgT/L4EZ4Ae+NGRrRP3sC+yprSh5lkg08mbL2aSE2fnFD5FUvIWPjvJUWf9vBUE/ykvHztPxLka8UPBunG9jIBWjKJ8Ygs7x//A1mBrNoKmlSPFrEP2r7XZ/25ZyrsjqywzONlzhYDGBhVbKFi43V4rR0DoGKMUd/BjiJWmB3BogjUW0QArA/ucJG927yXoSY7kQvdQ5wnM9/NxsQPNn3VlmHpwhtMqLdPFJElNlZ6C/B2psnD3xJkt2vNoZREyroIdtkUDk0wL1E3nnbZp8IAcZLdyF3d6L3EstOWthRr7NYcvYd0hJAHI/5tw7HMjrmw/gfrh6fgqI+265u3Hd1LwA682658ZpUlhTmY0d7xx310ccnmA2juArZUBwoXMzAqLXfFupYsxiInB4MS2Xsw9QTzGaSdQ2yuQqcOBWpo9bYI+r6BPQPNhcGoDH3XjuCfwiosViteR8lQdIy7/++5x/JqjhTQdAoU+tBjMR5bL+Z0Kcq9F81Y1uYr3zeqpZ1Ae8o3xdUbOJfp5XcaBJMd/YRWqJzxs/dcb8Louymfh9Q+5MXlLQJ8Ei/WRh8GvJZXaWS57+aDJONanfEsyHBLZsaVN3MZ8wE4QTFMiE3BpBQkYZvEX8mB/9C1d2W+KF+tNd+zmbMVTATYWOZQhR6jH6RISIwZV+ck6kMtMWsHJxaHheYbL163nOmWlvTJdEwIa/FRvqaWo7GXvhIqzHihX9RkkcFOoK6zDZ4rDKtM8K8cLas0rmByeY/CHFNpi8u0gZvZW8gtslGssatFV8sF5v9wCoAVTbYH6/mlIHTpinZbD1pj/bLD8CYCHdnNGeqpghMOGGb3mM/xVDKRjh2u6BReHH3YFkRRGPG2VSUxpNPWUuR+wVVH3p7xZjTX2VahQLMMkkyeQE5IEjtB0H20OxI2iNNBT4DSxHORdbKwwO7RuJXUl6TaVq1dYTzEfE9XMPMuMaTQT171puh3RAG+0XXIp8REqblaRRpzAd07tP5ghaikYEWb9JVC3/hqFZjt3fLtJCKg34iHsi4RrzdbailFsCJFtFalUEeWzGZtSrhTw0iguzUVuVVXrMSOMjibgzT8zvIPW5UxlJjlgWrKzIbrmWR/G+I28zPmRIm8hwWPswbvO10ypuxNKS8XjurXjl2xrOd4EAhCwCESUnBnbvxjGCffCRVfDnGc2YpJq5kFGGlW58YS/vULbGWpGwIj0lRrdcxuPMIB/mNWEI+DIAAqRdetgd4s3GAeIusWGNDPHWkkWiA1EdfV/dAv+9UEJ63zQCkmd9xkgcdP5vGJishWPJwVry2f6rEzni6ExIo0C9txgFF7SkXFvynEDI43IDIi4eJJ7cbJgrzTV8o9zZbrHfh/Nxh/bg/5C+Qz7PlhkYMAWtifaJy6jmm3BI/EiZUnhDuChYMCat9HNUfxEXxYYT4QjXt7UP9WTfJv0LPx+R4nTEw4cvQguQgShoY4GS2DssudG74PXi0cvocAY47m343+9IKrHCYSGiHcQYtp8u0jgHTC5Y5gfm9jVApzRVpQZiggZdi2hCbaSTVx3vQFio9nhhOvT+iTbsT6z9o9Z9aPTyBh1w07N5YkTsVJq0uFfJqRd3o2naEoWEEbzsVdXDg+WN1ORYZp0jwZKtu8mljBUSu3An45AGzlOy5rRj0yBtg8w1xyCToBTBBgwayMDhRT6s49l4khg1+qWuEDfH6lavNzEYRDZuaeFmrfrage80Bc7Ia3ROWp8miez8dMmguDFosftdRqPxS4oES9J90lShYAPyhIbOUlv6vW5ICqyTDii9ud0xYpm1x7ytwal7YS2Mq2cQRU7AHeJ3iyDo4WIJP2DvT5u31jLspE/kaeeVomR97S6d3f+OSsbtqYQInSrRB0nmZVLGjAS6fRRmjG+rZsC6butAeZkr29GVgC+yyIdKvQnU1Z6AxZQajN2/8TSCRjLl9lcaLl9J64qfd7ZMgmI17JkgAmySsY6SbP9cPMpmfFHOqg3hVU6zly81hffPl2X21gBsPk0nZFJNksRRllVxU9cTaiaFV4I176b9R7x/XuY3XiCrP3c2Dj+iPDveE90fP8cyRR7qjCJ5zUWIJ/0T+ClUGv3b/8lsMTTTWS4oNUm2pVGFKb0Sj1NmtTyXn0G6eSKGAR+I4qcJCcQO3wtbszS/wJdieuIXQQoabWBO+mE7rZFWwIRG8GfNE+mzTGs8aKWq/DhbzGfcnQRn82fXnBoW0Ir55T2pBLi3+E+5ngjL4ueun1wVZXdd9Zcn/EKfhvrgWOajD447ox4a7w/uxc9xzgOGrSGpqaj3/n3Vvbel+PvkzMPbpmhox3zjO5kP6Oqsq04aTJxWu8zyX1uqHw/FC78tVIetLJr1rvalj1NTUIM/hzaL9C3Ghc0QOoT+J78gK1U1g0JLBtu+WS032QVDKudwd2UPzrzEpvtLinMKo2uTugh3ahKnWX9iSw97WwAjfFfadB/a56j5S/Q/vJmv882wtLuCr/OK5Ov1Lj5DvdCRWElefQ+if3z6cZ2ThOn3H9gggmgbX5yVOlp3pEeLE9xbtX9Sn5G8oXu+ICyegsN1W1ueNcM03rrXd97aVdbR/kmaUnMZV5bihXAFf95hx0xspBGoURDHGabbjs5/cStN1hjP+n+c1tT0LTzzJmACdggyobPzJVfdg5J60h2DhErGol6qo/DdJmVT2m5LIeKs/4mpUHaGrU5VE6AKIAN6vK7CSKL7jWNJ+C9sCTBcOD12Irq+0j46PjhnBO/rBpYE65dultzuUBPeSgTbQC8neNU4Vbne4M7gzZZtT8+CMG3ujy65LDJgn/gW+wp10gXnKbrnLiChwVcI/5gItGCONbOmN0zMoEepoEoNlloriOO56rP+vEo/adN2CZbmfpgYG6+/R3xWaqmsvs11OqhO+Truza+AfTOZ64u0+S9ezQB+icmwPl5QNYmJ3AkOO/cfv1qFEw1di/4HpYtTJx3SLc6q5HV8zc/+MG45e+/Mxq75vPyBihCmGZ5YjRl9a2ds5YKyeJ1JHpx04vg3eSCBvKBrBk+iQkiutYBTLhwcPe0yQqUxJRfF3/K8BHBksfpDoXvaGrUqgqzUzqXDnEKpEVA0HfCb+o60jKBG6vrUOJYJ1cH/eVp5ontthN3nMOiKGfP0x3Qs93OrcApJZRKIYEfhn04nRpeNGr3t7zn2YuS3WVp4J2hNd9rmmAhqyPGKxr6D01IDIZ0ogKnA0rYkC90Pf+2XzBRZtoxvIAsbph4dwInQAmBweHqpBoqBbo+AvoIU/zFp/mKUDvAkxOSw2KgwX1eyH/RF2nX3HaZ7zloOw+rMYUBi7h20uFIq4Jw9oyAJM9eaSa95pbdeDcCViyw/4ojunZ5xrcn2kuNZw90CREHYK9btobGudDiGK1WJfrbF7ycPlItGX4zinzJ0I5TP//PsXr3iW5Tq6MrMAcezzbz7D892l/TYAh6I/e7kj4+eF5vIh1Ox1XB5ZtFys0VS7WRudaY5oVQt/bsSOxrsiBZS0YCkLJp/PhLglVVRA5Qifo/0pX8aukxAnVxQViAuXI/fxe9QgfjDMdIdj45/LqCr4WUbAh/nAxnydOBx7KR/Ko/ic39LyNT+fYlh5JA/MnW1p+VKQD2SPVLtyxuMbWse7VDszp5JqO6eA2S6xorM9bq3DMtxdVq0oGe0HrCxewXrPKQxoe7IYTMMZ8ScnCDuZ92JXP8gTy0o/+pTf03eRn36UCcvDP/AyvXBy8AojYz7coJQZM5SbHTOUqdTgdxiT9H269t6RCskqdxWtmFiIbmUmcojdaSJp+Q7ikrGl4IbK9nDQfEEDbNc9oQl+q6g65vHrZg67pvbV4J21lQ0lfqjaD4w6gt/z7+6h1JbZlp+nksY1FYGrF17KmyPfo83PV4xWMa7jZbd8yc/LiSdXby4BzETXZjVKdV1/S2A8rpyoEiO+PPi/1p8fvxadPG2XGaq2b0X9jpurjM83SsE7Qx0TzyfyWG2rodG/at2qY0bRgVPCVhw8x240GhSSVLyVVhP9WOlBf2vL76Etz1G5Unf18gCExaOosvLFwJjLf5TUD+uPfgWiiNAuQtW+X9R+7MF/+0eEZ/TiNASzNj+TkUM32YAKl1/s2ybzwyePWB9ufoN+Cw42WW35piLAwFSLkD7xyCbeDcR+e2NSrmaoJCuc06Uf6I6AbsgDGnK4D0dZ/mK8/Htl45TI833L04qfw3Nfof/xYCnG/9Wz0gx546i0YCVRV8DjV2IbRA4CGsrP4MDKZMz6j8kPwmAM4Wa7S4QO7w/si7G9JQIxvH89+W6ydR69zVL9PGs/y6YCyqcDTrz/w9ePX7Xqv9SIdVacAUufl4cblZJqc1WvlkslbgkBLo7rH8i5/uUdPtlTjU3EPheh3Ndk49613J5j7+ywyhjb21VDVf4da3ZEx/jyHe3NGrswRR0ynZ63vl1DJPaoumYJgUdS0YRmaMGrF1+ur4JihrnFDqz9Rj5GAx7CoP54KAeS86MdPeMvVlXhLgVeEHMv2debROv4xBqlGtCb2PUEifc9qrBaIptuC5IBPPPyyNxIR/jIFT6c7GV50PCkj+veTIX/gko2+wZYjxqOIhhuOSVsTTz+f2EutxpWVK9at8zM2LSMW4W1FfvdEsWJ+hZladnyecuGE++62lBan02CPrHIr9eibUpj0Tm5VAqHw2QxOZEHjIwsiK9nMWgGCIL0EBh5GD2I68om46oYHPNxbT01xbUd1+Rrx7koVDV0xdTrGY+1TiOKfSonv48TlvJISXGPnMxJJaWT4HD4b2zU5RDd13aSlHzXPOFdMICeFcS//1oxh32g505VX5Wq0/EtaXXI7LH1lg/E0bQZwPb/iYaN6sXzryIPXSNjaKc3lkeDrOO3o+qir9tn1FKGiGXoiHwLswSSG+1moSAJ/OC0SKuv+t6InLNo14o7uSM/M5FDb+6xKZIs1nItBFc3eNOV9VGsdMKpy2op4Kry6xckJWhGzawhGaqn4r1ZmIx8oG949zj/AnpBwzrOdQKdFv3veQ4WbNpdt663us8k+L/fuIftePYD6K7yhHsGdzwK3cWziyZVJWUpXRH5VTvv+xZZsYL63nMp8iKJ4xNrdWXI1s7vkcOtzxC4Jr6xulGEuGllzDY8RyuVD4rER2RbzRq1xZwdQbdp1Sqrdmp0hnqEyONP1aUnf+VwRrl6IQz8+cWKIwVHwyAB7YXYnqajmSPGKtayivZ2WjqhVlIDG+3uyZvlh7sHZJinAMphcSqBxAp3MbD2ia8c35iWMSv7+/2ZPdXxDCXzBBJovZi17B8KOzfBdHhmew/fWKxuz+ZLjhdVKT8+zS6u/UjI/zs7/L/Odlpnp/U6UYtI4s1PAQLYfxLDdoRIqzDxR5tS1/k7q4fA+rucbYv+nEuXouVoI3dXZ6MqT25EZaddDYy73W77fQ+/fPM5Xup2Onsnq4YqTE4pLdAaBSJ1FTi4BAkm6EB8DxCCKK8/k2Ajac230asWGSmWRJF2xJ3YtM1g1WDCRsd9MY+ge7EYsgAoYxYXQg01rjcu+4CFWVQANc3gPFIbBXJUnPvJ/t89u+RvNzapIZvqh7YxhSpFVaFEUpWvUFXnl4sT6AkJH6RkPkhJ0YExanG9uCkCgVQ+WT0CZiRig8iLT8oif/QnvQLq4uEVgu37iOg9rUCL1KZ4yhY2rBztDSl5nKnhOHrjUW905eh6cHb+QWDSrSbr11NQjV4IFXWwp1MjshQKZUaFjG7ESoFYuSRskCm40TTM9bOrBKXeVxZTs68+t2C2rhPeTFjcdSGypsdhcpgZhDPqcqd2/nnhPDsLwkTztOn1d/o2epcjUMN+uvGNaVFzp+vKd7WKu0jXoXUbda7WAhVLxTZTJajmpEV+/9Uw2Z9fVK4RgwGgyj+/c3WTkZTOCueuU82Urmef5XgaFiRQ/IED5asZjulHsS1W1SXBI9HFX6UNtbzjTxwNPKXqjyPdMZPeoeS0ZXQwO6cjY9AVRF/cyHBTi3KxfKGeaSBiEcXe5bcRMdf/9ZCcSn2eyKLImo6I0ua1j+zykFuls1HSHh8k0SlRGRWyLFkh0wjYbPfN/j2+Sx2z6Ut3R5YCeeoQfEMJD89D0hEpkba42hiuvoyXCsH5CNTCCmC8cHi4ST6vNc/lFGbjOIYiTbFTiaipG3sYXHL6aqbeiduTm4UWnxkDZh8PDwuvdxIcRVBTUo4QglTKfC6irHTkTlj+/pvrvSh2b0FOoHykETxr3ue81XOx0Zitt+Kp5n4oUatRaKFONdVqr8vxGKHE2OOwq2KbP0IiwwZEE5J7BIwNS+SUFeZjQI8KrEGe8rFYOEhgTs28vd8xYZm6zd1f4GKuP1CB/khfiYQhIfSuP0CtiOlf5zOTf7io9Ln6OIouBghnD45PJ+OXSTmpY5B/aWtpM762fsA/iFul2AB3K1wxEscTyUX69STkxsL/CQwaj0crcWoAnfv4AgktAdteER2I3CVhlT1GfMEio7JKWr91G7L8a2VOKyzd5pKCR/S7AVg3p2ZJWb9CdzNFjNLSmYjEdCEz66W2d1kWAs1gp4JA5mt58sDNKlR38HZpa4juSkc2jg+Nwx+/SSzspYe1jPXcW4cDZCHLvlbm0jztZQX3aDP8upzDAUi5AFC2S6Un9KnlHYp2jWVdEqWfXczCq1cDLuswwwbnKu/5s/6Sw07J+ZBOKPTs8E/a9Uqh6nIdIw3vR/8NZfFKx9E39CvM+9BgEdr7qsRVYCqhKzUDPcTMJKB880U05HBpWo7znAeCo07x+0P1Lqp4Zc27wM8J4eBcf3hBUDqIqdSIryBgUPs3VHQ1ZjzD7ZWqS3jqLF5ZDng7wIzp6aQY65CTegTh60r1rUZXbW+yJCK1VRC+O+wziWbJVPr1JuRBF/pSJywHKymwGS1KysccwNazk9EXxn+L1FmZq8Ct74D+B52dxBIisbOno6eQWFgCXtKPw1UYAu2Zyuwsdtvv7Dm8B8SYaclB3qitmFe6/Fzl/10VINm424ihnhF827CMe0Qx756szY+pWmL1Nv0t3sozQYRkwL3TU546b0HY4YgIS0YR9cJ/wzwHi9A8q2kpuxMwwk1nWBzLxD3BMJhk5yxMfDj02DI7BTrsa05NxC+L50PzT1ZPTE7WTuRpynZ9ooewQ+DTD65Tq1MPbzubZTEDJGewUdn0XHPr5FyZ0fLJ2eaWmdlBVuN46kRdhlxdolOrSuQMqapUq6WPgtcUSk2XAaIQRIjNMwo6s2ml75DpI/mbgsacfl2mc52K99fle0LFT+psB5+SC1MxTahKA4pUsYFXKa1gFQ94Fe0vniY/Z2VLCGYbGtiPIlsbNvZAztqgMQ7P2pCxdM/XgLFBaV/DiVn2NZiYcV9Dydn/QtNvyBO3BvAoqMy40mjC9W4eNY25IcEhG7+oqVhFKoxRNoJMlovETfE/yL9rJ1xxU9O+vXFbngQ0muJ07AgnjXcP0ezpGpnZ1qoV7rd77Uk5KkJvPWQNUDBbce9nZ/5jVRoxOME/MI17ae3MT8SeQNohKlEBpPlzSaVNq1ZT9Ac4Rfp3Dwau3rdmvVNEd0GorPxCKKG7E/mK6T4TIvfa1UP0lfp0ebu/kzeCafXZCpJ/3jISMCNMv/r26/zO6p/zb6++/nq/uvr7vehraoKTWyxSuduos51dIpHKBYYfkTp6G/Ly+hs6SKS+ltzfU7as2ow6UjhYDImjOuJEZn4IOYCNluIN+Pm/faETuqAbPsBH+AT9MBAM/ioD+W1QZ3IZP6wA5SVnCYg+a0j8v5nn/4hyrEcc90J5fh+QRfP61dKHLJyexGSXUClq9ysv3AGvX4eVBS9UQlEcBWyDBNmx/VF3PuRSOQqhIfSL4jG+NDZZqJ0XyvuBQ1E3q6A6stUeJqjtjwzVnE/CtPMFAM247aRs3c9M14RlIDXDcWbdHmGU9UYjyTBEPf7KBtwKA+oIA9Tz3Tob9++XBmVj8FNhwPdh4N+hYzaoQmB3dwPbXwZPq24zAiYgdz4MQxZfK67EfIWyN+Irf3QAm8CpsLOfhWRumS5hmnbm4E0g5nM8Z2w/bqZ5duPfyfbG8qqBNxSpd19iQ/axg/IA9GFv0gf61Z+mHDdQh099J+CAWsjGAPCQAX5VNiy+nYMLQDoNVsU7QHEUrywMLBvEv52PH8BAJu3fBAO3Q2WqCSt2oEU1esI8FdC9rJr+tifI7oSnEkMhQOFJf75UlPwXYxWua4TJQ9sR+6EjpVGzrNo3HQ0j6STeiKqzL1BsaHELiD1BttuclBiKobxN+lNYUfJfntUHgjrpEixk1Xgg85XAnXVb/3hUdAlkrX4EOhJT/YX90NHQV8Aax/g/HbCrIPE4AJp5SJkPy3MYaMw//RkQj4PCUGqmavYEVnSYKHifuQRNCv4Pmro9F78C5S8JQjacxuX9ACu5AHDL3ZN53pJVtyhjz+u7ArRuBlhrSLp5dtmDya1/x9rXkteeO/Ykkos01i6i3X1h6okpyk5vplHdfNger2vWWpz/un/CcH727rrczJTScLDZm8gHwLoNaOLksDc85yjWnQleqtH4yPagJJugY1lvFn3tKKkPxBdQj3hhKH0WjwDq1lDjaBHRATC7O7/1yJRDc0p0y3Ak5VBImtm9wn7JEY+yYTN/5SDm8qIs/UnIJUtXnMWdtHkobgDNQ6EwC3F/HpT850EjSkeQ/rkGsLiaE+wHmDFoNfew8S6hZ6GfBlyAYj02thauywDxOTTOfwUbGuJQNt6u4MoBewBG2dh2NqgwgC9sOs/iUpmgjCV0zDZvwE6DTfITqm4LK7C5tf60wJCBDKAfAIMsxuwtZv466vuTW6PtDOa0a7XZv3SF4n4YGXJMKLUTEWiZb2kaonwd1nwPtBsoC6LoiiSsII3hdQxXNShHLimdNDYCZZw66X9J06qKR0SSZw7En9uloUn90dt8MR06X0iL5oi6K6NYhpd2zKf/9XuY22s6vTn+IvM5HVqefRzdZ8YVF5+D9uuoVOSz6by8VBoDeWVR4dDdoRyfow3qsaAEpWgi8erBI+QdYXCsMdDl63p6XI+ua+WbpiBc9+SJKLclTZz6GW/Nwdui46jKmu0b0ejP+0Xmshry9zNpm34jfj2m4YUXfDGV4/SoF/9v5gtH5cD/3+R6xz2uskIb+fcbzX5u87jKOZH0O8Sk4Fn6Nlte87ABSc0UXdo5mI9PjLH8VshMnSH3ByJC24VqFNEecX8Ee1I916t0AoPfwmODQ2OBA7x53v9XsrX1tt9YPuWt/shXvzP3By4v55fX9tUTSnlo3LLc9EE/ip+eElFJNSNtRNQiODo3nwfpt7I/NzCfO//lB71uvjtc2NqlRaarCPOEpRkNfjo6R+4kRgPxeImLRiaHTSpcVHc7tfmt+UlvNIuq+a05cWgnepSvDeRmefjWob235vRhOqr9atf3YEB225lQTSe4t/hk3YzwmMbzJju6Hg11e560vQYLfa5rf+cOd6EYHsIjLplWOpbZ3Gx2X71bxcQGojyFCNbfGmFC4cpgEEoiQptEYDRBfXIaUKMH31a4svXkWvCC5PEvPU4lnKtVL5Sn45RQew46NluO9x3YObcyi71jf3fGIspNhns2MichqOU/82RA82J1y1PBInhbLpFZGj4QLQd1EVrmYq54ftBQqGUGOvvjnXrR+3q0lUuqnv3uzVRzbm61rBBPipjP2Gpa5PJ3uD4+3ZaqN8u0i+04Zm52zvNVr1pGD2NdENvbsPKIUhR8HGkT639eYYVq2Kh9GvJtCS0+Dfm13hZKVxOh7iFKLAi80ZI5UUZ2lRw+FyVOCgBwqw5sqRAVb3/lEJUIJNUcj0/1my154sLDmS0ThljO7NZ2LHEjgYW0KKLrxlfXwemO1MH6vbzcsjouqnM1bsnHhNKTJ8R8hV8JZoaoDMh6ueK7x4bvq5rr4fIuP4nOx7cz9Foq2mQH+Iw7Zb+ik3I+dvbXcl8uvXMDzEOfhLac/5HXLF9+xdbzTsGszk7fucJjjv60dx0Rwri7hTOFN8NvuqmtsHB725Ea5s23+CxUwuNIhZ1uaVB/xIf9BLh3z1sS3p+C+VyyiW9EgD5Oy7gH0PuucM/WjDsCPSP9u4umv7E/qGds1XmfIuUnLUjniz22rfDZbkfnJ8bJVU7rN84WFhsf8R+9Ad6vpF0350nGhFu+jY77FEtlyr+hk4/t9j2VG6X4GktlyqEQ/WOH/QhteMIHZemG/Bf6eO0U+2msOeWbHC3LEyW5GGmba7hETBh73f+eSlG3hk3nqHcgEqpquNOP6evFui91mbLTrGzqz6NbU9aiNaMT8WJ6tfpzd8hY/7xzU6Lq6isZ5f6WgLozNDfWO9Bx+CuVW9jt83HXpy4TITxz9p6/KYs49WUJKi3Bqsjz8XVHj2B6HP9CGSio5qzk+X0gS4XIFzaxDSayBu/Dj6dhIJcUOvP4wYbc7X6KcambADE/3SoW48eTwNZjwx8NakUt/ptkRvEqwidvuhtsqfAllkkRkCy1G5y+Z5OhYJ+iQbQ9wgEYGazMvMEtGGLqY9RCdpduhPAhfNjRiv5mmDTa0P8gpto8FNEgJe7W7Bar9dM6l2V8RQR7sd/YiL0F/Q1/70WLgTup58NAI57lv0bcn8mzuAvGuHyrgZivngYxxlWgHK7HqtgTZDWxVZ0NJKN3qvhmIN6N3vQxuKhKzpCkV8R/ROkdusi4EYuoz1lghTFwNY0Zyu/9tOGyevFUznW3Wt2LSYGExjGnACLhKtj/SiaZRsWydSLGLdo0iBmV0YZBPYvJdsJaGMUPCZmSbcEJ9oMhJU06PdY45B8nd0q0UyBSq2D/C166r9k0PF9HKxwupobrj64UYnq9OR86fiMgo7w/+DytLJufS7kVe9Fup4vOg/5cqkN/E1C6bZ6nnVIYkfPXfgd6sCKpCpbbK6tQaSHEKqjzglxZ2Nn5SSDmF2x53FbZ1lCm9USJ71j3blu1jmJffqiCCDzM/Kd+2q69sklcWgLusjTY2qrNQ+EJqHBX0dXk3We2n+MqOvbG+qepDVZS0AW08RS2khHPOYLfiHw0/HS9wuIYfLOadity17HPCRDzvbW1GIvKqNVX2tZsQ1vZBj/M29ZQ26FNDL7CVszGbyrho65HUgVlRcg0voHUtMLuYFPF+szFWBnTKPODzZ+Fx0OjDrmsuaKabfxV8K7g7yYxi7QVYmb5vf2pamlW1O7Uru1P3rALDKAr818Rdj2GElif7PyvYO4SGf9CpwB+6QMeSL8Y6lPQyvfzYMNFyLYzksgyOHSmi6Ur6Py/BfK6y8Nr2OVw1d8jq9ZW4TKGv4JhSzxdost7pHSFKUKKXQVSL4aC/9uESb6ty/y/vvzcMOQLQMfAKQmMEQG2hII/IvHzqR6aICXZcdtgka381g7tb9apT3S0iGKl1qTqnLw+MbE6zRdfaoYB5FzkEzMl9TLltJM+ocSQ7dUhOWHsRmPYKwOKoupYRO8fe72MBSC749aAtZfOL1QBUUiDdKRDkxQrYc9Xjol5NzIDEIXikIwS8FZKFmm87kHaAqhlB6zue0/h2qyGdri6zZroB6V+Kdd0JxvB7C93cuZL3NlRwTPf7uYh8ommkrczn2wcz+Kja1tZG26LazMaKpKmz8SdfJg9d+N26AKb78TV3l05n3e3nxb5PQ1Kft8J7j3Q9Kk3fNXMc+Gi1wG42pYL/oWk5hldAWksBZxHPgnSmZvHtnU+J4R+CxuibTI7pk3B5YWJ8BvtHItVvxJCBQvpGHzKvh/PBGd+5N/yigyXwom7uacTulgcXhSkU0dxiWIlu/p/mpggd5Ui7VyUuFogaUyQhMhKZx9LXC2ABCkYjSTtY8lrhBIAe9BjzedXpDDKT8xvY9HCYp3ZiGHSyyw/V+lzi7w9Q+kBEc34iMiDkfH7Ix/KH/u/17Eil0a6TOSrwh//LmWiXPMIwQjYgzQoQDp0SrEiO4fmzQm6CxKgGMXhq5QoEtGWXtgzTOBxkhmMzUJtfNIoqKVog282ZnaBehsrytTh6wqrBFf3BvVTb//YIl0RU9IwKZ7zhwQ1FNkTqXA9Z2pQakTrERLbCxqbBVTxETo60g1AaoSpga6+EDbq1WOL6VfwyG+ECZmivIcVjKCzNFCbHiNJzzA2s872N9/DYC+iKwDr9AEd7AX4g7qkDmXv5pAl9HJMpqLlIvqfcQbW7Mv+vgnIhgrJySIQHcNhAoBcH1WDRvz+k0fDHg82Phja2cT5UGlYpoGeaHGqOXVPtGYhKQEh0jTMHxgEDh3zYxUwBKKkYpQiAM92ek2XSD8q6Rtb01WdHj5skTFZOt3SBUBvRqkrjONRSu6HcGHT68FWLXhrRkV6GFNUHGhxIzqSoWvdZmHtnJB6WcpA+lxV3vxnOwptCDb6iOsX/Q7PckcYN7Qf+gA4bhvrarbyVbtcMYxggDfNmPm3MIRGttHazXQYIBoWwQIbC1oAYABosvFBHp4GBvhr6Dh8glqwrug49K4xPW4bCjVbeapdrhlWMNh8Y0ZN9/Q3LKXj1IYj6EBys4COlAmgGX0iK4Oj3FfnpVmoPxgcxLRoTwjnQ19NvV/b/Uupt3S7jaMMoD4lKqABHcSAAeIgEUjaRfgh2J+AJm3D/ntHdWNItt/TeuH0/fHd4nT/GgOMM+Cv7GPj75//27pWUHLMt8eGhvjX/vvDv///zzfhlVP1KxeWD+DQ393/noum/iiy0l/7kbXR58zBU99ftWpL0epfRd///9ra2T/k8xv+mMvX+Hfzz/4Wf47Vtf/lP3voGvzVc+h1/LHfFl/L/avV/7zGX7rN//vZlDZ84rMX6fHEY+VtPX/Bn/rXx/LuV5bX/wIfh7zEEqF/BjhIxqIvFnPA/smAuIQCx/WBnAyZRXTqhP0O5MwOwX++rK/tiAagBzoI77Toiur9WUkclB6Ynvz4UKclRv4K8QS2ArlHPsAB8skuFQq0cXBvEAC5RceGqCOSvuGcxzk6tZL1kgFt0JlEnTC/ImJPdpRj+jV4pwTfiR9ot93gkeMmZ7h0cGa8WZehibp1gmDvbVOfL3Y2CSAA/SlsPQocHqAWt2K0A/mf7OisebnjMArmhhizO6YYsFt6mpOW/ExvFeDLcN78i7ve9rjGO3oUNg2gNld87bbeFJQNAjcb69e4MjXS5dnHW9/VQ4+stlNLzMEhudJZ4bZZ8w1UGQyf85+xYzX/k8uEzfI+2mCF8TaYPfRorO1Yp2Y+bDIzFLrXxghW2B1OyW+AKoNr13NoXrr/1+Dq4/sZG0kT22Y67nWgngJ+/WUwRfaf2+PT4T9hD06tf7+8Om3+ky/WVPY6IAdInuBgPI31m8eTznNYRKxlM769Jv/O47JaNTU1qF8Xe7K8eSmdfC63wm1N3FGpoBlkZr8MHDsrcqXJR4upaZu8HBZtgOp+Eo9RjwJg5LMBMoTYbIBL93+pS6WDH7bc3eJfiBBkXqka29Cx9lIX5wT2Gp/kg2T2/XFAjAtXxNPIaxXSWe6fYVE8E1tJnbcuQ4YecX0epaMvdZ101IYvd59qtmNaH7oUuV8wH7QdEiBd7AApj3a8k4YOy6EVr919xiMX1Yw5VJ2v3f6CwdSeyQcbgPb5xSYD5OOhdl3piOIJEnAyu2byOwPxqmxV6sP2/Gdb8E8eq7zcA12qapkAnwUP6FbqrLvg3RnZwXOj2VcSm8eXdfKwu3mzmXPPtKoedBaXGIxFzr+yN65F298AuK0FUW6WPKKrZ7x7FR3QPlzreN89KyK3o37ficbeC/cQcQd1n99R3e1LzQvA4nxnXAm0d0r3C/9jdru16XrZo0/xg8TdmLa+3N2ZWXvg3msCDnkUU37qLXgA+UTvxe92qzCUzuBWRyWe2U497dDByfB8+zZbhS/io1MfDH8k1+Uo7wzY4J0omibGJ17RjK2oYlbRZvUDdOlddVWzjSJ2eq5u3eGZKGq2QM12MPd0SGfAKo0MicYOZb51ZmZq7aOh8BI+a+1r5Yxxvchk/M7CZ2H/kxfixPu2ibBU9087NcmhVG2fw70VstLMsZqbdWyPeXxNjeH1FchVGXouFoo2VUJx9Xqocsax8Le4bN9D2Jz/T9rQD2zzTf2solZ+UatdyRIqDtQpK17FkR6Kwq7POHaVdK41eU5r0f9sAM4E4onwCG+eO3OL1R3UDcDSqyddGwRHQKG4A7CzIKu7dGalLcoCkmf8iaipbU5+PdwA7DDz3dP5nLzAPpLlAvzb8qGQJfp98wrdamZS8s+bIBPSLJq+SgRZAHivXJUVE+jNbVolRf2WmPH22LUth6lxCHaAsNYd3srrhKPTeSxtAGj3DmMFzLssFbaUsTHU6dGhPUPS7EEDSN198mcAAEFmxpvN4wNt1FZQBfKbYorIs84691BRVkbFQ2OuapVFs9sn5CNrumKCky3+BABDbxT1RBvRRqwUK0UhXejIDu9QVd/puXzF5DT3Gi7KCfzwo51mSxVs5faO7nffeEYAtxf39T5xuNcMFh7JaxrXOysxfjL39TfxOACWW84uguPgdjYnxj9JODamrarEL2/rqndc5tpiLr0JAT1l76oOwM/fpurTdRjIU6By1TwVasGW0kG2Gt3fRJtIB+3kpCgSXGFHVeVltFF+D+kiT53KWDqlUP0+Q3OOKgSgkGLlR3hXT7A6ONCpMmtNpaFgmbnqBlVVtWbWHg+qebtYr2iTJGQ4qrGh8V11N6/9CodH5vnkFmM/d/1L7Q5IbUXwmP6Npjxc/bFyhncrdbnXYp5gb94vfTl1azt1rsqptrdU2ZOurgqoInWv+j8TVUMebMNZoFhgaKM7pbIXc7XAM62Ty4vJGhxormIFUhaGhCaj8Uen4Gasrt0BaN59DHgID86b97JFQ1+A4Pt2afdetHKOqx1oE2zAXwN0x2bym/GmXX7slyK1AqdXtT1zalTF1p4QEPptOyhLJ+kESnVOOoHxrq8R9xmPWHwqDouST80Ty5kq78Z8SIfdrKvoFAW0INVzqb7OiTLjUb4I7xlrvctfpA7u+qowanvG0IBIq8StVGztiQPJB1M+WTpJJ0Kqc9IJbOr63tQIsL7zTNWmRn0gpnSvRXWVvDpA2z9F+sy2cz/gR4pGRf+OjTrp7PSO0+af0jMkmHalIHJF7NIJPzv67bKV8gmMkjo3FwA/dkuSn6mKbkxRB8P2WgSlfHFWuOgDDclatC6WEClQYGr/reLNbT+CUTZYI9Tfy1i84umNuleiZLYnFjNVRyU/ylDlcDnDhoyGWxdtypYUCWgtqQ/pYMt0jmkwRCpJR38IVog5Ny8tB2i+LaUAttzBMwvd6LqjVM+4QiJVdAoxqbZnBletOZHbZAzfUrFVg0jHvbZLxX3GIylKhj09Pl6/9OPNfBTS6MqUXZeaciYSBNnLqHyjmdBYn22Fw9xxzHP5rF+Jn/Fyy3ohxsZphxNYzNum0kAuscXYb/b9pB8JPdeKVenYmZfV3W9w2uqwEnHpjOCLD84207OkX/E7leWnIj+AWC+Y/hv8FLtiu+kc8lzWdqXEGa+ofHc0c/bRss/N0qtzvAAtXFedBOyWMpniYxUvyuQqMGirlKEN70S9aid3zM+0YKRUos3cDTPSgRtnEdXnKk1fj544k4Bv2Lc4vwBfLruipW8DlNlsuSTqNkxoxN8LHhnNfBsARoHu5lj0e4lLtMTcZSeMP+FHeLxqRFpcWjJ3Rc2RZQ3+hLfj8ao7UtHOB/o64s5tmHB8TtuWgrY+pFOnNm1/9MweSEetr7QWBHUVpmMnQ2EVx0IrQ1nmMXJ52yvfV1l+id9AnN8BtAO6rLk4ATljSCa7gNZOXd3+s+uwSfk3SE0JdUMZ5J2WhGIo0Lp6euy6Gu2OopnRBryF7A1qt4A4bAxrVbY1W4oYok57bZdtxKlZlgp5XsqeQMJeSEdBAeqQd3ZN06vdQaFVj9q/hwWPWWUiNmLYze19os/JDl/8CibxGqdXjD127eqaMznnLNAdblYJ3aZvjdcckTvnFvL1vPGiaaE0Txer3tmYI/I89zRhWQawNwBCi5BWtAKxSWwSm8SmUFNrGqn0Pd5A9n7HkZixlYwioKwz93LZ/3YHcpF9cuNX5DesEJbnS+1NRzoBXdrcGVAiwSDFloImXvmeviv51FRlptSVWmYbSPz7ijYno0Tp1ahts0zQ4yUufXH6Fplq/GxlUsJrqMVq2g7HorQ0qx3Vse0idEwr7z6CdpHulbtRmjkJefJq6x01k+rjy5q4E1ZmvdAST6Nwmhm12p2MjKP2pFZlkwmgZDS842oZa8HLjBAgBjndpf5SqUul/tJ6mdjg3X+RjLffISdvXUPO0voQ2Pou7CDb+hReyfJVZbzKYnhKT9iHhJAhZ41ipZEqqwys5mXObK4bO8nmk+8E0k5pfLAKskDZMrNMQjoZd9N1rM+psrGEvz4S2zDv7n97GbO8aco3EN+IKVX6Uq9IJ0PastJJra/r9kbqs9hWMwqydcarzMuTcsnt01k/MG3QY7KqvnbHVplJPSid1GiDrQlrVT6kv/ss18f6qQqHmexG41VmJqaEdHgS3Aq+h9682LGa81KWKntgQGgI0vKTV7LGXxFkAAAENaNToAJ27VvH035Jd8YqSkUggOnUv4H54B6hIhv/kyhIBAB485f+zgEAn/3l4NWV9/+/5xkB4h4gRBAAYID//6U5aquL9OgD7xx/Lc+FVzokv12ywZu9CwDfiCOZzrwqmVauTT0qrK1xCGcssk1KtlFaN6yrzSTGEkqrU2JGkpKLNbPS7M1EzCsA847FvCqYVQ+/Egb+9ZfGvx1rFY/Sl9w6pkXHrmOklZz9awXNS4Njh0HIdZJ7I07rSa4kWFSfn0Bo3xknueRUImrNmJBv5IIzux0sdctVHnW+Lfs+WBPsah7VtmdvmyB0AMzQdGI1B6JfnJLtwgotPrIwchynuc6DfotROWJdSeJKnXUdZ1PeOOQf0nWJXR1iWzLtTLEpKHvikunYnrSrDrO9UmvSKWxykmxphlmOvN/31hICQtlNpqgYRQAYN3Ny57xJOzFQ0iXfWrbP/dWxAklVaHNVi+wzvMoZsiMgqQkgZNUK3074r3POrHqc2srRpSzxdVZBcG8x32W74p8rGOex18lbNtc06WuEW27nXCoJzxXS1j2Jq15AV9i6qTj7IKGLh8PMJ1SI1CXD15BVYAZmqsIbGqySUw/aC0GLkCtNuztZsDtkOLvbiRYGaTMvtLRr2BgVOFuWWlM84OTgFJzKq3x+CHHkrsRKMTU4A9tOiXNyclZs5L5VdZyrJ6nF2WRvkWAuXK2SwTI8lTI4h7WWP9o1ZCt/xpJbT1NriqRDrbaobCGZTNgyZxan9icSTKVnZz9SWlZWR+B0rl53BV4lujeNl43Dy5y9D5lMgFkhcwytkWfUhb7huEZ2VMpcw8hdlcIvEz79owNivV4jop2kF6WMvtKZzHr/bCufflaoqxaj6/QNZJDO07swvjpFJfRFbtk3P7uId91h2c/svZ3cmpZ1kgN6AItwDEvhdSsY2E1fXKbcotPGNcuBVc23ly+J87Yn0768KzG3Ir86JCw3TPKUS8DYXwcG32T8Peg13qF/2vuFRHJ4xeENsP+GN+LHvDfWYZzWHlySOiFk0VkveIdfvRtxT55+qfBbffwoLtspzC65VvG7ZA7Ol0s+WYhb85TCJbcYj0u1ND84Lm0w45dEoafmtRGp3XvVGPe+hHsGnA2PALoAFvJrpAgLJl7cGLXj8dAM3hrAkzGBFwttEFHbHVtlfUxZug6uM9RSm1abhfj/KF8NxDG5pM6PZNn0unJ+2WwWZCZr5h1q6QkEeAa5MxtTy092tbSNqM7BIDOJIXNK+yjKoWO6rPHzuTz33F8FKIMni22+JoXWK9tmwrVwnAZFB4bNFoyIPwgaIdmWER1TeF50/Z5507f2mFmiNSgIDrWVd1siiV7rAsy6bOX7Y2vwsI37HJeJXcsKp2XAttwxrhsis9vp0pTeE9KTZivTT/ghICrwXgH3jXfJPMaOjMGrfDiyLmDmCuzlD6eiaraqRe/jlPaAjCceS97HUNrLxNU1NpUroJdQKgOq9YZS78e2bzPobpFrDuUnpCW1ENjXYWxtiqxtS+Qe4LTbBLgupLKn7V8Y65sbfdKtxgPjO83hLtZMHcToiWjC0ruu11WbK9fpO8vZk7OvaGSrS3T1YNQQ6Stuo+zN05tFlNItL01oDqGOX3hbjWbVjF0S3VbljK8VKJssBxZXWgLAZ6w4jHqXhhK0Xlb4Bl2XilFwpDyin5GyOud/552bzMVL4HOduky3b43AmrRP0JgslW8a2rTURPDtCjqKMosKB+RwhpRPqQaQXbe8NOE5lJdY+4hryH7qKH7PBO8zPXHPkJrMIQb5mkMPu74mfhIrboRH8cOKVt41vemAS6JDUj2bdKweDkb69IxmV5AJp4fPzn5+XI1lA3QM5qM62eKn7qcjLitbVslAoFZWRHWKbtF/c0ci7eqCI9UwtmANXJUeqmesrblwHTp64qhrpHLxw9VNsjxkDmUe7GxcC6vPNDeym9lGDOTZTPtHlLiXf12Tw5pWrzMVxowdrSRk44yqmI4azIY7BzsGBwQ3EXwzAMPmxH3CwKZ6MGsdg9/2rHboWIuxxtmrPfr2O4mqFJbb/ASiOkT/oXWpTs7a+imqL/GOgergXojba45fhwD7VZ/qJmcnbON6TNa5S+ox8oWSYn+P2w/unRKcztI6TsB57Flh5cyF9Ye8fb5Wl1KbiapZrxpUxSzWIBwYDrchNgLpiWLJ17yn7wS9SlnFtaYU36a1a/p+HOu/Y7EzWJTc7m/jbPP3E8Xd/fpI27wLphv7IHecJqou/uhYGLbXirNPzVqvsf6eCZx/sSJB5FFr2/jc6/t0GCG1Ce7d8rzE8cuTgm9SP88WbWriC4NYJXV9lp6rba7gWO/Elwr3vTtf/SvkR4nLxqT7aF8xbJsHD7+cK9Qju+7TOBlgHxiU6fB+lJ136yCLVWs8V23rtmCObEe/2kVGlyNt/JH3XKxRv1g2TrTpp2s8cagHEs/ksB+yPzI89nZxEQksOqtsYOwfVDLuyZjx4PUj3BWrKu7WnOm+nxleZUd+9FjcvT9QI5XEoryrL7n95P38+fXjxuvQlCWZkxPa9kycBFpZ/33uLsD/tDbO+LqfizWUmieOS8E/9B83NSYmOFdtURjfjOO4HWuvMn4X2tOpyGa3SIU9lmCzprAqRH1eo7z3purpX5QZWA9uB6wE3dwacMp2uj7jCUu8dqxat3Fr3ynbmV7LFD3WPs4tndfujsCOqvm1VG1z5PGVSRF45fkZXfSZyC53bGcVNGPDrfOVXWbrvNh55chyHbc5ruucq8vmdnDMiMhbADmNxWWJu/qQqDtvxwXJapRstiQ3amBR9YbhsU4zpCzHkYfFS4mQYW5QKvZrTG96JK2nRhVFaYmglR5h5JXIWo0sEkf4JQOAnI/KE4ai8vvcXoD/4bxro5Gl2TFHOetlxQd+WdZ3LgrORCTzSLNmIieNUxd8Pf1LhD+ABkkuUEkzXo/uJdeabANWA7WvYoRe6fWXauNy7WDHpC6YbD5dsjAEw2eedoKs+oIlUKAE8N3ycylEQrsSApGGK6HI+8gwxKkr4ZAOqoanNliMiOi5qMCVSP4l4q8kZPJleyVh2G1k7Q49sL0QZ9qM3syqFEqO79K5Czd8+YBV+gWz301bLQbrYE9dwtjucVGRCI1nVo4Jawh+gERgfccf/w952oUqS1bSXEBw8tYZixnSlZrqmITZWfldu8EPKaQXEhGja8jcGTuNi/pckWdVDxl2VX2B88GuKsudYmPCefUefRkrVU6ub3yQrdyu3WgMLbjvgIYFFPsbM5+zeam8scMOT6AD5180q6CzpGPbd/vFqLYvcAWglCva8FYvw9UxJ0gyed6ryJpdJjouSzEDlZQyKgMvlpDlih8uYEHOPh8z5DoIwBsr0ozShFdEWDfn0yIx6830ISbOLPjgiI99KrQR51SABU7DDuxCU7draWgJeZvxS/J4YY2bfnQB/bgqtVu9DkFhuHYDb1UnZ8YbdrIe2HImlIwMOKB6+YMY3lmNX1PmI0nI5xGzQz13ecZTtkwF6ItPCtqXX44g01bwI5ayEkCX3Q4ONvapeJUExKVCrlB4wYmRK9buSSrIljY0B5fcoNKA/xeAeV+mog6cKb4QLlRSzpYqEWBIzepudDEmMSADLe3Q87Qn51E6cuZC10TPBQsaIPHAEqzYe0wQxIM91woL4X6XBm8VpS4X9rQNxBCAgj0eHJ2wIAE2INcwKv0Cx8CPPX5ZcuS3vQJ3zEd7C5asWLNhC5Ry8KHChAcKbkp1QqUcw07KcBbtHrzOAwNn/JQi04xZ5+Q6rVaXaVfdN2/OghseadaoRIRIF0RptVmTFp8IXdMjon3V9J89tsWUizq167AVdcVOs/3tPPlOO8QqsstucfcSfMt+ZOyz36hEBx1wyBGHvXTdMUclOW7cpNeBA0zpAKvWyF3XF3oL9DbRuxrgv3yVaq3eaLZWVu3aY65vbG5t7+zu7R8ccqc8IIc08hTmoJC93rewiO2VwfzmjMbiiWQqnUG29kEuXyiWypVqze9OxSU+G81Wu9Pt9QfD0Xgync0Xy9V6Y/bb3f7grMz3ic7vzs556B7O9u4eiW49UoE/FhZS2UYeGh2gxA02oKNLEkmYouqMN58RS2WOoPZaHSY8UF4Wdqfb6w+Go/FkOpsvjo5PThHqvi8tr65vbu8CwVA4Eo3FaerW5gvFElHd4au1eqPZane6vf5giFfHEp7wbL5YAi9c9M1fuHjp/8tX8q5ey5ftA5SmG6ZlO67nQ8t2KdUat+x0ZmtldW19Y5Nf9pP7d3b39g8Oj45PTs88Vbx54bmp0zdlxs6aDnrvePDuTdTudHsavg+8tX3Pm/fHFpMpCAyBwuAIJAqNweLwASkfE0lkSljuF+Fx/v2IBSdyIEiU+VfZ/WKy2Bwujy8QisQSqUyuUKrUGq1ObzCamJqZW1haWdvY2tk7ODo5N5qtdqfb6w+AIQjBCIrhBEnRDMvxgijJiqrphmnZjuv5QRjFSZrlxWg8mc7mi+VqvdnuABCCERTDCZKiGZbjBVGSFVXTDdOyHdfzgzCKkzTLJRkZHRufmPw3NT0zOze/sLj0f3mFt7rGx1vHR5RBN5rMFqvN7nASiCQyhUqjM5gsFVU1dQ1NwqZjMDI2MTUzt7C0sraB2Bwujw/Pxh+JJZNBYAgUBkfg2ZhCY7D0txe+RKZQaXQGk8XmcHl8gVAklkhlcoVSRcgzXavTG4wmpmZ4O/bSioXnBW3t7B0cnZw1aHFTXT1e3IuqIRAEhkBhcAQShcZgcXgC0WdLIiPkrm9zuDyunucdiSVSmVxhZEyUO93cwtLK2sbWDqTn8CEwBAqDI5AoNAaL4+7pK5LIFCp8DzdQgv67anO4PL5AKBJLpDK5QqlSa7Q6vWkzZs2Zt2DRkv+WreBZtYaPmFxGADtkyKFhYFGAcBB4BESUqJBQo0GLDj0GjJgwY8GKDXsccMQJZ1xwpddlb/gfce6zFR+7NxCbw+XxBUKRWCIFgSFQGByBhKmYXKHS6AwmC25j7y6PLxCKxPAdQClyuKVKrdHq9AajiakZFQdf+mzDG35n7+Do5KyhqaWto6unbwAwBILAECgMjkCi0BgsDk+gskipNC4LzRoUMgvbF2B0aHGtwPMahc+msDmDLX2G8LgxOAIJ0Vup4DOPpYEQpPdHeyZXKFVqjVanN23GrDnzFixa8t+yFdbwOr50veeMVNpYtuN6Pk/H5BKZQqXRGSCCrgqJiErXMXlP38DQyNgETUeb14dtaWVtA7E5XF5sZ9jxXojfG45d+Xaevxi2w50qhkylIOTDNsYC5hBBN9D0qJat7SnWT2xwGIgMIVHRNWkXRrEzBYnghMso0BH3Ts1jXhBshgpQ1DMNZL9wE62WbquyPV43HqqF2do2VLZIy125bDHgUnfgZl+u19nqFk1RW6TV0o3y/duK83Qrf34G6MomtVD5A8L9VwXcrE4VGNVvL3B9qba0Xn9je8Rs9uhwXZvS0deBMXUvgZR1DxcLTXbEpPPMN3YLs9NSmvdvqeyXW/NzAGjZ6MbQWBeodKtUOmGrb1/fDIW9gi6/wu0c8YEzgYu55+Byldtrf1jbhtfFMY0DyLYfdiwbs5EVewBkiTIsEjmFvxwu9KCobtGjmwU33TlYzy/iyAWNETUGLeOeoH2avyfG9KhDj2lsHJBe7H58Npqv81PVfG/MB/BxdGW/oD9u/5P7dcGE/79ZEFHsLHDZT50waaGjcXbcD+btX7a3sxVts/IWhkCdZepTwkPDc1E1zHQNt+0iBLeEjHpA9nDYj1njoNrqe87jQxd5+Q+/0Xb+xmWN02Jyvqfmywel+fZpto9pzRNpfoPpT1u3dbWKnbAAJComESDChDIupNK2E5O0AESYUMaFjJ28AESYUMaFVNp2YlIWgAgTyriMSl0AIkwo40IqbTsxaQtgoeOkA6E8IgMQoTwycwEspNJ2TJZIbcfJXgAiyriQSttOTO4FESbajnPuRM4CEGFCGS/R270WNhEroZoAIkwo40L+rS5Mf/igoMr+JTEJP6OP/01rPSnn7+/ffH327NbZ//pNftqZmASPXr/49X5dx0FutUO8++rbbzdffr7VnUEV5GDz9fRbKJcVrL7O106fSmnbOZhHAiBsPtKDwfzlfxh69eLL65efpz0xvnTiK3z3oKl+vnjYsVx9pNuj93+/eGh/v/bm/nSqHtvkTTdd5kbWA8GmZrWhQAmpyz4PSxLoql7kRnh4Md0bMRH2398Idlari7+udfXfxo1QCdWaLn0L17HPgnwj3ff17+eH1FYbH9LpIT6ekqUAZTwiVRkXUunYvU1jjA3uppBK205MxgIQYeKcnZsbKU97iWzzca03iwuptO3EZC1Qx+lhk4kJZVxIpZ2YPIh4RE7bTpkLm05tnhusy9w+tiwAEaaMC6m07cSkLwARJpRxIZW2nZiMBSDChDIupNK2E5O5AESYUMaFVNp2YrIWgAgTyriQSttOTPYCEGFCGRdSaduJyb0ARJhQxoVU2nZi8iwAESaUcSGVtp2YnAUgwoQyLqTS+RJhhmPRfL7JE8KA2W3ldeWPFwmGwBubZXTxZxf7UOiScUh6H9FkEzv8cLZqHuUGfQ+6oSztX0rATjJScXIxKNAVxkbv5LkTIW6fS3+6o6+ncT3VYlX6MIgvfI2uN1KClxU3racic2YqyCVuQiTFUUwdxtxyTa9gWHBmNp1uNpy33DTmITuJm8IcfmEY6p+ozLnG4MkzVNSVu6Jl9SNLVha5LK+3WlALagCChmeQM69i3dPM6zUGAGJwQ4LqIWtewQBqQQU87HFXDJQi6fIaLZ6qpWs1Gksp7eUvJTANtIGpUPN+sM2H6auRwU1YJUAToIeHFX0DfIhwXZQmrK0mTBcgpXsY2tUUQuEyae4yUILSLIoja7A3YZ1I3foXsQlYs8CmtLWbm5DG0kjz3DPhf9qvxmb/PDccHJvaNyLjosdVmw6UsVHXZk7yFMb/n7w/ddAQre0kBLmkLZgzrf07cCuivIqlZZdXOP1ri67PekKE9gxQhsstZSgfCmIU8EPE4LjC5uZVXYtjTL6satuhsdSlL/2qjwzLuLW59HWKfhUp7bwhjJ6eOs8h20kZYzOrQMzI3CEVMTcf6ZAAYVz1JOQDZYD1iyona21+XeeGTA81pk9eIw2aGbmi5WNhRPf0aRUALUiPIh/CIrp3SGtnzqa31SatsFVC1NRfieJjKqIVZR7yhhfT8HILXp98dDMI+Ep/K8GIbN8cvSG876T3kGu+Swrfb8J7RPF7+BiR9lquqpUjWvzByM6wduAPseJsTTbu87MjfFYm8cfhyUwsfYL7KGZ9upKsUt/mnMWv0KQ21AzQmw694MXKHyiFZ/6jqbjA7WdI5mceqLflvltbb67CZGXrO2kHqTy/v+rfTJkZLAJ/7RvZweADCTq+OXQeD8w6MfsrYRAIgo7hhigGcFdVPkQNt8+fHaUXZ36w2b2a+0bpX7w6bC/Bp0V1VZcfvhoIgTDQMdyQhkMWnZtojrjhWc72KZgxxaLWG1eCycxBmOPRPxiqg99exv2Wp0MQfCbeXgbnDM2dqekbZtixNPRmcBDuEEO3u6R9Di+km/owfPGUCILPxMAY/56b9NJ4+qkYiqjSD2cyjKyrcDWH5bhieCwTIwO0F/r1DDDhQsdOWABn5iNyY4cI7L05Eb0PetfvfzB42irWgc0u2IVO8Q0/38PWP7YinW93QSRHuL7OtV9B7qHDZ9JzK+74VNNk2hKHmxu6alkEACAQMAgoGDjE8FROApFAUQitYYGJ56S1QCRkOOkgGIQCICAgcewKAggopqIVMpzMJRiLUAAAAAASEhIKCgoaOu6TJYJBKNBKKmSRRqcmfyP1wuRFJ0FIKEaC3Y2EIYGBhBaxtBKw8WiQSUiYv9kFkQRBSETCfLsLIpWRFn3rwV5PJxsiSqpEn6wEbQnJLnDlltYMOzAwMAvDT1Oy9bddehUAAZ1aDAmlXQC8Cj84poLISk3npKlDEAqWQIuPDXsMZ/Ez0bF79IMDLQCIKHNikhFRFp3CREalItKx01zbTky6R2RgUOYCFXIoh5BKx852IbNupspL3dG3ZTtlqv4VAAAAAAAAAAAAAAAAAFiCCkwo40Nc78ENi5PV8c2BSKl8djVUYvGWBwB9VCrXEJEqDoGAiHSc/7yV86si9dNTBeH21pw4CwsRqeIwCIhIgc+fAIQK20jvYOcmmBxwqLivOgQcOtweH2qDhYhUcWAERKSH/Gj6x63hNCe+9WRe/Nx4NK8PLt+EkS/B+OogHISBjuH7//M7qXM=",
};
function fontResponse(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, { headers: {
    "Content-Type": "font/woff2",
    "Cache-Control": "public, max-age=31536000, immutable",
  } });
}

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 38 38" role="img" aria-label="Tamas">
  <rect width="38" height="38" rx="9" fill="#000000"/>
  <circle cx="11" cy="11" r="8" fill="none" stroke="#ffb84d" stroke-width="3"/>
  <circle cx="27" cy="27" r="8" fill="none" stroke="#f5f5f5" stroke-width="3"/>
  <circle cx="19" cy="19" r="3.5" fill="#f5f5f5"/>
</svg>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/ws/")) {
      const room = url.pathname.slice(4);
      if (!ROOM_RE.test(room)) return new Response("bad room", { status: 400 });
      const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
      return stub.fetch(request);
    }
    if (FONTS[url.pathname]) return fontResponse(FONTS[url.pathname]);
    if (url.pathname === "/favicon.svg" || url.pathname === "/logo.svg") {
      return new Response(LOGO_SVG, { headers: {
        "Content-Type": "image/svg+xml",
        "Cache-Control": "public, max-age=31536000, immutable",
      } });
    }
    if (url.pathname.startsWith("/api/")) return handleApi(request, env, url);
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    return new Response("not found", { status: 404 });
  },
};

const PAGE = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, interactive-widget=resizes-content">
<title>تماس — اتاق تماس گروهی</title>
<meta name="theme-color" content="#000000">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<script>try{if(localStorage.getItem("tamas-lang")==="en"){document.documentElement.lang="en";document.documentElement.dir="ltr";}}catch(e){}</script>
<style>
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Regular.woff2) format("woff2"); font-weight:400; font-display:swap; }
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Bold.woff2) format("woff2"); font-weight:600 900; font-display:swap; }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  :root {
    --ink:#000000; --deep:#000000; --panel:#0a0a0a; --line:#232323;
    --foam:#f5f5f5; --mist:#9a9a9a; --amber:#ffb84d; --amber-ink:#3a2403;
    --red:#ff6b5e;
  }
  html[lang="en"] body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  #langBtn { flex:none; background:#161616; border:1px solid var(--line); color:var(--foam);
             border-radius:999px; padding:7px 14px; font-size:13px; font-weight:700; }
  body.incall #langBtn { pointer-events:auto; background:rgba(0,0,0,.45); }
  body { margin:0; font-family: Vazirmatn, system-ui, Tahoma, sans-serif; color:var(--foam);
         min-height:100dvh; display:flex; flex-direction:column;
         background:#000; }
  header { padding:16px 18px 4px; display:flex; align-items:center; gap:12px; }
  .mark { width:38px; height:38px; position:relative; flex:none; }
  .mark i { position:absolute; border-radius:50%; border:3px solid var(--amber); }
  .mark i:nth-child(1) { width:16px; height:16px; top:0; inset-inline-start:0; }
  .mark i:nth-child(2) { width:16px; height:16px; bottom:0; inset-inline-end:0; border-color:#f5f5f5; }
  .mark i:nth-child(3) { width:7px; height:7px; top:15px; inset-inline-start:15px; background:var(--foam); border:0; }
  header h1 { font-size:22px; margin:0; letter-spacing:-.5px; }
  header h1 small { display:block; white-space:nowrap; font-size:12px; font-weight:400; color:var(--mist); margin-top:2px; }
  #status { margin-inline-start:auto; color:var(--mist); font-size:13px; text-align:end; }
  main { flex:1; min-height:0; padding:12px 14px; width:100%; max-width:1100px; margin:0 auto; display:flex; flex-direction:column; }
  #joinBox { max-width:400px; width:100%; margin:auto; background:#0a0a0a;
             border:1px solid var(--line); border-radius:28px; padding:28px 24px 22px; }
  #joinBox .joinIcon { width:56px; height:56px; border-radius:18px; background:rgba(255,184,77,.12);
             display:flex; align-items:center; justify-content:center; margin-bottom:16px; }
  #joinBox .joinIcon svg { width:28px; height:28px; color:var(--amber); }
  #joinBox h2 { margin:0 0 8px; font-size:20px; }
  #joinBox p { color:var(--mist); line-height:1.95; font-size:14px; margin:0 0 18px; }
  input { width:100%; padding:14px 16px; border-radius:14px; border:1px solid var(--line);
          background:#000; color:var(--foam); font-size:16px; font-family:inherit; margin-bottom:12px; outline:none; }
  input:focus { border-color:var(--amber); }
  button { border:0; cursor:pointer; font-family:inherit; color:var(--foam);
           background:#161616; border-radius:999px; padding:13px 20px; font-size:15px; }
  button:active { transform:scale(.97); }
  button.primary { background:var(--amber); color:var(--amber-ink); width:100%;
                   font-weight:800; font-size:16px; padding:15px; border-radius:16px;
                   display:flex; align-items:center; justify-content:center; gap:9px; }
  button.primary svg { width:21px; height:21px; }
  button.primary:disabled { opacity:.55; }
  #joinBox #roomHint { text-align:center; margin:12px 0 0; }
  #roomHint .chip { display:inline-flex; align-items:center; gap:8px; background:#111;
             border:1px solid var(--line); border-radius:999px; padding:8px 16px;
             color:var(--mist); font-size:13px; font-family:inherit; cursor:pointer; }
  #roomHint .chip svg { width:14px; height:14px; flex:none; }
  #roomHint .chip.copied { border-color:var(--amber); color:var(--amber); }
  #roomHint .chip b { color:var(--amber); letter-spacing:2px; font-size:14px; }
  /* --- حالت تماس: تمام‌صفحه مثل تلگرام --- */
  body.incall { overflow:hidden; height:100dvh; }
  body.incall main { padding:0; max-width:none; }
  body.incall header { position:fixed; top:0; inset-inline:0; z-index:20; pointer-events:none;
              padding:calc(10px + env(safe-area-inset-top)) 16px 34px;
              background:linear-gradient(to bottom, rgba(0,0,0,.72), rgba(0,0,0,0)); }
  body.incall header h1 { font-size:17px; text-shadow:0 1px 8px rgba(0,0,0,.8); }
  body.incall header h1 small { display:none; }
  body.incall .mark { width:26px; height:26px; }
  body.incall #status { color:#e8e8e8; background:rgba(0,0,0,.45); border-radius:999px;
              padding:5px 13px; font-size:12.5px; max-width:55vw; white-space:nowrap;
              overflow:hidden; text-overflow:ellipsis; }
  #grid { position:fixed; inset:0; z-index:1; display:grid; gap:2px; background:#000;
          grid-template-columns:1fr; grid-auto-rows:1fr; }
  #grid[hidden] { display:none; }
  #grid[data-cols="2"] { grid-template-columns:1fr 1fr; }
  @media (orientation:landscape) {
    #grid[data-remotes="2"] { grid-template-columns:1fr 1fr; }
  }
  .tile { position:relative; background:#050505; overflow:hidden; min-height:0; min-width:0; }
  .tile.span2 { grid-column:span 2; }
  .tile video { position:absolute; inset:0; width:100%; height:100%; object-fit:cover; display:block; }
  .tile.local video { transform:scaleX(-1); }
  .tile.local { order:99; }
  /* پیش‌نمایش خودم: کوچیک و شناور گوشه‌ی پایین، بالای داک */
  .tile.local.pip { position:fixed; z-index:15; width:104px; aspect-ratio:3/4;
              inset-inline-end:14px; bottom:calc(108px + env(safe-area-inset-bottom));
              border-radius:18px; border:1.5px solid rgba(255,184,77,.75);
              box-shadow:0 8px 28px rgba(0,0,0,.65); }
  .tile.local.pip .label { display:none; }
  .tile.local.pip .empty span { width:44px; height:44px; font-size:20px; border-width:2px; }
  .tile .empty { position:absolute; inset:0; z-index:1; display:flex; align-items:center; justify-content:center;
              background:radial-gradient(circle at 50% 42%, #141414, #000 72%); }
  .tile .empty span { width:96px; height:96px; border-radius:50%; border:3px solid var(--amber);
             background:rgba(255,184,77,.08); display:flex; align-items:center; justify-content:center;
             font-size:42px; font-weight:800; color:var(--amber); }
  .tile .label { position:absolute; z-index:2; bottom:12px; inset-inline-start:12px; display:flex; gap:7px;
                 align-items:center; background:rgba(0,0,0,.55); padding:5px 13px;
                 border-radius:999px; font-size:13px; max-width:70%; white-space:nowrap;
                 overflow:hidden; text-overflow:ellipsis; }
  .tile.last-row .label { bottom:calc(104px + env(safe-area-inset-bottom)); }
  #grid[data-remotes="0"] .tile.local .label { display:none; }
  .dot { width:8px; height:8px; flex:none; border-radius:50%; background:var(--amber); }
  .dot.on { background:#ffb84d; } .dot.off { background:var(--red); }
  #waiting { position:fixed; z-index:14; inset-inline:0; bottom:calc(112px + env(safe-area-inset-bottom));
              display:none; justify-content:center; pointer-events:none; }
  #waiting span { background:rgba(10,10,10,.78); border:1px solid #2a2a2a; border-radius:999px;
              padding:9px 18px; font-size:13.5px; color:#e8e8e8; }
  #toast { position:fixed; z-index:30; inset-inline:0; bottom:calc(108px + env(safe-area-inset-bottom));
              display:flex; justify-content:center; pointer-events:none; padding:0 18px;
              opacity:0; transform:translateY(8px); transition:opacity .25s, transform .25s; }
  #toast.show { opacity:1; transform:none; }
  #toast span { background:rgba(16,16,16,.92); border:1px solid #333; border-radius:16px;
              padding:11px 18px; font-size:13.5px; line-height:1.8; text-align:center;
              max-width:520px; box-shadow:0 10px 32px rgba(0,0,0,.6); }
  #controls { display:none; position:fixed; z-index:25; inset-inline:0;
              bottom:calc(16px + env(safe-area-inset-bottom)); margin:0 auto;
              gap:8px; justify-content:center; align-items:center;
              width:fit-content; max-width:calc(100vw - 24px);
              background:rgba(14,14,14,.82); border:1px solid rgba(255,255,255,.14);
              border-radius:999px; padding:10px 14px;
              box-shadow:0 12px 36px rgba(0,0,0,.55); }
  #controls button { width:60px; height:60px; min-width:48px; min-height:48px; border-radius:50%;
              display:flex; flex-direction:column; align-items:center; justify-content:center; gap:3px;
              background:#1c1c1c; color:var(--foam); padding:0; }
  #controls button svg { width:24px; height:24px; flex:none; }
  #controls button small { font-size:10.5px; line-height:1; color:var(--mist); font-weight:600; }
  #controls button .icon-off { display:none; }
  #controls button.off { background:#3a1512; color:#ff8a7a; }
  #controls button.off small { color:#ff8a7a; }
  #controls button.off .icon-on { display:none; }
  #controls button.off .icon-off { display:block; }
  #leaveBtn { background:var(--red) !important; color:#2b0a06 !important; }
  #leaveBtn small { color:#2b0a06 !important; font-weight:800; }
  #toast { z-index:60; }
  /* --- منوی اشتراک‌گذاری: شیت شناور پایین صفحه --- */
  #shareSheet { position:fixed; inset:0; z-index:50; }
  #shareSheet[hidden] { display:none; }
  #shareSheet .backdrop { position:absolute; inset:0; background:rgba(0,0,0,.62); }
  #shareSheet .sheet { position:absolute; inset-inline:0; bottom:0; margin:0 auto;
              width:100%; max-width:430px; background:#0d0d0d;
              border:1px solid var(--line); border-bottom:0;
              border-radius:28px 28px 0 0; padding:10px 22px calc(18px + env(safe-area-inset-bottom));
              box-shadow:0 -14px 44px rgba(0,0,0,.7); text-align:center;
              animation:sheetUp .28s cubic-bezier(.2,.9,.3,1); }
  @keyframes sheetUp { from { transform:translateY(36px); opacity:.4; } }
  #shareSheet .handle { width:44px; height:5px; border-radius:99px; background:#333; margin:2px auto 14px; }
  #shareSheet h3 { margin:0 0 4px; font-size:18px; }
  #shareSheet .hint { margin:0 0 16px; color:var(--mist); font-size:13.5px; }
  #qrCanvas { background:#fff; border-radius:18px; padding:12px; width:216px; height:216px;
              image-rendering:pixelated; }
  #shareCode { margin:14px 0 4px; font-size:26px; font-weight:800; letter-spacing:4px;
              color:var(--amber); direction:ltr; }
  #shareSheet .codeLabel { color:var(--mist); font-size:12.5px; margin-bottom:16px; }
  #shareSheet .actions { display:flex; flex-direction:column; gap:9px; }
  #shareSheet .actions button { display:flex; align-items:center; justify-content:center; gap:9px;
              width:100%; padding:14px; border-radius:16px; font-size:15px; font-weight:700;
              background:#181818; border:1px solid var(--line); }
  #shareSheet .actions button svg { width:20px; height:20px; flex:none; }
  #shareSheet .actions button.amber { background:var(--amber); color:var(--amber-ink); border-color:var(--amber); }
  #shareSheet .actions button.ghost { background:transparent; border-color:transparent; color:var(--mist); padding:10px; }
</style>
</head>
<body>
<header>
  <div class="mark" aria-hidden="true"><i></i><i></i><i></i></div>
  <h1><span data-i18n="appName">تماس</span><small data-i18n="tagline">اتاق تماس گروهی خودمون</small></h1>
  <span id="status">آماده‌ای؟</span>
  <button id="langBtn" type="button" aria-label="Language">EN</button>
</header>
<main>
  <section id="joinBox">
    <div class="joinIcon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg></div>
    <h2 data-i18n="joinTitle">وارد اتاق شو</h2>
    <p data-i18n="joinText">بدون حساب، بدون نصب، بدون فیلترشکن. اسمت رو بنویس، وارد شو و لینک اتاق رو برای دوستات بفرست؛ هرکس لینک رو داشته باشه می‌تونه بیاد تو.</p>
    <input id="name" data-i18n-ph="namePh" placeholder="اسمت" maxlength="24" autocomplete="name">
    <button class="primary" id="joinBtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><span data-i18n="joinBtn">ورود به تماس</span></button>
    <p id="roomHint"></p>
  </section>
  <section id="grid" hidden></section>
</main>
<div id="controls">
  <button id="micBtn" data-i18n-aria="mic" aria-label="میکروفون"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="2" x2="22" y1="2" y2="22"/><path d="M18.89 13.23A7.12 7.12 0 0 0 19 12v-2"/><path d="M5 10v2a7 7 0 0 0 12 5"/><path d="M15 9.34V5a3 3 0 0 0-5.68-1.33"/><path d="M9 9v3a3 3 0 0 0 5.12 2.12"/><line x1="12" x2="12" y1="19" y2="22"/></svg><small data-i18n="micShort">صدا</small></button>
  <button id="camBtn" data-i18n-aria="camera" aria-label="دوربین"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.66 6H14a2 2 0 0 1 2 2v2.34l1 1L22 8v8"/><path d="M16 16a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h2l10 10Z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="camShort">دوربین</small></button>
  <button id="shareBtn" data-i18n-aria="share" aria-label="لینک اتاق"><svg class="" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg><small data-i18n="linkShort">لینک</small></button>
  <button id="leaveBtn" data-i18n-aria="leave" aria-label="قطع تماس"><svg class="" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="leaveShort">قطع</small></button>
</div>
<div id="waiting"><span data-i18n="waiting">منتظر بقیه‌ایم؛ لینک اتاق رو بفرست</span></div>
<div id="toast" role="status"><span></span></div>
<div id="shareSheet" hidden>
  <div class="backdrop" id="shareBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="shareTitle" aria-label="دعوت به اتاق">
    <div class="handle"></div>
    <h3 data-i18n="shareTitle">دعوت به اتاق</h3>
    <p class="hint" data-i18n="shareHint">کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست</p>
    <canvas id="qrCanvas" width="216" height="216"></canvas>
    <div id="shareCode"></div>
    <div class="codeLabel" data-i18n="roomCode">کد اتاق</div>
    <div class="actions">
      <button id="nativeShareBtn" class="amber" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.59 13.51 6.83 3.98M15.41 6.51l-6.82 3.98"/></svg><span data-i18n="nativeShare">اشتراک‌گذاری</span></button>
      <button id="copyLinkBtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg><span data-i18n="copyLink">کپی لینک</span></button>
      <button id="copyCodeBtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg><span data-i18n="copyCode">کپی کد اتاق</span></button>
      <button id="closeShareBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<script>
"use strict";
var $ = function (id) { return document.getElementById(id); };
var STRINGS = {
  fa: {
    title: "تماس — اتاق تماس گروهی", appName: "تماس", tagline: "اتاق تماس گروهی خودمون",
    ready: "آماده‌ای؟", joinTitle: "وارد اتاق شو",
    joinText: "بدون حساب، بدون نصب، بدون فیلترشکن. اسمت رو بنویس، وارد شو و لینک اتاق رو برای دوستات بفرست؛ هرکس لینک رو داشته باشه می‌تونه بیاد تو.",
    namePh: "اسمت", joinBtn: "ورود به تماس", guest: "مهمان", you: "تو",
    roomCode: "کد اتاق", copyCode: "کپی کد اتاق", copied: "کپی شد",
    mic: "میکروفون", camera: "دوربین", share: "لینک اتاق", leave: "قطع تماس",
    micShort: "صدا", camShort: "دوربین", linkShort: "لینک", leaveShort: "قطع",
    waiting: "منتظر بقیه‌ایم؛ لینک اتاق رو بفرست",
    inCall: "{n} نفر در تماس", waitingShort: "منتظر بقیه‌ایم؛ لینک رو بفرست",
    connFailed: "اتصال به مرکز تماس برقرار نشد؛ اینترنت رو چک کن و صفحه رو تازه کن.",
    reconnecting: "اتصال قطع و وصل می‌شه…",
    peerFailed: "گرفتن صدا و تصویر {name} نشد؛ شاید دوباره تلاش کنیم.",
    camWord: "دوربین", micWord: "میکروفون",
    denied: "اجازه‌ی {what} داده نشد؛ از تنظیمات مرورگر برای این سایت {what} رو روشن کن و دوباره روی دکمه بزن.",
    notFound: "{what}ی روی این گوشی پیدا نشد.",
    busy: "{what} الان درگیر برنامه‌ی دیگه‌ایه؛ اونو ببند و دوباره بزن.",
    openFailed: "{what} باز نشد؛ دوباره روی دکمه بزن.",
    gettingMedia: "در حال گرفتن میکروفون و دوربین…",
    listenOnly: "دوربین و میکروفون در دسترس نیست؛ فقط شنونده‌ای.",
    sfuFailed: "وصل شدن به مرکز تماس نشد؛ صفحه رو تازه کن.",
    roomFull: "اتاق پره؛ حداکثر {max} نفر.",
    wsClosed: "ارتباط با سرور قطع شد؛ صفحه رو تازه کن.",
    openingCam: "در حال باز کردن دوربین…", openingMic: "در حال باز کردن میکروفون…",
    publishFailed: "تصویرت باز شد ولی فرستادنش به بقیه نشد؛ صفحه رو تازه کن.",
    linkCopied: "لینک کپی شد؛ بفرستش برای دوستات.", roomLink: "لینک اتاق:",
    shareTitle: "دعوت به اتاق", shareHint: "کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست",
    copyLink: "کپی لینک", nativeShare: "اشتراک‌گذاری", close: "بستن"
  },
  en: {
    title: "Tamas — group call room", appName: "Tamas", tagline: "Our own group call room",
    ready: "Ready?", joinTitle: "Join the room",
    joinText: "No account, no install, no VPN. Type your name, join, and send the room link to your friends; anyone with the link can come in.",
    namePh: "Your name", joinBtn: "Join call", guest: "Guest", you: "you",
    roomCode: "Room code", copyCode: "Copy room code", copied: "Copied",
    mic: "Microphone", camera: "Camera", share: "Room link", leave: "Leave call",
    micShort: "Mic", camShort: "Camera", linkShort: "Link", leaveShort: "Leave",
    waiting: "Waiting for the others — send them the room link",
    inCall: "{n} people in the call", waitingShort: "Waiting for the others — send the link",
    connFailed: "Could not connect to the call center; check your internet and refresh the page.",
    reconnecting: "Connection is dropping and reconnecting…",
    peerFailed: "Could not get {name}'s audio and video; we may try again.",
    camWord: "camera", micWord: "microphone",
    denied: "{what} permission was denied; enable the {what} for this site in your browser settings, then tap the button again.",
    notFound: "No {what} was found on this device.",
    busy: "The {what} is busy in another app; close it and tap again.",
    openFailed: "The {what} did not open; tap the button again.",
    gettingMedia: "Getting microphone and camera…",
    listenOnly: "Camera and microphone are unavailable; you are listen-only.",
    sfuFailed: "Could not connect to the call center; refresh the page.",
    roomFull: "The room is full; maximum {max} people.",
    wsClosed: "Connection to the server was lost; refresh the page.",
    openingCam: "Opening camera…", openingMic: "Opening microphone…",
    publishFailed: "Your video opened but sending it to the others failed; refresh the page.",
    linkCopied: "Link copied; send it to your friends.", roomLink: "Room link:",
    shareTitle: "Invite to the room", shareHint: "Let them scan the QR, or send the link and code",
    copyLink: "Copy link", nativeShare: "Share", close: "Close"
  }
};
var lang = "fa";
try { if (localStorage.getItem("tamas-lang") === "en") lang = "en"; } catch (e) {}
function t(key, vars) {
  var text = (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.fa[key] || key;
  if (vars) for (var k in vars) text = text.split("{" + k + "}").join(vars[k]);
  return text;
}
function renderRoomChip(copied) {
  var chip = $("roomChip");
  if (!chip) return;
  chip.setAttribute("aria-label", t("copyCode"));
  chip.classList.toggle("copied", !!copied);
  chip.innerHTML = copied ? t("copied") + checkIcon
                          : t("roomCode") + " <b>" + room + "</b>" + copyIcon;
}
function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.title = t("title");
  document.querySelectorAll("[data-i18n]").forEach(function (el) { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(function (el) { el.placeholder = t(el.dataset.i18nPh); });
  document.querySelectorAll("[data-i18n-aria]").forEach(function (el) { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
  $("langBtn").textContent = lang === "fa" ? "EN" : "فا";
  if (!document.body.classList.contains("incall")) $("status").textContent = t("ready");
  renderRoomChip(false);
}

var params = new URLSearchParams(location.search);
var room = params.get("room");
if (!room || !/^[A-Za-z0-9-]{4,32}$/.test(room)) {
  var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", code = "";
  var rnd = new Uint32Array(10); crypto.getRandomValues(rnd);
  for (var i = 0; i < 10; i++) code += chars[rnd[i] % chars.length];
  room = code;
  history.replaceState(null, "", "?room=" + room);
}
var copyIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
var checkIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';
$("roomHint").innerHTML = '<button type="button" class="chip" id="roomChip"></button>';
renderRoomChip(false);
$("langBtn").addEventListener("click", function () {
  lang = lang === "fa" ? "en" : "fa";
  try { localStorage.setItem("tamas-lang", lang); } catch (e) {}
  applyLang();
  if (document.body.classList.contains("incall")) updateCount();
});
applyLang();
$("roomChip").addEventListener("click", function () {
  var chip = $("roomChip");
  function done() {
    renderRoomChip(true);
    setTimeout(function () { renderRoomChip(false); }, 1600);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(room).then(done, function () { fallbackCopy(); });
  } else { fallbackCopy(); }
  function fallbackCopy() {
    var ta = document.createElement("textarea");
    ta.value = room; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (e) {}
    ta.remove();
  }
});
$("name").value = localStorage.getItem("tamas-name") || "";

var ws = null, myId = null, myToken = null, localStream = null, localEmpty = null, localVideo = null;
var publishedTracks = [];  // {trackName, kind} — برای اعلام دوباره بعد از افزودن ترک دیرهنگام
var pc = null, sessionId = null;
var peers = new Map();      // id -> {name, tile, video, dot, stream, subscribed}
var midOwner = new Map();   // mid -> peer id
var opQueue = Promise.resolve();

var toastTimer = null;
function setStatus(t, quiet) {
  $("status").textContent = t;
  if (quiet || !document.body.classList.contains("incall")) return;
  var toast = $("toast");
  toast.querySelector("span").textContent = t;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { toast.classList.remove("show"); }, 4200);
}
// چیدمان تمام‌صفحه: تنها = خودم فول؛ ۱ تا ۲ نفر دیگر = آن‌ها فول/تقسیم‌شده و خودم PiP کوچک؛
// از ۴ نفر به بالا خودم هم یک کاشی هم‌اندازه در شبکه‌ام.
function layout() {
  var grid = $("grid"), remotes = peers.size, total = remotes + 1;
  var local = grid.querySelector(".tile.local");
  grid.dataset.remotes = remotes;
  var inGrid = remotes >= 3;
  grid.dataset.cols = inGrid ? "2" : "1";
  if (local) local.classList.toggle("pip", remotes >= 1 && !inGrid);
  $("waiting").style.display = (remotes === 0 && document.body.classList.contains("incall")) ? "flex" : "none";
  var tiles = Array.prototype.slice.call(grid.querySelectorAll(".tile:not(.pip)"));
  tiles.sort(function (a, b) { return (a.classList.contains("local") ? 1 : 0) - (b.classList.contains("local") ? 1 : 0); });
  var cols = inGrid ? 2 : 1;
  tiles.forEach(function (tile, i) {
    var lastRowStart = tiles.length - (tiles.length % cols || cols);
    tile.classList.toggle("last-row", i >= lastRowStart);
    tile.classList.toggle("span2", inGrid && tiles.length % 2 === 1 && i === tiles.length - 1);
  });
}
function enqueue(fn) { opQueue = opQueue.then(fn, fn); return opQueue; }

async function api(path, extra) {
  var body = Object.assign({ room: room, id: myId, token: myToken }, extra || {});
  var res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  var data = null;
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) throw new Error(path + " -> " + res.status);
  return data;
}

function makeTile(id, name, isLocal) {
  var tile = document.createElement("div");
  tile.className = "tile" + (isLocal ? " local" : "");
  var empty = document.createElement("div");
  empty.className = "empty";
  var initial = document.createElement("span");
  initial.textContent = (name || "؟").trim().charAt(0);
  empty.appendChild(initial);
  var video = document.createElement("video");
  video.autoplay = true; video.playsInline = true;
  if (isLocal) video.muted = true;
  var label = document.createElement("div"); label.className = "label";
  var dot = document.createElement("span"); dot.className = "dot" + (isLocal ? " on" : "");
  var text = document.createElement("span"); text.textContent = name;
  label.appendChild(dot); label.appendChild(text);
  tile.appendChild(empty); tile.appendChild(video); tile.appendChild(label);
  $("grid").appendChild(tile);
  return { tile: tile, video: video, dot: dot, empty: empty };
}

function ensurePeer(peer) {
  var entry = peers.get(peer.id);
  if (!entry) {
    var ui = makeTile(peer.id, peer.name, false);
    entry = { name: peer.name, tile: ui.tile, video: ui.video, dot: ui.dot,
              empty: ui.empty, stream: new MediaStream(), subscribed: false };
    entry.video.srcObject = entry.stream;
    peers.set(peer.id, entry);
  }
  return entry;
}

function updateCount() {
  var n = peers.size + 1;
  setStatus(n > 1 ? t("inCall", { n: n }) : t("waitingShort"), true);
  layout();
}

function waitIceGathering() {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise(function (resolve) {
    var done = function () { pc.removeEventListener("icegatheringstatechange", check); resolve(); };
    var check = function () { if (pc.iceGatheringState === "complete") done(); };
    pc.addEventListener("icegatheringstatechange", check);
    setTimeout(done, 3000);
  });
}

async function startSfu(existingPeers) {
  var ice = await api("/api/ice");
  pc = new RTCPeerConnection({ iceServers: ice.iceServers, bundlePolicy: "max-bundle" });
  pc.ontrack = function (e) {
    var ownerId = midOwner.get(e.transceiver.mid);
    var entry = ownerId && peers.get(ownerId);
    if (!entry) return;
    entry.stream.addTrack(e.track);
    entry.empty.style.display = "none";
    entry.dot.className = "dot on";
    entry.video.play().catch(function () {});
  };
  pc.onconnectionstatechange = function () {
    var s = pc.connectionState;
    if (s === "connected") updateCount();
    if (s === "failed") setStatus(t("connFailed"));
    if (s === "disconnected") setStatus(t("reconnecting"));
  };

  var session = await api("/api/session");
  sessionId = session.sessionId;

  if (localStream && localStream.getTracks().length) {
    await publishTracks(localStream.getTracks());
  }
  for (var i = 0; i < existingPeers.length; i++) {
    if (existingPeers[i].sessionId && existingPeers[i].tracks.length) {
      await subscribeTo(existingPeers[i]);
    }
  }
}

async function publishTracks(tracks) {
  var localTracks = tracks.map(function (track) {
    var tr = pc.addTransceiver(track, { direction: "sendonly" });
    var sender = tr.sender;
    var p = sender.getParameters();
    if (!p.encodings || !p.encodings.length) p.encodings = [{}];
    p.encodings[0].maxBitrate = track.kind === "video" ? 1500000 : 64000;
    sender.setParameters(p).catch(function () {});
    return { transceiver: tr, trackName: myId + "-" + track.kind, kind: track.kind };
  });
  var offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await waitIceGathering();
  var published = await api("/api/publish", {
    sessionId: sessionId,
    sessionDescription: { type: "offer", sdp: pc.localDescription.sdp },
    tracks: localTracks.map(function (t) {
      return { mid: t.transceiver.mid, trackName: t.trackName };
    }),
  });
  await pc.setRemoteDescription(published.sessionDescription);
  localTracks.forEach(function (t) {
    if (!publishedTracks.some(function (x) { return x.trackName === t.trackName; })) {
      publishedTracks.push({ trackName: t.trackName, kind: t.kind });
    }
  });
  ws.send(JSON.stringify({ type: "published", sessionId: sessionId, tracks: publishedTracks }));
}

async function subscribeTo(peer) {
  var entry = ensurePeer(peer);
  if (entry.subscribed || !peer.sessionId || !peer.tracks.length || !sessionId) return;
  entry.subscribed = true;
  try {
    var res = await api("/api/subscribe", {
      sessionId: sessionId,
      tracks: peer.tracks.map(function (t) {
        return { sessionId: peer.sessionId, trackName: t.trackName };
      }),
    });
    (res.tracks || []).forEach(function (t) { if (t.mid !== undefined) midOwner.set(String(t.mid), peer.id); });
    if (res.requiresImmediateRenegotiation && res.sessionDescription) {
      await pc.setRemoteDescription(res.sessionDescription);
      var answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitIceGathering();
      await api("/api/renegotiate", {
        sessionId: sessionId,
        sessionDescription: { type: "answer", sdp: pc.localDescription.sdp },
      });
    }
  } catch (e) {
    entry.subscribed = false;
    entry.dot.className = "dot off";
    setStatus(t("peerFailed", { name: peer.name }));
  }
}

var MEDIA_CONSTRAINTS = {
  audio: { echoCancellation: true, noiseSuppression: true },
  video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 }, facingMode: "user" }
};
async function getKind(kind) {
  var c = {}; c[kind] = MEDIA_CONSTRAINTS[kind];
  var stream = await navigator.mediaDevices.getUserMedia(c);
  return stream.getTracks()[0];
}
async function getMedia() {
  // صدا و تصویر جدا و همان لحظه‌ی ورود، هم‌زمان خواسته می‌شوند؛
  // اجازه‌ی میکروفون معطل دوربین نمی‌ماند و رد شدن یکی، دیگری را از بین نمی‌برد.
  var stream = new MediaStream();
  var results = await Promise.allSettled([getKind("audio"), getKind("video")]);
  for (var r of results) if (r.status === "fulfilled") stream.addTrack(r.value);
  return stream.getTracks().length ? stream : null;
}
function mediaErrorText(kind, e) {
  var what = kind === "video" ? t("camWord") : t("micWord");
  if (e && (e.name === "NotAllowedError" || e.name === "SecurityError")) {
    return t("denied", { what: what });
  }
  if (e && (e.name === "NotFoundError" || e.name === "OverconstrainedError")) {
    return t("notFound", { what: what });
  }
  if (e && e.name === "NotReadableError") {
    return t("busy", { what: what });
  }
  return t("openFailed", { what: what });
}

$("joinBtn").onclick = async function () {
  var name = $("name").value.trim() || t("guest");
  localStorage.setItem("tamas-name", name);
  $("joinBtn").disabled = true;
  setStatus(t("gettingMedia"));
  localStream = await getMedia();
  if (!localStream) setStatus(t("listenOnly"));
  document.body.classList.add("incall");
  $("joinBox").hidden = true;
  $("grid").hidden = false;
  $("controls").style.display = "flex";
  var me = makeTile("me", name + " (" + t("you") + ")", true);
  localEmpty = me.empty; localVideo = me.video;
  if (localStream) { me.video.srcObject = localStream; me.video.play().catch(function () {}); }
  syncButtons();
  layout();

  var proto = location.protocol === "https:" ? "wss:" : "ws:";
  ws = new WebSocket(proto + "//" + location.host + "/ws/" + room);
  ws.onopen = function () { ws.send(JSON.stringify({ type: "join", name: name })); };
  ws.onmessage = function (ev) {
    var msg = JSON.parse(ev.data);
    if (msg.type === "welcome") {
      myId = msg.id; myToken = msg.token;
      msg.peers.forEach(ensurePeer);
      updateCount();
      enqueue(function () { return startSfu(msg.peers); })
        .catch(function () { setStatus(t("sfuFailed")); });
    }
    else if (msg.type === "peer-joined") { ensurePeer(msg.peer); updateCount(); }
    else if (msg.type === "peer-published") {
      ensurePeer(msg.peer);
      enqueue(function () { return subscribeTo(msg.peer); });
    }
    else if (msg.type === "peer-left") {
      var entry = peers.get(msg.id);
      if (entry) { entry.tile.remove(); peers.delete(msg.id); }
      updateCount();
    }
    else if (msg.type === "full") { setStatus(t("roomFull", { max: msg.max })); }
  };
  ws.onclose = function () { if (myId) setStatus(t("wsClosed")); };
};

function track(kind) {
  return localStream ? localStream.getTracks().find(function (t) { return t.kind === kind; }) : null;
}
function syncButtons() {
  var a = track("audio"), v = track("video");
  $("micBtn").className = a && a.enabled ? "" : "off";
  $("micBtn").setAttribute("aria-pressed", a && a.enabled ? "true" : "false");
  $("camBtn").className = v && v.enabled ? "" : "off";
  $("camBtn").setAttribute("aria-pressed", v && v.enabled ? "true" : "false");
  if (localEmpty) localEmpty.style.display = v && v.enabled ? "none" : "flex";
}
async function toggleKind(kind) {
  var t = track(kind);
  if (t && t.readyState === "live") { t.enabled = !t.enabled; syncButtons(); return; }
  // ترک وجود ندارد (مثلاً موقع ورود اجازه‌اش داده نشده بود): همین حالا بگیرش.
  setStatus(kind === "video" ? t("openingCam") : t("openingMic"));
  var fresh;
  try { fresh = await getKind(kind); }
  catch (e) { setStatus(mediaErrorText(kind, e)); syncButtons(); return; }
  if (!localStream) localStream = new MediaStream();
  if (t) localStream.removeTrack(t);
  localStream.addTrack(fresh);
  if (localVideo && localVideo.srcObject !== localStream) localVideo.srcObject = localStream;
  if (localVideo) localVideo.play().catch(function () {});
  syncButtons();  // پیش‌نمایش همین لحظه، بدون منتظر بقیه ماندن
  updateCount();
  if (pc && sessionId) {
    enqueue(function () { return publishTracks([fresh]); })
      .catch(function () { setStatus(t("publishFailed")); });
  }
}
$("micBtn").onclick = function () { toggleKind("audio"); };
$("camBtn").onclick = function () { toggleKind("video"); };
// --- سازنده‌ی کیو‌آر داخلی (حالت بایت، تصحیح خطای M، نسخه‌های ۱ تا ۱۰) ---
// لینک اتاق هیچ‌وقت به سرویس بیرونی فرستاده نمی‌شود؛ کیو‌آر روی خود گوشی ساخته می‌شود.
var QR_EC_PER_BLOCK = [10,16,26,18,24,16,18,22,22,26];       // نسخه‌ی ۱..۱۰، سطح M
var QR_BLOCKS = [1,1,1,2,2,4,4,4,5,5];
var QR_ALIGN = [[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
var QR_REMAINDER = [0,7,7,7,7,7,0,0,0,0];
var GF_EXP = [], GF_LOG = [];
(function () { var x = 1; for (var i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } })();
function gfMul(a, b) { return a && b ? GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255] : 0; }
function rsDivisor(deg) {
  var res = []; for (var i = 0; i < deg - 1; i++) res.push(0); res.push(1);
  var root = 1;
  for (var i = 0; i < deg; i++) {
    for (var j = 0; j < res.length; j++) {
      res[j] = gfMul(res[j], root);
      if (j + 1 < res.length) res[j] ^= res[j + 1];
    }
    root = gfMul(root, 2);
  }
  return res;
}
function rsRemainder(data, div) {
  var res = div.map(function () { return 0; });
  data.forEach(function (b) {
    var factor = b ^ res.shift(); res.push(0);
    div.forEach(function (coef, i) { res[i] ^= gfMul(coef, factor); });
  });
  return res;
}
function qrRawModules(ver) {
  var result = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    var numAlign = Math.floor(ver / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (ver >= 7) result -= 36;
  }
  return result;
}
function qrMatrix(text) {
  var bytes = Array.prototype.slice.call(new TextEncoder().encode(text));
  var ver = 0, dataCw = 0;
  for (var v = 1; v <= 10; v++) {
    var totalCw = Math.floor(qrRawModules(v) / 8);
    var dcw = totalCw - QR_EC_PER_BLOCK[v - 1] * QR_BLOCKS[v - 1];
    var lenBits = v <= 9 ? 8 : 16;
    if (4 + lenBits + bytes.length * 8 <= dcw * 8) { ver = v; dataCw = dcw; break; }
  }
  if (!ver) return null;
  var bits = [];
  function push(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
  push(4, 4); push(bytes.length, ver <= 9 ? 8 : 16);
  bytes.forEach(function (b) { push(b, 8); });
  var cap = dataCw * 8;
  push(0, Math.min(4, cap - bits.length));
  while (bits.length % 8) bits.push(0);
  for (var pad = 0xec; bits.length < cap; pad ^= 0xec ^ 0x11) push(pad, 8);
  var data = [];
  for (var i = 0; i < bits.length; i += 8) {
    var byte = 0; for (var j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  // بلوک‌ها و درهم‌تنیدن
  var numBlocks = QR_BLOCKS[ver - 1], ecLen = QR_EC_PER_BLOCK[ver - 1];
  var shortLen = Math.floor(dataCw / numBlocks), longCount = dataCw % numBlocks;
  var div = rsDivisor(ecLen), blocks = [], k = 0;
  for (var b = 0; b < numBlocks; b++) {
    var len = shortLen + (b >= numBlocks - longCount ? 1 : 0);
    var block = data.slice(k, k + len); k += len;
    blocks.push({ data: block, ec: rsRemainder(block, div) });
  }
  var out = [];
  var maxLen = Math.max.apply(null, blocks.map(function (x) { return x.data.length; }));
  for (var i = 0; i < maxLen; i++) blocks.forEach(function (x) { if (i < x.data.length) out.push(x.data[i]); });
  for (var i = 0; i < ecLen; i++) blocks.forEach(function (x) { out.push(x.ec[i]); });

  var size = ver * 4 + 17;
  var mod = [], fn = [];
  for (var y = 0; y < size; y++) { mod.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
  function set(x, y, dark) { if (0 <= x && x < size && 0 <= y && y < size) { mod[y][x] = !!dark; fn[y][x] = true; } }
  for (var i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  function finder(cx, cy) {
    for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
      var d = Math.max(Math.abs(dx), Math.abs(dy));
      set(cx + dx, cy + dy, d !== 2 && d !== 4);
    }
  }
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  var aligns = QR_ALIGN[ver - 1];
  aligns.forEach(function (cy) { aligns.forEach(function (cx) {
    var corner = (cx === aligns[0] && cy === aligns[0]) ||
                 (cx === aligns[0] && cy === aligns[aligns.length - 1]) ||
                 (cx === aligns[aligns.length - 1] && cy === aligns[0]);
    if (corner) return;
    for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++)
      set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }); });
  // رزرو اطلاعات قالب و ماژول تیره
  for (var i = 0; i < 9; i++) { fn[8][i] = true; fn[i][8] = true; }
  for (var i = 0; i < 8; i++) { fn[8][size - 1 - i] = true; fn[size - 1 - i][8] = true; }
  set(8, size - 8, true);
  if (ver >= 7) {
    var rem = ver;
    for (var i = 0; i < 12; i++) rem = (rem << 1) ^ (((rem >>> 11) & 1) * 0x1f25);
    var vbits = (ver << 12) | rem;
    for (var i = 0; i < 18; i++) {
      var dark = ((vbits >>> i) & 1) !== 0;
      set(size - 11 + (i % 3), Math.floor(i / 3), dark);
      set(Math.floor(i / 3), size - 11 + (i % 3), dark);
    }
  }
  // چیدن داده با ماسک انتخابی؛ هر ماسک معتبر است، بهترین را با جریمه‌ی ساده برمی‌داریم
  var dataBits = [];
  out.forEach(function (byte) { for (var i = 7; i >= 0; i--) dataBits.push((byte >>> i) & 1); });
  for (var i = 0; i < QR_REMAINDER[ver - 1]; i++) dataBits.push(0);
  function maskBit(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return (x * y) % 2 + (x * y) % 3 === 0;
      case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
      default: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
    }
  }
  function drawData(mask) {
    var idx = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (!fn[y][x]) {
            var dark = idx < dataBits.length ? dataBits[idx++] === 1 : false;
            mod[y][x] = dark !== maskBit(mask, x, y);
          }
        }
      }
    }
  }
  function drawFormat(mask) {
    var data = mask;  // سطح M = 00
    var rem = data;
    for (var i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
    var bitsFmt = ((data << 10) | rem) ^ 0x5412;
    function bit(i) { return ((bitsFmt >>> i) & 1) !== 0; }
    for (var i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (var i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (var i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (var i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  }
  function penalty() {
    var score = 0, dark = 0;
    for (var y = 0; y < size; y++) {
      var run = 1;
      for (var x = 0; x < size; x++) {
        if (mod[y][x]) dark++;
        if (x > 0 && mod[y][x] === mod[y][x - 1]) { run++; if (run === 5) score += 3; else if (run > 5) score++; }
        else run = 1;
        if (x > 0 && y > 0 && mod[y][x] === mod[y][x - 1] && mod[y][x] === mod[y - 1][x] && mod[y][x] === mod[y - 1][x - 1]) score += 3;
      }
    }
    var total = size * size;
    score += Math.floor(Math.abs(dark * 20 - total * 10) / total) * 10;
    return score;
  }
  var bestMask = 0, bestScore = Infinity;
  for (var mask = 0; mask < 8; mask++) {
    drawData(mask); drawFormat(mask);
    var sc = penalty();
    if (sc < bestScore) { bestScore = sc; bestMask = mask; }
  }
  drawData(bestMask); drawFormat(bestMask);
  return mod;
}
function drawQr(text) {
  var canvas = $("qrCanvas"), ctx = canvas.getContext("2d");
  var matrix = qrMatrix(text);
  ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, canvas.width, canvas.height);
  if (!matrix) return;
  var n = matrix.length, quiet = 4, cell = canvas.width / (n + quiet * 2);
  ctx.fillStyle = "#000000";
  for (var y = 0; y < n; y++) for (var x = 0; x < n; x++)
    if (matrix[y][x]) ctx.fillRect((x + quiet) * cell, (y + quiet) * cell, Math.ceil(cell), Math.ceil(cell));
}
function copyText(text, doneMsg) {
  function done() { setStatus(doneMsg); setTimeout(function () { if (document.body.classList.contains("incall")) updateCount(); }, 4300); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallback(); });
  } else fallback();
  function fallback() {
    var ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (e) { prompt(t("roomLink"), text); }
    ta.remove();
  }
}
function openShare() {
  $("shareCode").textContent = room;
  $("nativeShareBtn").hidden = !navigator.share;
  drawQr(location.href);
  $("shareSheet").hidden = false;
}
function closeShare() { $("shareSheet").hidden = true; }
$("shareBackdrop").onclick = closeShare;
$("closeShareBtn").onclick = closeShare;
document.addEventListener("keydown", function (e) { if (e.key === "Escape") closeShare(); });
$("copyLinkBtn").onclick = function () { copyText(location.href, t("copied")); };
$("copyCodeBtn").onclick = function () { copyText(room, t("copied")); };
$("nativeShareBtn").onclick = async function () {
  try { await navigator.share({ title: t("appName"), url: location.href }); } catch (e) {}
};
$("shareBtn").onclick = openShare;
$("leaveBtn").onclick = function () { location.reload(); };
</script>
</body>
</html>`;
