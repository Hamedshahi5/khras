// خراس (Khras) — اتاق تماس صوتی/تصویری گروهی روی Cloudflare
// Worker صفحه و اجازه‌ی ورود را می‌دهد و با کلید محرمانه از طرف مرورگر با
// Cloudflare Realtime SFU حرف می‌زند؛ مرورگر کلید را هرگز نمی‌بیند.
// Durable Object هر اتاق: حضور، اسم‌ها، میزبان، قفل، چت و معرفی trackها.
// امنیت: session هر نفر فقط مال خودش است؛ اشتراک فقط روی trackهای اعلام‌شده‌ی
// همان اتاق؛ نام trackها را سرور می‌سازد و پیام «published» از مرورگر پذیرفته نمی‌شود.

const MAX_PEERS = 8;
const MAX_PEERS_PER_UID = 3;
// سقف کلی سوکت‌های واردنشده بالاست تا یک نفر با چند سوکت درِ اتاق را نبندد؛
// سقف واقعی per-uid/per-IP در خود اتاق اعمال می‌شود.
const MAX_UNJOINED = 16;
const MAX_UNJOINED_PER_UID = 3;
const MAX_UNJOINED_PER_IP = 6;
const JOIN_TIMEOUT_MS = 15000;
// بازبینی دوره‌ای سمت سرور: لغو دسترسی و انباشت مصرف بدون ping هم انجام می‌شود.
const PERIODIC_MS = 30000;
const AUTH_CACHE_MS = 10000;
const AUTH_TRANSIENT_GRACE_MS = 90000;
const USAGE_TRANSIENT_GRACE_MS = 90000;
const LOCK_QUEUE_CAP = 64;
const INTERNAL_QUEUE_CAP = 256;
const LOCK_OP_DEADLINE_MS = 10000;
const MAX_PUBLISH_PER_SLOT = 24;
const MAX_EPOCH_SEQ = 1000000;
const MAX_EPOCH_SEQ_JUMP = 1000;
const MAX_CHAT_HISTORY_BYTES = 48 * 1024;
const MAX_NONCES = 1000;
const MAX_PENDING_USERS = 500;
const MAX_RATE_RECORDS = 2048;
const MAX_CLOSING_TRACKS = 1024;
const CLOSING_TRACK_TTL_MS = 6 * 60 * 60 * 1000;
const CLAIM_CAP_MINUTES = 15;
const ROOM_RE = /^[A-Za-z0-9-]{10,32}$/; // فقط کدهای ساخته‌شده‌ی ۱۰+ حرفی
const SFU_BASE = "https://rtc.live.cloudflare.com/v1";
const TOKEN_TTL_MS = 6 * 60 * 60 * 1000; // توکن ورود: ۶ ساعت
const TURN_TTL_S = 3600; // اعتبار TURN: ۱ ساعت
// سقف مصرف داخلی وزن‌دار: هر واحد ≈ ۴۵ مگابایت خروجی؛
// ۱۲٬۰۰۰ واحد ≈ ۵۴۰ گیگابایت، با حاشیه‌ی امن پیش از ۱۰۰۰ گیگ رایگان.
const USAGE_CAP_UNITS = 12000;
const SESSION_COOKIE = "khras_session";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const LOGIN_NONCE_TTL_MS = 10 * 60 * 1000;
const EMPTY_ROOM_TTL_MS = 10 * 60 * 1000;
const REACTIONS = ["❤️", "👍", "👏", "😂", "🎉"];
const SLOTS = { audio: "audio", video: "video", screen: "video" };
const DEFAULT_SETTINGS = { locked: false, maxPeers: MAX_PEERS, chatOn: true, hasPassword: false };
// هر واحد وزن‌دار ≈ ۴۵ مگابایت خروجی؛ برآورد گیگ نشان مصرف از همین می‌آید.
const USAGE_MB_PER_UNIT = 45;
// رمز اختیاری اتاق (لایه‌ی دوم): PBKDF2-SHA256 با سقف تکرار مجاز Workers؛
// تلاش پیش از بررسی رمز رزرو/شمرده می‌شود تا حدس هم‌زمان از سقف رد نشود.
const PW_PBKDF2_ITER = 100000;
const PW_WINDOW_MS = 10 * 60 * 1000;
// منبع اصلی uid احرازشده است: سقف per-source سخت و سقف کلی اتاق شل است تا
// یک نفر با حدس‌های خودش بقیه‌ی مهمان‌ها را قفل نکند.
const PW_MAX_PER_SOURCE = 5;
const PW_MAX_PER_ROOM = 60;
const PW_MIN_LEN = 8;
const PW_MAX_LEN = 64;
// سقف بدنه‌ی JSON: SDP تا ۶۴KB است، پس API رسانه ۱۲۸KB جا دارد؛ بقیه کوچک‌تر.
const MAX_API_BODY_BYTES = 128 * 1024;
const MAX_SMALL_BODY_BYTES = 16 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 64 * 1024;

// هسته‌ی رمزنگاری دوره‌ای (epoch): همین متن عیناً داخل صفحه و داخل Worker
// رسانه هم می‌رود تا کد تست‌شده همان کد اجراشده باشد. String.raw لازم است تا
// بک‌اسلش‌های متن منبع در template literal صفحه خراب نشوند.
// مدل: هر مرورگر جفت‌کلید موقت ECDH P-256 دارد (خصوصی غیرقابل‌استخراج)؛
// توزیع‌کننده (میزبان توانمند، وگرنه قدیمی‌ترین عضو توانمند) با هر تغییر
// عضویت کلید دوره‌ی تصادفی تازه می‌سازد و برای هر عضو توانمند با راز مشترک
// ECDH+HKDF رمز می‌کند. سرور فقط ciphertext بسته‌ها را ردوبدل می‌کند.
const EPOCH_CRYPTO_SRC = String.raw`
function khrasEpochFactory() {
  var enc = new TextEncoder();
  var dec = new TextDecoder();
  function b64u(bytes) {
    var bin = "";
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin).split("+").join("-").split("/").join("_").split("=").join("");
  }
  function unb64u(str) {
    // سخت‌گیرانه و کانونیک: گونه‌ی غیرکانونیک همان بایت‌هاست ولی رشته‌اش
    // فرق می‌کند؛ پین/ممنوعیت/ضدبازپخش روی رشته‌اند، پس گونه‌ی دوم نباید
    // از در دیگری وارد شود (برگرفته از اصلاح امنیتی SPARKY-CR).
    if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) ||
        str.length % 4 === 1) throw new Error("b64u");
    var s = str.split("-").join("+").split("_").join("/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (b64u(out) !== str) throw new Error("b64u-noncanonical");
    return out;
  }
  function canonicalCoord(text) {
    if (typeof text !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(text))
      return false;
    try { return unb64u(text).length === 32; } catch (e) { return false; }
  }
  function validPub(pub) {
    return !!pub && canonicalCoord(pub.x) && canonicalCoord(pub.y);
  }
  function validEpochKey(bytes) {
    return !!bytes && bytes.length === 32;
  }
  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }
  async function hkdfKey(ikm, salt, info) {
    var base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode(salt), info: enc.encode(info) },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function generateIdentity() {
    var pair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    var jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return { privateKey: pair.privateKey, pub: { x: jwk.x, y: jwk.y } };
  }
  function importPub(pub) {
    if (!validPub(pub)) throw new Error("pub-noncanonical");
    return crypto.subtle.importKey("jwk",
      { kty: "EC", crv: "P-256", x: pub.x, y: pub.y, ext: true },
      { name: "ECDH", namedCurve: "P-256" }, false, []);
  }
  // ctx زمینه‌ی بسته است: کد اتاق + هش roster؛ بسته‌ی اتاق/عضویت دیگر
  // اینجا باز نمی‌شود و توزیع‌کننده‌ی بدخواه نمی‌تواند roster جدا بسازد.
  async function wrapAesKey(myPriv, peerPub, epoch, seq, fromId, toId, ctx) {
    var shared = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await importPub(peerPub) }, myPriv, 256);
    return hkdfKey(new Uint8Array(shared), "khras-wrap-v3",
      "wrap|" + fromId + "|" + toId + "|" + epoch + "|" + seq + "|" + (ctx || ""));
  }
  function wrapAad(epoch, seq, fromId, toId, ctx) {
    return enc.encode("khras-epoch-v3|" + fromId + "|" + toId + "|" + epoch +
      "|" + seq + "|" + (ctx || ""));
  }
  async function wrapEpoch(myPriv, peerPub, epoch, seq, fromId, toId, epochKeyBytes, ctx) {
    if (!validEpochKey(epochKeyBytes)) throw new Error("epoch-key-length");
    var key = await wrapAesKey(myPriv, peerPub, epoch, seq, fromId, toId, ctx);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv, additionalData: wrapAad(epoch, seq, fromId, toId, ctx) },
      key, epochKeyBytes);
    return { iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
  }
  async function unwrapEpoch(myPriv, senderPub, epoch, seq, fromId, toId, iv, ct, ctx) {
    try {
      var key = await wrapAesKey(myPriv, senderPub, epoch, seq, fromId, toId, ctx);
      var pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64u(iv),
          additionalData: wrapAad(epoch, seq, fromId, toId, ctx) },
        key, unb64u(ct));
      var out = new Uint8Array(pt);
      return out.length === 32 ? out : null;
    } catch (e) { return null; }
  }
  function chatKey(epochKeyBytes) {
    if (!validEpochKey(epochKeyBytes)) throw new Error("epoch-key-length");
    return hkdfKey(epochKeyBytes, "khras-epoch-v2", "khras-chat-v2");
  }
  async function chatEncrypt(epochKeyBytes, epoch, fromId, text, mid) {
    var key = await chatKey(epochKeyBytes);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv,
        additionalData: enc.encode("khras-chat-v3|" + epoch + "|" + fromId +
          "|" + (mid || "")) },
      key, enc.encode(text));
    return { epoch: epoch >>> 0, iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
  }
  async function chatDecrypt(epochKeyBytes, epoch, fromId, iv, ct, mid) {
    try {
      var key = await chatKey(epochKeyBytes);
      var pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64u(iv),
          additionalData: enc.encode("khras-chat-v3|" + epoch + "|" + fromId +
            "|" + (mid || "")) },
        key, unb64u(ct));
      return dec.decode(pt);
    } catch (e) { return null; }
  }
  async function dmAesKey(myPriv, peerPub, fromId, toId) {
    var shared = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await importPub(peerPub) }, myPriv, 256);
    return hkdfKey(new Uint8Array(shared), "khras-dm-v1",
      "dm|" + fromId + "|" + toId);
  }
  function dmAad(fromId, toId, mid) {
    return enc.encode("khras-dm-v2|" + fromId + "|" + toId + "|" + (mid || ""));
  }
  async function dmEncrypt(myPriv, peerPub, fromId, toId, text, mid) {
    var key = await dmAesKey(myPriv, peerPub, fromId, toId);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv, additionalData: dmAad(fromId, toId, mid) },
      key, enc.encode(text));
    return { iv: b64u(iv), ct: b64u(new Uint8Array(ct)) };
  }
  async function dmDecrypt(myPriv, peerPub, fromId, toId, iv, ct, mid) {
    try {
      var key = await dmAesKey(myPriv, peerPub, fromId, toId);
      var pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64u(iv), additionalData: dmAad(fromId, toId, mid) },
        key, unb64u(ct));
      return dec.decode(pt);
    } catch (e) { return null; }
  }
  function frameKey(epochKeyBytes, senderId, slot) {
    if (!validEpochKey(epochKeyBytes)) throw new Error("epoch-key-length");
    return hkdfKey(epochKeyBytes, "khras-epoch-v2",
      "khras-frame-v2|" + senderId + "|" + slot);
  }
  function frameHeader(epoch, counter, clearLen) {
    var h = new Uint8Array(12);
    h[0] = 0x4b; h[1] = 0x45; h[2] = 2; h[3] = clearLen & 0xff;
    var dv = new DataView(h.buffer);
    dv.setUint32(4, epoch >>> 0);
    dv.setUint32(8, counter >>> 0);
    return h;
  }
  function frameNonce(epoch, counter) {
    var n = new Uint8Array(12);
    var dv = new DataView(n.buffer);
    dv.setUint32(4, epoch >>> 0);
    dv.setUint32(8, counter >>> 0);
    return n;
  }
  async function frameEncrypt(key, epoch, counter, data, clearLen) {
    var clear = Math.min(clearLen, data.length);
    var head = frameHeader(epoch, counter, clear);
    var aad = concat(data.slice(0, clear), head);
    var ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: frameNonce(epoch, counter), additionalData: aad },
      key, data.slice(clear)));
    return concat(concat(data.slice(0, clear), ct), head);
  }
  function parseFrame(data) {
    if (!data || data.length < 29) return null;
    var head = data.slice(data.length - 12);
    if (head[0] !== 0x4b || head[1] !== 0x45 || head[2] !== 2) return null;
    var dv = new DataView(head.buffer, head.byteOffset, 12);
    return { epoch: dv.getUint32(4), counter: dv.getUint32(8), clear: head[3], head: head };
  }
  async function frameDecrypt(key, data) {
    var parsed = parseFrame(data);
    if (!parsed) return null;
    var clear = Math.min(parsed.clear, data.length - 28);
    if (clear < 0) return null;
    try {
      var aad = concat(data.slice(0, clear), parsed.head);
      var pt = new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: frameNonce(parsed.epoch, parsed.counter),
          additionalData: aad },
        key, data.slice(clear, data.length - 12)));
      return { epoch: parsed.epoch, counter: parsed.counter,
               data: concat(data.slice(0, clear), pt) };
    } catch (e) { return null; }
  }
  function pubStr(pub) { return validPub(pub) ? pub.x + "." + pub.y : "nopub"; }
  function capable(m) { return !!(m && validPub(m.pub) && !m.plain); }
  function distributorOrder(members) {
    var list = (members || []).filter(capable);
    list.sort(function (a, b) {
      // چت‌تنها توزیع‌کننده نمی‌شود مگر هیچ عضو تماس توانمندی نباشد؛
      // اولویت قطعی: تماس، میزبان توانمند، قدیمی‌ترین، شناسه.
      var chatDiff = (a.chatOnly ? 1 : 0) - (b.chatOnly ? 1 : 0);
      if (chatDiff) return chatDiff;
      var hostDiff = (b.host ? 1 : 0) - (a.host ? 1 : 0);
      if (hostDiff) return hostDiff;
      var joinDiff = (a.joinedAt || 0) - (b.joinedAt || 0);
      if (joinDiff) return joinDiff;
      return String(a.id) < String(b.id) ? -1 : 1;
    });
    return list.map(function (m) { return m.id; });
  }
  // skip=0 توزیع‌کننده‌ی اصلی؛ skip=1,2,... جایگزین‌ها بعد از مهلت چرخش.
  // سطح‌ها چرخه‌ای‌اند: بعد از آخرین عضو دوباره نوبت اصلی می‌شود تا یک
  // جایگزین خراب برای همیشه توزیع را قفل نکند.
  function pickDistributor(members, skip) {
    var order = distributorOrder(members);
    if (!order.length) return null;
    var level = Math.max(0, Math.floor(skip || 0));
    return order[level % order.length];
  }
  function rosterRows(members) {
    return (members || []).map(function (m) {
      return (m.uid || "") + "|" + pubStr(m.pub) + "|" + (m.plain ? 1 : 0);
    }).sort();
  }
  async function rosterHash(members) {
    var digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", enc.encode("khras-roster-v1\n" + rosterRows(members).join("\n"))));
    return b64u(digest.slice(0, 18));
  }
  async function epochKeyHash(epochKeyBytes) {
    if (!validEpochKey(epochKeyBytes)) return "nokey";
    var digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", epochKeyBytes));
    return b64u(digest.slice(0, 18));
  }
  function membershipSig(members) {
    var rows = (members || []).map(function (m) {
      return [m.id, m.uid || "", pubStr(m.pub), m.plain ? 1 : 0, m.host ? 1 : 0].join("|");
    }).sort();
    return rows.join(";") + "#dist=" + pickDistributor(members);
  }
  // کد تأیید ۲۰ رقمی گروه‌بندی‌شده (عدد صحیح digest پیمانه‌ی ۱۰^۲۰،
  // حدود ۶۶ بیت)، گره‌خورده به کد اتاق، roster (uid+pub+plain اعضا) و
  // هش کلید دوره‌ی جاری: توزیع‌کننده‌ی بدخواه که به زیرگروه‌ها کلید
  // متفاوت بدهد (split-view) کد متفاوت می‌سازد.
  async function verifyCode(members, roomCode, epochKeyBytes) {
    var digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", enc.encode("khras-verify-v5\n" + (roomCode || "") + "\n" +
        rosterRows(members).join("\n"))));
    // تبدیل عدد صحیح ۱۲ بایت اول digest به دهدهی بدون BigInt؛
    // ۲۰ رقم پایانی همان عدد پیمانه‌ی ۱۰^۲۰ است.
    var dec = [0];
    for (var i = 0; i < 12; i++) {
      var carry = digest[i];
      for (var j = 0; j < dec.length; j++) {
        var v = dec[j] * 256 + carry;
        dec[j] = v % 10;
        carry = Math.floor(v / 10);
      }
      while (carry) { dec.push(carry % 10); carry = Math.floor(carry / 10); }
    }
    var digits = dec.reverse().join("");
    while (digits.length < 20) digits = "0" + digits;
    digits = digits.slice(-20);
    return [0, 4, 8, 12, 16].map(function (o) {
      return digits.slice(o, o + 4);
    }).join(" ");
  }
  var MAX_EPOCH_SEQ = 1000000;
  var MAX_EPOCH_SEQ_JUMP = 1000;
  function createReplayGuard() {
    var seen = {};
    return {
      // check بدون مصرف؛ commit فقط بعد از رمزگشایی موفق تا بسته‌ی خراب
      // seq را نسوزاند و بسته‌ی سالم بعدی رد نشود. سقف و پرش seq همان
      // سقف سرور است تا seq نجومی گارد گیرنده را برای همیشه نسوزاند.
      check: function (fromId, seq) {
        if (!Number.isInteger(seq) || seq < 1 || seq > MAX_EPOCH_SEQ)
          return false;
        if (seen[fromId] === undefined) return true; // سابقه‌ی پیش از ورود من
        return seq > seen[fromId] &&
          seq <= seen[fromId] + MAX_EPOCH_SEQ_JUMP;
      },
      commit: function (fromId, seq) {
        if (this.check(fromId, seq)) seen[fromId] = seq;
      },
      accept: function (fromId, seq) {
        if (!this.check(fromId, seq)) return false;
        this.commit(fromId, seq);
        return true;
      },
      reset: function () { seen = {}; }
    };
  }
  // شناسه‌های دیده‌شده‌ی پیام (چت/DM): تکراری = بازپخش، رد می‌شود.
  function createSeenIds(limit) {
    var seen = new Set(), order = [];
    var cap = limit || 2000;
    return {
      accept: function (key) {
        if (!key || seen.has(key)) return false;
        seen.add(key); order.push(key);
        while (order.length > cap) seen.delete(order.shift());
        return true;
      },
      has: function (key) { return seen.has(key); },
      delete: function (key) { seen.delete(key); },
      reset: function () { seen.clear(); order = []; }
    };
  }
  // ضد بازپخش فریم رسانه: شمارنده‌ی هر فرستنده/slot/دوره یکنواخت جلو
  // می‌رود؛ پنجره‌ی لغزان ۱۲۸تایی جابه‌جایی شبکه را تحمل می‌کند ولی
  // فریم تکراری یا خیلی قدیمی رد می‌شود.
  function createCounterGuard() {
    var state = new Map(); // key -> { hi, bits:Set }
    return {
      // check بدون مصرف؛ commit بعد از رمزگشایی موفق تا فریم خراب با
      // شمارنده‌ی بالا پنجره را نسوزاند.
      check: function (key, counter) {
        if (!Number.isInteger(counter) || counter < 1) return false;
        var st = state.get(key);
        if (!st) return true;
        if (st.reserved && st.reserved.has(counter)) return false;
        if (counter > st.hi) return true;
        return counter > st.hi - 128 && !st.bits.has(counter);
      },
      // رزرو هم‌زمان پیش از هر await: دو بازکردن هم‌زمان یک فریم هر دو از
      // ضدبازپخش رد نمی‌شوند. رزرو ناموفق آزاد می‌شود و hi را نمی‌سوزاند
      // تا فریم دستکاری‌شده با شمارنده‌ی آینده پنجره را مسموم نکند.
      reserve: function (key, counter) {
        if (!this.check(key, counter)) return false;
        var st = state.get(key);
        if (!st) {
          st = { hi: 0, bits: new Set(), reserved: new Set() };
          state.set(key, st);
        }
        if (!st.reserved) st.reserved = new Set();
        st.reserved.add(counter);
        return true;
      },
      release: function (key, counter) {
        var st = state.get(key);
        if (st && st.reserved) st.reserved.delete(counter);
      },
      commit: function (key, counter) {
        var st = state.get(key);
        var wasReserved = !!(st && st.reserved && st.reserved.has(counter));
        if (!wasReserved && !this.check(key, counter)) return;
        if (!st) {
          state.set(key, { hi: counter, bits: new Set([counter]),
            reserved: new Set() });
          return;
        }
        if (st.reserved) st.reserved.delete(counter);
        if (counter > st.hi) st.hi = counter;
        st.bits.add(counter);
        st.bits.forEach(function (c) { if (c <= st.hi - 128) st.bits.delete(c); });
      },
      accept: function (key, counter) {
        if (!this.check(key, counter)) return false;
        this.commit(key, counter);
        return true;
      },
      reset: function () { state.clear(); },
      forgetEpoch: function (epoch) {
        var prefix = epoch + "|";
        state.forEach(function (v, k) { if (k.indexOf(prefix) === 0) state.delete(k); });
      }
    };
  }
  return {
    b64u: b64u, unb64u: unb64u, generateIdentity: generateIdentity,
    wrapEpoch: wrapEpoch, unwrapEpoch: unwrapEpoch,
    chatEncrypt: chatEncrypt, chatDecrypt: chatDecrypt,
    dmEncrypt: dmEncrypt, dmDecrypt: dmDecrypt,
    frameKey: frameKey, frameEncrypt: frameEncrypt,
    frameDecrypt: frameDecrypt, parseFrame: parseFrame,
    capable: capable, pickDistributor: pickDistributor,
    distributorOrder: distributorOrder, rosterHash: rosterHash,
    epochKeyHash: epochKeyHash,
    membershipSig: membershipSig, verifyCode: verifyCode,
    createReplayGuard: createReplayGuard, createSeenIds: createSeenIds,
    createCounterGuard: createCounterGuard,
    canonicalCoord: canonicalCoord, validPub: validPub,
    validEpochKey: validEpochKey,
    MAX_EPOCH_SEQ: MAX_EPOCH_SEQ, MAX_EPOCH_SEQ_JUMP: MAX_EPOCH_SEQ_JUMP
  };
}
var KhrasEpoch = khrasEpochFactory();
`;
export const __epochCryptoSrc = EPOCH_CRYPTO_SRC;

// کلید عمومی ECDH فقط به شکل JWK x/y معتبر پذیرفته می‌شود و به uid احرازشده‌ی
// همان سوکت گره می‌خورد؛ سرور نمی‌تواند uid جعلی کنار کلید بگذارد.
function canonicalB64u(text, expectedBytes) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text) ||
      text.length % 4 === 1) return false;
  try {
    const bytes = b64urlDecode(text);
    return (expectedBytes === undefined || bytes.length === expectedBytes) &&
      b64urlEncode(bytes) === text;
  } catch (e) { return false; }
}
function sanitizePub(raw) {
  if (!raw || typeof raw !== "object") return null;
  // فقط شکل کانونیک مختصات: گونه‌ی غیرکانونیک همان نقطه است ولی رشته‌اش
  // فرق می‌کند و ممنوعیت/هویت را دور می‌زند (اصلاح SPARKY-CR).
  const ok = (v) => canonicalB64u(v, 32);
  return ok(raw.x) && ok(raw.y) ? { x: raw.x, y: raw.y } : null;
}
// خوش‌فرمت بودن کافی نیست: نقطه باید واقعاً روی منحنی P-256 باشد، وگرنه
// عضو plain می‌شود و نه توانمند است نه توزیع‌کننده‌ی کلید دوره.
async function validatePub(raw) {
  const pub = sanitizePub(raw);
  if (!pub) return null;
  try {
    await crypto.subtle.importKey("jwk",
      { kty: "EC", crv: "P-256", x: pub.x, y: pub.y, ext: true },
      { name: "ECDH", namedCurve: "P-256" }, false, []);
    return pub;
  } catch (e) { return null; }
}

// تنظیمات اتاق فقط از میزبان پذیرفته می‌شود؛ مقادیر همیشه امن‌سازی می‌شوند.
function sanitizeSettings(raw, base) {
  const s = Object.assign({}, DEFAULT_SETTINGS, base || {});
  if (raw && typeof raw === "object") {
    if (typeof raw.locked === "boolean") s.locked = raw.locked;
    if (typeof raw.chatOn === "boolean") s.chatOn = raw.chatOn;
    if (typeof raw.hasPassword === "boolean") s.hasPassword = raw.hasPassword;
    const max = Math.floor(Number(raw.maxPeers));
    if (Number.isFinite(max)) s.maxPeers = Math.min(MAX_PEERS, Math.max(2, max));
  }
  return s;
}

// سوروگیت تنها (نیمه‌ی ایموجی) حذف می‌شود تا متن خراب به بقیه نرسد.
// (برگرفته از سخت‌سازی آپ‌استریم SPARKY-CR در d6e5866، سازگار با فورک.)
function stripLoneSurrogates(text) {
  return String(text).replace(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "");
}
// برش روی خوشه‌ی گرافمی: سقف روی واحدهای دیداری است و خوشه (حرف+اعراب،
// ایموجی ZWJ) هیچ‌وقت وسطش بریده نمی‌شود؛ سقف نویسه هم جلوی خوشه‌ی
// پراعرابِ بی‌نهایت را می‌گیرد.
function truncateGraphemes(text, maxUnits, maxCodePoints) {
  let segments;
  try {
    segments = [...new Intl.Segmenter(undefined, { granularity: "grapheme" })
      .segment(text)].map((x) => x.segment);
  } catch (e) { segments = [...text]; }
  let out = "", units = 0, codePoints = 0;
  for (const seg of segments) {
    const cps = [...seg];
    const weight = Math.max(1, cps.filter((c) =>
      !/[\p{M}\u200c\u200d\ufe0e\ufe0f\u{1F3FB}-\u{1F3FF}]/u.test(c)).length);
    if (units + weight > maxUnits || codePoints + cps.length > maxCodePoints) break;
    out += seg; units += weight; codePoints += cps.length;
  }
  return out;
}
// نام نمایشی: نویسه‌های کنترلی و جهت‌دهنده‌های نامرئی (bidi) حذف می‌شوند تا
// اسم نتواند رابط بقیه را جابه‌جا یا جعل کند. نام فقط‌نامرئی هم خالی است
// (صدا زننده Guest می‌گذارد). کلاینت هم همین پاک‌سازی را دارد.
function cleanName(raw, maxLen) {
  if (typeof raw !== "string") return "";
  const max = maxLen || 24;
  const cleaned = truncateGraphemes(stripLoneSurrogates(raw)
    .replace(/\s+/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u2800\ufeff\uffa0\u{E0000}-\u{E007F}]/gu, "")
    .trim(), max, max * 4)
    .trim().replace(/[\u200c\u200d]+$/g, "").trim();
  return cleaned.replace(/[\s\u200c\u200d\p{M}\p{Cf}]/gu, "") ? cleaned : "";
}
// متن چت ساده هم مثل نام از نویسه‌ی کنترلی/جهت‌دهنده‌ی نامرئی پاک می‌شود
// (خط تازه/تب می‌ماند) و روی خوشه‌ی گرافمی بریده می‌شود.
function cleanChatText(raw) {
  if (typeof raw !== "string") return "";
  return truncateGraphemes(stripLoneSurrogates(raw)
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{E0000}-\u{E007F}]/gu, ""),
    500, 2000).trim();
}
function isPlainObject(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}
// وضعیت ذخیره‌شده‌ی خراب/کهنه نباید اتاق را برای همیشه بشکند: تاریخچه‌ی
// چت فقط وقتی آرایه‌ی ورودی‌های سالم است خوانده می‌شود.
// (برگرفته از سخت‌سازی آپ‌استریم SPARKY-CR در d6e5866.)
function sanitizeChatHistory(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.filter((h) => isPlainObject(h) && typeof h.from === "string" &&
    (typeof h.text === "string" ||
     (typeof h.iv === "string" && typeof h.ct === "string"))).slice(-100);
}
// Origin اگر آمده باشد باید میزبان خود درخواست (دامنه‌ی workers.dev فعلی) یا
// میزبان APP_URL باشد؛ نبودنش یعنی مشتری غیرمرورگری و به‌تنهایی رد نمی‌شود.
// این جلوی CSWSH/CSRF مرورگری از سایت دیگر را می‌گیرد.
function originOk(request, url, env) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  let host;
  try {
    const o = new URL(origin);
    if (o.protocol !== "https:" && o.protocol !== "http:") return false;
    host = o.host;
  } catch (e) { return false; }
  if (host === url.host) return true;
  try {
    if (env && env.APP_URL && new URL(env.APP_URL).host === host) return true;
  } catch (e) { /* APP_URL نامعتبر: فقط میزبان درخواست */ }
  return false;
}
// بدنه‌ی JSON با سقف اندازه و اعتبارسنجی شکل؛ خروجی { ok, body } یا خطا با status.
async function readJsonBody(request, maxBytes) {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > maxBytes) return { ok: false, status: 413, error: "body-too-large" };
  let text;
  try {
    // بدنه‌ی chunked بدون Content-Length هم حین خواندن سقف دارد، نه بعد از
    // بافر شدن کاملش. (برگرفته از سخت‌سازی آپ‌استریم SPARKY-CR در d6e5866.)
    if (request.body && typeof request.body.getReader === "function") {
      const reader = request.body.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (e) {}
          return { ok: false, status: 413, error: "body-too-large" };
        }
        chunks.push(value);
      }
      const buf = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
      text = new TextDecoder().decode(buf);
    } else {
      text = await request.text();
      if (new TextEncoder().encode(text).length > maxBytes) {
        return { ok: false, status: 413, error: "body-too-large" };
      }
    }
  } catch (e) {
    return { ok: false, status: 400, error: "bad-json" };
  }
  let body;
  try { body = JSON.parse(text); } catch (e) {
    return { ok: false, status: 400, error: "bad-json" };
  }
  if (!isPlainObject(body)) return { ok: false, status: 400, error: "bad-json" };
  return { ok: true, body };
}
// سطل نرخ درون‌حافظه‌ای پیش از getSession/صف: سیل درخواست اصلاً به DO
// احراز هویت نمی‌رسد. این لایه جای سقف سراسری DO را نمی‌گیرد؛ فقط جلوی
// مصرف بیهوده‌ی auth در همین isolate را می‌گیرد و خودش سقف حافظه دارد.
const _preAuthBuckets = new Map();
function preAuthRate(key, limit, windowMs) {
  const now = Date.now();
  let rec = _preAuthBuckets.get(key);
  if (!rec || now >= rec.reset) rec = { count: 0, reset: now + windowMs };
  rec.count += 1;
  _preAuthBuckets.set(key, rec);
  if (_preAuthBuckets.size > 4096) {
    for (const [k, v] of _preAuthBuckets) {
      if (now >= v.reset) _preAuthBuckets.delete(k);
    }
    while (_preAuthBuckets.size > 4096) {
      _preAuthBuckets.delete(_preAuthBuckets.keys().next().value);
    }
  }
  return rec.count <= limit;
}
async function cookieBucketKey(request) {
  const raw = parseCookies(request)[SESSION_COOKIE] || "anon";
  const digest = await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode(raw));
  return bytesToHex(new Uint8Array(digest)).slice(0, 32);
}
function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(hex) {
  const clean = String(hex || "");
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}
// مقایسه‌ی زمان‌ثابت هش‌ها: همه‌ی بایت‌ها همیشه بررسی می‌شوند.
function timingSafeEqualHex(a, b) {
  const x = hexToBytes(a), y = hexToBytes(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0 && x.length > 0 && x.length === y.length;
}
// فراخوانی بیرونی با تایم‌اوت تمیز؛ خطا/تایم‌اوت null برمی‌گرداند، نه پرتاب.
async function fetchWithTimeout(url, opts, timeoutMs) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    return await fetch(url, Object.assign({}, opts || {},
      ctrl ? { signal: ctrl.signal } : {}));
  } catch (e) {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const SEC_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "font-src 'self'; img-src 'self' data: blob: https://t.me https://*.telesco.pe; media-src 'self' blob: mediastream:; " +
    "connect-src 'self' wss: https://rtc.live.cloudflare.com; worker-src 'self' blob:; " +
    "manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

function withSec(headers) {
  return Object.assign({}, SEC_HEADERS, headers || {});
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: withSec({ "Content-Type": "application/json", "Cache-Control": "no-store" }),
  });
}

async function ipHash(request) {
  const ip =
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("khras:" + ip));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

function b64urlEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) ||
      str.length % 4 === 1) throw new Error("b64u");
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(b64);
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (b64urlEncode(out) !== str) throw new Error("b64u-noncanonical");
  return out;
}
function timingSafeEqual(a, b) {
  const x = new TextEncoder().encode(String(a || ""));
  const y = new TextEncoder().encode(String(b || ""));
  let diff = x.length ^ y.length;
  const len = Math.max(x.length, y.length);
  for (let i = 0; i < len; i++) diff |= (x[i % (x.length || 1)] || 0) ^ (y[i % (y.length || 1)] || 0);
  return diff === 0 && x.length === y.length && x.length > 0;
}
async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return b64urlEncode(new Uint8Array(sig));
}
async function makeSessionCookie(env, user) {
  const payload = b64urlEncode(new TextEncoder().encode(JSON.stringify({
    uid: String(user.id), name: user.name || "", exp: Date.now() + SESSION_TTL_MS,
    ver: user.ver || 1,
  })));
  const sig = await hmacSign(env.AUTH_SECRET, payload);
  return SESSION_COOKIE + "=" + payload + "." + sig +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + Math.floor(SESSION_TTL_MS / 1000);
}
function parseCookies(request) {
  const out = {};
  for (const part of (request.headers.get("Cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function authStub(env) {
  return env.ROOMS.get(env.ROOMS.idFromName("__auth__"));
}
// فراخوان داخلی DO تایم‌اوت و deadline دارد: عملیات جهش‌دهنده‌ای که در صف
// مانده و مهلتش گذشته، هنگام رسیدن به سر صف اجرا نمی‌شود؛ تایم‌اوت فقط
// منتظر را آزاد نمی‌کند، خود جهش منقضی هم رد می‌شود.
function doTimeoutMs(env) {
  return Math.min(Math.max(Number(env && env.DO_TIMEOUT_MS) || 5000, 10), 30000);
}
async function doFetch(env, stub, url, init) {
  const timeoutMs = doTimeoutMs(env);
  let timer = null;
  try {
    return await Promise.race([
      stub.fetch(url, init),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("do-timeout")), timeoutMs);
      }),
    ]);
  } finally { if (timer) clearTimeout(timer); }
}
async function authCall(env, path, body) {
  let res;
  try {
    res = await doFetch(env, authStub(env), "https://internal" + path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.assign({}, body || {},
        { _deadline: Date.now() + doTimeoutMs(env) })),
    });
  } catch (e) { return { ok: false, status: 503, data: {}, transient: true }; }
  let data = null;
  try { data = await res.json(); } catch (e) {}
  const ok = res.ok && data && data.ok !== false;
  return { ok, status: res.status, data: data || {},
    transient: !ok && (res.status >= 500 || res.status === 429) };
}
// خروجی مفصل: خطای گذرای auth (۵۰۳/تایم‌اوت) از لغو قطعی جداست تا قطعی
// کوتاه، کاربر سالم را «unauthorized» نکند.
async function getSessionDetailed(request, env) {
  if (!env.AUTH_SECRET) return { session: null, transient: false };
  const raw = parseCookies(request)[SESSION_COOKIE] || "";
  const dot = raw.lastIndexOf(".");
  if (dot <= 0) return { session: null, transient: false };
  const payload = raw.slice(0, dot), sig = raw.slice(dot + 1);
  const expected = await hmacSign(env.AUTH_SECRET, payload);
  if (!timingSafeEqual(sig, expected)) return { session: null, transient: false };
  let data;
  try { data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload))); }
  catch (e) { return { session: null, transient: false }; }
  if (!data.uid || !data.exp || data.exp <= Date.now()) {
    return { session: null, transient: false };
  }
  const r = await authCall(env, "/auth/user-get", { uid: String(data.uid) });
  if (!r.ok) return { session: null, transient: !!r.transient };
  const user = r.data && r.data.user;
  if (!user || user.status !== "approved" || (user.ver || 1) !== (data.ver || 1)) {
    return { session: null, transient: false };
  }
  return { transient: false, session: { uid: String(user.id),
    name: user.name || data.name || "", username: user.username || "",
    ver: user.ver || 1 } };
}
async function getSession(request, env) {
  return (await getSessionDetailed(request, env)).session;
}
// Tokenless mode: if BOT_TOKEN is not set in the Worker, Telegram actions
// are queued and only ONE is returned as the webhook response body, which
// Telegram executes as a Bot API call. This avoids storing the bot token in
// the Worker at all. هر اکشن اولویت صریح دارد (عدد کمتر = مهم‌تر) و مهم‌ترین
// اکشن صف تحویل می‌شود، نه لزوماً اولین اکشن ساخته‌شده.
async function tgApi(env, method, body, queue, priority) {
  if (!env.BOT_TOKEN || env.BOT_TOKEN === "SET_IN_DASHBOARD") {
    if (queue) queue.push({ priority: priority === undefined ? 5 : priority,
      action: Object.assign({ method }, body || {}) });
    return null;
  }
  const timeoutMs = Math.min(Math.max(Number(env.TG_TIMEOUT_MS) || 5000, 10), 30000);
  const res = await fetchWithTimeout(
    "https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    }, timeoutMs);
  if (!res) return null;
  return res.json().catch(() => null);
}
function tgName(from) {
  return cleanName(
    [from && from.first_name, from && from.last_name].filter(Boolean).join(" "), 64);
}

export class CallRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.joining = new Set(); // رزرو هم‌زمان جای ورود؛ جلوی نفر نهم را می‌گیرد
    this.joiningUids = new Map(); // uid -> تعداد ورود در حال انجام
    this.ownerClaimUid = null;
    this.pendingUsageUnits = 0; // مصرف ثبت‌نشده؛ پایدار و در چک سقف حساب می‌شود
    this._pendingLoaded = null;
    this._pendingFlushChunk = null;
    this._lock = Promise.resolve(); // صف سریال‌سازی عملیات حساس اتاق
    this._lockPending = 0;
    this._lockDepth = 0;
    this._deferredQueue = []; // flush مصرف و بستن SFU بیرون قفل اجرا می‌شوند
    this._deferredPromises = new Set();
    this._chatLock = Promise.resolve(); // سریال‌سازی append تاریخچه‌ی چت
    this._usageFlushing = null;
    this._preQueue = new Map(); // rate limit پیش از ورود به صف قفل
    this._nextPeriodicAt = 0;
    this._lastEpochRequestAt = 0;
    this._membershipSig = null;
    this._membershipVersion = 0;
    this._lastRotationAt = 0;
    this._lastRotationVersion = -1;
    this._lastEpochRequestVersion = -1;
    this._epochRequestTimes = [];
    this._epochPendingSince = 0;
    this._lastEpochRequestFrom = null;
    this._closingCache = null;
    this._closingInFlight = null;
    this._chatSeen = new Map(); // dedup چت/DM: from|mid -> زمان
  }

  // عملیات حساس (ورود، کنترل میزبان، رمز، خروج، api-auth) یکی‌یکی اجرا
  // می‌شوند تا چک و ثبتشان وسط await با هم قاطی نشود. چت/ping بیرون صف‌اند،
  // ولی فقط با patch محدود روی تازه‌ترین attachment می‌نویسند.
  // صف سقف و deadline دارد: جهش منقضی هنگام رسیدن به سر صف اجرا نمی‌شود.
  withLock(fn, opts) {
    const cap = (opts && opts.cap) || LOCK_QUEUE_CAP;
    if (!(opts && opts.bypassCap) && this._lockPending >= cap) {
      const err = new Error("queue-full");
      err.code = "queue-full";
      return Promise.reject(err);
    }
    const deadline = opts && opts.deadline;
    this._lockPending += 1;
    const run = this._lock.then(async () => {
      if (deadline && Date.now() > deadline) {
        const err = new Error("deadline-exceeded");
        err.code = "deadline-exceeded";
        throw err;
      }
      this._lockDepth += 1;
      try { return await fn(); }
      finally {
        this._lockDepth -= 1;
        if (this._lockDepth === 0) this._drainDeferred();
      }
    });
    this._lock = run.then(
      () => { this._lockPending -= 1; },
      () => { this._lockPending -= 1; });
    return run;
  }
  _startDeferred(fn) {
    const p = Promise.resolve().then(fn).catch((e) => {
      console.error("deferred task failed:", String(e));
    });
    this._deferredPromises.add(p);
    p.then(() => this._deferredPromises.delete(p));
    return p;
  }
  _drainDeferred() {
    const queued = this._deferredQueue.splice(0);
    for (const fn of queued) this._startDeferred(fn);
  }
  // کار شبکه‌ای (flush مصرف، بستن track) داخل قفل اتاق نمی‌ماند؛ ولی
  // بلافاصله بعد از آزادشدن قفل شروع می‌شود و گم نمی‌شود.
  defer(fn) {
    if (this._lockDepth > 0) { this._deferredQueue.push(fn); return null; }
    return this._startDeferred(fn);
  }
  async flushDeferred() {
    while (this._deferredQueue.length || this._deferredPromises.size) {
      if (this._lockDepth === 0) this._drainDeferred();
      await Promise.allSettled([...this._deferredPromises]);
    }
  }
  // سطل نرخ درون‌حافظه‌ای پیش از صف/auth: سیل پیام اصلاً وارد صف نمی‌شود.
  preQueueRate(key, limit, windowMs) {
    const now = Date.now();
    let times = (this._preQueue.get(key) || []).filter((t) => now - t < windowMs);
    if (times.length >= limit) { this._preQueue.set(key, times); return false; }
    times.push(now);
    this._preQueue.set(key, times);
    if (this._preQueue.size > 512) {
      for (const [k, v] of this._preQueue) {
        if (!v.length || now - v[v.length - 1] >= windowMs) this._preQueue.delete(k);
      }
      while (this._preQueue.size > 512) {
        this._preQueue.delete(this._preQueue.keys().next().value);
      }
    }
    return true;
  }
  forgetSocketRates(id) {
    for (const k of [...this._preQueue.keys()]) {
      if (k.startsWith("sock:" + id + ":")) this._preQueue.delete(k);
    }
  }
  isAdminUid(uid) {
    const adminId = String((this.env && this.env.ADMIN_TELEGRAM_ID) || "");
    return !!adminId && String(uid || "") === adminId;
  }
  // تصمیم صریح کنترل: مالک ثابت یا مدیرِ حاضر و غیر چت‌تنها مرجع کنترل‌اند،
  // حتی اگر پرچم host روی تب دیگری باشد؛ مهمان و چت‌تنها هرگز کنترل ندارند.
  // پرچم host برای نمایش/توزیع کلید است، نه تنها منبع اختیار مالک/مدیر.
  hostEligible(att) {
    return !!att && !att.gone && !att.chatOnly &&
      (!!att.isOwner || this.isAdminUid(att.uid));
  }
  canControl(att) {
    return !!att && !att.gone && this.hostEligible(att) &&
      (!!att.host || !!att.isOwner || this.isAdminUid(att.uid));
  }
  // نوشتن attachment فقط patch محدود روی تازه‌ترین نسخه است؛ نسخه‌ی کهنه‌ی
  // چت/DM/state نمی‌تواند host/session/track/gone تازه را زنده کند.
  patchAttachment(ws, patch, opts) {
    const fresh = ws.deserializeAttachment();
    if (!fresh || (fresh.gone && !(opts && opts.allowGone))) return null;
    const delta = typeof patch === "function" ? patch(fresh) : patch;
    if (!delta) return null;
    const mine = Object.assign({}, fresh, delta,
      { attVer: (fresh.attVer || 0) + 1 });
    // فشرده‌سازی attachment: آرایه‌های نرخ همه پنجره‌ی ۶۰ ثانیه‌ای دارند؛
    // ورودی کهنه فقط جا می‌گیرد و به سقف اندازه‌ی attachment نزدیک می‌کند.
    const pruneNow = Date.now();
    for (const f of ["chatTimes", "reactTimes", "stateTimes", "handTimes",
      "epochTimes", "hostTimes", "pingTimes", "requestTimes",
      "rotationTimes", "ackTimes", "iceTimes", "sessionTimes"]) {
      if (Array.isArray(mine[f])) {
        mine[f] = mine[f].filter((t) => pruneNow - t < 600000).slice(-160);
      }
    }
    if (Array.isArray(mine.sessionIds) && mine.sessionIds.length > 16) {
      mine.sessionIds = mine.sessionIds.slice(-16);
    }
    try { ws.serializeAttachment(mine); } catch (e) { return null; }
    return mine;
  }
  freshPeer(ws) {
    const att = ws.deserializeAttachment();
    return att && att.name !== null && !att.gone ? att : null;
  }
  // علامت gone اتمیک (بدون await): فقط برنده‌ی این علامت peer-left می‌فرستد،
  // پس close+evict هم‌زمان پیام تکراری نمی‌سازد.
  markGone(ws) {
    const fresh = ws.deserializeAttachment();
    if (!fresh || fresh.name === null || fresh.gone) return null;
    const mine = Object.assign({}, fresh,
      { gone: true, host: false, attVer: (fresh.attVer || 0) + 1 });
    try { ws.serializeAttachment(mine); } catch (e) { return null; }
    return mine;
  }
  membershipSigServer() {
    return this.peers().map((p) => [
      p.att.id, p.att.uid || "",
      p.att.pub ? p.att.pub.x + "." + p.att.pub.y : "nopub",
      p.att.plain ? 1 : 0, p.att.host ? 1 : 0,
    ].join("|")).sort().join(";");
  }
  noteMembership() {
    const sig = this.membershipSigServer();
    if (sig !== this._membershipSig) {
      this._membershipSig = sig;
      this._membershipVersion += 1;
      // مهلت چرخش از اولین تغییرِ بی‌چرخش حساب می‌شود؛ churn بعدی آن را
      // عقب نمی‌اندازد تا گیت جایگزین با مهلت کلاینت هم‌تراز بماند.
      if (!this._epochPendingSince ||
          this._lastRotationAt > this._epochPendingSince) {
        this._epochPendingSince = Date.now();
      }
    }
    return this._membershipVersion;
  }
  // توزیع‌کننده‌ی کلید دوره همان منطق کلاینت: عضو تماس توانمند پیش از
  // چت‌تنها، بعد میزبان توانمند و قدیمی‌ترین عضو (pub اعتبارسنجی شده).
  distributorOrderServer() {
    const list = this.peers().filter((p) => p.att.pub && !p.att.plain);
    list.sort((a, b) => {
      const chatDiff = (a.att.chatOnly ? 1 : 0) - (b.att.chatOnly ? 1 : 0);
      if (chatDiff) return chatDiff;
      const hostDiff = (b.att.host ? 1 : 0) - (a.att.host ? 1 : 0);
      if (hostDiff) return hostDiff;
      const joinDiff = (a.att.joinedAt || 0) - (b.att.joinedAt || 0);
      if (joinDiff) return joinDiff;
      return String(a.att.id) < String(b.att.id) ? -1 : 1;
    });
    return list.map((p) => p.att.id);
  }
  distributorId() {
    return this.distributorOrderServer()[0] || null;
  }
  async scheduleNextAlarm() {
    const now = Date.now();
    const candidates = [];
    let hasPeers = false;
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (!att || att.gone) continue;
      if (att.name === null && att.deadline) candidates.push(att.deadline + 500);
      if (att.name !== null) hasPeers = true;
    }
    if (hasPeers) {
      if (!this._nextPeriodicAt || this._nextPeriodicAt <= now) {
        this._nextPeriodicAt = now + PERIODIC_MS;
      }
      candidates.push(this._nextPeriodicAt);
    } else {
      this._nextPeriodicAt = 0;
      let emptySince = await this.ctx.storage.get("emptySince").catch(() => null);
      if (!emptySince) {
        // اتاق ذخیره‌شده‌ی بی‌عضو بدون emptySince هم باید alarm انقضا بگیرد؛
        // نمونه‌های داخلی auth/usage/rate کلید اتاق ندارند و دست نمی‌خورند.
        const roomKeys = await Promise.all([
          this.ctx.storage.get("ownerUid").catch(() => null),
          this.ctx.storage.get("settings").catch(() => null),
          this.ctx.storage.get("chat").catch(() => null),
          this.ctx.storage.get("bans").catch(() => null),
        ]);
        if (roomKeys.some((v) => v !== null && v !== undefined)) {
          emptySince = now;
          await this.ctx.storage.put("emptySince", emptySince).catch(() => {});
        }
      }
      if (emptySince) candidates.push(emptySince + EMPTY_ROOM_TTL_MS);
    }
    const closingRetry = await this.ctx.storage.get("sfuClosingNextRetry")
      .catch(() => null);
    if (closingRetry) candidates.push(closingRetry);
    const cleanupAt = await this.ctx.storage.get("nextInternalCleanup")
      .catch(() => null);
    if (cleanupAt) candidates.push(cleanupAt);
    if (candidates.length) {
      await this.ctx.storage.setAlarm(Math.max(now + 250, Math.min(...candidates)))
        .catch(() => {});
    }
  }
  // بازبینی لغو دسترسی: لغو قطعی (کاربر نیست/تأییدنشده) اخراج می‌کند؛ خطای
  // گذرای auth فقط مهلت کوتاه می‌گیرد تا قطعی سرویس اخراج جمعی نسازد.
  // force برای پیام‌های معنادار؛ بقیه cache کوتاه دارند.
  async ensureAuthorized(ws, att, force) {
    const now = Date.now();
    const fresh0 = this.freshPeer(ws);
    if (!fresh0) return null;
    if (!force && fresh0.lastAuthCheck && now - fresh0.lastAuthCheck < AUTH_CACHE_MS) {
      return fresh0;
    }
    const r = await authCall(this.env, "/auth/user-get",
      { uid: String(fresh0.uid || "") });
    if (!r.ok && r.transient) {
      const failSince = fresh0.authFailSince || now;
      const patched = this.patchAttachment(ws, { authFailSince: failSince });
      const lastOk = fresh0.lastAuthOkAt || fresh0.joinedAt || 0;
      if (patched && now - failSince <= AUTH_TRANSIENT_GRACE_MS &&
          now - lastOk <= AUTH_TRANSIENT_GRACE_MS + AUTH_CACHE_MS) {
        return Object.assign({}, patched, { _authTransient: true });
      }
      await this.evictPeer(ws, fresh0, "unauthorized", 4401);
      return null;
    }
    const user = r.data && r.data.user;
    if (!r.ok || !user || user.status !== "approved") {
      await this.evictPeer(ws, fresh0, "unauthorized", 4401);
      return null;
    }
    return this.patchAttachment(ws,
      { lastAuthCheck: now, lastAuthOkAt: now, authFailSince: 0 });
  }
  // بیرون‌کردن یک سوکت: مصرف تسویه، session/trackهای SFU برای بستن ثبت،
  // سوکت بسته و خروج فقط یک بار اعلام می‌شود. بستن SFU بیرون قفل است ولی
  // ثبت پایدار آن پیش از بستن سوکت انجام می‌شود تا گم نشود.
  async evictPeer(ws, att, type, code) {
    const fresh = this.freshPeer(ws);
    if (!fresh) return false;
    const units = this.claimUsage(ws, Date.now());
    const gone = this.markGone(ws);
    if (!gone) return false;
    await this.queueClosingForPeer(gone);
    if (units > 0) await this.accrueUnits(units);
    if (type) this.send(ws, { type });
    try { ws.close(code || 4001, type || "evicted"); } catch (e) {}
    this.forgetSocketRates(gone.id);
    await this.afterPeerGone(gone);
    this.scheduleSfuClose();
    return true;
  }
  async afterPeerGone(att) {
    const remaining = this.peers().filter((p) => p.att.id !== att.id);
    this.broadcast({ type: "peer-left", id: att.id }, att.id);
    this.noteMembership();
    if (remaining.length === 0) {
      await this.ctx.storage.delete("chat").catch(() => {});
      await this.ctx.storage.put("emptySince", Date.now()).catch(() => {});
      await this.ctx.storage.delete("hostId").catch(() => {});
    } else if ((await this.ctx.storage.get("hostId").catch(() => null)) === att.id) {
      remaining.sort((a, b) => (a.att.joinedAt || 0) - (b.att.joinedAt || 0));
      const next = remaining.find((p) => p.att.isOwner && this.hostEligible(p.att)) ||
        remaining.find((p) => this.hostEligible(p.att)) || null;
      if (next) {
        const patched = this.patchAttachment(next.ws, (fresh) =>
          this.hostEligible(fresh) ? { host: true } : null);
        if (patched) {
          await this.ctx.storage.put("hostId", next.att.id).catch(() => {});
          this.broadcast({ type: "host-changed", hostId: next.att.id, name: patched.name });
          this.noteMembership();
        }
      } else {
        // مهمان/چت‌تنها جانشین نمی‌شود؛ اتاق تا برگشت مالک/مدیر بی‌میزبان است.
        await this.ctx.storage.delete("hostId").catch(() => {});
        this.broadcast({ type: "host-changed", hostId: null, name: "" });
      }
    }
    await this.scheduleNextAlarm();
  }
  // نشان مصرف فقط برای مالک اتاق یا مدیر ساخته می‌شود؛ بقیه اصلاً نمی‌گیرند.
  usageInfo(units) {
    if (typeof units !== "number" || !Number.isFinite(units)) return null;
    const u = Math.max(0, units);
    return {
      units: Math.round(u * 10) / 10,
      capUnits: USAGE_CAP_UNITS,
      estGb: Math.round(u * USAGE_MB_PER_UNIT / 100) / 10,
      capGb: Math.round(USAGE_CAP_UNITS * USAGE_MB_PER_UNIT / 1000),
      percent: Math.min(100, Math.round((u / USAGE_CAP_UNITS) * 1000) / 10),
    };
  }

  // --- رمز اختیاری اتاق ---
  async pwAttemptsLoad(now) {
    const rec = await this.ctx.storage.get("pwAttempts");
    const fresh = (arr) => (Array.isArray(arr) ? arr : [])
      .filter((t) => typeof t === "number" && now - t < PW_WINDOW_MS);
    const bySource = {};
    if (rec && isPlainObject(rec.bySource)) {
      for (const k of Object.keys(rec.bySource).slice(-64)) {
        const v = fresh(rec.bySource[k]);
        if (v.length) bySource[k] = v;
      }
    }
    return { room: fresh(rec && rec.room), bySource };
  }
  // رزرو تلاش پیش از PBKDF2: اول شمرده و ذخیره می‌شود، بعد رمز بررسی؛
  // تلاش مسدود شمرده نمی‌شود تا پنجره واقعاً تمام شود.
  async pwReserve(src) {
    const now = Date.now();
    const rec = await this.pwAttemptsLoad(now);
    const mine = (src && rec.bySource[src]) || [];
    if (mine.length >= PW_MAX_PER_SOURCE || rec.room.length >= PW_MAX_PER_ROOM) {
      const oldest = Math.min(
        mine.length >= PW_MAX_PER_SOURCE ? mine[0] : Infinity,
        rec.room.length >= PW_MAX_PER_ROOM ? rec.room[0] : Infinity);
      return { blocked: true, retryAfterMs: Math.max(0, oldest + PW_WINDOW_MS - now), ts: 0 };
    }
    rec.room.push(now);
    if (src) {
      rec.bySource[src] = mine.concat(now).slice(-50);
      const keys = Object.keys(rec.bySource);
      for (const k of keys.slice(0, Math.max(0, keys.length - 64))) delete rec.bySource[k];
    }
    await this.ctx.storage.put("pwAttempts", rec);
    return { blocked: false, retryAfterMs: 0, ts: now };
  }
  // ورود موفق: رزرو همان تلاش پس داده و سابقه‌ی همان منبع پاک می‌شود.
  async pwRefund(src, ts) {
    const rec = await this.pwAttemptsLoad(Date.now());
    const idx = rec.room.indexOf(ts);
    if (idx >= 0) rec.room.splice(idx, 1);
    if (src) delete rec.bySource[src];
    await this.ctx.storage.put("pwAttempts", rec);
  }
  async pbkdf2Hash(password, saltHex, iterations) {
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations },
      key, 256);
    return bytesToHex(new Uint8Array(bits));
  }
  // تعیین/تغییر/حذف رمز؛ فقط هش نمک‌دار ذخیره می‌شود، رمز خام نه ذخیره نه لاگ.
  async setRoomPassword(password) {
    const pw = typeof password === "string" ? password : "";
    if (pw && pw.length < PW_MIN_LEN) {
      return { ok: false, hasPassword: null, error: "password-too-short" };
    }
    if (pw.length > PW_MAX_LEN) {
      // رمز بلند بریده نمی‌شود؛ صریح رد می‌شود تا رمز ذخیره‌شده همان رمز کاربر باشد.
      return { ok: false, hasPassword: null, error: "password-too-long" };
    }
    await this.ctx.storage.delete("pwAttempts");
    if (!pw) {
      await this.ctx.storage.delete("pwHash");
      return { ok: true, hasPassword: false, error: null };
    }
    const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    const hash = await this.pbkdf2Hash(pw, salt, PW_PBKDF2_ITER);
    await this.ctx.storage.put("pwHash",
      { v: 2, algo: "PBKDF2-SHA256", iter: PW_PBKDF2_ITER, salt, hash });
    return { ok: true, hasPassword: true, error: null };
  }
  // expectPassword یعنی تنظیمات می‌گوید رمز هست؛ هش گم‌شده یعنی بسته رد شو.
  async checkRoomPassword(password, expectPassword) {
    const rec = await this.ctx.storage.get("pwHash");
    if (!rec) return !expectPassword;
    if (!password || typeof password !== "string" || password.length > PW_MAX_LEN) {
      return false; // بلندتر از سقف هرگز با بریدن به رمز درست تبدیل نمی‌شود
    }
    if (rec.v !== 2 || rec.algo !== "PBKDF2-SHA256" ||
        !/^[0-9a-f]{32}$/.test(String(rec.salt || "")) ||
        !/^[0-9a-f]{64}$/.test(String(rec.hash || ""))) return false;
    const iter = Math.min(Math.max(Math.floor(Number(rec.iter)) || PW_PBKDF2_ITER, 1),
      PW_PBKDF2_ITER);
    const hash = await this.pbkdf2Hash(password, rec.salt, iter);
    return timingSafeEqualHex(hash, rec.hash);
  }

  peers() {
    const list = [];
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.id && att.name !== null && !att.gone) list.push({ ws, att });
    }
    return list;
  }

  send(ws, obj) {
    try { ws.send(JSON.stringify(obj)); } catch (e) { /* سوکت بسته شده */ }
  }
  // trackهای منتشرشده‌ی فعال session جاری؛ pending اعلام عمومی نمی‌شود.
  publishedTracks(att) {
    const list = Array.isArray(att.published) ? att.published : [];
    const active = list.filter((t) => t.state === "active" &&
      t.sessionId === att.sessionId);
    if (active.length || list.length) {
      return active.map((t) => ({ trackName: t.trackName, kind: t.kind,
        slot: t.slot, mid: t.mid || null, sessionId: t.sessionId }));
    }
    return (att.tracks || []).map((t) => ({ trackName: t.trackName,
      kind: t.kind, slot: t.slot, mid: t.mid || null,
      sessionId: att.sessionId || null }));
  }
  allPublished(att) {
    if (Array.isArray(att.published) && att.published.length) return att.published;
    return (att.tracks || []).map((t) => ({ trackName: t.trackName,
      kind: t.kind, slot: t.slot, mid: t.mid || null,
      sessionId: att.sessionId || null, state: "active" }));
  }
  subscriptionsOf(att) {
    return Array.isArray(att.subscriptions) ? att.subscriptions : [];
  }
  publicPeer(att) {
    return {
      id: att.id,
      name: att.name,
      sessionId: att.sessionId || null,
      tracks: this.publishedTracks(att),
      host: !!att.host,
      chatOnly: !!att.chatOnly,
      uid: att.uid || null,
      pub: att.pub || null,
      plain: !!att.plain,
      joinedAt: att.joinedAt || 0,
      handUp: !!att.handUp,
      state: att.state || {},
    };
  }

  broadcast(obj, exceptId) {
    for (const p of this.peers()) {
      if (p.att.id !== exceptId) this.send(p.ws, obj);
    }
  }

  async getSettings() {
    const stored = await this.ctx.storage.get("settings");
    if (stored) return sanitizeSettings(stored);
    // سازگاری با اتاق‌های پیش از تنظیمات: کلید قدیمی «locked»
    const locked = !!(await this.ctx.storage.get("locked"));
    return sanitizeSettings({ locked });
  }

  async saveSettings(settings) {
    const clean = sanitizeSettings(settings);
    await this.ctx.storage.put("settings", clean);
    await this.ctx.storage.put("locked", clean.locked);
    return clean;
  }

  usageStub() {
    return this.env.ROOMS.get(this.env.ROOMS.idFromName("__usage__"));
  }
  trackWeight(slot, kind) {
    if (slot === "audio" || kind === "audio") return 0.02;
    if (slot === "video" || slot === "screen" || kind === "video") return 0.25;
    return 0;
  }
  // مدل مصرف per-track اشتراک است: هر اشتراک ثبت‌شده‌ی سرور (pending یا
  // active) وزن خودش را دارد؛ صرف منتشرشدن track بدون مشترک هزینه‌ی خروجی
  // نمی‌سازد و state خوداظهاری کلاینت هم شمرده نمی‌شود.
  usageWeight(att) {
    if (!att || att.chatOnly) return 0;
    let weight = 0;
    for (const sub of this.subscriptionsOf(att)) {
      weight += this.trackWeight(sub.slot, sub.kind);
    }
    return weight;
  }
  async loadPendingUsage() {
    if (!this._pendingLoaded) {
      this._pendingLoaded = (async () => {
        const rec = await this.ctx.storage.get("pendingUsage").catch(() => null);
        if (rec && typeof rec.units === "number" && rec.units > 0) {
          this.pendingUsageUnits = rec.units;
          if (rec.chunkId && rec.chunkAmount > 0) {
            this._pendingFlushChunk = { id: rec.chunkId, amount: rec.chunkAmount };
          }
        }
      })();
    }
    return this._pendingLoaded;
  }
  async persistPendingUsage() {
    if (!(this.pendingUsageUnits > 0) && !this._pendingFlushChunk) {
      await this.ctx.storage.delete("pendingUsage").catch(() => {});
      return;
    }
    await this.ctx.storage.put("pendingUsage", {
      units: this.pendingUsageUnits,
      chunkId: this._pendingFlushChunk && this._pendingFlushChunk.id,
      chunkAmount: this._pendingFlushChunk && this._pendingFlushChunk.amount,
      month: this.monthKey(), updatedAt: Date.now(),
    }).catch(() => {});
  }
  estimatedUnclaimedUnits(now) {
    let units = 0;
    for (const p of this.peers()) {
      if (!p.att.lastAccrue) continue;
      const elapsed = Math.min(CLAIM_CAP_MINUTES,
        Math.max(0, (now - p.att.lastAccrue) / 60000));
      units += elapsed * this.usageWeight(p.att);
    }
    if (this._closingCache) {
      for (const e of this._closingCache) {
        if (!(e.weight > 0)) continue;
        const from = Math.max(e.since || now, e.lastClaimAt || 0);
        const elapsed = Math.min(CLAIM_CAP_MINUTES,
          Math.max(0, (now - from) / 60000));
        units += elapsed * e.weight;
      }
    }
    return units;
  }
  // خواندن مصرف: خطای گذرا از سقف پر جداست. برای ساخت رسانه‌ی تازه
  // fail-closed است، ولی برای اخراج حاضران فقط سقف قطعی ملاک است.
  async usageUnitsDetailed() {
    await this.loadPendingUsage();
    await this.loadClosing().catch(() => []);
    try {
      const res = await doFetch(this.env, this.usageStub(),
        "https://internal/usage-get", {
          headers: { "X-Khras-Deadline": String(Date.now() + doTimeoutMs(this.env)) },
        });
      if (!res.ok) return { units: null, transient: res.status >= 500 || res.status === 429 };
      const data = await res.json();
      if (typeof data.units !== "number") return { units: null, transient: true };
      return { transient: false, units: data.units + this.pendingUsageUnits +
        this.estimatedUnclaimedUnits(Date.now()) };
    } catch (e) { return { units: null, transient: true }; }
  }
  async usageUnits() {
    return (await this.usageUnitsDetailed()).units;
  }
  async usageCapReached() {
    const units = await this.usageUnits();
    return units === null || units >= USAGE_CAP_UNITS;
  }
  // ادعای اتمیک بازه‌ی مصرف: خواندن و جلو بردن lastAccrue هم‌زمان و بدون
  // await است تا ping/alarm/close یک بازه را دوبار نشمارند. سقف ادعا
  // ۱۵ دقیقه است: alarm هر ۳۰ ثانیه ادعا می‌کند و تأخیر طولانی‌تر از آن
  // نباید مصرف واقعی را بی‌نهایت حدس بزند.
  claimUsage(ws, now) {
    const fresh = ws.deserializeAttachment();
    if (!fresh || fresh.name === null || !fresh.lastAccrue) return 0;
    const elapsedMin = Math.min(CLAIM_CAP_MINUTES,
      Math.max(0, (now - fresh.lastAccrue) / 60000));
    const weight = this.usageWeight(fresh);
    try {
      ws.serializeAttachment(Object.assign({}, fresh,
        { lastAccrue: now, attVer: (fresh.attVer || 0) + 1 }));
    } catch (e) {}
    return elapsedMin * weight;
  }
  async claimClosingUsage(now) {
    const entries = await this.loadClosing().catch(() => []);
    let units = 0;
    for (const e of entries) {
      if (!(e.weight > 0)) continue;
      const from = Math.max(e.since || now, e.lastClaimAt || 0);
      const elapsed = Math.min(CLAIM_CAP_MINUTES,
        Math.max(0, (now - from) / 60000));
      units += elapsed * e.weight;
      e.lastClaimAt = now;
    }
    if (entries.length) {
      await Promise.all(entries.map((e) => this.persistClosingEntry(e)));
    }
    return units;
  }
  async accrueUnits(units) {
    await this.loadPendingUsage();
    if (units > 0) this.pendingUsageUnits += units;
    await this.persistPendingUsage();
    if (!(this.pendingUsageUnits > 0)) return true;
    const flush = this.scheduleUsageFlush();
    // داخل قفل فقط pending پایدار می‌شود؛ شبکه بعد از آزادشدن قفل است.
    if (this._lockDepth > 0) return true;
    return flush;
  }
  scheduleUsageFlush() {
    if (this._lockDepth > 0) {
      this.defer(() => this.flushUsage());
      return Promise.resolve(true);
    }
    return this.flushUsage();
  }
  async flushUsage() {
    await this.loadPendingUsage();
    if (!(this.pendingUsageUnits > 0)) return true;
    if (this._usageFlushing) return this._usageFlushing;
    // flush سریال و تکه‌ای است؛ هر تکه شناسه‌ی idempotency پایدار دارد تا
    // retry بعد از تایم‌اوت، همان تکه را دوبار به مصرف جهانی اضافه نکند.
    this._usageFlushing = (async () => {
      while (this.pendingUsageUnits > 0) {
        if (!this._pendingFlushChunk) {
          this._pendingFlushChunk = {
            id: crypto.randomUUID(),
            amount: Math.min(this.pendingUsageUnits, 50),
          };
          await this.persistPendingUsage();
        }
        const chunk = this._pendingFlushChunk;
        let sent = false;
        for (let attempt = 0; attempt < 3 && !sent; attempt++) {
          try {
            const res = await doFetch(this.env, this.usageStub(),
              "https://internal/usage-add", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ units: chunk.amount, id: chunk.id,
                  _deadline: Date.now() + doTimeoutMs(this.env) }),
              });
            if (!res.ok) throw new Error("usage-add " + res.status);
            sent = true;
          } catch (e) {
            if (attempt === 2) {
              console.error("usage accrue failed, kept pending:", String(e));
            }
          }
        }
        if (!sent) { await this.persistPendingUsage(); return false; }
        this.pendingUsageUnits = Math.max(0, this.pendingUsageUnits - chunk.amount);
        this._pendingFlushChunk = null;
        await this.persistPendingUsage();
      }
      return true;
    })();
    let drained = false;
    try { drained = await this._usageFlushing; } finally { this._usageFlushing = null; }
    if (drained && this.pendingUsageUnits > 0) return this.flushUsage();
    return drained;
  }
  monthKey() {
    const d = new Date();
    return "usage2:" + d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0");
  }
  // ماه‌های قدیمی مصرف پاک می‌شوند؛ فقط ماه جاری و ماه قبل می‌مانند تا
  // storage نمونه‌ی داخلی بی‌نهایت رشد نکند.
  async pruneOldUsageMonths() {
    const now = new Date();
    const keep = new Set([this.monthKey()]);
    const prev = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
    keep.add("usage2:" + prev.getUTCFullYear() + "-" +
      String(prev.getUTCMonth() + 1).padStart(2, "0"));
    const all = await this.ctx.storage.list({ prefix: "usage2:" }).catch(() => new Map());
    for (const k of all.keys()) {
      if (!keep.has(k)) await this.ctx.storage.delete(k).catch(() => {});
    }
  }

  // --- بستن session/trackهای SFU ---
  // هر track تا تأیید بسته‌شدن در دفتر پایدار closing می‌ماند و اشتراکش
  // در مصرف حساب می‌شود؛ alarm با backoff دوباره تلاش می‌کند.
  closingKey(e) {
    return [e.sessionId, e.direction, e.mid || "inspect",
      e.trackName || "", e.publisherSessionId || ""].join("|");
  }
  async loadClosing() {
    if (this._closingCache) return this._closingCache;
    const all = await this.ctx.storage.list({ prefix: "sfuClosing:" });
    this._closingCache = [...all.values()].filter((e) => e && e.sessionId);
    return this._closingCache;
  }
  async persistClosingEntry(entry) {
    await this.ctx.storage.put("sfuClosing:" + entry.key, entry).catch(() => {});
  }
  async updateClosingRetry() {
    const entries = this._closingCache || [];
    if (!entries.length) {
      await this.ctx.storage.delete("sfuClosingNextRetry").catch(() => {});
      return;
    }
    const next = Math.min(...entries.map((e) => e.nextRetry || Date.now()));
    await this.ctx.storage.put("sfuClosingNextRetry", next).catch(() => {});
  }
  async queueClosingEntries(rawEntries) {
    const entries = await this.loadClosing();
    const now = Date.now();
    let added = false;
    for (const raw of rawEntries) {
      if (!raw || !raw.sessionId) continue;
      const entry = Object.assign({
        direction: "session", mid: null, trackName: null, slot: null,
        kind: null, ownerId: null, ownerUid: null, subscriberId: null,
        publisherSessionId: null, publisherMid: null, weight: 0,
        since: now, lastClaimAt: now, attempts: 0, nextRetry: now,
        expiresAt: now + CLOSING_TRACK_TTL_MS, sourceClosed: false,
      }, raw);
      entry.key = this.closingKey(entry);
      const existing = entries.find((e) => e.key === entry.key);
      if (existing) {
        existing.weight = Math.max(existing.weight || 0, entry.weight || 0);
        existing.nextRetry = Math.min(existing.nextRetry || now, now);
        await this.persistClosingEntry(existing);
        continue;
      }
      if (entries.length >= MAX_CLOSING_TRACKS) {
        // دفتر پر است: قدیمی‌ترین ورودی بی‌وزن/منقضی جا باز می‌کند؛
        // ورودی وزن‌دار زنده بی‌صدا دور انداخته نمی‌شود.
        const idx = entries.findIndex((e) => !(e.weight > 0) ||
          (e.expiresAt && e.expiresAt <= now));
        if (idx < 0) continue;
        const [dropped] = entries.splice(idx, 1);
        await this.ctx.storage.delete("sfuClosing:" + dropped.key).catch(() => {});
      }
      entries.push(entry);
      await this.persistClosingEntry(entry);
      added = true;
    }
    await this.updateClosingRetry();
    if (added) await this.scheduleNextAlarm().catch(() => {});
    return entries;
  }
  closingEntriesForAtt(att, onlySessionId) {
    const entries = [];
    const sessions = new Set();
    for (const sid of (att.sessionIds || [])) if (sid) sessions.add(sid);
    if (att.sessionId) sessions.add(att.sessionId);
    for (const t of this.allPublished(att)) {
      if (t.sessionId) sessions.add(t.sessionId);
    }
    for (const sub of this.subscriptionsOf(att)) {
      if (sub.sessionId) sessions.add(sub.sessionId);
    }
    for (const sessionId of sessions) {
      if (onlySessionId && sessionId !== onlySessionId) continue;
      let hasTrack = false;
      for (const t of this.allPublished(att)) {
        if (t.sessionId !== sessionId) continue;
        hasTrack = true;
        entries.push({ sessionId, direction: "pub", mid: t.mid || null,
          trackName: t.trackName, slot: t.slot, kind: t.kind,
          ownerId: att.id, ownerUid: att.uid, weight: 0 });
      }
      for (const sub of this.subscriptionsOf(att)) {
        if (sub.sessionId !== sessionId) continue;
        hasTrack = true;
        entries.push({ sessionId, direction: "sub", mid: sub.mid || null,
          trackName: sub.trackName, slot: sub.slot, kind: sub.kind,
          ownerId: sub.ownerId, ownerUid: sub.ownerUid,
          subscriberId: att.id, publisherSessionId: sub.publisherSessionId,
          publisherMid: sub.publisherMid || null,
          weight: this.trackWeight(sub.slot, sub.kind) });
      }
      if (!hasTrack) {
        entries.push({ sessionId, direction: "session", ownerId: att.id,
          ownerUid: att.uid, weight: 0 });
      }
    }
    return entries;
  }
  // اشتراک دیگران به session منتشرکننده‌ی رفته/جایگزین‌شده هم بسته می‌شود.
  async queueClosingForPublisherSession(publisherSessionId, exceptId) {
    if (!publisherSessionId) return;
    const entries = [];
    for (const p of this.peers()) {
      if (p.att.id === exceptId) continue;
      const mine = this.subscriptionsOf(p.att).filter(
        (s) => s.publisherSessionId === publisherSessionId);
      if (!mine.length) continue;
      for (const sub of mine) {
        entries.push({ sessionId: sub.sessionId, direction: "sub",
          mid: sub.mid || null, trackName: sub.trackName, slot: sub.slot,
          kind: sub.kind, ownerId: sub.ownerId, ownerUid: sub.ownerUid,
          subscriberId: p.att.id, publisherSessionId,
          publisherMid: sub.publisherMid || null,
          weight: this.trackWeight(sub.slot, sub.kind) });
      }
      this.patchAttachment(p.ws, (fresh) => ({
        subscriptions: this.subscriptionsOf(fresh).filter(
          (s) => s.publisherSessionId !== publisherSessionId),
        subCount: this.subscriptionsOf(fresh).filter(
          (s) => s.publisherSessionId !== publisherSessionId).length,
      }));
    }
    if (entries.length) await this.queueClosingEntries(entries);
  }
  async queueClosingForPeer(att) {
    const entries = this.closingEntriesForAtt(att);
    if (entries.length) await this.queueClosingEntries(entries);
    const sessions = new Set(entries.map((e) => e.sessionId));
    for (const sid of (att.sessionIds || [])) if (sid) sessions.add(sid);
    if (att.sessionId) sessions.add(att.sessionId);
    for (const sid of sessions) {
      await this.queueClosingForPublisherSession(sid, att.id);
    }
  }
  async queueClosingForSession(att, sessionId) {
    const entries = this.closingEntriesForAtt(att, sessionId);
    if (entries.length) await this.queueClosingEntries(entries);
    await this.queueClosingForPublisherSession(sessionId, att.id);
  }
  scheduleSfuClose() {
    this.defer(() => this.processClosingTracks());
  }
  async processClosingTracks() {
    if (this._closingInFlight) return this._closingInFlight;
    this._closingInFlight = (async () => {
      const now = Date.now();
      let entries = await this.loadClosing();
      // ادعای مصرف closing پیش از حذف ورودی‌های تأییدشده انجام می‌شود.
      const claimed = await this.claimClosingUsage(now);
      if (claimed > 0) await this.accrueUnits(claimed);
      entries = entries.filter((e) => !e.expiresAt || e.expiresAt > now ||
        (e.nextRetry || 0) <= now);
      const due = entries.filter((e) => (e.nextRetry || 0) <= now);
      if (!due.length) { await this.updateClosingRetry(); return; }
      const bySession = new Map();
      for (const e of due) {
        if (!bySession.has(e.sessionId)) bySession.set(e.sessionId, []);
        bySession.get(e.sessionId).push(e);
      }
      const confirmed = new Set();
      await Promise.all([...bySession.entries()].map(async ([sessionId, list]) => {
        const mids = new Map(); // mid -> entries
        const inspect = [];
        for (const e of list) {
          if (e.mid !== null && e.mid !== undefined && e.mid !== "") {
            const mid = String(e.mid);
            if (!mids.has(mid)) mids.set(mid, []);
            mids.get(mid).push(e);
          } else inspect.push(e);
        }
        if (inspect.length) {
          const got = await sfuCall(this.env, "/sessions/" + sessionId, "GET",
            undefined, 3000);
          if (got.status === 410 ||
              (got.data && got.data.errorCode === "session_error" &&
               got.status === 410)) {
            for (const e of inspect) confirmed.add(e.key);
          } else if (got.status < 300 && got.data &&
                     Array.isArray(got.data.tracks)) {
            for (const e of inspect) {
              const matches = got.data.tracks.filter((t) => {
                if (!t || t.status === "inactive") return false;
                if (e.direction === "session") return true;
                if (e.direction === "pub") {
                  return t.location === "local" && t.trackName === e.trackName;
                }
                return t.location === "remote" &&
                  t.trackName === e.trackName &&
                  (!e.publisherSessionId || t.sessionId === e.publisherSessionId);
              });
              if (!matches.length) confirmed.add(e.key);
              for (const t of matches) {
                const mid = String(t.mid);
                if (!mids.has(mid)) mids.set(mid, []);
                mids.get(mid).push(e);
              }
            }
          }
        }
        if (!mids.size) return;
        const r = await sfuCall(this.env,
          "/sessions/" + sessionId + "/tracks/close", "PUT",
          { tracks: [...mids.keys()].map((mid) => ({ mid })), force: true },
          3000);
        if (r.status === 410 ||
            (r.data && r.data.errorCode === "session_error" && r.status === 410)) {
          for (const list2 of mids.values()) {
            for (const e of list2) confirmed.add(e.key);
          }
          return;
        }
        if (r.status >= 300 || !r.data || !Array.isArray(r.data.tracks)) return;
        for (const [mid, list2] of mids) {
          const resp = r.data.tracks.find((t) => t && String(t.mid) === mid);
          if (resp && (!resp.errorCode || resp.errorCode === "close_track_error")) {
            for (const e of list2) confirmed.add(e.key);
          }
        }
      }));
      const remaining = [];
      const confirmedPubs = [];
      for (const e of this._closingCache || []) {
        if (confirmed.has(e.key)) {
          if (e.direction === "pub") confirmedPubs.push(e);
          await this.ctx.storage.delete("sfuClosing:" + e.key).catch(() => {});
        } else if (e.expiresAt && e.expiresAt <= now && e.attempts >= 20) {
          // پس از TTL و تلاش‌های بسیار، session مرده فرض می‌شود تا دفتر
          // و مصرف closing ابدی نشود؛ تا آن وقت در مصرف مانده است.
          await this.ctx.storage.delete("sfuClosing:" + e.key).catch(() => {});
        } else {
          if (due.includes(e)) {
            e.attempts = (e.attempts || 0) + 1;
            const backoff = Math.min(300000, 5000 * Math.pow(2, Math.min(e.attempts, 6)));
            e.nextRetry = now + backoff;
            await this.persistClosingEntry(e);
          }
          remaining.push(e);
        }
      }
      this._closingCache = remaining;
      // بسته‌شدن قطعی منبع، وزن اشتراک‌های closing همان منبع را صفر می‌کند
      // (خروجی قطع شده) ولی بستن سمت گیرنده تا تأیید خودش در دفتر می‌ماند.
      for (const pub of confirmedPubs) {
        for (const e of remaining) {
          if (e.direction === "sub" &&
              e.publisherSessionId === pub.sessionId &&
              e.trackName === pub.trackName && e.weight > 0) {
            e.weight = 0;
            e.sourceClosed = true;
            await this.persistClosingEntry(e);
          }
        }
        // اشتراک فعال حاضران به منبع بسته‌شده هم برداشته و برای بستن
        // سمت گیرنده ثبت می‌شود، مگر انتشار تازه‌ی همان session/track باشد.
        const replacement = this.peers().some((p) =>
          this.allPublished(p.att).some((t) => t.state === "active" &&
            t.sessionId === pub.sessionId && t.trackName === pub.trackName));
        if (!replacement) {
          await this.queueClosingForPublisherSession(pub.sessionId, null)
            .catch(() => {});
          for (const e of this._closingCache || []) {
            if (e.direction === "sub" &&
                e.publisherSessionId === pub.sessionId &&
                e.trackName === pub.trackName && e.weight > 0) {
              e.weight = 0;
              e.sourceClosed = true;
              await this.persistClosingEntry(e);
            }
          }
        }
      }
      await this.updateClosingRetry();
      await this.scheduleNextAlarm().catch(() => {});
    })();
    try { await this._closingInFlight; }
    finally { this._closingInFlight = null; }
  }

  async fetch(request) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/api-auth" && request.method === "POST") {
        // بدنه و rate limit پیش از صف: سیل api-auth وارد صف قفل نمی‌شود.
        const parsed = await readJsonBody(request, MAX_API_BODY_BYTES);
        if (!parsed.ok) return json({ ok: false, error: parsed.error }, parsed.status);
        const key = "api-auth:" + String(parsed.body.id || "").slice(0, 64);
        if (!this.preQueueRate(key, 60, 60000)) {
          return json({ ok: false, error: "rate-limited" }, 429);
        }
        return await this.withLock(
          () => this._fetchInner(request, url, parsed.body),
          { deadline: Number(parsed.body._deadline) || 0 });
      }
      // نمونه‌های داخلی auth/usage/rate هم سریال‌اند تا nonce و شمارنده‌ها
      // زیر هم‌زمانی اتمیک بمانند؛ بدنه پیش از صف خوانده می‌شود تا deadline
      // عملیات جهش‌دهنده‌ی منقضی، پیش از اجرا رد شود.
      if ((url.pathname.startsWith("/auth/") || url.pathname === "/usage-add" ||
           url.pathname === "/rate") && request.method === "POST") {
        const parsed = await readJsonBody(request, MAX_SMALL_BODY_BYTES);
        if (!parsed.ok) return json({ ok: false, error: parsed.error }, parsed.status);
        return await this.withLock(
          () => this._fetchInner(request, url, parsed.body),
          { cap: INTERNAL_QUEUE_CAP, deadline: Number(parsed.body._deadline) || 0 });
      }
      if (url.pathname === "/usage-get" ||
          request.headers.get("Upgrade") === "websocket") {
        const deadline = Number(request.headers.get("X-Khras-Deadline") || 0);
        if (deadline && Date.now() > deadline) {
          return json({ ok: false, error: "deadline-exceeded" }, 503);
        }
      }
      return await this._fetchInner(request, url);
    } catch (e) {
      if (e && e.code === "queue-full") {
        return json({ ok: false, error: "queue-full" }, 429);
      }
      if (e && e.code === "deadline-exceeded") {
        return json({ ok: false, error: "deadline-exceeded" }, 503);
      }
      throw e;
    }
  }
  async scheduleInternalCleanup(at) {
    const current = await this.ctx.storage.get("nextInternalCleanup")
      .catch(() => null);
    if (!current || at < current) {
      await this.ctx.storage.put("nextInternalCleanup", at).catch(() => {});
    }
    await this.scheduleNextAlarm().catch(() => {});
  }

  async _fetchInner(request, url, preParsedBody) {

    // --- نمونه‌های داخلی احراز هویت (فقط Worker؛ از بیرون قابل مسیر‌یابی نیست) ---
    if (url.pathname.startsWith("/auth/") && request.method === "POST") {
      const body = preParsedBody || {};
      const now = Date.now();
      if (url.pathname === "/auth/nonce-create") {
        const code = String(body.code || "");
        if (!/^[A-Za-z0-9_-]{16,48}$/.test(code)) return json({ ok: false }, 400);
        const oldNonces = await this.ctx.storage.list({ prefix: "nonce:" });
        let active = 0;
        for (const [k, v] of oldNonces) {
          if (!v || !v.exp || v.exp <= now) await this.ctx.storage.delete(k);
          else active += 1;
        }
        const existingNonce = await this.ctx.storage.get("nonce:" + code);
        if (existingNonce && existingNonce.exp > now) {
          // ساخت دوباره‌ی همان کد تصادفی idempotent است تا retry پس از
          // پاسخ گم‌شده، nonce دوم نسازد.
          return json({ ok: true, exists: true });
        }
        if (active >= MAX_NONCES) {
          return json({ ok: false, error: "nonce-cap" }, 429);
        }
        await this.ctx.storage.put("nonce:" + code,
          { code, uid: null, status: "pending", exp: now + LOGIN_NONCE_TTL_MS });
        await this.scheduleInternalCleanup(now + LOGIN_NONCE_TTL_MS + 1000);
        return json({ ok: true });
      }
      if (url.pathname === "/auth/nonce-get" || url.pathname === "/auth/nonce-delete") {
        const code = String(body.code || "");
        const nonce = await this.ctx.storage.get("nonce:" + code);
        if (url.pathname === "/auth/nonce-delete") {
          await this.ctx.storage.delete("nonce:" + code);
          return json({ ok: true });
        }
        if (!nonce) return json({ ok: false, error: "unknown" }, 404);
        if (nonce.exp <= now) {
          await this.ctx.storage.delete("nonce:" + code);
          return json({ ok: false, error: "expired" }, 410);
        }
        return json({ ok: true, nonce });
      }
      if (url.pathname === "/auth/nonce-bind") {
        const code = String(body.code || "");
        const uid = String(body.uid || "");
        if (!/^\d+$/.test(uid)) return json({ ok: false, error: "bad-uid" }, 400);
        const nonce = await this.ctx.storage.get("nonce:" + code);
        if (!nonce || nonce.exp <= now) return json({ ok: false, error: "expired" }, 410);
        // bind قفل است: uid اول هرگز با uid دیگری بازنویسی نمی‌شود و
        // وضعیت تأییدشده با retry به pending برنمی‌گردد.
        if (nonce.uid && String(nonce.uid) !== uid) {
          return json({ ok: false, error: "already-bound" }, 409);
        }
        nonce.uid = uid;
        if (nonce.status !== "approved") {
          nonce.status = body.status === "approved" ? "approved" : "pending";
        }
        await this.ctx.storage.put("nonce:" + code, nonce);
        return json({ ok: true, nonce });
      }
      if (url.pathname === "/auth/nonce-claim") {
        // poll اتمیک و یک‌بارمصرف برای تأییدشده؛ ردشده وضعیت درست خودش را
        // می‌گیرد و nonce تا انقضا می‌ماند تا تغییر تصمیم مدیر ممکن باشد.
        const code = String(body.code || "");
        const nonce = await this.ctx.storage.get("nonce:" + code);
        if (!nonce) return json({ ok: false, error: "unknown" }, 404);
        if (nonce.exp <= now) {
          await this.ctx.storage.delete("nonce:" + code);
          return json({ ok: false, error: "expired" }, 410);
        }
        if (!nonce.uid) return json({ ok: true, status: "pending" });
        const user = await this.ctx.storage.get("user:" + String(nonce.uid));
        if (user && user.status === "rejected") {
          return json({ ok: true, status: "rejected" });
        }
        if (!user || user.status !== "approved") {
          return json({ ok: true, status: "pending" });
        }
        await this.ctx.storage.delete("nonce:" + code);
        return json({ ok: true, status: "approved", user });
      }
      if (url.pathname === "/auth/update-claim" ||
          url.pathname === "/auth/update-complete" ||
          url.pathname === "/auth/update-release" ||
          url.pathname === "/auth/update-seen") {
        // dedup آپدیت تلگرام با lease قابل بازیابی: آپدیت در حال پردازش
        // «تمام‌شده» حساب نمی‌شود؛ اگر پردازش بمیرد، retry بعد از lease
        // دوباره ادعا می‌کند و اگر تمام شده باشد duplicate قطعی است.
        const updateId = Number(body.updateId);
        if (!Number.isInteger(updateId)) return json({ ok: false }, 400);
        const rec = (await this.ctx.storage.get("seenUpdates")) || {};
        for (const k of Object.keys(rec)) {
          const v = rec[k];
          const ts = typeof v === "number" ? v : (v && v.ts) || 0;
          if (now - ts > 24 * 60 * 60 * 1000) delete rec[k];
        }
        const key = String(updateId);
        const cur = rec[key];
        const curState = typeof cur === "number" ? "done" : cur && cur.state;
        if (url.pathname === "/auth/update-complete") {
          rec[key] = { state: "done", ts: now };
          await this.ctx.storage.put("seenUpdates", rec);
          return json({ ok: true });
        }
        if (url.pathname === "/auth/update-release") {
          if (curState === "processing") delete rec[key];
          await this.ctx.storage.put("seenUpdates", rec);
          return json({ ok: true });
        }
        if (curState === "done") return json({ ok: true, duplicate: true });
        if (curState === "processing" && cur.leaseUntil > now) {
          return json({ ok: true, duplicate: false, inProgress: true });
        }
        rec[key] = { state: "processing", ts: now, leaseUntil: now + 30000 };
        const keys = Object.keys(rec).sort((a, b) => {
          const ta = typeof rec[a] === "number" ? rec[a] : rec[a].ts || 0;
          const tb = typeof rec[b] === "number" ? rec[b] : rec[b].ts || 0;
          return ta - tb;
        });
        for (const k of keys.slice(0, Math.max(0, keys.length - 500))) {
          if (k !== key) delete rec[k];
        }
        await this.ctx.storage.put("seenUpdates", rec);
        await this.scheduleInternalCleanup(now + 24 * 60 * 60 * 1000);
        return json({ ok: true, duplicate: false });
      }
      if (url.pathname === "/auth/user-get") {
        const user = await this.ctx.storage.get("user:" + String(body.uid || ""));
        return json({ ok: true, user: user || null });
      }
      if (url.pathname === "/auth/user-upsert") {
        const incoming = body.user || {};
        const uid = String(incoming.id || "");
        if (!/^\d+$/.test(uid)) return json({ ok: false }, 400);
        const existing = await this.ctx.storage.get("user:" + uid);
        const status = body.forceStatus || (existing && existing.status) || "pending";
        if (!existing && status === "pending") {
          const all = await this.ctx.storage.list({ prefix: "user:" });
          let pending = 0;
          for (const u of all.values()) if (u && u.status === "pending") pending += 1;
          if (pending >= MAX_PENDING_USERS) {
            return json({ ok: false, error: "pending-cap" }, 429);
          }
        }
        const user = {
          id: uid,
          name: cleanName(typeof incoming.name === "string" ? incoming.name : (existing && existing.name) || "", 64),
          username: cleanName(typeof incoming.username === "string" ? incoming.username : (existing && existing.username) || "", 64),
          status,
          ver: (existing && existing.ver) || 1,
          updatedAt: now,
        };
        await this.ctx.storage.put("user:" + uid, user);
        if (status === "pending") {
          await this.scheduleInternalCleanup(now + 90 * 24 * 60 * 60 * 1000);
        }
        return json({ ok: true, user, isNew: !existing });
      }
      if (url.pathname === "/auth/user-set-status") {
        const uid = String(body.uid || "");
        if (!/^\d+$/.test(uid)) return json({ ok: false }, 400);
        const existing = (await this.ctx.storage.get("user:" + uid)) ||
          { id: uid, name: "", username: "", ver: 1, status: "pending" };
        const next = ["approved", "pending", "rejected"].includes(body.status)
          ? body.status : existing.status;
        // رد دوباره idempotent است و ver را هر بار بالا نمی‌برد.
        if (next === "rejected" && existing.status !== "rejected") {
          existing.ver = (existing.ver || 1) + 1;
        }
        existing.status = next;
        existing.updatedAt = now;
        await this.ctx.storage.put("user:" + uid, existing);
        return json({ ok: true, user: existing });
      }
      if (url.pathname === "/auth/users-list") {
        const offset = Math.min(Math.max(Math.floor(Number(body.offset)) || 0, 0), 100000);
        const limit = Math.min(Math.max(Math.floor(Number(body.limit)) || 30, 1), 100);
        const all = await this.ctx.storage.list(
          { prefix: "user:", limit: offset + limit + 1 });
        const users = [...all.values()].sort((a, b) =>
          String(a.id).localeCompare(String(b.id), undefined, { numeric: true }));
        const hasMore = users.length > offset + limit;
        return json({ ok: true, users: users.slice(offset, offset + limit),
          total: hasMore ? offset + limit + 1 : users.length,
          totalExact: !hasMore, offset, limit, hasMore });
      }
      return json({ ok: false }, 404);
    }

    // --- نمونه‌های داخلی: شمارش مصرف ماهانه و محدودیت نرخ ---
    if (url.pathname === "/usage-get") {
      await this.pruneOldUsageMonths();
      const units = (await this.ctx.storage.get(this.monthKey())) || 0;
      return json({ units });
    }
    if (url.pathname === "/usage-add" && request.method === "POST") {
      const body = preParsedBody || {};
      const add = Math.min(Math.max(Number(body.units) || 0, 0), 50);
      const id = typeof body.id === "string" && /^[A-Za-z0-9-]{8,64}$/.test(body.id)
        ? body.id : null;
      const now = Date.now();
      let dedup = null;
      if (id) {
        dedup = (await this.ctx.storage.get("usageAddIds")) || {};
        for (const k of Object.keys(dedup)) {
          if (now - dedup[k] > 7 * 24 * 60 * 60 * 1000) delete dedup[k];
        }
        if (dedup[id]) {
          const units = (await this.ctx.storage.get(this.monthKey())) || 0;
          return json({ ok: true, units, duplicate: true });
        }
      }
      await this.pruneOldUsageMonths();
      const key = this.monthKey();
      const units = ((await this.ctx.storage.get(key)) || 0) + add;
      await this.ctx.storage.put(key, units);
      if (id) {
        dedup[id] = now;
        const keys = Object.keys(dedup).sort((a, b) => dedup[a] - dedup[b]);
        for (const k of keys.slice(0, Math.max(0, keys.length - 500))) delete dedup[k];
        await this.ctx.storage.put("usageAddIds", dedup);
        await this.scheduleInternalCleanup(now + 7 * 24 * 60 * 60 * 1000);
      }
      return json({ ok: true, units });
    }
    if (url.pathname === "/rate" && request.method === "POST") {
      const body = preParsedBody || {};
      const rawKey = String(body.key || "");
      // فقط کلیدهای ساخته‌شده‌ی خود سرور؛ کلید دلخواه رکورد storage نمی‌سازد.
      if (!/^(authstart|pollcode|pollip|me|meip|joinuid|joinuidroom|joinip|joinroom|apiuid|apiip|tgstart|khras|khraschat):[A-Za-z0-9_:\-]{1,80}$/.test(rawKey)) {
        return json({ ok: false, error: "bad-rate-key" }, 400);
      }
      const key = "rate:" + rawKey;
      const limit = Math.min(Math.max(Number(body.limit) || 60, 1), 10000);
      const windowMs = Math.min(Math.max(Number(body.windowMs) || 60000, 1000), 3600000);
      const now = Date.now();
      let rec = await this.ctx.storage.get(key);
      if (!rec || now >= rec.reset) {
        // رکورد تازه فقط زیر سقف کلی ساخته می‌شود؛ منقضی‌ها اول پاک می‌شوند.
        const all = await this.ctx.storage.list({ prefix: "rate:" });
        let active = 0;
        for (const [k, v] of all) {
          if (k === "rate:lastCleanup") continue;
          if (!v || !v.reset || v.reset <= now) {
            await this.ctx.storage.delete(k);
          } else active += 1;
        }
        if (!rec && active >= MAX_RATE_RECORDS) {
          return json({ ok: false, error: "rate-storage-cap" }, 429);
        }
        rec = { count: 0, reset: now + windowMs };
        await this.scheduleInternalCleanup(rec.reset + 1000);
      }
      rec.count += 1;
      await this.ctx.storage.put(key, rec);
      return json({ ok: rec.count <= limit, count: rec.count });
    }

    // --- احراز هویت و مجوز API (فقط Worker صدا می‌زند) ---
    if (url.pathname === "/api-auth" && request.method === "POST") {
      const body = preParsedBody || {};
      const MEDIA_ACTIONS = ["ice", "session", "register-session", "publish",
        "published-record", "publish-rollback", "subscribe", "subscribe-record",
        "renegotiate", "session-rollback", "subscribe-rollback"];
      if (!MEDIA_ACTIONS.includes(body.action)) {
        return json({ ok: false, error: "bad-action" }, 400);
      }
      if (typeof body.id !== "string" || body.id.length > 64 ||
          typeof body.token !== "string" || body.token.length > 64 ||
          typeof body.action !== "string") {
        return json({ ok: false, error: "bad-request" }, 400);
      }
      const now = Date.now();
      const entry = this.peers().find((p) => p.att.id === body.id &&
        ((p.att.token && p.att.token === body.token &&
          p.att.tokenExp && p.att.tokenExp > now) ||
         (p.att.prevToken && p.att.prevToken === body.token &&
          p.att.prevTokenExp && p.att.prevTokenExp > now)));
      if (!entry) return json({ ok: false, error: "not-in-room" }, 403);
      let att = entry.att;
      // چت‌تنها از همه‌ی اکشن‌های رسانه‌ای سرور رد می‌شود، بدون استثنا.
      if (att.chatOnly) return json({ ok: false, error: "chat-only" }, 403);
      const save = (patch) => {
        const mine = this.patchAttachment(entry.ws, patch);
        if (mine) att = mine;
        return mine;
      };
      // لغو دسترسی رسانه را هم می‌بندد؛ rollback پاک‌سازی از چک معاف است تا
      // شمارنده‌ها گیر نکنند. قطعی گذرای auth حاضر را اخراج نمی‌کند ولی
      // ساخت رسانه‌ی تازه در مهلت گذرا هم شروع نمی‌شود.
      let authTransient = false;
      if (!body.action.endsWith("-rollback") &&
          body.action !== "subscribe-record" &&
          body.action !== "published-record") {
        const checked = await this.ensureAuthorized(entry.ws, att, true);
        if (!checked) return json({ ok: false, error: "unauthorized" }, 403);
        att = checked;
        authTransient = !!checked._authTransient;
      } else {
        const fresh = this.freshPeer(entry.ws);
        if (!fresh) return json({ ok: false, error: "not-in-room" }, 403);
        att = fresh;
      }
      const usage = await this.usageUnitsDetailed();
      const usageKnownCap = usage.units !== null && usage.units >= USAGE_CAP_UNITS;
      if (["session", "publish", "subscribe"].includes(body.action)) {
        if (authTransient) {
          return json({ ok: false, error: "auth-unavailable" }, 503);
        }
        if (usage.units === null || usageKnownCap) {
          return json({ ok: false, error: "usage-cap" }, 429);
        }
      }

      if (body.action === "ice") {
        // سقف مصرف ICE/TURN: سقف قطعی یعنی رد؛ مصرف نامعلوم یعنی فقط STUN
        // و هیچ اعتبار TURN تازه‌ای صادر نمی‌شود.
        if (usageKnownCap) return json({ ok: false, error: "usage-cap" }, 429);
        // سقف پنجره‌ای ICE: ۶ بار در ۱۰ دقیقه برای هر سوکت و ۱۲ بار
        // برای هر UID؛ تماس طولانی با تغییر شبکه قفل نمی‌شود.
        const iceWin = (a) => (a.iceTimes || []).filter((t) => now - t < 600000);
        const myIce = iceWin(att);
        const uidIce = this.peers()
          .filter((p) => String(p.att.uid) === String(att.uid))
          .reduce((sum, p) => sum + iceWin(p.att).length, 0);
        if (myIce.length >= 6 || uidIce >= 12) {
          return json({ ok: false, error: "ice-cap" }, 429);
        }
        if (!save({ iceTimes: myIce.concat(now), iceCount: myIce.length + 1 })) {
          return json({ ok: false, error: "not-in-room" }, 403);
        }
        return json({ ok: true, turnAllowed: usage.units !== null && !authTransient });
      }
      if (body.action === "session") {
        const reservations = (att.sessionReservations || [])
          .filter((r) => r.exp > now);
        // سقف پنجره‌ای session: ۳ ساخت در ۱۰ دقیقه برای هر سوکت و ۶ تا
        // برای هر UID؛ بازسازی اتصال در تماس طولانی ممکن می‌ماند.
        const sessWin = (a) => (a.sessionTimes || []).filter((t) => now - t < 600000);
        const uidSessions = this.peers()
          .filter((p) => String(p.att.uid) === String(att.uid))
          .reduce((sum, p) => sum + sessWin(p.att).length +
            (p.att.sessionReservations || []).filter((r) => r.exp > now).length, 0);
        if (sessWin(att).length + reservations.length >= 3 || uidSessions >= 6) {
          return json({ ok: false, error: "session-cap" }, 429);
        }
        const reservationId = crypto.randomUUID();
        if (!save({ sessionReservations: reservations.concat(
          [{ id: reservationId, exp: now + 60000 }]) })) {
          return json({ ok: false, error: "not-in-room" }, 403);
        }
        return json({ ok: true, reservationId });
      }
      if (body.action === "session-rollback") {
        const reservations = (att.sessionReservations || [])
          .filter((r) => r.exp > now && r.id !== body.reservationId);
        const sessTimes = (att.sessionTimes || []).filter((t) => now - t < 600000);
        if (!body.reservationId && sessTimes.length) sessTimes.pop();
        save({ sessionReservations: reservations, sessionTimes: sessTimes,
          sessionCount: sessTimes.length });
        return json({ ok: true });
      }
      if (body.action === "register-session") {
        if (typeof body.sessionId !== "string" ||
            !/^[A-Za-z0-9-]{8,64}$/.test(body.sessionId)) {
          return json({ ok: false, error: "bad-session" }, 400);
        }
        if (att.sessionId === body.sessionId) {
          return json({ ok: true, duplicate: true });
        }
        if ((att.sessionIds || []).includes(body.sessionId)) {
          return json({ ok: false, error: "session-reused" }, 409);
        }
        const reservations = (att.sessionReservations || [])
          .filter((r) => r.exp > now);
        const hasReservation = body.reservationId
          ? reservations.some((r) => r.id === body.reservationId)
          : reservations.length > 0;
        const sessWin2 = (att.sessionTimes || []).filter((t) => now - t < 600000);
        if (!hasReservation && sessWin2.length >= 3) {
          return json({ ok: false, error: "session-cap" }, 429);
        }
        const oldSessionId = att.sessionId;
        const oldAtt = att;
        const mine = save({
          sessionId: body.sessionId,
          sessionIds: [...new Set([...(att.sessionIds || []),
            ...(oldSessionId ? [oldSessionId] : []), body.sessionId])],
          sessionTimes: sessWin2.concat(now),
          sessionCount: sessWin2.length + 1,
          sessionReservations: reservations.filter(
            (r) => r.id !== body.reservationId),
          published: (att.published || []).filter(
            (t) => t.sessionId === body.sessionId),
          subscriptions: this.subscriptionsOf(att).filter(
            (s) => s.sessionId === body.sessionId),
          subCount: this.subscriptionsOf(att).filter(
            (s) => s.sessionId === body.sessionId).length,
          tracks: [],
        });
        if (!mine) return json({ ok: false, error: "not-in-room" }, 403);
        if (oldSessionId && oldSessionId !== body.sessionId) {
          // جایگزینی session: همه‌ی sessionIdها نگه داشته و trackهای
          // session قبلی (خودش و مشترک‌هایش) برای بستن ثبت می‌شوند.
          await this.queueClosingForSession(oldAtt, oldSessionId);
          this.scheduleSfuClose();
        }
        return json({ ok: true });
      }
      if (body.action === "publish") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const req = Array.isArray(body.tracks) ? body.tracks.slice(0, 4) : [];
        const tracks = [];
        const seenSlots = new Set();
        for (const t of req) {
          if (!t || !SLOTS[t.slot] || seenSlots.has(t.slot) ||
              t.mid === undefined || t.mid === null || String(t.mid) === "") {
            return json({ ok: false, error: "bad-slot" }, 400);
          }
          seenSlots.add(t.slot);
          // نام track را سرور می‌سازد؛ مرورگر نمی‌تواند نام دلخواه جا بزند.
          tracks.push({ mid: String(t.mid).slice(0, 8), slot: t.slot,
            kind: SLOTS[t.slot], trackName: att.id + "-" + t.slot });
        }
        if (!tracks.length) return json({ ok: false, error: "bad-publish" }, 400);
        const published = [...(att.published || [])];
        const publishCounts = Object.assign({}, att.publishCounts || {});
        if (published.length + tracks.length > 24) {
          return json({ ok: false, error: "track-cap" }, 429);
        }
        for (const t of tracks) {
          const same = published.find((x) => x.sessionId === att.sessionId &&
            x.slot === t.slot && String(x.mid) === String(t.mid));
          if (same) continue; // retry همان انتشار دوباره شمرده نمی‌شود
          if ((publishCounts[t.slot] || 0) >= MAX_PUBLISH_PER_SLOT) {
            return json({ ok: false, error: "publish-slot-cap" }, 429);
          }
          publishCounts[t.slot] = (publishCounts[t.slot] || 0) + 1;
          published.push({ sessionId: att.sessionId, mid: t.mid, slot: t.slot,
            kind: t.kind, trackName: t.trackName, state: "pending",
            createdAt: now });
        }
        const activeSlots = new Set(published
          .filter((t) => t.state === "active" && t.sessionId === att.sessionId)
          .map((t) => t.slot));
        if (activeSlots.size > 3) return json({ ok: false, error: "track-cap" }, 429);
        if (!save({ published, publishCounts })) {
          return json({ ok: false, error: "not-in-room" }, 403);
        }
        return json({ ok: true, tracks });
      }
      if (body.action === "published-record") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const incoming = (Array.isArray(body.tracks) ? body.tracks : [])
          .filter((t) => t && SLOTS[t.slot] && t.trackName === att.id + "-" + t.slot)
          .map((t) => ({ trackName: t.trackName, kind: SLOTS[t.slot],
            slot: t.slot, mid: t.mid === undefined ? null : String(t.mid).slice(0, 8) }));
        if (!incoming.length) return json({ ok: false, error: "bad-publish" }, 400);
        const published = [...(att.published || [])];
        const superseded = [];
        for (const inc of incoming) {
          for (const old of published) {
            if (old.sessionId === att.sessionId && old.slot === inc.slot &&
                old.state === "active" && String(old.mid) !== String(inc.mid)) {
              superseded.push(old);
            }
          }
          const idx = published.findIndex((x) => x.sessionId === att.sessionId &&
            x.slot === inc.slot && String(x.mid) === String(inc.mid));
          const rec = { sessionId: att.sessionId, mid: inc.mid, slot: inc.slot,
            kind: inc.kind, trackName: inc.trackName, state: "active",
            createdAt: now };
          if (idx >= 0) published[idx] = rec; else published.push(rec);
        }
        const kept = published.filter((t) => !superseded.includes(t));
        if (kept.length > 24) return json({ ok: false, error: "track-cap" }, 429);
        const mine = save({ published: kept,
          tracks: this.publishedTracks(Object.assign({}, att,
            { published: kept })) });
        if (!mine) return json({ ok: false, error: "not-in-room" }, 403);
        if (superseded.length) {
          await this.queueClosingEntries(superseded.map((t) => ({
            sessionId: t.sessionId, direction: "pub", mid: t.mid,
            trackName: t.trackName, slot: t.slot, kind: t.kind,
            ownerId: att.id, ownerUid: att.uid, weight: 0 })));
          this.scheduleSfuClose();
        }
        this.broadcast({ type: "peer-published", peer: this.publicPeer(mine) }, att.id);
        return json({ ok: true });
      }
      if (body.action === "publish-rollback") {
        const req = Array.isArray(body.tracks) ? body.tracks : [];
        const removed = [];
        const published = (att.published || []).filter((t) => {
          const hit = t.state === "pending" && req.some((x) =>
            x && x.slot === t.slot && String(x.mid) === String(t.mid));
          if (hit) removed.push(t);
          return !hit;
        });
        save({ published });
        if (removed.length) {
          // پاسخ خطای SFU قطعی نیست که track ساخته نشده؛ تا inspect/بستن
          // تأیید نشود در دفتر closing می‌ماند.
          await this.queueClosingEntries(removed.map((t) => ({
            sessionId: t.sessionId, direction: "pub", mid: t.mid,
            trackName: t.trackName, slot: t.slot, kind: t.kind,
            ownerId: att.id, ownerUid: att.uid, weight: 0 })));
          this.scheduleSfuClose();
        }
        return json({ ok: true });
      }
      if (body.action === "subscribe") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        const rawReq = Array.isArray(body.tracks) ? body.tracks.slice(0, 16) : [];
        const seenTracks = new Set();
        const req = [];
        for (const t of rawReq) {
          const key = String(t && t.sessionId) + "|" + String(t && t.trackName);
          if (seenTracks.has(key)) continue;
          seenTracks.add(key);
          req.push({ sessionId: String(t && t.sessionId || "").slice(0, 64),
                     trackName: String(t && t.trackName || "").slice(0, 80) });
        }
        if (!req.length) return json({ ok: false, error: "bad-subscribe" }, 400);
        // فقط session/track اعلام‌شده در همین اتاق؛ اتاق دیگر یا جعلی رد می‌شود.
        const resolved = [];
        for (const t of req) {
          const owner = this.peers().find((p) => p.att.id !== att.id &&
            !p.att.chatOnly && p.att.sessionId === t.sessionId &&
            this.publishedTracks(p.att).some((x) => x.trackName === t.trackName));
          if (!owner) return json({ ok: false, error: "track-not-in-room" }, 403);
          const pub = this.publishedTracks(owner.att)
            .find((x) => x.trackName === t.trackName);
          resolved.push({ sessionId: t.sessionId, trackName: t.trackName,
            ownerId: owner.att.id, ownerUid: owner.att.uid,
            slot: pub.slot, kind: pub.kind, publisherMid: pub.mid || null });
        }
        const subscriptions = [...this.subscriptionsOf(att)];
        let freshCount = 0;
        for (const t of resolved) {
          const same = subscriptions.find((s) => s.sessionId === att.sessionId &&
            s.publisherSessionId === t.sessionId && s.trackName === t.trackName);
          if (same) continue;
          freshCount += 1;
          subscriptions.push({ sessionId: att.sessionId, mid: null,
            ownerId: t.ownerId, ownerUid: t.ownerUid,
            publisherSessionId: t.sessionId, publisherMid: t.publisherMid,
            trackName: t.trackName, slot: t.slot, kind: t.kind,
            state: "pending", createdAt: now });
        }
        const uidSubs = this.peers()
          .filter((p) => String(p.att.uid) === String(att.uid))
          .reduce((sum, p) => sum + this.subscriptionsOf(p.att).length, 0);
        if (subscriptions.length > 32 || uidSubs + freshCount > 64) {
          return json({ ok: false, error: "sub-cap" }, 429);
        }
        if (!save({ subscriptions, subCount: subscriptions.length })) {
          return json({ ok: false, error: "not-in-room" }, 403);
        }
        return json({ ok: true, tracks: resolved });
      }
      if (body.action === "subscribe-record" ||
          body.action === "subscribe-rollback") {
        const succeeded = body.action === "subscribe-record"
          ? (Array.isArray(body.tracks) ? body.tracks : []) : [];
        const failed = body.action === "subscribe-rollback"
          ? (Array.isArray(body.tracks) ? body.tracks : [])
          : (Array.isArray(body.failed) ? body.failed : []);
        const subscriptions = [...this.subscriptionsOf(att)];
        for (const t of succeeded) {
          const sub = subscriptions.find((s) =>
            s.publisherSessionId === t.sessionId && s.trackName === t.trackName);
          if (sub) {
            sub.state = "active";
            if (t.mid !== undefined && t.mid !== null) sub.mid = String(t.mid).slice(0, 8);
            if (t.slot && SLOTS[t.slot]) sub.slot = t.slot;
          }
        }
        const removed = [];
        const kept = subscriptions.filter((s) => {
          const hit = failed.some((t) => t &&
            t.sessionId === s.publisherSessionId && t.trackName === s.trackName);
          if (hit) removed.push(Object.assign({}, s,
            { mid: (failed.find((t) => t.sessionId === s.publisherSessionId &&
              t.trackName === s.trackName) || {}).mid || s.mid }));
          return !hit;
        });
        // سازگاری rollback قدیمی با count: تازه‌ترین pendingها برداشته می‌شوند.
        if (!failed.length && body.count) {
          const n = Math.min(Math.max(Number(body.count) || 0, 0), 16);
          for (let i = kept.length - 1; i >= 0 && removed.length < n; i--) {
            if (kept[i].state === "pending") removed.push(kept.splice(i, 1)[0]);
          }
        }
        save({ subscriptions: kept, subCount: kept.length });
        if (removed.length) {
          await this.queueClosingEntries(removed.map((s) => ({
            sessionId: s.sessionId, direction: "sub", mid: s.mid || null,
            trackName: s.trackName, slot: s.slot, kind: s.kind,
            ownerId: s.ownerId, ownerUid: s.ownerUid, subscriberId: att.id,
            publisherSessionId: s.publisherSessionId,
            publisherMid: s.publisherMid || null,
            weight: this.trackWeight(s.slot, s.kind) })));
          this.scheduleSfuClose();
        }
        return json({ ok: true });
      }
      if (body.action === "renegotiate") {
        if (!att.sessionId || body.sessionId !== att.sessionId) {
          return json({ ok: false, error: "not-your-session" }, 403);
        }
        return json({ ok: true });
      }
      return json({ ok: false, error: "bad-action" }, 400);
    }

    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426, headers: withSec() });
    }
    // سقف سوکت‌های هنوز واردنشده: per-uid/per-IP تا یک نفر در را نبندد.
    const newUid = request.headers.get("X-Khras-Uid") || "";
    const newIp = (request.headers.get("X-Khras-IpHash") || "").slice(0, 32);
    let unjoined = 0, unjoinedUid = 0, unjoinedIp = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.name === null && !a.gone) {
        unjoined += 1;
        if (newUid && String(a.uid) === String(newUid)) unjoinedUid += 1;
        if (newIp && a.ipHash === newIp) unjoinedIp += 1;
      }
    }
    if (unjoined >= MAX_UNJOINED || unjoinedUid >= MAX_UNJOINED_PER_UID ||
        unjoinedIp >= MAX_UNJOINED_PER_IP) {
      return new Response("too many pending", { status: 429, headers: withSec() });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const id = crypto.randomUUID(); // شناسه‌ی کامل، بدون بریدن
    let tgName = "";
    try { tgName = decodeURIComponent(request.headers.get("X-Khras-Name") || ""); } catch (e) {}
    server.serializeAttachment({
      id, name: null, token: null, tokenExp: 0, prevToken: null, prevTokenExp: 0,
      sessionId: null, sessionIds: [], tracks: [], published: [],
      subscriptions: [], publishCounts: {}, sessionReservations: [],
      uid: request.headers.get("X-Khras-Uid") || null,
      ipHash: (request.headers.get("X-Khras-IpHash") || "").slice(0, 32),
      tgName: cleanName(tgName, 64),
      host: false, handUp: false, state: {}, joinedAt: 0, lastAccrue: 0, lastPing: 0,
      iceCount: 0, sessionCount: 0, iceTimes: [], sessionTimes: [],
      subCount: 0, chatTimes: [], reactTimes: [],
      stateTimes: [], handTimes: [], epochTimes: [], hostTimes: [], pingTimes: [],
      requestTimes: [], rotationTimes: [], lastEpochSeq: 0, lastAuthCheck: 0,
      lastAuthOkAt: 0, authFailSince: 0, usageFailSince: 0, gone: false, attVer: 0,
      deadline: Date.now() + JOIN_TIMEOUT_MS,
    });
    this.ctx.acceptWebSocket(server);
    await this.scheduleNextAlarm();
    return new Response(null, { status: 101, webSocket: client });
  }

  async alarm() {
    return this.withLock(() => this._alarmInner(), { bypassCap: true });
  }
  async internalCleanup(now) {
    const due = await this.ctx.storage.get("nextInternalCleanup").catch(() => null);
    if (!due || due > now) return;
    let next = Infinity;
    const nonces = await this.ctx.storage.list({ prefix: "nonce:" }).catch(() => new Map());
    for (const [k, v] of nonces) {
      if (!v || !v.exp || v.exp <= now) await this.ctx.storage.delete(k).catch(() => {});
      else next = Math.min(next, v.exp + 1000);
    }
    const rates = await this.ctx.storage.list({ prefix: "rate:" }).catch(() => new Map());
    for (const [k, v] of rates) {
      if (!v || !v.reset || v.reset <= now) await this.ctx.storage.delete(k).catch(() => {});
      else next = Math.min(next, v.reset + 1000);
    }
    const seen = await this.ctx.storage.get("seenUpdates").catch(() => null);
    if (seen && isPlainObject(seen)) {
      for (const k of Object.keys(seen)) {
        const v = seen[k];
        const ts = typeof v === "number" ? v : (v && v.ts) || 0;
        if (now - ts > 24 * 60 * 60 * 1000) delete seen[k];
        else next = Math.min(next, ts + 24 * 60 * 60 * 1000);
      }
      if (Object.keys(seen).length) {
        await this.ctx.storage.put("seenUpdates", seen).catch(() => {});
      } else await this.ctx.storage.delete("seenUpdates").catch(() => {});
    }
    const dedup = await this.ctx.storage.get("usageAddIds").catch(() => null);
    if (dedup && isPlainObject(dedup)) {
      for (const k of Object.keys(dedup)) {
        if (now - dedup[k] > 7 * 24 * 60 * 60 * 1000) delete dedup[k];
        else next = Math.min(next, dedup[k] + 7 * 24 * 60 * 60 * 1000);
      }
      if (Object.keys(dedup).length) {
        await this.ctx.storage.put("usageAddIds", dedup).catch(() => {});
      } else await this.ctx.storage.delete("usageAddIds").catch(() => {});
    }
    const users = await this.ctx.storage.list({ prefix: "user:" }).catch(() => new Map());
    for (const [k, u] of users) {
      if (u && u.status !== "approved" && u.updatedAt &&
          now - u.updatedAt > 90 * 24 * 60 * 60 * 1000) {
        await this.ctx.storage.delete(k).catch(() => {});
      } else if (u && u.status !== "approved" && u.updatedAt) {
        next = Math.min(next, u.updatedAt + 90 * 24 * 60 * 60 * 1000);
      }
    }
    if (next === Infinity) {
      await this.ctx.storage.delete("nextInternalCleanup").catch(() => {});
    } else {
      await this.ctx.storage.put("nextInternalCleanup", next).catch(() => {});
    }
  }
  async _alarmInner() {
    const now = Date.now();
    this._nextPeriodicAt = 0;
    await this.internalCleanup(now).catch(() => {});
    // سوکت‌هایی که در مهلت وارد نشدند بسته و gone می‌شوند تا join دیررس
    // بعد از close زنده نشود.
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.name === null && !att.gone &&
          att.deadline && att.deadline <= now) {
        this.patchAttachment(ws, { gone: true });
        this.forgetSocketRates(att.id);
        try { ws.close(1013, "join timeout"); } catch (e) {}
      }
    }
    // بازبینی دوره‌ای لغو دسترسی و انباشت مصرف، بدون ping. چک uidها موازی
    // است؛ خطای گذرا مهلت کوتاه می‌گیرد و اخراج جمعی نمی‌سازد.
    const peers = this.peers();
    if (peers.length) {
      const byUid = new Map();
      for (const p of peers) {
        const uid = String(p.att.uid || "");
        if (!byUid.has(uid)) byUid.set(uid, []);
        byUid.get(uid).push(p);
      }
      const checks = await Promise.all([...byUid.entries()].map(
        async ([uid, sockets]) => ({
          uid, sockets,
          r: await authCall(this.env, "/auth/user-get", { uid }),
        })));
      for (const { sockets, r } of checks) {
        const user = r.data && r.data.user;
        if (r.ok && user && user.status === "approved") {
          for (const p of sockets) {
            this.patchAttachment(p.ws,
              { lastAuthCheck: now, lastAuthOkAt: now, authFailSince: 0 });
          }
        } else if (!r.ok && r.transient) {
          for (const p of sockets) {
            const fresh = this.freshPeer(p.ws);
            if (!fresh) continue;
            const failSince = fresh.authFailSince || now;
            this.patchAttachment(p.ws, { authFailSince: failSince });
            const lastOk = fresh.lastAuthOkAt || fresh.joinedAt || 0;
            if (now - failSince > AUTH_TRANSIENT_GRACE_MS ||
                now - lastOk > AUTH_TRANSIENT_GRACE_MS + AUTH_CACHE_MS) {
              await this.evictPeer(p.ws, fresh, "unauthorized", 4401);
            }
          }
        } else {
          for (const p of sockets) {
            await this.evictPeer(p.ws, p.att, "unauthorized", 4401);
          }
        }
      }
      let total = 0;
      for (const p of this.peers()) total += this.claimUsage(p.ws, now);
      total += await this.claimClosingUsage(now).catch(() => 0);
      if (total > 0) await this.accrueUnits(total); // flush بیرون قفل
      const usage = await this.usageUnitsDetailed();
      if (usage.units !== null && usage.units >= USAGE_CAP_UNITS) {
        for (const p of this.peers()) {
          if (!p.att.chatOnly) await this.evictPeer(p.ws, p.att, "usage-cap", 1013);
        }
      }
      // مصرف نامعلوم گذرا حاضرها را بیرون نمی‌کند؛ فقط ساخت رسانه‌ی تازه
      // در api-auth بسته می‌ماند تا سقف قطعی معلوم شود.
    } else {
      const claimed = await this.claimClosingUsage(now).catch(() => 0);
      if (claimed > 0) await this.accrueUnits(claimed);
    }
    const closing = await this.loadClosing().catch(() => []);
    if (closing.some((e) => (e.nextRetry || 0) <= now)) this.scheduleSfuClose();
    if (this.peers().length === 0) {
      const emptySince = await this.ctx.storage.get("emptySince").catch(() => null);
      if (emptySince && now - emptySince >= EMPTY_ROOM_TTL_MS) {
        await this.loadPendingUsage().catch(() => {});
        if (closing.length || this.pendingUsageUnits > 0) {
          // انقضای اتاق خالی pending مصرف و دفتر closing را دور نمی‌اندازد؛
          // اول بیرون قفل flush/بستن انجام و انقضا کمی عقب می‌افتد.
          await this.ctx.storage.put("emptySince",
            now - EMPTY_ROOM_TTL_MS + 60000).catch(() => {});
          this.defer(async () => {
            await this.flushUsage().catch(() => false);
            await this.processClosingTracks().catch(() => {});
            await this.scheduleNextAlarm().catch(() => {});
          });
        } else {
          await this.ctx.storage.deleteAll();
          this.ownerClaimUid = null;
          this._closingCache = [];
          return;
        }
      }
    }
    await this.scheduleNextAlarm();
  }

  rateOk(att, field, limit, windowMs) {
    const now = Date.now();
    const times = (att[field] || []).filter((t) => now - t < windowMs);
    if (times.length >= limit) return null;
    times.push(now);
    return times;
  }
  // dedup سرور چت/DM بر اساس فرستنده و mid: retry همان پیام دوباره
  // در تاریخچه ثبت یا پخش نمی‌شود. حافظه‌ای و محدود است؛ بعد از restart
  // نمونه، تاریخچه‌ی ذخیره‌شده هم در مسیر چت چک می‌شود.
  chatSeenBefore(from, mid) {
    const now = Date.now();
    const key = from + "|" + mid;
    if (this._chatSeen.has(key)) return true;
    this._chatSeen.set(key, now);
    if (this._chatSeen.size > 1024) {
      for (const [k, v] of this._chatSeen) {
        if (now - v > 3600000) this._chatSeen.delete(k);
      }
      while (this._chatSeen.size > 1024) {
        this._chatSeen.delete(this._chatSeen.keys().next().value);
      }
    }
    return false;
  }
  // سقف کنترل‌های میزبان روی تازه‌ترین attachment اعمال می‌شود.
  hostRate(ws, att) {
    const fresh = this.freshPeer(ws);
    if (!fresh || !this.canControl(fresh)) {
      this.send(ws, { type: "forbidden" });
      return null;
    }
    const times = this.rateOk(fresh, "hostTimes", 60, 60000);
    if (!times) { this.send(ws, { type: "rate-limited" }); return null; }
    return this.patchAttachment(ws, { hostTimes: times });
  }

  async webSocketMessage(ws, raw) {
    const att0 = ws.deserializeAttachment();
    const socketId = (att0 && att0.id) || "unknown";
    if (typeof raw !== "string" || raw.length > 16384) {
      if (!this.preQueueRate("sock:" + socketId + ":bad", 20, 60000)) return;
      return this._wsMessageInner(ws, raw);
    }
    let type = null;
    try { type = JSON.parse(raw).type; } catch (e) { /* در inner رد می‌شود */ }
    const KNOWN = ["join", "ping", "chat", "dm", "e2ee-epoch", "e2ee-request",
      "e2ee-ack",
      "reaction", "hand", "state", "typing", "settings", "lock", "transfer-host",
      "kick", "unban", "set-password"];
    // rate limit درون‌حافظه‌ای per-socket پیش از auth و پیش از صف قفل؛
    // سیل پیام ناشناخته/خراب هم سطل جدا دارد و به auth نمی‌رسد.
    if (!this.preQueueRate("sock:" + socketId + ":all", 240, 60000)) {
      if (KNOWN.includes(type)) this.send(ws, { type: "rate-limited" });
      return;
    }
    if (!KNOWN.includes(type)) {
      this.preQueueRate("sock:" + socketId + ":unknown", 20, 60000);
      return;
    }
    const typeLimit = type === "join" ? 10 :
      type === "ping" ? 30 :
      ["chat", "dm", "e2ee-epoch", "e2ee-request", "e2ee-ack"].includes(type) ? 90 :
      ["state", "reaction", "hand"].includes(type) ? 120 : 90;
    if (!this.preQueueRate("sock:" + socketId + ":" + type, typeLimit, 60000)) {
      this.send(ws, { type: "rate-limited" });
      return;
    }
    if (["join", "settings", "lock", "transfer-host", "kick", "unban",
         "set-password"].includes(type)) {
      try {
        return await this.withLock(() => this._wsMessageInner(ws, raw),
          { deadline: Date.now() + LOCK_OP_DEADLINE_MS });
      } catch (e) {
        if (e && (e.code === "queue-full" || e.code === "deadline-exceeded")) {
          this.send(ws, { type: "rate-limited" });
          return;
        }
        throw e;
      }
    }
    return this._wsMessageInner(ws, raw);
  }

  async _wsMessageInner(ws, raw) {
    if (typeof raw !== "string" || raw.length > 16384) { ws.close(1009, "too big"); return; }
    let msg;
    try { msg = JSON.parse(raw); } catch (e) { return; }
    if (!isPlainObject(msg) || typeof msg.type !== "string") return;
    let att = ws.deserializeAttachment();
    if (!att || att.gone) return;

    if (msg.type === "join" && att.name === null) {
      if (!att.uid) { this.send(ws, { type: "unauthorized" }); ws.close(4401, "unauthorized"); return; }
      if (att.deadline && Date.now() > att.deadline) { ws.close(1013, "join timeout"); return; }
      const uidPeers = this.peers()
        .filter((p) => String(p.att.uid) === String(att.uid)).length;
      const uidJoining = this.joiningUids.get(String(att.uid)) || 0;
      if (uidPeers + uidJoining >= MAX_PEERS_PER_UID) {
        this.send(ws, { type: "full", max: MAX_PEERS_PER_UID, perUid: true });
        ws.close(1013, "per-uid cap");
        return;
      }
      // رزرو هم‌زمان پیش از هر await: نفر نهم در ورود هم‌زمان هم رد می‌شود.
      if (this.peers().length + this.joining.size >= MAX_PEERS) {
        this.send(ws, { type: "full", max: MAX_PEERS });
        ws.close(1013, "room full");
        return;
      }
      this.joining.add(att.id);
      this.joiningUids.set(String(att.uid), uidJoining + 1);
      const claimedOwnerSlot = !this.ownerClaimUid;
      if (claimedOwnerSlot) this.ownerClaimUid = att.uid;
      let joinedOk = false;
      try {
        const emptySince = await this.ctx.storage.get("emptySince");
        const expired = emptySince && Date.now() - emptySince >= EMPTY_ROOM_TTL_MS &&
          this.peers().length === 0;
        if (expired) {
          const closing = await this.loadClosing().catch(() => []);
          await this.loadPendingUsage().catch(() => {});
          if (!closing.length && !(this.pendingUsageUnits > 0)) {
            await this.ctx.storage.deleteAll();
            this._closingCache = [];
            this.ownerClaimUid = att.uid;
          }
        }
        // لغو دسترسی بین upgrade و join قطعی است؛ خطای گذرا ورود تازه را
        // موقت رد می‌کند، نه اینکه کاربر را لغوشده اعلام کند.
        const authR = await authCall(this.env, "/auth/user-get",
          { uid: String(att.uid) });
        const authUser = authR.data && authR.data.user;
        if (!authR.ok && authR.transient) {
          this.send(ws, { type: "auth-unavailable" });
          ws.close(1013, "auth unavailable");
          return;
        }
        if (!authR.ok || !authUser || authUser.status !== "approved") {
          this.send(ws, { type: "unauthorized" });
          ws.close(4401, "unauthorized");
          return;
        }
        let ownerUid = await this.ctx.storage.get("ownerUid");
        const bans = (await this.ctx.storage.get("bans")) || [];
        if (bans.some((b) => String(b.uid) === String(att.uid))) {
          this.send(ws, { type: "banned" });
          ws.close(4403, "banned");
          return;
        }
        let isNewOwner = !ownerUid && this.ownerClaimUid === att.uid;
        for (let wait = 0; !ownerUid && !isNewOwner && wait < 20; wait++) {
          await new Promise((r) => setTimeout(r, 60));
          ownerUid = await this.ctx.storage.get("ownerUid");
          if (!ownerUid && !this.ownerClaimUid) {
            this.ownerClaimUid = att.uid;
            isNewOwner = true;
          } else if (!ownerUid && this.ownerClaimUid === att.uid) {
            isNewOwner = true;
          }
        }
        const settings = isNewOwner ? sanitizeSettings(msg.settings) : await this.getSettings();
        const isOwner = isNewOwner || String(ownerUid || "") === String(att.uid);
        const isAdmin = this.isAdminUid(att.uid);
        const joinPassword = typeof msg.password === "string" ? msg.password : "";
        if (isNewOwner) {
          settings.hasPassword = !!joinPassword;
          if (joinPassword && joinPassword.length < PW_MIN_LEN) {
            this.send(ws, { type: "password-too-short" });
            ws.close(4004, "password");
            return;
          }
          if (joinPassword.length > PW_MAX_LEN) {
            this.send(ws, { type: "password-too-long" });
            ws.close(4004, "password");
            return;
          }
        } else {
          const pwHash = await this.ctx.storage.get("pwHash");
          settings.hasPassword = !!(settings.hasPassword || pwHash);
          // تصمیم صریح قفل: مالک و مدیر از قفل رد می‌شوند؛ مهمان نه،
          // حتی اگر مالک/مدیر داخل اتاق حاضر باشد.
          if (settings.locked && !isOwner && !isAdmin) {
            this.send(ws, { type: "locked" });
            ws.close(1013, "room locked");
            return;
          }
          if (this.peers().length >= settings.maxPeers) {
            this.send(ws, { type: "full", max: settings.maxPeers });
            ws.close(1013, "room full");
            return;
          }
          if (settings.hasPassword && !isOwner && !isAdmin) {
            if (!pwHash) {
              this.send(ws, { type: "password-broken" });
              ws.close(4004, "password");
              return;
            }
            if (!joinPassword) {
              this.send(ws, { type: "password-needed", needed: true });
              ws.close(4004, "password");
              return;
            }
            if (joinPassword.length > PW_MAX_LEN) {
              this.send(ws, { type: "password-too-long", needed: true });
              ws.close(4004, "password");
              return;
            }
            const src = "uid:" + String(att.uid);
            const reserve = await this.pwReserve(src);
            if (reserve.blocked) {
              this.send(ws, { type: "password-rate", needed: true,
                retryAfterMs: reserve.retryAfterMs });
              ws.close(4004, "password");
              return;
            }
            const pwOk = await this.checkRoomPassword(joinPassword, true);
            if (!pwOk) {
              this.send(ws, { type: "password-wrong", needed: true });
              ws.close(4004, "password");
              return;
            }
            await this.pwRefund(src, reserve.ts);
          }
        }
        if (msg.chatOnly && !settings.chatOn) {
          this.send(ws, { type: "chat-off-join" });
          ws.close(1013, "chat off");
          return;
        }
        const units = await this.usageUnits();
        if (!msg.chatOnly && (units === null || units >= USAGE_CAP_UNITS)) {
          this.send(ws, { type: "usage-cap" });
          ws.close(1013, "usage cap");
          return;
        }
        const pub = await validatePub(msg.pub);
        // بخش نهایی بدون await: سقف اتاق/per-uid و ثبت عضویت اتمیک است.
        const freshJoin = ws.deserializeAttachment();
        if (!freshJoin || freshJoin.gone || freshJoin.name !== null) return;
        att = freshJoin;
        const others = this.peers();
        if (others.length >= settings.maxPeers) {
          this.send(ws, { type: "full", max: settings.maxPeers });
          ws.close(1013, "room full");
          return;
        }
        if (others.filter((p) => String(p.att.uid) === String(att.uid)).length >=
            MAX_PEERS_PER_UID) {
          this.send(ws, { type: "full", max: MAX_PEERS_PER_UID, perUid: true });
          ws.close(1013, "per-uid cap");
          return;
        }
        if (settings.locked && !isOwner && !isAdmin) {
          this.send(ws, { type: "locked" });
          ws.close(1013, "room locked");
          return;
        }
        const name = cleanName(msg.name || att.tgName || "", 24) || "Guest";
        const existingHost = others.find((p) => p.att.host && this.canControl(p.att));
        const staleHosts = others.filter((p) => p.att.host &&
          (!this.canControl(p.att) || (isOwner && p.att.id !== att.id)));
        const eligible = !msg.chatOnly && (isOwner || isAdmin);
        const isHost = eligible && (isOwner || !existingHost);
        const now = Date.now();
        const plain = !!msg.plain || !pub;
        for (const stale of staleHosts) {
          this.patchAttachment(stale.ws, { host: false });
        }
        const mine = this.patchAttachment(ws, {
          name, token: crypto.randomUUID(), tokenExp: now + TOKEN_TTL_MS,
          prevToken: null, prevTokenExp: 0,
          host: isHost, isOwner, joinedAt: now, lastAccrue: now, lastPing: now,
          lastAuthCheck: now, lastAuthOkAt: now, authFailSince: 0, deadline: 0,
          chatOnly: !!msg.chatOnly, pub, plain,
          state: { micOn: false, camOn: false, audioOnly: false,
                   sharing: false, e2ee: false, plain, chatOnly: !!msg.chatOnly },
        });
        if (!mine) return;
        this.noteMembership();
        await this.ctx.storage.delete("emptySince");
        if (isNewOwner) {
          await this.ctx.storage.put("ownerUid", att.uid);
          if (joinPassword) {
            const res = await this.setRoomPassword(joinPassword);
            settings.hasPassword = !!(res.ok && res.hasPassword);
          } else {
            await this.ctx.storage.delete("pwHash");
            settings.hasPassword = false;
          }
          await this.saveSettings(settings);
        }
        if (isHost) await this.ctx.storage.put("hostId", att.id);
        else if (staleHosts.length && !existingHost) {
          await this.ctx.storage.delete("hostId");
        }
        const history = sanitizeChatHistory(
          await this.ctx.storage.get("chat").catch(() => null));
        const freshMine = this.freshPeer(ws) || mine;
        this.send(ws, {
          type: "welcome", id: att.id, token: freshMine.token,
          host: !!freshMine.host, history,
          uid: att.uid, joinedAt: now,
          hostId: freshMine.host ? att.id :
            (existingHost ? existingHost.att.id : null),
          ownerUid: isNewOwner ? att.uid : ownerUid || null,
          bans: this.canControl(freshMine) ? bans : [],
          usage: (isOwner || isAdmin) ? this.usageInfo(units) : null,
          locked: settings.locked, settings,
          peers: this.peers().filter((p) => p.att.id !== att.id)
            .map((p) => this.publicPeer(p.att)),
        });
        joinedOk = true;
        this.broadcast({ type: "peer-joined", peer: this.publicPeer(freshMine) }, att.id);
        if (isHost && existingHost && existingHost.att.id !== att.id) {
          this.broadcast({ type: "host-changed", hostId: att.id, name });
        }
        await this.scheduleNextAlarm();
        return;
      } finally {
        this.joining.delete(att.id);
        const left = (this.joiningUids.get(String(att.uid)) || 1) - 1;
        if (left > 0) this.joiningUids.set(String(att.uid), left);
        else this.joiningUids.delete(String(att.uid));
        if (!joinedOk && this.ownerClaimUid === att.uid) {
          const storedOwner = await this.ctx.storage.get("ownerUid").catch(() => null);
          if (!storedOwner) this.ownerClaimUid = null;
        }
      }
    }

    if (att.name === null) return;
    const FORCE_AUTH = ["chat", "dm", "e2ee-epoch", "e2ee-request", "e2ee-ack",
      "settings",
      "lock", "set-password", "transfer-host", "kick", "unban"];
    const CACHED_AUTH = ["state", "reaction", "hand"];
    if (FORCE_AUTH.includes(msg.type) || CACHED_AUTH.includes(msg.type)) {
      const checked = await this.ensureAuthorized(
        ws, att, FORCE_AUTH.includes(msg.type));
      if (!checked) return;
      att = checked;
    }

    if (msg.type === "ping") {
      const now = Date.now();
      const fresh0 = this.freshPeer(ws);
      if (!fresh0) return;
      const pingTimes = this.rateOk(fresh0, "pingTimes", 20, 60000);
      if (!pingTimes || (fresh0.lastPing && now - fresh0.lastPing < 5000)) {
        this.send(ws, { type: "ping-rate" });
        return;
      }
      const checked = await this.ensureAuthorized(ws, fresh0, false);
      if (!checked) return;
      const claimed = this.claimUsage(ws, now);
      if (claimed > 0) await this.accrueUnits(claimed);
      const usage = await this.usageUnitsDetailed();
      const fresh1 = this.freshPeer(ws);
      if (!fresh1) return;
      let usageFailSince = 0;
      if (usage.units === null) {
        usageFailSince = fresh1.usageFailSince || now;
        if (!fresh1.chatOnly && now - usageFailSince > USAGE_TRANSIENT_GRACE_MS) {
          await this.evictPeer(ws, fresh1, "usage-cap", 1013);
          return;
        }
      } else if (!fresh1.chatOnly && usage.units >= USAGE_CAP_UNITS) {
        await this.evictPeer(ws, fresh1, "usage-cap", 1013);
        return;
      }
      // توکن عضویت در ping تازه می‌شود؛ توکن قبلی ده دقیقه مهلت دارد تا
      // درخواست رسانه‌ی در حال انجام با چرخش توکن نشکند.
      const rotateToken = !fresh1.tokenExp ||
        fresh1.tokenExp - now < 60 * 60 * 1000;
      const fresh = this.patchAttachment(ws, Object.assign(
        { lastPing: now, pingTimes, usageFailSince },
        rotateToken ? {
          prevToken: fresh1.token || null,
          prevTokenExp: now + 10 * 60 * 1000,
          token: crypto.randomUUID(),
          tokenExp: now + TOKEN_TTL_MS,
        } : {}));
      if (!fresh) return;
      const settings = await this.getSettings();
      const fresh2 = this.freshPeer(ws);
      if (!fresh2) return;
      this.send(ws, { type: "sync", settings, locked: settings.locked,
        token: rotateToken ? fresh.token : undefined,
        tokenExp: fresh.tokenExp,
        hostId: (await this.ctx.storage.get("hostId")) || null,
        bans: this.canControl(fresh2) ? ((await this.ctx.storage.get("bans")) || []) : [],
        usage: (fresh2.isOwner || this.isAdminUid(fresh2.uid))
          ? this.usageInfo(usage.units) : null,
        peers: this.peers().filter((p) => p.att.id !== att.id)
          .map((p) => this.publicPeer(p.att)) });
      return;
    }

    if (msg.type === "chat") {
      // mid اجباری است و plain فقط از فرستنده‌ی plain پذیرفته می‌شود؛
      // فرستنده‌ی رمزنگاری‌شده متن باز و فرستنده‌ی plain ciphertext نمی‌فرستد.
      const mid = typeof msg.mid === "string" &&
        /^[A-Za-z0-9_-]{8,64}$/.test(msg.mid) ? msg.mid : null;
      if (!mid) { this.send(ws, { type: "chat-rejected" }); return; }
      if (!(await this.getSettings()).chatOn) {
        this.send(ws, { type: "chat-off" });
        return;
      }
      const fresh = this.freshPeer(ws);
      if (!fresh) return;
      let entry;
      if (fresh.plain) {
        if (msg.iv !== undefined || msg.ct !== undefined ||
            msg.epoch !== undefined) {
          this.send(ws, { type: "chat-rejected" });
          return;
        }
        const text = msg.voice
          ? (typeof msg.text === "string" ? msg.text.trim().slice(0, 200000) : "")
          : cleanChatText(msg.text);
        if (!text) return;
        entry = { from: fresh.id, name: fresh.name, text, plain: true, voice: !!msg.voice, mid,
          ts: Date.now() };
      } else {
        if (msg.text !== undefined || msg.plain) {
          this.send(ws, { type: "chat-rejected" });
          return;
        }
        const iv = typeof msg.iv === "string" ? msg.iv : "";
        const ct = typeof msg.ct === "string" ? msg.ct : "";
        if (!canonicalB64u(iv, 12) || !canonicalB64u(ct) ||
            ct.length < 23 || ct.length > (msg.voice ? 200000 : 2000)) return;
        if (!Number.isInteger(msg.epoch) || msg.epoch < 0) {
          this.send(ws, { type: "chat-rejected" });
          return;
        }
        entry = { from: fresh.id, name: fresh.name, iv, ct, voice: !!msg.voice,
          epoch: msg.epoch >>> 0, mid, ts: Date.now() };
      }
      if (this.chatSeenBefore(fresh.id, mid)) return; // retry تکراری
      const times = this.rateOk(fresh, "chatTimes", 20, 60000);
      if (!times) { this.send(ws, { type: "chat-rate" }); return; }
      if (!this.patchAttachment(ws, { chatTimes: times })) return;
      // append تاریخچه سریال است تا چت‌های هم‌زمان هم را پاک نکنند؛
      // سقف هم تعدادی است هم بایتی. پیش از append وضعیت تازه بازبینی می‌شود.
      const append = async () => {
        const sender = this.freshPeer(ws);
        if (!sender || !!sender.plain !== !!entry.plain) return;
        if (!(await this.getSettings()).chatOn) return;
        entry.name = sender.name;
        const stored = sanitizeChatHistory(
          await this.ctx.storage.get("chat").catch(() => null));
        if (!entry.voice && stored.some((h) => h && h.from === entry.from &&
            h.mid === entry.mid)) return;
        let history = entry.voice ? stored : stored.concat(entry).slice(-100);
        const enc = new TextEncoder();
        while (history.length > 1 &&
               enc.encode(JSON.stringify(history)).length > MAX_CHAT_HISTORY_BYTES) {
          history.shift();
        }
        await this.ctx.storage.put("chat", history);
        this.broadcast(Object.assign({ type: "chat" }, entry));
      };
      const run = this._chatLock.then(append, append);
      this._chatLock = run.then(() => {}, () => {});
      await run;
      return;
    }

    if (msg.type === "dm") {
      const mid = typeof msg.mid === "string" &&
        /^[A-Za-z0-9_-]{8,64}$/.test(msg.mid) ? msg.mid : null;
      if (!mid || msg.text !== undefined || msg.plain) {
        this.send(ws, { type: "dm-unavailable" });
        return;
      }
      if (!(await this.getSettings()).chatOn) {
        this.send(ws, { type: "chat-off" });
        return;
      }
      const bans = (await this.ctx.storage.get("bans")) || [];
      const banned = (uid) => bans.some((b) => String(b.uid) === String(uid));
      // بعد از هر await، فرستنده و گیرنده از تازه‌ترین attachment خوانده
      // می‌شوند؛ اخراج/plainشدن وسط راه پیام را زنده نمی‌کند.
      const sender = this.freshPeer(ws);
      const target = typeof msg.to === "string" && sender && msg.to !== sender.id
        ? this.peers().find((p) => p.att.id === msg.to) : null;
      if (!sender || !target || banned(sender.uid) || banned(target.att.uid) ||
          sender.plain || !sender.pub || target.att.plain || !target.att.pub) {
        this.send(ws, { type: "dm-unavailable" });
        return;
      }
      const iv = typeof msg.iv === "string" ? msg.iv : "";
      const ct = typeof msg.ct === "string" ? msg.ct : "";
      // ویس شخصی تکه‌تکه می‌آید و هر تکه از پیام متنی بزرگ‌تر است؛
      // سقف بزرگ فقط برای تکه‌ی ویس است، متن شخصی همان سقف قبلی را دارد.
      if (!canonicalB64u(iv, 12) || !canonicalB64u(ct) ||
          ct.length < 23 || ct.length > (msg.voice ? 20000 : 2000)) {
        this.send(ws, { type: "dm-unavailable" });
        return;
      }
      if (this.chatSeenBefore(sender.id, mid)) return; // retry تکراری
      const times = this.rateOk(sender, "chatTimes", 20, 60000);
      if (!times) { this.send(ws, { type: "chat-rate" }); return; }
      if (!this.patchAttachment(ws, { chatTimes: times })) return;
      const targetFresh = this.peers().find((p) => p.att.id === target.att.id);
      if (!targetFresh || targetFresh.att.plain || !targetFresh.att.pub) {
        this.send(ws, { type: "dm-unavailable" });
        return;
      }
      const entry = { type: "dm", dm: true, from: sender.id, name: sender.name,
        to: targetFresh.att.id, toName: targetFresh.att.name, iv, ct, mid,
        voice: !!msg.voice, ts: Date.now() };
      this.send(targetFresh.ws, entry);
      this.send(ws, entry);
      return;
    }

    if (msg.type === "e2ee-epoch") {
      const fresh = this.freshPeer(ws);
      if (!fresh || !fresh.pub || fresh.plain) return;
      if (typeof msg.to !== "string" || msg.to === fresh.id) return;
      if (!Number.isInteger(msg.epoch) || msg.epoch < 0) return;
      // سقف seq سرور: نه seq نجومی، نه پرش بزرگ که seqهای آینده را بسوزاند.
      if (!Number.isInteger(msg.seq) || msg.seq < 1 ||
          msg.seq > MAX_EPOCH_SEQ ||
          msg.seq > (fresh.lastEpochSeq || 0) + MAX_EPOCH_SEQ_JUMP) return;
      const iv = typeof msg.iv === "string" ? msg.iv : "";
      const ct = typeof msg.ct === "string" ? msg.ct : "";
      // کلید دوره دقیقاً ۳۲ بایت + برچسب GCM شانزده‌بایتی = ۶۴ نویسه؛
      // بسته‌ی کلید کوتاه اصلاً relay نمی‌شود.
      if (!canonicalB64u(iv, 12) || ct.length !== 64 ||
          !canonicalB64u(ct, 48)) return;
      const target = this.peers().find((p) => p.att.id === msg.to);
      if (!target || !target.att.pub || target.att.plain) return;
      const rh = typeof msg.rh === "string" &&
        /^[A-Za-z0-9_-]{8,64}$/.test(msg.rh) ? msg.rh : null;
      const level = Number.isInteger(msg.level) && msg.level >= 0 &&
        msg.level <= 100000 ? msg.level : 0;
      if (this.distributorId() !== fresh.id) {
        // جایگزین فقط بعد از مهلت کلاینت (۶ ثانیه از اولین تغییر عضویت
        // بی‌چرخش) یا درخواستِ کهنه‌شده‌ی ۳ ثانیه‌ای relay می‌شود؛
        // درخواست کلاینت در مهلت منهای ۳ ثانیه می‌آید تا این گیت باز شود.
        const nowMs = Date.now();
        const sinceReq = nowMs - (this._lastEpochRequestAt || 0);
        const pendingAge = this._epochPendingSince
          ? nowMs - this._epochPendingSince : -1;
        const agedRequest = sinceReq >= 3000 && sinceReq < 90000;
        const agedPending = pendingAge >= 6000 && pendingAge < 90000;
        if (!agedRequest && !agedPending) return;
      }
      let isNewRotation = false;
      const patched = this.patchAttachment(ws, (cur) => {
        if (!cur.pub || cur.plain || msg.seq < (cur.lastEpochSeq || 0) ||
            msg.seq > (cur.lastEpochSeq || 0) + MAX_EPOCH_SEQ_JUMP) return null;
        const times = this.rateOk(cur, "epochTimes", 120, 60000);
        if (!times) return null;
        let rotationTimes = cur.rotationTimes || [];
        isNewRotation = msg.seq > (cur.lastEpochSeq || 0);
        if (isNewRotation) {
          rotationTimes = this.rateOk(cur, "rotationTimes", 12, 60000);
          if (!rotationTimes) return null;
        }
        return { epochTimes: times, rotationTimes, lastEpochSeq: msg.seq };
      });
      if (!patched) return;
      const targetFresh = this.peers().find((p) => p.att.id === msg.to);
      if (!targetFresh || !targetFresh.att.pub || targetFresh.att.plain) return;
      if (isNewRotation) {
        this._lastRotationAt = Date.now();
        this._lastRotationVersion = this.noteMembership();
      }
      this.send(targetFresh.ws, { type: "e2ee-epoch", from: fresh.id,
        fromUid: fresh.uid, epoch: msg.epoch >>> 0, seq: msg.seq, iv, ct, rh,
        level });
      return;
    }

    if (msg.type === "e2ee-ack") {
      // تأیید رسیدن کلید دوره به توزیع‌کننده؛ سرور فقط relay می‌کند تا
      // توزیع‌کننده بسته‌ی گم‌شده را تا تأیید همه دوباره بفرستد.
      const fresh = this.freshPeer(ws);
      if (!fresh || !fresh.pub || fresh.plain) return;
      if (typeof msg.to !== "string" || msg.to === fresh.id) return;
      if (!Number.isInteger(msg.epoch) || msg.epoch < 0) return;
      const target = this.peers().find((p) => p.att.id === msg.to);
      if (!target || !target.att.pub || target.att.plain) return;
      const times = this.rateOk(fresh, "ackTimes", 120, 60000);
      if (!times) return;
      if (!this.patchAttachment(ws, { ackTimes: times })) return;
      const targetFresh = this.peers().find((p) => p.att.id === msg.to);
      if (!targetFresh || !targetFresh.att.pub || targetFresh.att.plain) return;
      const rh = typeof msg.rh === "string" &&
        /^[A-Za-z0-9_-]{8,64}$/.test(msg.rh) ? msg.rh : null;
      const level = Number.isInteger(msg.level) && msg.level >= 0 &&
        msg.level <= 100000 ? msg.level : 0;
      this.send(targetFresh.ws, { type: "e2ee-ack", from: fresh.id,
        fromUid: fresh.uid, epoch: msg.epoch >>> 0, rh, level });
      return;
    }

    if (msg.type === "e2ee-request") {
      const fresh = this.freshPeer(ws);
      if (!fresh || !fresh.pub || fresh.plain) return;
      const times = this.rateOk(fresh, "requestTimes", 2, 60000);
      if (!times) return;
      if (!this.patchAttachment(ws, { requestTimes: times })) return;
      const now = Date.now();
      const version = this.noteMembership();
      // چرخش اجباری مکرر: برای هر نسخه‌ی عضویت فقط یک درخواست پخش می‌شود؛
      // بازیابی بدون تغییر عضویت سقف کمتر و بودجه‌ی جدا دارد.
      this._epochRequestTimes = this._epochRequestTimes
        .filter((t) => now - t < 60000);
      if (this._epochRequestTimes.length >= 6) return;
      if (now - this._lastEpochRequestAt < 5000) return;
      if (version === this._lastEpochRequestVersion &&
          now - this._lastEpochRequestAt < 60000) return;
      if (version === this._lastRotationVersion &&
          this._lastEpochRequestVersion === version &&
          now - this._lastRotationAt < 60000) return;
      this._lastEpochRequestAt = now;
      this._lastEpochRequestFrom = fresh.id;
      this._lastEpochRequestVersion = version;
      this._epochRequestTimes.push(now);
      this.broadcast({ type: "e2ee-request", from: fresh.id }, fresh.id);
      return;
    }

    if (msg.type === "reaction") {
      if (!REACTIONS.includes(msg.emoji)) return;
      const fresh = this.freshPeer(ws);
      if (!fresh) return;
      const times = this.rateOk(fresh, "reactTimes", 30, 60000);
      if (!times) return;
      if (!this.patchAttachment(ws, { reactTimes: times })) return;
      this.broadcast({ type: "reaction", from: fresh.id, name: fresh.name,
        emoji: msg.emoji });
      return;
    }

    if (msg.type === "typing") {
      const fresh = this.freshPeer(ws);
      if (!fresh) return;
      this.broadcast({ type: "typing", from: fresh.id, name: fresh.name }, fresh.id);
      return;
    }

    if (msg.type === "hand") {
      const fresh = this.freshPeer(ws);
      if (!fresh) return;
      const times = this.rateOk(fresh, "handTimes", 30, 60000);
      if (!times) return;
      const up = !!msg.up;
      if (!this.patchAttachment(ws, { handUp: up, handTimes: times })) return;
      this.broadcast({ type: "hand", from: fresh.id, name: fresh.name, up });
      return;
    }

    if (msg.type === "state") {
      const fresh = this.freshPeer(ws);
      if (!fresh) return;
      const times = this.rateOk(fresh, "stateTimes", 30, 60000);
      if (!times) return;
      const s = msg.state || {};
      const plain = !!s.plain || !fresh.pub;
      const state = {
        micOn: !fresh.chatOnly && !!s.micOn,
        camOn: !fresh.chatOnly && !!s.camOn,
        audioOnly: !!s.audioOnly,
        sharing: !fresh.chatOnly && !!s.sharing,
        e2ee: !plain && !!s.e2ee, plain,
        chatOnly: !!fresh.chatOnly,
      };
      const patched = this.patchAttachment(ws,
        { state, plain, stateTimes: times });
      if (!patched) return;
      if (!!fresh.plain !== plain) this.noteMembership();
      this.broadcast({ type: "peer-state", id: fresh.id, state, plain,
        pub: patched.pub || null }, fresh.id);
      return;
    }

    if (msg.type === "settings" || msg.type === "lock") {
      att = this.hostRate(ws, att); if (!att) return;
      const patch = msg.type === "lock" ? { locked: !!msg.locked } : msg.settings;
      const current = await this.getSettings();
      const merged = sanitizeSettings(patch, current);
      // سقف نفرات زیر تعداد حاضران پایین نمی‌آید؛ وگرنه نمایش تنظیمات
      // با وضعیت واقعی اتاق ناسازگار می‌شود و کسی هم بیرون نمی‌افتد.
      merged.maxPeers = Math.max(merged.maxPeers,
        Math.min(MAX_PEERS, this.peers().length));
      merged.hasPassword = !!(current.hasPassword ||
        (await this.ctx.storage.get("pwHash")));
      const fresh = this.freshPeer(ws);
      if (!fresh || !this.canControl(fresh)) {
        this.send(ws, { type: "forbidden" });
        return;
      }
      const settings = await this.saveSettings(merged);
      this.broadcast({ type: "room-settings", settings });
      this.broadcast({ type: "room-locked", locked: settings.locked });
      return;
    }

    if (msg.type === "set-password") {
      att = this.hostRate(ws, att); if (!att) return;
      if (typeof msg.password !== "string") {
        this.send(ws, { type: "password-too-short" });
        return;
      }
      const res = await this.setRoomPassword(msg.password);
      if (!res.ok) { this.send(ws, { type: res.error || "password-too-short" }); return; }
      const current = await this.getSettings();
      current.hasPassword = res.hasPassword;
      const settings = await this.saveSettings(current);
      this.broadcast({ type: "room-settings", settings });
      this.send(ws, { type: "password-set", hasPassword: res.hasPassword });
      if (res.hasPassword) {
        const ownerUid = await this.ctx.storage.get("ownerUid");
        for (const p of this.peers()) {
          const isOwner = ownerUid && String(p.att.uid) === String(ownerUid);
          if (!isOwner && !this.isAdminUid(p.att.uid)) {
            await this.evictPeer(p.ws, p.att, "password-changed", 4004);
          }
        }
      }
      return;
    }

    if (msg.type === "transfer-host") {
      att = this.hostRate(ws, att); if (!att) return;
      if (typeof msg.id !== "string" || msg.id === att.id) return;
      const target = this.peers().find((p) => p.att.id === msg.id);
      if (!target || !this.hostEligible(target.att)) {
        this.send(ws, { type: "forbidden" });
        return;
      }
      // جابه‌جایی host در یک بخش هم‌زمان و با patch محدود انجام می‌شود تا
      // پیام هم‌زمان دیگری دو host نسازد یا host قبلی را زنده نکند.
      for (const p of this.peers()) {
        if (p.att.host && p.att.id !== target.att.id) {
          this.patchAttachment(p.ws, { host: false });
        }
      }
      const patchedTarget = this.patchAttachment(target.ws, (fresh) =>
        this.hostEligible(fresh) ? { host: true } : null);
      if (!patchedTarget) { this.send(ws, { type: "forbidden" }); return; }
      this.noteMembership();
      await this.ctx.storage.put("hostId", target.att.id);
      this.broadcast({ type: "host-changed", hostId: target.att.id,
        name: patchedTarget.name });
      return;
    }

    if (msg.type === "kick") {
      att = this.hostRate(ws, att); if (!att) return;
      if (typeof msg.id !== "string" || msg.id === att.id) return;
      const target0 = this.peers().find((p) => p.att.id === msg.id);
      if (!target0) return;
      const ownerUid = await this.ctx.storage.get("ownerUid");
      if (ownerUid && String(target0.att.uid) === String(ownerUid)) return;
      let bans = (await this.ctx.storage.get("bans")) || [];
      const sender = this.freshPeer(ws);
      const target = this.peers().find((p) => p.att.id === msg.id);
      if (!sender || !this.canControl(sender) || !target) {
        this.send(ws, { type: "forbidden" });
        return;
      }
      if (target.att.uid &&
          !bans.some((b) => String(b.uid) === String(target.att.uid))) {
        bans = bans.concat([{ uid: String(target.att.uid), name: target.att.name }]).slice(-100);
        await this.ctx.storage.put("bans", bans);
      }
      const victims = target.att.uid
        ? this.peers().filter((p) => String(p.att.uid) === String(target.att.uid))
        : [target];
      for (const v of victims) {
        await this.evictPeer(v.ws, v.att, "kicked", 4001);
      }
      this.send(ws, { type: "bans", bans });
      return;
    }

    if (msg.type === "unban") {
      att = this.hostRate(ws, att); if (!att) return;
      const uid = String(msg.uid || "");
      let bans = (await this.ctx.storage.get("bans")) || [];
      const sender = this.freshPeer(ws);
      if (!sender || !this.canControl(sender)) {
        this.send(ws, { type: "forbidden" });
        return;
      }
      bans = bans.filter((b) => String(b.uid) !== uid);
      await this.ctx.storage.put("bans", bans);
      this.send(ws, { type: "bans", bans });
      return;
    }
  }

  async webSocketClose(ws) {
    return this.withLock(() => this._webSocketCloseInner(ws), { bypassCap: true });
  }
  async _webSocketCloseInner(ws) {
    const att = ws.deserializeAttachment();
    if (!att) return;
    if (att.name === null) {
      this.patchAttachment(ws, { gone: true });
      this.forgetSocketRates(att.id);
      await this.scheduleNextAlarm();
      return;
    }
    const claimed = this.claimUsage(ws, Date.now());
    const gone = this.markGone(ws);
    if (!gone) return; // evict قبلاً peer-left را فرستاده است
    await this.queueClosingForPeer(gone);
    if (claimed > 0) await this.accrueUnits(claimed);
    this.forgetSocketRates(gone.id);
    await this.afterPeerGone(gone);
    this.scheduleSfuClose();
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }
}

async function apiAuth(env, room, id, token, action, extra) {
  const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
  let res;
  try {
    res = await doFetch(env, stub, "https://room/api-auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.assign({ id, token, action }, extra || {},
        { _deadline: Date.now() + doTimeoutMs(env) })),
    });
  } catch (e) { return { ok: false, status: 503, data: { error: "do-timeout" } }; }
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok && data && data.ok, status: res.status, data: data || {} };
}

async function rateLimit(env, key, limit, windowMs) {
  try {
    const stub = env.ROOMS.get(env.ROOMS.idFromName("__ratelimit__"));
    const res = await doFetch(env, stub, "https://internal/rate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, limit, windowMs,
        _deadline: Date.now() + doTimeoutMs(env) }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    return !!data.ok;
  } catch (e) { return false; } // fail-closed: خطا یعنی رد، نه اجازه‌ی نامحدود
}

async function sfuCall(env, path, method, body, timeoutOverrideMs) {
  const timeoutMs = Math.min(Math.max(
    Number(timeoutOverrideMs) || Number(env.SFU_TIMEOUT_MS) || 10000, 10), 30000);
  const res = await fetchWithTimeout(SFU_BASE + "/apps/" + env.SFU_APP_ID + path, {
    method,
    headers: {
      Authorization: "Bearer " + env.SFU_APP_SECRET,
      "Content-Type": "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }, timeoutMs);
  if (!res) return { status: 502, data: null, error: "sfu-timeout" };
  let data = null;
  try { data = await res.json(); } catch (e) { /* پاسخ خالی */ }
  if (data !== null && !isPlainObject(data)) data = null;
  return { status: res.status, data };
}
// session یتیمی که ثبتش در اتاق شکست خورده: trackهایش inspect و force-close
// می‌شوند تا session بی‌صاحب روی SFU نماند.
async function closeOrphanSfuSession(env, sessionId) {
  const got = await sfuCall(env, "/sessions/" + sessionId, "GET", undefined, 3000);
  if (got.status < 300 && got.data && Array.isArray(got.data.tracks)) {
    const mids = got.data.tracks
      .filter((t) => t && t.status !== "inactive" && t.mid !== undefined)
      .map((t) => String(t.mid));
    if (mids.length) {
      await sfuCall(env, "/sessions/" + sessionId + "/tracks/close", "PUT",
        { tracks: mids.map((mid) => ({ mid })), force: true }, 3000);
    }
  }
}

async function handleAuth(request, env, url) {
  // Origin ناهم‌خوان در poll/me هم رد می‌شود، نه فقط POSTها.
  if (!originOk(request, url, env)) {
    return json({ error: "bad-origin" }, 403);
  }
  if (url.pathname === "/api/auth/start" && request.method === "POST") {
    const ip = await ipHash(request);
    if (!preAuthRate("authstart-ip:" + ip, 120, 600000) ||
        !(await rateLimit(env, "authstart:" + ip, 120, 600000))) {
      return json({ error: "rate-limited" }, 429);
    }
    if (!env.BOT_USERNAME || !env.AUTH_SECRET) return json({ error: "auth-not-configured" }, 503);
    const code = b64urlEncode(crypto.getRandomValues(new Uint8Array(18)));
    const r = await authCall(env, "/auth/nonce-create", { code });
    if (!r.ok) {
      return json({ error: r.status === 429 ? "rate-limited" : "auth" },
        r.status === 429 ? 429 : 503);
    }
    return json({ code, botUsername: env.BOT_USERNAME });
  }
  if (url.pathname === "/api/auth/poll" && request.method === "GET") {
    const code = url.searchParams.get("code") || "";
    if (!/^[A-Za-z0-9_-]{16,48}$/.test(code)) return json({ error: "bad-code" }, 400);
    if (!env.AUTH_SECRET) return json({ error: "auth-not-configured" }, 503);
    // اول سطل IP درون‌حافظه‌ای و DO، بعد کلید دلخواه code؛ سیل codeهای
    // تصادفی پیش از چک IP رکورد storage نمی‌سازد.
    const ip = await ipHash(request);
    if (!preAuthRate("poll-ip:" + ip, 1200, 60000) ||
        !preAuthRate("poll-code:" + code, 90, 60000) ||
        !(await rateLimit(env, "pollip:" + ip, 600, 60000)) ||
        !(await rateLimit(env, "pollcode:" + code, 90, 60000))) {
      return json({ error: "rate-limited" }, 429);
    }
    const r = await authCall(env, "/auth/nonce-claim", { code });
    if (r.status === 404) return json({ error: "unknown" }, 404);
    if (r.status === 410) return json({ error: "expired" }, 410);
    if (!r.ok) return json({ error: "auth" }, 503);
    if (r.data.status === "rejected") return json({ status: "rejected" });
    if (r.data.status !== "approved" || !r.data.user) {
      return json({ status: "pending" });
    }
    const user = r.data.user;
    const cookie = await makeSessionCookie(env, user);
    return new Response(JSON.stringify({
      status: "approved",
      user: { uid: String(user.id), name: user.name || "", username: user.username || "" },
    }), { headers: withSec({ "Content-Type": "application/json",
      "Cache-Control": "no-store", "Set-Cookie": cookie }) });
  }
  if (url.pathname === "/api/me" && request.method === "GET") {
    // سطل هش کوکی/IP پیش از getSession است؛ بعد سقف سراسری DO با IP اول.
    const ip = await ipHash(request);
    const cookieKey = await cookieBucketKey(request);
    if (!preAuthRate("me-ip:" + ip, 2400, 60000) ||
        !preAuthRate("me-cookie:" + cookieKey, 60, 60000) ||
        !(await rateLimit(env, "meip:" + ip, 1200, 60000)) ||
        !(await rateLimit(env, "me:" + cookieKey, 60, 60000))) {
      return json({ error: "rate-limited" }, 429);
    }
    const detailed = await getSessionDetailed(request, env);
    if (!detailed.session) {
      return json({ error: detailed.transient ? "auth-unavailable" : "unauthorized" },
        detailed.transient ? 503 : 401);
    }
    return json({ user: detailed.session });
  }
  if (url.pathname === "/api/auth/logout" && request.method === "POST") {
    return new Response(JSON.stringify({ ok: true }), {
      headers: withSec({ "Content-Type": "application/json", "Cache-Control": "no-store",
        "Set-Cookie": SESSION_COOKIE +
          "=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" }),
    });
  }
  return json({ error: "not-found" }, 404);
}

async function notifyAdminApproval(env, user, queue) {
  if (!env.ADMIN_TELEGRAM_ID) return;
  const label = (user.name || "بدون نام") +
    (user.username ? " (@" + user.username + ")" : "") + " — " + user.id;
  await tgApi(env, "sendMessage", {
    chat_id: env.ADMIN_TELEGRAM_ID,
    text: "درخواست ورود به خراس:\n" + label,
    reply_markup: { inline_keyboard: [[
      { text: "✅ تأیید", callback_data: "appr:" + user.id },
      { text: "❌ رد", callback_data: "rej:" + user.id },
    ]] },
  }, queue, 0); // مهم‌ترین پیام صف بدون توکن: درخواست تأیید مدیر
}

async function handleTelegramWebhook(request, env) {
  if (request.method !== "POST") return new Response("ok");
  const secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  if (!env.WEBHOOK_SECRET || !timingSafeEqual(secret, env.WEBHOOK_SECRET)) {
    return new Response("forbidden", { status: 403 });
  }
  const parsedUpdate = await readJsonBody(request, MAX_WEBHOOK_BODY_BYTES);
  if (!parsedUpdate.ok && parsedUpdate.status === 413) {
    return new Response("too large", { status: 413 });
  }
  // JSON نامعتبر: ok برمی‌گردد تا تلگرام بی‌نهایت retry نکند.
  if (!parsedUpdate.ok) return new Response("ok");
  const update = parsedUpdate.body;
  // dedup روی update_id با lease: تمام‌شده duplicate است، در حال پردازش
  // retry می‌گیرد و پردازش مرده بعد از lease قابل بازیابی است.
  let claimedUpdateId = null;
  if (Number.isInteger(update.update_id)) {
    const seen = await authCall(env, "/auth/update-claim",
      { updateId: update.update_id });
    if (!seen.ok) return new Response("retry", { status: 503 });
    if (seen.data.duplicate) return new Response("ok");
    if (seen.data.inProgress) return new Response("retry", { status: 503 });
    claimedUpdateId = update.update_id;
  }
  const queue = [];
  const done = async () => {
    if (claimedUpdateId !== null) {
      await authCall(env, "/auth/update-complete",
        { updateId: claimedUpdateId }).catch(() => null);
    }
    if (!queue.length) return new Response("ok");
    const best = queue.slice().sort((a, b) => a.priority - b.priority)[0];
    return new Response(JSON.stringify(best.action),
      { headers: { "Content-Type": "application/json" } });
  };
  const retry = async () => {
    if (claimedUpdateId !== null) {
      await authCall(env, "/auth/update-release",
        { updateId: claimedUpdateId }).catch(() => null);
    }
    return new Response("retry", { status: 503 });
  };
  const adminId = String(env.ADMIN_TELEGRAM_ID || "");
  const appUrl = String(env.APP_URL || "").replace(/\/$/, "");

  if (update.callback_query) {
    const cq = update.callback_query;
    const fromId = String((cq.from && cq.from.id) || "");
    const cqChat = cq.message && cq.message.chat;
    const cqPrivate = !cqChat || cqChat.type === "private" ||
      String(cqChat.id) === adminId;
    if (!adminId || fromId !== adminId || !cqPrivate) {
      await tgApi(env, "answerCallbackQuery",
        { callback_query_id: cq.id, text: "فقط مدیر می‌تواند تأیید کند." }, queue, 2);
      return done();
    }
    const m = /^(appr|rej):(\d+)$/.exec(String(cq.data || ""));
    if (m) {
      const status = m[1] === "appr" ? "approved" : "rejected";
      const r = await authCall(env, "/auth/user-set-status", { uid: m[2], status });
      if (!r.ok && r.transient) return retry();
      const user = r.data.user || { id: m[2], name: "" };
      if (cq.message) {
        await tgApi(env, "editMessageText", {
          chat_id: cq.message.chat.id, message_id: cq.message.message_id,
          text: (status === "approved" ? "✅ تأیید شد: " : "❌ رد شد: ") +
            (user.name || user.id) + " — " + user.id,
        }, queue, 0); // تأیید مدیر مهم‌ترین اکشن صف است
      }
      await tgApi(env, "sendMessage", { chat_id: m[2],
        text: status === "approved"
          ? "دسترسی‌ات به خراس تأیید شد ✅ حالا به صفحه‌ی وب برگرد."
          : "درخواست ورودت به خراس رد شد." }, queue, 1);
      await tgApi(env, "answerCallbackQuery", { callback_query_id: cq.id,
        text: status === "approved" ? "تأیید شد ✅" : "رد شد ❌" }, queue, 2);
    }
    return done();
  }

  const msg = update.message;
  if (!msg || !msg.from || typeof msg.text !== "string") return done();
  const from = msg.from;
  const uid = String(from.id);
  const isAdmin = !!adminId && uid === adminId;
  const text = msg.text.trim();
  const isPrivate = !msg.chat || msg.chat.type === "private" ||
    String(msg.chat.id) === uid;
  const reply = (t, extra, priority) => tgApi(env, "sendMessage",
    Object.assign({ chat_id: msg.chat.id, text: t }, extra || {}), queue,
    priority === undefined ? 1 : priority);

  const startMatch = /^\/start(?:@([A-Za-z0-9_]+))?(?:\s+login_([A-Za-z0-9_-]{16,48}))?$/.exec(text);
  if (startMatch) {
    if (startMatch[1] && (!env.BOT_USERNAME ||
        startMatch[1].toLowerCase() !== String(env.BOT_USERNAME).toLowerCase())) {
      return done(); // دستور برای ربات دیگری است
    }
    // کد ورود فقط در چت خصوصی ربات bind می‌شود؛ در گروه نه bind، نه پاسخ.
    if (startMatch[2] && !isPrivate) return done();
    // rate limit پیش از پاسخ، حتی برای کاربر تأییدنشده؛ per-uid.
    if (!(await rateLimit(env, "tgstart:" + uid, 10, 600000))) return done();
    const up = await authCall(env, "/auth/user-upsert", {
      user: { id: uid, name: tgName(from), username: from.username || "" },
      forceStatus: isAdmin ? "approved" : undefined,
    });
    if (!up.ok && up.transient) return retry();
    if (!up.ok && up.data.error === "pending-cap") {
      await reply("ظرفیت درخواست‌های در انتظار پر است؛ کمی بعد دوباره تلاش کن.");
      return done();
    }
    const user = up.data.user;
    const code = startMatch[2];
    let bindOk = true;
    if (code) {
      const bind = await authCall(env, "/auth/nonce-bind", {
        code, uid,
        status: user && user.status === "approved" ? "approved" : "pending",
      });
      if (!bind.ok && bind.transient) return retry();
      bindOk = bind.ok;
    }
    if (code && !bindOk) {
      await reply("این لینک ورود قبلاً استفاده شده یا منقضی است؛ از صفحه‌ی وب دوباره تلاش کن.",
        undefined, 1);
    } else if (user && user.status === "approved") {
      await reply("سلام " + (user.name || "") + " 👋 ورودت تأیید شد؛ به صفحه‌ی وب برگرد.",
        appUrl ? { reply_markup: { inline_keyboard: [[
          { text: "ورود به خراس", url: appUrl }]] } } : undefined, 0);
    } else if (user && user.status === "rejected") {
      await reply("دسترسی‌ات به خراس فعال نیست.", undefined, 1);
    } else {
      if (up.data.isNew || code) await notifyAdminApproval(env, user, queue);
      await reply("درخواستت برای مدیر فرستاده شد؛ بعد از تأیید، همین صفحه‌ی وب خودکار وارد می‌شود.",
        undefined, 1);
    }
    return done();
  }

  // دستور /khras [اسم دلخواه]: لینک اتاق تازه در همان چت. فقط کاربر
  // تأییدشده/مدیر؛ مدل بدون توکن حفظ می‌شود (همین یک پیام، اولویت با آن).
  // لینک مدل فعلی است: فقط ?room=CODE، بدون #k=.
  const khrasMatch = /^\/khras(?:@([A-Za-z0-9_]+))?(?:\s+([\s\S]+))?$/.exec(text);
  if (khrasMatch) {
    if (khrasMatch[1] && env.BOT_USERNAME &&
        khrasMatch[1].toLowerCase() !== String(env.BOT_USERNAME).toLowerCase()) {
      return done(); // دستور برای ربات دیگری در گروه است؛ سکوت
    }
    if (khrasMatch[1] && !env.BOT_USERNAME) return done();
    // rate limit پیش از پاسخ، حتی برای تأییدنشده؛ per-uid اصلی است و سقف
    // چت فقط پشتوانه‌ی شل تا یک نفر در گروه راه بقیه را نبندد.
    if (!(await rateLimit(env, "khras:" + uid, 5, 600000)) ||
        !(await rateLimit(env, "khraschat:" + String(msg.chat.id), 60, 600000))) {
      return done();
    }
    const ur = await authCall(env, "/auth/user-get", { uid });
    if (!ur.ok && ur.transient) return retry();
    const user = ur.data && ur.data.user;
    if (!isAdmin && (!user || user.status !== "approved")) {
      await reply("برای ساخت اتاق اول باید دسترسی‌ات تأیید شود؛ /start را بزن.");
      return done();
    }
    if (!appUrl) {
      await reply("نشانی خراس تنظیم نشده است.");
      return done();
    }
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const rnd = new Uint32Array(12);
    crypto.getRandomValues(rnd);
    let code = "";
    for (let i = 0; i < 12; i++) code += chars[rnd[i] % chars.length];
    const link = appUrl + "/?room=" + code;
    const roomName = cleanName(khrasMatch[2] || "", 40);
    await reply((roomName ? "اتاق «" + roomName + "» آماده است 🎥\n" : "اتاق خراس آماده است 🎥\n") +
      link + "\nکد اتاق: " + code,
      { reply_markup: { inline_keyboard: [[
        { text: "ورود به اتاق", url: link }]] } }, 0);
    return done();
  }

  // دستورهای مدیر فقط در چت خصوصی؛ در گروه ساکت نادیده گرفته می‌شوند.
  if (isAdmin && isPrivate) {
    let m;
    if ((m = /^\/users(?:\s+(\d+))?$/.exec(text))) {
      const page = Math.min(Math.max(Number(m[1]) || 1, 1), 10000);
      const pageSize = 30;
      const r = await authCall(env, "/auth/users-list",
        { offset: (page - 1) * pageSize, limit: pageSize });
      if (!r.ok && r.transient) return retry();
      const users = r.data.users || [];
      const total = r.data.total || users.length;
      const pages = Math.max(page, Math.ceil(total / pageSize));
      const lines = users.map((u) =>
        ((u.status === "approved" ? "✅" : u.status === "rejected" ? "❌" : "⏳") +
        " " + (u.name || "-") + (u.username ? " @" + u.username : "") + " — " + u.id)
          .slice(0, 120));
      let textOut = "کاربران — صفحه‌ی " + page + " از " + pages +
        (r.data.hasMore ? "+" : "") + " (" + total +
        (r.data.totalExact ? "" : "+") + " نفر)";
      for (const line of lines) {
        if (textOut.length + line.length + 1 > 3500) break;
        textOut += "\n" + line;
      }
      if (r.data.hasMore) textOut += "\nصفحه‌ی بعد: /users " + (page + 1);
      await reply(users.length ? textOut : "کاربری در این صفحه ثبت نشده.");
      return done();
    }
    if ((m = /^\/approve\s+(\d+)$/.exec(text))) {
      const r = await authCall(env, "/auth/user-set-status",
        { uid: m[1], status: "approved" });
      if (!r.ok && r.transient) return retry();
      await reply("✅ تأیید شد: " + m[1], undefined, 0);
      await tgApi(env, "sendMessage", { chat_id: m[1],
        text: "دسترسی‌ات به خراس تأیید شد ✅" }, queue, 1);
      return done();
    }
    if ((m = /^\/revoke\s+(\d+)$/.exec(text))) {
      const r = await authCall(env, "/auth/user-set-status",
        { uid: m[1], status: "rejected" });
      if (!r.ok && r.transient) return retry();
      await reply("❌ دسترسی قطع شد: " + m[1]);
      return done();
    }
  }
  return done();
}

async function handleApi(request, env, url) {
  if (request.method !== "POST") return json({ error: "method" }, 405);
  if (!originOk(request, url, env)) return json({ error: "bad-origin" }, 403);
  if (!["/api/ice", "/api/session", "/api/publish", "/api/subscribe",
        "/api/renegotiate"].includes(url.pathname)) {
    return json({ error: "not-found" }, 404);
  }
  // سطل هش کوکی/IP درون‌حافظه‌ای پیش از getSession؛ سیل درخواست اصلاً
  // به DO احراز هویت نمی‌رسد.
  const ip = await ipHash(request);
  const cookieKey = await cookieBucketKey(request);
  if (!preAuthRate("api-ip:" + ip, 3000, 60000) ||
      !preAuthRate("api-cookie:" + cookieKey, 300, 60000)) {
    return json({ error: "rate-limited" }, 429);
  }
  const detailed = await getSessionDetailed(request, env);
  if (!detailed.session) {
    return json({ error: detailed.transient ? "auth-unavailable" : "unauthorized" },
      detailed.transient ? 503 : 401);
  }
  const session = detailed.session;
  if (!env.SFU_APP_ID || !env.SFU_APP_SECRET) return json({ error: "sfu-not-configured" }, 503);
  // سقف سراسری DO: IP پیش از کلید uid بررسی می‌شود.
  if (!(await rateLimit(env, "apiip:" + ip, 3000, 60000)) ||
      !(await rateLimit(env, "apiuid:" + session.uid, 300, 60000))) {
    return json({ error: "rate-limited" }, 429);
  }
  const parsed = await readJsonBody(request, MAX_API_BODY_BYTES);
  if (!parsed.ok) return json({ error: parsed.error }, parsed.status);
  const body = parsed.body;
  const room = body.room;
  const authz = request.headers.get("Authorization") || "";
  const token = authz.startsWith("Bearer ") ? authz.slice(7) : "";
  if (typeof room !== "string" || !ROOM_RE.test(room) ||
      typeof body.id !== "string" || body.id.length > 64 ||
      !token || token.length > 64) {
    return json({ error: "not-in-room" }, 403);
  }
  if ((url.pathname === "/api/publish" || url.pathname === "/api/subscribe") &&
      (!Array.isArray(body.tracks) || !body.tracks.length || body.tracks.length > 16 ||
       body.tracks.some((t) => !isPlainObject(t)))) {
    return json({ error: "bad-tracks" }, 400);
  }
  const auth = (action, extra) => apiAuth(env, room, body.id, token, action, extra);

  if (url.pathname === "/api/ice") {
    const a = await auth("ice");
    if (!a.ok) return json({ error: a.data.error || "not-in-room" }, a.status);
    const iceServers = [{ urls: "stun:stun.cloudflare.com:3478" }];
    // اعتبار TURN فقط وقتی سقف مصرف قطعی پر نیست و auth گذرا نیست.
    if (a.data.turnAllowed && env.TURN_KEY_ID && env.TURN_KEY_SECRET) {
      const timeoutMs = Math.min(Math.max(Number(env.TURN_TIMEOUT_MS) || 5000, 10), 30000);
      const res = await fetchWithTimeout(
        SFU_BASE + "/turn/keys/" + env.TURN_KEY_ID + "/credentials/generate-ice-servers",
        {
          method: "POST",
          headers: {
            Authorization: "Bearer " + env.TURN_KEY_SECRET,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ttl: TURN_TTL_S }),
        }, timeoutMs);
      if (res && res.ok) {
        const data = await res.json().catch(() => null);
        if (data && Array.isArray(data.iceServers)) {
          for (const srv of data.iceServers.slice(0, 8)) {
            if (isPlainObject(srv) &&
                (typeof srv.urls === "string" ||
                 (Array.isArray(srv.urls) &&
                  srv.urls.every((u) => typeof u === "string" && u.length <= 256)))) {
              iceServers.push(srv);
            }
          }
        }
      }
    }
    return json({ iceServers });
  }

  if (url.pathname === "/api/session") {
    const a = await auth("session");
    if (!a.ok) return json({ error: a.data.error || "not-in-room" }, a.status);
    const reservationId = a.data.reservationId;
    const r = await sfuCall(env, "/sessions/new", "POST");
    const newSessionId = r.data && typeof r.data.sessionId === "string"
      ? r.data.sessionId : "";
    if (r.status < 300 && /^[A-Za-z0-9-]{8,64}$/.test(newSessionId)) {
      let reg = await auth("register-session",
        { sessionId: newSessionId, reservationId });
      if (!reg.ok && reg.status >= 500) {
        // ثبت session idempotent است؛ یک retry پاسخ گم‌شده را بازیابی می‌کند.
        reg = await auth("register-session",
          { sessionId: newSessionId, reservationId });
      }
      if (!reg.ok) {
        await closeOrphanSfuSession(env, newSessionId).catch(() => {});
        await auth("session-rollback", { reservationId });
        return json({ error: "sfu-error" }, 502);
      }
      return json({ sessionId: newSessionId }, r.status);
    }
    await auth("session-rollback", { reservationId });
    return json({ error: "sfu-error" }, r.status >= 300 ? r.status : 502);
  }

  const sessionId = typeof body.sessionId === "string" ? body.sessionId : "";
  if (!/^[A-Za-z0-9-]{8,64}$/.test(sessionId)) return json({ error: "bad-session" }, 400);

  if (url.pathname === "/api/publish") {
    const sdp = body.sessionDescription;
    if (!sdp || sdp.type !== "offer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-publish" }, 400);
    }
    const a = await auth("publish", { sessionId, tracks: body.tracks });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const r = await sfuCall(env, "/sessions/" + sessionId + "/tracks/new", "POST", {
      sessionDescription: { type: "offer", sdp: sdp.sdp },
      tracks: a.data.tracks.map((t) => ({ location: "local", mid: t.mid, trackName: t.trackName })),
    });
    if (r.status >= 300 || !r.data || !r.data.sessionDescription ||
        typeof r.data.sessionDescription.sdp !== "string") {
      await auth("publish-rollback", { sessionId, tracks: a.data.tracks });
      return json({ error: "sfu-error" }, r.status >= 300 ? r.status : 502);
    }
    const respTracks = Array.isArray(r.data.tracks) ? r.data.tracks : [];
    const succeeded = [];
    const failed = [];
    a.data.tracks.forEach((t, idx) => {
      const resp = respTracks.find((x) => x && x.trackName === t.trackName) ||
        respTracks.find((x) => x && String(x.mid) === String(t.mid)) ||
        respTracks[idx];
      if (resp && !resp.errorCode) succeeded.push(t); else failed.push(t);
    });
    if (failed.length) {
      await auth("publish-rollback", { sessionId, tracks: failed });
    }
    if (succeeded.length) {
      let rec = await auth("published-record", { sessionId, tracks: succeeded });
      if (!rec.ok && rec.status >= 500) {
        rec = await auth("published-record", { sessionId, tracks: succeeded });
      }
      if (!rec.ok) return json({ error: "sfu-error" }, 502);
    }
    if (!succeeded.length) return json({ error: "sfu-track-error" }, 502);
    return json(r.data, r.status);
  }

  if (url.pathname === "/api/subscribe") {
    const a = await auth("subscribe", { sessionId, tracks: body.tracks });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const tracks = Array.isArray(a.data.tracks) ? a.data.tracks : [];
    const r = await sfuCall(env, "/sessions/" + sessionId + "/tracks/new", "POST", {
      tracks: tracks.map((t) => ({
        location: "remote", sessionId: t.sessionId, trackName: t.trackName,
      })),
    });
    if (r.status >= 300) {
      await auth("subscribe-rollback", { sessionId, tracks });
      return json({ error: "sfu-error" }, r.status);
    }
    // اشتراک per-track ثبت می‌شود: موفق‌ها با mid فعال، ناموفق‌ها برای
    // بستن/بازبینی به دفتر closing می‌روند و در مصرف می‌مانند تا تأیید.
    const respTracks = r.data && Array.isArray(r.data.tracks) ? r.data.tracks : [];
    const succeeded = [];
    const failed = [];
    tracks.forEach((t, idx) => {
      const resp = respTracks.find((x) => x && x.trackName === t.trackName) ||
        respTracks[idx];
      const rec = Object.assign({}, t,
        { mid: resp && resp.mid !== undefined ? String(resp.mid) : null });
      if (resp && !resp.errorCode) succeeded.push(rec); else failed.push(rec);
    });
    let rec = await auth("subscribe-record",
      { sessionId, tracks: succeeded, failed });
    if (!rec.ok && rec.status >= 500) {
      rec = await auth("subscribe-record",
        { sessionId, tracks: succeeded, failed });
    }
    // اگر ثبت پاسخ ندهد، اشتراک pending در سرور شمرده می‌ماند و رسانه‌ی
    // سالم کاربر به‌خاطر خطای ثبت قطع نمی‌شود.
    return json(r.data || { error: "sfu-error" }, r.status);
  }

  if (url.pathname === "/api/renegotiate") {
    const sdp = body.sessionDescription;
    if (!sdp || sdp.type !== "answer" || typeof sdp.sdp !== "string" || sdp.sdp.length > 65536) {
      return json({ error: "bad-answer" }, 400);
    }
    const a = await auth("renegotiate", { sessionId });
    if (!a.ok) return json({ error: a.data.error || "forbidden" }, a.status);
    const r = await sfuCall(env, "/sessions/" + sessionId + "/renegotiate", "PUT", {
      sessionDescription: { type: "answer", sdp: sdp.sdp },
    });
    if (r.status >= 300) return json({ error: "sfu-error" }, r.status);
    return json(r.data || { ok: true }, r.status);
  }

  return json({ error: "not-found" }, 404);
}

// Vazirmatn (OFL-1.1) — self-hosted, served from /fonts/ with long cache.
const FONTS = {
  "/fonts/Vazirmatn-FD-Regular.woff2": "d09GMgABAAAAAL+UAA8AAAAB04gAAL81ACEAxQAAAAAAAAAAAAAAAAAAAAAAAAAAGoI0G4GeThy3BAZgAIdUEQgKhI9sg8UgATYCJAOpWAuUbgAEIAWMYgfoLAwHW8iikQrixrYnGte0IgJKNxkQvuntqsuq5wi2bvtyCDtHwwlKTf3Pr2DbtIXdjsiel/vc7P///////9+RTGTMLmm5pCkCCIKKDGXb/hNocMLpxQM1ENFeuigI9sN4neb2tlTMiNIPtyvW4R6Y+gcqlqe2Gi4KhStMnzNu2IaOokNsW5JneKnMsCs7vix6Ed7AYd38eIvjqddsV+acFBtGblWUBn7UgfVZH7hhak7VH2LnjvfiJApcXal+qH6o2mmjPEF1Mjx6kAaqJ4wGSjPRuSguTFpx0ElTSLW+DQf5xOh4UY512yfMgViku6NKd0cr3X2aRVixiUp01VltBc2NlGYwjZIgtc1MG82UKi/q+M1DHsMPlTPh1Zzfh3qjGCg8+cPs8wwKXmnZCEqCrRnI1nY65Q2d+2JJ83a2nSwNHNSzyh3WPD80Dn91QFdEKaX/J2qEcGkmTJohaohFVhdv7bg/J4VFLw2iRjz1KcNPQ+xL/t8TDybuMPIjwuDMdK5qfRyvggl7tm+qZPq5oUr/7VbeXz1C71SmM8ulU0cb00Ida/5Tvf7Jij5npIe+qXWXFTVnpEeG+6guVP8111SyKQ8B8dgcVSWijRVHXM/Xj8epvrt//0uWZJkg0JTCZXaB0YMs7ZYOEChN2cDz/9z75D73nvf/LK80a0BKowEf4GqNWtJBAhKQkAY0AW+gbwjsdr+M+XirkLFGyYikQXZmZoMyEtlJyHgj62WP3swYK2uGN2dZ/fAwt/6RikGFQVSMWjQL1owFYwO2scFYEGNExahWREWRCeiZfZ7RZ1zFv9P75zVU/eBzMz297588EZ+KECoUAaEligm25tuvi3oj6m2MwirsQt1+xXlYxeqNwipWnIf11lusihWryv9Zc3ePJpZUo3ioLJ8gkUUacaHRRT3NnS8nyOZXa0yb+L3o3r6YM2KNhDeokImJTFKCdLJ76QhGYEAiTPmQpVnbLd0QOIW02LOm/cGxAMMTXdQEW0v2l9IP93+1RvnA2QspcdWAEmZauYQdDVzLJp49yIMuGmQ6GthVxUeUrc6p+Y3D+Pi+7KnD1NZfkxEddBXbsrESnv/9ZE+EBdHNiXRLCua2e/8Bh0M0mu+FQiFdVGeTA37DF7Yp2K4bDm3qyekk2QUKEgneAfrwN/2E375t69Zl7Egg6w0lCAAoyVZ8H5IyVfvmaI8ALAay0LDOYnAJPqENRNOl/5sr7QnVd6ogaytshSG0pAg8kBGVlex2DzAb5E0mQJPJX+ShOdONjCJ+5MC1vTZN2iRX4AA1cGnu0pQejZ1mNTU9NTlWU9NTk7t/Va2ZD4BhBiDMlS/F+nJ1uWjjDwyWqURSwXSSA8HfANZVpLxXyTGlBckN1b4jKjeT2XtCCUUZtEAbUNjYhyoWVBQCQYDCxJXMrghuIlTjWL1EnezK+oaRDRUZ9vzm+v3n4yRnx96wI6FZuiEaInQnOCcyjLE/z+Mt43uijVBsSo7y1etw8APuRQD496WaXfuz0TMNkpglxJlaylF0FDc7njXyjFPcGE57uH283x+/f380iUQSQJMUBCqBkjwDhhFFjbzoBsACCcxY4sheSUOHlGTXmkGyScmBYZIkx0kOKckhpQ0pH309bgjhet3j0elw2Xi9LA9+y5TqsxWBw3zMy5lLk/skneWY5x1Kb5RnWcJsBOLX7/er3zCJtMwQ8USq7L/nLeqhUsoqcjEpjVYJLTMQT38pB3AJP2DUSn13F4IAhWobr8ABD3soohNFf22AMBe6YmKtWOH//+9NnrWBjh2QSRPq6P+l3rVe+vu/g6RgsFO6UQgzIsPDf/f/A00sEG53zkzCE1AXi+bcr2n/5Y8wIQue3tn/bJOy5f8PzGWdQTiEcJyUrRnWRKVRr2FxeIxFYi3GAf/VtKTb82tLWomo75zEmEOGcHRx3uV2kuRIDYjL7GqRQ0bLqMuEA9+/zbTV/vnzDvYMc2vQ98kgExa1E+62VFXqPmh9mj8BgUF7Ob3EAFBZDkkBoKoC6sPzzy9zPv+ehPYcCAvGzmLVbJm0Tu+qFWECaldGOdDEYf8uU+rnvXXpj5sBSciQ3vyZq1rXmtpx+2skB12WoJjQYBb4/9zbLEty6KFK8y906fjlzqNVBRbjN6s2g1oo9aP2U200BtgTG6LIOgUrWLm8+Xw78Q1/co54n+t96MxRQhY84xnNaELzhDCllGBKl33ex3f7+v+Plby5ey4OfhRhI4WIFCIiIQQR8Q7fTW971Y9YXkPmFB/GbJN+tm/CQ/2czVtSicl9BU4X8KhtsaaCTv7Dei5jqwv87osEFZsB20D8a2w13vERcWmBihmwS3z0IWBgpJgcPlLQmsf37y4gzAcAoJthTSgvQ7FsXlReVRLKm8qj8q6KUJyqCedjB0KJa0ZUMpsZSlazo5LTylCqWhWV6o5BGc84nImsQ9nIBiqbPg+NDozwGFAamk+UhceDsdAkkxyeFFJCk0p6eDLICE0mxeEpGVto2ccXXv4FhjZoweH9tpjQxi42vHE7Du3JdoT3dGVABQJcCBwCqFA4FHBhcLpQ6aUPl0GlUJXFRvXRxYQQBQgDkoAkQrELo1g2NwABHCu0o5We2+PpdpnlZS2/s2GX+V6xrZwDSzwCQHkEQIS1udcK0+zkfBQjwHn317Eb+eFlDrkgTzPm/K5WWSRvqGv9tHZ5u3ySeRaxOMCBHL9D9KZqzBPkCwFksQhvGioiLNLEE5z++S2qNna/MiK1XtMipkFJBKmQBmlKZ/Trfbvp/bTm/f84BAGIjTi0biYhF7M54hKSUtIysipUqtJdrTr1GjRq0qyHnnrprY+++ulvgIEGGWyIoYYZboSRNhRHkvqvgUHB30JCw8LREZFR0d9jYuPiEzCJSckpqWnpGe2nDYYTJEUzLKfpB1GSFWXV6vROzv5eXKu7MG3H7fH5HSJYPJFMRWkMFocnEElkCpVGpzea4RGQpPMpUdf82l7H63Ldrs9zf/C7/K69uwcAF8oMTsjogQMfRaUznW/9o0pyuEzpJ+ra6pQp8GO+iEJFin14r7f76y/73S/7J8p+ZoLw5QG7XvmQOcAwaViS0a9bDlDl+Qs0IK+crh3PgqWkvSpsMeMECDLUhfW6PLoAvo1OrmEusAzFoNMZF6ccCrz9WeSUNYlg6YsXP5znXY4wYCZItkBCMETB+ykKgJaFyDtz7AWMGbdsDoKlTc/4frThIeR9wnB5YrrrGXRMNYzv7PnDMcpkU0wz02xzzLXAIksstdxKXWfPxRdq+b3/One6y93u8ZCHPeJRj3ncc15w/BPnnzn/wvlXvv03flNyJiGEGEIKIbs5Ek7tfVFl6K0yaRh02yTvOcJnQy2jTCyhlFAqqKGBHQ7fv5CGl8gUKo3OaIGAQkRClm7Yzp0GCByB5PD4AqFILFGo1MYmtJvq/zn+ouvHSfY1Gk/nq83u6JhieEGUZFU3bcdten6SZnl7A6GopFtDiGTZ4eqIR9JR2zsjyORDpRB196IrvXpkpjpy6iioOxraCS5zProbCHVD+khWDx/6QZBgYwWJxvmCcoxTMzsutwi/KSJUapCHKhrdRj3ymC79ZQO5FwhjmFlvAW75KlCQYN9aFiRbjlx58luhSpFiJUpVqfZLjdrWgGjUpLm1wNreb3dLB6QzdOnWU33nNSBDRoyaNG3WvEV/rMBZv/nbHnL0UAOFrnGFGp4miESYKHGSpIc8HHVKY/5b061MQ9EJ9SGdgRIGjHNVt7bWwYqRIEWGHAWKlKlSC+3r8uum1VCfTFV3tKOnpBXxfm+oG4Q7rBrfi9Wk+DWzqznVguCs27Rt177DcYz0tDv3z6Xr+L9yADw+oOAheitsyTLISykA9/jS+0q4GOE5kVmnyGUUQue5FYpiG9GsVbtO3foMGjZqoX0CO7E8z28vowPSDvWTEU3F9wNCwP4Kmaw/+azlHll6XwmXP+UpuVkKnOgwbf66vXHtwEnvkDX85v+ABGwb6E4ot2gGmbA2OclSpEqLvxkBQkSIkQipbL+jOJkRjSBkpMvkoVKOuocwje6Rx/SHZTQVWhWhWIlSfQYMGTFq0rRZ8xb9sQIX6xk66s0g5EeBEhVqNNiDY+WE4FaYMWfBpm27cTjD0UNAwyOP6StUpFiJUn0GDBkxatK0WfMW/bECF+sZulDPCqkwY86CTdt243CNPF0EeFWh2i81UZtBog5UVgzOeuzvyf/Mx5QkSCgMwbjfXAAAAAAAAAAAANwVwCKXUybmFMs5wAHz8jGkNOM5wUxLtGXIN4M5TgqUqFCjwR4cWzQ4JxpOA1DwEJ3BBAFWyCSE9rKuzxmKyiRWNasav9REbQ4SNVRjETWs2HHG8zz6uZjPVzWs90tt9axwtU7s3w+C/CfYjtjf3852nJ70fHdiixx+nv1av3/UtdW2tsZ2rHbOHO2oTVvbGbMxt5/h+PQ4/whtV/bt2z/dhztMAMZE62rYXHvreUm2k51HVdT/9wi9BKMKQqQFo1nIqD9kUjEi8NNOq8pEd6vfxnzxFuJpJ0VULyO4Cat4cLZiukIsKPl2TgvW3ydgzZ6d5zm0V3JQjKV5aJ/Twbo7n7tLbSeG4H5AD6knDYcS/ydKJGdcxaI4JcvrmgcZadOVAipmvlear8Hz6dIr0NptLR+9sdVY301IswD0hva4wOPXw3d+EWsfnk/fySpc1/pZq53L+jUT9vyOW7YzdvbD2YafYZyG0Ez95Ycc8JNpPpPoqOc3Hep1T2ZBrNQCgeKjpeiQ1i3Opz62BSYW2AvNDtZovfQ3q9RhWQNx6vr05EYg8UycAt9htfQxJ7FHHucSdglRGDgG4hxf3VZSnirZm65btmXN1upm3zBd0NRyiTVbffnG/GZk+qXfrvSoolaky0q7pJeGvNGcTgg52HQNBNJ5Z0iBEzPml6FMpFo1gXmH9FO4jlI0ckXmcfZw27O7nkEDpFS5pVHtV9odtAZBNrCknJnDUEXSMNgzmEqsO7EnUfuuNXfyvFonNkrNHTi2y6PfTxWvcJ0zWVgYfO7Fewho+ph8XO9rJLBwS+dvPVChcEv7LVbUZQ0btK5/UaOs+knwjjcy8JiXvrf3VCuWJWbd2vucKZzM5zEpOqKz4aK9Ow8ZevXA5m95IAZhE3smLNkAtJfTnysHNnWsxTjv9CicqtE4I9G2qCyV75yUuevX4E/Z177ye1Mn9ybejdWAUMFm3FYH9pAqt1Yf6zkRxvUECO5Diql3I513Ip32INdCi2oADTAABwj7N+iA2eK28Q/amVyf/+dGcBO4GdwCbgW3gTv2d+pWnw5Pl6fH0+cZ8Az5fSM+Gz7ezdycRScJIIQhZt89oO2ulne557nvNWxXaJLGEKZI/w0UDDDuDn1ct4Adok2oeX0ENBX281jLLLdypygNniaftvi6w1/2+4x5Jvxyyj8uzp/do1dH7thBmrE3mSbDlRFWLapad6xWlTox9UgDrSdHL67e0voh/aUMFjSEY6gKw2QNFzWCZ6SI8YwJLBMlTWabVosSI94RZR7LAglLBCwTt1zAijLsRKdhZ5QxZzqHdmFvx/7X5chVruW4jtJzo9sYd5RJd7qH7aFSPOxxynMCnmd5QcCL2EuMl7FXGK9irzFeF/OGpDfFvCXpbTHvSHpXzHuS3kc+RD6mfcL2Ke0zts9pX7B9SfuK7WvaN2y/Ebs59nIVpJVc9aQDZgSFQJcQQEI8RAohW0oAClJUqIRCLSo0QkGJCoMkcmuIqUzLhQTDM8RXvhVAnAgNiVQksYolUYmkKrUySDZy4kVeAlEQL3clknsSjuLM7vd+SoWmXNiqIhRN4TwWEx0JxuBNxqIPyPg/MtVDBY0dFKjbrG+q/Syr2oRXSEJtScSMomTFKIpTlaApUVeKMRhYCIhQUD8i8k7VpZlHQnIb/aWnqfRPavyEpubyJ75/ckYFK7ismnT6jpLVZ0I73+CVT6T8whUQU0HRFRWqmKhKSKJYqWqZWC0XapVIq8Vtjbitk3QbRdos0lZI20BtR6odsNqFRHsRbD+cDqCigwh0aJQ0G57hHQHZjiLSMYQ7Du4ETCfBnYLpNHRnYHd2aG7mmp/5FmZhVwEVB9U1UNehug/VI3F6Ik7xgHcACByQAQAUAQVDwMAR8IkoRQLY34wEV0JYRkSlqIzujDqsCeupWj9sADZI2OB9wPeua+0mla2JOZCpyuRUKGRQ5iOyUL7Fv9GuNYS0kCu9C5PZr/7OrnQl5plVAaEq5k95ln4DDBYGC4MFQzAEQ/BAPmgin4h8JvKFyFci34h8K/adyPdiP4j8KPaTyM9iv2SiXO1LKBQKRmAE7iW0cjh0DoXZCYfF8XMnTbGWVWxlE3vZxVEOcZZz38Fwz1zvCkFroimEaaJ9LERpot0sxGmiPS0kaaKdLaQp0f62+9Tm0OZQNUNNDkfdoWiUaK/D9Fae4XC0nXCel/jux3HHPKwQCELngVRMzEQCAACAxW60JjaTLE05c+5P5ibzPYAKUVnRim6xq0yV3VQnvTXNSW+9E9vGNNS8ZrW2TR3tUFe71NMe9bVPAx3QUIfiN0de2qd2nDQ10YmY4hnZne4cSXcNeh7FL6dcsZ0WhemtClFCgHupFI5uRQm5KAqF6rndmHB7Cr5/7tXdnCKEwcJkyzkzeWYmt4RgBO6lG81wNw11y3C3DXXHcHcNdc9w9430wHAPm5DHxjFNtNPGKY7ueRr65x5duk/XFvTf0ju58YX81MTkSa5GZz/8rMksL/NPSixzJGC8FbJOdLn+rnSdqW70gNke8rjVnvScjV7QwYF2Z1yui1oZ+Xv4m1Oyj1POu0ssUA+mVSPY80nqvbdTNGnO0xS+ktVUfXUL7PO1LLr6G15KLTa15djt3eUU7Ni9Y/h/QYpkV6rFYg8OaVmhq0Xyr2IrvsrniujBUmfZsHu74yO0XFJlq6dkqf+hEPV7nOljGtPDn2Q+B+UuW7ncfi5c4Ko6Gumkh8FGmOX6RS0h57/JYr0N4u6TkvbosAm96m3f+pktoBvdlD/9v8KV93U/IobuXyWXm4xPKdWd6aI81QYulJ00aKGtvgs1zhS3iC5tsNXuBKfbbgcVKfa0F9Y00oc+3/wOMsi+HR8z6eUKrazSCP/QXrbWCSZov1FJIy4HTABtrdKI/aFVbc705M+E1mKJEfCECQCgfBm0571NpDW9R3daaF89u4gWjGkT0YkRDo5ymvRRW+t0ASVdjR4+acvYn7nNQ40Z/5bwiue85TM/R6RvJU23keljyW/4H2l5BfnVuqWpimiZzjYRndNgSfRgRIcQi9AvPCKtQsdluCmvFI3oxWSCIeNetq93xMjetdHTOM3RKe2UtUob+bGEjpQGHtLtpcARBElhEpJ2pTwkeNe9L/Wj5cF6sueu+xAhf6swTWlPbxhVqVZ7uMeVXo5mqpd7U7NCuyJdNMfDfN3ZXK+9m8e1L5Od3r+Bp1dcDjgBx5CQkVDXc7udOK/0mkYtepKmWwU4jZ+vqcPJ5XT3pHLSOD3DDdY7GV/v4glnvTzZ5Z/6p5NvwDn5WCy/nkJPUad4fcN8v5d8yjzln0ovuk+aiab5D4/hF/RLM0ZGqr9bPS3QvSs9plm+WbtZz/wyk5onNg9rXtRD+o7ZZy51Tm6z0Jxq5UvbtbloZvWQ1m/2Lr18kxeXXjq110N6xC6UfpSespPSr0poxeV+gRE3tBLnf2inbs5B9xMJhMTovGeLJlR8mzY8s6WE0SSmYvcbrg0i/uT8tnQbxntaZbctPo4Xx1Xp9f3GYFqe5SmgREBwt/Hb6WDoDNhyj9pWhQTwspqUDb4U02rYAyUufc01FPWTbmJSRn+HEt2J5SIb7gE8D7V9dthcVzMvaANo7JcUAiwKVSyTyBh5cUa2+1Lbs0HUT83L6QSz0xbpQvjs/C2vYg2/ArkLGFyL9DoI0o7CnN8dlHW4WcoNXIgxrRBzwAncHniZjLXsI3N3B2C4YIgtIsjxdAfedKIIagMpuSJAo/yGJNawWK2ocxhyxQ33JFpoYwg21fm3spPAl3mccM25RmORlqidBhP37McYEMVSL3AFfwOgZ6JPbs6yeAKjWSvgsRjDFeuowAQRqSk5NNjbK89WHgQKFdn42R8S4UxZI9wjfSQh4lCt+2jQ49f9BqusZN0QpscukPJefaPr4IV4MeIMsDFVZwe4QbLuDerkoUhFcmGe9C9UMrn044JfLy3bAsM7ptCUKXspAPsJ+xhS6SILNdHnUGMR2G/aqaCJJBiyaCfq7QDdR4M0zSJ6JSDUbf5hIqmafiCTS3VNKnU9P9CZWAZ4y3V8BURcZfGfH9fLhz1jBQHCj9ePHjw8iqsT2XWA6YtfBRSZn+/U7Io3k+CfLDB9mOSwslsXqz/s+Wz8J00y9Ov+17LZfUeX2XOvpXuaEmh4iOKMK95ZleYNBqDSKFZ2LRHtGQ0oeBjLSyCwITgdCBLBsHxocTsb0cEMG0QpWCqpGwGMDMY+znGPd0EC+cEjBejp/Q+kN/0ZyjktaGgZEfxDWJqwo5XX/Ne884wyJsM+41RlDRiwQYc9hdM4sfCtcZeCd59vD6Zb3FvZqtb3awMb1NBGNro17U1fLWP8WZLzJGfdxUEUoULDN+56SMdsGHIMOqn2kKXHjoewolPlH5yKW9KyalvbLw0runVt6qA19PhHnP8oDKp89ffe4NzDGtdGzmSPP+UTFHttX5X+8+p4JBLHqlrdmoY3olH93pZ0ZDU47bjliONFkUJDD9+MOWfo2Ft3+1jkuOQWt9iFXsbr4+ZAG0QB6o7CiFomgT7wVyGcqANu5KS/dSYLclXSIAYfuE3z5mgyDEV5TLErIAyPmg2ME5+q+hxy+Tkx7BIYmjhTh1RMX0/ZjQVNhS1pJuiNnMbjWUQo13mos4h7CdJslnWJB7SvpO0hEMlr2simqyOLdHsieAEtapn7tS+qa/NBR8Nigar1Jqdm0Gtc0+2tgxHAiDRifDYGoKuiHtXIGMJ2ufYUTGtxFLWQytZMkMahoVZYw8kMjGxUo/u9Na0FFGqBwKAHCakRmlb4xAZNFPNpvwVV4ncOOdQYdA62EVpPtLj6WI+dj1KLLGGTfWfVmjbnXBhrc0JW8Bqu1osBP/yw/0zI8+WVeKUZuY+/G6cWc2rs4xjnuMY9nvGOL0QluN/aVbDkXYZh/GAzzJQzZcY8jgWNiSppZCcoTshfjSdmlNK/K4BpKcOBTPOC5y0FsWbWBdxam5uQ494zQZntjm7GQlvIKhqyFHnCi0tbsP2MiE5NJ1ZIoChBd7+uUHV3f+AwYmRrIHjib+61qWhl6lLd6jSkpjgas551FrZpXlk0FChZMkzqs3SaSMzpT/bh+wUpdWyZzBgEAJ8e0bQ/Szrpe1uhmHgF5ermV/aIeCcQo6YFSkySkpGP1iV3Eb27K9nU38qqVoHPJxRkkrlWpjiV1tkyfOJsT11aDiySzvRnjy0ZrrvNN+OLgLPY93sAmpmt3xY5WczhUFyhNOf8nsvuO+Pi8/43g5KGiOwbpcvR/e7zfM9fJMUWXx6Bh9pE6GDUKCywxemq98CXYBSRiCOl4jRksb7veSpHDuhYU0fpCQS1glSDPw5AoAQ7aQCnm0H2QSGCRgydhrwIpyf5CC4Qnroiep8L3Orjc5uQHKDPT/5XWjs6XKVqVK8m5de+LgXr39BGNaFphSsomsbLfdvyYhW2qe02n94SJTvaqc5b14M9XlYyzrLIrNeYrPlLFrU77O82Ob5ILnsmqopaGmimNQ2wUzfeAluSkDGSZDC0t1w3mW+xlaveTrezHGC/e2yx8+t4Bw93WItN7PjoBs646OGpKXlVbZGpxO6B1wC/z9a/kxQhNO7IVNpKK34mabZq05nRLIbv6OhdmtM85rtg80YsTnOJlGXpITl0pQIqoTUcZ3ZvcPtGyRDJT4MhJkKQphanz124fLD1Pq+if8qnhDRXofoF0EBvI+x5zEtcyrX+hBJ1TiSQhhMBDhsiFFIO5icX0sRxGFiuc7dwT+9ppxcCktHPOzvFPAczuvWGDWYY+r5LJXW3MfvNk8oi1Ta4bkZHdGPQappBZp60+XVBaQSRquGc2lRVKu3rv87YtaFhoj23CBIpSPSsPAS/TEl9bWywmf363bTVh5QgNDp9SbfB9YPQQWiWkdfMVBvr2Nv1HDSD9e4zdZluAiVLL14fxhA7lOoY4bmZecLma24uZOUxKWhKYmgRRi3JJDSuiG3I8BeIzV1JzT1LDvjQbXGdgBzqyKvtXIKulMO2qQUJQmob1IZh6a/rxJgnXDMHrxRrVFUGodhJSIg21Tns2Agt6jUSuS+SyC1hR64qmEkOPrdcUILHna63xPBi4QY3/VgQhgVv4U/r0No3G1iKNdfmsg6vkFJdsSQ3wxy0eIh1ocEB/l7Vcqyhav8CdNO6qpvXY1VDlmUJcbyZG4k1LMzNYtnHhdhC02xu4vplEnvUmAiGzsShBiG3kVg6wUkDGX0IlOgq8CZaWU3ys842+M22EyvHsiuVbi4Tok1wHj3AlBc/ruDx2OUS2mRQd5wKPIdKtLvOjZtgeFZs2CCxh9OghpxSgXeJLULFwxb1XHEtdhrLumHC9hCFqB/6CragupiaK/AZKmMegYICtOs1Ei/TF8PXMqPXVi9vvGDtRrEL6qpPXodx1Q/tuWxxtuS57/dNoQVVEfvDQVbbQt7P5lAbInHTDsTr3C53/v/XpIwzF7NsVGk9or6y/6nuWQ4jQV0Ci8rYurRLGi1dhPBClQnERwn4leXhe5usSpQMXwxJr0ou/mF7Q7Bc+O7W0uuc7ng4eRy32Awmnz8fnBOyurMaoEH8skrjgWclAAGa4mfnOB/4P/X47LxXbNwNrh7+UH69QSHFyeQ92gtT3HIySB29enDYFXUzB37SfvF0N/DjUdCSB7fU7Q8GgRF02QcqiIwckiAnLUIJyIA+FGf5EnGztfbcrnTIWeHeQGUbX5GQtFklPwVFNRaJU3XjrIguxEPLLWHgdUJ3I6yP3LBBjct+NDRRUbSauBcT1PxY2FvCO6696at09xd67BQpYbjdk7llXjlAZsqG8gvZWP4mJ8sTMpssKL+XXV96PCNt9jVg/HVJaKKSkLTAbIogSApTHizCNH0aMxuQ9vSGCJnRTG0x8zmY42Fvy/bVezHjJb7Xh+Zl2hnmNxxkxZOod9lGqzwMPp+i5QbqMcMa4IO/hKp9CG7V+QrxJhCIGJLIIJdNxbuz3eR/TH8cSjGVv0rMZTt1tPxufyCd9LOHYcbHyrNkhkUOQ8GjYoNIIXQ18Xf+VlLb2tfxqg2mMO7qIKOzZlHbOtXjN6hvgxvRuKY0q+u7pWhLL/WHxml1d7aheLsvNDjRvlIVVXxo6ZrP0T1aumL1ug2bF9rvz/5X2jgmrJIa6mkiX3tdBPU31CgTTBNWIGKh5WIKbbLdXglJR51y3oMel1UGmfWesXhR26G/ZznOZC3Pik5lWjOY2awHzO2q917goPqYJS2jPneblj9+8Sq3fXVrWef6r7Njz4Y3vpkt7vCo8VNnDy0dWXff97eikeRyBQqxkrnzUEMHIyywxQkPfAkmgjhSHgOAcX+4WmcQAYb5MLSH4bx/+AzD4W5ciJCrY17/GNc/ivW1NqXojThD4dNlH5eAw8pIosaSxIMP1rvBOBG843APBntsiEeHczmGcGSAxrffMDbTvAGNlzp7uCddIqP3h2J0S4dNGPtgiw2xHDPGjVcElMztQf6/5+ftl/oL4rcLHX99V3458Lpe++vcKJNuxtI9Q9Q4JP2OzLXj55o4vwS9pFyXXvcmWa87G39m/2DDgfQM6W5ItV80vIvtvXl6dX+9pzoupT6YNCTfcGlUQLd4/2yT1RNigp25AxtLKKTzeXjkHxC5529ZfR4CrZbqueu0PJMeBAiTywEnvPOAuA8rFXveo7Q0fpzE8e8U3fQWnlvfm+VINXek5G41KZs34b7pllYxvj9eovs5w88HFBe8hfmdgZbPAwMdG95HNxaeviR5ci9rDwnpEfP0LNjPQ6ifzXBwzYWD452zzHJMGD5amuB7bgk4M+G6eg331Wkn1sDacrCu+oygcAUSP2Wbnx9plptXr8aAy1NHmHnUt8Xl5JBX1upGw6KT8Gh18vbKNu3Dyuz+HzMHRHHOEO5ScM1eWblXnCKUnxICwx3Wm29VIpUah2G4HJjuZ99YOXilG/eXj/ChVjHUr2R9CPc+I7Fz2B1c+eD0ZhWQKmXMjvcoXBv7fqn8czW1dGxIbJ7+uBBrPxD5EQZ/3YjyZWHlj7SfLn+pWNd9J8512ltCad/gsMnecjSMx89JmyF/jx2ZX9AUKi/qflG6bvA90SAIGE5l98qRTBti2hlsTfPkTbBG6saRuUHXEEu+WGwDh2dh8Zz4+7rTME8wcz9iLVhysMvP1Un9BnVDt2SX79dSMHat6wLzeuPF1l2+10bBvB7f1TZeEs/GXlF70pGyvjeIP+AiKmDrEGwfwUdpq+9HAwtbXJkNb8SQ80Sxu5twXKVYXZH28m21I/BKys9WXYYQEWePYs9wk0/K3nsbUkRWyVaEbqkdNmruc8PKqwHnCocSNu5260C4YpIp1AL0cyRdlVInbXI9w8/vhctsS8+I9fYRXiCBWbhzs1dMv7YfKJyxp02x+3pg0dny8ozX3NhxPSC+n+uz75W+XNu2DU1t3Y5S6IxhG2EXmseuqkcd5ec6bO7PEP5C7llj8QiCsq4loucVhAr0UnCUdT2djccTIPSCxeEFzcPG/1VbXy0DOirumn4sfRdZ9GqMnK7PG9F5ercslp8Tfl+C6GSTJxlAv+TDkUXRU0vxAX64R9cCYTvTc3jl7qnJaSpPiGayern3hdcJ19a4dT1sMcaSf9Rx/3qyt6yraWw5KNsO7kxFu3YKHBq5UZQ6tZl0LcFiAKoJCI+Nki+Q3tfOcgxXLHwqmmRW62an8b62kMIWsZW281tuTNTMxq4kY+ZrEiNcDB421Y9SjSeWeauLN/fYfqu5zq1pGULyu9v7C5dDhjTB+0d4u8v5SLNZsQK3/q8/g3uGt/cAO7T+3O3GXfwH/pOCjp+Th22eqw7AayC/7u0bQEDgzfCR0aHu9iFv/w7o4ogHTphIhICSIhUiyohsyI50c+QBbm5zVFopnqdmDwBbuhaHOcoJTnOOi1zhOre4ywMe84yXvOE9n/jKD37zj47YR0QljMfvaabRv95zkMNGOmLSL4TE24rqnrAqLaQa7E9rHT6r30iLHzhsQJiqdZJazXdczx4XL2ETm6RnlWwAXlWBGBbe6GH95Ul1DtU63IQO59PIf2MpEfYQSxJwNHiGHsa8xA4HXPiEL18JJYp4kskkn1IqqaOFKxjyYO5/IS06oVoxRvWrBQrEcU3xApfjYfKEiNrB8LHfwm8f/vDQkPS/a9rCoay61E5WW5Rsktug7ypE+ky4+oehTEiI9HoNBcEDoVvGhq+77O8UhE7aGGngY4GXE+JHpEX662eEQzpU5/GCF/egBLlPFT/N2G84cHCYwqE60sURPbJEaaPiXIc/j5s6bNqfHiQAh7KL6CA9WVsOl8MPL5ZjPRkaBtaQL+4gWDgeMLfpDtD8Jz9gxbMAbgQsBSsT38IxDbElnUbfszrIFTJbNoLoME+zl1C2jXm2Giv3HrLkVPqoQVNhddpEMqHOiQRj1kXpkIl1WD1qmhhBWVJMUs9okuTSbBOlz+P12CCPDdXSqJckIsua58O0ofNK0vss7fQhs+8+BvnT3D/bVhdf7Ni6X76O4refJf35UztD/v60in9Q8X8fQRufHt22bGEUu4JsKzvLrsL7n6YQisAvpWaE/84Nxf79H8ORdFjr3gL+p+ce2D/HxYae/ZPomfHvqBl8VYwSBKtEcSG7zg4GoGkDcUcy62VYRFUhDXONzl/ucI9pVkhdFJCRLUspJeQro6ATU7q+D2t8zG5Knqq7aXPckbf7DJA34Qr5dZszBbWf5KdTuFKkUjyjOKUUDakogyi3KF/4xxpJZN1O9d4WbttBo2m3QltI+49O3FHjeJ/FdG96LmMEROdpyxHNxbvblZWQGH7HW7vaLuNSwg4Gcablda6grGrIN0KduwKjsRzlsWy8690X/imsMdj/c9DZrkgjUTi1bbHsWp+iqW1ubGLK9VLEEyiEMke7do44apoyo0tC7rsikmiQLktdJMwDb4jEmYXMqZnUBQiCgCNReAbNh1d8MVdLR1vP0EA/N75N/KLt+0Zh6VxNgUjoshWfRmY599W1Gn6Pjr36yeQfVZmtsNgsexbuQdfS95/3+eQ14SreHMGunvYFkqMBBPaQR57mGxJJ5PSDAjjDN2dlsDM5RwYMnX3+v7jAP+if2LLyiqMANq9vaGxqPhQg84SiWcYTZVU3bTvvPBTGaY4JtLvHp+f/Lm9EwLCOguQv+D7qCLN/CoB0JpvLF4qlcqVaC59eE6chIqOgNQXvfH4KCN/ZynhE2Haq4UYnzlLDQjg7ACRscFX+96GVKp2Jd0zwKMCD4hp3ctAhDtbyp7LgathQgKl0EFz3pr7JY/7OYl0WmPjEkfFzs30/d5NeMUP/Dbt1XTCMXi0GdUe/CFmvzAd3XxXHRrvOGK74es2zy6lLdSHuQNux00um6Y4PpDDU5x1E4evQmvlAipwSI3IB50LORZyLOZfwoVK+Mdg7To+GYIQlZZdDblcwkT0ndVFrLA2Y9mkRkXbT9vkeBvAayytmeFn7FOpUl59Dj3BCBa8Acq8AtV7Y/92jNAO0uMFdHvGcdgoxENlqltvC9nQgkzmEoWRQDTLRMAmWFXc9H9TT3Z360iecZk3L32xx/W/YWz6Rb5mzVtpkz4zO/BIgRM/4GmL44rJq1GruJBwbH8CxMzAc25yCY50TcSxzEo5ViBQbjl2IyNRe36p8DZbNz9aaRdS0BAmDZfgbUQ4Id6rkTxGLgHApO4QUqajhHjakJuvT6k2qe5jr1NSqYf/uI9QSgRfNYmfrIEgeEt47j81+HEg4sWrDpJ6ttJrLGh2JCqO403gutF8mGOxTqLPAxDdtg55O6n4ezFB61+vrLvt1pJMk2YaAkj9NwUxDFxpI7NdPI6ua2Las0csPB18YlheG4IJ/ZR7x5nRGierumiYxVZImQgKgXGWdZnM7LdNO9cadKrSgOc1ISEVVcYVXVb5oeYdsqv1Vv+in+l+52aTmP6lRE2oVnyq/RshZ68JJTDWqqqo/71CCuiRxM4N6Kpav9InShqBOdSwpNXzaiJSGf9Ng+1cWdksLuZV+32qHaHlqCcO1kKCNwY4LulemsfcQCD1ZD5fqWfX0i1oaCy2RRoSu7c7W/IQvY7M4oM4eV+2ULfd4bWyYQ/bZZXv7TW644oK/25/xn2su+cf5BEX4mrsIQBMhmKEX0WzHQBKxvL1f3B4Uj6AjjafchoweLDAxgfN6O/DT2iTImIQ4KGFOSYQPybnncLh31IpNn0PzuSnBlB1sZY9og/0Be2+rtdmvt5mQA9dZuJ7eyirOttS9iONoAGRrjkZ40w1/9KJMMX2oYdPTS1bK+t5ZQzNmIV21KVYj9YS6qDGkdFJlikRfZZEJvQDC9gsD59Ddweu//+y+sV6mPqGqeYeUpHA2mXazPSal2pEWqJTFlLgqUP+3OpzSjBC3LFSaMl0pI30ST6h44E1JCto9ffdU7tH2rKgFJ4VTSSeTbCclWOWgLiTGsIdulRZY3tXu8Oxwu1fQwEngSGm9LetJkogN52RfrbPey3e93dvvjNyhBmVnI5ajHOqw/WMdRiWH7Q2MAPHLepD9AD1k4RyljAqq+EU9jbTabrf9Djv2YDE8dv3HmkuuuuGOB56wm/0OBA+DwQhhpDBKGM3od3vMu6OuTFjwZMOWaxa5SBVSoMgcc5GZp1Q52ShUqLKYZj5YRqmV1uFDGVrrDQJNGJHEGEw0CX4zxFjj8SfAJAstCbPi1NaAfmtsso+JyN3kWrlOnlc8n+Wvv/8xaGppptNeB/3thMuuueWeR+xkL0WHDwJDwIhh5DCq0Y6RuLGpbwZZcuDINxuxEmUWIkKpUo2ltPLRciuswYRqdDaSaKSJFvuzLtqW/2PkIzjIP4bEjlU9WfDNJFOeAvIUm28BQooeLB+bFlzVqrOKTPqm5TaAMdSEJxjWMD+ur7qAvh1EKJ9aEY5/Q2IlrNEJJ6axSQk3s0xq2piKdGaMzpnIJL2zSB1986eOflmJ0F/KowaQyclAwpfWRbNBJd7I1F8O4zui4Es2dnEyGDncw/KB9/d+51vYNv9Xo/4mWGTJhWDALxAtZOwUOQm2czUyzOYkHLUR9hSdKfia66uhGSlAj8lQDQbzGMVeDoN9TRhi3cCYD5oOhH1LsK2tL2/C4BJ4m9LHE8kUKkDZ/GCtCipZba0RxojxR0h8jOGgJ5Emmumw0x57yzo2ZbyrrzWGGmmCiTECLHG9bfFXXvZI/6CgX0QSNKOq3mqRoxpjPDqKKQqJ6Jg8D5KilBELn6ikMJqxedeMYctM12pkD1KOQFVnrG9CsUNMEUo0FFPFBrVUD9oBBx3xt+NO+Mdlca656Za77nnI/3rW97qbIo9zhBvETSc0LdRon57iSgw2dRanKtWoolEq+abVMBYcJlOgRE0xZTR3LHzjW7Sa+ZxaKAyGgBHCiGGkMHIY7ejHMa7xjG+xuqix2FLLLO8ferFv6c96ylBfsjWGNWQHYzlNgZZ3TgK/+p2Q7k5m/NT0nPCoenf+2NIOmmhiein0zc2W2W2Djc0+/C3UyRAhbpmqwbR19nQTOogQZAjkUR310R37cRzncR2fst4zzKiQEGUoA9qaFvwnIKwhsevCGSVGkCNojv64j185FQ03OsThnbOIXjkFyYNlOoO/Fx/T8ZyA8t4X7fcQTzQoVgQDdA+74Wi+Ia6X+91UjXN42dj954I+NUyKR1ziUPBEWEuXOwifGOVvCxzlHo95wVvFZ9F7nsnwudX3ZArGJPLwH+R4IlmOIXNKIL0fNKRmCjtd48kkd613MPp+wNPq7Kl1+kJKb4kpxleh8pWrbEsj7jbWxkm9VC4EHObqmU/cKqyPbXt6afvY0V/h5+NRTW+ROSEqBzlqe4J1pI2yk93sZf9lHLrb2B3t2EJfWyiuqv6PlsZR8LToK9lH4k2TIFGSZNOlSHXcFFNNM9Mss80z3wIzzA2T8v6gf3Iap+mtLvHmnKYkSD3aEw362SUGdO9rMfUXG8Y2C77scWr2c1BjA6/5dkB4DsoH/f+vPLB/P1SAMfe5APLi2f08yeLckeJxF+S9si1nz1+OYxwACDom1e3u92YU28OWobeR4QWn6e4fDTwZwWB/HaCE3c6vbQshUrUGtziUNLQqVKnVpFWvfkP0Rs2Yd9hR67accZHMgJRmsz4OoACCBTFk0EIPJ6CBapiHGnowhxW9ppsyFKlJQ/qMxggnLiQooIIeXqAAc3sme5Tr+wp+NRtbgUqDpiw45px5S1Ztwd/836/FQmlbf5fK+MJPTGtZS/em334edckMqAtNHw6OIiNAIjah9LxMFtQGbt/kOJSuFIiGp2PwzefV79Cy+gmsf/De0AAXUmjAew7p9c5gKT9c785+ytbxIVezMOUp12Ly2teSsz6zaMWm6+LIb7wtlaD8v8rkHMNpV6lcDowXtMlifn+Xrqi3nuoqKDtBnJghcLCxUJGREODhoCCkSpYEIk6sMKFCBAviy5s7N3s4cmDPlo2dV3S5H9+XMX43NjLQ01Utby+vLlda1qxJHZ0PGZOOx9gN3x+lhsqKsqL8oI3gW9qeD3rjKMN8VL/bQjaN6tR/x61aMdq5Wc5MQhPEa1EBAHMxeHllLI1Ua4c6iqg//av/u/UN+bhrOhrw59yuB6yDr3k5p283jOOturgzDTDXthHhXnNzhe3USqPDDLpAW3DAl7vyk8vaSgW5ftpKZ5lalA/GPmyOT4WzYyts5l8Jc2DaR1HyMa2feLop5yZzPjvd/nJx+b7X8wCtskcha4jRmgpCakkJDunNiWer/uM0kyYZ0hOD5tJ/NGTPSVDEOvPRLjOTNliER1J97JqtlnOs2/n48xRg17NqSg3k+2vg7tdyp6J9lBZ6vIpnz23oIdqaVnZT+6TzQilY3WEJmvhVQfcD5iUV9GBb7afAIb4eaISYUrFfenc2seVH0Q+DJDmdxJrVLFmu6MuBFYjGSkowYlr3bIVgP4avTnC3ccEe5+aHV/jaXVPUNdtujIxgKnHdZGQUp0RUJ87G6Y9/NJ1DWz/uiGqS3PBM7cbyOpRPOxeXf9thcG5B0YEFA7TXlsIxkxtay9/9P4Ewjjs8LwWlrNYk3ufUIMgUSAd+y7MoV2qhpt6J0ia5LoW6llw9y3z6QKUzZCmwGu8W74KqF+cJOovVl6V33hVPr1VqWekZc0ec2+YuwCdPet8NWiTxPig4Etc7akuXiohwcJETBq1y8+alMktBMBjjXRu9N046Nz1THh2ssJmCHKp08+3mgl6DhLIbXFBKCUnfACTgADrU2XETpxx7Tj1wK+TXM1Wq1+j3ZrK5rfgaOAigIQ4yNJQ01curqgoCEkbPqyDcANzk/nwYnXn7DF/epuRCpi6KooxRxCiKjOGU8aSqVsCEfnmppxeWgkEkTeGfdREQrWaKAcSxyK1P0qSfrhc9oJRWixbY7GjVVCJCZtXifRuCT5EigSQZmWW84PKIxwJADaDQRaHrdwBe7V3hhpVDGMhCTyDPXTjw0pIhDHU4bJOhCPVe+8UUA7Cmf7c97ep//OGjGtWjGlTZZ/JW+pvse7dPbO62saNUvbczK725l9XMt4SDoJN3PAM8kSQA3v7VLdroolZX0nB2IeZVN9Ohl5MeKK1NJN+1563QKCXIFpQy6g/cgCeZVb461B86vjxiH/20wYuWvHjXNk8GL2O+dO7pk14629hUoGcM/utsqOz/tXt6R92F61bUiwFaC8x8nQfZ8o/nq7U18Slz4EG+S5zSNAF+Yj8vrVaHgr0sWfNCw9eygmgHu/JSilDobGS5TaWEWQ8hBtolhAo5wY+xKmFHfiWXahmg0xoq1f45tU1IDogkrJAhy4DyANoFiFH0cdZwAA7euJbi5azH+CWoEIqB4D1lFIRvEoGSGLb1n0LSkQc6QupBgDzy62TI+mUmbEHV+b1CmPeca3i/MKk2/pi+4bc04yrOxXpCyAElkyQxU75SqRZ3kpSUpo9lEGKSmushB7hZnTDjFS5NqrGyrJTmBTk+Bg6LAPoQph8oE7QFDI1odyzIcm095Jag461twQ2tXYZFt49RnV+PEVzmafhuV/c5sqqcX2n04+uFD2Al36OUWZOm3Sw6pNla4wMqjjW7Iu3WcX31TSXYzcV5qv+8hudVhIkLydWhmfrNtuYTXnrbTW0Xq8eCPbiPSqFElqNOsDL0bVCWwZ+TuagvrlARHulCvmuiyGV2SxJMzN9dHRM0CK/ragBhuSR5KJ+wdW1OU457Zt48DATaIqgIQV0L6pIrYd0zOaFC+0I1pOMEnRv6fMJqx0frhh5H5J0RshG25zkHhCrCEz/YJAVZds0cb4hKiXL0sjF5tTZ1Rl2qCXdyzQvnbZWgOKp9g3zCwgUjHoAY4uaNXxgJe3U/csN3DSNx1/JxOZFKhe7NSmg2tF3HDNzO1BGoS8DwON5ALWw3MZBoCvrYmZnFCpLlzGXYRm4Z7MxrK1LmJ6Rl77MmtDNzPD1Ds9M0N/s7sO2S17FgI7TGg4uliEFs0CrD+rGIfGRLmyslmuOZIhBtmRrFXc/yPrhRW5Ex9I4ESnYjYqyFXo+bsdImXoSlbHOtSSpHYrABAQHdRVMZCjLkCDqPgM7MzR3GYt8WadcmhhlwjhpyIrkCQPsH6lQK0RoeYk8ToiwhW35Clte0WwUGoBgzBhSwaIIbpT8UE8BaXBxc8pJbzpC19narIkf5Vd9HQaTKzNFPESk2ANgjY5o8NWOkRL4tz0oLp5zJl30/3VN60+NBBhmtJt2+cskleyZr/doB9yFrW2Su1vtQO+w9EthaWcWXFTBU05NpDmf278JwQbkilK6O3GzqEbLDoqhLWkk8dtu3Pcs54MKHdg3X4XIVspWVEuwQFxqUeqyXPiUSpmNN0yjAN9ySDgKQ1BEADMQATPBTvj9H6GyrrIe7hToOeltbWAySRbtGY7TiXZ1MCQ/xsS5kQAUZ3FWe5ch4KWfBI2U1+/3UN77qQ00INvJ19okmEpUFa7lYOajd2pU2EMAUkASFwdQOhMMdA1LDy0RAGIYjhmfZuR9hALIcHJe8iLIcxTnUcJkAGTTGg4BOrO8qkGL6uv2r2Do8tvMataUHbJAutn9Tm4npKzFiPGhozAybZFmQEXmtmgl9xmYB3WOrtcbTnTf7es7swQK8CghJU8Fzhas6uio1F0qfodsr9ycoyClgRdaekKAsh1FYdGYCdoFh7QqBee6RV4KivWI2RnSlkUcrCL+nZoB4qtHM38xiIggIMiIWT3falmUnLL87sVWestYQJ/0gfTxFUJE8ou5mBsEC6fhOxj9/eiP0+ZtLmyFP4qTtYC1/h2goYg9PCpieHjqxYjNuYYFav4NEkqE0XHRb/oIRGA8AP3crh6Cj66MCsOwij9bbQUT2yCiJuYapN9VUXTamNLuuViSZEGFC2bDsoxejsAO2zIgwUdr9bhWyCNq/0xdk5xrdduQo35WagTLv01FlboKdXPhjpUAkFmJmZlJGfe8y0dPZo2NencikRPdujcO0FjDO2aQjr9+HmgMrPczrxKTjEkyyY7o72sUibFapJ6dNJ+pop5AhsxbnXhEcXqyh6Zf52b36NXa/MFhUs+aNhthhmTHcBTvZsFIo1YKV0erNsussi86zcihqEHsBg8wYhfglg2m2rBxxnyKCjk2FIJDpuQ3zA4ZfdgYmzmZc3wNF6LAoE+JBI883qdEQC/bqzN5wIIEMhpQsNkgwX9Wcmjw9Y4GeROOxOwkd1wIVa6sQIOIOem5FsMwctauOTo425CWRzbt4gLZ1i42iSRhMBsiSE/E957LG88+6fosaQpHWlN4WvYnlWw2CMhftp5ChbI3jPo6oW7MZIBgYORxR6yABYWQJ3gsj9HdDyyyjyUndWYNoBi5ptcpjkVaf1mIlDYu6xSf07TAFjSHHIWIZt+wIyLUeGRKqgohhISiPysPkDaBvC7FZ69FD+YdIzQwnlHAjadh2ChlqJpyu+wmHqjbaWAzJNoIhzaRn9HuOlItC86YtA7QkrFplGCpU+TzI+wnAxq82f2GjnFOw1RBFUB0TfPfqMNOsCUcDl+g+bl1SaqSMSDFRRjpapkYn3dYhjY3C3Osj9j1vcJ0qvEqXlJMC/Pp7fy9WtbW9LCaKUf3hb1S7U1lblnKzVfSS7B6o0QfXX5zhUxR6RwaK/9jD5NJmuoEU9oqyNduuyl4Z0y1e8X35vcdVXTvZx1aJ6T0aetfpcxfJSdPyxE12+326w2JYZpuPk+XpIJ10HNIeTVNANMt70Q5cRAH8UBw5KnwQm82J/HZIX1y/jpO0xDkiXyG5vmRS6j/UPyGRtOhtV7or3vNP/Z/9iUhpOf6HsL4nvF4atjSNQwCwhhEBBYjOgV/pH+WGx4i9lXvVb/Xd5IJdBfvremjSMYQv67BLVSngWZzDIkBoeQqKoqKfQB6RY0lwotwrqcg3/5E0nL76bZypVPuBXStvLaauyD7tq85z5ptQAf2y6ovy2gbt5nICpeAw0DDaSmSA5Vqjd6XHpwxBbfBF3ApiiDgtFuRumtUegH72c/Wo3qmoMZ+ksTRU3KzGkebKk257T9vsllKwG+1pHqKVm9EZCChTC2RN4nzZjWiuadj5e6zPTEPfC7eYuXz64X/X9LCorkBwsUbQgVm21VPzK3nWiREvVUNNAwRYpmZGGT8QJ2GAYScFLQS1sWn9WvUUnuQ89/u1IydNKC0Ny2NXcvc5SZz22xFjWApesd8ok3U62fFqcmcvvmC9d5JQlrlYv7Zo3YFaxgbVngG97pT80OKA61tHWP+hQp9m3Fifel+tTpCMdfSytMZFPZ3WTd02ona8NBJkcVwboQTYGIK20uHmDJWs1FJXOSBc+JOm/xuwe2NoYypu0nZ1XMTGdqyhPBseeoCnos0uqVQQRYYh0jxq3jSDecudryfhWsRwYm6VZfmr6boWmd4LZ4BIhsM4m/6H9EBM3hEte1xuNIBptu6xYQK/CScMcqFviR49ZKyWg7HyxFh1YsSUOVO2kBqPOcwmQp5AjIokbCltuMXtOqxzWNhbfR1ZUP+/vSGBnZnx3na6UWMaV9KWklojGjdtYf6M2OASvhQbLKgeKquQq1EEK4XE8s7ueVggKC7r+8Dv0i9pFNAkK+CHbZMOi78VpK8fPOzlC93+x1mva5yRjStoXGgMjvSRMkBYb760bUPab7Qq1keyxm1VXPi/moX2oOT2ZUhniSw03PmuAyUyihYtIkdbaLeM9AuPnq08eHD39IN7XNFpuBuQQdgnuAEKeSiTzpFW/RSdDmWNHHMxUrOauSc54zLxiQTAElAJueQ0wjh1JwST1Aj9cG5CvicjzI3bhAijyiCJp8lztkHB3j7HI/4v9n7Dkc+KHzCbxiHWxXVuC48MCwACCRuSWfOSim338+ZTsqhavtNoOkGzHoj6lPCnOoFeh9Q2JEQ9aDoNf9T87/mOVFaYttf44fUumJBxyle2WZdCAdE4WgkJFmrHNNp/8bRR0v1TRxldHUs3dQcr0q18CfMQ4PLR58mt7ZS3yL2Elln3b9MvJypl7D8mY77iMvFyCZZf7NB24y04J0Wv9babmlZpCRVAF8PxA+xnOGI7aGFOHmGjrYmt4MD22QA+5w/A0JK9WxS4rAPJUBYSYPAA3ZSCrTM1sXzI5mJvsFQdWw4+9kUHTEe/w2yHHH+qTg1smmaD6zD4GgAeL9zgUjYFghzAIwdORZ6ysCpyElJBVjcLENRIHxUlDsbjmcBjlwFwA1MKNLUY/TrSZsK8IyikjVyA4A1TvUEurpXGMlcZQXdUBSkqjsbHeJV1y/m7epoNjdt8nLqtVeZ71DpvsWEmBlA/Q8WCx0gBWbb3Auyp6gnES3klS5/IqBS50jwAAQSoLuBixbAywgRnAHYK27rZpPoarHtE60lHAazd1h73U2KT5sV92IT93XJTlJSPDxhaV8yAw71bmNoER47Y0GFhoADd3GEqbYQaacwlr6sBQMAED2/lH5iHXKWqhluiPjgXrRzD5jnwtJPqKsbiLiTMSLHS1m6vTuLe17ZHxdCHA47UtKEiGVqnYxwhZY/MKVFFkMflKrubALwHGN8BCkTg68sZBIepQDcCEOsCHKXh8E9OnQAUgKseTXdbEKHzycjO2qQEC3I/o6z0k+VilnAn7QMIpHun2OFsmJmPi8KcfG+HIti4eROOAGsYlEHmxpXSIpyQNVuNJFOpcZ2fjbvorDEiQK7UGXDHF43tAuq0mKWAOGiXgDet6cfMhrHJl9C6UO01OfWKeF+edXACBJXaEAZGoWqofLOkXaUUhF4qUV2zWiEIn9PX5nhmmlbOzM3arr9EHw8NXaXyWFD1U2erskqf52l1AyLxSYbeLyY9ZuepF/fLXWckOc9WB5ZeUZ85i51r1B3hvOt7qxcqH4BXK+ZoQHNCBCd0S7u51TU5yh+OR2QlcXJpW0rkQkMvCZhLnj4pO+ZAJ8ueVW1PaXx+06hln7jq15XCpZNrwm7flxmL7p+Ab8N5tZM2Idt8/ZVeEUlptfwKCuDNMfrZmSHprK34grP8ZlrZxBB0kFwtH4CeQ0XUReq55cTIQVfyoLW6tfEiH7e26ZJhKQZgYX3PAd2yc/918WmmHBjkhSTehEIeEvJCQ/AEqKDLMPRVp+A/GIAwlqTNLVLjcWWkV5xOM+3iq4rALmxb3sVct/yZMOWEpZl8qy5hh6aYoHM+yS2Ibyj1E4LTCbt3xEvumXIDr5R6ytSSXbucI7lanRggnMaXDo3KCfNADInpYf9hWZrc7g4LJaKtiSKybZfCThkJ2z81o41PaiMZ+aKitElrX2cj6dDFAT78YufASwhaRYa4Spo/t+0UKk6CF65xkMRKQjWfkiCH8yvdYVd06EK8Obc7AC/p5vCkOZfH+wWkkEV6+Ch+urf0aDBkj+k4O/IZMjpMCDn1QBD7CTnRn1Kk0UbggXPQaKRceRgifZFQXuVPisUmhqa54Bja4a0tw4jQcjODikbFsMWc6AfLHH3J3RuZd7JvYuhCAawhDyiyQIVxUPIM6GouHD3K574Zink5cccgsGIXHaMRu0xFXuOFn5L3XHLH1rjpvQQmpK2ADLnBMoZ6KaFAuMEMvdXBvTmVNkg39ZQ3GywCyvxH8xVe7dYgHjNQa0a0H2F6vmxrdBIa1vCWIhBaQa1+e8RDBb1sKDA7xOBDghR82HmQEJhodEZLBUpRD6W2gCIbSG65b8sf2csazTdnVi0+speG8kAgTWV8YQMii0/qMtxTqZhvRNsaPs6uhzCXoSIKCGg4/truxipPSj0YLYaBCcEJRhkGUZYy11EVX15B03zxHEk5PT0sKwF6Hv3/CujUus65kgcgvQ9K3acsvW2bhYCdp1HksdQrbJmnB3aiDZ/Kl3p5GuBBn2iLkeHICeCTcL9oSdJBMqf/fkgYCJrwtTn2ZKw1c8xABMAOrIocFtobKbHi+wl5IynRyG+1D/YOV8MxcUBQYhlRD4AWU2uTJN32b3Zr+w6DscLaHnkq7odvkeFio/ZKTt67TQBjfDglUEbtuJMOI0Ezx8xb7N3I+qAyssvkpVreqxMKsKxwg6uetaLeoUXTrXat+Kr9hQFIOV998j2tBpXQz5sEXhyiJLhiXRE2SZVcM0eEgmoiF65DGV+JJrttpuV0aIF5tWmLaCn/eolvywGgzBVYNvXCUhSlYgetXBg7GthtibKKZiUfEmtGgg4wcsTQb15cJKGvsEiQ/w4rTmRn5IUqOWE1+jhpTqJbKwirp+p+l0sefgOENE6B6cR2MZEjh2qbBUtfLjKbRCgCvTXISGK+D3KwaawkF3FqY3FWqq49rlmW54wCGwlD2FRBHMTcURLeLnC75dmFAhnKRnYKnzomad6BVyXj92SbdWEeDZRKbm3xLWuI0J2azdGujb6g5G8YNUuO0kEEJt9GZRpj8BTqljk0EqdWY2A50aehXU/i0i2qshUAoENRGvgRiK8VHyj5wGZqodFgRigRec7hrR5Nr+cLX1DzbtwweA2ggda2TjzhdYt7jUAWr0OnKNTgEwgjFE9cxXmGPGsFh0ouI9CRRvTObafyHKn47adt85bNRfXm24p+YTaav7vcgrSy3vQ0pu5oWpAza30XGO9MdiNraYaS5aRTWJoXDXGtrZRvwO6zi6tLZtF80zaRae/gvBF1xWPIs17V6gEA2GidfGRUXk5sEI61uRIIvBSHvxpdfeEW06/kutDEy1IpK6eP9h0+0MPmcaXbrIZY99bS2O6lPzi6FqbFdUbaJVWg0cLZbFVXAxB5/KhGDj8owuBr2CmYAa8shN7vvkt6MbcQOL+af5gA9PUcC5+d79sYLQsUkfCJF041xqwwjHdLIrudBFMbsCm6a/aFdn6B/4ZiQRsH0OIK8mIVTkSn+ZcDAqt8bEDFsaIaksOPYmK8t/iToVUJBU/XT5mXGNU3a9wY9umI6o5PsvAUHU4DzZ6QCqsThBIB7UfU3F3ZvTFH2TFc89o4aUOHq7ZJSmxhA7iQLeC6bkJzfoRhdkehedsgtqV/qOkwGjwtW5TO0yXuxdbp0IqhoVW+lLlbFwME+FzLSxPrXiH2uIaD26d+0tcN5QUAf2XRT21lFXaabXnEQb/RdiML9TSH7/alA5vwHY0ZT5am1eP6jmGpDFgwFrkvU98ItKh0io2cmFOH7UQj5a2xw9zKKMHYGWxDRWfwYKgzw/S7lLjS59JTbdmrx0MTnzOEYaRkjPGI/GazuqW2IyUv/Jq9kdmXuad6Zv5mY8QnUdzaBb0t+NNTZ+nKvJBRAp09kmF3bb+O2EZGwKZm2pEmBQZt0Q6zQ3ewdMPbvWTcFGfLQ/3xaroMi3QEeqTbBTOG3D3ldlAKmO90jMZLovR08VPPnqRXqwJNAx3h4pNChBsY75ByFnIa1d6lBEf4487cOAZxdmHhWmyi6SAYqKBy7XUDT3MPalzHSgwjDxECh6nVlwYTihPMgwBQG6XNZny9d+4LWDlpidiscfh1Ts4UsYl+EI8cy1bhmoH8iqtA1ytfKwcC/qUhaH4pH6S9x7xVSCHkXwD5Zq1wF+fmnTtLeTbr/Dnz95cjtZmaf2/5K0Dc3MGok2/QYTRw499349kM4Jw0qU85mi+wRWq//5BYHa3JTNWiWWpXJwkqDPGxRBounC6zcOF06DpgcbiFxSOoq9efisNd1s9oRZE4IinuCREnSwM2dqBlv43ix6SzqQC91shhKCnipUkYi/ZUVCsRSZH9+sPWHwheh15F9EhGgEQUe+u13X423Q5i/N3ZlbVJ4o3yM53luS1D2TRz8fN5tHW7gzVBfiufqkqqJdnasnmZlnu/m8tLR3qw1M1xTbY7qsyLTmPqnOkVNWLKTd99gXns40UpIg3T3Ejh8hsoNA6NSEE3N1B4vKZ57LYJIopUQE0nytFEzBCkpMNGCe7GwRqVGHbckZXpLhJVSqcybV7TSMF6p0joRRRiAZqkyql/AMiBQ5YKD7+OyOm9L1VultWNH69g4dkZE8zlq4YF2Sid1kbLL+hlQeXpiPq/OXpoixWJDxQZdz9KPXgTBy2Jholx3yGZhESOgJ7B1mxTh+e3j/QOlBUKD0xiomFZtjhgtY5Ce0Ut4FeDONJpsmTUR8n00RYmrj2scUahDh1CTNhgG7s4hMM4FQT1BV9bkmQMM8x+sQhq2q/RhLBDB0MKt7P0FryAwhB9ZOYlSx13w+2EM3A6pdFriHpihj6DqAfRz+M4nBtUhAQbCotqo+hB5C/1WcNzoOfroB9/1XvK1zxkMri038PanTRm3FyTAij+vhTloevFf9osB8mz5fBhuDN8CA6aAgbNByFnpbLL+2KydcB1ZAtkuZen5aZAXxGoYQKkpKBEktHKB+JNoyL5zCZDffbeTWwmdkhZ/5eVT/X5ppDKmNjKkKDK2JhKIK/9HcYJ28ga0XPl/DK2MzmG1s7A97f/QnWJ8qjff5thYrkupTwyYJvARwTzdKcUypNPmiqsi2MXufej75YqLd7zx8/feF2YMDoRcJFLiQq+J8D7J+fN8ZmdrttvH5P50iii8xMj3ttD09BflLs6tEcyotQcP6mJWchv4c1eBdOfg4y2iuzWisue66sHPR9i4+r2/nSeC5b+AwR24fVlTX+ualwUWO5R94nulvnj0Dr1vjvslUO6wrI22c6oovKGjn70ruTW4Q4Ag83+wy0UIX5Pt3yPFv3PRYsMRA+gRQiWKnNWvaqeUUS20CYkYAtau29vxkRqfZcb5u/V+xTfC/qFAo1NbmbNzRAfM/wsQ4xnkbSReu7j9a2dOwcv/tqhAg9eTqSkAI2NSR0dd5twMwVJ7WypVvWtAIENSu08ArOjE7R5H4V3NObKqLOSpGad0WHyPUt/XKquU31uJXv2pBb9rOhGI/PZh+vVW/Wvqj0x4T5oyjhI5mBdXrmcAwhsS8ZiRk7LQSoQu9S0AsTZ0Lu1gPAcYdTHy0N2TUHDJsWnIltDY/1KVPpo0Am6UFaz17p8xEMpJZt3NhW+cAcIAeWWlJQP505MA5I47D/m8Szmjqx/yvcuSy3Y/yHxOzMuidoq/hzQjitjbZvQuLVIxVkThufZgfQsAu5slDziQFkx0YE4+VnTZ7HyhAeKyxB75twkZW46TFNfMUkD5xNMoyoaBlCgFWKUKPnpzJiz6lx8zX+MYO3vpBEkYzkmxTsNWh+mDdJpzLmjgeLuDOMBf/fI9w+p0pV6ygkuNkTTUD61YAZV3nWd+JRJyv5Cs3JGtDTx7Xufv5i+dBfHTmo2P7+x5FTnqiEMGEZVhEzIGnzayjOliD+9dS4/vvhqMBvnXXrN5ZznRFrWj5ggW86055rYX7W14UK3yqOrFqO2F2RSHfnz785Z51TOKZgNZ3oD3MfV1HGAoH4GaOoPU8HIHGzLTHb0zKEDOnbfoW0me6Z5pqgmMx7zK7MI+GtYxnHsLdTqb7YqbBFbDhbU/aKm+ZhBFfOPF8vSSUHzYysdYvUndQcXXaFjoZ3G5ygd7WoLhTWOqQVQ266ahfBC3vSPTC6u2sXnxb+j6ftHAEUn1uOZ57O5O9Y9rK2s6qyCiekpKRxRYrgvVKnn4eLwZlBTtdkMzLdmjCPYVoMNWip8zUPuSwOoNU73uJO+NYbZPzm9nm5caVop5p/8zDcJEvVxGBCJB8/5pEF8wBcAM26Fx46RcgrnGZk9mUe2nVg6yRSoVEppTR5ykyTtO8evX32zZvgobasNsn6PtukTvfg8ceqQMJcozgdwW1+HSeHvpyKa8sfx0SiLimVgDuoUomF6dF7L6dbsj5u1DvKYNZ1Mmlsp8EQ/9sJUZ+fk6KTxx0FyvWigxDxz1TSrZP5sjnruwYDkt17+XslvDwdmqz/Jk6+aKlbNRS3tClWNOvoYPzAr6liNCvCtHRbyP54NqRUOwIiRW8AcFBKpo6Ej6Lzqs135v2+WO8gSj1dKc7K1LG/kr17wcmZWbpUscQ0Q7YZfNZb/oA881vRxuk47dqmN+5Oe9sJYSJztyBIJm8mRcEVGFPl8zc7+vsLhKdvB/ZYmmMjmAhaYqV051HVIdfT05mIy3MpiCANhCyVC1VddXwGBtcOC+OOZkAaxHhON2F56wKtbff3O6+b4Ic8eajhKUICgDKTi6sf6urKIQ3BR3Zku8e8b5Q4yiH7jicrZXqgfPeG6jOyXBHkG2ecBTAJqhiSa3lp7eLnuanWhTMpuzvIlmG0CcwC2ry0OKYiN6QwJ6oiJlV99L78FAYRnZT8tVZztFbbv6+oHOya7XOAWeWCA4wN1MhRJBVElv2nKKreAOahLFxaTRW8XLjxyAw55YMPHn2HA6125qJS2H+myBVk1LY6FTmGlkllqYGYMcSWr+MjpzdtX6yi995u3IL+ouoGYP1Tb41eZD7xXy/V6YPI/EU1yGnPPcys8NuAgnSbcf5+LSkicj6KxUuiT3T/ORWIw85E0Zk05vT3ixDcHcV6zA2XaO+UjTwS/v0jvu4Mxx9y0k5ZAOj02I0oyizqgZwuJSqThYw/zWuvFlElrn+1z+Vp6qjn5E1WQU30TJwxi/nYfW0KCrYZVeNscCoGerYOzY+69bGyJsBM4458k/eQ5XC2Fb8fTkjNza94lrYOGr0rgULOYhZa+Hw02IZUwHS+sisi2jweiYm7+nsj8+Hz7E1wj4YEGwq5KA23dL5NsvdmmqqakUC0SJfpr80NyHa8KNUQHRODKGyM7bXNnjLdgaVoZau8EZSkL+HBCuvrSdbEhoU7+F0A8E71LPKeMgVfJp7oiughrCUEwLP/2mErhVHv9dF1tg2V8Psc/Utms746235IH5KfyVFHJ1hfvNTLoQToZvsoDigfyu2m8Vhd545CwhKDdkA2abPl45Icoa5OoS2n462UeApDzkB9Cfm59mu0g93p0EXcRNyXzEjgACjjE+j2/1Rr/ldvebyTxVdVsoSNi52cYdPLcliUheIj8Cpy9Q4FCuF6f2eKDcCGMxNT7zLmB1EtuVbPvaCvUIL1TIKxR9iqF1QV3pVDDaFuzj6+yxJt9Rnc3hzzLDGWGkOdy7ugyTwN7xiowb4oD5k0AUuCrKvFhn9bdkTJn+IH8QOas5K6OfabE21fZ4jPalmqQ3i0QVRf1FolqCu5IUw2jrQClthgGYurB3twsVgOKiAhlREUSGDL+tJGUstCblZXRgsNCs6nhEUR+MXAUfRHsCJXBwZm7Bj3AFw5L2AI0MWUmdF7/iJhv803dd9VOSyPUz2sDawf8xpcH703dq1HnzQfm/djybP3ne8i2F0C5Vv/0IsVi4qm/P9VaFrzt5S0TM9uN2z5cuPaq+tKTydJzld35PFFLT/N241QQZiGFnIom9A3WNfcO4OLWUkQ5J1Jx8QPD9S1DI1FpCZsSUfRaGL6z256quS0t+RRKIt5C4pMam+vErDvC8bEnDuVUKe+cLS8uPltedKeqquj2WW372bZWeRskHjtTgYKfg6dUpCymVJoX3nkqPhQ19FB+x7QSaTQP7B9i/197TjrUtOm8CZDnao9YnF0QbAYNiTIWtBtG+Xnlo1HkngltZkoKTY9u8uv1u2ermKzgZXUw/ODhqFbRosXVb9cQL9+v1YzPDk70VbAQ8fRheLvvgP+ntgVjlVmCNpYfIgzTcif5NMU5mWBPy0GmQhmj2Bb/m7ouJJJtWh4KkcAcQQJzfY4P2vKIP0ZNCThPpgqsLr4Bivr7QdGFG4xP2QsvvAWUNcqLt6ZSTTZyvpw79DhLp3uUNXsI+jU2cd7NLj/iQ/Ixf24ZXjL/JepLOT4+MrX1aEW9svVoamRtbKJPxGdwRXk9So0qr0fE5TFA/vlZ+i+5UdiymnJx4YGy5YKYpgoUKTp6elfugfqO2om2VkjETtZzbnlwhv9yp5zDQIbxwCd3+Zm6vop3MlnFO10vn8Ov4q9RqVknzlSHanp1X2DcQtczf2MLEt+xHdzc1pQJMuv0n0KFd+epnekOAytVNbpqKHJvjBwT67MN3mTdO2Kc5RiNgyNlVS3/pSwLkiB4ciIQ/zKna6oLbJc8/xBVrEajUEo0ohiDQWiUSBRKjURpdOg4Ai42FouLi8emxcYS0kAqjaWXTS5N1unrxpfGoWeGEcMgcG1vDVPuZolIjmJ5hP+jkIZOS5iUTY50Ng1XFaSLa1nkI73Aeu79BzoOmxQe/JdaAj4iaCJvoaSsfkZZGIfMhDr3B3QXHimrT2sJZ4gpEyHkJDgamxyRSo/Gg22Vs+e5Pif1AcSV8huFrYmdoojkgnLKPrTrJmRpm+poHYY9kI57uAFgW9tZU8/Lij5rbir67LnHlA2ImQ5LgMbHQ6BhoUfi4yeBPvDECD+NxR9RDZrnowQhMZEEb5o5YPkNSzvOfhxfm60G2yppKGMblyemDJfHKKPrlyenNi7PfkfhZGi57Awth8LOKOdwWOXgcRK/mneCSuWt8av4nIpe3TuZTPeuou9s5jzaUz7U3XqBD+3LYChXBgeHz0sSp1mUYEXJ8PE0WpgIVaBWyTNaRC8J/ESd32BpLj7qruRgRxUNmzQvHSiu0es1loLoWy/fxTmsbujX7B4+02MdbXpLr7m+AJS2kVn9bPV4YoNt/WL6PX9nYz6eWwZD0O2WkoIdVhvW6nbLpLRgpzVgyA7C97xcTxWMdfd8zc4U2R4LmQ/gcZ8ub65j4h8VNua3ZOiHishzQggvWouo8EBkPnFEOp9/Kq7Sk6Zip5YH0mOTfFzd9HGcfFKgOKsrR0xPsElHyOa+96d0Xo7yBlKSDolOqmwgA3tkRsZGxvOniz/nHswdTvfNj4D9J0bFoZhisoSNUhIPPVk4EFtqL3TvDRj1aYhBF+eKcQkJlP4XlGJKUgAnJj0gIyFHnksVqzsA6X8OTVezUumR8AfKpRXD6sDku8MvXunJCsolRfVFxJM2fFnvOVq15ig1nJpMWmWJweO3iNeHPTHJRS92ZReV9mJtoM3pAshIqIX6prZ71aqB0Y0QUakgRK9FE8ZJ936aD2gsJmFyhMDqbKvs1E8xR9tOVWOFS8riinrKXeF82Z/321s6HtWVvWgZVX9xw7eW3psMdxYLFmDQpwNY0dlaVPgU0ujijVTEaL2Qz6yQwtfVOa77jtenS/qmzoH9NFo4Mq4tEHKXEFjhsGY40GhHVgS0VwXXH9uvy7nFxeV81+00XhIIzVfM8sIN6XJuZmNlP20sO3HCJs2Z62fxj7vJlTKChk9Sj0rgAdLOALwuKHqIb0uvi1EMw0UX5v5k+cB9/xPIYR5+QR6RX5Nruwj7EimFAj6cXJMR36zObq24uCeV7kj+JWj7DxgYuZYVpz4ZkhAUuSvfejZxdDAoQLeH9G8oTLbpCYfrhk/rT38a2EP6XRLbwHuRiqugxC4k5h2SNvL7Qz0yNGd/n/HTU0u+HUoI+v6UyfznP6lM8U4oH9yWGszCEbXq8YrtPFtTdxM4P/Nq5hw4Dx2Ps8pXFxaB35dv9HucA/qZ/V7WLw9vDgMHOgSyCQEGg7fldzZhsxvc9uuv20m/TteT/Y2Blfti0+dE5tTKKaIA69ps+WTS97Xz3bHlr3Phbe0Y2MG1ej74wRvpeWAOP1SyPuLGfLp7BAEzt4JhxBz6zmdQqjX74PJxvRv66e7xMzUzSxiWxwVDnholrwpDDN6ELO7SS6ZPcyQHL11aAgGoy8TBXfBtqBb7wtmLq8lw835y4uIf8eG7V0WPte/6uI3s4snPrq8Uxsu2OXb4yrfFL199PQsE1k4T6t8f9wy1XFcniaA5l9SFYLC9POtpZ/ltk1zUYkN2duFAyj5spdWmfn/TbWWKMCn7qqpp+EmP+iNJCJP2LNvVWu7BxVQUEbCULidZ6nqdXJxXL09dlznlp55oKBTn1hemnACQtTv6b2LPxD7GPEZ+Npk7+QAJin7Rb5Ei7XXE5/rnW9H2yhvn3Ngawe9i/9Pi2NsvxSlQuQ9CfdhtO3cm9luk1DrGfY1YzYwzyQnbi3ZA8GUCZG6uHD2xOeGD2ol16jS9XJXBKxSCDZqAiLzwig/bhsx/u9W7UHc07lBoV9yNJ4cfeB8fTrpjfncaYn1scVJ7tEr0xKJJzLOCdH2tBPiaQrpumh0sOK53i71O3r+GNLeEYcRcs3Hph3Ntc9IbvTPeoXckIYMpFaoAud+c+6wbYnagfEJlXr8kJoq30Tq0SzN11+v2h9EjHjQ9m7ax/7vCMGsushVsCpS5I6xaONjCPabci204glwFj+OgjQ+tB947WANNk9cOPrtGUvmfyaGI9e7tmq5aWDNFH0uFXvt1ZGNkqBUP7Bgfutnf/PkCd9P0oeftpe8nBCdrf/3dqgWD7bqsJ3D7suiFemF2weDPp24bjB3v30h6D9nVWLpgYyqVROD+f/AXuWM07sDAAf3ODyGgXvgvvmDo4PSOf4qqP2x2AE6fx/ElUwNt7dMDJUOJCDY1HcEG29cWJR39wbY4f6ZOy+HgcmaGTk2TqoWsYCg6KgqKDA37vA/RICoeF++bnovTteMg2Ocb7x2FFQ2cKNi+6I7AwO6wCrNCXQsngRxKDIsJTIACJ829L4XvkoaeLwi9MiMMfH/F5fEwKBEPhxOxUZg8NhPr6e7taeXlY+Tp7QF4FsE5n8lJHdM7Dvs0Ym141giGH5siXf0Csz2R5tLBkVwGIQs5DNw+4A6GW7wpEg+dEd/F1d9i9mffYwyo1PRKDqYgJTkZnUJGsvAt1ffzyMB3/XJ7uFesoj0cEFXWPKBlBfMY+/dz7aHvD3MfoRfIyOBx0R4o1+ol+N7wj587lwWKQzTtT4G1wy5TR5R1Wmg+4n9B23U/P9VEwPWCR2RpWyRKPN47HREDBTA6Kd5qL0Hsvgb9FiL6j/wZ8PR6rxJ08H7ncNPd+72C/Y7SEqyLvfuJhHe6AZX+UmSqF22/OTNA6fcLIa9/588L25vod/wtV1skFqV7NAnl3bemvf0oTe6aXl6EszgXWJ41ukI63zIledVqlkSabvQw78xxAHQlAeJgSHUhQgL2en1a653ufh9Pvv/gay5pLMkfWaGL0vQx8ARC1xdyz2iGjkEMSyDQyXRRQkeu35JfdmJpBoWNS8y26hc++/8aIuSQP1KI94c7cPaSbB8X6Pb4is+KXRYDYR7QfVhoTAmMQevqYjBRaq9TkY35dIcATE4mcHB4NUm5DwMNyaRoYKRQf9/YGshD952O6p9aMiljUHhmbMDe7H+VCa8KXgF7n2xg9vIgMHsJSLaiFXfHzYWP+GkLoPwhOC8seFESviuy/VywfOWL4wuLrumP/pGheEymlgQ6J2elPM3Q47/GqI+XlqScSPtM9IwEUGs1V/lnP335iTQB6v6xT542PsvYJHNar9sDhF0gk+8lrxKt63tvuQsW4jC3zixp9n3oAtxpgMhy/x3k+hib9448gU64mE+8DXrFJZ1M3cfxO28iJxxbl04tGeTY1dzS1K9v45aRiaf3MhUsXn6aUrbHFENatLe6J+lpRQxaso6Wtm/4yHKIDdxhKE2e+EmLphgIisne2Lj0FgxYhap+DOxhyUSf42Es9xXVUaHooAw8K7ivjmle97ii4/n9qEH9P6fNmf3OyooMpRrg18MmQ0OWUx9BvzhsNSv7QCF4VnhfhTRAlFu/0G1Mg1OePPBj0ztWqDxs/pIWdm7U1JYPXk1VFz4PYXiGLH7K/1n7MuGILvdiW9/Arg1TGC66mZyrWDFIp0XrOlj/2OeEvA6ViMDMKc7dPUhO8poFdus8Aw/EFBkmj57zoxJtNATNQWWF96ZO90/yk5wy3c2/1FzrO0YT/kKJQoBrbYVRSPChdeb2EAjH0d1ORbGh7JdEpGBYhfGqvUHmxYHK/YzI/TZFFOt0966j4XAMVrMP4UcyZwCsQJO0289ka6uh4Md2++Kt2fm182snLj7D3wJRYNyFylcT+QsywWld88Cx8cQyn8Jwjo9bfDzW9vAo0jjfXGwCWzHlmE3rFO263ntWnL9iJS5oY6YwCAkVDmh5WE+sNwKOBfR3QmlLvfzaaeWJbP3dteUjN5cbNLprt+lD4YIcQRKHJW4jQLIZBYVCMohcPYStKYdMfhlkc4thlCOy8S2IxQcPMCsq09KzOnicqZCr+sIMpovF0qvjWXAsZV9hCE6UDLD/APDk6focXVuU6s6KnB0o6apukL24GtAardo7FD9M8mNXdx2rCcuEHGjLGVArhi95lwOT7MGsg4d3o/z950vgfsItHHmd3mDsjtlPC4iOdPmRiEoNlrU4s1Wl/b6HUKbFFCaCJ8BgeJn4+D3wT+8TIqD3ofQDHxl8f2T3M3OPovsB+aPKLFNU8edbZ98lIej9iNzOf8l3EUTbR0Rj1GztZa+iUu7j0w84NO5xNmdaBHiqfTx2IjiZNmEINkae7vJ/5e8yAsNwCHFaxEPtXSNcPpd5YA5c3i4AzQ7F5omxrxV5xydj/HP9/RlCYv2IRwwsJU/ZwUL/gOBgZ2gEdrynU3oQI9jVlsoHWNgyHkYMc3eiBzODAOJMQ996uBhuL6Xf7uzz0ws6h88uC0X5hEajndihyLPApvJwuBS+BQZ4OJwdiaP46f6p+CfdTx8HxGLOaftV/KP7h+I3EicF68XvyEiT7OsT8dLv8O5EkJQb5GWC8qxOvf5D0+on33EMNWhuUfXax6fSeFyBL5cXpC2jK8g0pJssKdiCTAVJ1DcIbWyYqy4uzBPJ3aHacQg2+sL7s4srKaBoH3oKkYUFWDgLtILqKXMTjWnXvRxERDTcQQoJ3s6kHLI0g8HKIu96VQEzHquhlUPlWM04PThd8lq8neHs3OzUrPEZlL52cGBeGM1K+eBbfyvAyrBe8bcaXFkpx3iUpVgJZ0eWvPhgNYfKh96Ch3lbZxpWUEHdDF1VGq1tqg/jaHKFkMZr8Iv6FBS/YkQwOQXdhAzCn6zfHbwSKbAsM+H5TTCz8FA83b0oEMeDAKHL4o1J3l/CG++C7MfxZFJcPJEUH0ckx8eTCHsvBmqfg0iI9IQlEkDexSqIxyW12kRQd+fQ7CApoS+j9BIJFgZL6gQenxWrBRqBKvCZc1bIky3oknXeBQD9Vlve33zMOr/9YGBbLQeFTox3GLVMOxxkQ7RdTGnhzM3Tnu0F2Np2+Gub/xulKlL4NiksZwHh3GC1TNorYR/3f+7qnxgRsRHGs35BiA7sownRyWlED3kIMjsUwOFMGVsGdtu8cQlDJDJLCghwBRD+zHIKwkZFWt5oM4a514ftFlYM7c6e5KzZB0331XeaohHFb58egH++yTLHCkJ3xgT10ct1eIqwQ5R5IOiB82CkQck/5d6aVq0poB8aixsrTEJOs0raXJIyLnwrwrb+gRAd2EsTolPwRHdZKFIYAvT+GcZ/gz5/3baEFMO5lX3lSyW4hD/YUN4BwZhf73gd0/zLSDrVNKvPXRGCzf9ZoMnZ7wHCdc+Qu9PEvb203bJy+W2LRRZhcnRIcfgJ+3Mw/FfKAnpqcCTXGZ9s18luORZ1uDHQR2nXIif6ffMw9EhVuVhTfxdtvRdgEVPkoRJaE/7r+4MVZtv6f5fh8zMIW++A55gZHsQlNWAk2YMz6YKgZbdwUn/ekSzb7mPP1jZQYw7t7v/FuX0rWiD54swJ8XZ/bVWmIEKh2iovSpTBdSg+vuHipwpCDc9rDdvKkmTimbIsEHPsj9ge2tz31X3w8l41rR/C/0iO7lnxORnRYme+5m11udm/wszhhUKLhh8fm0EhMLBfz8bxk9jIRP8QCUmgxOd/XyJ5nj809mMAPBjGI9ARJ/d6UyMa949YdSPA6/U+Qx+IHao6aZnum4Gp5dJ9oVFQZrS3eVtYd890w+BA/B6lhONtbc8LziFnKwtJsoIwF0FhrmeZkcSJQArLitgZ6yra6Zrmah/qlSLZuxu7CGzNcsiKIjLkZYgwreCkgSBvzb4ZvzNG3Glhq5xoMMjTiJ+GpIIcfzOdJBQYTmKqVXQ6cYUr0i9bCvDrfIrsllf86e6ydLfMiQnXTBqYBmWFIeBhYfAnCdGJQPAFG74AOOCcO+yeWLFxmkJG9A+ll/N9Zmb4XvTyUH+CQmqCF5viC6WEACjjQvelGDmAmHezmS5E0RwjsEZL9cAhbzqd3YxNB36I99LtJHWdba7mhMYyNSSue7DbCBwTHHBFomT38h9Z0eczs7MPHz8m3lPHPH5CuCsvOzYZ4icyVsXv7KauSa1P5RR1QmYEMl1JuVLeEybvU483fwpm52J4pEcTgQUb+fMabm15OXMgvjq9eiA+0/FNS8suxe7+v9vqu8tYLioznEcatxPd1b1h3c00bSeHod2PRQctL+kbldTYSKJSEVMx9SumpyS2xYnr8wNE0WtwYmycBumNClY4pKAbnBcdV5rDWkq+JODT7Kcs7Asnlj9EJ+LID9xoHgTJo1yWYUFVnF0Uj4sbj6H7A5NJZ6YaQ6wfXFw23BqafLIl7Xl+EwgLYzsOdB9oRNRg8rbhk9nRnhWh2bZ5FdZ54dm3PBOiWYTFY7zpAwdejZPBC4LB9cRSiSz7rEFbhdMExMVOMCl+8YgCNFSekDyQsWVl5vHPgwC07/bgmc9U8Pr8X8bupm+ctQQylFPfDn8L0iinAoYDgAnsFLUGDMNGYAYzoE+A/tv0BOaoCC0n01KpJgQW0aMC2DeBmp1FUmwoLHxdPUhcFxMJM1ZYOyUfmJ5DTQAljEdcMQ0VwbnBAYm/5b3MfEDFqHsDHdbPXH6z2l8AR0JGBmY2Z3pHeks2SwACqtcPTW9Od+m7LLoSu+6PydDIkAUInQtgyhX8rAIFM4AhL8ziFxQCSr6qqSJ4GTB9YKSGUaAdZmpGHYWCqJUQQYXkiN30NSQ1LCaGDyUaqwVJGg/yyctoLXgdPQqy4Rtz3nTgabdu1AnpjPBtsPOtB2z9t47YE2+s435wBHu/5IekQcKjlt1r95V7QRVYXGlHz+zfhfMFZAaIENIqyUYIFeSrbYSEC8U+S7CWLJ9JxLoespsePFcWknI2A8S6WWWGyTew1qUW82erVXEz9UhvzWBmYsW5DmvVNo6EnYG9xvyJlVteqXYvCUoU9M+iYvpjBQVupL0G7pLnpWqBxnq+nvmNzIrEyuy6aySGELFIZHb8Cb+00vr4vGsJLaBRMy2gyY0OrCawxs8P9ecq9Z9vGz5vtXkelJDL1zaScGi3UqP3dt1Q4+4Ps92EAd62rIQAm+fp01AJ43SPqZUT+4Ua3rafbG1vvC7Ye10oJxHQ32cauiWbtu3Wq7S9CAkQdciLTNdV/Hm09bj9faE0ZbauRnixVj0lv7CwPb82909dBeh7+M1F7GE35aO1Urzq0Dv0AlZX7n38W7nPGpFNve03912tb9OkUyqoIaO1zQRX/Sprvn32roHdaegCNxCjxPOiXZguM/y74glj2U6A1PvvMa30jI4O5zE4cbf/+ZBP6uOYpSG0ZLc98X1mAzT3TDK9QjPoGYCNlALdaSDG0Z6FCJmgoWUP2rcThV6dIpSyd1/Lpvi6UAqGVGI3M2A8t6NABmLaYc1Gz6LkCQ6Ui5ju+Gt64lh24vjjxLH8xNHwHLhUlV+6/Lh0Kbt0YT8NXrchBN9vNqylkvTdGajrD2PNJHnXUFfX5en3vDyatreuZ5mVSM4Pro6lPrM/hxpOHQ4ZThmevpWz7KS54j8G3/xrHEKb9TITkjmf8INPOHWYlNo2GvD4gqVd0jtYx6qkIJspRBqiuZLCrOsfkrbHIKgYNLoAQ0RhCjAYGDPvl+Z5U7T8YMH5PHmzZfLW1fNBG9Fe+SpEbHOP7fjYtZbikQP9ASXMP5eWtHhRK2/c7IvQihWP83t+EDU0zTcfUObNRGMbpyemDKfHRKPrpyenNk5PI4EZdsDHvrBwaz1WtFL5F0bEySjisvm/XXBEmRlKDoel/HqoS9IFkt8ltLe1Rbe3tmW6FHV3dnUWuRCdKQPXONf6KaBk4nNJjjZsXvVJu+sfaTmLf6WFu36imteGiXOeT7yba9gz4/wf+u3Fk/zc8++3NGCRodFlDsCgV4zEtKhTycKCT1jdI+k31ZqMG4MjWyxh6+uOhvfJIkBD2A4h8bYgNvXStA5Ys8M+16jWJMDx2X/TBUICfHefw8MZdRa5yRW9x2rwU0dQ2cb7Aa3qr8QNte+TohH94zbVT8OOnYUv732eHxbX81NHOI65qYfqxHmShvLUT/0R2SnCSgJw981dXfZGrSJfTxBcBvxAPwvGAqTcVWAeWAfM9l4HZntPAPNAEHs80wVpaBrO68q6lXW/22UYAhQ1I4mGX27ND5zx+LKs88NHILTc21f28am+t/K4QrvoQ/GhaBfXFJW9T/Taj323e7V/PNX3Vex/IpUtHldU9D3Tl/2xUbRXjlxrkmWza/nMpogqRWBhRCWruY7Pzm5QY2cVNe2VodYa5ILMOr4aJ7yyKrA6vIrVVJvijWzuIDf/4PL0cLLKtvczZ2tcOoMLzBiPrp+cgKkNRyi8hs2Vzy7vKji90gCBkY0yA38uofvhYTrE9/e96xJgeLrv4Z85gWQjWD0i7IWXwxJcvkt8IgfNECTPhs/Ydv5qDsk/eWRmd/9NRsZ/GIS1qOTGhQz3sYHM3IDiG8WXx6M8Mhpw7iwgOqxH6EHT6NBPQ98djslmNcZkZ0SDiD3PTkGPIp909j/pftT58BHTbsfd+ywB9/sixvgmF9zvf7C6Qy2+TuOa4r8F+UmpLHhANJYaml4KC3hqTNrpji5BQ2LO83sq+FiXiYT4CZ3JL0wSeMbMdMurPT2rfOfozMnfhRjY3bCAAXRiCbkU7k9OxxDd0EuPCQN74pqccVDr1FSotQuuKQ58NT47AP7mZxdrsK2eWBfXsU/L3LGlknw5/2XXS2yn4shvoDanc5vH4G98ZQ4AMf04MLOusCNcvWmmlpcFW/ce/ub9izU4ml/Fbey81h2jr5R29uDcu9jmEyzPmODmYwtwWH+ag1azYU79u/GHg6zJdiPoMtipwfyq59JK2Qrnf4wbrpYrS8JNGZBFO6tv3QvPOhicFA1kf2wM6ShOMBzoh3CzrCHdVelGVvQKJyY6PU9EANfSzXNMgY8yMtRr1CdcxoujGL17p8ZgSM7tBszaW8OO+vGp4oTdumIgOiJWLshDZ18Elr9R89ElMl75uE1kl48VdLrkUQyksTspeQsjjxKsj9TclUmq6ZdpZdqyPbSpVVJZ0FaquZbFAO2/i19mlP/8XmsqQOi5/71gUeSAECz5MBelfzq+tB5eFl1TXCzbC6puK0YZSbxyFXnDH2CfiX2vH7hvUzNhVD+DFxrr8i9s+1MweJ8jKJYzL9s09XvtqtV6pVqo4SYjGYh4SasmSkhISXQ3uCmaBcTWM1Q/LOjOMszk/gt60ZPUJC4ipis09EuRxGhYfJ5gkgABS6mO1k66sinO1T333+Q6xsANyPqFPBJJoduJU8GurDT8ksNm8Gpq6gUR62a2Mt8XulstSmF197FuHm6tun+OlWlHKz7Miv/VizhC61fWDjI+c3Y/8DauI4leGnLLz57eyqYMZGBScCC6F/qHZXSP9wHZHs+QR95m9i/utqj5ScKGJfWn2MJHhmfEnkBNCgJi46uKPuZ2ngKo3UAiboryz+kNsEoiyGUEguxJkq+Uy9lpAJ3EvNvywG6pH2vpExE4XByRebtuM0730Sroenf/lYYwcagqtDS0wX9F76Zg+GjHGV/lxL1Ju+9LFVYS6pYb2R95LS4ai41ey5hxok44WTs52jg5AZEEHlH3csMlYQwaTMW+WbeZaKhgjLj5rTQQyov5rYy4K+jqBL3vOrY/sv/6GJ1A9DXQE+D8DZ+No5M10C5xTWAkAC0Isx39WqTN+HkubTC7f7bVqWykKZnefX6kZfSvP7upiik3Zu5OViaTFUGEJu4uZrUcbGFZF8MTcWH50CoF4iDsRt/zCwLZYogf1hsrgUgO/P9OovPiedRqMwXORhAT80PgLGDmOgfTztMj6s4XQx2QnLI/42RCJRiY5gARsHWwEvHm5uju9TV8m3BUD4UJ2azrqOQIknvtuxScsLnYHXzU2+Hb8dyEpVe5j5tt9+r9TXQUjXfvDtR326fAanVE0FEvcLp6xvdJXcAizvLg6U5xttTF4HJ268ZzMNcTW2J9z/3NAOzXe9vG2552twc51N7W3tHWca7t7bYweq9uZ4TfzVwKZNSuH8OjOK4DWK0dOtbYx57RGZskrvCDY9D1JnD7Jqrff2PIGQZ268vFFwO2cLdyqhLQLsNJLTG5ng7JXKbSkZ+tiWiLmMMfJRyNJhsfPu8iTdKqEc/4b8M7l0A6POjwnNoT6mpEHQvtjjMk3uqzt2u/LFO1P1oynP9EApn2exyp71ejxrBvHUJkSDU8MCjQEEgW+mDScCjWE+osWrFr77pqT54YWKO43gOWdS4fvlw/7Q2Z0CpuGnOPlpaFwvkaRixnleHSuY/HwEtvUyJ50c7qtXv+CVfDPmk7wYUQgJOThWrDmywdrp6cK1j4UEHyxoXieknNXAO/pphftccUTY7h7qtpmQVsTWXRsZgLZVp4ahwL484knXaAJWo5+9U8Fhn4Ozn7KzatXoiqpITsjDqm9Cwg5TsI1GeVoZbNgzJ6RauK07P+YEErBJNA6sGWBYAq3g5BiTLcnOK6aGf5rcBDBD+O/vLUO7vfSSo6KQU+O8OPhzEZ08SqV7iXdDXsr54foqDUFyryVR4RCn25eMpCG9Lwjdr2Xshqn9VWrvMvBhW6ykFF2MPcIF279T/a2mU4xsRBokQ1IafQbIlImBsKV8pBW5g/z145LOQXibRQyf4ABqwjZM6ZRJxz7ghhwQL2w+XiqiL1l7Soy3dakgxJuevOBqwYM8U+synteLzwlHVyH3u/7yLd9Q67cm23dODhNBffrymu490/L7RoiXOGptfXZRAAYBMa61LTcc5LloBl/WrKLFWmOLyeK51a18EHxjgybqcyCw9XpqXstjVdtDF8fLyIvVdgAL7vKFbnZ1Iuv1gsX0DZVG6LGjeMSe9F5CTAfFbCjjigJw1Tnirj8h3PbxbL+cXJuRnYE/FQyOJunDOUUl8bv7c2lTLsbiX1f6TkObRTMWxfg3dlc/o+Mkvwe+p1fXXn7vY3DBQgrpxbS/+h+kRXInlVYMFjH2fyvfElw7x3u32GfcTsD5VTyzJqoPlZI/4rkT1FVJXW1bAvI83zgOvu/YBmnV5Ga8775ODpe2sPLuiCnVVFB48UMrvU7gbXonqiLw7AEXmebKaBTmfC3dUAVVu9k5Gjgu817E0uiSpwq4QJVeqRTGst/L3LHWHmDQ2cUK+rcMRPWgt0OQeYmSwotpRUEGzwQ3AIGC26haWtIHAV8/mZa4q5+eOXIyMpcJhUf+b359HQgUFJXgNw9nfmJg6f2d9ply0QQ/cY9kK10exxHVbENPq/vYF7G8Fi3mqFJ52V7bQQO1U3g36WNQoPdbCqSBeNOdRKN5Uejvro5mlvuCsL6AxxvYzS4HNubXb8oaPJbq2h1UFV98hoftwfMnmJifGY1EUJSReHatu8j+08t+FoNtTwoAbNT3JBp3xgf8xHOQnZJ7IeiZGnHTO8PuYOPcKpcgPDqQjegL2tbk/WtknyIEPAj4H74YSOydJfcJLyCJLJpUphErKz52eNUwDDZK34M4ZpUMB5ccB8AhVdVp95exTDflDei4W6nQZ4+2ImYrHrl4LTRvtfLzbtjAFqd3bfBdxnOZdV3ga/pu4adxVNhyx9QusanpN4ti79DXLVNXa/IvWAo8axW+2gcehW22vsqfuU+2M0l1Qevn86/ikLB5fOf4ouyMq55eR8TnqGPJ3GC60ID2Am1770OS1UYok0mvu+KHQwQULSYYqyq7R54hpt9htVY/wanHtFSBwJBl2DLELhiYBLn2szk3nDvJL0gMOQoghGmr+drz1EwbXiugni1zO66qCvOBXq84fzhYcouFBcmB9jpRSUNzpsXzvHKq/2OR6Rp1M6djs5KB26neyV9kB509EULsPX/6DQPqxw8vinotvLPgl0qKp3do1OTW58nN+qt1F4P90Sj2y3pGQ0Qfu6l+nptQfLfYW+J+GmgnW54/ZCuk+YT9E5zLHo09KorivQlE9O5kFBv7EeCx9/U7Ll9f3De8+3x8aUYrGp7YHhDf5fOs/fF6cc2DfPZG/LUFcEWfdG2h+R+kRZsfuOZM974MNYPFjJOhQ/SyJ0RaZQN59rJ188E2naSFw/mR9CaJxdOEBFVZLHynAyBK3BND5vO9FBdMucvORPNqHjOzcTs7V5lSx3qYt81GwRl0cxd7qg/519BYOaWUmdyDaSycosvRAfPLJBnLN2i7pgZ3ElfjHI47dcuyXP31aCkma3Fqh/1lGqfWojU7JG6l6txs+lx/lVgq+5na8XL4LDz/OVlsL//kdJ7Dp+ms61NU7UqJxtHAAopgF0Kb7Qslrnu3BdeOYjqgByiMFwolkSbUn2wyh38J3DAH1F5N0hs3tpCqjVYlADuPRTWrZALO99S2RsUPf7Hx1kVNZvoWQxA2vKfUSPiYJ5uKtIV4pcACoWvW4cKiUjswl4XLbPRQf5Jrr2jkRT3j078aK4BPzRvdmkYGx5LzvwXmGl+O6/CZrhJI/hd8MeY6ihs+nh+2+tb6NiRKx3KLBraMRj4t2ExwgLBYhuC8cQfahFIxMNJQBhlb4V+Zp4Qib8x15A0D+s3jaSbv8v/hmiTf+FNKnxastJHW80uFA/luKtjC7+iTEKnLNfcnhF1y0up6AiW9is26zXtsc9qeubSuMRfCoJP9ccAVKEDmh+S0qzephBcSotrHKho1TW0QmgHnRCudBadO2x6XEt+vumuaaLtbnGemPy9nRaHL3JYg2E22EKHFCd6PjBXkCFbMk75kyW6hWVbGnKRty2Xus44kyFDERSdGEjf/N9LvnHX30+EGjW/xm4pRD2R3hsomv5/SPCfuAWEXh0MBaDAWdvnr0nVYiAz74Y+eYosa7P2LnArkQfMHzoZrDuPkrP+Ts1lfO77GCGsUxqyr4a0COH1b/9B/8HmxjOpl+EG+r8F+8aQzvfhVWgZT/7DnbjlskmW6excQkhAR0pvB8tmD5p2YBqJdXHynHTcC733ul8Id+PVM4s0a3H4v99ipn6u03b0dJVW5AOArFLBfLyptT73E42RWlbSPVijEuNSg9zMdqzImFEyO/ctyRpY9uswIxbqlZCI4s9CbAwmz02afUBGiiJIgFA16SoqDcy6LRbvriR03NFaTntWiuMxmr3LyT9bTzj/LwC41iUVCGw5/zc2vIZolb+Cr7q8/dq8I/49WD/a6zK6uebteD4H7hg33+qjx50Fo0lxWLHOh9cKR+PTSoYB/c5Oz82tnst07uXP6DUCNP18AmlzSt/E7EHwmFQOxXjYAKPsFMBT0xpWYo456D7z2th2TmIaUZxnBKryZWYtpTgOz4vB7mzU4eLCuGBZnMPoBd93CYStedEVxReMeR3RhWb9mlgHHPNdicixYNem4oPkbclRS+k3311reApRH0xUZgqcljC6mK2ZpQksT+omFXdqq5Fj02tDaXnrzVP3ru1cCvEU5XJKK8D463E8EWn9zZqj9O9C0y7ilXSj9ZcvyrjfnrLxuNeSoEFrIW+tQ5dOL75q+hjxeQ7f7e3JHe6fji0zvx8VUy+Tg0ixQIjQrCaBLnLOeG17GhzWXf787rwrpfSacutF9WqRh+tAINsNJribRUdKYz6flzQ7fZcqzPDa+spmd/Ir11ZawxSx9GJkac1p+hEcGZnbV817w+zYK1pqnqX1JrfkFPN/9N1AKqzjqzB+/jIi6r6oRelx7+SnSSrTfikqxz4VAvmEJQ8yfzFDh0xZqt+U9ve2ln3Mz05cCFS2NH9HEBgA+5yo99x26BXlpIfFuxCeKDgh4ChFyXs+kxntzfJ7+oPkz00q2/EfoJrDpT17guUCM8XpDpkujYb1NnoEqTqENw0/GJ8yeXzWTVkarsdT4F1JZqpnKV8IVRZr/mSr46nbj5Os0MZ7MahpZViofdKGKP/H18zu/QdSLHW60cqAuq13frSsgB1Jfja6vjgwYo8YQMjBROFwQmq2cVHeroE7di0EjSBWnGKnrRzH1I1caAQdikp/cpnY6bZ2JhPEi1FoxFIhhE0hJZEjMag4FAogdGElXEL+yR4r0h68kF3Mlg8nHdsw7+dCMhowEEyGL856/+Izg+6ptyuhb9HFQLmT2Qyeh2XJMFivUvRFGBx+j//xCANNOv7fOrePeKUMhB+kUNfqW8gr7uaq4eXLJ9e/PyQ/SdX6k7e1IYrcwtWby5+I92xqa8eKWwm/xUt5M09edHAmbSS0rNpiv4CobJP4EvzETQyx14sLiuP4fO6xUxhE80n21fV92idpBFyeQo+lVIk4HNVgn2nMurz8+XV+RmcmpyC/NocMDlVdEBVVbWsKoLjs7+TpmRAZKNF2rLxIhkkhS39DidYdQv9XSbuN9FQaFxc3Ncov2giJCUVD4mOxkOgKQQIuCMcsTYXOdsfqo1t26z2YYFmyOXtsheDfaU/fR9+JP9aLAeS0AqPOhyWkz8ioC/JOJi+JiafKfQkg/j9/d4I3IHZnT7uVgXuWMPje1Vy9tENSXe+AVfSayE7viujhiXUaJpleY315XSGP9gTVbiF93xez3Nc9sM7hFZ3t5TLumeG8PXRtFwTzBg8LQyCS6EkpxCJuDgdwINhzGXcJu6LwhCN+5Xz9h1/XwUplEn9qvkmAc5I5e1lf+FAsfGvVHBKoE6+PLFcYp6rNZ3eqvjc7U9g+qmjRD5zjlNFwdgVGPXGQ2hyR6Fs9qygOh1tD33rG4bzilm58AStJ1RO/CQ9NHSHIK3EC/LrMN6daURs9iQlnKvfUDhGJ/ELEvE4eWIiP9qR1lheWNBYbvLuUURTVrdyPDGdFYAU4GvvBaBMETzQuOE6WN5nzN2+vdujn+LAtu/XV+p34H1zq6e0C9u3G3Nnyyddze+8t/bzwtmHhzdrSsRUjqQb4HJ+x3+JCFRRDKLL7XMnu5Bf9QRWdGTwa58/0tkvYjghpeDzs0tvv6b70lW80XOvpuht35Luy3vu1QOfl1f+efZ4dxS6Yy4f3r/3X65OW5mrOYLLRU3XZGeW90n3IgYvTV/uK5k+CWz6bCc/YWeMmYuOtKRya5bklOOSoqyTm4WNvVtV7EcNyDrIN+FrH+y27ICqdXbRkJpeQzsF7+rsyyrUDoB7pZYtgdkWeT8wvaOr6/uKieiqOkJmx+hBfdSnY3+WKe13J6EoyEh04N8KNDI5EYphg+AJ9kwuKdqWLK4j4Iuonq2j+OzJ7+aB63vaH92eTbZmp6INnzw3vJ/C53DRKCEXjxVmotA5mTSMV7iXF+DwNfLyipjWvghB6vPb+1M+xalfYkCSaecbD433JTb1h61EEChyyORtLfL6L9eC0Aex9hPWY+f5WfPm4k+7UZm183Lyqrgoa80gbew8oxPc0dGbUr+LPv7edtfLi3pGsgu1LZJcVaeG0pB+C3hEuTnW77RxenFoGpRUU6lXqMfHmjvnD/TG3VvdVP+PQaWnpuIpSSloPDKSELT/nx3OgRzKfg9nfjiFXTdNyC8dwlA1bg0pwOhG1416PjY11CnuYpl/4BMp7utdqTvddZqZx62RZXBYaHJ4S/ho/tZfQkzeuGGi7df2GBtnOM4/b3hjZPrl725lNJ73mA7muP09BYXC4t5Ovbq4pl9haXCVf1JzpPfXG5+5/KuR0qjotjS/I2GcrXt30tPLk4CF+aBXZVkemSbLUogq2cQtnqR7g1Jm+HxpFsvtEPqVenIH2HKF/hxZqzyH1fQVbpJrRfKiKmGmuJtTDiwMf+/9O5sBxcfr3hxafzO8j+qE40pxsVCfwWDPX7lp9hhuIS4E4QPzDvSwBSpAj9E2fHsSD4VlWuF88YpidYm+VbupLN68rWhoOsnmDfOz849ls4oIIGlVrxfWHxpXSigNSemKfFFDWZlwKy/vwEVRx+b9jcHCvgvSQowjKPT7HftHMf84edHO+lsEXyDKdjY4K3vooTxqljH1qyVr5odg3s/mooYAU56e8lRBKEnkbhcYBBJ5vr9CWf/du6K5ZehAyJCFXdQYSt7jrbZvwAg7Yc5ZGEd30eKEQ1Dsher/+Nk1daIBEb3dlxCsK3wt+TpSclVssD+HxOIhcino9yvkTPUZ/OA+HCK0RNAiFY8A8P0UmWHBVxvXKqAQraSUhMpsWSUUga6GCvMTqlPJqKYktIoFPLMNWb71uybuEPYQ9p5nObgrgFnIB//HrC81Pp4REhqTRSUvpLnld2ECIQxGAni1rmxzgWbwraw3dBIQzg7WyE7f3GiDmr/p0VRk+L9ZaKb1C1PqnihhMJB5M8WDXHdxvm/DrsmaGdfWB7PD0BGYCaAmSd8WYXlS7utBzhH3EY7G1bL8GG2f4d69g1z27uhwQ7imE+IkiY0NAqLne56oBbTrjuI5e32V9kP9bbJ7jdkZbOV3oqsMLrkhHLyuAXRKrB/rxH+lktG90tuBG2mnlNErwgCc7cfnWrfWGsFwqVdXqIKcgMc4+xNDehGCYt9wUxrDbvzQgmh4Gdg7Dws7mqQ/pmvTpZZ4peHUe0Hw+3XCFVej2mKpJh3lDSC3KbvuXz/vVfN61Cz2nx+xBns6ZaD3bVTAYV2NOdL3H7x9LWzXMzyZmmyGBWg3c7Et28nz8E7M/8TYaSMUSlScsk8qm+56a211ab+GscbpeLHQyM2wEN3dcL0uP8r7NpfdfONP+y9Qe9z7U/LuHKWVy1kr1LxVOkgJNxiKQIsL/Ur+f+yOzvqKzsY3rnP2uT/Z0sH842GT9dr188Pn2ef159Pv3FkezZh5c3+Ilm1/wGHDgSVLjRTFMtQtIN32L90+U7z6Plrf+qkdTy15Sdz9TFJo9AwFl40xOo0mDw0Oh6W4wegK6QJ26/uLcZvcDpvsjMJ+He39msI++lrYrddek/U2x+Dna/KX6rJfVFu5L+JbU7ZZonLN2lQ2lHKhLSv7MDgCFCHzQ5fVKAZGVLm1lcnmqFJrD6NFlVmzJqrEWhU55Zm1zSnNrHNOWWbNc0ry6g9exsumtnz+4UcPo7BdVwUfoWkdtd36eJHF4/mUHRGpKSK3EffngE0tvhZRjP+4UaaT87W2/dj0rTkD7MxGZ+SVGMW20Jg5N5HNN1Gd8jpZQVY0pEPbOf3YXmXZdySUbiDfPG3W9yuoTiGoxmDtD5ioY8wy21c1r+zK7PB25S+CVFf+VvoHejFQ9aDcMh4GsH3p+YMF6icNRFsfw8TtBgYTtV2rvYlw52NxmO3AQMKaPxMe3ZhOiK2dHhUePTUbi6maBZDvTJUSrPxfyzPrlwSljfvvph+v/q39LZzmTsunrFxcrmeB0xYmfiesOD3ra2BmVnFYUXp2YGBGdopKro26qYoKvov/M5vc9rBggGzIDvdm/Q65kAf5cACHcATFUJKU/uFtYTuL9eGyQfjK6yyI/E8hwc8m5pKHeYKB7eEFu85JgJzmB/eUTFwhhLMWS2w2EvZR1yUOePQ2EZl0DW74iCNALkRCJtcWzY0QQ3qvm9MRCkn5PBd109AOFeW3DzgyxuYcAgY5LuOB1rdFqC8+HktLeSxiSE46uTqkhzQ8eqMEj3ScJLJGuJSo1kgn5DBKVoSH7MJjuBH3krJ8MElCgQF/yHCA1MFjvCOe5TmV5CQKCemIIsMEAFEv24pjzdgb7qH5q+EJ6/OkuR4bzkGKGFBCHHUAECd6whXm59+hGEQkH643yH38P9K2G4budrlGBLA+IrU29SKhvQhDSANzTeNX3j4dX+JeB4yws6EL2WCg2fxCDhkQJbwUuK148yD/NPCpt9Id9xkV3dD6OqL9IMackEwQlAgQv1LUHYaCwZhkvAYx5LevZ+z+f19vEiWex29l5I1YnzV6ivhTNS1ULttY7APbqgnTSEDl9D00NU49FwOoKVQQB998PG8STnmTkF9vRIGrQb1FglqCXp3GT4sWXXoMLzD+wHqTyPHihBj/OAy2FbM7bh/YdgjAkuB3+KgCITCxhDKE1M1HIdTxQ8mKMbteTI+iReAhB+Y5u4znbahYsJY+IYTM/jIQifeJXyF9rQlMcskD0DNDEyCWM+K4kRhaXzV8QqpPelYgiZmSsCYpdv8TsiCqvSbhLkU8IS7pIIZIkPAkctj5MR2zc1HEt06q7XIhDEzjezxoODoQeCB3VHld0CmfKVqozKaQyAI8UhypLMEcSctGgcrxmkje00oxY246iVIjb48p0qBerqNM0IUc0pLvId4IsQj7zIINia2P/V+NTNHjFwcGa2FWsXK+C6ipHuk5vlr1xxJXjNEvCUuceE68BjEkwWW8wPA5e46MtMGfPDLMrEDeiOJZozdiPEUDdEbJITjgdGZIX8K1QXEOk4TZMmwOBVcbmj8H/veylTa30mz1fEyAfWRDqCTMW3js43tM2WDnNy1CNSezYCkmUjc6STiCOaGTDTEhnfAq/fKtf1sAedolpbscnC98scIOiNcgJvEuYJwI643IdR1NHhSslRmNhvLZB04GeRHsEcUGlPFVbEU3+1qWg0SeQPSYie34jKdIdvASR6dcdwrIIvEdi/Fkt1N1xgyX1xJAKZujB1oHt3TWA+Hb0q+po6foweJR5ds+n4N83zaV/6v/3fsYcWrYd1XMTWqjlLYTnQraVdE3wXCclzi6YmsGJa6+lt+yFrwubeTv0ShQjRUJ2ogjQuob+tC9ogC/+pozyiz6x82KEV0MQFqxOtCkuipU8CXKHocDOsYoXcfcjTouMdUjlTmklsZxhM7GwDkKty/Ir2mcR6Ga/78B17heBdjXdQ0eXXptL1wn/7thcf/3/Pu2HJiwm3t3KamIt+3LQ5eE0K/pyKK2r2fG/uh7fj6I8cEdubIW6uIStpCBaQ+wD/Z8JZOVeuDsHhriF195MfexH2XtgV1fQl8vKJ/xyNvEJx5c3d1f0JT4x9Mdvu1p8LTseh7qoE7Vx2BhCg9fj90wmrGm9I6DWHXE6IYFPf5TCVqoL22K6P9nknxVBpLSk2NEgd+OvGEbxPW1SMplUY9BwmWVaPsVVFtGTTw9SYu2+PlxPqYUfT2RhungPVWhNE92Z4/rMXGEwnGkMpI1jQ2asEW/cfe8r6xz8bTqcYvExchZJh7GSQaTWVktqubcL8iDfCiGEilVK9k7GHovr4kYUS387lTwDJS0ehumIKqsLkSVZinJ5ikh9wm22gqiUYu3raxuGfkCu8Tmkc2ipBm5dsGu3YalAveG7UzA9vmG2HKh9JMZW9/FnchI9eLyONLGencrZzJol+Ov8srDQvXm8m18M5YkJ+YtePkvRBwJDFCFmwWJG7KyeaUc+aLMcDHL4VkXd73nUW1szFo2ocJ1bdaksChu7he3q1ujOqEFD8Md3onKOz0H2dxCvCqY0Pu2hjS+URlJW0NHxPC/LQyoebJPR4ZOmZBhZOicvSm0OCgCvqpgRBKxk8mYqIY6VjJwtTAiiTj77zV9Hq6C0RtjXAVjQIygY7uqc5kch5TkOzUJm4iPujodnagUsSEpVNhtu3UZWJwRvEw+XYuZlbHKKs2xmZwJLY5HFVyvQr8SElMFY5ZZBVtyl98VxPg2f0h24PaMTtFbYsOw6k0yA4yIr4WQuOtPeuPvGzZewvWYwhYEA2pcUzzx3nXEf1z/9ZpOmpt5FwOT0RrfazTE8Y0qiFNXyhxyreGck5oKCja3GdFGbVNcI+kSsyO0nplOqaPpmG12BMjHOW+jkeG6LgsTs11N3mqxrwBk3klommNfCIhG2sOyLu68HtSl8TCp0GEivPLb6egj0m86Hdk6YSeWecG4KjwDQ2mf9aMtUXGWpHZjK4lNMPOV8l9TKFVDl6rS++h/xHJmqYC1hlI1dKNK94++KbaoZOAaxGONBX2Q5srkIfMRJoLXpoJOUcAlpf+aGNFd/EeksOP3vFipLFUtKuI5uIMJPW3iO66Mv9f75cu6qRhoZf5HxZ/nhOZyduKCXhC7ULgviHifyMXNttDOgbB7SdC7uMHBykmoP3xbmlO4mOejS591E8W8uC73n78acSYEgbclhA/DAHbigVpYQPJ/9QpYuOIisvJzGmshEzawoPDKfBhwDWIMxuNEIPGLhhi+/jcyZL1VLJ8nNZcPugaQY7wB5OLJedD6Wm5cbwUX5oenZbPwrjYIYNHC08VUYI8pZ+C7ZhrvwjK+H5wMlEDs6TzELZQb2Wj+Kva6OcthDBrUFm8DGiBGhOwHjoyPc+27od7KT+/U6B5heTklPG4mz0uBrOiA/1cXnx+K+LXR0OlxcbzA6Bl5o2B+geGDc4ZBtBHk31wD+ZANW6WwvO+F4OCHA/moI+//4aAeqHVMEEDeYADJsUM/N2ywXetMJ8ETO7EKQdQchmKvNUiK9k3xm+6wYa7V2j/6ypmrUbBcKtcBzC8cyYtLDdqueZPbl5qehwXlDId5K8jP0/MNMflf+gbIfSRhT+vcxjcz+wM4hZhhwFP8us6EkC+VEmpnx6/VHLt43V2n4mCg05JBFJCvGd/0rXTKKP9/wY+H7A4piMjaIvLlyANW22BROR+6iJZzSTWIEaXFyYoN4r54ab8zUZy6LHxj08RaBEGXZCwpb634wIJGiDFlOUOCG0GeX7kcezWIRRD4HqcEvmdecfuPlC9SHAeeWGwJfvgdqmfybgk2BRQ1NnleiO45MnQBqeEjQzbx7tR2NU7Ddh6+dLvc5IkWLoFodkbrSMIWb0iDWDkKg3gNYkyMRy+44N9MXhXy83kSc/kQqIEcw54/GZal8xZsrrcIT2dT9QrdcJoLMofD6dIEBu+WcIgNyRcL54jqpdigzueQaLI+ZOS3YDFYWBskCq2kfC4FslxkvDz9fQLH4TsDxU0g//pwOqMcF630LEf25GI2LHaNnsLFdxMSV0CVZnTslcnhscs+1oLKay0O/z2e4F5+DwV8NiUF49/UAezsqgKvpy//4rXbII1teMx4bd6cOTjB63D4PKNDpPeJyA6FoNC0b4DstUDJ/87DGe/UYfn3urijGdIDoIZoO6MX6mlIIbNfOlKt7aEiJuftfC5sKcdAa6aWtnp3aheUIJq5wgCSjXuIY2hch6SJkw+g3rnQUUZRIYk0JsuRWLDIW5qZli0m8Ou4sFGBu02Jas61zNwDYN2WPaD4d19TC7BBGghHFPRo2lmk+4otTixHqtABbJAeviADNGnGaQQfueShJGAUt3N17hKM03MTovvWw8Jjd3kbSsr/XIyDkNQ3F+NnNHLPKOnKU5cwEOFdmsnr7Ymwhn83hta4wf8xLHF6toNX0tHeu5gInKqjlxOVl7mRgOU8wr4n3g5RFtAcKQsJ5OUihr8zDo9cHEuL5SnAmttai4uzYLEzjaAPHRYkNhZHjTRVnAz5NjyXb+oYBSxGDoifgk6dDF8InQs8iuJz9EjY/NBLc2WdFufT/5HlSshHrPJXkJg08B+9r+3xi/NiE+04G3YvhhGNE58em2hCw186+GiicWI00aRmGAk/mmyS/CQQTpSf2nNbho/8xszz/bYR8B7vt45wzuSkLDc2Q/J2iR7CzO4e1Z6G3SNUedk9u18KScV5sjiSfJfxudqUTQ3EDxyCgE9IA+mIgmlNO41mgV1ZY3K4WEAG0sOYZpiG0vV06UPxjUYwHmXCcTRsVIus7TvzR1iBH7bDewOdbni6juzwmMojktXJIPp5Oe800sjZ9ItDHcdfnFRt0ls/UVl/Bt+6neogEbSgojmf9I8jlpoAOjj1HSRwBsL2Vw3vEFsF8uBBKFNIGmyRiSDIjocYTq3s0OlpPZOI+c+JM0YoxKWQiDpgVCgEkxgJXJqa6puK2gfObDKInkTXSD6hInRwbBcwFmo009RjSHWcUe/gkcXBORjP9SwZDLdiwstGuNARyOpDFaEeM5eiEzf+v+guO+HYYQU81YmpD5ADupMpg0M+W0N8QDAARI0/nti7bLQfDy0NYkEiMLWwA3FDNCC+y0a1oWNZAnJ8YxCpcTPPgseQv6dlqz+cL00o4nW7coB4kqiFyQ9ColoBBqRRyuB1lDFVPEKaQr9EP+VzajHEhOpDW0A8n4tn63NM+HIlOUQZRX8K7DJnNaTCTwsl5CpUxKtInZNUgglwgGzU8aV5axjIVoHNJdTbnlDsKtIYWs9OPJ8LtfU5xnz1BIfooAZ9nyt8SLOhrjW6rzz4e0AP/xfBSAmQZKIGIJpnzDxWmMw1oxceEs1WfLs5ESHvX+reTLP/pNN5O11AIM+AesxSAzSAAlqgA3pgSBiDEX4J2vIWZbkI1bwOYSs036xqhOT3RYj/AACEivw787hY+uHBcFofs8lv41d82n8f7Li4wAfmubzlA8dK3+j+7o7pb7Cvb4Re7bQ3/N/2FTE67W4tkZlQWOsHYQP///9/2GfxeOr7hnjBf1e8/z8piiNHldjv3zQK/91sr5+z82n6/wl/0ntx3X10d3np/j7vmU8/Px/lYvsNJ6PfwR9+9Z40f+DyznvKmPMUJQhLPwM4nV85VQiwBkAPWy5cQL1tWY/8gKYj6dQzrYrzbFeMRaAAZH2Fcc+0gezCfqqhliJgL5CHfAmP+hJJHfQB+gKXoA16HTnV/+N6mL821UvGxdHcN/y2E8Onreq0OzgIkAlLBTVE+KUQHYdUpvKc0GyDJqIJfeUOUg4ZHSDkoHR2TUIoRy6uOgI8OOtbocIlM2bfQAnIU0uaAm6L2m4Aj3fNLvQ3xWyrbk/P8IFOcgOfjjEdAFrv/8Sj8iD3DKNmVDd2zh10AtR33oXLbSGpBvA/1bmLVnct5IaPesf9eFgCnOkITFztgRLyLIrYFGVcUNPLEO3lARejx22KgYEfRQN5dSljYQk2FO0T+qD1QAk8i1GZUuBKm6Icx4MjuMyFZYjl1t+xBpewx1MKo9SmHifV7oh0jDbabEKVno67lKcawEcs4UmK+pXensH6A/pgyutnu2h268cuxvl91uo8gdM27Cdj53I/6xt3sAygkxccPKoMXxhLhPiTSo9RTF/X0CtzGPmWlm+DQ+w2Rm9VyQkAbmC8yiVOP4D7rwS8BHCmeoNNADGouH2hy0huv7uhUsaKGwAaD8i0AKxuAlJaJ6BZz55c0p3G4+spJkLz5rpWAiXSQ4hUphRZbXSBN96o5g/d8L5L6G5CKMYtb0g5Kr8TArOt/sOSIws1OLO6n6juULdqs549uWR96t93PzXBWIgjyQ8rmwpQlxTWytxtT2uaHFoO7LKncWbJk0JhTsEV42nTCunpRYrAgxEA8/eSIQig/2/M6ppFKC/vawyDH3EisVX1oEbVfVHtNs+SFviRtyt50kqu2ANuszkCWIuWClqz0z4NAW2TZeb1GdPxkGTvosdVb6qO4zbx47oXC4tnqOFTSlR0odEA55q+hJ1zDtXsPPMmnhhRySIAa49NJWBJ9h0FkWdLrDchQkWesUjtJedwA+DK0Bw6yNGawG7kh8nxVDzMNpCn2UCVs/3m9FhnIyHA2uOGmKoCqsGYPAXQp5f2nbZHufANQVEqfpa38lr141FtqCGEPX88z29OJW/gqpTAOhjkMUVJ0wp0eyRxcDMqn1m0yQxgxBCCnNLeq0wU2Kw9cri3ROBBdLp2gp0W6t6NVFsL8WLfZtEjjJLNc1aWx+Gp7Zc6W4zKrKVo+7cS6WJYL9szHLnVm9HOiqltlrGRCrLzEyHQKmk5Cs/rdbRDQnVFeTwe4BhVVOfw+IWL3KNB1/eo3XoczRs0KkUqj/5/QuwEQEy1/7yV18zPa7bTVgK+oWV5z3gb3K6c6xuJZX2jSBJdBjfAxQA1L0iDW3Z0bRI7/86c/RJNcjbA+UBUkW2RzqRsMBZqgPSivmB2L6imttj9UtIA8+bMFU7CNhq0riuxWfTI2RirvmE1nJB6AgpprCbICqA3m18LgFv6BOSgVoKA3GLSUVIs3je7ADUeQlBC+C2A6XG4HxwmxNK3LC2dACDzu1srPqwNJcBUWyCx/FohpQOzSZVGPwFU62rtCQDAaJoJQ+1pMRnaeYjW6VurxaeKHr2OTUHWvRFvWehRMy0GraWmlaxe3hi7tgJZYJoLZIFBZAGk4uZyq9YgBkqm6Occxi3xK2mtyXGPG4Ra5I33fsTtHZBxhbGO/CtZ2hLdmgzvj+VukUOjTZ7VI+1FYDzQr63Aw8/RqOdJjNBCdzv2ZrxBlWoqqhaPehFTqsFsynI218YCCL9s9VkF8Ikt5H1GFw1keSCtPcsLdavAO5snQq0biYERIKQi6pEQqHaYV66WoX7nmYSyvFOTW+mzh4YvTkNVWw0CwMljtRRsZLSWwM8hnaZpraXaPFjTXKXDmVe1GQnBfm/eOjs92rwoGfgrtJiPvbuluD0cSCVRJE/mTBTt9HYbVNMbOCofoUUf4f2ttT0DgKwVC2iv9nVLdNymrZlALecCHi81gVkBo2iPU/CTa6AZfuy5pqXHIsvjAmSRg7MFctpmCqHJaiVHpczVFbVFzmm0+fwmCDOtdl8FqI42g1t+MXZkePFBlV+SyI98wraEW+unlRjQ7Q0QB8ghzYJmdnWxDODxWTlCTwrumDAp/f1hoGo/OxZjK3U/U4XGwjS7I0fxNMtJ8VIqFJLNVbCcQ4k1S5CY1f2oVSm8qB0gNeFpRFhoDql71bt0ts26LOHxmSn7pDCX8zJVwZk8pPwphwNKf38KcPs2Ut3YSt0GqtDqftbi9trYDtDbZg4l7bOgNot6/IsopRW+ONfp59AYKULlXqHptfpOPptu3k2ofPrhxtEMoDX+Mw0AWl6hwu6T3Y9Z6fFHq9DEaODCJgHNcyiKXiU3FG5oKgEhdeap2NYOXw6AWG4ldqYipW447SWA1kR3EMsAB22ZWjGFmes/8QL4Yljp24kQHVBITqzCyzmUSbOEkXwml8QBXMxu9xd18WU0CTgDILUaJGZ1w5NC84BQLVYaSczqfrqFUhA5rmVvPoAqCk1qM0cOPPSPJ2GRtlg5uxp5EGeNQk80puBKM+UchWpmUz9V6ddhqPu5B4FVPM1yqZA0qaz4KGLZ/80SHGOS5YhSiRbjdgJGErZVfU8u5v3yHwr2s23rGVqJzjTXEDi74nAHykCUnLeTTuDNDNndtHBPps93CR92ulAKRzox2ZA3ZN/V+ir0jgsaQRtmp5nRGecazHeBmJTBKYCqurjCE5SL3BDLQINEZ7F/kfj//2+hy/HldJFW2Fki2e3NDSAxpZMMoPmS31WCtZPmBc3+Y6nMP3OxjWpcWQFbe6ROOyfdbRawAun0Flm7+gIBAnBWh1SlP0L7MNrf9cZuWctOVO0WTC/rhPPLpO1mFitBu1tgazZHq2yVWKi1aePugbZRGtp1zal7RFIWXCk+NBXQNnqLdl25qjT7za0Kzge9jH3NpWJ7w1jjqbpYZ6pK8unizdLok62fw1DZqbLoCKqiOOpC6Es5cOtxjMWtcsmauACoaZbjR4AssiwigPyIO3i7qs3CT7GF0g2R+qQZGYndbVncMx1HhiRtEUvNumqxhmEquw2sFnQ1cHVWI1Jw0JiyrNQYNbtOSvRrasepngDlinFtJVBlpm4lDeqboDPbtV7dFFFjV9Q8VtiV1lJvrq6KL/JNI+1kZ4MVTGgFdK3zqhg9r83q6n1WuW+0GZ6UJdaerN/CEjvi48hErrxmT8wUXEHN79qQJ2rVDKsNM6y2wrDATlBnRqFEK9FKtBJtRpeGncoIXQ201e8Qqv7w5lf1FWLkbrbqz7IMh/llGa2+L7rEqkE925K0CN8DZKnFNEB3ghK+PYXYyMt7pd9XwS7WN2MJ3xixNZCo+xIWO7OOIiY6CUnFVQ28mlAsDSRIqLyrvUYg9C3RXMSkB0U0LFMzzJwlQzuBw5/crSOF4VypZ/TkJBdr1jY2cyaV55cK4fuld3xeEvVZAbvkZNT2fGecOKo3pnpn4gBQD5h6nf0AKS5hPADqSa9kdRerxmLD1EmeZHfvSQJuj0kstzylF2pV+E69mWbR3wk8mXqVWX+KEV9rQurY5Ezt1OjqgiciXcJ13uVkiPYAnrn51/2F7F0Ufr2CUyDp2UaSp3RnmiQfx90ZkuqJ2XiyjX/FTrUpS+xrU9dAqVK+uphV76o7U21ZdWPqVEZ4SIWqD9mZtaD1zqw/eVV8vUAzL5XbxkjvsKvL044uYdVT6k4MN7Q0pruioSx9Vjt8X7oNh2ElPxvNupOZ+ZVd7JN4l6yNcnGFIa81a7O5y1sDELgMdVGaJasRYTRoULVjJzoKhuef2dNJ6tVk4LlzD50JATp7+ZXNj1F50n9ELhEAgPd/uekA8M3fz0dzXoVq+aUOYGMAQPA/sxl0/9yo17rwYfv3CgY5PbDCofIdKhXCXOtyTwV6M4oQ7VEqP957HqkusQs7XmcDgdkAT7nAJE3CIwbmqic8fRb1BOp6SUhqYSVRhFYL6fuEquFNraFUNc+vVM3BS30iRhl8ogIrGzASobl6SFsiSCzLfl1TYCnKrESBwuEOedEHPF01TgpxUm+RMqKStHifAXrYH3eThZr32n8ZUAsUdRFpUTrMwP7FSLLhYKiGsJJ+WHmH8XoEX97BQhmhVMnA2QM5GfNOvoRLFJ4CsJAivOwhWb5Y6jXoOCYitqdJFPfiyQsOzpR9p6IwzUmHY5HVmbPZbFMhljeE1B88Ggaa6h/81YtjXOaLrEIpTsF2oexMQN99Nl6YLHmjPExcpZcmSaxolwFtwqkX2PYjTCuWmIrHTu/xS2k6WhOTKiIybwjQQyzzAHgekJpf8FIISbUNMukZiGtc8wBdZeNV8bh7HkZLkd5yFFUfyJ4DO1Jqec7RGMgI2AUIzhIqx9yzfdyEzeGCE1KCg7MCjMFGBOk68tQ2oee5uLPbIPMwiqiLq+lQiXfPMHhGk+8IHGlNOOEKCRiDjQApJRPH0Ca85UjQNrydF4E+U2Ykq/WgegR9gdoKItAy6Ckvgj6C1qZ1EiwKAsJCUx1XkyQ0iMrRrvS7AU5xPJcTL8cVyZ3Ar5qnyx6phOMrLQI6HVeuJEmLzDgmxlBBhcEF8xvJ8lCMI/k7eRfZOxHWBFPvMDIVwvdRQl8decDK4M16gKX9wAKUFF3DxpJgi7wI7AqWIaR0JVLnVCswrkEhsDrYDQDwWx5s5xgOKq7JcDDmWTer9sNOMZg6inCdENI/qgOwAWiRtCmFONYLaZImFsUPRKuD5YogwpapsueLZ+xXluKRAkRWF7q8xiKN8QMUbgUUDwpJZ1iu7ungFOT1h8gCcNRl/tmxscf93mus6x68mBsLbsKzIrCObJ9z1o40vlp1WHtssTEmm2oc0aZsnNOFK1yxzjmuq2rvVusEymWk1Oz2wZRCQ4vMJBa32gJv34C3IQWwHIChHWk0DI0xY58oJTWq5RM3uqMwGh1YGMLURoMyP05D7dNVlmgkLSSzc6jxtUGZATE3AymM5LPg9ulFe6G1DK0CuxfEnAkmGQSkfWidUWcTg959sGHpEaxPqdZCKvhldDFyKm14k/cOBVC+e0U+jusPeSrCqSekRglyI0IB7AZAUPlxlR2VloXk2Il6SzeoeD/nv1Pcn45LFUS1sruVpPuXUbmQ0w8s06KBgVM/RGrlONKcJynb8NZb1BWFYVYQVh0M2pi48EMH6n4iwLqDB2sFrBvL8xUOfW7GYqW3sribB8SWJZ5ygHoeTtMG3Olo8i7cKPDOfFkUoEMZWMgPC8/iJg6C5AqbNTCzFne8ia6GkFzIM2sI2GQdXMyAvrmh9xS5PUxOv8VYUbx1Nqw1xU1HUqCfqFc94fUEanWSeiGPKMnxP/UF21XltFORLBEaRASatUieHGFVGPd6nIn2FjDMtrocj5e+454bMLnGdHaygmgf4HiVP7t1BdEm94ebTt0V0CfskAB30dNAxstDnkhoVXSOkuhR6gyJe13UiHVqBOu6gz576RPijpSgtc52wjqkHbBIGbP4keq76GEpILUiCwrwhprlxAeEWMuSN+4LyxH3xcVO1Iiu1LXP1EY3zWc/N0jKCt5IjND/xKFoKLoKqsLD73nJZJhVVDxx97/ty2hfkxBrXGc7F81XoZGhI72XuqJV1x9KkIoGiwclGhh2YCSFgI0sj9FRvzXW7I+ldquzlK7cJ35UdiWWwZvVZgpZepawI+Lb0lBIgioRS86a84ZizeA4euJzkmkwn0nNMOL7EnVID2ZTvNbY6P09pRpj2vGPxFEbGQqfVY12HGhH2lFx8EExZwBg94dzIQVXQaDsgmvLYwG/HBSCOQ53Yan3/nPC5I3ldeRnwt6JTqNeg6p12h2Ne1C1CmshsP8Tyi9WOBA1kFIxNgyBXVAfx5FYJZxlZrGF3jVgTrrI6dVd5VmzhiqczDB1xdQwwXRZ5uS49AmrqqrFAxQ+2xrViCEGMVBSFz8pqFM3LICtUjkCf0ypmJpRq7Fnx9CwgZedzcs8rx1PcJNeM8Lu1FiahOIGs4K8Hh4CNqkLwuTDx7dzBXYPJmD0qaYlYs0Est0PUnrwSADLC9ZPoB05wFJiEslqOSAR+JFEziDmxOUZLpppSjhYHv9JqwQi25o0DyArj0Ahyb6tapx3ivgJ93KaK3tsa1HLcT8+hIoRq2FSVhFiN+ySx22X3bPWRpII7ec1vOr4ggk/zGuC6WyEbpxyFWlzJEoYfAUusdxszlQMiaIErZgb307CouxTIyjPkKV+rgAo3KgvBHyCIxluO0sqCfCV1gJN4xyei5Gx3UNbvS15he/imwek0JBCrvbhvrG5hPZhZvWEr/1NAr4ydse05e5sF+/sVnwnc0gXWpWzDHwP/BqArMQj86A8FRJpTSNltRgjLpK9sp54a19EsAQS6ZZCcjl6n91HISblVhWSzQfbDYCZ4L9sc8Dm2Ta/Dl0I7pGulGOb+za2sb8u5tGBFhkp/k/7igA38eqb2xq+fSTzvwOJau6mCpT3Zm+w3kZE3H0b4t3HhdrBINW5KeHYup5amnwYstNXW2u2uy10IqJzC4HONLwvl32XA3bd6aC+plNNQ6wtnI2oDHbUasBe15yQ6IzTBN4vsUOaZ4PQ3k/nq77er4SYr2l9VoN2aOyguWDuvNhZc8Q7sYVfBQDkTngv2GnPjmnM3Vkb90EJ5ZEywKiPtTO+apYuTE0U3fMr49bs5X74emiFfQTlJIdUZbq6mZ7MfhnoNTmjLciAYsI8gGKA7UIiurvJD2l2oMPmLuUiScuZk2dcY12m7x4Klfioe2AZScc475VXLqnU+4iLlMIltcpw6gZPlC5p65LXxQFc0pnRhF4yGHZNL+kbePgWh9esvhzZ33EO1uJwrTbbaJNtavTVWx8D1DCAuiArs0Yz4x00DGmoiFdSHBvuhFEQZ6QRd+GKExOPkbDzOIm9/6+flsNL4pO0bonhlxlaltCQtMdnJW46T6rhx/VKP6GQzuHJd5cjFZTll3FyvPBLvy0sPpYHp/l68y5ZKbVeXvpFHaQIHQOQc7FlMgv7JIicw42rjgazG+F9zIYNZNcHpm4LbT3UPPEnCWXQHqF/kSRF53ziw5dVk6rAu2QdgObTlomwjSYt4xQIGnkRN5cHW24kYeYiDZpH84gMwtlCUlj8kAMbHN7bNNOMgwAi0ChJ0CrCI8KjWmSb+FQsbj/iRvClDyHysV5g9CV0KsACCU0ULEdQJlwsVpOkLc3tnCxeyEaBc1tI+4SVmwjFbWDCCNskImx6HNM7olo7UAK0zAAZcKDpwz/2TWPFiQ3KIiUJ6SxiCUbMna6EwJZbBu1Fzx1VLNZmkGkQbIpMrRFAl28tNjbWC1wUG/hlBrVBTTlOXPlEdnEmFSSHBjRLm9yg0IT/T4NFnMdQC2eKVuVVRspekxEBhkStxUFbzEwMSEBNi1FdTo3ak84ijLamYxQxQZDEkiYeOpw0QAQy6jwpiEDx8T0Va8mhRg/kQROYoEBBvlzA0+RCs0F5w23lNM684XfFDXc88MQLb+rMG/pUoCijgioPDCuzt+AllgEDN/KVQBqJZ5MmIgijF/QMD3jx3Z39EHN8gk741o56qYVnp+eZJb2NX1aiHpubD6+xEgQ2XT76rPkrv1/9L3pSN5583/r2dp0nL5AXTjsqi6YEF/epUVL63ftyra6yYiPDr6rGf7dde6tzbVrphFoDYfsGWACQsOZq5y/BYHF4ApFEbmqWs1SAQhqdwWSxOdSV29SchV3hFQqIveViCSGWs+C5WJOT/3UVVFTqT3/dKhNJKqpkChVqYSmV5Za6hqaWto6unr4Bjc5gstgcLs+QX92nUASXK/LcqJ++EJRdd2dm5hbyuj7Zonzkt+BZjkBgB2K5UgTCLiGR/UaVNDezy+Zw6UIpgdAs7tt5kcrkCqVKraWto6unb2BoZGwitftIWlhaWdvYOnTk2IlTlAYabddTplBpcLv5myw2h6vJ40MCoUisuOOZ+7yAlYix4Qe/kbGJqZm5haWVtY3+YZiW7bjcHq/Pb6NdSzBYHu2+BCKJTKEClEn7X/vrDCaLzeHy+AJh5Q1E4qqbdPSqykadAtuHSSuSyRVKlVpTl8+6mtroazAY+zvKXG2ZHB6Qk1cAFZUIysRoafOgokqmpMuf10yJDm6W+C5Znkix4tTOe9vbGppa2jq6evoGNDqDyWJzuDxDvkAogsVGEgSVGstMTM3MLZw6c+4CACEYQTGcICmaYTleECVZUTXdMC3bcT0/CKM4SbO8KKu61e50e/3BcDSeTGfzxXK13mwPj45PTqkGzbAcL4iSrKiabpiW7bhNz0fqBWEUJ2mWF7gkFbTanW6vPxiOxpPpbL5YrtYb1LNURFkMq83uMJ0ut8e+A4eOEAwWhycQSWQKFaBmp7PB5fEFQpFYIpXJFUqVWqMlwqkfjKbJGCwOD8ipezaEikoEZO45XyVTqJCauoamlraOrp6+AY3OYLLYHC4P5bOvQCiCxUYSRNRjjWX8nkc3M7dw6sy5CwBKtx2FsXR/sKLQGCwOTyCSyBQqjc5gstgcrlS3byqTKyg/j7ylraOrp29gaATX3dfM3MLSytrG1u4z/2MnTlEaaAwWhycQSdSfTVUancH0/ghHL/TZqseHBEKRWCKVyRWwEvEBKqClraOrp29gaGRsYmpmbmFpZW1D3KMNIEaCFBkUNAwIC0EOhwIlHuBRoUaDC64IaNGhx4ARE2YsWLFhx4ETycufES/ir/3Q/Rbv9oBlVTdt1w/jNDMsx4NcvuC3mFxRUa3eaHo69tzp9voDTfd+AIxkvq439IMwwvEoIRAPMY5PPevni9Oz8wsAhGAExXCCpGiG5XhBlGRF1XTDtCAY7X5AwdCTUwyGVVZyD72NGn3NQXyCz5RaxE/d6wbNsFbfcpV4YFkUe30/3Qtckgpa7U631x8MR+PJdDZfLFeXUojf00fTDdOyHdeThI/JDx0hGCwO7x0skvAjDPQxuclic7g8voZHj8xbIpXJFUqVWhN/csMyj/Ts9qvK74mnUXpZqW/OhFdvVZRrdjsw+lUoEwHtBicMPG/2UtbE1shdbFn/VS2yBRqS5KSvSmp0NfAGLYRp+iysV1LjoJj/ZlgBzXrdA3NsocklOt2zVn35UHisHma5bVnWPOarcl3nBoH9EJ9x/cPOspuXjmMeC6k77vuHgk7zwT1+BkhTsQ68+xsc1p8XuO11FRjvjztY3HlDLObfGS7IUo1+9R3TmbAfrvOpxwYErX/WHATWghTinAyMHmbd0oL3D4I5tkNwHIOYNtGIOBJFbNE65k5m4b4/v5mi24Mo7OFB4FLD4UgNPz5K7pru6/6y1kJrO2LXMcjlJxmRR5LILTkGJUUj86h04W+Jom8Y2ff5E0+4TftgU1XiEg1KCkmDWnrI0G+0f8jS18UjatNIeoMjZe+k+0a3fjKT3WZnegyt1rXZXN/a/Fdmm2zW8/+3MMWIf8Qkd5wHhl8bWkpn7X66L7cGazvLaE9b3ecMsC9q1qcokUJLlB08zeHBGoaQKv2U/eNFPWau4/4SOxPz9L7f1Jf/B86MVYscZ8tJf095d3DxmKN9vA7bmbjN//7U88DzDMbOKQSIqM4WIcKEMi6k0sZxs8UAESaUcSFVTglAhAllXEiljeNmSwEiTCjjQqXLACJMKONCKm0cN1sOkEiTW4GUiWQlYspEqgogkUobJ1utyji5NQARZlxIpY3jZusAwoQaJ/fSzVqACBPKuGi549tafKJ9hQGIMKGMC6n+1V/J//GHoZncX1PXjAv2+WwGQOXL4XSKblDqeHM0jPq0nWnH4LmlJeZ1GvXlUhcfmNF3T5fjhUAYNIywbcPvk37NYN36h7WdsrVx3OMFjSZsw0U9OENYE1OoWl3CXrp8fapNhu8OgTcTizS9DrwvfdKIJf7bbp89Gto2OdJN09w10eoPGqiaOW402lKZdi4jaCHfsq/6U3j2dRx+0Y7C0e+PBtIGefWf73z6f+vRvMIgpqnvE1zjIuo3OvPeq78/Yq+2/nidNvHFtoINGRfJMuNCKm1ydjyMc34jAqm0cdxsJUCECXUv7nO39PXXMNv+7NhxIaTSxnGz1QAHP3PjMIQyLqTSxs3WJSySteO4ba8cvoP70tKQ5sF1EBBhwriQShvHzVYARJhQxoVU2jhuthIgwoQyLqTSxnGzVQARJpRxIZU2jputBogwoYwLqbRx3GwNQIQJZVxIpY3jZusARJhQxoVU2jhuti5AhAllXEiljeNmawEiTCjjQipt2tr8dAV4dsgTmKXZhOv3/dtzwxlw18hvf7boRkZaxCmO+8hPBpi5MF9WLaDtQejjE2Mm9z8yYHfOqTzxbVBAikaOO7F2cig2v0p/fBI/fqRkqa2ndgiS8Juv+WsFn+rsmjt0D5uML6ZCEhwD24uZ851ysSVtXMGYO+47W35cqG5+aowpezynwggXxrTXuRljNcBihVpDRSk/NzwSEi5zCQ5bEiRBAsSgOE/IWVDLzTL9sIYgAiE46oB6ENUrOAJJUAOmXaVxIj5Jsr9yzqrzHNUo8r3Udcn3QHkdDVSj7tNA57XVpQ+OoVAApgCZPiogtILXHBabUsLBKmG5EUTvLkJ72YMonevNPyTsQY0sKobbYI+hWEiq+B0rLWmlQam1ydIxCLkUQp1H0vxP/SjO/9JS6Hprn/syTi4yr6QwEZON+mPTSSyhKVvcn3riVHTNoogk/ObkVnWPR1uqJk+hPvDnHcF/O/B3c3tCIHZexQq311QhfygIxUq65hK4rSWTXtVJKZQQz6n24W2ylL2v8VUeGbal0AWN1yn7AcOy/YaQK1avWskZx14lvQJjGZF7Sq2Y8Ee6WIkU5JVWKnUiJmC5KNWik+phr05kMlWDLA5IgSojKT9/LAxQ5wWpIEItJ7Pwh7AAdd/Q4Nzj5bZaIoUNHfTl/ipa71MBqhHq4De8EFW1E6hbPLoZIq4j3FqQ0aA3N6ias9hM+dtmT8XNY2hmFDarVsbRa0mn1uI8js3MtrRwgmZZGK3UjvuYIcOnyai34t3FMf8enW4U9fd9a+D7JpBX2pS4DZVXRnPRc2qu07gKHqgFFna46VUZMzuo1XY8rJWbq9hdo41pagatOr/b230vphksAy7HOE2QfNIBk94pDbjC6xyZS2AIAGAaR8w5gPOzyvt7QPVHjyr/UlScf/KWsYjxF6rDThJ8aCLyhvpgSYAABkzjoMNQYx7gMg6Hh1V2pxRsMsWy1gpPwvqMADOZ/RXx/uPb3yZeYzkAwAZvdoQeSXs2l30DEzusnVZWBgE0wfS0uwxPOTzvaDamwV+WBABsMJGTf8/MEixf5/7QDu2gpvOZQxqLGwTLG2XXKH32FCN4W/EMNoigBMnkUxBAZEuf8RzB+NYcjrs/+Mq/P/PwulX8g94z6Azel2eYxcTmZ8OZLjbOIOWJ9N2H9GkFy4072IP/vOhO97LL4rcu6fk0GGQ7BIWERUTFxCUkH69ygoFg6ArTbBTZ7hafCWPmKIFmxFSIiop2cyUZUTEtZ2vmKAVmjGIqBAUFpaSkpKWlZWS6U1rNiKloyleqKiP3y0/EXhhBgxmYoDoSrA45RoIhkWk4SlPI0euDTBAs9p5BysaYcASLjTNIuc602rd+Drx+2LCj9nXXhwi8ZsKouH602cOOrKzs2g5zRtn8ZNRBFaJiy56DqY0KCXI6O+aGWMSmU9wmjKmiJJ59/sMLYqNMPs8UBn0zAEIwhnPzFiEYw/MUFZTKXYxgJp/iwXC4eUtEzpKUuRSAhvrugKRoJp8yQVKln/HTi//xPILDTevxVxAEQRAEQRAEQRAEQRAEQXCGBkRQDCe+87sTuMOH1efnTKQ/840vj+aYvQxnAKejUu1SUkZSKiop78oP37XXSOl0v9+YXlb25mmhpIykVVRSTnJyExWhlvwz5Se5TQnp7ty4LJImvewutyiUlJEkikrKv5KX7f7DrUf3r8TfRB7ffuCPCDzcE+LLesTvYFgSQIAB0/i2BoIP/BYcDQAA",
  "/fonts/Vazirmatn-FD-Bold.woff2": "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",
};
function fontResponse(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, { headers: withSec({
    "Content-Type": "font/woff2",
    "Cache-Control": "public, max-age=31536000, immutable",
  }) });
}

const ICONS = {
  "/icon-192.png": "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",
  "/icon-512.png": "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bW3typUr58+fv3z58iNHjpy2vG1DhK/m3pI2qLduKwbFxcWXXnrpVVddVV5ersb/hcPhpNikio6mp6ffdNNNL730UipOiUABQFJbBlRxWIUFEydOnDlz5oQJE/r06aNeEIvFVMZZGZSkg3mmfUkauKS9U/VPlRgBgAMHDqxYsWLevHnLly9X73jLLbe88MILqXKqu7K/KnNlmuaaNWteeumlRYsWVVVVtTX6yWLAebpeSdr6y6Wlpd/61rdmzpw5YMAAAIhGo4Zh2F7hP8tVpZQmEomxY8emYjEABQBpV9EAAKSnp0+YMGHChAkjR44sKSlJViBVzK7soGmabY2LOpFGWZy2+40bGhp27969YcOGFStWrFixIhgMKhWhlJaUlKxatSolzrBsa/qPHTs2f/78l156ad26dcncjjJbFlsuJQNKv5XeuFyuqVOn3nLLLVOmTElPT08VGVC9ABUVFRMmTIhGo6lVDEABQNpVNKAeyORfdu/evX///sOGDSsrK8vJyenXr5+maX6/Pz09/bQfDwaDoVDINM29e/fW19dv2bKloqJiz549R48eTb5GZUWU5Vq5cuXIkSNDoZCTkz9tTX9VVdUzzzzzzDPP1NTUJJfLIdZK5XySF660tPTee++dOXNmqsiAKgY89thj9913X2oVA1AAkPapBMqgnGbdMjIyCCGdOnXq2rUr51zZFHUocXV19cmTJ6WUzc3NZ4YXycSIerx//vOf/+53v3N48sc0zaTpV/VqZfqTX8fhEt5WBiKRiCpdODwOmDRp0ooVK1KoGIACgLRnknXgZDn36/yIcpmHDBmybt26tjtdHWiMVLdSdXX1008/nfT6NU07UxQde9XaysD111/v8/laWlocGwqozuD9+/dfcMEFkUhE3R7Of0BwFATSnmk7xkDZa+VmnklyaMFpP3Kaf6rr+muvvdazZ894PO7AnkWV8wkEApTSv//979dff/2CBQvUMG1nev2fc9XUdampqZk/f/7SpUt79uxZWlpKCEkkEg5ceUJIPB4vKCjwer2LFi1KlXPkMQJAkLPzlRjjnP/kJz/5n//5H2cmf1SSJC0tbe3atb/85S+XL1+eQl7/2UQDyR3gwWDQma2iQoi0tLRx48atWbMmJRJBKAAIclZmSErZq1evTZs2eb1eB3b+mKaZnp4ej8d/97vfPfLII+pgtZQ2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w2EVLrTvgEC5/Iwxn88HAB999NE//vGPV199de/evWj6UQAQpEPIQDK50a1bt+985zszZswYMGAAAKiAQA0aamd2X5l15fKbprl27dp//OMfb7zxRjAYRNOPAoAgHYu2G5pcLtfUqVNvueWWcePG5ebmAkAkEjFNU5WRUzcmUDZdSul2u91uNwAcOnRo0aJF//rXv9avX39mVISgACBIR3qG23QKqYBgxowZV155ZXl5eVpaGgDEYjHDMCB1skNqPo/a9OByuVwuFwDU1tauWrXqjTfeeOutt5TLr744lnlRABAEZYCo0WZJR7ikpOTSSy+96qqrBg8enJWVBQCmacbjcc65mi3hqKKxbIOu6263W3286urqdevWzZ8/f+nSpVVVVejyowAgCPJ5SqA2PSX94h49ekycOPHyyy8vKyvr1auXpmlJMVDus4oMLA4O1MdTH0DNwksa/XA4XFlZuWnTpv/85z/r1q2rr69XP5LcyosuPwoAgiCfh2oMbasEaWlpgwcPnjx58siRI/v169e7d28lBgCQSCQMw0iaYyUk50oV1AdIOvjql2uapmmaruvqNcro7927d/Xq1UuXLt23b18yqXXmF0FQABAE+RJKoLonk3+ZlpY2YMCA0tLSsWPHlpaWFhYW5uTkqGy7gnPOOVeqcNoInc9XhbZmWr2vpmmMMV3X2/5gKBRqbGzct2/f1q1bV69evXfv3v3797c9jT15RiPafRQABEG+9tN+qiNIzcdv+7+ys7N79+7do0ePAQMGDBgwIDs7u1evXoFAIDs7u60qfDWCwWA4HK6urq6trT1y5EhlZWVFRcXRo0erq6tbWlravpIxlkzyoN1HAUAQ5HyJQbJu/KlT0rxer8fjKSwsDAQChJDy8nJd14UQmZmZQ4YM+dQfIYQYhrFp0yY1vLqhoWHHjh2Mserq6pqampaWljN/KhmdtE0QISgACIJYrQeKZBfmOX+XZLUZLT4KAIIgjpaEpDDAJ/P+n68NbbtL25Z/4ZPlAQRBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBEARBOgb/H9fl2bSse26fAAAAAElFTkSuQmCC"
};

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 38 38" role="img" aria-label="Khras">
  <rect width="38" height="38" rx="9" fill="#000000"/>
  <circle cx="11" cy="11" r="8" fill="none" stroke="#ffb84d" stroke-width="3"/>
  <circle cx="27" cy="27" r="8" fill="none" stroke="#f5f5f5" stroke-width="3"/>
  <circle cx="19" cy="19" r="3.5" fill="#f5f5f5"/>
</svg>`;

const MANIFEST = JSON.stringify({
  name: "خراس — Khras",
  short_name: "خراس",
  description: "اتاق تماس صوتی و تصویری گروهی — group audio/video call room",
  lang: "fa",
  dir: "rtl",
  start_url: "/",
  scope: "/",
  display: "standalone",
  background_color: "#000000",
  theme_color: "#000000",
  icons: [
    { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/favicon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" },
  ],
});

// سرویس‌ورکر فقط پوسته‌ی برنامه را کش می‌کند؛ هرگز رسانه یا API را نه.
const SW_JS = `
const CACHE = "khras-shell-v46";
const SHELL = ["/", "/manifest.webmanifest", "/favicon.svg", "/icon-192.png",
  "/fonts/Vazirmatn-FD-Regular.woff2", "/fonts/Vazirmatn-FD-Bold.woff2"];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
  ).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/ws/")) return;
  // صفحه network-first است تا هر دیپلوی خودکار برسد؛ کش فقط fallback آفلاین.
  if (url.pathname === "/" || url.pathname === "/index.html" ||
      e.request.mode === "navigate") {
    e.respondWith(fetch(e.request).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put("/", copy)).catch(() => {});
      return res;
    }).catch(() => caches.match("/")));
    return;
  }
  if (SHELL.includes(url.pathname)) {
    e.respondWith(caches.match(e.request).then((hit) => hit || fetch(e.request)));
  }
});
`;

function pngResponse(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, { headers: withSec({
    "Content-Type": "image/png",
    "Cache-Control": "public, max-age=31536000, immutable",
  }) });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/telegram/webhook") return handleTelegramWebhook(request, env);
    if (url.pathname.startsWith("/api/auth/") || url.pathname === "/api/me") {
      return handleAuth(request, env, url);
    }
    if (url.pathname.startsWith("/ws/")) {
      if (!originOk(request, url, env)) {
        return new Response("bad origin", { status: 403, headers: withSec() });
      }
      const room = url.pathname.slice(4);
      if (!ROOM_RE.test(room)) {
        return new Response("bad room", { status: 400, headers: withSec() });
      }
      // سطل هش کوکی/IP پیش از getSession است.
      const ip = await ipHash(request);
      const cookieKey = await cookieBucketKey(request);
      if (!preAuthRate("ws-ip:" + ip, 1200, 600000) ||
          !preAuthRate("ws-cookie:" + cookieKey, 120, 600000)) {
        return new Response("rate limited", { status: 429, headers: withSec() });
      }
      const detailed = await getSessionDetailed(request, env);
      if (!detailed.session) {
        return new Response(detailed.transient ? "auth unavailable" : "unauthorized",
          { status: detailed.transient ? 503 : 401, headers: withSec() });
      }
      const session = detailed.session;
      // سقف سراسری DO: IP و اتاق پیش از کلید uid بررسی می‌شوند.
      if (!(await rateLimit(env, "joinip:" + ip, 600, 600000)) ||
          !(await rateLimit(env, "joinroom:" + room, 600, 600000)) ||
          !(await rateLimit(env, "joinuid:" + session.uid, 60, 600000)) ||
          !(await rateLimit(env, "joinuidroom:" + session.uid + ":" + room, 30, 600000))) {
        return new Response("rate limited", { status: 429, headers: withSec() });
      }
      const headers = new Headers(request.headers);
      headers.delete("X-Khras-Uid");
      headers.delete("X-Khras-Name");
      headers.delete("X-Khras-IpHash");
      headers.set("X-Khras-Uid", session.uid);
      headers.set("X-Khras-Name", encodeURIComponent(session.name || ""));
      headers.set("X-Khras-IpHash", ip);
      headers.set("X-Khras-Deadline", String(Date.now() + doTimeoutMs(env)));
      const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
      try {
        return await doFetch(env, stub, new Request(request, { headers }));
      } catch (e) {
        return new Response("room timeout", { status: 503, headers: withSec() });
      }
    }
    if (FONTS[url.pathname]) return fontResponse(FONTS[url.pathname]);
    if (ICONS[url.pathname]) return pngResponse(ICONS[url.pathname]);
    if (url.pathname === "/favicon.svg" || url.pathname === "/logo.svg") {
      return new Response(LOGO_SVG, { headers: withSec({
        "Content-Type": "image/svg+xml",
        "Cache-Control": "public, max-age=31536000, immutable",
      }) });
    }
    if (url.pathname === "/manifest.webmanifest") {
      return new Response(MANIFEST, { headers: withSec({
        "Content-Type": "application/manifest+json",
        "Cache-Control": "public, max-age=3600",
      }) });
    }
    if (url.pathname === "/sw.js") {
      return new Response(SW_JS, { headers: withSec({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "Service-Worker-Allowed": "/",
      }) });
    }
    if (url.pathname.startsWith("/api/")) return handleApi(request, env, url);
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(PAGE, { headers: withSec({
        "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      }) });
    }
    return new Response("not found", { status: 404, headers: withSec() });
  },
};

const PAGE = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, interactive-widget=resizes-content">
<title>خراس — اتاق تماس گروهی</title>
<meta name="theme-color" content="#000000">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<script>try{if(localStorage.getItem("tamas-lang")==="en"){document.documentElement.lang="en";document.documentElement.dir="ltr";}}catch(e){}</script>
<style>
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Regular.woff2) format("woff2"); font-weight:400; font-display:swap; }
  @font-face { font-family:Vazirmatn; src:url(/fonts/Vazirmatn-FD-Bold.woff2) format("woff2"); font-weight:600 900; font-display:swap; }
  * { box-sizing:border-box; -webkit-tap-highlight-color:transparent; }
  :root { --line:#232323; --foam:#f5f5f5; --mist:#9a9a9a; --amber:#ffb84d; --amber-ink:#3a2403; --red:#ff6b5e; }
  html[lang="en"] body { font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  body { margin:0; font-family:Vazirmatn,system-ui,Tahoma,sans-serif; color:var(--foam);
         height:100dvh; overflow:hidden; display:flex; flex-direction:column; background:#000; }
  header { position:fixed; top:0; inset-inline:0; z-index:20; pointer-events:none;
           padding:calc(10px + env(safe-area-inset-top)) 16px 34px;
           display:flex; align-items:center; gap:10px;
           background:linear-gradient(to bottom, rgba(0,0,0,.72), rgba(0,0,0,0)); }
  .mark { width:26px; height:26px; position:relative; flex:none; }
  .mark i { position:absolute; border-radius:50%; border:2.5px solid var(--amber); }
  .mark i:nth-child(1) { width:12px; height:12px; top:0; inset-inline-start:0; }
  .mark i:nth-child(2) { width:12px; height:12px; bottom:0; inset-inline-end:0; border-color:#f5f5f5; }
  .mark i:nth-child(3) { width:5px; height:5px; top:10px; inset-inline-start:10px; background:var(--foam); border:0; }
  header h1 { font-size:17px; margin:0; letter-spacing:-.5px; text-shadow:0 1px 8px rgba(0,0,0,.8); }
  header h1 small { display:none; }
  #status { display:none; margin-inline-start:auto; color:var(--mist); font-size:13px; text-align:end; }
  body.incall #status { display:block; }
  #langBtn { flex:none; pointer-events:auto; margin-inline-start:auto; background:rgba(0,0,0,.45); border:1px solid rgba(255,255,255,.18); color:var(--foam);
             border-radius:999px; padding:7px 14px; font-size:13px; font-weight:700; }
  body.incall #langBtn { margin-inline-start:0; }
  main { flex:1; min-height:0; padding:0; width:100%; display:flex; flex-direction:column; }
  #joinBox { position:fixed; inset:0; z-index:1; background:#000; }
  #joinBox[hidden] { display:none; }
  #loginBox { position:absolute; z-index:6; inset-inline:16px; top:22dvh; max-width:420px;
    margin-inline:auto; background:rgba(20,20,20,.92); border:1px solid var(--line);
    border-radius:20px; padding:22px; text-align:center; backdrop-filter:blur(8px); }
  #loginBox[hidden] { display:none; }
  #loginBox h2 { margin:0 0 8px; font-size:19px; }
  #loginBox p { color:var(--mist); font-size:14px; line-height:1.9; margin:0 0 16px; }
  #loginStatus { min-height:22px; color:var(--amber); font-size:13.5px; margin-top:12px; }
  #joinBox::after { content:""; position:absolute; inset-inline:0; bottom:0; height:46dvh;
             background:linear-gradient(to top, rgba(0,0,0,.82), rgba(0,0,0,0));
             pointer-events:none; }
  input { width:100%; padding:14px 16px; border-radius:999px; border:1px solid rgba(255,255,255,.18);
          background:rgba(10,10,10,.78); color:var(--foam); font-size:16px; font-family:inherit; outline:none;
          text-align:center; }
  input:focus { border-color:var(--amber); }
  button { border:0; cursor:pointer; font-family:inherit; color:var(--foam);
           background:#161616; border-radius:999px; padding:13px 20px; font-size:15px; }
  button:active { transform:scale(.97); }
  button.primary { background:var(--amber); color:var(--amber-ink); width:100%;
                   font-weight:800; font-size:16px; padding:15px; border-radius:999px;
                   display:flex; align-items:center; justify-content:center; gap:9px;
                   box-shadow:0 10px 30px rgba(0,0,0,.55); }
  button.primary svg { width:21px; height:21px; }
  button.primary:disabled { opacity:.55; }
  #previewWrap { position:absolute; inset:0; overflow:hidden; background:#000; }
  #preview { position:absolute; inset:0; width:100%; height:100%; object-fit:cover; transform:scaleX(-1); }
  #preview.rear { transform:none; }
  .flipFab { position:absolute; z-index:30; width:48px; height:48px; padding:0; border-radius:50%;
             display:flex; align-items:center; justify-content:center; color:var(--amber);
             background:rgba(10,10,10,.72); border:1.5px solid rgba(255,184,77,.75);
             box-shadow:0 8px 24px rgba(0,0,0,.6); backdrop-filter:blur(6px); }
  .flipFab svg { width:24px; height:24px; }
  .flipFab:disabled { opacity:.55; }
  /* دکمه‌ی چرخش داخل جریان نوار لابی است تا هیچ‌وقت روی قرص‌ها نیفتد */
  #lobbyFlipBtn { position:relative; align-self:flex-end; flex:none; width:52px; height:52px; }
  .tile.local .flipFab { bottom:12px; inset-inline-end:12px; width:52px; height:52px; }
  #grid[data-remotes="0"] .tile.local .flipFab,
  .tile.local:not(.pip) .flipFab { bottom:calc(108px + env(safe-area-inset-bottom)); inset-inline-end:16px; }
  /* دکمه‌ی چرخش روی گوشه‌ی بیرونی کاشی کوچک است، نه داخل تصویر */
  .tile.local.pip .flipFab { width:44px; height:44px; bottom:-16px; inset-inline-end:-16px; }
  .tile.local.pip .flipFab svg { width:23px; height:23px; }
  #previewEmpty { position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
                  background:radial-gradient(circle at 50% 42%, #141414, #000 72%); }
  #previewEmpty span { width:110px; height:110px; border-radius:50%; border:3px solid var(--amber);
             background:rgba(255,184,77,.08); display:flex; align-items:center; justify-content:center;
             font-size:48px; font-weight:800; color:var(--amber); }
  #drawerBtn { pointer-events:auto; flex:none; background:rgba(14,14,14,.82); border:1px solid rgba(255,255,255,.16); width:40px; height:40px; padding:0; border-radius:50%; font-size:17px; }
  #drawer { position:fixed; z-index:19; top:calc(62px + env(safe-area-inset-top)); inset-inline-start:14px; width:min(360px, calc(100vw - 28px)); display:flex; flex-direction:column; gap:9px; background:rgba(12,12,12,.94); border:1px solid rgba(255,255,255,.14); border-radius:20px; padding:12px; backdrop-filter:blur(8px); }
  #drawer[hidden] { display:none; }
  #drawerRow { display:flex; justify-content:center; }
  #drawerBtn, #langBtn, #roomHint .chip, #roomCodeToggle { height:42px; border-radius:999px; background:rgba(18,18,18,.82); border:1px solid rgba(255,255,255,.16); color:var(--foam); font-size:13px; font-weight:700; font-family:inherit; display:inline-flex; align-items:center; justify-content:center; gap:8px; padding:0 16px; backdrop-filter:blur(6px); }
  #drawerBtn { width:42px; padding:0; font-size:16px; }
  #identityOverlay::before { content:""; position:absolute; inset:0; background:radial-gradient(circle at 50% 46%, rgba(245,176,65,.17), rgba(245,176,65,0) 46%); pointer-events:none; }
  #identityOverlay { position:absolute; inset:0; z-index:3; display:flex; flex-direction:column;
             align-items:center; justify-content:center; gap:14px; pointer-events:none; }
  #identityOverlay #previewAvatar { width:110px; height:110px; border-radius:50%;
             border:3px solid var(--amber); background:rgba(255,184,77,.08);
             display:flex; align-items:center; justify-content:center;
             font-size:48px; font-weight:800; color:var(--amber); }
  #profilePhoto { width:110px; height:110px; border-radius:50%; object-fit:cover; border:3px solid var(--amber); }
  #identityOverlay #name { width:min(300px,80vw); text-align:center; font-size:19px; font-weight:700;
             background:rgba(0,0,0,.45); border:0; border-radius:999px; padding:8px 16px;
             color:var(--foam); pointer-events:auto; text-shadow:0 1px 8px rgba(0,0,0,.8); }
  body.incall #drawerBtn, body.incall #drawer { display:none !important; }
  /* تب‌های تماس|چت: وسط بالای صفحه، زیر هدر؛ در تماس پنهان، در چت‌تنها بالای پنل */
  #modeTabs { position:fixed; z-index:21; top:calc(64px + env(safe-area-inset-top));
    left:50%; transform:translateX(-50%); display:flex; gap:4px; padding:4px;
    background:rgba(18,18,18,.85); border:1px solid rgba(255,255,255,.16);
    border-radius:999px; backdrop-filter:blur(8px); }
  #modeTabs button { height:38px; padding:0 30px; border-radius:999px; background:transparent;
    color:var(--mist); font-size:14.5px; font-weight:800; font-family:inherit; }
  #modeTabs button.active { background:var(--amber); color:var(--amber-ink); }
  body.incall #modeTabs { display:none; }
  body.chatonly #modeTabs { z-index:60; }
  /* در چت‌تنها نشان مصرف و دکمه‌ی زبان زیر شیت چت نمی‌مانند */
  body.chatonly header { z-index:60; }
  body.chatonly #usageBadge { z-index:60; }
  #modeTabs button:disabled { opacity:.55; cursor:default; }
  #drawer { top:calc(116px + env(safe-area-inset-top)); }
  body.chatonly #drawerBtn, body.chatonly #drawer { display:none !important; }
  body.chatonly #chatSheet .backdrop { display:none; }
  body.chatonly #chatSheet .sheet { inset:0; bottom:0; height:100dvh; max-height:none;
    width:min(640px,100%); max-width:640px; border-radius:0; border:0;
    padding-top:calc(124px + env(safe-area-inset-top)); }
  body.chatonly #chatSheet .handle { display:none; }
  .msg.system { align-self:center; background:transparent; border:0; color:var(--mist);
    font-size:12.5px; text-align:center; padding:2px 10px; }
  #lobbyBar { position:absolute; z-index:5; inset-inline:0;
              bottom:calc(16px + env(safe-area-inset-bottom));
              width:min(430px, calc(100vw - 28px)); margin:0 auto;
              display:flex; flex-direction:column; gap:10px; }
  #lobbyToggles { display:flex; gap:9px; }
  /* سه قرص کنار هم در عرض 360 هرکدام ~97px جا دارند ولی «🔐 رمزنگاری
     خاموش» ~108px است؛ بدون wrap از قرص بیرون می‌زد. حالا وضعیت
     (روشن/خاموش) در صورت نیاز زیر برچسب می‌رود. */
  #lobbyToggles button { flex:1; display:flex; flex-wrap:wrap; row-gap:2px; align-items:center; justify-content:center; gap:5px;
                  padding:10px 4px; font-size:13px; border-radius:999px; font-size:14.5px; font-weight:700;
                  background:rgba(14,14,14,.82); border:1px solid rgba(255,255,255,.16); }
  #lobbyToggles button.active { border-color:var(--amber); color:var(--amber); background:rgba(58,36,3,.82); }
  #lobbyToggles button .st { font-size:12px; color:var(--mist); }
  #lobbyToggles button.active .st { color:var(--amber); }
  #joinBox #roomHint { text-align:center; margin:2px 0 0;
             display:flex; justify-content:center; gap:8px; flex-wrap:wrap; }
  #roomCodeRow, #roomCodeRow2 { display:flex; gap:9px; }
  #e2eeBtn { display:flex; align-items:center; justify-content:center; gap:8px;
    padding:12px; border-radius:999px; font-size:14px; font-weight:700;
    background:rgba(14,14,14,.82); border:1px solid rgba(255,255,255,.16); }
  #e2eeBtn.active { border-color:var(--amber); color:var(--amber); background:rgba(58,36,3,.82); }
  #e2eeBtn .st { font-size:12px; color:var(--mist); }
  #e2eeBtn.active .st { color:var(--amber); }
  #roomCodeInput { flex:1; min-width:0; text-align:center; letter-spacing:2px;
    text-transform:uppercase; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  #roomCodeBtn { flex:none; background:rgba(14,14,14,.82);
    border:1px solid rgba(255,184,77,.55); color:var(--amber); font-weight:700; }
  #roomCodeToggle { display:inline-flex; align-items:center; gap:7px; background:rgba(10,10,10,.78); border:1px solid rgba(255,255,255,.16); border-radius:999px; padding:8px 16px; color:var(--mist); font-size:13px; font-weight:700; font-family:inherit; cursor:pointer; }
  #lobbySettingsBtn { display:inline-flex; align-items:center; gap:7px;
             background:rgba(10,10,10,.78); border:1px solid rgba(255,255,255,.16);
             border-radius:999px; padding:8px 16px; color:var(--mist);
             font-size:13px; font-weight:700; font-family:inherit; cursor:pointer; }
  #roomHint .chip { display:inline-flex; align-items:center; gap:8px; background:rgba(10,10,10,.78);
             border:1px solid rgba(255,255,255,.16); border-radius:999px; padding:8px 16px;
             color:var(--mist); font-size:13px; font-family:inherit; cursor:pointer; }
  #roomHint .chip.copied { border-color:var(--amber); color:var(--amber); }
  #roomHint .chip b { color:var(--amber); letter-spacing:2px; font-size:14px;
             font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; direction:ltr; }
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
  @media (orientation:landscape) { #grid[data-remotes="2"] { grid-template-columns:1fr 1fr; } }
  #grid.spotlight { grid-template-columns:repeat(auto-fit,minmax(84px,1fr));
                    grid-template-rows:1fr 104px; grid-auto-rows:104px; }
  #grid.spotlight .tile.spot { grid-column:1/-1; grid-row:1; }
  #grid.spotlight .tile.spot video { object-fit:contain; background:#000; }
  .tile { position:relative; background:#050505; overflow:hidden; min-height:0; min-width:0;
          transition:box-shadow .18s; }
  .tile.span2 { grid-column:span 2; }
  .tile.speaking { box-shadow:inset 0 0 0 3px var(--amber); z-index:3; }
  .tile video { position:absolute; inset:0; width:100%; height:100%; object-fit:cover; display:block; }
  .tile.local video { transform:scaleX(-1); }
  .tile.local.rear video { transform:none; }
  .tile.local { order:99; }
  .tile.local.pip, .tile.pip-remote { position:fixed; z-index:15; width:104px; aspect-ratio:3/4;
              overflow:visible;
              inset-inline-end:44px; bottom:calc(170px + env(safe-area-inset-bottom));
              border-radius:18px; border:1.5px solid rgba(255,184,77,.75);
              box-shadow:0 8px 28px rgba(0,0,0,.65);
              touch-action:none; cursor:grab; user-select:none; -webkit-user-select:none;
              container-type:inline-size; }
  .tile.local.pip.dragging, .tile.pip-remote.dragging { cursor:grabbing; }
  /* اسم بیرون از تصویر کوچک، زیر آن و وسط است؛ هیچ‌وقت بریده نمی‌شود */
  .tile.local.pip video, .tile.pip-remote video,
  .tile.local.pip .empty, .tile.pip-remote .empty { border-radius:18px; }
  .tile.local.pip .label, .tile.pip-remote .label { display:flex;
              top:calc(100% + 26px); bottom:auto;
              left:50%; right:auto; transform:translateX(-50%);
              justify-content:center; padding:4px 10px; font-size:11.5px;
              background:rgba(10,10,10,.78); border:1px solid rgba(255,184,77,.35);
              max-width:calc(100% + 72px); z-index:5; pointer-events:none; }
  .tile.local.pip .label span:last-child, .tile.pip-remote .label span:last-child {
              overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
  .pipResize { display:none; position:absolute; z-index:6; top:0; left:0; width:34px; height:34px;
              cursor:nwse-resize; touch-action:none; }
  .pipResize::before { content:""; position:absolute; top:7px; left:7px; width:14px; height:14px;
              border-top:3px solid rgba(255,184,77,.9); border-left:3px solid rgba(255,184,77,.9);
              border-top-left-radius:8px; filter:drop-shadow(0 1px 3px rgba(0,0,0,.8)); }
  .tile.local.pip .pipResize, .tile.pip-remote .pipResize { display:block; }
  .tile.local.pip .empty span, .tile.pip-remote .empty span { width:44px; height:44px; font-size:20px; border-width:2px; }
  .tile.local.expanded { position:fixed; inset:0; z-index:14; }
  .tile.local.expanded .flipFab,
  #grid[data-remotes="0"] .tile.local .flipFab,
  .tile.local:not(.pip) .flipFab {
    bottom:calc(108px + env(safe-area-inset-bottom));
    inset-inline-start:16px; inset-inline-end:auto;
    width:52px; height:52px; z-index:30; }
  .tile .empty { position:absolute; inset:0; z-index:1; display:flex; align-items:center; justify-content:center;
              background:radial-gradient(circle at 50% 42%, #141414, #000 72%); }
  .tile .empty span { width:96px; height:96px; border-radius:50%; border:3px solid var(--amber);
             background:rgba(255,184,77,.08); display:flex; align-items:center; justify-content:center;
             font-size:42px; font-weight:800; color:var(--amber); }
  /* اسم همه‌جا وسط کاشی است: ویدیو روشن پایینِ وسط، خاموش زیر آواتار */
  .tile .label { position:absolute; z-index:2; bottom:12px; left:50%; transform:translateX(-50%);
                 display:flex; gap:7px; justify-content:center;
                 align-items:center; background:rgba(0,0,0,.55); padding:5px 13px;
                 border-radius:999px; font-size:13px; max-width:82%; white-space:nowrap;
                 overflow:hidden; text-overflow:ellipsis; }
  .tile .label span:last-child { overflow:hidden; text-overflow:ellipsis; min-width:0; }
  .tile:not(.pip):not(.pip-remote):has(.empty:not([style*="none"])) .label {
                 top:calc(50% + 58px); bottom:auto; }
  .tile.last-row .label { bottom:calc(104px + env(safe-area-inset-bottom)); }
  .tile.last-row:has(.empty:not([style*="none"])) .label { bottom:auto; }
  #grid.spotlight .tile .label { bottom:12px; }
  #grid.spotlight .tile:has(.empty:not([style*="none"])) .label { bottom:auto; }
  #grid[data-remotes="0"] .tile.local .label,
  #grid[data-remotes="1"] .tile.local:not(.pip) .label { display:none; }
  .tile.local.expanded .label { display:flex; bottom:calc(112px + env(safe-area-inset-bottom));
                 top:auto; max-width:calc(100% - 160px); }
  .tile.local.expanded:has(.empty:not([style*="none"])) .label {
                 top:calc(50% + 58px); bottom:auto; }
  .dot { width:8px; height:8px; flex:none; border-radius:50%; background:var(--amber); }
  .dot.on { background:#ffb84d; } .dot.off { background:var(--red); }
  .tile .badges { position:absolute; z-index:2; top:calc(66px + env(safe-area-inset-top)); inset-inline-start:12px;
                  display:flex; gap:6px; }
  .tile .badge { background:rgba(0,0,0,.6); border:1px solid rgba(255,184,77,.55); color:var(--amber);
                 border-radius:999px; padding:3px 10px; font-size:11.5px; font-weight:700; }
  .tile .fly { position:absolute; z-index:4; bottom:18%; inset-inline-start:50%; font-size:44px;
               pointer-events:none; animation:flyUp 2.4s ease-out forwards; }
  @keyframes flyUp { 0%{transform:translate(-50%,0) scale(.6);opacity:0}
                     15%{opacity:1} 100%{transform:translate(-50%,-46vh) scale(1.25);opacity:0} }
  #waiting { position:fixed; z-index:14; inset-inline:0; bottom:calc(112px + env(safe-area-inset-bottom));
              display:none; justify-content:center; pointer-events:none; }
  #waiting span { background:rgba(10,10,10,.78); border:1px solid #2a2a2a; border-radius:999px;
              padding:9px 18px; font-size:13.5px; color:#e8e8e8; }
  #waiting .waitingInner { display:flex; align-items:center; gap:10px; }
  #waitingInviteBtn { pointer-events:auto; background:var(--amber); color:var(--amber-ink);
              border:0; border-radius:999px; padding:10px 18px; font-size:13.5px;
              font-weight:800; font-family:inherit; cursor:pointer; min-height:44px; }
  #roomHint .chip svg, .lockIcon svg { width:15px; height:15px; flex:none; }
  .lockIcon { display:inline-flex; align-items:center; }
  #toast { position:fixed; z-index:60; inset-inline:0; bottom:calc(108px + env(safe-area-inset-bottom));
              display:flex; justify-content:center; pointer-events:none; padding:0 18px;
              opacity:0; transform:translateY(8px); transition:opacity .25s, transform .25s; }
  #toast.show { opacity:1; transform:none; }
  /* وقتی نوار واکنش یا قرص «منتظر بقیه‌ایم» باز است، toast بالای آن‌ها
     می‌نشیند تا رویشان نیفتد. */
  body:has(#reactBar.show) #toast, body.waiting #toast {
              bottom:calc(164px + env(safe-area-inset-bottom)); }
  #toast span { background:rgba(16,16,16,.92); border:1px solid #333; border-radius:16px;
              padding:11px 18px; font-size:13.5px; line-height:1.8; text-align:center;
              max-width:520px; box-shadow:0 10px 32px rgba(0,0,0,.6); }
  #controls { display:none; position:fixed; z-index:25; inset-inline:0;
              bottom:calc(16px + env(safe-area-inset-bottom)); margin:0 auto;
              gap:6px; justify-content:center; align-items:center;
              width:fit-content; max-width:calc(100vw - 16px);
              background:rgba(14,14,14,.85); border:1px solid rgba(255,255,255,.14);
              border-radius:999px; padding:9px 12px; box-shadow:0 12px 36px rgba(0,0,0,.55); }
  #controls button { position:relative; width:54px; height:54px; min-width:48px; min-height:48px; border-radius:50%;
              display:flex; flex-direction:column; align-items:center; justify-content:center; gap:2px;
              background:#1c1c1c; color:var(--foam); padding:0; flex:none; }
  #controls button svg { width:22px; height:22px; flex:none; }
  #controls button small { font-size:9.5px; line-height:1; color:var(--mist); font-weight:600; }
  #controls button .icon-off { display:none; }
  #controls button.off { background:#3a1512; color:#ff8a7a; }
  #controls button.off small { color:#ff8a7a; }
  #controls button.off .icon-on { display:none; }
  #controls button.off .icon-off { display:block; }
  /* نوار کنترل با شش دکمه‌ی 54px و gap و padding جمعاً 380px است؛ زیر
     عرض 396px از max-width بیرون می‌زد و دکمه‌های کناری از قرص بیرون
     می‌افتادند. در گوشی باریک‌تر دکمه‌ها کمی کوچک می‌شوند تا کل نوار
     داخل قرص و صفحه بماند. */
  @media (max-width:395px) {
    #controls { gap:5px; padding:8px 10px; }
    #controls button { width:50px; height:50px; }
  }
  @media (max-width:362px) {
    #controls { gap:4px; padding:8px 9px; }
    #controls button { width:48px; height:48px; }
  }
  #leaveBtn { background:var(--red) !important; color:#2b0a06 !important; }
  #leaveBtn small { color:#2b0a06 !important; font-weight:800; }
  .unread { position:absolute; top:-2px; inset-inline-end:-2px; min-width:20px; height:20px;
            background:var(--amber); color:var(--amber-ink); border-radius:999px;
            font-size:11px; font-weight:800; display:none; align-items:center; justify-content:center; padding:0 5px; }
  .unread.show { display:flex; }
  .sheetWrap { position:fixed; inset:0; z-index:50; }
  .sheetWrap[hidden] { display:none; }
  .sheetWrap .backdrop { position:absolute; inset:0; background:rgba(0,0,0,.62); }
  .sheetWrap .sheet { position:absolute; inset-inline:0; bottom:0; margin:0 auto;
              width:100%; max-width:430px; background:#0d0d0d;
              border:1px solid var(--line); border-bottom:0;
              border-radius:28px 28px 0 0; padding:10px 22px calc(18px + env(safe-area-inset-bottom));
              box-shadow:0 -14px 44px rgba(0,0,0,.7); text-align:center;
              animation:sheetUp .28s cubic-bezier(.2,.9,.3,1); max-height:92dvh; overflow:auto; }
  @keyframes sheetUp { from { transform:translateY(36px); opacity:.4; } }
  .sheetWrap .handle { width:44px; height:5px; border-radius:99px; background:#333; margin:2px auto 14px; }
  .sheetWrap h3 { margin:0 0 4px; font-size:18px; }
  .sheetWrap .hint { margin:0 0 16px; color:var(--mist); font-size:13.5px; }
  #qrCanvas { background:#fff; border-radius:18px; padding:12px; width:216px; height:216px; image-rendering:pixelated; }
  #shareCode { margin:14px 0 4px; font-size:26px; font-weight:800; letter-spacing:4px; color:var(--amber); direction:ltr;
             font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  .codeLabel { color:var(--mist); font-size:12.5px; margin-bottom:16px; }
  .actions { display:flex; flex-direction:column; gap:9px; }
  .actions button[hidden] { display:none; }
  .actions button { display:flex; align-items:center; justify-content:center; gap:9px;
              width:100%; padding:14px; border-radius:16px; font-size:15px; font-weight:700;
              background:#181818; border:1px solid var(--line); }
  .actions button.amber { background:var(--amber); color:var(--amber-ink); border-color:var(--amber); }
  .actions button.active { border-color:var(--amber); color:var(--amber); background:rgba(255,184,77,.1); }
  .actions button.ghost { background:transparent; border-color:transparent; color:var(--mist); padding:10px; }
  .actions button .st { margin-inline-start:auto; font-size:12.5px; color:var(--mist); font-weight:600; }
  .actions button.active .st { color:var(--amber); }
  #chatSheet .sheet { text-align:start; display:flex; flex-direction:column; height:min(72dvh,560px); }
  /* جهت لیست ثابت است تا جای پیام‌ها در فارسی و انگلیسی یکی باشد:
     پیام خودم همیشه راست، بقیه همیشه چپ */
  #chatList { flex:1 1 auto; min-height:0; overflow-y:auto; display:flex; flex-direction:column;
              gap:8px; padding:6px 2px 16px; direction:ltr; }
  .msg { max-width:82%; background:#181818; border:1px solid var(--line); border-radius:16px;
         padding:8px 13px; align-self:flex-start; text-align:left; }
  .msg.me { align-self:flex-end; background:rgba(255,184,77,.14); border-color:rgba(255,184,77,.45); }
  html[lang="fa"] .msg { text-align:right; }
  .msg .who { font-size:11.5px; color:var(--amber); font-weight:700; margin-bottom:2px; }
  .msg .txt { font-size:14.5px; line-height:1.8; white-space:pre-wrap; word-break:break-word;
              unicode-bidi:plaintext; }
  #chatEmpty { color:var(--mist); text-align:center; margin:auto; font-size:13.5px; line-height:1.9; }
  #chatTargetRow { display:flex; gap:8px; align-items:center; flex:none; padding-top:8px; }
  #chatTargetRow label { color:var(--mist); font-size:12.5px; font-weight:700; flex:none; }
  #chatTarget { margin:0; flex:1; min-width:0; height:42px; border-radius:999px;
                background:rgba(18,18,18,.82); border:1px solid rgba(255,255,255,.16);
                color:var(--foam); font-size:13px; font-weight:700; font-family:inherit;
                padding:0 14px; }
  .msg.dm { border-color:rgba(255,184,77,.65); background:rgba(255,184,77,.08); }
  .msg.dm.me { background:rgba(255,184,77,.2); }
  #chatRow { display:flex; gap:8px; align-items:center; flex:none; padding-top:8px; }
  #chatInput { margin:0; flex:1; min-width:0; }
  #chatSend { background:var(--amber); color:var(--amber-ink); font-weight:800; border-radius:14px;
              padding:14px 20px; flex:none; }
  #reactBar { position:fixed; z-index:45; inset-inline:0; bottom:calc(92px + env(safe-area-inset-bottom));
              display:none; justify-content:center; pointer-events:none; }
  #reactBar.show { display:flex; }
  #reactBar .inner { pointer-events:auto; display:flex; gap:4px; align-items:center;
              background:rgba(14,14,14,.98); border:1px solid rgba(255,255,255,.16);
              border-radius:999px; padding:8px 12px; box-shadow:0 12px 36px rgba(0,0,0,.55); }
  #reactBar button { background:transparent; font-size:26px; padding:6px 8px; border-radius:50%; line-height:1; }
  #reactBar button:active { transform:scale(1.25); }
  #handBtn { font-size:15px !important; font-weight:700; color:var(--foam);
             border:1px solid var(--line) !important; border-radius:999px !important; padding:9px 14px !important; }
  #handBtn.active { color:var(--amber); border-color:var(--amber) !important; background:rgba(255,184,77,.12); }
  #peopleList { display:flex; flex-direction:column; gap:8px; margin-top:6px; text-align:start; }
  .person { display:flex; align-items:center; gap:10px; background:#141414; border:1px solid var(--line);
            border-radius:14px; padding:10px 14px; font-size:14px; }
  .person .nm { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .person .tag { font-size:11px; color:var(--amber); border:1px solid rgba(255,184,77,.5);
                 border-radius:999px; padding:2px 9px; font-weight:700; }
  .person button { background:#3a1512; color:#ff8a7a; border-radius:999px; padding:7px 14px;
                   font-size:12.5px; font-weight:700; flex:none; }
  .person button.transfer { background:rgba(255,184,77,.1); color:var(--amber);
                   border:1px solid rgba(255,184,77,.5); }
  /* در عرض 360 با برچسب و دو دکمه‌ی میزبان، برای اسم فقط ~30px می‌ماند
     و عملاً خوانده نمی‌شد؛ اسم یک خط کامل می‌گیرد و بقیه زیرش می‌روند. */
  @media (max-width:380px) {
    .person { flex-wrap:wrap; }
    .person .nm { flex:1 1 100%; }
  }
  .stepper { display:flex; align-items:center; justify-content:space-between; gap:10px;
             width:100%; padding:10px 14px; border-radius:16px; background:#181818;
             border:1px solid var(--line); font-size:15px; font-weight:700; }
  .stepper .ctl { display:flex; align-items:center; gap:12px; }
  .stepper .ctl button { width:38px; height:38px; border-radius:50%; padding:0;
             font-size:20px; font-weight:800; background:#232323; color:var(--amber); }
  .stepper .ctl b { min-width:22px; text-align:center; color:var(--amber); font-size:17px; }
  .sectLabel { text-align:start; color:var(--mist); font-size:12.5px; font-weight:700; margin:16px 2px 8px; }
  #verifyCode, #chatVerifyCode { color:var(--mist); font-size:12.5px; margin-top:10px; direction:ltr; }
  #verifyCode b, #chatVerifyCode b { color:var(--amber); letter-spacing:1px; font-size:14px; }
  .verifyConfirmBtn { padding:6px 12px; font-size:12.5px; font-weight:700;
    color:var(--amber); border:1px solid rgba(245,176,65,.6); background:transparent; }
  .tile .badge.plain { border-color:rgba(255,107,94,.7); color:#ff8a7a; }
  .person .tag.plain { color:#ff8a7a; border-color:rgba(255,107,94,.6); }
  /* نشان مصرف دائمی: فقط مالک/مدیر داده‌اش را از سرور می‌گیرد */
  #usageBadge { position:fixed; z-index:21; top:calc(64px + env(safe-area-inset-top));
               inset-inline-start:16px; max-width:min(80vw, 330px); border-radius:16px;
               padding:7px 12px 9px; font-size:12px; font-weight:700; line-height:1.7;
               background:rgba(10,10,10,.78); border:1px solid rgba(255,184,77,.55);
               color:var(--foam); pointer-events:none; backdrop-filter:blur(6px); }
  body.chatonly #usageBadge { top:calc(116px + env(safe-area-inset-top)); }
  #usageBadge[hidden] { display:none; }
  #usageBadge .uTitle { color:var(--amber); font-weight:800; }
  #usageBadge .uDetail { color:var(--mist); font-weight:600; font-size:11.5px; }
  #usageBadge .uBar { height:5px; border-radius:999px; background:rgba(255,255,255,.16);
               margin-top:5px; overflow:hidden; }
  #usageBadge .uFill { height:100%; width:0; border-radius:999px; background:var(--amber); }
  #usageBadge.warn { border-color:rgba(255,107,94,.8); }
  #usageBadge.warn .uTitle { color:#ff8a7a; }
  #usageBadge.warn .uFill { background:var(--red); }
  /* ۷-۸ نفر: نشان مصرف قرص تک‌خطی می‌شود تا روی اسم ردیف بالا نیفتد
     (برگرفته از آپ‌استریم SPARKY-CR در 11a6c7a). */
  body.crowded #usageBadge { top:calc(104px + env(safe-area-inset-top));
    max-width:min(64vw, 260px); border-radius:999px;
    padding:5px 14px; line-height:1.5; }
  body.crowded #usageBadge .uDetail, body.crowded #usageBadge .uBar { display:none; }
  /* منوی بیشتر بلند است؛ فشرده‌تر تا عنوان و دکمه‌ها با هم دیده شوند */
  #moreSheet .sheet { max-height:94dvh; }
  #moreSheet .actions { gap:7px; }
  #moreSheet .actions button { padding:11px 14px; }
  #moreSheet .hint { margin-bottom:10px; }
  #moreSheet .person { padding:8px 12px; }
  body.chatonly #usageBadge { top:calc(118px + env(safe-area-inset-top)); inset-inline-start:50%; transform:translateX(50%); width:min(430px, calc(100vw - 32px)); max-width:none; text-align:center; }
  html[dir="ltr"] body.chatonly #usageBadge { transform:translateX(-50%); }
  /* کارت مصرف در تماس (top:64، گوشه‌ی شروع) دقیقاً روی نشان‌های تایل
     ردیف اول (top:66، همان گوشه: 🔐/⚠️/✋) می‌افتاد و پنهانشان می‌کرد؛
     وقتی کارت هست نشان‌های ردیف اول زیر کارت می‌روند. کارت ~68px
     ارتفاع دارد و کفش ~132 است، پس 142 حاشیه‌ی امن دارد. */
  body.hasUsage #grid:not(.spotlight) .tile.first-row .badges,
  body.hasUsage #grid.spotlight .tile.spot .badges,
  body.hasUsage .tile.local.expanded .badges {
               top:calc(142px + env(safe-area-inset-top)); }
  body.chatonly #chatSheet .sheet { padding-top:calc(216px + env(safe-area-inset-top)); }
  body.chatonly #chatSheet h3 { display:none; }
  #chatVerifyCode { text-align:center; line-height:2; margin:0 0 8px; overflow-wrap:anywhere; }
  #chatVerifyCode .verifyConfirmBtn { margin-inline-start:8px; border-radius:999px; }
  .tile.speaking { box-shadow:inset 0 0 0 calc(2px + var(--speak,0)*4px) var(--amber), 0 0 calc(10px + var(--speak,0)*26px) rgba(245,176,65,.55); transition:box-shadow .18s; }
  button { transition:transform .12s ease; }
  button:active { transform:scale(.96); }
  .msg { animation:msgIn .28s cubic-bezier(.2,.9,.3,1.2); }
  @keyframes msgIn { from { opacity:0; transform:translateY(10px) scale(.97); } }
  #chatEmpty { font-size:15px; }
  #chatEmpty::before { content:""; display:block; width:54px; height:54px; margin:0 auto 12px; background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23f5b041' stroke-width='1.6' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M7.9 20A9 9 0 1 0 4 16.1L2 22Z'/%3E%3C/svg%3E") center/contain no-repeat; animation:floaty 2.6s ease-in-out infinite; }
  @keyframes floaty { 50% { transform:translateY(-7px); } }
  #callTimer { position:fixed; z-index:30; top:calc(14px + env(safe-area-inset-top)); left:50%; transform:translateX(-50%); padding:5px 14px; border-radius:999px; background:rgba(10,10,10,.72); border:1px solid rgba(245,176,65,.45); color:var(--amber); font-family:ui-monospace,monospace; font-size:14px; font-weight:700; display:none; }
  body.incall #callTimer { display:block; }
  button:focus-visible, input:focus-visible, select:focus-visible,
  [tabindex]:focus-visible { outline:2.5px solid var(--amber); outline-offset:2px; }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration:.01ms !important;
      animation-iteration-count:1 !important; transition-duration:.01ms !important; }
  }
  #controls { background:rgba(18,18,18,.55); backdrop-filter:blur(14px) saturate(1.4); border-color:rgba(245,176,65,.35); }
  #controls button { background:rgba(255,255,255,.08); }
  #typingLine { color:var(--mist); font-size:12.5px; min-height:18px; text-align:center; }
  .msg { touch-action:pan-y; }
  body.chatonly #chatTargetRow { position:fixed; z-index:61; top:calc(70px + env(safe-area-inset-top)); inset-inline-end:12px; width:118px; margin:0; }
  body.chatonly #chatTargetRow label { display:none; }
  body.chatonly #chatTarget { width:100%; height:38px; padding:0 10px; font-size:13px; border-radius:999px; background:rgba(18,18,18,.88); border:1px solid rgba(245,176,65,.5); color:var(--foam); }
  @media (max-width:430px) { body.chatonly #chatTargetRow { width:96px; inset-inline-end:8px; } body.chatonly #modeTabs button { padding:0 20px; } }
  body.chatonly #chatTargetRow { position:static; width:96px; flex:none; }
  body.chatonly #chatTarget { height:38px; border:0; background:rgba(245,176,65,.16); color:var(--amber); font-weight:800; text-align:center; }
  body.chatonly #modeTabs button { padding:0 20px; }
  @media (max-width:430px) { body.chatonly #chatTargetRow { width:82px; } body.chatonly #modeTabs button { padding:0 15px; } }
  body.chatonly #chatTargetRow { position:static; width:auto; margin:6px 0 0; }
  body.chatonly #chatTargetRow label { display:inline; }
  body.chatonly #chatTarget { height:auto; border:1px solid rgba(255,255,255,.18); background:#181818; color:var(--foam); font-weight:600; text-align:start; }
  body.chatonly #modeTabs button { padding:0 30px; }
  #chatSend { width:52px; height:52px; flex:none; border-radius:50%; display:flex; align-items:center; justify-content:center; background:var(--amber); color:var(--amber-ink); }
  #voiceBtn { width:52px; height:52px; flex:none; border-radius:50%; color:var(--amber); display:flex; align-items:center; justify-content:center; background:#1c1c1c; border:1px solid rgba(245,176,65,.5); transition:opacity .2s, transform .2s; }
  #voiceBtn.recording { background:#3a1512; border-color:var(--red); animation:floaty 1s infinite; }
  #voiceBtn.hide { opacity:0; transform:scale(.6); pointer-events:none; width:0; margin:0; padding:0; border:0; }
  .msg audio { width:min(260px,62vw); height:40px; }
  .voicePlayer { display:flex; align-items:center; gap:10px; direction:ltr; min-width:min(270px,68vw); }
  .voicePlay { width:44px; height:44px; flex:none; border-radius:50%; background:var(--amber); color:var(--amber-ink); display:flex; align-items:center; justify-content:center; }
  .voiceBars { flex:1; display:flex; align-items:center; gap:2px; height:36px; cursor:pointer; }
  .voiceBars i { flex:1; min-width:2px; border-radius:2px; background:rgba(255,255,255,.28); }
  .voiceBars i.played { background:var(--amber); }
  .voiceTime { font-family:ui-monospace,monospace; font-size:12px; color:var(--mist); min-width:34px; }
  .voiceSpeed { padding:3px 8px; border-radius:999px; background:rgba(245,176,65,.16); color:var(--amber); font-size:11.5px; font-weight:800; }
  .voicePlay { background:transparent; border:2px solid var(--amber); color:var(--amber); }
  .voiceBars { gap:5px; justify-content:center; }
  .voiceBars i { flex:none; width:6px; height:6px !important; border-radius:50%; background:rgba(255,255,255,.3); transition:transform .15s, background .15s; }
  .voiceBars i.played { background:var(--amber); transform:scale(1.35); }
  .voicePlayer { min-width:0; width:100%; gap:8px; }
  .voiceBars { overflow:hidden; gap:4px; }
  .voicePlay svg { display:block; }
  .voiceTime { min-width:30px; }
  .voicePlay { background:#1c1c1c; border:1px solid var(--amber); }
  .voicePlay svg { width:26px !important; height:26px !important; flex:none; }
  #passwordSheet { z-index:70; }
  #passwordInput, #roomPasswordInput { margin-bottom:10px; }
</style>
</head>
<body>
<header>
  <button id="drawerBtn" type="button" data-i18n-aria="drawerLabel" aria-label="تنظیمات" aria-expanded="false" aria-controls="drawer">☰</button>
  <div class="mark" aria-hidden="true"><i></i><i></i><i></i></div>
  <h1><span data-i18n="appName">خراس</span><small data-i18n="tagline">اتاق تماس گروهی خودمون</small></h1>
  <span id="status" role="status" aria-live="polite">آماده‌ای؟</span>
  <button id="langBtn" type="button" aria-label="Language">EN</button>
</header>
<nav id="modeTabs" role="tablist">
  <button type="button" id="tabCall" class="active" role="tab" aria-selected="true"><span data-i18n="tabCall">تماس</span></button>
  <button type="button" id="tabChat" role="tab" aria-selected="false"><span data-i18n="tabChat">چت</span></button>
</nav>
<div id="drawer" hidden>
      <div id="lobbyToggles">
        <button type="button" id="lobbyMic" aria-pressed="false"><span data-i18n="mic">میکروفون</span><span class="st" id="lobbyMicState"></span></button>
        <button type="button" id="lobbyCam" aria-pressed="false"><span data-i18n="camera">دوربین</span><span class="st" id="lobbyCamState"></span></button>
        <button type="button" id="e2eeBtn" aria-pressed="true"><span>🔐</span><span data-i18n="e2eeShort">رمزنگاری</span><span class="st" id="e2eeState"></span></button>
      </div>
      <div id="drawerRow"><button type="button" id="lobbySettingsBtn"><span data-i18n="roomSettings">تنظیمات اتاق</span></button></div>
      <div id="e2eeStatus" style="text-align:center;font-size:12.5px;color:var(--mist)"></div>
</div>
<main>
  <section id="joinBox">
    <div id="previewWrap"><video id="preview" autoplay playsinline muted></video>
      <div id="previewEmpty"></div>
      <div id="identityOverlay"><img id="profilePhoto" alt="" hidden><span id="previewAvatar">؟</span><input id="name" data-i18n-ph="namePh" data-i18n-aria="namePh" aria-label="اسمت" placeholder="اسمت" maxlength="24" autocomplete="name"></div></div>

    <div id="lobbyBar">
<button type="button" id="lobbyFlipBtn" class="flipFab" data-i18n-aria="flipCam" aria-label="چرخوندن دوربین"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/><circle cx="12" cy="12" r="3"/></svg></button>
      <button class="primary" id="joinBtn" disabled><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><span data-i18n="joinBtn">ورود به تماس</span></button>
      <div id="roomCodeRow2" style="display:none;gap:9px">
        <input id="roomCodeInput" data-i18n-ph="roomCodePh" data-i18n-aria="roomCodePh" aria-label="کد اتاق دیگه‌ای داری؟" placeholder="کد اتاق دیگه‌ای داری؟" maxlength="200" autocomplete="off" autocapitalize="characters">
        <button type="button" id="roomCodeBtn"><span data-i18n="roomCodeGo">برو به اون اتاق</span></button>
      </div>
      <p id="roomHint"><button type="button" id="roomCodeToggle" aria-expanded="false" aria-controls="roomCodeRow2"><span data-i18n="roomCodeOther">اتاق دیگه‌ای؟</span></button></p>
    </div>
    <div id="loginBox" hidden>
      <h2 data-i18n="loginTitle">ورود با تلگرام</h2>
      <p data-i18n="loginHint">این اتاق فقط برای افراد تأییدشده است. با تلگرام تأیید کن تا وارد شوی.</p>
      <button type="button" class="primary" id="loginBtn"><span data-i18n="loginBtn">تأیید در تلگرام</span></button>
      <div id="loginStatus"></div>
    </div>
  </section>
  <section id="grid" hidden></section>
</main>
<div id="controls">
  <button id="micBtn" data-i18n-aria="mic" aria-label="میکروفون"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="2" x2="22" y1="2" y2="22"/><path d="M18.89 13.23A7.12 7.12 0 0 0 19 12v-2"/><path d="M5 10v2a7 7 0 0 0 12 5"/><path d="M15 9.34V5a3 3 0 0 0-5.68-1.33"/><path d="M9 9v3a3 3 0 0 0 5.12 2.12"/><line x1="12" x2="12" y1="19" y2="22"/></svg><small data-i18n="micShort">صدا</small></button>
  <button id="camBtn" data-i18n-aria="camera" aria-label="دوربین"><svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m22 8-6 4 6 4V8Z"/><rect x="2" y="6" width="14" height="12" rx="2"/></svg><svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.66 6H14a2 2 0 0 1 2 2v2.34l1 1L22 8v8"/><path d="M16 16a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h2l10 10Z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="camShort">دوربین</small></button>
  <button id="chatBtn" data-i18n-aria="chat" aria-label="چت"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg><small data-i18n="chatShort">چت</small><span class="unread" id="chatUnread"></span></button>
  <button id="reactBtn" data-i18n-aria="reactions" aria-label="واکنش" aria-expanded="false" aria-controls="reactBar"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" x2="9.01" y1="9" y2="9"/><line x1="15" x2="15.01" y1="9" y2="9"/></svg><small data-i18n="reactShort">واکنش</small></button>
  <button id="moreBtn" data-i18n-aria="more" aria-label="بیشتر"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/></svg><small data-i18n="moreShort">بیشتر</small></button>
  <button id="leaveBtn" data-i18n-aria="leave" aria-label="قطع تماس"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z"/><line x1="2" x2="22" y1="2" y2="22"/></svg><small data-i18n="leaveShort">قطع</small></button>
</div>
<div id="reactBar"><div class="inner">
  <button type="button" data-emoji="❤️" data-i18n-aria="reactLove" aria-label="love">❤️</button>
  <button type="button" data-emoji="👍" data-i18n-aria="reactLike" aria-label="like">👍</button>
  <button type="button" data-emoji="👏" data-i18n-aria="reactClap" aria-label="clap">👏</button>
  <button type="button" data-emoji="😂" data-i18n-aria="reactLaugh" aria-label="laugh">😂</button>
  <button type="button" data-emoji="🎉" data-i18n-aria="reactParty" aria-label="party">🎉</button>
  <button type="button" id="handBtn" aria-pressed="false">✋ <span data-i18n="raiseHand">دست</span></button>
</div></div>
<div id="waiting"><div class="waitingInner"><span data-i18n="waiting">منتظر بقیه‌ایم؛ لینک اتاق رو بفرست</span><button type="button" id="waitingInviteBtn"><span data-i18n="shareTitle">دعوت به اتاق</span></button></div></div>
<div id="usageBadge" hidden role="status"></div>
<div id="callTimer">00:00</div>
<div id="toast" role="status"><span></span></div>
<div id="shareSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="shareBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="shareTitle" aria-label="دعوت به اتاق">
    <div class="handle"></div>
    <h3 data-i18n="shareTitle">دعوت به اتاق</h3>
    <p class="hint" data-i18n="shareHint">کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست</p>
    <canvas id="qrCanvas" width="216" height="216" role="img" data-i18n-aria="shareTitle" aria-label="دعوت به اتاق"></canvas>
    <div id="shareCode"></div>
    <div class="codeLabel" data-i18n="roomCode">کد اتاق</div>
    <div class="actions">
      <button id="nativeShareBtn" class="amber" hidden><span data-i18n="nativeShare">اشتراک‌گذاری</span></button>
      <button id="copyLinkBtn"><span data-i18n="copyLink">کپی لینک</span></button>
      <button id="copyCodeBtn"><span data-i18n="copyCode">کپی کد اتاق</span></button>
      <button id="closeShareBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="chatSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="chatBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="chat" aria-label="چت">
    <div class="handle"></div>
    <h3 data-i18n="chat">چت</h3>
    <div id="chatVerifyCode"></div>
    <div id="chatList"><div id="chatEmpty" data-i18n="chatEmpty">هنوز پیامی نیست؛ اولین پیام رو تو بفرست.</div></div>
    <div id="typingLine"></div>
    <div id="chatTargetRow">
      <label for="chatTarget" data-i18n="chatTo">گیرنده</label>
      <select id="chatTarget" data-i18n-aria="chatTo" aria-label="گیرنده"></select>
    </div>
    <div id="chatRow">
      <input id="chatInput" data-i18n-ph="chatPh" data-i18n-aria="chatPh" aria-label="پیامت رو بنویس…" placeholder="پیامت رو بنویس…" maxlength="500" autocomplete="off">
      <button id="voiceBtn" type="button" data-i18n-aria="voiceMsg" aria-label="پیام صوتی"><svg viewBox="0 0 24 24" width="23" height="23" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg></button>
      <button id="chatSend" data-i18n-aria="send" aria-label="بفرست"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/></svg></button>
    </div>
  </div>
</div>
<div id="moreSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="moreBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="more" aria-label="بیشتر">
    <div class="handle"></div>
    <h3 data-i18n="more">بیشتر</h3>
    <p class="hint" id="moreHint"></p>
    <div class="actions">
      <button id="shareBtn"><span data-i18n="share">لینک اتاق</span></button>
      <button id="screenBtn" aria-pressed="false"><span data-i18n="screenShare">اشتراک صفحه</span><span class="st" id="screenState"></span></button>
      <button id="audioOnlyBtn" aria-pressed="false"><span data-i18n="audioOnly">فقط صدا (کم‌مصرف)</span><span class="st" id="audioOnlyState"></span></button>
      <button id="e2eeCallBtn" aria-pressed="true"><span>🔐 <span data-i18n="e2eeShort">رمزنگاری</span></span><span class="st" id="e2eeCallState"></span></button>
      <button id="lockBtn" hidden aria-pressed="false"><span class="lockIcon" id="lockIcon" aria-hidden="true"></span><span data-i18n="lockRoom">قفل اتاق</span><span class="st" id="lockState"></span></button>
      <button id="hostSettingsBtn" hidden><span data-i18n="roomSettings">تنظیمات اتاق</span><span class="st" id="hostSettingsState"></span></button>
    </div>
    <div id="verifyCode"></div>
    <div class="sectLabel" data-i18n="people">شرکت‌کننده‌ها</div>
    <div id="peopleList"></div>
    <div class="actions" style="margin-top:14px">
      <button id="closeMoreBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="settingsSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="settingsBackdrop"></div>
  <div class="sheet" role="dialog" aria-modal="true" data-i18n-aria="roomSettings" aria-label="تنظیمات اتاق">
    <div class="handle"></div>
    <h3 data-i18n="roomSettings">تنظیمات اتاق</h3>
    <p class="hint" id="settingsHint"></p>
    <div class="actions">
      <button id="setLockBtn" aria-pressed="false"><span class="lockIcon" id="setLockIcon" aria-hidden="true"></span><span data-i18n="lockRoom">قفل اتاق</span><span class="st" id="setLockState"></span></button>
      <button id="setChatBtn" aria-pressed="true"><span data-i18n="chatSetting">چت</span><span class="st" id="setChatState"></span></button>
      <div class="stepper"><span data-i18n="maxPeople">حداکثر نفرات</span>
        <span class="ctl"><button type="button" id="maxMinus" data-i18n-aria="maxMinus" aria-label="کم‌کردن حداکثر نفرات">−</button><b id="maxVal">8</b><button type="button" id="maxPlus" data-i18n-aria="maxPlus" aria-label="زیادکردن حداکثر نفرات">+</button></span>
      </div>
      <input id="roomPasswordInput" type="password" data-i18n-ph="roomPasswordPh" data-i18n-aria="roomPasswordPh" aria-label="رمز اتاق (اختیاری)"
             placeholder="رمز اتاق (اختیاری؛ دست‌کم ۸ نویسه؛ خالی یعنی بدون رمز)" maxlength="64"
             autocomplete="new-password">
      <button id="setPasswordBtn"><span data-i18n="setPassword">ذخیره‌ی رمز اتاق</span><span class="st" id="passwordState"></span></button>
      <button id="closeSettingsBtn" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<div id="passwordSheet" class="sheetWrap" hidden>
  <div class="backdrop" id="passwordBackdrop"></div>
  <div class="sheet" role="alertdialog" aria-modal="true" data-i18n-aria="passwordTitle" aria-label="رمز اتاق">
    <div class="handle"></div>
    <h3 data-i18n="passwordTitle">🔑 این اتاق رمز داره</h3>
    <p class="hint" id="passwordHint"></p>
    <input id="passwordInput" type="password" data-i18n-ph="passwordPh" data-i18n-aria="passwordPh" aria-label="رمز اتاق"
           placeholder="رمز اتاق رو وارد کن" maxlength="64" autocomplete="current-password">
    <div class="actions">
      <button id="passwordGo" class="amber"><span data-i18n="passwordGo">ورود با رمز</span></button>
      <button id="passwordCancel" class="ghost"><span data-i18n="close">بستن</span></button>
    </div>
  </div>
</div>
<script>
"use strict";
${EPOCH_CRYPTO_SRC}
var $ = function (id) { return document.getElementById(id); };
var STRINGS = {
  fa: {
    title: "خراس — اتاق تماس گروهی", appName: "خراس", tagline: "اتاق تماس گروهی خودمون",
        namePh: "اسمت", joinBtn: "ورود به تماس", guest: "مهمان", you: "تو",
    roomCode: "کد اتاق", copyCode: "کپی کد اتاق", copied: "کپی شد",
    roomCodePh: "کد اتاق دیگه‌ای داری؟", roomCodeGo: "برو به اون اتاق",
    e2ee: "رمزنگاری سرتاسری صدا و تصویر", e2eeShort: "رمزنگاری", roomCodeOther: "اتاق دیگه‌ای؟", roomCodeSame: "الان توی همین اتاقی.", e2eeOn: "تأیید شد 🔐",
    e2eeUnsupported: "رمزنگاری روی این مرورگر پشتیبانی نمی‌شود؛ ارسال بسته است ⚠️",
    e2eeNoKey: "کلید دوره هنوز نرسیده؛ در حال وصل شدن…", e2eeOff: "حالت عادی ⚠️",
    e2eeFailed: "خطای رمزنگاری؛ ارسال بسته است و باز فرستاده نمی‌شود ⚠️", chatTooLong: "پیام خیلی بلنده؛ کوتاه‌ترش کن.",
    plainBadge: "⚠️ عادی", plainChat: "⚠️ باز", verifyCode: "کد تأیید اتاق", e2eeReady: "رمزنگاری روشن است",
    e2eeActive: "رمزنگاری فعال 🔐", e2eeRotating: "در حال چرخش کلید…",
    e2eeRotateLocked: "کلید تازه نرسید؛ ارسال چت و رسانه قفل است 🔒",
    e2eeBrokenHint: "برای ادامه یا صفحه را تازه کن یا خودت حالت عادی را انتخاب کن.",
    verifyHint: "با صدا با بقیه مقایسه کنید؛ یکی بود دکمه را بزنید",
    verifyConfirmBtn: "مقایسه کردم، یکی است", verifyConfirmed: "تأیید شد 🔐",
    drawerLabel: "تنظیمات",
    plainPeerNote: "عضو عادی: چت و رسانه‌اش باز است و پیام‌های رمز‌شده را نمی‌بیند.",
    plainSelfNote: "تو در حالت عادی هستی: چت و رسانه‌ات باز می‌رود و رمز‌شده‌ها را نمی‌بینی.",
    dmTargetHold: "{name} رفت؛ ارسال متوقف شد. گیرنده را دوباره انتخاب کن تا پیام شخصی اشتباهی گروهی نشود.",
    connGaveUp: "اتصال برقرار نشد؛ به لابی برگشتی. دوباره تلاش کن.",
    loginOpenLink: "برای تأیید در تلگرام اینجا بزن",
    roomCodeBad: "این کد اتاق درست نیست؛ کد ۱۲ حرفیه.",
    mic: "میکروفون", camera: "دوربین", share: "لینک اتاق", leave: "قطع تماس",
    micShort: "صدا", camShort: "دوربین", chatShort: "چت", reactShort: "واکنش",
    moreShort: "بیشتر", leaveShort: "قطع",
    chat: "چت", reactions: "واکنش", more: "بیشتر", raiseHand: "دست", reactLove: "قلب", reactLike: "لایک", reactClap: "تشویق", reactLaugh: "خنده", reactParty: "جشن", maxMinus: "کم‌کردن حداکثر نفرات", maxPlus: "زیادکردن حداکثر نفرات", voiceMsg: "پیام صوتی",
    chatEmpty: "هنوز پیامی نیست؛ اولین پیام رو تو بفرست.", typing: "داره می‌نویسه…", voiceUnsupported: "مرورگرت ضبط صدا رو پشتیبانی نمی‌کنه", voiceTooLong: "ویس خیلی طولانیه؛ کوتاه‌تر ضبط کن", chatPh: "پیامت رو بنویس…", send: "بفرست",
    chatRate: "خیلی تند پیام می‌فرستی؛ یه کم صبر کن.",
    chatTo: "گیرنده", chatEveryone: "همه", dmBadge: "🔒 شخصی",
    dmTo: "شما ← {name}", dmFrom: "{name} ← شما",
    dmUnavailable: "پیام شخصی فقط وقتی ممکن است که رمزنگاری برای هر دو نفر روشن باشد.",
    dmPeerLeft: "{name} رفت؛ گیرنده روی «همه» برگشت.",
    dmGone: "گیرنده دیگر در اتاق نیست؛ پیام شخصی فرستاده نشد.",
    waiting: "منتظر بقیه‌ایم؛ لینک اتاق رو بفرست",
    inCall: "{n} نفر در تماس", waitingShort: "منتظر بقیه‌ایم؛ لینک رو بفرست",
    connFailed: "اتصال به مرکز تماس برقرار نشد؛ اینترنت رو چک کن و صفحه رو تازه کن.",
    mediaNotArriving: "صدا و تصویر طرف مقابل نمی‌رسه؛ فیلترشکن رو خاموش کن یا صفحه رو تازه کن.",
    reconnecting: "اتصال قطع شد؛ دارم دوباره وصل می‌شم…", reconnected: "دوباره وصل شدی.",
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
    roomLockedJoin: "اتاق قفله؛ میزبان ورود تازه رو بسته.",
    usageCap: "سقف مصرف رایگان این ماه تموم شده؛ تماس تازه فعلاً ممکن نیست.",
    kicked: "میزبان تو رو از اتاق بیرون کرد.",
    openingCam: "در حال باز کردن دوربین…", openingMic: "در حال باز کردن میکروفون…",
    publishFailed: "تصویرت باز شد ولی فرستادنش به بقیه نشد؛ صفحه رو تازه کن.",
    linkCopied: "لینک کپی شد؛ بفرستش برای دوستات.", roomLink: "لینک اتاق:",
    shareTitle: "دعوت به اتاق", shareHint: "کیو‌آر رو اسکن کنن، یا لینک و کد رو بفرست",
    copyLink: "کپی لینک", nativeShare: "اشتراک‌گذاری", close: "بستن",
    screenShare: "اشتراک صفحه", screenStop: "پایان اشتراک صفحه",
    screenUnsupported: "اشتراک صفحه روی مرورگر این گوشی پشتیبانی نمی‌شه.",
    screenDenied: "اجازه‌ی اشتراک صفحه داده نشد.",
    screenStarted: "صفحه‌ات داره برای بقیه نمایش داده می‌شه.",
    screenEnded: "اشتراک صفحه تموم شد.",
    flipCam: "چرخوندن دوربین", frontCam: "جلو", backCam: "پشت",
    flipFailed: "چرخوندن دوربین نشد؛ شاید دوربین دیگه‌ای نیست.",
    audioOnly: "فقط صدا (کم‌مصرف)", on: "روشن", off: "خاموش",
    audioOnlyOn: "حالت فقط صدا روشن شد؛ تصویر نمی‌فرستی و نمی‌گیری.",
    audioOnlyOff: "حالت فقط صدا خاموش شد.",
    audioOnlyBadge: "فقط صدا", sharingBadge: "صفحه", handBadge: "✋ دست",
    lockRoom: "قفل اتاق", lockedNow: "اتاق قفل شد؛ کسی تازه نمی‌تونه بیاد تو.",
    unlockedNow: "قفل اتاق باز شد.",
    hostTag: "میزبان", people: "شرکت‌کننده‌ها", kick: "بیرون کردن",
    roomSettings: "تنظیمات اتاق", chatSetting: "چت", maxPeople: "حداکثر نفرات",
    settingsHintLobby: "اگه اتاق رو تو می‌سازی، اینا از اول اعمال می‌شن.",
    settingsHintHost: "فقط تو به‌عنوان میزبان اینا رو می‌بینی و عوض می‌کنی.",
    makeHost: "میزبان کن", hostNow: "{name} میزبان شد.",
    chatOffMsg: "میزبان چت رو بسته.",
    youAreHost: "تو میزبانی؛ می‌تونی اتاق رو قفل کنی یا کسی رو بیرون کنی.",
    handUpMsg: "{name} دستش رو بلند کرد.", handDownMsg: "{name} دستش رو پایین آورد.",
    peerJoined: "{name} وارد شد.", peerLeft: "{name} رفت.",
    tabCall: "تماس", tabChat: "چت", peerJoinedChat: "{name} به چت پیوست.",
    chatOffJoin: "چت این اتاق خاموش است؛ میزبان باید از تنظیمات اتاق روشنش کند.",
    chatOnlyBadge: "💬 چت", chatConnecting: "در حال ورود به چت…",
    loginTitle: "ورود با تلگرام",
    loginHint: "این اتاق فقط برای افراد تأییدشده است. با تلگرام تأیید کن تا وارد شوی.",
    loginBtn: "تأیید در تلگرام", loginWaiting: "منتظر تأیید در تلگرام…",
    loginPending: "درخواستت فرستاده شد؛ منتظر تأیید مدیر…",
    loginExpired: "کد ورود منقضی شد؛ دوباره تلاش کن.",
    loginFailed: "ورود نشد؛ اینترنت را چک کن و دوباره تلاش کن.",
    banned: "دسترسی‌ات به این اتاق قطع شده است.",
    usageWarn: "مصرف رایگان این ماه به {pct}٪ رسیده است.",
    chatNoKey: "کلید رمزنگاری هنوز نرسیده؛ چند لحظه صبر کن.",
    chatLocked: "🔒 پیام رمز‌شده",
    bannedPeople: "بن‌شده‌ها", unban: "رفع بن",
    usageTitle: "مصرف این ماه: {percent}٪",
    usageDetail: "{units} از {capUnits} واحد · حدود {gb} از {capGb} گیگ",
    roomPasswordPh: "رمز اتاق (اختیاری؛ دست‌کم ۸ نویسه؛ خالی یعنی بدون رمز)",
    setPassword: "ذخیره‌ی رمز اتاق", passwordOn: "رمز دارد", passwordOff: "بدون رمز",
    passwordPh: "رمز اتاق رو وارد کن", passwordTitle: "🔑 این اتاق رمز داره",
    passwordHint: "رمز رو از میزبان بگیر و وارد کن.",
    passwordWrong: "رمز اشتباهه؛ دوباره تلاش کن.",
    passwordRate: "تلاش‌های اشتباه زیاد شد؛ چند دقیقه صبر کن.",
    passwordGo: "ورود با رمز", passwordSaved: "رمز اتاق ذخیره شد.",
    passwordRemoved: "رمز اتاق حذف شد.",
    passwordTooShort: "رمز اتاق باید دست‌کم ۸ نویسه باشد.",
    passwordTooLong: "رمز اتاق خیلی بلنده؛ حداکثر ۶۴ نویسه.",
    passwordChanged: "رمز اتاق عوض شد؛ با رمز تازه دوباره وارد شو.",
    passwordBroken: "رمز این اتاق خراب شده؛ مالک باید از تنظیمات درستش کند.",
    rateLimited: "خیلی تند داری می‌زنی؛ یه کم صبر کن.",
  },
  en: {
    title: "Khras — group call room", appName: "Khras", tagline: "Our own group call room",
        namePh: "Your name", joinBtn: "Join call", guest: "Guest", you: "you",
    roomCode: "Room code", roomCodePh: "Have another room code?", roomCodeGo: "Go to that room",
    e2ee: "End-to-end encrypted audio & video", e2eeShort: "Encryption", roomCodeOther: "Another room?", roomCodeSame: "You are already in this room.", e2eeOn: "Verified 🔐",
    e2eeUnsupported: "Encryption is not supported in this browser; sending is blocked ⚠️",
    e2eeNoKey: "Epoch key not received yet; connecting…", e2eeOff: "Normal mode ⚠️",
    e2eeFailed: "Encryption error; sending is blocked, nothing goes out in the clear ⚠️",
    plainBadge: "⚠️ Normal", plainChat: "⚠️ open", verifyCode: "Room verification code", e2eeReady: "Encryption is on",
    e2eeActive: "Encryption active 🔐", e2eeRotating: "Rotating keys…",
    e2eeRotateLocked: "New key has not arrived; chat and media sending is locked 🔒",
    e2eeBrokenHint: "Refresh the page, or explicitly choose normal mode to continue.",
    verifyHint: "Compare aloud with the others; if it matches, tap the button",
    verifyConfirmBtn: "I compared it; it matches", verifyConfirmed: "Verified 🔐",
    drawerLabel: "Settings",
    plainPeerNote: "Normal-mode member: their chat and media are in the clear and they cannot see encrypted messages.",
    plainSelfNote: "You are in normal mode: your chat and media go out in the clear and you cannot see encrypted messages.",
    dmTargetHold: "{name} left; sending is paused. Choose the recipient again so a private message does not go to everyone by mistake.",
    connGaveUp: "Could not connect; you are back in the lobby. Try again.",
    chatTooLong: "Message too long; make it shorter.",
    loginOpenLink: "Tap here to confirm in Telegram",
    roomCodeBad: "That room code is not valid; codes are 12 characters.", copyCode: "Copy room code", copied: "Copied",
    mic: "Microphone", camera: "Camera", share: "Room link", leave: "Leave call",
    micShort: "Mic", camShort: "Camera", chatShort: "Chat", reactShort: "React",
    moreShort: "More", leaveShort: "Leave",
    chat: "Chat", reactions: "Reactions", more: "More", raiseHand: "Hand", reactLove: "Love", reactLike: "Like", reactClap: "Clap", reactLaugh: "Laugh", reactParty: "Celebrate", maxMinus: "Decrease max participants", maxPlus: "Increase max participants", voiceMsg: "Voice message",
    chatEmpty: "No messages yet — send the first one.", typing: "is typing…", voiceUnsupported: "Voice recording is not supported", voiceTooLong: "Voice message too long", chatPh: "Type a message…", send: "Send",
    chatRate: "You are sending too fast; wait a moment.",
    chatTo: "To", chatEveryone: "Everyone", dmBadge: "🔒 Private",
    dmTo: "You → {name}", dmFrom: "{name} → you",
    dmUnavailable: "Private messages need encryption on for both people.",
    dmPeerLeft: "{name} left; recipient reset to Everyone.",
    dmGone: "That person is no longer in the room; private message not sent.",
    waiting: "Waiting for the others — send them the room link",
    inCall: "{n} people in the call", waitingShort: "Waiting for the others — send the link",
    connFailed: "Could not connect to the call center; check your internet and refresh the page.",
    mediaNotArriving: "Their audio and video are not arriving; turn off any VPN or refresh the page.",
    reconnecting: "Connection lost; reconnecting…", reconnected: "You are reconnected.",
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
    roomLockedJoin: "The room is locked; the host closed new joins.",
    usageCap: "This month's free usage cap is reached; new calls are not possible right now.",
    kicked: "The host removed you from the room.",
    openingCam: "Opening camera…", openingMic: "Opening microphone…",
    publishFailed: "Your video opened but sending it to the others failed; refresh the page.",
    linkCopied: "Link copied; send it to your friends.", roomLink: "Room link:",
    shareTitle: "Invite to the room", shareHint: "Let them scan the QR, or send the link and code",
    copyLink: "Copy link", nativeShare: "Share", close: "Close",
    screenShare: "Share screen", screenStop: "Stop sharing",
    screenUnsupported: "Screen sharing is not supported in this phone's browser.",
    screenDenied: "Screen sharing permission was denied.",
    screenStarted: "Your screen is now shown to the others.",
    screenEnded: "Screen sharing ended.",
    flipCam: "Flip camera", frontCam: "Front", backCam: "Back",
    flipFailed: "Could not flip the camera; there may be no other camera.",
    audioOnly: "Audio only (data saver)", on: "On", off: "Off",
    audioOnlyOn: "Audio-only is on; you neither send nor receive video.",
    audioOnlyOff: "Audio-only is off.",
    audioOnlyBadge: "Audio only", sharingBadge: "Screen", handBadge: "✋ Hand",
    lockRoom: "Lock room", lockedNow: "Room locked; nobody new can join.",
    unlockedNow: "Room unlocked.",
    hostTag: "Host", people: "Participants", kick: "Remove",
    roomSettings: "Room settings", chatSetting: "Chat", maxPeople: "Max participants",
    settingsHintLobby: "If you are creating the room, these apply from the start.",
    settingsHintHost: "Only you, as host, see and change these.",
    makeHost: "Make host", hostNow: "{name} is now the host.",
    chatOffMsg: "The host turned chat off.",
    youAreHost: "You are the host; you can lock the room or remove someone.",
    handUpMsg: "{name} raised a hand.", handDownMsg: "{name} lowered their hand.",
    peerJoined: "{name} joined.", peerLeft: "{name} left.",
    tabCall: "Call", tabChat: "Chat", peerJoinedChat: "{name} joined the chat.",
    chatOffJoin: "Chat is off in this room; the host must turn it on in room settings.",
    chatOnlyBadge: "💬 Chat", chatConnecting: "Joining the chat…",
    loginTitle: "Sign in with Telegram",
    loginHint: "This room is only for approved people. Confirm with Telegram to enter.",
    loginBtn: "Confirm in Telegram", loginWaiting: "Waiting for Telegram confirmation…",
    loginPending: "Request sent; waiting for admin approval…",
    loginExpired: "The login code expired; try again.",
    loginFailed: "Sign-in failed; check your internet and try again.",
    banned: "Your access to this room has been removed.",
    usageWarn: "This month's free usage is at {pct}%.",
    chatNoKey: "Encryption key not received yet; wait a moment.",
    chatLocked: "🔒 Encrypted message",
    bannedPeople: "Banned", unban: "Unban",
    usageTitle: "Usage this month: {percent}%",
    usageDetail: "{units} of {capUnits} units · ~{gb} of {capGb} GB",
    roomPasswordPh: "Room password (optional; at least 8 characters; empty = none)",
    setPassword: "Save room password", passwordOn: "Password set", passwordOff: "No password",
    passwordPh: "Enter the room password", passwordTitle: "🔑 This room has a password",
    passwordHint: "Get the password from the host and enter it.",
    passwordWrong: "Wrong password; try again.",
    passwordRate: "Too many wrong attempts; wait a few minutes.",
    passwordGo: "Join with password", passwordSaved: "Room password saved.",
    passwordRemoved: "Room password removed.",
    passwordTooShort: "The room password must be at least 8 characters.",
    passwordTooLong: "The room password is too long; maximum 64 characters.",
    passwordChanged: "The room password changed; join again with the new password.",
    passwordBroken: "This room's password is broken; the owner must fix it in settings.",
    rateLimited: "You are tapping too fast; wait a moment.",
  }
};
var lang = "fa";
try { if (localStorage.getItem("tamas-lang") === "en") lang = "en"; } catch (e) {}
// پاک‌سازی اسم در کلاینت هم هست (سرور هم پاک می‌کند): نویسه‌های کنترلی و
// bidi حذف می‌شوند تا اسم رابط را جابه‌جا نکند.
function cleanName(raw, maxLen) {
  if (typeof raw !== "string") return "";
  var max = maxLen || 24;
  var text = raw
    .replace(/\\s+/g, " ")
    .replace(/[\\uD800-\\uDBFF](?![\\uDC00-\\uDFFF])|(?<![\\uD800-\\uDBFF])[\\uDC00-\\uDFFF]/g, "")
    .replace(/[\\u0000-\\u001f\\u007f-\\u009f\\u00ad\\u034f\\u061c\\u115f\\u1160\\u17b4\\u17b5\\u180e\\u200b\\u200e\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\u2800\\ufeff\\uffa0\\u{E0000}-\\u{E007F}]/gu, "")
    .trim();
  var segs;
  try { segs = Array.from(new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(text), function (x) { return x.segment; }); }
  catch (e) { segs = Array.from(text); }
  var out = "", units = 0, cps = 0;
  for (var i = 0; i < segs.length; i++) {
    var segCps = Array.from(segs[i]);
    var weight = Math.max(1, segCps.filter(function (c) {
      return !/[\\p{M}\\u200c\\u200d\\ufe0e\\ufe0f\\u{1F3FB}-\\u{1F3FF}]/u.test(c); }).length);
    if (units + weight > max || cps + segCps.length > max * 4) break;
    out += segs[i]; units += weight; cps += segCps.length;
  }
  var cleaned = out.trim().replace(/[\\u200c\\u200d]+$/g, "").trim();
  return cleaned.replace(/[\\s\\u200c\\u200d\\p{M}\\p{Cf}]/gu, "") ? cleaned : "";
}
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
  chip.textContent = "";
  chip.appendChild(document.createTextNode(copied ? t("copied") : t("roomCode") + " "));
  if (!copied) { var b = document.createElement("b"); b.textContent = room; chip.appendChild(b);
    var ic = document.createElement("span"); ic.className = "lockIcon"; ic.setAttribute("aria-hidden", "true");
    ic.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
    chip.appendChild(ic); }
}
function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.title = t("title");
  document.querySelectorAll("[data-i18n]").forEach(function (el) { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(function (el) { el.placeholder = t(el.dataset.i18nPh); });
  document.querySelectorAll("[data-i18n-aria]").forEach(function (el) { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
  $("langBtn").textContent = lang === "fa" ? "EN" : "فا";
    renderRoomChip(false);
  document.querySelectorAll(".msg .who").forEach(function (el) {
    if (typeof renderWho === "function") renderWho(el);
  });
  var localLabel = document.querySelector(".tile.local .labelText");
  if (localLabel && typeof myName !== "undefined" && myName)
    localLabel.textContent = myName + " (" + t("you") + ")";
  if (typeof renderPeople === "function" &&
      typeof joinedRoom !== "undefined" && joinedRoom) renderPeople();
  if (typeof peers !== "undefined" && typeof setBadges === "function")
    peers.forEach(function (entry) { setBadges(entry); });
  syncMore();
  if (typeof renderUsage === "function") renderUsage();
  if (typeof syncSettingsSheet === "function") syncSettingsSheet();
  if (typeof syncButtons === "function" && document.body.classList.contains("incall")) syncButtons();
  if (typeof syncLobby === "function") syncLobby();
  if (typeof epochKeys !== "undefined" && epochKeys) { syncE2ee(); updateVerifyCode(); }
  if (typeof syncAvatar === "function") syncAvatar();
  if (typeof syncChatTargets === "function") syncChatTargets(false);
}
var params = new URLSearchParams(location.search);
var room = params.get("room");
function b64urlFromBytes(bytes) {
  var bin = "";
  bytes.forEach(function (b) { bin += String.fromCharCode(b); });
  return btoa(bin).replace(/\\+/g, "-").replace(/\\\//g, "_").replace(/=+$/, "");
}
function bytesFromB64url(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) ||
      str.length % 4 === 1) throw new Error("b64u");
  var b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) b64 += "=";
  var bin = atob(b64), out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64urlFromBytes(out) !== str) throw new Error("b64u-noncanonical");
  return out;
}
// مهاجرت از کلید لینک: ورود با کد تنها کافی است و کلید دوره‌ای جای #k= را
// گرفته است. اگر لینک قدیمی #k= داشته باشد، فقط برای خواندن تاریخچه‌ی قدیمی
// در حافظه نگه داشته و از نشانی پاک می‌شود؛ پیام تازه هرگز با آن رمز نمی‌شود.
var legacyChatKeyStr = null;
var hashMatch = /(?:^#|&)k=([A-Za-z0-9_-]{43})(?:&|$)/.exec(location.hash || "");
if (hashMatch) legacyChatKeyStr = hashMatch[1];
if (!room || !/^[A-Za-z0-9-]{10,32}$/.test(room)) {
  var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", code = "";
  var rnd = new Uint32Array(12); crypto.getRandomValues(rnd);
  for (var i = 0; i < 12; i++) code += chars[rnd[i] % chars.length];
  room = code;
}
if (location.hash) history.replaceState(null, "", "?room=" + room);
function roomLink() {
  return location.origin + location.pathname + "?room=" + room;
}
var legacyChatKeyPromise = null;
function getLegacyChatKey() {
  if (!legacyChatKeyStr) return Promise.resolve(null);
  if (!legacyChatKeyPromise) {
    var legacyBytes = bytesFromB64url(legacyChatKeyStr);
    if (legacyBytes.length !== 32) return Promise.resolve(null);
    legacyChatKeyPromise = crypto.subtle.importKey("raw", legacyBytes,
      { name: "AES-GCM" }, false, ["decrypt"]).catch(function () { return null; });
  }
  return legacyChatKeyPromise;
}
$("roomHint").insertAdjacentHTML("afterbegin",
  '<button type="button" class="chip" id="roomChip"></button>');
renderRoomChip(false);
$("langBtn").addEventListener("click", function () {
  lang = lang === "fa" ? "en" : "fa";
  try { localStorage.setItem("tamas-lang", lang); } catch (e) {}
  applyLang();
  if (document.body.classList.contains("incall")) updateCount();
});
applyLang();
$("roomChip").addEventListener("click", function () {
  function done() { renderRoomChip(true); setTimeout(function () { renderRoomChip(false); }, 1600); }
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
// اسم ذخیره‌شده‌ی کهنه/خراب (خیلی بلند، فقط نویسه‌ی نامرئی) همان‌جا با
// همان cleanName ورود محدود و بازنویسی می‌شود.
try {
  var savedName = localStorage.getItem("tamas-name") || "";
  var boundedName = cleanName(savedName, 24);
  $("name").value = boundedName;
  if (boundedName !== savedName) {
    if (boundedName) localStorage.setItem("tamas-name", boundedName);
    else localStorage.removeItem("tamas-name");
  }
} catch (e) {}
function firstGrapheme(text) {
  var str = String(text || "").trim();
  if (!str) return "";
  try {
    if (typeof Intl !== "undefined" && Intl.Segmenter) {
      var seg = new Intl.Segmenter(undefined, { granularity: "grapheme" });
      var first = seg.segment(str)[Symbol.iterator]().next();
      if (!first.done) return first.value.segment;
    }
  } catch (e) {}
  return Array.from(str)[0] || "";
}
function syncAvatar() { var n = cleanName($("name").value, 24);
  $("previewAvatar").textContent = n ? firstGrapheme(n) : (lang === "en" ? "?" : "؟"); }
$("name").addEventListener("input", syncAvatar);
$("name").addEventListener("keydown", function (e) {
  if (e.key !== "Enter") return;
  e.preventDefault();
  var jb = $("joinBtn");
  if (jb && !jb.disabled && !document.body.classList.contains("incall")) jb.click();
});
$("roomCodeInput").addEventListener("keydown", function (e) {
  if (e.key !== "Enter") return;
  e.preventDefault();
  $("roomCodeBtn").click();
});
syncAvatar();
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(function () {});
}
var ws = null, myId = null, myToken = null, myName = "";
var localStream = null, localEmpty = null, localVideo = null, localTile = null;
var screenStream = null, screenTile = null;
var pc = null, sessionId = null, hasTurnIce = false, iceDisconnectTimer = null;
var peers = new Map();
var midOwner = new Map();
var senders = {};
var opQueue = Promise.resolve();
var isHost = false, hostId = null, roomLocked = false;
var presetSettings = { locked: false, maxPeers: 8, chatOn: true, hasPassword: false };
var roomSettings = { locked: false, maxPeers: 8, chatOn: true, hasPassword: false };
var usageInfo = null; // فقط مالک/مدیر از سرور می‌گیرد
var lobbyPassword = ""; // فقط در حافظه؛ هرگز ذخیره نمی‌شود
var awaitingPassword = false;
var settingsMode = "lobby";
var audioOnly = false, camWasOn = true, facing = "user", handUp = false;
var lobbyMicOn = false, lobbyCamOn = false, micPublish = false, camPublish = false;
var audioPublished = false, videoPublished = false, joinedRoom = false, lobbyReady = null, lobbyCamBusy = false, lobbyMicBusy = false;
var leaving = false, kickedOut = false, reconnectDelay = 1000, pingTimer = null;
var connecting = false, welcomed = false, reconnectAttempts = 0;
var enteringChat = false, joiningCall = false;
var entryBusy = false, entryToken = 0; // قفل ورود مشترک تماس و چت
var chatOnly = false, lobbyRestore = null;
var unread = 0;
var me = null, bannedUsers = [];
var toastTimer = null;
var pipPos = null, selfExpanded = false, pipWidth = 104;
function pipMinW(){return 72;} function pipMaxW(){return Math.max(120, Math.min(220, Math.floor(innerWidth*0.58)));}
function applyPipSize(tile){ if(tile&&(tile.classList.contains('pip')||tile.classList.contains('pip-remote'))) tile.style.width=Math.min(pipMaxW(),Math.max(pipMinW(),pipWidth))+'px'; }
function clampPip(tile) {
  if (!tile || !pipPos) return;
  var w = tile.offsetWidth || 104, h = tile.offsetHeight || 139;
  /* جا برای اسم زیر کاشی و دکمه‌ی چرخش گوشه‌ی بیرونی رزرو می‌شود */
  pipPos.x = Math.min(Math.max(44, pipPos.x), Math.max(44, innerWidth - w - 44));
  pipPos.y = Math.min(Math.max(72, pipPos.y), Math.max(72, innerHeight - h - 64));
  tile.style.left = pipPos.x + "px"; tile.style.top = pipPos.y + "px";
  tile.style.right = "auto"; tile.style.bottom = "auto";
}
function clearPipPos(tile) {
  if (!tile) return;
  tile.style.left = tile.style.top = tile.style.right = tile.style.bottom = tile.style.width = "";
}
function attachPip(tile, isLocal) {
  var grip = document.createElement("div"); grip.className = "pipResize"; grip.setAttribute("aria-hidden","true");
  tile.appendChild(grip);
  grip.addEventListener("pointerdown", function (e) {
    if (!(tile.classList.contains("pip") || tile.classList.contains("pip-remote"))) return;
    e.stopPropagation(); e.preventDefault();
    var sx=e.clientX, sy=e.clientY, sw=tile.offsetWidth||pipWidth;
    try{grip.setPointerCapture(e.pointerId);}catch(err){}
    function mv(ev){ pipWidth=Math.min(pipMaxW(),Math.max(pipMinW(), sw - ((ev.clientX-sx)+(ev.clientY-sy)))); applyPipSize(tile); clampPip(tile); }
    function up2(){ grip.removeEventListener("pointermove",mv); grip.removeEventListener("pointerup",up2); grip.removeEventListener("pointercancel",up2); }
    grip.addEventListener("pointermove",mv); grip.addEventListener("pointerup",up2); grip.addEventListener("pointercancel",up2);
  });
  var pointers = new Map(), pinchStart = null;
  tile.addEventListener("pointerdown", function (e) {
    var small0 = tile.classList.contains("pip") || tile.classList.contains("pip-remote");
    if (small0) {
      pointers.set(e.pointerId, {x:e.clientX,y:e.clientY});
      if (pointers.size===2) {
        var pts=[...pointers.values()];
        pinchStart={d:Math.hypot(pts[0].x-pts[1].x,pts[0].y-pts[1].y), w:tile.offsetWidth||pipWidth};
      }
    }
    var small = tile.classList.contains("pip") || tile.classList.contains("pip-remote");
    if (!small && !(isLocal && (selfExpanded || peers.size >= 3))) return;
    if (e.target.closest("button")) return;
    var rect = tile.getBoundingClientRect();
    var startX = e.clientX, startY = e.clientY, origX = rect.left, origY = rect.top;
    var moved = false;
    try { tile.setPointerCapture(e.pointerId); } catch (err) {}
    function move(ev) {
      if (pointers.has(ev.pointerId)) pointers.set(ev.pointerId,{x:ev.clientX,y:ev.clientY});
      if (pinchStart && pointers.size>=2) {
        var pts=[...pointers.values()];
        var d=Math.hypot(pts[0].x-pts[1].x,pts[0].y-pts[1].y);
        if (pinchStart.d>0) { pipWidth=Math.min(pipMaxW(),Math.max(pipMinW(), pinchStart.w*d/pinchStart.d)); applyPipSize(tile); clampPip(tile); }
        moved=true; ev.preventDefault(); return;
      }
      var dx = ev.clientX - startX, dy = ev.clientY - startY;
      if (!moved && Math.hypot(dx, dy) < 7) return;
      if (!small) return;
      moved = true;
      tile.classList.add("dragging");
      pipPos = { x: origX + dx, y: origY + dy };
      clampPip(tile);
      ev.preventDefault();
    }
    function up(ev) {
      pointers.delete(ev.pointerId); if (pointers.size<2) pinchStart=null;
      tile.removeEventListener("pointermove", move);
      tile.removeEventListener("pointerup", up);
      tile.removeEventListener("pointercancel", up);
      tile.classList.remove("dragging");
      if (moved && pipPos) {
        var w = tile.offsetWidth || 104, h = tile.offsetHeight || 139;
        if (pipPos.x < 84) pipPos.x = 44;
        else if (pipPos.x > innerWidth - w - 84) pipPos.x = innerWidth - w - 44;
        var dockTop = innerHeight - h - 170;
        if (pipPos.y > dockTop - 40) pipPos.y = Math.max(72, dockTop);
        if (pipPos.y < 72) pipPos.y = 72;
        clampPip(tile);
      } else if (!moved && peers.size >= 1) {
        selfExpanded = !selfExpanded;
        layout();
      }
    }
    tile.addEventListener("pointermove", move);
    tile.addEventListener("pointerup", up);
    tile.addEventListener("pointercancel", up);
  });
}
addEventListener("resize", function () {
  var small = document.querySelector(".tile.pip, .tile.pip-remote");
  if (small) clampPip(small);
});
function showToast(text) {
  if (!text) return;
  var toast = $("toast");
  toast.querySelector("span").textContent = text;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { toast.classList.remove("show"); }, 4200);
}
function setStatus(text, quiet) {
  $("status").textContent = text;
  if (quiet || !text) return;
  // در لابی #status پنهان است؛ toast همیشه دیده می‌شود تا خطای کد اتاق،
  // دوربین و رمز بی‌صدا نماند.
  showToast(text);
}
function layout() {
  var grid = $("grid"), remotes = peers.size;
  grid.dataset.remotes = remotes;
  document.body.classList.toggle("crowded", remotes >= 6);
  var spot = grid.querySelector(".tile.spot");
  grid.classList.toggle("spotlight", !!spot);
  var inGrid = remotes >= 3 && !spot;
  grid.dataset.cols = inGrid ? "2" : "1";
  var swap = selfExpanded && remotes === 1 && !spot;
  if (localTile) {
    localTile.classList.toggle("pip", remotes >= 1 && !inGrid && !spot && !swap);
    localTile.classList.toggle("expanded", selfExpanded && (inGrid || !!spot));
    if (!localTile.classList.contains("pip")) clearPipPos(localTile);
  }
  peers.forEach(function (entry) {
    entry.tile.classList.toggle("pip-remote", swap);
    if (swap) { applyPipSize(entry.tile); clampPip(entry.tile); } else clearPipPos(entry.tile);
  });
  if (localTile && localTile.classList.contains("pip")) { applyPipSize(localTile); clampPip(localTile); }
  var waitingAlone = remotes === 0 && document.body.classList.contains("incall");
  $("waiting").style.display = waitingAlone ? "flex" : "none";
  document.body.classList.toggle("waiting", waitingAlone);
  if (localTile) syncButtons();
  var tiles = Array.prototype.slice.call(grid.querySelectorAll(".tile:not(.pip):not(.pip-remote)"));
  tiles.sort(function (a, b) {
    return (a.classList.contains("local") ? 1 : 0) - (b.classList.contains("local") ? 1 : 0);
  });
  var cols = inGrid ? 2 : 1;
  tiles.forEach(function (tile, idx) {
    var lastRowStart = tiles.length - (tiles.length % cols || cols);
    tile.classList.toggle("last-row", !spot && idx >= lastRowStart);
    tile.classList.toggle("first-row", idx < cols);
    tile.classList.toggle("span2", inGrid && tiles.length % 2 === 1 && idx === tiles.length - 1);
  });
}
function enqueue(fn) { opQueue = opQueue.then(fn, fn); return opQueue; }
async function api(path, extra) {
  var body = Object.assign({ room: room, id: myId }, extra || {});
  var res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + myToken },
    body: JSON.stringify(body),
  });
  var data = null;
  try { data = await res.json(); } catch (e) {}
  if (!res.ok) throw new Error(path + " -> " + res.status);
  return data;
}
function makeTile(name, isLocal) {
  var tile = document.createElement("div");
  tile.className = "tile" + (isLocal ? " local" : "");
  var empty = document.createElement("div"); empty.className = "empty";
  var initial = document.createElement("span");
  initial.textContent = firstGrapheme(name) || "؟";
  empty.appendChild(initial);
  var video = document.createElement("video");
  video.autoplay = true; video.playsInline = true;
  if (isLocal) video.muted = true;
  var badges = document.createElement("div"); badges.className = "badges";
  var label = document.createElement("div"); label.className = "label";
  var dot = document.createElement("span"); dot.className = "dot" + (isLocal ? " on" : "");
  var text = document.createElement("span"); text.className = "labelText";
  text.textContent = name;
  label.appendChild(dot); label.appendChild(text);
  tile.appendChild(empty); tile.appendChild(video); tile.appendChild(badges); tile.appendChild(label);
  if (isLocal) {
    var flip = document.createElement("button");
    flip.type = "button"; flip.className = "flipFab"; flip.id = "flipBtn";
    flip.setAttribute("aria-label", t("flipCam")); flip.title = t("flipCam");
    flip.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/><circle cx="12" cy="12" r="3"/></svg>';
    flip.onclick = function () { flipCamera(); };
    tile.appendChild(flip);
    tile.classList.toggle("rear", facing !== "user");
  }
  attachPip(tile, isLocal);
  $("grid").appendChild(tile);
  return { tile: tile, video: video, dot: dot, empty: empty, badges: badges,
    labelText: text };
}
function setBadges(entry) {
  if (!entry || !entry.badges) return;
  entry.badges.textContent = "";
  var st = entry.state || {};
  function badge(text, cls) {
    var b = document.createElement("span");
    b.className = "badge" + (cls ? " " + cls : ""); b.textContent = text;
    entry.badges.appendChild(b);
  }
  if (entry.plain || st.plain) badge(t("plainBadge"), "plain");
  else if (st.e2ee) badge("🔐");
  if (entry.handUp) badge(t("handBadge"));
  if (st.audioOnly) badge(t("audioOnlyBadge"));
  if (st.sharing) badge(t("sharingBadge"));
  if (st.chatOnly) badge(t("chatOnlyBadge"));
}
function ensurePeer(peer) {
  if (peer && peer.id && peer.name)
    rosterNames.set(peer.id, cleanName(peer.name, 24) || t("guest"));
  var entry = peers.get(peer.id);
  if (!entry) {
    var cleanPeerName = cleanName(peer.name, 24) || t("guest");
    var ui = makeTile(cleanPeerName, false);
    entry = { id: peer.id, name: cleanPeerName, tile: ui.tile, video: ui.video, dot: ui.dot,
              empty: ui.empty, badges: ui.badges, labelText: ui.labelText,
              stream: new MediaStream(),
              screenStream: new MediaStream(), screenTile: null,
              subscribed: new Set(), state: peer.state || {}, handUp: !!peer.handUp,
              uid: peer.uid || null, pub: peer.pub || null, plain: !!peer.plain,
              chatOnly: !!(peer.chatOnly || (peer.state && peer.state.chatOnly)),
              joinedAt: peer.joinedAt || 0, host: !!peer.host,
              sessionId: peer.sessionId || null, tracks: peer.tracks || [] };
    entry.video.srcObject = entry.stream;
    peers.set(peer.id, entry);
    setBadges(entry);
  } else {
    if (peer.sessionId) entry.sessionId = peer.sessionId;
    if (peer.tracks) entry.tracks = peer.tracks;
    if (peer.state) entry.state = peer.state;
    if (peer.uid !== undefined) entry.uid = peer.uid;
    if (peer.pub !== undefined) entry.pub = peer.pub;
    if (peer.plain !== undefined) entry.plain = !!peer.plain;
    if (peer.joinedAt !== undefined) entry.joinedAt = peer.joinedAt;
    if (peer.host !== undefined) entry.host = !!peer.host;
    if (peer.handUp !== undefined) entry.handUp = !!peer.handUp;
    if (peer.chatOnly !== undefined) entry.chatOnly = !!peer.chatOnly;
    else if (peer.state && peer.state.chatOnly !== undefined)
      entry.chatOnly = !!peer.state.chatOnly;
    setBadges(entry);
  }
  refreshPeerLabels();
  return entry;
}
function displayNameFor(id) {
  // نام تکراری سمت کلاینت متمایز می‌شود: علی · #1 / علی · #2 بر اساس
  // ترتیب ورود و شناسه، تا DM و چت به نفر اشتباه نسبت داده نشود.
  if (typeof peers === "undefined" || !peers) return t("guest");
  var rows = [];
  if (typeof myId !== "undefined" && myId)
    rows.push({ id: myId, name: myName || t("guest"),
      joinedAt: myJoinedAt || 0 });
  peers.forEach(function (entry, peerId) {
    rows.push({ id: peerId, name: entry.name,
      joinedAt: entry.joinedAt || 0 });
  });
  var mine = null;
  rows.forEach(function (r) { if (r.id === id) mine = r; });
  if (!mine) return rosterNames.get(id) || t("guest");
  var same = rows.filter(function (r) { return r.name === mine.name; });
  if (same.length < 2) return mine.name;
  same.sort(function (a, b) {
    return (a.joinedAt - b.joinedAt) ||
      (String(a.id) < String(b.id) ? -1 : 1);
  });
  var idx = same.findIndex(function (r) { return r.id === id; });
  return mine.name + " · #" + (idx + 1);
}
function refreshPeerLabels() {
  if (typeof peers === "undefined" || !peers) return;
  peers.forEach(function (entry, id) {
    var label = displayNameFor(id);
    if (entry.labelText) entry.labelText.textContent = label;
    if (entry.screenTile && entry.screenTile.labelText)
      entry.screenTile.labelText.textContent =
        label + " · " + t("sharingBadge");
  });
  document.querySelectorAll("#chatList .who").forEach(function (who) {
    var otherId = who.dataset && who.dataset.otherId;
    if (otherId && (otherId === myId || peers.has(otherId))) {
      who.dataset.otherName = displayNameFor(otherId);
      if (typeof renderWho === "function") renderWho(who);
    }
  });
}
function updateCount() {
  var n = peers.size + 1;
  setStatus(n > 1 ? t("inCall", { n: n }) : t("waitingShort"), true);
  layout();
  renderPeople();
}
var audioCtx = null, analysers = [];
function watchAudio(stream, tile) {
  try {
    if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    if (audioCtx.state === "suspended") audioCtx.resume().catch(function () {});
    var audioTracks = stream.getAudioTracks();
    if (!audioTracks.length) return;
    var src = audioCtx.createMediaStreamSource(new MediaStream(audioTracks));
    var an = audioCtx.createAnalyser(); an.fftSize = 512;
    src.connect(an);
    analysers.push({ an: an, tile: tile, data: new Uint8Array(an.fftSize) });
  } catch (e) {}
}
setInterval(function () {
  if (!document.body.classList.contains("incall")) return;
  analysers = analysers.filter(function (a) { return a.tile.isConnected; });
  analysers.forEach(function (a) {
    a.an.getByteTimeDomainData(a.data);
    var sum = 0;
    for (var i = 0; i < a.data.length; i += 4) { var v = (a.data[i] - 128) / 128; sum += v * v; }
    var rms = Math.sqrt(sum / (a.data.length / 4));
    a.tile.classList.toggle("speaking", rms > 0.045); a.tile.style.setProperty("--speak", Math.min(1, rms*6).toFixed(2)); if (rms > 0.09 && peers.size >= 3 && !a.tile.classList.contains("local")) { var g = $("grid"); g.querySelectorAll(".tile.spot").forEach(function (t2) { if (t2 !== a.tile) t2.classList.remove("spot"); }); if (!a.tile.classList.contains("spot")) { a.tile.classList.add("spot"); layout(); } }
  });
}, 220);
function playRemoteVideo(video) {
  if (!video) return;
  var p = video.play();
  if (p && p.catch) p.catch(function () {
    // پخش خودکار روی گوشی ممکن است رد شود؛ با اولین لمس کاربر دوباره
    // تلاش می‌کنیم تا صدا/تصویرِ رسیده سیاه و ساکت نماند.
    var retry = function () {
      document.removeEventListener("pointerdown", retry);
      var p2 = video.play();
      if (p2 && p2.catch) p2.catch(function () {});
    };
    document.addEventListener("pointerdown", retry);
  });
}
function waitIceGathering() {
  if (!pc || pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise(function (resolve) {
    var finished = false;
    var done = function () {
      if (finished) return; finished = true;
      if (pc) {
        pc.removeEventListener("icegatheringstatechange", check);
        pc.removeEventListener("icecandidate", onCand);
      }
      resolve();
    };
    var check = function () { if (pc && pc.iceGatheringState === "complete") done(); };
    var onCand = function (e) {
      if (!e.candidate) return;
      // trickle نداریم؛ هر کاندیدایی که در SDP نباشد برای همیشه از دست
      // می‌رود. وقتی TURN داریم، پیشنهاد/پاسخ فقط بعد از رسیدن کاندیدای
      // relay فرستاده می‌شود؛ وگرنه روی شبکه‌ی فیلتر/CGNAT مسیر srflx
      // می‌میرد و هیچ راه جایگزینی در SDP نیست و صدا/تصویر نمی‌رسد.
      if (/ typ relay /.test(e.candidate.candidate)) {
        setTimeout(done, 300);
      } else if (!hasTurnIce && / typ srflx /.test(e.candidate.candidate)) {
        setTimeout(done, 400);
      }
    };
    pc.addEventListener("icegatheringstatechange", check);
    pc.addEventListener("icecandidate", onCand);
    setTimeout(done, hasTurnIce ? 6000 : 4000);
  });
}

/* --- رمزنگاری سرتاسری دوره‌ای (epoch) ---
   هر مرورگر جفت‌کلید موقت ECDH P-256 می‌سازد (خصوصی غیرقابل‌استخراج و هرگز
   از گوشی بیرون نمی‌رود). توزیع‌کننده — میزبان توانمند، وگرنه قدیمی‌ترین عضو
   توانمند (کلید عمومی دارد و plain نیست؛ چت‌تنها هم می‌تواند) — با هر ورود،
   خروج، بن/kick، واگذاری میزبانی و تغییر حالت عادی، کلید دوره‌ی تصادفی تازه
   می‌سازد و برای هر عضو توانمند جدا با ECDH+HKDF رمز می‌کند؛ سرور فقط
   ciphertext می‌بیند. تازه‌وارد کلید دوره‌های قبل را ندارد و تاریخچه‌ی قبل
   از ورودش قفل می‌ماند؛ عضو رفته کلید دوره‌ی بعد را نمی‌گیرد.
   رسانه: کلید جدا برای هر فرستنده و slot (صدا/دوربین/صفحه) با HKDF از کلید
   دوره، شمارنده‌ی nonce یکتا و قالب احرازشده شامل epoch؛ بایت‌های شفاف کدک
   (VP8/Opus) مثل قبل باز و احرازشده‌اند تا SFU مسیریابی کند.
   fail-closed: عضو رمزنگاری‌شده بدون کلید دوره/transform فریم نمی‌فرستد و
   فریم باز از فرستنده‌ی رمزنگاری‌شده دور انداخته می‌شود. حالت عادی فقط با
   انتخاب صریح کاربر است و با بج ⚠️ برای همه مشخص است؛ خطای transform/VP8
   ارسال را می‌بندد و بی‌صدا plain نمی‌کند. عضو عادی کلید دوره نمی‌گیرد،
   چت/رسانه‌اش باز است و رمز‌شده‌ها را نمی‌بیند. چرخش مهلت دارد: کلید تازه
   نرسد ارسال قفل و توزیع‌کننده‌ی جایگزین انتخاب می‌شود؛ فقط دوره‌ی جاری و
   قبلیِ در حال گذار پذیرفته می‌شوند. */
var e2eeSupported = typeof RTCRtpScriptTransform !== "undefined" && typeof Worker !== "undefined";
var subtleOk = !!(window.crypto && crypto.subtle && crypto.subtle.generateKey);
var e2eeOn = true; // پیش‌فرض روشن؛ plain فقط با انتخاب صریح کاربر است
var e2eeWorker = null;
var e2eeFailed = false;
var identityTried = false;
var myIdentity = null;      // { privateKey, pub } موقت همین صفحه
var identityPromise = null;
var myUid = null, myJoinedAt = 0;
var epochKeys = new Map();  // فقط دوره‌ی جاری + قبلیِ در حال گذار
var historyEpochKeys = new Map(); // کلید دوره‌های قبلی همین صفحه، فقط برای خواندن تاریخچه‌ی چت
function archiveEpochKeys() { epochKeys.forEach(function (v, k) { historyEpochKeys.set(k, v); }); while (historyEpochKeys.size > 24) historyEpochKeys.delete(historyEpochKeys.keys().next().value); }
var currentEpochId = null;
var prevEpochId = null, prevEpochUntil = 0, epochPruneTimer = null;
var epochSeqOut = 0;        // شماره‌ی ترتیبی توزیع من (ضد بازپخش)
var epochGuard = KhrasEpoch.createReplayGuard();
var seenMsgIds = KhrasEpoch.createSeenIds(2000);
var rosterNames = new Map(); // id -> نام از فهرست اعضا (نه از خود پیام)
var lastRotateSig = null, seenMembershipSig = null;
var rotateTimer = null, rotateCheckTimer = null;
var lastForceRotateAt = 0, lastEpochRequestAt = 0;
var membershipChangedAt = 0, epochReceivedAt = 0;
var rotationPending = false, rotationDeadline = 0, fallbackDoneLevel = 0;
var rotationPendingSince = 0, rotationLockAt = 0;
var lastPeerIds = new Set(), lastCapablePeerIds = new Set();
var epochQueue = Promise.resolve(), epochGeneration = 0;
var seenEpochHashes = new Map(); // epochId -> هش کلید دیده‌شده
var currentEpochLevel = 0, currentEpochSig = null, currentEpochRh = null;
var currentEpochFrom = null;
var pendingDistribution = null; // توزیع من تا ack همه‌ی اعضا
var senderMeta = new Map(), receiverMeta = new Map(); // transform هر فرستنده/گیرنده
var verifiedSig = null, currentVerifySig = null, verifyToken = 0;
var ROTATE_GRACE_MS = 6000;      // مهلت رسیدن کلید تازه بعد از تغییر عضویت
var EPOCH_TRANSITION_MS = 10000; // عمر دوره‌ی قبلی برای فریم/پیام در راه
function effectivePlain() {
  // فقط انتخاب صریح کاربر plain است. خطای transform/VP8/هویت کاربر
  // رمزنگاری‌روشن را بی‌صدا plain نمی‌کند؛ ارسال بسته می‌شود (e2eeBroken).
  return !e2eeOn;
}
function e2eeBroken() {
  return e2eeOn && (!subtleOk || e2eeFailed ||
    (!chatOnly && !e2eeSupported) || (identityTried && !myIdentity));
}
function rotationOverdue() {
  return rotationPending && Date.now() > rotationDeadline;
}
function rotationLocked() {
  // حذف عضو قفل را فوری می‌کند؛ ورود تازه تا پایان مهلت فرصت چرخش دارد.
  return rotationPending && rotationLockAt > 0 && Date.now() >= rotationLockAt;
}
function sendLocked() {
  // قفل ارسال: خطای رمزنگاری یا نرسیدن کلید تازه تا پایان مهلت/حذف عضو.
  return e2eeBroken() || rotationLocked();
}
function e2eeActive() {
  return !effectivePlain() && !e2eeBroken() &&
    currentEpochId !== null && epochKeys.has(currentEpochId) &&
    !rotationLocked();
}
function isVerified() {
  return !!(verifiedSig && currentVerifySig && verifiedSig === currentVerifySig);
}
function syncWorkerLocks() {
  if (!e2eeWorker) return;
  e2eeWorker.postMessage({ type: "plain-self", value: effectivePlain() });
  e2eeWorker.postMessage({ type: "send-lock",
    value: !effectivePlain() && sendLocked() });
}
function syncE2ee() {
  var btn = $("e2eeBtn"); if (!btn) return;
  var plain = effectivePlain();
  var lobbyReady = !joinedRoom && !plain && !e2eeBroken();
  btn.classList.toggle("active", e2eeActive() || lobbyReady);
  btn.setAttribute("aria-pressed", !plain ? "true" : "false");
  $("e2eeState").textContent = (e2eeActive() || lobbyReady) ? t("on") : t("off");
  // «تأیید شد» فقط بعد از تأیید صریح کاربر؛ پیش از آن برچسب خنثی است.
  $("e2eeStatus").textContent = plain ? t("plainSelfNote")
    : e2eeBroken() ? t((!subtleOk || (!chatOnly && !e2eeSupported))
        ? "e2eeUnsupported" : "e2eeFailed") + " " + t("e2eeBrokenHint")
    : rotationLocked() ? t("e2eeRotateLocked")
    : rotationPending && joinedRoom ? t("e2eeRotating")
    : e2eeActive() ? (isVerified() ? t("e2eeOn") : t("e2eeActive"))
    : lobbyReady ? t("e2eeReady") : t("e2eeNoKey");
  var callState = $("e2eeCallState");
  if (callState) {
    callState.textContent = (e2eeActive() || lobbyReady) ? t("on") : t("off");
    $("e2eeCallBtn").classList.toggle("active", e2eeActive() || lobbyReady);
    $("e2eeCallBtn").setAttribute("aria-pressed", !plain ? "true" : "false");
  }
  syncWorkerLocks();
}
function ensureIdentity() {
  if (myIdentity) return Promise.resolve(myIdentity);
  if (!subtleOk) { identityTried = true; syncE2ee(); return Promise.resolve(null); }
  if (!identityPromise) {
    identityPromise = KhrasEpoch.generateIdentity()
      .then(function (id) { myIdentity = id; identityTried = true; syncE2ee(); return id; })
      .catch(function () {
        identityTried = true; e2eeFailed = true; syncE2ee(); return null;
      });
  }
  return identityPromise;
}
function membersList() {
  var list = [{
    id: myId, uid: myUid, host: isHost, joinedAt: myJoinedAt,
    pub: myIdentity ? myIdentity.pub : null, plain: effectivePlain(),
    chatOnly: !!chatOnly,
  }];
  peers.forEach(function (entry, id) {
    list.push({
      id: id, uid: entry.uid || null, host: id === hostId,
      joinedAt: entry.joinedAt || 0, pub: entry.pub || null,
      plain: !!entry.plain,
      chatOnly: !!(entry.chatOnly || (entry.state && entry.state.chatOnly)),
    });
  });
  return list;
}
function enqueueEpochTask(fn) {
  // بسته‌ها و چرخش‌ها سریال پردازش می‌شوند تا await رمزگشایی ترتیب
  // دوره‌ها را برعکس نکند.
  epochQueue = epochQueue.then(fn, fn).catch(function () {});
  return epochQueue;
}
function rememberEpoch(epochId, hash) {
  if (!hash) return;
  seenEpochHashes.set(epochId >>> 0, hash);
  while (seenEpochHashes.size > 128) {
    var oldest = seenEpochHashes.keys().next().value;
    if (oldest === currentEpochId) break;
    seenEpochHashes.delete(oldest);
  }
}
function cancelDistribution() {
  if (pendingDistribution && pendingDistribution.timer)
    clearTimeout(pendingDistribution.timer);
  pendingDistribution = null;
}
function sendEpochAck(to, epochId, rh, level) {
  if (ws && ws.readyState === 1 && to && to !== myId) {
    ws.send(JSON.stringify({ type: "e2ee-ack", to: to,
      epoch: epochId >>> 0, rh: rh || null, level: level || 0 }));
  }
}
async function sendDistributionBundles(dist, onlyIds) {
  var ctx = room + "|" + dist.rh;
  var ids = onlyIds || Array.from(dist.unacked);
  for (var i = 0; i < ids.length; i++) {
    if (pendingDistribution !== dist) return;
    var id = ids[i], pub = dist.targets.get(id);
    if (!pub || !dist.unacked.has(id)) continue;
    try {
      var wrapped = await KhrasEpoch.wrapEpoch(
        myIdentity.privateKey, pub, dist.epoch, dist.seq, myId, id,
        dist.key, ctx);
      if (pendingDistribution !== dist) return;
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({
        type: "e2ee-epoch", to: id, epoch: dist.epoch, seq: dist.seq,
        rh: dist.rh, level: dist.level, iv: wrapped.iv, ct: wrapped.ct }));
    } catch (e) { /* تلاش بعدی ack همان عضو را دوباره می‌فرستد */ }
  }
}
function scheduleDistributionRetry(dist) {
  if (pendingDistribution !== dist || !dist.unacked.size) return;
  if (dist.timer) clearTimeout(dist.timer);
  dist.timer = setTimeout(function () {
    if (pendingDistribution !== dist) return;
    if (!joinedRoom || effectivePlain() ||
        KhrasEpoch.membershipSig(membersList()) !== dist.sig) {
      cancelDistribution(); scheduleRotation(); return;
    }
    // فقط بی‌ackها دوباره می‌گیرند؛ همان epoch/seq تا ack گم‌شده هم
    // با بسته‌ی تکراریِ هم‌کلید دوباره ack شود.
    sendDistributionBundles(dist);
    dist.delay = Math.min(15000, Math.floor(dist.delay * 1.6) + 500);
    scheduleDistributionRetry(dist);
  }, dist.delay);
}
function startDistribution(dist) {
  cancelDistribution();
  if (!dist.unacked.size) return Promise.resolve();
  pendingDistribution = dist;
  var sent = sendDistributionBundles(dist);
  scheduleDistributionRetry(dist);
  return sent;
}
function handleEpochAck(msg) {
  var dist = pendingDistribution;
  if (!dist || !msg || msg.rh !== dist.rh) return;
  if ((msg.epoch >>> 0) === dist.epoch) {
    dist.unacked.delete(msg.from);
    if (!dist.unacked.size) cancelDistribution();
    return;
  }
  // ack دوره‌ی دیگری برای همان roster یعنی توزیع من supersede شده؛
  // دیگر بسته‌ی کهنه را تکرار نمی‌کنم و اگر کلید تازه را ندارم می‌خواهم.
  cancelDistribution();
  if (currentEpochId !== (msg.epoch >>> 0)) requestEpochSoon();
}
function nextEpochSeq() {
  if (epochSeqOut >= KhrasEpoch.MAX_EPOCH_SEQ) {
    e2eeFailed = true; syncE2ee(); sendState();
    return null;
  }
  return ++epochSeqOut;
}
async function resendCurrentEpoch(targetIds) {
  // درخواست بازیابی با کلید جاری همان roster پاسخ داده می‌شود، نه چرخش
  // تازه‌ای که سطح پایین‌ترش گروه را دوباره دوپاره کند.
  if (!joinedRoom || !myId || effectivePlain() || !myIdentity) return;
  var members = membersList();
  var sig = KhrasEpoch.membershipSig(members);
  if (currentEpochId === null || currentEpochSig !== sig ||
      !epochKeys.has(currentEpochId)) return;
  var targets = new Map(), unacked = new Set();
  members.forEach(function (m) {
    if (m.id === myId || !KhrasEpoch.capable(m)) return;
    if (targetIds && targetIds.indexOf(m.id) === -1) return;
    targets.set(m.id, m.pub); unacked.add(m.id);
  });
  if (!unacked.size) return;
  if (pendingDistribution && pendingDistribution.epoch === currentEpochId &&
      pendingDistribution.sig === sig) {
    unacked.forEach(function (id) {
      pendingDistribution.unacked.add(id);
      pendingDistribution.targets.set(id, targets.get(id));
    });
    await sendDistributionBundles(pendingDistribution, Array.from(unacked));
    scheduleDistributionRetry(pendingDistribution);
    return;
  }
  var seq = nextEpochSeq();
  if (seq === null) return;
  await startDistribution({
    epoch: currentEpochId, key: epochKeys.get(currentEpochId), seq: seq,
    rh: currentEpochRh, sig: sig, level: currentEpochLevel,
    targets: targets, unacked: unacked, timer: null, delay: 2000,
  });
}
function syncPlainSenders() {
  if (!e2eeWorker) return;
  peers.forEach(function (entry, id) {
    e2eeWorker.postMessage({ type: "plain-sender", id: id, plain: !!entry.plain });
  });
}
async function updateVerifyCode() {
  var els = [$("verifyCode"), $("chatVerifyCode")];
  var token = ++verifyToken;
  if (!joinedRoom || !myId) {
    currentVerifySig = null;
    els.forEach(function (el) { if (el) el.textContent = ""; });
    return;
  }
  var epochKey = currentEpochId !== null ? epochKeys.get(currentEpochId) : null;
  if (effectivePlain() || !myIdentity) {
    // پیش از رسیدن کلید دوره‌ی همین roster کد و راهنمای مقایسه نمی‌آید؛
    // کدِ بی‌کلید یا کلید roster قبلی قابل مقایسه نیست.
    currentVerifySig = null;
    var waiting = effectivePlain() ? t("plainSelfNote")
      : rotationPending ? t("e2eeRotating") : t("e2eeNoKey");
    els.forEach(function (el) { if (el) el.textContent = waiting; });
    syncE2ee();
    return;
  }
  try {
    var members = membersList();
    var code = await KhrasEpoch.verifyCode(members, room, epochKey);
    var sig = room + "|" + (await KhrasEpoch.rosterHash(members));
    if (token !== verifyToken) return; // نتیجه‌ی کهنه‌ی roster/دوره‌ی قبل
    currentVerifySig = sig;
    var verified = isVerified();
    els.forEach(function (el) {
      if (!el) return;
      el.textContent = "";
      el.appendChild(document.createTextNode(t("verifyCode") + ": "));
      var b = document.createElement("b"); b.textContent = code;
      el.appendChild(b);
      el.appendChild(document.createTextNode(" · " +
        (verified ? t("verifyConfirmed") : t("verifyHint"))));
      if (!verified) {
        var btn = document.createElement("button");
        btn.type = "button"; btn.className = "verifyConfirmBtn";
        btn.textContent = t("verifyConfirmBtn");
        btn.onclick = function () {
          // تأیید صریح همین roster+دوره؛ با تغییر هرکدام دوباره لازم است.
          verifiedSig = currentVerifySig;
          syncE2ee(); updateVerifyCode();
        };
        el.appendChild(document.createTextNode(" "));
        el.appendChild(btn);
      }
    });
    syncE2ee();
  } catch (e) {}
}
function pruneEpochs() {
  // فقط جاری + قبلیِ در حال گذار؛ بقیه از حافظه و کش worker پاک می‌شوند.
  var keep = new Set();
  if (currentEpochId !== null) keep.add(currentEpochId);
  if (prevEpochId !== null && Date.now() < prevEpochUntil) keep.add(prevEpochId);
  epochKeys.forEach(function (v, k) { if (!keep.has(k)) { historyEpochKeys.set(k, v); epochKeys.delete(k); } }); while (historyEpochKeys.size > 24) historyEpochKeys.delete(historyEpochKeys.keys().next().value);
  if (prevEpochId !== null && !keep.has(prevEpochId)) prevEpochId = null;
  if (e2eeWorker) e2eeWorker.postMessage(
    { type: "epochs-keep", keep: Array.from(keep) });
}
function setEpoch(epochId, keyBytes, meta) {
  // کلید دوره دقیقاً ۳۲ بایت؛ کلید کوتاه/خالی دوره‌ی جاری را عوض نمی‌کند.
  if (!KhrasEpoch.validEpochKey(keyBytes)) return false;
  keyBytes = new Uint8Array(keyBytes); // جهش آرایه‌ی صدا‌زننده کلید را عوض نمی‌کند
  var next = epochId >>> 0;
  if (currentEpochId !== null && currentEpochId !== next &&
      epochKeys.has(currentEpochId)) {
    prevEpochId = currentEpochId;
    prevEpochUntil = Date.now() + EPOCH_TRANSITION_MS;
  }
  epochKeys.set(next, keyBytes);
  currentEpochId = next;
  if (meta) {
    currentEpochLevel = meta.level || 0;
    currentEpochSig = meta.sig || null;
    currentEpochRh = meta.rh || null;
    currentEpochFrom = meta.from || null;
    rememberEpoch(next, meta.hash);
  }
  epochReceivedAt = Date.now();
  rotationPending = false; rotationDeadline = 0; rotationLockAt = 0;
  rotationPendingSince = 0; fallbackDoneLevel = 0;
  pruneEpochs();
  if (epochPruneTimer) clearTimeout(epochPruneTimer);
  if (prevEpochId !== null) {
    epochPruneTimer = setTimeout(function () {
      prevEpochId = null; pruneEpochs(); updateVerifyCode();
    }, EPOCH_TRANSITION_MS + 50);
  }
  if (e2eeWorker) e2eeWorker.postMessage({
    type: "epoch", epoch: currentEpochId, key: KhrasEpoch.b64u(keyBytes) });
  syncE2ee(); sendState(); retryLockedChat(); updateVerifyCode();
  return true;
}
function dropEpochs() {
  epochGeneration += 1;
  cancelDistribution();
  archiveEpochKeys();
  epochKeys.clear();
  currentEpochId = null; prevEpochId = null; prevEpochUntil = 0;
  currentEpochLevel = 0; currentEpochSig = null; currentEpochRh = null;
  currentEpochFrom = null;
  lastRotateSig = null; seenMembershipSig = null;
  rotationPending = false; rotationDeadline = 0; rotationLockAt = 0;
  rotationPendingSince = 0; fallbackDoneLevel = 0;
  verifiedSig = null; currentVerifySig = null;
  if (epochPruneTimer) { clearTimeout(epochPruneTimer); epochPruneTimer = null; }
  if (rotateCheckTimer) { clearInterval(rotateCheckTimer); rotateCheckTimer = null; }
  if (e2eeWorker) e2eeWorker.postMessage({ type: "clear-epochs" });
  syncE2ee();
}
function rotateEpoch(force, skip) {
  return enqueueEpochTask(function () { return rotateEpochInner(force, skip); });
}
async function rotateEpochInner(force, skip) {
  if (!joinedRoom || !myId || effectivePlain() || !myIdentity || e2eeBroken()) return;
  var members = membersList();
  var now = Date.now();
  var level = skip !== undefined ? Math.max(0, Math.floor(skip))
    : rotationOverdue()
      ? 1 + Math.floor((now - rotationDeadline) / ROTATE_GRACE_MS) : 0;
  if (KhrasEpoch.pickDistributor(members, level) !== myId) return;
  if (level && !rotationOverdue() && currentEpochId !== null &&
      currentEpochSig === KhrasEpoch.membershipSig(members)) return;
  var sig = KhrasEpoch.membershipSig(members);
  if (!force && sig === lastRotateSig && currentEpochId !== null &&
      !rotationPending) return;
  if (currentEpochId !== null && currentEpochSig === sig &&
      level < currentEpochLevel) {
    // دوره‌ی سطح بالاتر همین roster را دارم؛ چرخش سطح پایین‌تر گروه را
    // دوپاره می‌کند، پس همان کلید جاری را دوباره توزیع می‌کنم.
    await resendCurrentEpoch(null);
    return;
  }
  var gen = epochGeneration;
  var rh = await KhrasEpoch.rosterHash(members);
  // عضویت وسط کار عوض شده باشد، بسته‌ی roster کهنه فرستاده نمی‌شود.
  if (gen !== epochGeneration ||
      KhrasEpoch.membershipSig(membersList()) !== sig) {
    scheduleRotation(); return;
  }
  var seq = nextEpochSeq();
  if (seq === null) return;
  lastRotateSig = sig;
  var epochId = 0, epochKey = null, hash = null;
  for (var tries = 0; tries < 8; tries++) {
    epochId = crypto.getRandomValues(new Uint32Array(1))[0] >>> 0;
    if (!seenEpochHashes.has(epochId)) break;
  }
  epochKey = crypto.getRandomValues(new Uint8Array(32));
  hash = await KhrasEpoch.epochKeyHash(epochKey);
  if (gen !== epochGeneration ||
      KhrasEpoch.membershipSig(membersList()) !== sig) {
    scheduleRotation(); return;
  }
  setEpoch(epochId, epochKey,
    { level: level, sig: sig, rh: rh, from: myId, hash: hash });
  var targets = new Map(), unacked = new Set();
  members.forEach(function (m) {
    if (m.id === myId || !KhrasEpoch.capable(m)) return;
    targets.set(m.id, m.pub); unacked.add(m.id);
  });
  await startDistribution({
    epoch: epochId, key: epochKey, seq: seq, rh: rh, sig: sig,
    level: level, targets: targets, unacked: unacked,
    timer: null, delay: 2000,
  });
}
function scheduleRotation() {
  syncPlainSenders();
  if (!joinedRoom || !myId) { updateVerifyCode(); return; }
  var members = membersList();
  var sig = KhrasEpoch.membershipSig(members);
  var peerIds = new Set(), capablePeerIds = new Set();
  members.forEach(function (m) {
    if (m.id === myId) return;
    peerIds.add(m.id);
    if (KhrasEpoch.capable(m)) capablePeerIds.add(m.id);
  });
  var removed = false;
  lastPeerIds.forEach(function (id) { if (!peerIds.has(id)) removed = true; });
  lastCapablePeerIds.forEach(function (id) {
    if (!capablePeerIds.has(id)) removed = true;
  });
  lastPeerIds = peerIds;
  lastCapablePeerIds = capablePeerIds;
  if (sig === seenMembershipSig && !rotationPending) {
    updateVerifyCode(); return; // peer-state تکراری مهلت را عقب نمی‌اندازد
  }
  if (sig !== seenMembershipSig) {
    seenMembershipSig = sig;
    membershipChangedAt = Date.now();
    epochGeneration += 1;
    cancelDistribution(); // توزیع roster قبلی دیگر معتبر نیست
    lastEpochRequestAt = 0;
    if (!effectivePlain()) {
      var now = Date.now();
      if (!rotationPending) {
        rotationPending = true;
        rotationPendingSince = now;
        rotationDeadline = now + ROTATE_GRACE_MS;
        rotationLockAt = rotationDeadline;
        fallbackDoneLevel = 0;
      } else {
        // churn مهلت را ریست نمی‌کند: سقف کلی از اولین تغییر حساب می‌شود.
        var cap = rotationPendingSince + ROTATE_GRACE_MS;
        rotationDeadline = Math.min(rotationDeadline || cap, cap);
        rotationLockAt = Math.min(rotationLockAt || rotationDeadline,
          rotationDeadline);
      }
      // حذف عضو (یا plainشدن عضو توانمند) چت و رسانه را فوری قفل می‌کند
      // تا با کلید دوره‌ی قبلی برای عضو رفته چیزی فرستاده نشود.
      if (removed) rotationLockAt = Math.min(rotationLockAt || now, now);
    } else {
      rotationPending = false; rotationDeadline = 0; rotationLockAt = 0;
      rotationPendingSince = 0;
    }
  }
  updateVerifyCode();
  syncE2ee();
  if (rotateTimer) clearTimeout(rotateTimer);
  rotateTimer = setTimeout(function () { rotateEpoch(false); }, 250);
  if (!rotateCheckTimer)
    rotateCheckTimer = setInterval(checkRotation, 1000);
}
function checkRotation() {
  if (!joinedRoom || effectivePlain() || !rotationPending) return;
  var now = Date.now();
  // کمی پیش از مهلت درخواست پخش می‌شود تا پنجره‌ی جایگزین سرور باز شود.
  if (now > rotationDeadline - 3000) requestEpochSoon();
  if (now <= rotationDeadline) {
    if (rotationLocked()) { syncE2ee(); sendState(); }
    return;
  }
  // مهلت گذشت و کلید تازه نیامد: ارسال قفل و جایگزین بعدی توزیع می‌کند.
  // سطح‌ها چرخه‌ای‌اند؛ توزیع هر سطح تا ack همه تکرار می‌شود.
  syncE2ee(); sendState();
  var level = 1 + Math.floor((now - rotationDeadline) / ROTATE_GRACE_MS);
  var members = membersList();
  if (level > fallbackDoneLevel &&
      KhrasEpoch.pickDistributor(members, level) === myId) {
    fallbackDoneLevel = level;
    rotateEpoch(true, level);
  }
}
function handleEpochBundle(msg) {
  return enqueueEpochTask(function () { return handleEpochBundleInner(msg); });
}
async function handleEpochBundleInner(msg) {
  if (effectivePlain() || !myIdentity || !myId || !joinedRoom) return;
  var gen = epochGeneration, myIdAtStart = myId;
  var members = membersList();
  var sender = null;
  members.forEach(function (m) { if (m.id === msg.from) sender = m; });
  if (!sender || !KhrasEpoch.capable(sender)) return;
  var order = KhrasEpoch.distributorOrder(members);
  if (order.indexOf(msg.from) < 0) return;
  // بسته‌ی جایگزین هم-roster حتی وقتی pending نیستم پذیرفته می‌شود؛
  // وگرنه عضوی که بسته‌ی اصلی را گرفته از گروهِ جایگزین جدا می‌ماند.
  // گیت زمانی جایگزین روی سرور است و roster/seq/epochId اینجا چک می‌شود.
  var level = Number.isInteger(msg.level) && msg.level >= 0 ? msg.level : 0;
  var sig = KhrasEpoch.membershipSig(members);
  var rh = await KhrasEpoch.rosterHash(members);
  if (gen !== epochGeneration || myId !== myIdAtStart || !joinedRoom) return;
  if (msg.rh && msg.rh !== rh) { requestEpochSoon(); return; }
  var epochId = msg.epoch >>> 0;
  if (currentEpochId !== null && currentEpochSig === sig &&
      level < currentEpochLevel) {
    // بسته‌ی سطح پایین‌تر supersede شده؛ ack دوره‌ی جاری توزیع‌کننده‌ی
    // کهنه را متوقف می‌کند.
    sendEpochAck(msg.from, currentEpochId, rh, currentEpochLevel);
    return;
  }
  var duplicateCurrent = epochId === currentEpochId;
  if (!epochGuard.check(msg.from, msg.seq) && !duplicateCurrent) return;
  var keyBytes = await KhrasEpoch.unwrapEpoch(
    myIdentity.privateKey, sender.pub, msg.epoch, msg.seq, msg.from, myId,
    msg.iv, msg.ct, room + "|" + rh);
  if (gen !== epochGeneration || myId !== myIdAtStart || !joinedRoom) return;
  if (!keyBytes) { requestEpochSoon(); return; } // seq بسته‌ی خراب نمی‌سوزد
  var hash = await KhrasEpoch.epochKeyHash(keyBytes);
  if (gen !== epochGeneration || myId !== myIdAtStart || !joinedRoom) return;
  var seenHash = seenEpochHashes.get(epochId);
  if (seenHash && seenHash !== hash) return; // epochId دیده‌شده با کلید دیگر
  if (seenHash && !duplicateCurrent) {
    // epochId قبلی دوباره برای roster تازه قابل استفاده نیست؛ عضو رفته
    // کلیدش را دارد.
    if (currentEpochId !== null && currentEpochSig === sig)
      sendEpochAck(msg.from, currentEpochId, rh, currentEpochLevel);
    return;
  }
  if (duplicateCurrent) {
    var currentHash = seenHash ||
      await KhrasEpoch.epochKeyHash(epochKeys.get(epochId));
    if (hash !== currentHash) return;
    if (epochGuard.check(msg.from, msg.seq)) epochGuard.commit(msg.from, msg.seq);
    rememberEpoch(epochId, hash);
    sendEpochAck(msg.from, epochId, rh, currentEpochLevel);
    return;
  }
  if (!epochGuard.check(msg.from, msg.seq)) return;
  epochGuard.commit(msg.from, msg.seq);
  if (pendingDistribution && pendingDistribution.epoch !== epochId)
    cancelDistribution();
  lastRotateSig = sig;
  seenMembershipSig = sig;
  setEpoch(epochId, keyBytes,
    { level: level, sig: sig, rh: rh, from: msg.from, hash: hash });
  sendEpochAck(msg.from, epochId, rh, level);
  // عضویت وسط رمزگشایی عوض شده: این کلید برای roster قبلی است و چرخش
  // تازه هنوز لازم است؛ مهلت از سقف کلی pending حساب می‌شود.
  if (KhrasEpoch.membershipSig(membersList()) !== sig) {
    seenMembershipSig = null;
    scheduleRotation();
  }
}
function requestEpochSoon() {
  var now = Date.now();
  if (now - lastEpochRequestAt < 4000) return;
  lastEpochRequestAt = now;
  if (ws && ws.readyState === 1 && !effectivePlain())
    ws.send(JSON.stringify({ type: "e2ee-request" }));
}
function epochWatch() {
  if (!joinedRoom || effectivePlain()) return;
  checkRotation();
  var members = membersList();
  if (KhrasEpoch.pickDistributor(members) === myId) {
    if (currentEpochId === null || rotationPending) rotateEpoch(true);
    return;
  }
  if (currentEpochId === null && !rotationPending) requestEpochSoon();
}
async function e2eeInit() {
  syncE2ee();
  ensureIdentity();
  if (!e2eeSupported || e2eeWorker) return;
  try {
    var glue = [
      "var epochs=new Map(), plainSenders=new Set(), plainSelf=false, sendLock=false;",
      "var currentEpoch=null, prevEpoch=null, counters=new Map(), keyCache=new Map();",
      "var frameGuard=KhrasEpoch.createCounterGuard();",
      "function clearBytes(frame){ var mime=(frame.getMetadata&&frame.getMetadata().mimeType)||'';",
      "  if(mime.indexOf('audio')===0) return 1;",
      "  return frame.type==='key'?10:3; }",
      "async function getFrameKey(epoch,senderId,slot){",
      "  var ck=epoch+'|'+senderId+'|'+slot;",
      "  if(!keyCache.has(ck)){ var raw=epochs.get(epoch); if(!raw) return null;",
      "    var pending=KhrasEpoch.frameKey(raw,senderId,slot);",
      "    pending.catch(function(){ if(keyCache.get(ck)===pending) keyCache.delete(ck); });",
      "    keyCache.set(ck,pending); }",
      "  return keyCache.get(ck); }",
      "async function enc(frame,controller,opt){",
      "  if(plainSelf){ controller.enqueue(frame); return; }",
      "  if(sendLock) return; // مهلت چرخش گذشته/خطا: فریم باز یا دوره‌ی کهنه نمی‌رود",
      "  if(currentEpoch===null||!epochs.has(currentEpoch)) return;",
      "  try{ var data=new Uint8Array(frame.data);",
      "    var ck=currentEpoch+'|'+opt.senderId+'|'+opt.slot;",
      "    var counter=((counters.get(ck)||0)+1)>>>0; counters.set(ck,counter);",
      "    var key=await getFrameKey(currentEpoch,opt.senderId,opt.slot);",
      "    if(!key) return;",
      "    var out=await KhrasEpoch.frameEncrypt(key,currentEpoch,counter,data,clearBytes(frame));",
      "    frame.data=out.buffer; controller.enqueue(frame);",
      "  }catch(e){} }",
      "async function dec(frame,controller,opt){",
      "  var data=new Uint8Array(frame.data);",
      "  var parsed=KhrasEpoch.parseFrame(data);",
      "  if(!parsed){ if(plainSenders.has(opt.senderId)) controller.enqueue(frame); return; }",
      "  if(parsed.epoch!==currentEpoch&&parsed.epoch!==prevEpoch) return;",
      "  if(!epochs.has(parsed.epoch)) return;",
      "  var gk=parsed.epoch+'|'+opt.senderId+'|'+opt.slot;",
      "  if(!frameGuard.reserve(gk,parsed.counter)) return; // بازپخش/شمارنده‌ی کهنه/هم‌زمان",
      "  try{ var key=await getFrameKey(parsed.epoch,opt.senderId,opt.slot);",
      "    if(!key){ frameGuard.release(gk,parsed.counter); return; }",
      "    var res=await KhrasEpoch.frameDecrypt(key,data);",
      "    if(!res){ frameGuard.release(gk,parsed.counter); return; }",
      "    frameGuard.commit(gk,parsed.counter);",
      "    frame.data=res.data.buffer; controller.enqueue(frame);",
      "  }catch(e){ frameGuard.release(gk,parsed.counter); } }",
      "self.onmessage=function(e){ var m=e.data||{};",
      "  if(m.type==='epoch'){ var ek=null; try{ ek=KhrasEpoch.unb64u(m.key); }catch(e){}",
      "    if(!KhrasEpoch.validEpochKey(ek)) return;",
      "    var eid=m.epoch>>>0, oldKey=epochs.get(eid);",
      "    var sameKey=!!oldKey&&oldKey.length===ek.length&&oldKey.every(function(b,i){return b===ek[i];});",
      "    if(oldKey&&!sameKey){ frameGuard.forgetEpoch(eid);",
      "      keyCache.forEach(function(cv,ck){ if(ck.indexOf(eid+'|')===0) keyCache.delete(ck); }); }",
      "    if(currentEpoch!==null&&currentEpoch!==eid) prevEpoch=currentEpoch;",
      "    epochs.set(eid,ek); currentEpoch=eid; }",
      "  else if(m.type==='epochs-keep'){ var keep=new Set(m.keep||[]);",
      "    epochs.forEach(function(v,k){ if(!keep.has(k)){ epochs.delete(k);",
      "      frameGuard.forgetEpoch(k);",
      "      keyCache.forEach(function(cv,ck){ if(ck.indexOf(k+'|')===0) keyCache.delete(ck); });",
      "      counters.forEach(function(cv,ck){ if(ck.indexOf(k+'|')===0) counters.delete(ck); }); } });",
      "    if(prevEpoch!==null&&!keep.has(prevEpoch)) prevEpoch=null;",
      "    if(currentEpoch!==null&&!keep.has(currentEpoch)) currentEpoch=null; }",
      "  else if(m.type==='clear-epochs'){ epochs.clear(); keyCache.clear();",
      "    counters.clear(); frameGuard.reset(); currentEpoch=null; prevEpoch=null; }",
      "  else if(m.type==='plain-self'){ plainSelf=!!m.value; }",
      "  else if(m.type==='send-lock'){ sendLock=!!m.value; }",
      "  else if(m.type==='plain-sender'){ if(m.plain) plainSenders.add(m.id);",
      "    else plainSenders.delete(m.id); } };",
      "self.onrtctransform=function(e){ var opt=e.transformer.options;",
      "  var stream=new TransformStream({transform:function(frame,controller){",
      "    return opt.op==='encrypt'?enc(frame,controller,opt):dec(frame,controller,opt); }});",
      "  e.transformer.readable.pipeThrough(stream).pipeTo(e.transformer.writable); };",
    ].join(String.fromCharCode(10));
    var code = "var KhrasEpoch=(" + khrasEpochFactory.toString() + ")();" + String.fromCharCode(10) + glue;
    e2eeWorker = new Worker(URL.createObjectURL(
      new Blob([code], { type: "text/javascript" })));
    var workerRef = e2eeWorker;
    e2eeWorker.onerror = function () { handleE2eeWorkerError(workerRef); };
    e2eeWorker.onmessageerror = function () {
      handleE2eeWorkerError(workerRef);
    };
    if (e2eeOn) e2eeFailed = false;
    syncE2ee(); syncPlainSenders();
    if (currentEpochId !== null && epochKeys.has(currentEpochId))
      e2eeWorker.postMessage({ type: "epoch", epoch: currentEpochId,
        key: KhrasEpoch.b64u(epochKeys.get(currentEpochId)) });
    pruneEpochs();
  } catch (e) { e2eeFailed = true; syncE2ee(); }
}
function senderTransformReady(sender) {
  var meta = senderMeta.get(sender);
  return !!(meta && meta.attached && meta.worker === e2eeWorker && e2eeWorker);
}
function canReplaceSenderTrack(slot) {
  return effectivePlain() ||
    (senders[slot] && senderTransformReady(senders[slot]) && !sendLocked());
}
function lockSenderTrack(meta) {
  if (!meta || !meta.sender) return;
  if (meta.sender.track) meta.track = meta.sender.track;
  meta.needsRepublish = true;
  try {
    var replaced = meta.sender.replaceTrack(null);
    if (replaced && replaced.catch) replaced.catch(function () {});
  } catch (e) {}
}
function lockUnattachedSenders() {
  // هم‌زمان و پیش از هر await: فرستنده‌ی بدون transformِ worker جاری
  // نباید حتی یک فریم باز بفرستد.
  senderMeta.forEach(function (meta) {
    if (meta.sender.track && !senderTransformReady(meta.sender))
      lockSenderTrack(meta);
  });
}
function handleE2eeWorkerError(workerRef) {
  if (e2eeWorker !== workerRef) return;
  e2eeWorker = null;
  if (!effectivePlain()) e2eeFailed = true;
  senderMeta.forEach(function (meta) {
    if (meta.worker === workerRef) {
      meta.attached = false; meta.worker = null;
      if (!effectivePlain()) lockSenderTrack(meta);
    }
  });
  receiverMeta.forEach(function (meta) {
    if (meta.worker === workerRef) {
      meta.attached = false; meta.worker = null;
      if (!effectivePlain() && meta.track) meta.track.enabled = false;
    }
  });
  syncE2ee(); sendState();
  if (!effectivePlain()) setStatus(t("e2eeFailed"));
}
function e2eeAttachSender(sender, slot, trackObj) {
  var meta = senderMeta.get(sender) || { sender: sender };
  meta.slot = slot;
  if (trackObj) meta.track = trackObj;
  else if (sender.track) meta.track = sender.track;
  senderMeta.set(sender, meta);
  if (!e2eeSupported || !e2eeWorker) {
    meta.attached = false; meta.worker = null;
    if (effectivePlain()) return true; // plain صریح و بی‌transform
    e2eeFailed = true; syncE2ee(); sendState();
    return false; // fail-closed: انتشار بسته، نه plain بی‌صدا
  }
  try {
    var tr = new RTCRtpScriptTransform(e2eeWorker,
      { op: "encrypt", senderId: myId, slot: slot });
    sender.transform = tr;
    if (sender.transform !== tr) throw new Error("transform-not-attached");
    meta.attached = true; meta.worker = e2eeWorker;
    return true;
  } catch (e) {
    meta.attached = false; meta.worker = null;
    if (!effectivePlain()) { e2eeFailed = true; syncE2ee(); sendState(); }
    return effectivePlain();
  }
}
function e2eeAttachReceiver(receiver, senderId, slot, trackObj) {
  var meta = receiverMeta.get(receiver) || { receiver: receiver };
  meta.senderId = senderId; meta.slot = slot;
  if (trackObj) meta.track = trackObj;
  receiverMeta.set(receiver, meta);
  if (!e2eeSupported || !e2eeWorker) {
    meta.attached = false; meta.worker = null;
    if (effectivePlain()) return true;
    e2eeFailed = true; syncE2ee(); sendState();
    if (meta.track) meta.track.enabled = false;
    return false;
  }
  try {
    var tr = new RTCRtpScriptTransform(e2eeWorker,
      { op: "decrypt", senderId: senderId, slot: slot });
    receiver.transform = tr;
    if (receiver.transform !== tr) throw new Error("transform-not-attached");
    meta.attached = true; meta.worker = e2eeWorker;
    return true;
  } catch (e) {
    meta.attached = false; meta.worker = null;
    // خطای attach گیرنده: ترک غیرفعال می‌شود تا فریم باز/رمز‌شده‌ی
    // پردازش‌نشده پخش نشود.
    if (meta.track) meta.track.enabled = false;
    if (!effectivePlain()) { e2eeFailed = true; syncE2ee(); sendState(); }
    return false;
  }
}
async function reattachEncryptedMedia() {
  // برگشت plain -> رمزنگاری: همه‌ی فرستنده‌ها ردیابی شده‌اند؛ بی‌transform
  // اول قفل، بعد چسبانده یا دوباره منتشر می‌شوند.
  if (effectivePlain()) return;
  lockUnattachedSenders();
  receiverMeta.forEach(function (meta) {
    if (meta.track && !(meta.attached && meta.worker === e2eeWorker))
      meta.track.enabled = false;
  });
  await e2eeInit();
  if (e2eeBroken()) {
    senderMeta.forEach(function (meta) {
      if (meta.sender.track) lockSenderTrack(meta);
    });
    syncE2ee(); sendState();
    return;
  }
  var metas = Array.from(senderMeta.values());
  for (var i = 0; i < metas.length; i++) {
    var meta = metas[i];
    var trackObj = meta.sender.track ||
      (meta.needsRepublish ? meta.track : null);
    if (!trackObj || trackObj.readyState !== "live") continue;
    if (meta.slot === "video" && (!camPublish || audioOnly)) continue;
    if (meta.slot === "audio" && !micPublish) continue;
    if (meta.slot === "screen" && !screenStream) continue;
    if (senderTransformReady(meta.sender) && meta.sender.track) continue;
    lockSenderTrack(meta);
    meta.track = trackObj;
    if (e2eeAttachSender(meta.sender, meta.slot, trackObj)) {
      try {
        await meta.sender.replaceTrack(trackObj);
        meta.needsRepublish = false;
        continue;
      } catch (e) { /* انتشار مجدد پایین */ }
    }
    if (pc && sessionId && joinedRoom && !sendLocked()) {
      try {
        await publishTracks([{ track: trackObj, slot: meta.slot }]);
        meta.needsRepublish = false;
        senderMeta.delete(meta.sender);
        continue;
      } catch (e) { /* قفل می‌ماند */ }
    }
    meta.needsRepublish = true;
    if (!effectivePlain()) e2eeFailed = true;
  }
  receiverMeta.forEach(function (meta) {
    if (!meta.track || meta.track.readyState !== "live") return;
    if (meta.attached && meta.worker === e2eeWorker) return;
    if (e2eeAttachReceiver(meta.receiver, meta.senderId, meta.slot,
        meta.track)) {
      meta.track.enabled = !(audioOnly && meta.track.kind === "video");
    } else {
      meta.track.enabled = false;
    }
  });
  syncE2ee(); sendState();
}
async function startSfu(existingPeers) {
  // قانون حریم لابی: تا ورود به اتاق کامل نشده، هیچ session/trackی ساخته یا اعلام نمی‌شود.
  if (!joinedRoom) throw new Error("not-joined");
  var ice = await api("/api/ice");
  hasTurnIce = (ice.iceServers || []).some(function (srv) {
    var urls = Array.isArray(srv.urls) ? srv.urls : [srv.urls];
    return urls.some(function (u) { return /^turns?:/.test(String(u || "")); });
  });
  await e2eeInit();
  pc = new RTCPeerConnection({ iceServers: ice.iceServers, bundlePolicy: "max-bundle" });
  senders = {};
  senderMeta.clear(); receiverMeta.clear();
  pc.ontrack = function (e) {
    var owner = midOwner.get(String(e.transceiver.mid));
    // گیرنده بدون صاحب مشخص fail-closed است: فرستنده‌ی ناشناس یعنی دور ریختن.
    var receiverOk = e2eeAttachReceiver(e.receiver,
      owner ? owner.id : "unknown", owner ? owner.slot : e.track.kind,
      e.track);
    if (!receiverOk) e.track.enabled = false;
    var entry = owner && peers.get(owner.id);
    if (!entry) { e.track.enabled = false; return; }
    e.track.onunmute = function () {
      playRemoteVideo(owner.slot === "screen" && entry.screenTile
        ? entry.screenTile.video : entry.video);
    };
    if (owner.slot === "screen") {
      if (!entry.screenTile) {
        var ui = makeTile(displayNameFor(owner.id) + " · " +
          t("sharingBadge"), false);
        entry.screenTile = ui; entry.screenTile.tile.classList.add("spot");
        ui.video.srcObject = entry.screenStream;
        ui.empty.style.display = "none";
      }
      entry.screenStream.addTrack(e.track);
      playRemoteVideo(entry.screenTile.video);
    } else {
      entry.stream.addTrack(e.track);
      if (e.track.kind === "video") {
        e.track.enabled = receiverOk && !audioOnly;
        entry.empty.style.display = audioOnly ? "flex" : "none";
      }
      if (e.track.kind === "audio") watchAudio(entry.stream, entry.tile);
      entry.dot.className = "dot on";
      playRemoteVideo(entry.video);
    }
    layout();
  };
  pc.onconnectionstatechange = function () {
    if (!pc) return;
    var s = pc.connectionState;
    if (s === "connected") {
      clearTimeout(iceDisconnectTimer); iceDisconnectTimer = null;
      updateCount();
      // تشخیص رسانه‌ی نرسیده: وصل‌ایم و نفر دیگری هست ولی هیچ بایت
      // ورودی نمی‌آید؛ به‌جای سکوت، روشن به کاربر می‌گوییم.
      var selfPc = pc;
      setTimeout(function () {
        if (pc !== selfPc || pc.connectionState !== "connected" || !peers.size) return;
        pc.getStats().then(function (stats) {
          var inbound = 0;
          stats.forEach(function (st) {
            if (st.type === "inbound-rtp") inbound += st.bytesReceived || 0;
          });
          if (!inbound && peers.size) setStatus(t("mediaNotArriving"));
        }).catch(function () {});
      }, 15000);
    }
    var rebuild = function () {
      if (leaving || !ws || ws.readyState !== 1) return;
      var current = Array.from(peers.values()).map(function (e) {
        return { id: e.id, name: e.name, sessionId: e.sessionId, tracks: e.tracks };
      });
      peers.forEach(function (e) { e.subscribed.clear(); });
      videoPublished = false;
      try { pc.close(); } catch (e) {}
      enqueue(function () { return startSfu(current); })
        .catch(function () {
          setStatus(t(e2eeBroken() ? "e2eeFailed" : "sfuFailed"));
        });
    };
    if (s === "failed") {
      setStatus(t("connFailed"));
      rebuild();
    }
    if (s === "disconnected") {
      setStatus(t("reconnecting"));
      // روی گوشی disconnected گاهی هیچ‌وقت به failed نمی‌رسد و رسانه
      // برای همیشه می‌خوابد؛ بعد از ۸ ثانیه اتصال را از نو می‌سازیم.
      clearTimeout(iceDisconnectTimer);
      var selfPc2 = pc;
      iceDisconnectTimer = setTimeout(function () {
        if (pc === selfPc2 && pc.connectionState === "disconnected") rebuild();
      }, 8000);
    }
  };
  var session = await api("/api/session");
  sessionId = session.sessionId;
  var toPublish = [];
  audioPublished = false; videoPublished = false;
  if (localStream) {
    localStream.getTracks().forEach(function (track) {
      if (track.readyState !== "live") return;
      if (track.kind === "audio" && !micPublish) return;
      if (track.kind === "video" && !camPublish) return; // تصویر لابی برای بقیه فرستاده نمی‌شود
      toPublish.push({ track: track, slot: track.kind });
      if (track.kind === "audio") audioPublished = true;
      if (track.kind === "video") videoPublished = true;
    });
  }
  if (screenStream && screenStream.getVideoTracks().length) {
    toPublish.push({ track: screenStream.getVideoTracks()[0], slot: "screen" });
  }
  if (toPublish.length) await publishTracks(toPublish);
  for (var i = 0; i < existingPeers.length; i++) {
    if (existingPeers[i].sessionId && existingPeers[i].tracks.length) {
      await subscribeTo(existingPeers[i]);
    }
  }
}
async function publishTracks(items) {
  if (!joinedRoom) throw new Error("not-joined");
  // خطای رمزنگاری یا قفل چرخش: انتشار بسته است، نه plain بی‌صدا.
  if (!effectivePlain() && sendLocked()) {
    syncE2ee(); setStatus(t(e2eeBroken() ? "e2eeFailed" : "e2eeRotateLocked"));
    throw new Error("e2ee-send-locked");
  }
  var localTracks = items.map(function (item) {
    var tr = pc.addTransceiver(item.track, { direction: "sendonly" });
    var oldSender = senders[item.slot];
    if (oldSender && oldSender !== tr.sender) {
      senderMeta.delete(oldSender);
      try { oldSender.replaceTrack(null); } catch (e) {}
    }
    senders[item.slot] = tr.sender;
    if (!e2eeAttachSender(tr.sender, item.slot, item.track)) {
      // رمزنگاری خواسته شده ولی transform نچسبید: فریم باز فرستاده نمی‌شود.
      try { tr.sender.replaceTrack(null); } catch (e) {}
      throw new Error("e2ee-attach-failed");
    }
    if (item.track.kind === "video" && !effectivePlain()) {
      // قالب فریم رمز‌شده روی بایت‌های شفاف VP8 بنا شده؛ نبود VP8 یا
      // خطای ترجیح کدک یعنی انتشار بسته، نه مذاکره‌ی کدک دیگر/plain.
      var vp8 = [];
      try {
        var caps = RTCRtpSender.getCapabilities &&
          RTCRtpSender.getCapabilities("video");
        vp8 = ((caps && caps.codecs) || []).filter(function (c) {
          return /vp8/i.test(c.mimeType); });
        if (!vp8.length || !tr.setCodecPreferences)
          throw new Error("vp8-unavailable");
        tr.setCodecPreferences(vp8);
      } catch (e) {
        e2eeFailed = true; syncE2ee(); sendState();
        try { tr.sender.replaceTrack(null); } catch (e2) {}
        setStatus(t("e2eeFailed"));
        throw new Error("e2ee-vp8-failed");
      }
    }
    var p = tr.sender.getParameters();
    if (!p.encodings || !p.encodings.length) p.encodings = [{}];
    p.encodings[0].maxBitrate = item.track.kind === "video" ? 900000 : 48000;
    tr.sender.setParameters(p).catch(function () {});
    return { transceiver: tr, slot: item.slot };
  });
  // SFU تا وقتی session وصل نشده برای track تازه ۴۲۵ می‌دهد؛ با عقب‌نشینی دوباره تلاش می‌کنیم.
  for (var attempt = 0; ; attempt++) {
    var offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitIceGathering();
    try {
      var published = await api("/api/publish", {
        sessionId: sessionId,
        sessionDescription: { type: "offer", sdp: pc.localDescription.sdp },
        tracks: localTracks.map(function (x) { return { mid: x.transceiver.mid, slot: x.slot }; }),
      });
      await pc.setRemoteDescription(published.sessionDescription);
      break;
    } catch (e) {
      if (pc.signalingState === "have-local-offer") {
        try { await pc.setLocalDescription({ type: "rollback" }); } catch (e2) {}
      }
      if (attempt >= 6 || String(e.message).indexOf("425") === -1) throw e;
      await new Promise(function (r) { setTimeout(r, 2000 + attempt * 1500); });
    }
  }
}
async function subscribeTo(peer) {
  var entry = ensurePeer(peer);
  if (!entry.sessionId || !entry.tracks.length || !sessionId || !pc) return;
  var fresh = entry.tracks.filter(function (x) { return !entry.subscribed.has(x.trackName); });
  if (!fresh.length) return;
  fresh.forEach(function (x) { entry.subscribed.add(x.trackName); });
  try {
    var res = null;
    for (var attempt = 0; ; attempt++) {
      try {
        res = await api("/api/subscribe", {
          sessionId: sessionId,
          tracks: fresh.map(function (x) {
            return { sessionId: entry.sessionId, trackName: x.trackName };
          }),
        });
        break;
      } catch (e) {
        if (attempt >= 6 || String(e.message).indexOf("425") === -1) throw e;
        await new Promise(function (r) { setTimeout(r, 2000 + attempt * 1500); });
      }
    }
    var failedTrack = (res.tracks || []).find(function (x) { return x.errorCode; });
    if (failedTrack) throw new Error("track-" + failedTrack.errorCode);
    (res.tracks || []).forEach(function (x, idx) {
      if (x.mid !== undefined && fresh[idx]) {
        var slot = fresh[idx].slot || (x.trackName.endsWith("-screen") ? "screen" : fresh[idx].kind);
        midOwner.set(String(x.mid), { id: peer.id, slot: slot });
      }
    });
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
    entry.retryCount = 0; // موفقیت، سقف تلاش‌های بعدی را نمی‌سوزاند
  } catch (e) {
    fresh.forEach(function (x) { entry.subscribed.delete(x.trackName); });
    entry.dot.className = "dot off";
    // track طرف مقابل ممکن است هنوز روی SFU فعال نشده باشد؛ دوباره تلاش می‌کنیم.
    entry.retryCount = (entry.retryCount || 0) + 1;
    if (entry.retryCount <= 20 && peers.has(entry.id)) {
      setTimeout(function () {
        enqueue(function () { return subscribeTo({ id: entry.id }); });
      }, 3000);
    } else {
      setStatus(t("peerFailed", { name: displayNameFor(entry.id) }));
    }
  }
}
var MEDIA_CONSTRAINTS = {
  audio: { echoCancellation: true, noiseSuppression: true },
  video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 }, facingMode: "user" }
};
async function getKind(kind) {
  var c = {}; c[kind] = Object.assign({}, MEDIA_CONSTRAINTS[kind]);
  if (kind === "video") c.video.facingMode = facing;
  var stream = await navigator.mediaDevices.getUserMedia(c);
  return stream.getTracks()[0];
}
async function getMedia() {
  // صدا و تصویر جدا و همان لحظه‌ی ورود، هم‌زمان خواسته می‌شوند؛ رد شدن یکی دیگری را از بین نمی‌برد.
  var stream = new MediaStream();
  var results = await Promise.allSettled([getKind("audio"), getKind("video")]);
  for (var r of results) if (r.status === "fulfilled") stream.addTrack(r.value);
  return stream.getTracks().length ? stream : null;
}
function mediaErrorText(kind, e) {
  var what = kind === "video" ? t("camWord") : t("micWord");
  if (e && (e.name === "NotAllowedError" || e.name === "SecurityError")) return t("denied", { what: what });
  if (e && (e.name === "NotFoundError" || e.name === "OverconstrainedError")) return t("notFound", { what: what });
  if (e && e.name === "NotReadableError") return t("busy", { what: what });
  return t("openFailed", { what: what });
}
function track(kind) {
  return localStream ? localStream.getTracks().find(function (x) { return x.kind === kind; }) : null;
}
function sendState() {
  if (!ws || ws.readyState !== 1) return;
  var a = track("audio"), v = track("video");
  ws.send(JSON.stringify({ type: "state", state: {
    micOn: !!(micPublish && a && a.enabled), camOn: !!(camPublish && !audioOnly && v && v.enabled),
    audioOnly: audioOnly, sharing: !!screenStream,
    e2ee: e2eeActive(), plain: effectivePlain(), chatOnly: chatOnly,
  } }));
}
function syncButtons() {
  var a = track("audio"), v = track("video");
  $("micBtn").className = micPublish && a && a.enabled ? "" : "off";
  $("micBtn").setAttribute("aria-pressed", micPublish && a && a.enabled ? "true" : "false");
  // دکمه‌ی دوربین ساده است: خاموش یعنی نه ارسال، نه پیش‌نمایش خودت.
  var camOn = !!(camPublish && v && v.readyState === "live" && v.enabled && !audioOnly);
  $("camBtn").className = camOn ? "" : "off";
  $("camBtn").setAttribute("aria-pressed", camOn ? "true" : "false");
  $("camBtn").setAttribute("aria-label", t("camera"));
  var camLabel = $("camBtn").querySelector("small");
  if (camLabel) camLabel.textContent = t("camShort");
  if (localEmpty) localEmpty.style.display =
    v && v.readyState === "live" && v.enabled ? "none" : "flex";
  var flipBtn = $("flipBtn");
  if (flipBtn) flipBtn.style.display =
    v && v.readyState === "live" && v.enabled ? "flex" : "none";
  syncMore();
}
function lockIconSvg(locked) {
  return locked
    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'
    : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>';
}
function syncMore() {
  var sb = $("screenBtn"), ab = $("audioOnlyBtn"), lb = $("lockBtn");
  if (!sb) return;
  sb.classList.toggle("active", !!screenStream);
  sb.setAttribute("aria-pressed", screenStream ? "true" : "false");
  $("screenState").textContent = screenStream ? t("on") : t("off");
  sb.querySelector("span").textContent = screenStream ? t("screenStop") : t("screenShare");
  ab.classList.toggle("active", audioOnly);
  ab.setAttribute("aria-pressed", audioOnly ? "true" : "false");
  $("audioOnlyState").textContent = audioOnly ? t("on") : t("off");
  lb.hidden = !isHost;
  lb.classList.toggle("active", roomLocked);
  lb.setAttribute("aria-pressed", roomLocked ? "true" : "false");
  $("lockState").textContent = roomLocked ? t("on") : t("off");
  $("lockIcon").innerHTML = lockIconSvg(roomLocked);
  $("hostSettingsBtn").hidden = !isHost;
  $("hostSettingsState").textContent =
    t("maxPeople") + ": " + (roomSettings ? roomSettings.maxPeers : 8);
  $("moreHint").textContent = isHost ? t("youAreHost") : "";
}
function applyRoomSettings(s) {
  if (!s) return;
  roomSettings = {
    locked: !!s.locked,
    maxPeers: Math.min(8, Math.max(2, Math.floor(Number(s.maxPeers)) || 8)),
    chatOn: s.chatOn !== false,
    hasPassword: !!s.hasPassword,
  };
  roomLocked = roomSettings.locked;
  $("chatBtn").style.display = roomSettings.chatOn ? "" : "none";
  if (!roomSettings.chatOn && chatOnly && joinedRoom) {
    returnToLobby(t("chatOffMsg")); return;
  }
  if (!roomSettings.chatOn) $("chatSheet").hidden = true;
  syncMore(); syncSettingsSheet();
}
function currentSettings() {
  var s = settingsMode === "room" ? roomSettings : presetSettings;
  return s || { locked: false, maxPeers: 8, chatOn: true, hasPassword: false };
}
function syncSettingsSheet() {
  var s = currentSettings();
  $("settingsHint").textContent =
    t(settingsMode === "room" ? "settingsHintHost" : "settingsHintLobby");
  $("setLockBtn").classList.toggle("active", s.locked);
  $("setLockBtn").setAttribute("aria-pressed", s.locked ? "true" : "false");
  $("setLockState").textContent = s.locked ? t("on") : t("off");
  $("setLockIcon").innerHTML = lockIconSvg(s.locked);
  $("setChatBtn").classList.toggle("active", s.chatOn);
  $("setChatBtn").setAttribute("aria-pressed", s.chatOn ? "true" : "false");
  $("setChatState").textContent = s.chatOn ? t("on") : t("off");
  $("maxVal").textContent = s.maxPeers;
  var hasPw = settingsMode === "room" ? !!s.hasPassword
    : !!(s.hasPassword || lobbyPassword);
  $("passwordState").textContent = t(hasPw ? "passwordOn" : "passwordOff");
  $("setPasswordBtn").classList.toggle("active", hasPw);
}
function changeSettings(patch) {
  var s = Object.assign({}, currentSettings(), patch);
  s.maxPeers = Math.min(8, Math.max(2, s.maxPeers));
  if (settingsMode === "room") {
    if (!isHost) return;
    applyRoomSettings(s);
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "settings", settings: s }));
    }
  } else {
    presetSettings = s;
    syncSettingsSheet();
  }
}
function renderPeople() {
  var list = $("peopleList");
  if (!list) return;
  list.textContent = "";
  function row(name, tag, kickId, plain) {
    var div = document.createElement("div"); div.className = "person";
    var nm = document.createElement("span"); nm.className = "nm"; nm.textContent = name;
    div.appendChild(nm);
    if (plain) { var pt = document.createElement("span"); pt.className = "tag plain";
      pt.textContent = t("plainBadge"); pt.title = t("plainPeerNote");
      div.appendChild(pt); }
    if (tag) { var tg = document.createElement("span"); tg.className = "tag"; tg.textContent = tag; div.appendChild(tg); }
    if (kickId && isHost) {
      var hostBtn = document.createElement("button");
      hostBtn.type = "button"; hostBtn.className = "transfer";
      hostBtn.textContent = t("makeHost");
      hostBtn.onclick = function () {
        if (ws && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "transfer-host", id: kickId }));
        }
      };
      div.appendChild(hostBtn);
      var btn = document.createElement("button"); btn.type = "button"; btn.textContent = t("kick");
      btn.onclick = function () {
        if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "kick", id: kickId }));
      };
      div.appendChild(btn);
    }
    list.appendChild(div);
  }
  row(displayNameFor(myId) + " (" + t("you") + ")" +
      (e2eeActive() ? " 🔐" : ""),
      isHost ? t("hostTag") : "", null, effectivePlain());
  peers.forEach(function (entry, id) {
    row(displayNameFor(id) +
        (!entry.plain && entry.state && entry.state.e2ee ? " 🔐" : ""),
        id === hostId ? t("hostTag") : "", id, !!entry.plain);
  });
  if (isHost && bannedUsers.length) {
    var label = document.createElement("div");
    label.className = "sectLabel"; label.textContent = t("bannedPeople");
    list.appendChild(label);
    bannedUsers.forEach(function (b) {
      var div = document.createElement("div"); div.className = "person";
      var nm = document.createElement("span"); nm.className = "nm";
      nm.textContent = cleanName(b.name, 24) || b.uid;
      div.appendChild(nm);
      var btn = document.createElement("button");
      btn.type = "button"; btn.className = "transfer"; btn.textContent = t("unban");
      btn.onclick = function () {
        if (ws && ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "unban", uid: b.uid }));
        }
      };
      div.appendChild(btn);
      list.appendChild(div);
    });
  }
}
function fmtNum(n) {
  try { return Number(n).toLocaleString(lang === "fa" ? "fa-IR" : "en-US",
    { maximumFractionDigits: 1 }); } catch (e) { return String(n); }
}
// نشان مصرف دائمی مالک/مدیر: واحد، برآورد گیگ، درصد سقف و نوار پیشرفت.
function renderUsage() {
  var badge = $("usageBadge");
  if (!badge) return;
  var show = !!(usageInfo && joinedRoom &&
    (document.body.classList.contains("incall") ||
     document.body.classList.contains("chatonly")));
  badge.hidden = !show;
  document.body.classList.toggle("hasUsage", show);
  if (!show) return;
  var u = usageInfo;
  badge.textContent = "";
  var title = document.createElement("div"); title.className = "uTitle";
  title.textContent = t("usageTitle", { percent: fmtNum(u.percent) });
  var detail = document.createElement("div"); detail.className = "uDetail";
  detail.textContent = t("usageDetail", { units: fmtNum(u.units),
    capUnits: fmtNum(u.capUnits), gb: fmtNum(u.estGb), capGb: fmtNum(u.capGb) });
  var bar = document.createElement("div"); bar.className = "uBar";
  var fill = document.createElement("div"); fill.className = "uFill";
  fill.style.width = Math.min(100, Math.max(0, Number(u.percent) || 0)) + "%";
  bar.appendChild(fill);
  badge.appendChild(title); badge.appendChild(detail); badge.appendChild(bar);
  badge.classList.toggle("warn", Number(u.percent) >= 85);
}
function setUsage(info) {
  usageInfo = info && typeof info === "object" ? info : null;
  renderUsage();
}
function syncTabs() {
  $("tabCall").classList.toggle("active", !chatOnly);
  $("tabChat").classList.toggle("active", chatOnly);
  $("tabCall").setAttribute("aria-selected", chatOnly ? "false" : "true");
  $("tabChat").setAttribute("aria-selected", chatOnly ? "true" : "false");
  // حین ورود تب‌ها و دکمه‌ی ورود غیرفعال‌اند تا مسابقه‌ی تماس/چت نشود.
  $("tabCall").disabled = !!entryBusy;
  $("tabChat").disabled = !!entryBusy;
  if (entryBusy) $("joinBtn").disabled = true;
}
function beginEntry(kind) {
  if (entryBusy || connecting || joinedRoom) return 0;
  entryBusy = true;
  enteringChat = kind === "chat";
  joiningCall = kind === "call";
  var token = ++entryToken;
  syncTabs();
  $("joinBtn").disabled = true;
  return token;
}
function endEntry(token) {
  if (!token || token !== entryToken) return;
  entryBusy = false; enteringChat = false; joiningCall = false;
  syncTabs();
  $("joinBtn").disabled = !me || connecting || joinedRoom || chatOnly ||
    document.body.classList.contains("incall");
}
function cancelEntry() {
  entryToken += 1;
  entryBusy = false; enteringChat = false; joiningCall = false;
  syncTabs();
}
function releaseLobbyMedia() {
  // در حالت چت دوربین/میکروفون کاملاً آزاد می‌شوند تا نشانگر گوشی روشن نماند.
  if (localStream) {
    localStream.getTracks().forEach(function (tr) { try { tr.stop(); } catch (e) {} });
    localStream = null;
  }
  try { $("preview").srcObject = null; } catch (e) {}
  micPublish = false; camPublish = false;
  syncLobby();
}
function restoreLobbyMedia() {
  if (!me) return null; // پیش از لاگین میکروفون/دوربین گرفته نمی‌شود
  if (localStream || lobbyRestore) return lobbyRestore;
  lobbyRestore = (async function () {
    try {
      localStream = await getLobbyMedia();
      var a = track("audio"), v = track("video");
      if (a) { a.enabled = lobbyMicOn; micPublish = lobbyMicOn; }
      else { lobbyMicOn = false; micPublish = false; }
      if (v && lobbyCamOn) {
        v.enabled = true; camPublish = true;
        $("preview").srcObject = localStream;
        $("preview").play().catch(function () {});
      } else {
        if (v) { v.stop(); if (localStream) localStream.removeTrack(v); }
        lobbyCamOn = false; camPublish = false;
        $("preview").srcObject = localStream;
      }
    } catch (e) { localStream = null; }
    lobbyRestore = null;
    syncLobby();
  })();
  return lobbyRestore;
}
function clearChatList() {
  var list = $("chatList");
  list.textContent = "";
  var emptyDiv = document.createElement("div");
  emptyDiv.id = "chatEmpty"; emptyDiv.textContent = t("chatEmpty");
  list.appendChild(emptyDiv);
  unread = 0;
  var badge = $("chatUnread");
  if (badge) badge.classList.remove("show");
}
function returnToLobby(message, needLogin) {
  var wasChatOnly = chatOnly;
  chatOnly = false;
  document.body.classList.remove("chatonly");
  syncTabs();
  leaving = true; joinedRoom = false;
  connecting = false; welcomed = false; reconnectAttempts = 0;
  cancelEntry();
  // خروج اجباری (بن/قفل/unauthorized/password-changed) اشتراک صفحه را
  // آزاد می‌کند و نشانگر ضبط خاموش می‌شود؛ ورود دوباره پخش نمی‌کند.
  stopScreen(true);
  dropEpochs(); updateVerifyCode();
  clearInterval(pingTimer);
  if (ws) { try { ws.close(); } catch (e) {} ws = null; }
  if (pc) { try { pc.close(); } catch (e) {} pc = null; }
  sessionId = null; myId = null; myToken = null;
  audioPublished = false; videoPublished = false; senders = {};
  senderMeta.clear(); receiverMeta.clear();
  peers.forEach(function (entry) {
    if (entry.screenTile) entry.screenTile.tile.remove();
    entry.tile.remove();
  });
  peers.clear(); midOwner.clear(); rosterNames.clear();
  chatTargetId = ""; chatTargetName = ""; dmTargetHold = false;
  if (typeof syncChatTargets === "function") syncChatTargets(false);
  if (typeof dmPeerPubs !== "undefined" && dmPeerPubs) dmPeerPubs.clear();
  if (typeof lockedChatEntries !== "undefined") lockedChatEntries = [];
  if (typeof plainNoted !== "undefined" && plainNoted) plainNoted.clear();
  seenMsgIds.reset();
  if (typeof clearPendingChatSends === "function") clearPendingChatSends();
  clearChatList();
  handUp = false;
  $("handBtn").classList.remove("active");
  $("handBtn").setAttribute("aria-pressed", "false");
  $("reactBar").classList.remove("show");
  $("waiting").style.display = "none";
  document.body.classList.remove("waiting");
  if (localTile) { localTile.remove(); localTile = null; localEmpty = null; localVideo = null; }
  document.body.classList.remove("incall");
  $("grid").hidden = true;
  $("controls").style.display = "none";
  $("joinBox").hidden = false;
  $("drawer").hidden = true;
  $("moreSheet").hidden = true; $("chatSheet").hidden = true;
  $("shareSheet").hidden = true; $("settingsSheet").hidden = true;
  $("passwordSheet").hidden = true; awaitingPassword = false;
  usageInfo = null; renderUsage();
  if (needLogin) { me = null; showLogin(); }
  else $("joinBtn").disabled = !me;
  syncLobby(); syncMore(); syncE2ee();
  // برگشت از چت به لابی: پیش‌نمایش دوربین/میکروفون مثل قبل برمی‌گردد.
  if (wasChatOnly && !needLogin && me) restoreLobbyMedia();
  showToast(message);
}
var PRE_WELCOME = ["welcome", "password-needed", "password-wrong",
  "password-rate", "password-too-short", "password-too-long",
  "password-broken", "password-changed", "unauthorized", "banned",
  "full", "locked", "usage-cap", "chat-off-join", "kicked"];
function connectWs(isReconnect) {
  // گارد در حال اتصال: دوبار کلیک تب چت/ورود دو اتصال نمی‌سازد.
  if (connecting || (ws && (ws.readyState === 0 || ws.readyState === 1))) return;
  connecting = true;
  welcomed = false;
  var proto = location.protocol === "https:" ? "wss:" : "ws:";
  var sock = new WebSocket(proto + "//" + location.host + "/ws/" + room);
  ws = sock;
  sock.onopen = async function () {
    await ensureIdentity();
    if (ws !== sock || sock.readyState !== 1) return;
    sock.send(JSON.stringify({ type: "join", name: myName, settings: presetSettings,
      chatOnly: chatOnly, pub: myIdentity ? myIdentity.pub : null,
      plain: effectivePlain(), password: lobbyPassword }));
  };
  sock.onmessage = function (ev) {
    if (ws !== sock) return; // سوکت اتاق/تلاش قبلی
    var msg;
    try { msg = JSON.parse(ev.data); } catch (e) { return; }
    // پیش از welcome پیام اتاق (چت/اعضا/کلید) دیده نمی‌شود.
    if (!welcomed && PRE_WELCOME.indexOf(msg.type) === -1) return;
    if (msg.type === "welcome") {
      welcomed = true; connecting = false; reconnectAttempts = 0;
      joinedRoom = true; // از اینجا به بعد انتشار مجاز است، نه در لابی
      myId = msg.id; myToken = msg.token;
      myUid = msg.uid || myUid; myJoinedAt = msg.joinedAt || Date.now();
      rosterNames.set(myId, myName);
      lastRotateSig = null; seenMembershipSig = null;
      epochSeqOut = 0; // شناسه‌ی تازه‌ی سوکت، seq توزیع از نو
      lastForceRotateAt = 0;
      isHost = !!msg.host; hostId = msg.hostId; roomLocked = !!msg.locked;
      if (Array.isArray(msg.bans)) bannedUsers = msg.bans;
      setUsage(msg.usage || null);
      applyRoomSettings(msg.settings);
      reconnectDelay = 1000;
      msg.peers.forEach(ensurePeer);
      refreshPeerLabels();
      if (Array.isArray(msg.history)) {
        clearChatList();
        lockedChatEntries = [];
        var historySeen = new Set();
        msg.history.forEach(function (h) {
          if (h.mid && pendingChatSends.has(h.mid)) {
            var pending = pendingChatSends.get(h.mid);
            if ($("chatInput").value.trim() === pending.text)
              $("chatInput").value = "";
            unlockChatSend(h.mid);
          }
          addChat(h, true, historySeen);
        });
      }
      if (effectivePlain()) addSystemChat(t("plainSelfNote"));
      updateCount(); syncButtons(); sendState(); syncChatTargets(false);
      if (handUp) sock.send(JSON.stringify({ type: "hand", up: true }));
      if (!chatOnly) {
        enqueue(function () { return startSfu(msg.peers); })
          .then(function () { if (isReconnect) setStatus(t("reconnected")); })
          .catch(function () {
            setStatus(t(e2eeBroken() ? "e2eeFailed" : "sfuFailed"));
          });
      } else if (isReconnect) setStatus(t("reconnected"));
      clearInterval(pingTimer);
      scheduleRotation();
      pingTimer = setInterval(function () {
        if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "ping" }));
        epochWatch();
      }, 10000);
      setTimeout(epochWatch, 5000);
    }
    else if (msg.type === "peer-joined") {
      ensurePeer(msg.peer); updateCount(); scheduleRotation(); syncChatTargets(false);
      var joinedName = rosterName(msg.peer.id);
      setStatus(t("peerJoined", { name: joinedName }));
      addSystemChat(t("peerJoinedChat", { name: joinedName }));
    }
    else if (msg.type === "peer-published") {
      ensurePeer(msg.peer);
      if (!chatOnly) enqueue(function () { return subscribeTo(msg.peer); });
    }
    else if (msg.type === "peer-left") {
      var entry = peers.get(msg.id);
      if (entry) {
        var leftName = displayNameFor(msg.id);
        if (entry.screenTile) entry.screenTile.tile.remove();
        entry.tile.remove(); peers.delete(msg.id);
        refreshPeerLabels();
        setStatus(t("peerLeft", { name: leftName }));
        addSystemChat(t("peerLeft", { name: leftName }));
        syncChatTargets(true);
      }
      updateCount(); scheduleRotation();
    }
    else if (msg.type === "peer-state") {
      var e2 = peers.get(msg.id);
      if (e2) {
        e2.state = msg.state || {};
        if (e2.state.chatOnly !== undefined)
          e2.chatOnly = !!e2.state.chatOnly;
        if (msg.plain !== undefined) e2.plain = !!msg.plain;
        if (msg.pub !== undefined) e2.pub = msg.pub;
        if (!e2.state.sharing && e2.screenTile) {
          e2.screenTile.tile.remove(); e2.screenTile = null; e2.screenStream = new MediaStream();
        }
        e2.empty.style.display = (e2.state.camOn === false || e2.state.audioOnly) ? "flex" : "none";
        setBadges(e2); layout(); scheduleRotation(); renderPeople(); syncChatTargets(false);
      }
    }
    else if (msg.type === "chat" || msg.type === "dm") { addChat(msg); }
    else if (msg.type === "dm-unavailable") { setStatus(t("dmUnavailable")); unlockChatSend(); }
    else if (msg.type === "sync") {
      if (msg.token) myToken = msg.token; // توکن عضویت در ping تازه می‌شود
      if (msg.settings) applyRoomSettings(msg.settings);
      if (Array.isArray(msg.bans)) { bannedUsers = msg.bans; renderPeople(); }
      setUsage(msg.usage || null);
      if (msg.hostId !== undefined) {
        hostId = msg.hostId; isHost = hostId === myId; syncMore(); renderPeople();
      }
      var seen = new Set();
      (msg.peers || []).forEach(function (peer) {
        seen.add(peer.id);
        var existed = peers.has(peer.id);
        ensurePeer(peer);
        if (!chatOnly && !existed && peer.sessionId && peer.tracks.length) {
          enqueue(function () { return subscribeTo(peer); });
        }
      });
      var removedAny = false;
      peers.forEach(function (entry, id) {
        if (!seen.has(id)) {
          removedAny = true;
          if (entry.screenTile) entry.screenTile.tile.remove();
          entry.tile.remove(); peers.delete(id);
        }
      });
      if (removedAny) refreshPeerLabels();
      updateCount(); scheduleRotation(); syncChatTargets(removedAny);
    }
    else if (msg.type === "chat-rate") { setStatus(t("chatRate")); unlockChatSend(); }
    else if (msg.type === "bans") {
      bannedUsers = Array.isArray(msg.bans) ? msg.bans : []; renderPeople();
    }
    else if (msg.type === "banned") { returnToLobby(t("banned")); }
    else if (msg.type === "unauthorized") { returnToLobby("", true); }
    else if (msg.type === "typing") { var tl = $("typingLine"); if (tl) { tl.textContent = (msg.name || "") + " " + t("typing"); clearTimeout(window.__typingT); window.__typingT = setTimeout(function () { tl.textContent = ""; }, 2500); } }
      else if (msg.type === "reaction") { showReaction(msg.from, msg.emoji); if (navigator.vibrate) navigator.vibrate(25); }
    else if (msg.type === "hand") {
      var e3 = msg.from === myId ? null : peers.get(msg.from);
      if (e3) { e3.handUp = !!msg.up; setBadges(e3); }
      if (msg.from !== myId) setStatus(t(msg.up ? "handUpMsg" : "handDownMsg",
        { name: rosterName(msg.from) }));
    }
    else if (msg.type === "room-settings") {
      var wasLocked = roomLocked;
      applyRoomSettings(msg.settings);
      if (roomLocked !== wasLocked) {
        setStatus(t(roomLocked ? "lockedNow" : "unlockedNow"));
      }
    }
    else if (msg.type === "room-locked") {
      roomLocked = !!msg.locked; roomSettings.locked = roomLocked; syncMore();
    }
    else if (msg.type === "password-needed" || msg.type === "password-wrong" ||
             msg.type === "password-rate" ||
             (msg.type === "password-too-long" && msg.needed)) {
      // سرور سوکت را بسته؛ منتظر رمز می‌مانیم و reconnect خودکار نمی‌کنیم.
      // رمز اشتباه در حافظه نمی‌ماند تا ورود بعدی تلاش دیگری نسوزاند.
      if (msg.type !== "password-needed") {
        lobbyPassword = "";
        $("passwordInput").value = "";
      }
      awaitingPassword = true; joinedRoom = false; connecting = false;
      clearInterval(pingTimer);
      $("passwordHint").textContent = t(msg.type === "password-rate"
        ? "passwordRate" : msg.type === "password-wrong"
        ? "passwordWrong" : msg.type === "password-too-long"
        ? "passwordTooLong" : "passwordHint");
      $("passwordSheet").hidden = false;
      setTimeout(function () { $("passwordInput").focus({ preventScroll: true }); }, 250);
    }
    else if (msg.type === "password-too-short" ||
             msg.type === "password-too-long") {
      var pwMsg = t(msg.type === "password-too-long"
        ? "passwordTooLong" : "passwordTooShort");
      if (joinedRoom) setStatus(pwMsg);
      else { awaitingPassword = false; returnToLobby(pwMsg); }
    }
    else if (msg.type === "password-changed") {
      lobbyPassword = ""; $("passwordInput").value = "";
      returnToLobby(t("passwordChanged"));
    }
    else if (msg.type === "password-broken") {
      lobbyPassword = ""; $("passwordInput").value = "";
      returnToLobby(t("passwordBroken"));
    }
    else if (msg.type === "password-set") {
      roomSettings.hasPassword = !!msg.hasPassword;
      syncSettingsSheet();
      setStatus(t(msg.hasPassword ? "passwordSaved" : "passwordRemoved"));
    }
    else if (msg.type === "rate-limited") { setStatus(t("rateLimited")); }
    else if (msg.type === "ping-rate") { /* sync بعدی می‌آید */ }
    else if (msg.type === "chat-off") { setStatus(t("chatOffMsg")); unlockChatSend(); }
    else if (msg.type === "chat-off-join") { returnToLobby(t("chatOffJoin")); }
    else if (msg.type === "e2ee-epoch") { handleEpochBundle(msg); }
    else if (msg.type === "e2ee-ack") { handleEpochAck(msg); }
    else if (msg.type === "e2ee-request") {
      if (Date.now() - lastForceRotateAt > 3000) {
        lastForceRotateAt = Date.now();
        var order = KhrasEpoch.distributorOrder(membersList());
        var sigNow = KhrasEpoch.membershipSig(membersList());
        if (currentEpochId !== null && currentEpochSig === sigNow &&
            (currentEpochFrom === myId || order[0] === myId)) {
          // بازیابی با همان کلید جاری؛ چرخش تازه گروه را دوپاره نمی‌کند.
          enqueueEpochTask(function () {
            return resendCurrentEpoch(msg.from ? [msg.from] : null);
          });
        } else if (order[0] === myId) rotateEpoch(true);
        else if (rotationOverdue()) checkRotation();
      }
    }
    else if (msg.type === "host-changed") {
      hostId = msg.hostId; isHost = hostId === myId; syncMore(); renderPeople();
      scheduleRotation();
      if (isHost) setStatus(t("youAreHost"));
      else if (hostId) setStatus(t("hostNow",
        { name: rosterName(hostId) }));
    }
    else if (msg.type === "full") { returnToLobby(t("roomFull", { max: msg.max })); }
    else if (msg.type === "locked") { returnToLobby(t("roomLockedJoin")); }
    else if (msg.type === "usage-cap") { returnToLobby(t("usageCap")); }
    else if (msg.type === "kicked") {
      kickedOut = true; leaving = true;
      stopScreen(true);
      setStatus(t("kicked"));
      setTimeout(function () { location.reload(); }, 2600);
    }
  };
  sock.onclose = function () {
    if (ws !== sock) return;
    connecting = false;
    joinedRoom = false;
    clearInterval(pingTimer);
    if (awaitingPassword) return; // منتظر ورود رمز کاربر می‌مانیم
    if (leaving || kickedOut ||
        (!document.body.classList.contains("incall") && !chatOnly)) return;
    // قطع پیش از welcome حلقه‌ی بی‌پایان نمی‌سازد: چند تلاش، بعد لابی.
    if (!welcomed) {
      reconnectAttempts += 1;
      if (reconnectAttempts > 3) { returnToLobby(t("connGaveUp")); return; }
    }
    setStatus(t("reconnecting"));
    peers.forEach(function (entry) {
      if (entry.screenTile) entry.screenTile.tile.remove();
      entry.tile.remove();
    });
    peers.clear(); midOwner.clear();
    senderMeta.clear(); receiverMeta.clear();
    if (pc) { try { pc.close(); } catch (e) {} pc = null; }
    sessionId = null;
    updateCount();
    setTimeout(function () { connectWs(true); }, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 2, 5000);
  };
}
function syncLobby() {
  $("lobbyMic").classList.toggle("active", lobbyMicOn);
  $("lobbyMic").setAttribute("aria-pressed", lobbyMicOn ? "true" : "false");
  $("lobbyMicState").textContent = lobbyMicOn ? t("on") : t("off");
  $("lobbyCam").classList.toggle("active", lobbyCamOn);
  $("lobbyCam").setAttribute("aria-pressed", lobbyCamOn ? "true" : "false");
  $("lobbyCamState").textContent = lobbyCamOn ? t("on") : t("off");
  var v = track("video");
  var showPreview = !!(lobbyCamOn && v && v.readyState === "live" && v.enabled);
  $("lobbyFlipBtn").style.display = showPreview ? "flex" : "none";
  $("preview").style.display = showPreview ? "block" : "none";
  $("previewEmpty").style.display = showPreview ? "none" : "flex";
}
$("lobbyMic").onclick = async function () {
  if (document.body.classList.contains("incall") || lobbyMicBusy) return;
  lobbyMicOn = !lobbyMicOn; micPublish = lobbyMicOn;
  var a = track("audio");
  if (a && a.readyState === "live") a.enabled = lobbyMicOn;
  else if (me && lobbyMicOn) {
    // ترک صدا نیست یا مرده است (اجازه رد شده/دستگاه رفته): دوباره گرفته
    // می‌شود و اگر نشد علتش گفته می‌شود؛ دکمه الکی «روشن» نمی‌شود.
    // (برگرفته از سخت‌سازی آپ‌استریم SPARKY-CR در d6e5866.)
    lobbyMicBusy = true;
    try {
      if (lobbyReady) await lobbyReady;
      var cur = track("audio");
      if (cur && cur.readyState === "live") {
        cur.enabled = true;
      } else {
        var fresh = await getKind("audio");
        if (!localStream) localStream = new MediaStream();
        if (cur) localStream.removeTrack(cur);
        fresh.enabled = true; localStream.addTrack(fresh);
      }
    } catch (e) {
      lobbyMicOn = false; micPublish = false;
      setStatus(mediaErrorText("audio", e));
    } finally { lobbyMicBusy = false; }
  }
  syncLobby();
};
$("lobbyCam").onclick = async function () {
  if (document.body.classList.contains("incall")) return;
  if (!me) {
    // پیش از لاگین فقط ترجیح ثبت می‌شود؛ دوربین گرفته نمی‌شود.
    lobbyCamOn = !lobbyCamOn; camPublish = lobbyCamOn;
    camWasOn = lobbyCamOn; syncLobby(); return;
  }
  if (lobbyCamBusy) return;
  lobbyCamBusy = true;
  try {
    if (lobbyReady) await lobbyReady;
    if (lobbyCamOn) {
      // خاموش: ترک واقعاً متوقف و حذف می‌شود تا پیش‌نمایش برود و چیزی منتشر نشود.
      lobbyCamOn = false; camPublish = false; camWasOn = false;
      var v = track("video");
      if (v) { v.stop(); if (localStream) localStream.removeTrack(v); }
      $("preview").srcObject = localStream;
    } else {
      // روشن: اجازه/ترک تازه گرفته می‌شود و پیش‌نمایش برمی‌گردد؛ ورود با همین وضعیت منتشر می‌کند.
      setStatus(t("openingCam"));
      var fresh = await getKind("video");
      if (!localStream) localStream = new MediaStream();
      var old = track("video"); if (old) { old.stop(); localStream.removeTrack(old); }
      fresh.enabled = true;
      localStream.addTrack(fresh);
      lobbyCamOn = true; camPublish = true; camWasOn = true;
      $("preview").srcObject = localStream;
      $("preview").play().catch(function () {});
      setStatus("");
    }
  } catch (e) {
    lobbyCamOn = false; camPublish = false;
    setStatus(mediaErrorText("video", e));
  } finally {
    lobbyCamBusy = false;
    syncLobby();
  }
};
// لابی پیش از ورود به اتاق: getUserMedia فقط بعد از لاگین و برای
// پیش‌نمایش محلی است. پیش از لاگین میکروفون/دوربین گرفته نمی‌شود. در لابی
// هیچ WebSocket، session، publish یا اعلام trackی وجود ندارد؛ انتشار فقط
// بعد از welcome اتاق و بر اساس وضعیت کلیدهای لابی شروع می‌شود.
async function getLobbyMedia() {
  var stream = new MediaStream();
  var jobs = [];
  if (lobbyMicOn) jobs.push(getKind("audio"));
  if (lobbyCamOn) jobs.push(getKind("video"));
  var results = await Promise.allSettled(jobs);
  for (var r of results) if (r.status === "fulfilled") stream.addTrack(r.value);
  return stream.getTracks().length ? stream : null;
}
function startLobbyMedia() {
  if (!me || lobbyReady) return lobbyReady;
  lobbyReady = (async function () {
    localStream = await getLobbyMedia();
    var a = track("audio");
    if (a) { a.enabled = lobbyMicOn; micPublish = lobbyMicOn; }
    else if (lobbyMicOn) { lobbyMicOn = false; micPublish = false; }
    if (localStream && track("video")) {
      $("preview").srcObject = localStream;
      $("preview").play().catch(function () {});
    } else if (lobbyCamOn) { lobbyCamOn = false; camPublish = false; }
    syncLobby();
  })();
  return lobbyReady;
}
$("joinBtn").onclick = async function () {
  if (!me) { showLogin(); showToast(t("loginHint")); return; }
  if (chatOnly || document.body.classList.contains("incall")) return;
  var token = beginEntry("call");
  if (!token) return;
  $("drawer").hidden = true; // کشویی باز وارد تماس نمی‌شود
  clearChatList();
  chatOnly = false; syncTabs();
  leaving = false; kickedOut = false;
  myName = cleanName($("name").value, 24) || t("guest");
  try { localStorage.setItem("tamas-name", myName); } catch (e) {}
  setStatus(t("gettingMedia"));
  startLobbyMedia();
  if (lobbyReady) await lobbyReady;
  if (token !== entryToken) return;
  if (lobbyRestore) await lobbyRestore;
  if (token !== entryToken) return;
  if (!localStream) localStream = await getLobbyMedia();
  if (token !== entryToken) return;
  if (!localStream) setStatus(t("listenOnly"));
  // وضعیت نهایی لابی، تنها مبنای انتشار بعد از ورود است.
  var lobbyAudio = track("audio"), lobbyVideo = track("video");
  micPublish = !!(lobbyMicOn && lobbyAudio && lobbyAudio.readyState === "live");
  if (lobbyAudio) lobbyAudio.enabled = micPublish;
  camPublish = !!(lobbyCamOn && lobbyVideo && lobbyVideo.readyState === "live");
  if (lobbyVideo && lobbyVideo.readyState === "live") lobbyVideo.enabled = camPublish;
  document.body.classList.add("incall");
  $("joinBox").hidden = true;
  $("grid").hidden = false;
  $("controls").style.display = "flex";
  var myTileUi = makeTile(myName + " (" + t("you") + ")", true);
  localTile = myTileUi.tile; localEmpty = myTileUi.empty;
  localVideo = myTileUi.video;
  if (localStream) {
    myTileUi.video.srcObject = localStream;
    myTileUi.video.play().catch(function () {});
    watchAudio(localStream, myTileUi.tile);
  }
  syncButtons();
  layout();
  connectWs(false);
  endEntry(token);
};
async function toggleKind(kind) {
  if (kind === "video" && audioOnly) { setAudioOnly(false); return; }
  var tr = track(kind);
  if (kind === "video" && tr && tr.readyState === "live") {
    // خاموش کردن دوربین هم ارسال به بقیه را قطع می‌کند هم پیش‌نمایش خودت را
    // (آواتار می‌بینی)؛ روشن کردن هر دو را برمی‌گرداند.
    if (camPublish && tr.enabled) {
      camPublish = false; camWasOn = false;
      tr.enabled = false;
      if (senders.video) senders.video.replaceTrack(null).catch(function () {});
      syncButtons(); sendState(); setStatus("");
    } else {
      camPublish = true; camWasOn = true;
      tr.enabled = true;
      syncButtons(); sendState(); setStatus("");
      if (pc && sessionId) {
        if (videoPublished && senders.video && canReplaceSenderTrack("video")) {
          senders.video.replaceTrack(tr).catch(function () {
            enqueue(function () { return publishTracks([{ track: tr, slot: "video" }]); })
              .catch(function () { setStatus(t("publishFailed")); });
          });
        } else {
          videoPublished = true;
          enqueue(function () { return publishTracks([{ track: tr, slot: "video" }]); })
            .catch(function () { videoPublished = false; setStatus(t("publishFailed")); });
        }
      }
    }
    return;
  }
  if (kind === "audio" && tr && tr.readyState === "live" && !audioPublished) {
    micPublish = true; tr.enabled = true;
    syncButtons(); sendState();
    if (pc && sessionId) {
      audioPublished = true;
      enqueue(function () { return publishTracks([{ track: tr, slot: "audio" }]); })
        .catch(function () { audioPublished = false; setStatus(t("publishFailed")); });
    }
    return;
  }
  if (tr && tr.readyState === "live") {
    tr.enabled = !tr.enabled;
    if (kind === "audio") micPublish = tr.enabled;
    if (kind === "video") camWasOn = tr.enabled;
    syncButtons(); sendState(); return;
  }
  setStatus(kind === "video" ? t("openingCam") : t("openingMic"));
  var fresh;
  try { fresh = await getKind(kind); }
  catch (e) { setStatus(mediaErrorText(kind, e)); syncButtons(); return; }
  if (!localStream) localStream = new MediaStream();
  if (tr) localStream.removeTrack(tr);
  localStream.addTrack(fresh);
  if (localVideo && localVideo.srcObject !== localStream) localVideo.srcObject = localStream;
  if (localVideo) localVideo.play().catch(function () {});
  if (kind === "audio") watchAudio(localStream, localTile);
  syncButtons(); sendState(); updateCount();
  if (kind === "audio") { micPublish = true; audioPublished = true; }
  if (kind === "video") { camPublish = true; videoPublished = true; }
  if (pc && sessionId) {
    enqueue(function () { return publishTracks([{ track: fresh, slot: kind }]); })
      .catch(function () { setStatus(t("publishFailed")); });
  }
}
$("micBtn").onclick = function () { toggleKind("audio"); };
$("camBtn").onclick = function () { toggleKind("video"); };
async function toggleScreen() {
  if (screenStream) { stopScreen(); return; }
  if (!joinedRoom) return;
  if (!effectivePlain() && sendLocked()) {
    setStatus(t(e2eeBroken() ? "e2eeFailed" : "e2eeRotateLocked")); return;
  }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
    setStatus(t("screenUnsupported")); return;
  }
  var stream;
  try { stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false }); }
  catch (e) {
    setStatus(e && e.name === "NotSupportedError" ? t("screenUnsupported") : t("screenDenied"));
    return;
  }
  screenStream = stream;
  var ui = makeTile(myName + " · " + t("sharingBadge"), false);
  screenTile = ui; ui.tile.classList.add("spot");
  ui.empty.style.display = "none";
  ui.video.srcObject = stream; ui.video.muted = true;
  ui.video.play().catch(function () {});
  var vt = stream.getVideoTracks()[0];
  if (vt) vt.onended = function () { stopScreen(); };
  layout(); syncButtons(); sendState();
  setStatus(t("screenStarted"));
  if (pc && sessionId && vt) {
    enqueue(function () { return publishTracks([{ track: vt, slot: "screen" }]); })
      .catch(function () { setStatus(t("publishFailed")); });
  }
}
function stopScreen(silent) {
  if (!screenStream) { syncMore(); return; }
  screenStream.getTracks().forEach(function (x) { x.onended = null; x.stop(); });
  screenStream = null;
  if (screenTile) { screenTile.tile.remove(); screenTile = null; }
  if (senders.screen) {
    try { senders.screen.replaceTrack(null).catch(function () {}); } catch (e) {}
  }
  layout(); syncButtons(); syncMore();
  if (!silent) { sendState(); setStatus(t("screenEnded")); }
}
$("screenBtn").onclick = function () { $("moreSheet").hidden = true; toggleScreen(); };
var flipBusy = false;
function camSettings(tr) { try { return tr.getSettings ? tr.getSettings() : {}; } catch (e) { return {}; } }
async function acquireCam(constraints) {
  var stream = await navigator.mediaDevices.getUserMedia({ video: Object.assign(
    { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } }, constraints) });
  return stream.getVideoTracks()[0] || null;
}
async function flipCamera() {
  if (flipBusy) return;
  var current = track("video");
  if (!current || current.readyState !== "live") { setStatus(t("flipFailed")); return; }
  flipBusy = true;
  var btns = document.querySelectorAll(".flipFab");
  btns.forEach(function (b) { b.disabled = true; });
  var wasEnabled = current.enabled;
  var curId = camSettings(current).deviceId || "";
  var next = facing === "user" ? "environment" : "user";
  // نامزدها: اول دوربین دیگری با شناسه‌ی دقیق (facingMode پیشنهادی روی خیلی
  // گوشی‌ها همان دوربین قبلی را برمی‌گرداند و چرخش بی‌اثر می‌شد)، بعد جهت دقیق.
  var attempts = [];
  try {
    var devs = (await navigator.mediaDevices.enumerateDevices())
      .filter(function (d) { return d.kind === "videoinput" && d.deviceId && d.deviceId !== curId; });
    var wantBack = next === "environment";
    devs.sort(function (a, b) {
      var score = function (d) {
        var l = (d.label || "").toLowerCase();
        var back = /back|rear|environment|world/.test(l), front = /front|user|facetime|selfie/.test(l);
        return (wantBack ? back : front) ? 0 : 1;
      };
      return score(a) - score(b);
    });
    devs.forEach(function (d) { attempts.push({ deviceId: { exact: d.deviceId } }); });
  } catch (e) {}
  attempts.push({ facingMode: { exact: next } });
  var fresh = null, stoppedCurrent = false;
  for (var round = 0; round < 2 && !fresh; round++) {
    for (var i = 0; i < attempts.length && !fresh; i++) {
      try {
        var cand = await acquireCam(attempts[i]);
        if (!cand) continue;
        var cid = camSettings(cand).deviceId || "";
        if (cid && curId && cid === curId) { cand.stop(); continue; }
        fresh = cand;
      } catch (e) { /* دوربین مشغول/ناسازگار؛ تلاش بعدی */ }
    }
    if (!fresh && !stoppedCurrent) {
      // بعضی گوشی‌ها تا دوربین فعلی آزاد نشود دوربین دوم را نمی‌دهند.
      current.stop(); stoppedCurrent = true;
    }
  }
  if (!fresh) {
    // برگرداندن دوربین قبلی تا تصویر از دست نرود.
    try { fresh = await acquireCam(curId ? { deviceId: { exact: curId } } : { facingMode: facing }); }
    catch (e) { try { fresh = await acquireCam({ facingMode: { ideal: facing } }); } catch (e2) {} }
    if (fresh) {
      next = facing;
      setStatus(t("flipFailed"));
    }
  }
  if (!fresh) {
    if (localStream) localStream.removeTrack(current);
    setStatus(t("flipFailed"));
    flipBusy = false;
    btns.forEach(function (b) { b.disabled = false; });
    syncButtons(); syncLobby();
    return;
  }
  var actual = camSettings(fresh).facingMode;
  if (actual === "user" || actual === "environment") next = actual;
  fresh.enabled = wasEnabled;
  if (localStream) { localStream.removeTrack(current); localStream.addTrack(fresh); }
  if (!stoppedCurrent) current.stop();
  facing = next;
  if (localTile) localTile.classList.toggle("rear", facing !== "user");
  $("preview").classList.toggle("rear", facing !== "user");
  if (localVideo) { localVideo.srcObject = localStream; localVideo.play().catch(function () {}); }
  if (!$("joinBox").hidden) { $("preview").srcObject = localStream; $("preview").play().catch(function () {}); }
  if (senders.video && camPublish && !audioOnly) {
    if (canReplaceSenderTrack("video")) {
      try { await senders.video.replaceTrack(fresh); }
      catch (e) {
        enqueue(function () { return publishTracks([{ track: fresh, slot: "video" }]); })
          .catch(function () { setStatus(t("publishFailed")); });
      }
    } else if (!effectivePlain()) {
      // فرستنده‌ی بی‌transform با ترک تازه باز نمی‌شود؛ قفل و انتشار مجدد.
      var flipMeta = senderMeta.get(senders.video);
      if (flipMeta) { flipMeta.track = fresh; lockSenderTrack(flipMeta); }
      enqueue(function () { return reattachEncryptedMedia(); })
        .catch(function () { setStatus(t("e2eeFailed")); });
    }
  }
  flipBusy = false;
  btns.forEach(function (b) { b.disabled = false; });
  syncButtons(); syncLobby(); sendState();
}
$("lobbyFlipBtn").onclick = function () { flipCamera(); };
function setAudioOnly(on) {
  audioOnly = on;
  var v = track("video");
  // فقط صدا: تصویر نه ارسال می‌شود نه پیش‌نمایشش می‌ماند؛ برگشت، وضعیت قبلی را برمی‌گرداند.
  if (on) {
    camWasOn = camPublish;
    if (v) v.enabled = false;
    if (senders.video) senders.video.replaceTrack(null).catch(function () {});
  } else if (camWasOn && v && v.readyState === "live") {
    camPublish = true; v.enabled = true;
    if (videoPublished && senders.video && canReplaceSenderTrack("video")) {
      senders.video.replaceTrack(v).catch(function () {});
    } else if (pc && sessionId) {
      videoPublished = true;
      enqueue(function () { return publishTracks([{ track: v, slot: "video" }]); })
        .catch(function () { videoPublished = false; setStatus(t("publishFailed")); });
    }
  }
  peers.forEach(function (entry) {
    entry.stream.getVideoTracks().forEach(function (x) {
      var rMeta = null;
      receiverMeta.forEach(function (m) { if (m.track === x) rMeta = m; });
      x.enabled = !on && (effectivePlain() ||
        !!(rMeta && rMeta.attached && rMeta.worker === e2eeWorker));
    });
    entry.empty.style.display = on ? "flex" : (entry.state && entry.state.camOn === false ? "flex" : "none");
  });
  syncButtons(); sendState();
  setStatus(t(on ? "audioOnlyOn" : "audioOnlyOff"));
}
$("audioOnlyBtn").onclick = function () { $("moreSheet").hidden = true; setAudioOnly(!audioOnly); };
var lockedChatEntries = [];
var plainNoted = new Set();
function epochKeyFor(epoch) {
  // فقط دوره‌ی جاری و قبلیِ در حال گذار؛ قدیمی‌تر قفل می‌ماند.
  var id = epoch >>> 0;
  if (id === currentEpochId) return epochKeys.get(id) || null;
  if (id === prevEpochId && Date.now() < prevEpochUntil)
    return epochKeys.get(id) || null;
  return historyEpochKeys.get(id) || null;
  return null;
}
async function decryptChat(msg) {
  if (msg.dm) {
    // کلید دونفره‌ی ECDH دو طرف، نه کلید دوره؛ بقیه‌ی اعضا نمی‌خوانند.
    if (!myIdentity || !msg.iv || !msg.ct) return null;
    var otherId = msg.from === myId ? msg.to : msg.from;
    var other = peers.get(otherId);
    var otherPub = (other && other.pub) || dmPeerPubs.get(otherId);
    if (!otherPub) return null;
    return KhrasEpoch.dmDecrypt(myIdentity.privateKey, otherPub,
      msg.from, msg.to, msg.iv, msg.ct, msg.mid || "");
  }
  if (msg.plain && typeof msg.text === "string") return msg.text;
  if (!msg.iv || !msg.ct) return null;
  if (msg.epoch !== null && msg.epoch !== undefined) {
    var epochKey = epochKeyFor(msg.epoch);
    if (!epochKey) return null; // دوره‌ی قبل از ورود/بعد از گذار: قفل می‌ماند
    return KhrasEpoch.chatDecrypt(epochKey, msg.epoch, msg.from, msg.iv,
      msg.ct, msg.mid || "");
  }
  // تاریخچه‌ی قدیمی کلید لینک: فقط اگر لینک قدیمی را داشته باشیم خوانا است.
  var key = await getLegacyChatKey();
  if (!key) return null;
  try {
    var plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytesFromB64url(msg.iv) }, key, bytesFromB64url(msg.ct));
    return new TextDecoder().decode(plain);
  } catch (e) { return null; }
}
function retryLockedChat() {
  lockedChatEntries = lockedChatEntries.filter(function (item) {
    decryptChat(item.msg).then(function (plain) {
      if (plain !== null) item.txt.textContent = plain;
    });
    return item.txt.textContent === t("chatLocked");
  });
}
var pendingChatSends = new Map(); // mid -> { text, seq, timer, expireTimer }
var chatSending = false;
var chatSendSeq = 0;
var chatTargetId = "";
var chatTargetName = "";
var dmTargetHold = false; // گیرنده رفت: ارسال متوقف تا انتخاب دوباره
var dmPeerPubs = new Map(); // برای خواندن پیام شخصی خودم بعد از رفتن گیرنده
function syncChatTargets(notifyLeft) {
  var sel = $("chatTarget");
  if (!sel || typeof peers === "undefined" || !peers ||
      typeof dmPeerPubs === "undefined" || !dmPeerPubs) return;
  var previousId = chatTargetId;
  var previousName = chatTargetName;
  sel.textContent = "";
  var all = document.createElement("option");
  all.value = ""; all.textContent = "👥 " + t("chatEveryone");
  sel.appendChild(all);
  peers.forEach(function (entry, id) {
    if (entry.pub) dmPeerPubs.set(id, entry.pub);
    var opt = document.createElement("option");
    opt.value = id;
    opt.textContent = (entry.plain || !entry.pub
      ? "⚠️ " + displayNameFor(id) + " · " + t("plainBadge")
      : "🔒 " + displayNameFor(id));
    if (entry.plain || !entry.pub) opt.title = t("plainPeerNote");
    sel.appendChild(opt);
    // عدم تقارن عضو عادی یک بار روشن گفته می‌شود.
    if ((entry.plain || !entry.pub) && joinedRoom && !plainNoted.has(id)) {
      plainNoted.add(id);
      addSystemChat(displayNameFor(id) + " · " + t("plainPeerNote"));
    }
  });
  if (previousId && peers.has(previousId)) {
    chatTargetId = previousId;
    chatTargetName = displayNameFor(previousId);
  } else {
    chatTargetId = "";
    if (previousId && previousName) {
      // برگشت خودکار به «همه» پیام شخصی را گروهی نمی‌کند: قفل تا انتخاب.
      // نام گیرنده در قفل می‌ماند و syncهای بعدی آن را پاک نمی‌کنند.
      dmTargetHold = true;
      chatTargetName = previousName;
      if (notifyLeft)
        setStatus(t("dmTargetHold", { name: previousName }));
    } else if (!dmTargetHold) {
      chatTargetName = "";
    }
  }
  sel.value = chatTargetId;
}
function unlockChatSend(mid) {
  // فقط اکو/خطای همان mid قفل همان ارسال را باز می‌کند؛ اکوی کهنه قفل
  // ارسال بعدی را باز نمی‌کند.
  if (mid) {
    var entry = pendingChatSends.get(mid);
    if (!entry) return;
    pendingChatSends.delete(mid);
    clearTimeout(entry.timer); clearTimeout(entry.expireTimer);
    if (entry.seq !== chatSendSeq) return;
  }
  chatSending = false;
  var btn = $("chatSend"); if (btn) btn.disabled = false;
}
function clearPendingChatSends() {
  pendingChatSends.forEach(function (entry) {
    clearTimeout(entry.timer); clearTimeout(entry.expireTimer);
  });
  pendingChatSends.clear();
  chatSending = false;
  var btn = $("chatSend"); if (btn) btn.disabled = false;
}
function addSystemChat(text) {
  // پیام سیستمی محلی است؛ روی سرور ذخیره نمی‌شود.
  var list = $("chatList");
  var empty = $("chatEmpty");
  if (empty) empty.remove();
  var div = document.createElement("div");
  div.className = "msg system";
  div.textContent = text;
  list.appendChild(div);
  list.scrollTop = list.scrollHeight;
}
function rosterName(id) {
  if (id === myId || peers.has(id)) return displayNameFor(id);
  return rosterNames.get(id) || t("guest");
}
function renderWho(who) {
  var d = who.dataset || {};
  if (d.dm) {
    who.textContent = t("dmBadge") + " · " + (d.mine
      ? t("dmTo", { name: d.otherName || t("guest") })
      : t("dmFrom", { name: d.otherName || t("guest") }));
  } else {
    who.textContent = (d.mine ? t("you") : (d.otherName || t("guest"))) +
      (d.plain ? " " + t("plainChat") : "");
  }
}
function buildVoicePlayer(audio) {
  var wrap = document.createElement("div"); wrap.className = "voicePlayer";
  var btn = document.createElement("button"); btn.type = "button"; btn.className = "voicePlay";
  var playSvg = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#f5b041" stroke-width="2" stroke-linejoin="round"><path d="M7 4.5v15l13-7.5z"/></svg>';
  var pauseSvg = '<svg viewBox="0 0 24 24" width="22" height="22" fill="#f5b041"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>';
  btn.innerHTML = playSvg;
  var bars = document.createElement("div"); bars.className = "voiceBars";
  var seed = 12345;
  for (var i = 0; i < 18; i++) {
    seed = (seed * 9301 + 49297) % 233280;
    var h = 22 + Math.abs(Math.sin(i * 0.55)) * 55 + (seed / 233280) * 23;
    var bar = document.createElement("i"); bar.style.height = h + "%";
    bars.appendChild(bar);
  }
  var time = document.createElement("span"); time.className = "voiceTime"; time.textContent = "0:00";
  var speed = document.createElement("button"); speed.type = "button";
  speed.className = "voiceSpeed"; speed.textContent = "1x";
  var rates = [1, 1.5, 2], rateIdx = 0;
  speed.onclick = function () {
    rateIdx = (rateIdx + 1) % rates.length;
    audio.playbackRate = rates[rateIdx];
    speed.textContent = rates[rateIdx] + "x";
  };
  function fmt(sec) {
    if (!isFinite(sec)) return "0:00";
    return Math.floor(sec / 60) + ":" + String(Math.floor(sec % 60)).padStart(2, "0");
  }
  btn.onclick = function () {
    document.querySelectorAll("audio").forEach(function (a) { if (a !== audio) a.pause(); });
    if (audio.paused) audio.play(); else audio.pause();
  };
  audio.onplay = function () { btn.innerHTML = pauseSvg; };
  audio.onpause = function () { btn.innerHTML = playSvg; };
  audio.onloadedmetadata = function () { time.textContent = fmt(audio.duration); };
  audio.ontimeupdate = function () {
    var pct = audio.duration ? audio.currentTime / audio.duration : 0;
    Array.from(bars.children).forEach(function (b, idx) {
      b.classList.toggle("played", idx / bars.children.length <= pct);
    });
    time.textContent = fmt(audio.currentTime) ;
  };
  bars.onclick = function (e) {
    var r = bars.getBoundingClientRect();
    if (audio.duration) audio.currentTime = ((e.clientX - r.left) / r.width) * audio.duration;
  };
  audio.style.display = "none";
  wrap.appendChild(btn); wrap.appendChild(bars); wrap.appendChild(time); wrap.appendChild(speed);
  wrap.appendChild(audio);
  return wrap;
}
function addChat(msg, isHistory, historySeen) {
  // ضد بازپخش: شناسه‌ی یکتای پیام فقط یک بار پذیرفته می‌شود. تاریخچه‌ی
  // بعد از reconnect از این قاعده معاف است و dedupe داخلی خودش را دارد تا
  // با پاک‌شدن لیست، پیام‌های قبلی ناپدید نشوند؛ شناسه‌ها همچنان ثبت
  // می‌شوند تا بازپخش زنده‌ی همان پیام رد شود.
  var seenKey = msg.mid ? (msg.dm ? "dm|" : "chat|") + msg.from + "|" + msg.mid
    : null;
  if (isHistory && historySeen) {
    if (seenKey && historySeen.has(seenKey)) return;
    if (seenKey) {
      historySeen.add(seenKey);
      seenMsgIds.accept(seenKey);
    }
  } else if (seenKey && !seenMsgIds.accept(seenKey)) return;
  if (!isHistory && msg.from === myId && msg.mid &&
      pendingChatSends.has(msg.mid)) {
    var pending = pendingChatSends.get(msg.mid);
    if ($("chatInput").value.trim() === pending.text)
      $("chatInput").value = "";
    unlockChatSend(msg.mid);
  }
  var list = $("chatList");
  var empty = $("chatEmpty");
  if (empty) empty.remove();
  var div = document.createElement("div");
  div.className = "msg" + (msg.from === myId ? " me" : "") + (msg.dm ? " dm" : "");
  var who = document.createElement("div"); who.className = "who";
  // نام فرستنده/گیرنده از فهرست اعضا می‌آید، نه از خود پیام.
  who.dataset.mine = msg.from === myId ? "1" : "";
  who.dataset.dm = msg.dm ? "1" : "";
  who.dataset.plain = msg.plain ? "1" : "";
  who.dataset.otherId = msg.dm
    ? (msg.from === myId ? msg.to : msg.from) : msg.from;
  who.dataset.otherName = rosterName(who.dataset.otherId);
  renderWho(who);
  var txt = document.createElement("div"); txt.className = "txt";
  txt.textContent = t("chatLocked");
  div.appendChild(who); div.appendChild(txt);
  list.appendChild(div);
  list.scrollTop = list.scrollHeight;
  decryptChat(msg).then(function (plain) {
    if (plain !== null && plain.indexOf("VOICECHUNK:") === 0) {
        var parts = plain.split(":");
        var vkey = parts[3], vi = +parts[1], vn = +parts[2];
        if (!(vn >= 1 && vn <= 20 && vi >= 0 && vi < vn && vkey)) {
          div.style.display = "none"; return;
        }
        window.__voiceParts = window.__voiceParts || {};
        // تکه‌ها به فرستنده و شخصی/گروهی بودن گره می‌خورند تا ویس دو نفر
        // یا ویس شخصی و گروهی با هم قاطی نشوند.
        var storeKey = msg.from + "|" + (msg.dm ? "dm" : "chat") + "|" + vkey;
        var store = window.__voiceParts[storeKey] =
          window.__voiceParts[storeKey] || { n: vn, got: {}, txt: null, timer: null };
        if (store.n !== vn) { div.style.display = "none"; return; }
        store.got[vi] = parts.slice(4).join(":");
        // حباب قابل‌مشاهده همیشه تکه‌ی صفر است، حتی اگر رمزگشایی تکه‌ها
        // خارج از ترتیب تمام شود؛ وگرنه پخش‌کننده در حباب مخفی می‌نشست.
        if (vi === 0) store.txt = txt; else div.style.display = "none";
        if (store.txt) store.txt.textContent = "…";
        if (!store.timer) store.timer = setTimeout(function () {
          delete window.__voiceParts[storeKey];
        }, 120000);
        if (Object.keys(store.got).length === vn && store.txt) {
          clearTimeout(store.timer);
          var full = "";
          for (var k = 0; k < vn; k++) full += store.got[k];
          var au2 = document.createElement("audio"); au2.controls = true; try { var mime = full.slice(5, full.indexOf(";")); var bin = atob(full.slice(full.indexOf(",") + 1)); var bytes = new Uint8Array(bin.length); for (var j = 0; j < bin.length; j++) bytes[j] = bin.charCodeAt(j); au2.src = URL.createObjectURL(new Blob([bytes], { type: mime })); } catch (e) { au2.src = full; }
          store.txt.textContent = ""; store.txt.appendChild(buildVoicePlayer(au2));
          delete window.__voiceParts[storeKey];
        }
      }
      else if (plain !== null && plain.indexOf("VOICE:data:audio") === 0) { var au = document.createElement("audio"); au.controls = true; au.src = plain.slice(6); txt.textContent = ""; txt.appendChild(au); } else if (plain !== null) txt.textContent = plain;
    else {
      // بسته‌ی خراب شناسه را نمی‌سوزاند؛ پیام سالم هم‌شناسه بعداً می‌آید.
      if (seenKey && (msg.dm || epochKeyFor(msg.epoch || 0)))
        seenMsgIds.delete(seenKey);
      if (msg.epoch !== null && msg.epoch !== undefined) {
        lockedChatEntries.push({ msg: msg, txt: txt });
        if (lockedChatEntries.length > 100) lockedChatEntries.shift();
      }
    }
  });
  if (!isHistory && $("chatSheet").hidden && msg.from !== myId) {
    if (msg.dm) setStatus(t("dmBadge") + " · " +
      t("dmFrom", { name: rosterName(msg.from) }));
    unread += 1;
    var badge = $("chatUnread");
    badge.textContent = unread > 9 ? "9+" : String(unread);
    badge.classList.add("show");
  }
}
function newMsgId() {
  var bytes = crypto.getRandomValues(new Uint8Array(16));
  return KhrasEpoch.b64u(bytes);
}
async function sendChat() {
  var input = $("chatInput");
  var text = input.value.trim().slice(0, 500);
  if (!text || chatSending || !ws || ws.readyState !== 1 || !joinedRoom) return;
  if (dmTargetHold) {
    // گیرنده‌ی شخصی رفته؛ تا انتخاب دوباره هیچ ارسالی (حتی گروهی) نمی‌رود.
    setStatus(t("dmTargetHold", { name: chatTargetName || t("guest") }));
    return;
  }
  var targetId = chatTargetId;
  var target = targetId ? peers.get(targetId) : null;
  if (targetId && !target) {
    syncChatTargets(true);
    setStatus(t("dmTargetHold", { name: chatTargetName || t("guest") }));
    return;
  }
  if (!effectivePlain() && sendLocked()) {
    // خطای رمزنگاری/قفل چرخش: چت بسته است و باز فرستاده نمی‌شود.
    setStatus(t(e2eeBroken() ? "e2eeFailed" : "e2eeRotateLocked"));
    syncE2ee();
    return;
  }
  if (targetId && (effectivePlain() || !myIdentity || !target.pub || target.plain)) {
    // پیام شخصی بی‌صدا باز فرستاده نمی‌شود؛ توضیح واضح می‌گیرد.
    setStatus(t("dmUnavailable") +
      (target.plain ? " " + t("plainPeerNote") : ""));
    return;
  }
  chatSending = true;
  $("chatSend").disabled = true;
  var seq = ++chatSendSeq;
  var mid = newMsgId();
  // pending با mid نگه داشته می‌شود؛ اکوی کهنه‌ی ارسال قبلی قفل را باز
  // نمی‌کند و متن ارسال بعدی را پاک نمی‌کند.
  var pendingEntry = { text: text, seq: seq, timer: null, expireTimer: null };
  pendingEntry.timer = setTimeout(function () {
    if (seq === chatSendSeq) {
      chatSending = false;
      var btn = $("chatSend"); if (btn) btn.disabled = false;
    }
  }, 3000);
  pendingEntry.expireTimer = setTimeout(function () {
    pendingChatSends.delete(mid);
  }, 30000);
  pendingChatSends.set(mid, pendingEntry);
  if (targetId) {
    try {
      var dmSealed = await KhrasEpoch.dmEncrypt(
        myIdentity.privateKey, target.pub, myId, targetId, text, mid);
    } catch (e) { setStatus(t("dmUnavailable")); unlockChatSend(mid); return; }
    if (dmSealed.ct.length > 2000) {
      setStatus(t("chatTooLong")); unlockChatSend(mid); return;
    }
    ws.send(JSON.stringify({ type: "dm", to: targetId, mid: mid,
      iv: dmSealed.iv, ct: dmSealed.ct }));
    return;
  }
  if (effectivePlain()) {
    // حالت عادی صریح: متن باز فرستاده می‌شود و سرور plain را مهر می‌زند.
    ws.send(JSON.stringify({ type: "chat", text: text, mid: mid }));
    return;
  }
  var epochKey = currentEpochId !== null ? epochKeys.get(currentEpochId) : null;
  if (!epochKey || rotationPending && rotationOverdue()) {
    setStatus(t(rotationOverdue() ? "e2eeRotateLocked" : "chatNoKey"));
    requestEpochSoon(); unlockChatSend(mid); return;
  }
  // ارسال فقط با دوره‌ی جاری؛ دوره‌ی پیش از چرخش عمداً قابل انتخاب نیست.
  var sealed = await KhrasEpoch.chatEncrypt(
    epochKey, currentEpochId, myId, text, mid);
  if (sealed.ct.length > 2000) {
    setStatus(t("chatTooLong")); unlockChatSend(mid); return;
  }
  ws.send(JSON.stringify({ type: "chat", mid: mid,
    epoch: sealed.epoch, iv: sealed.iv, ct: sealed.ct }));
  // متن فقط وقتی پاک می‌شود که سرور پیام را برگرداند (تأیید ارسال)؛
  // اگر رد شود (chat-off/chat-rate) متن سر جایش می‌ماند.
}
$("chatSend").onclick = sendChat;
$("chatInput").addEventListener("input", function () {
  $("voiceBtn").classList.toggle("hide", !!$("chatInput").value.trim());
});
var voiceRec = null, voiceChunks = [], voiceStream = null;
var voiceTargetId = "", voiceTargetName = "";
$("voiceBtn").onclick = async function () {
  if (voiceRec && voiceRec.state === "recording") { voiceRec.stop(); return; }
  if (!navigator.mediaDevices || !window.MediaRecorder) { setStatus(t("voiceUnsupported")); return; }
  if (!ws || ws.readyState !== 1 || !joinedRoom) {
    setStatus(t("reconnecting")); return;
  }
  // گیرنده‌ی ویس همان گیرنده‌ی انتخاب‌شده هنگام شروع ضبط است و در طول
  // ضبط عوض نمی‌شود. ویس شخصی هرگز به‌جای پیام شخصی گروهی فرستاده نمی‌شود.
  if (dmTargetHold) {
    setStatus(t("dmTargetHold", { name: chatTargetName || t("guest") }));
    return;
  }
  voiceTargetId = chatTargetId; voiceTargetName = chatTargetName;
  var startTarget = voiceTargetId ? peers.get(voiceTargetId) : null;
  if (voiceTargetId && (!startTarget || effectivePlain() || !myIdentity ||
      !startTarget.pub || startTarget.plain)) {
    setStatus(t("dmUnavailable") +
      (startTarget && startTarget.plain ? " " + t("plainPeerNote") : ""));
    return;
  }
  if (!voiceTargetId && !effectivePlain() && sendLocked()) {
    setStatus(t(e2eeBroken() ? "e2eeFailed" : "e2eeRotateLocked"));
    syncE2ee(); return;
  }
  try {
    voiceStream = await navigator.mediaDevices.getUserMedia({ audio: true });
    voiceChunks = [];
    voiceRec = new MediaRecorder(voiceStream, { audioBitsPerSecond: 16000 });
    voiceRec.ondataavailable = function (e) { if (e.data.size) voiceChunks.push(e.data); };
    voiceRec.onstop = async function () {
      $("voiceBtn").classList.remove("recording");
      $("voiceBtn").innerHTML = '<svg viewBox="0 0 24 24" width="23" height="23" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/></svg>';
      voiceStream.getTracks().forEach(function (tr) { tr.stop(); });
      var blob = new Blob(voiceChunks, { type: voiceRec.mimeType || "audio/webm" });
      if (blob.size > 60000) { setStatus(t("voiceTooLong")); return; }
      var dataUrl = await new Promise(function (res) {
        var r = new FileReader(); r.onload = function () { res(r.result); }; r.readAsDataURL(blob);
      });
      var vkey = newMsgId();
      var chunkSize = 6000;
      var total = Math.ceil(dataUrl.length / chunkSize);
      var epochKey = currentEpochId !== null ? epochKeys.get(currentEpochId) : null;
      // گیرنده هنگام ضبط ممکن است رفته یا plain شده باشد؛ در آن صورت ویس
      // شخصی ارسال نمی‌شود و به هیچ‌وجه گروهی نمی‌شود.
      var targetId = voiceTargetId;
      var target = targetId ? peers.get(targetId) : null;
      if (!ws || ws.readyState !== 1 || !joinedRoom) {
        setStatus(t("reconnecting")); return;
      }
      if (targetId && (!target || effectivePlain() || !myIdentity ||
          !target.pub || target.plain)) {
        setStatus(t("dmUnavailable")); return;
      }
      if (!targetId && !effectivePlain() && !epochKey) {
        setStatus(t("chatNoKey")); return;
      }
      for (var i = 0; i < total; i++) {
        var mid = newMsgId();
        var payload = "VOICECHUNK:" + i + ":" + total + ":" + vkey + ":" +
          dataUrl.slice(i * chunkSize, (i + 1) * chunkSize);
        if (targetId) {
          var dmSealed = await KhrasEpoch.dmEncrypt(
            myIdentity.privateKey, target.pub, myId, targetId, payload, mid);
          ws.send(JSON.stringify({ type: "dm", to: targetId, mid: mid,
            voice: true, iv: dmSealed.iv, ct: dmSealed.ct }));
        } else if (effectivePlain()) {
          ws.send(JSON.stringify({ type: "chat", text: payload, mid: mid, voice: true }));
        } else {
          var sealed = await KhrasEpoch.chatEncrypt(epochKey, currentEpochId, myId, payload, mid);
          ws.send(JSON.stringify({ type: "chat", mid: mid, voice: true,
            epoch: sealed.epoch, iv: sealed.iv, ct: sealed.ct }));
        }
        await new Promise(function (r) { setTimeout(r, 60); });
      }
    };
    voiceRec.start();
    $("voiceBtn").classList.add("recording");
    $("voiceBtn").innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>';
    setTimeout(function () { if (voiceRec && voiceRec.state === "recording") voiceRec.stop(); }, 30000);
  } catch (e) { setStatus(t("voiceUnsupported")); }
};
$("chatTarget").addEventListener("change", function () {
  chatTargetId = $("chatTarget").value || "";
  dmTargetHold = false; // انتخاب صریح کاربر، حتی «همه»، قفل را برمی‌دارد
  var entry = chatTargetId ? peers.get(chatTargetId) : null;
  chatTargetName = entry ? displayNameFor(chatTargetId) : "";
  if (chatTargetId && entry && (effectivePlain() || !entry.pub || entry.plain))
    setStatus(t("dmUnavailable") +
      (entry.plain ? " " + t("plainPeerNote") : ""));
  $("chatInput").focus();
});
syncChatTargets(false);
$("chatInput").addEventListener("keydown", function (e) { if (e.key === "Enter") sendChat(); });
function fitChatSheet() {
  // با باز شدن کیبورد، شیت بالای کیبورد می‌نشیند و آخرین پیام پنهان نمی‌ماند
  var sheet = $("chatSheet").querySelector(".sheet");
  var vv = window.visualViewport;
  if (!vv) { sheet.style.height = ""; sheet.style.bottom = ""; return; }
  sheet.style.height = chatOnly ? vv.height + "px"
    : Math.min(vv.height * 0.92, 560) + "px";
  sheet.style.bottom = Math.max(0, window.innerHeight - vv.height - vv.offsetTop) + "px";
  var list = $("chatList"); list.scrollTop = list.scrollHeight;
}
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", function () {
    if (!$("chatSheet").hidden) fitChatSheet();
  });
}
$("chatBtn").onclick = function () {
  $("chatSheet").hidden = false;
  unread = 0; $("chatUnread").classList.remove("show");
  fitChatSheet();
  var list = $("chatList"); list.scrollTop = list.scrollHeight;
  setTimeout(function () { $("chatInput").focus({ preventScroll: true }); }, 250);
};
$("chatBackdrop").onclick = function () {
  if (!chatOnly) $("chatSheet").hidden = true;
};
function showReaction(fromId, emoji) {
  var tile = fromId === myId ? localTile : (peers.get(fromId) || {}).tile;
  if (!tile) return;
  var span = document.createElement("span");
  span.className = "fly"; span.textContent = emoji;
  span.style.insetInlineStart = (35 + Math.random() * 30) + "%";
  tile.appendChild(span);
  setTimeout(function () { span.remove(); }, 2500);
}
$("reactBtn").onclick = function () {
  var open = $("reactBar").classList.toggle("show");
  $("reactBtn").setAttribute("aria-expanded", open ? "true" : "false");
};
document.querySelectorAll("#reactBar [data-emoji]").forEach(function (btn) {
  btn.onclick = function () {
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "reaction", emoji: btn.dataset.emoji }));
    }
  };
});
$("handBtn").onclick = function () {
  handUp = !handUp;
  $("handBtn").classList.toggle("active", handUp);
  $("handBtn").setAttribute("aria-pressed", handUp ? "true" : "false");
  if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "hand", up: handUp }));
};
$("moreBtn").onclick = function () { syncMore(); renderPeople(); $("moreSheet").hidden = false;
  $("moreSheet").querySelector(".sheet").scrollTop = 0;
  $("closeMoreBtn").focus({ preventScroll: true }); };
$("moreBackdrop").onclick = function () { $("moreSheet").hidden = true; };
$("closeMoreBtn").onclick = function () { $("moreSheet").hidden = true; };
$("lockBtn").onclick = function () {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "lock", locked: !roomLocked }));
};
$("lobbySettingsBtn").onclick = function () {
  if (document.body.classList.contains("incall")) return;
  settingsMode = "lobby"; syncSettingsSheet(); $("settingsSheet").hidden = false;
  $("closeSettingsBtn").focus({ preventScroll: true });
};
$("hostSettingsBtn").onclick = function () {
  if (!isHost) return;
  settingsMode = "room"; syncSettingsSheet();
  $("moreSheet").hidden = true; $("settingsSheet").hidden = false;
  $("closeSettingsBtn").focus({ preventScroll: true });
};
$("settingsBackdrop").onclick = function () { $("settingsSheet").hidden = true; };
$("closeSettingsBtn").onclick = function () { $("settingsSheet").hidden = true; };
$("setLockBtn").onclick = function () {
  changeSettings({ locked: !currentSettings().locked });
};
$("setChatBtn").onclick = function () {
  changeSettings({ chatOn: !currentSettings().chatOn });
};
$("maxMinus").onclick = function () {
  changeSettings({ maxPeers: currentSettings().maxPeers - 1 });
};
$("maxPlus").onclick = function () {
  changeSettings({ maxPeers: currentSettings().maxPeers + 1 });
};
$("setPasswordBtn").onclick = function () {
  var value = $("roomPasswordInput").value;
  if (value && value.length < 8) {
    $("roomPasswordInput").setAttribute("aria-invalid", "true");
    setStatus(t("passwordTooShort")); return;
  }
  if (value.length > 64) {
    $("roomPasswordInput").setAttribute("aria-invalid", "true");
    setStatus(t("passwordTooLong")); return;
  }
  $("roomPasswordInput").removeAttribute("aria-invalid");
  lobbyPassword = value;
  $("roomPasswordInput").value = "";
  if (settingsMode === "room") {
    if (!isHost) return;
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "set-password", password: value }));
    }
  } else {
    presetSettings.hasPassword = !!value;
    syncSettingsSheet();
    showToast(t(value ? "passwordSaved" : "passwordRemoved"));
  }
};
$("passwordGo").onclick = function () {
  var value = $("passwordInput").value;
  if (!value) { $("passwordHint").textContent = t("passwordHint"); return; }
  lobbyPassword = value;
  $("passwordInput").value = "";
  $("passwordSheet").hidden = true;
  awaitingPassword = false; leaving = false; kickedOut = false;
  reconnectAttempts = 0;
  connectWs(false);
};
$("passwordInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") $("passwordGo").click();
});
$("passwordCancel").onclick = function () {
  $("passwordSheet").hidden = true;
  awaitingPassword = false;
  returnToLobby("");
};
$("passwordBackdrop").onclick = function () { $("passwordCancel").click(); };
/* --- سازنده‌ی کیو‌آر داخلی (حالت بایت، تصحیح خطای M، نسخه‌های ۱ تا ۱۰) ---
   این پیاده‌سازی فشرده برای همین پروژه نوشته شده و کد شخص ثالثی در آن نیست؛
   فقط ثابت‌های جدولی استاندارد QR (سطح M) استفاده شده‌اند.
   لینک اتاق هیچ‌وقت به سرویس بیرونی فرستاده نمی‌شود؛ کیو‌آر روی خود گوشی ساخته می‌شود. */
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
  $("moreSheet").hidden = true;
  $("shareCode").textContent = room;
  $("nativeShareBtn").hidden = !navigator.share;
  drawQr(roomLink());
  $("shareSheet").hidden = false;
  $("closeShareBtn").focus({ preventScroll: true });
}
function closeShare() { $("shareSheet").hidden = true; }
$("shareBackdrop").onclick = closeShare;
$("closeShareBtn").onclick = closeShare;
document.addEventListener("keydown", function (e) {
  if (e.key === "Escape") {
    closeShare(); if (!chatOnly) $("chatSheet").hidden = true;
    $("moreSheet").hidden = true;
    if (!$("passwordSheet").hidden) { $("passwordCancel").click(); }
    $("settingsSheet").hidden = true; $("drawer").hidden = true;
    $("drawerBtn").setAttribute("aria-expanded", "false");
    $("reactBar").classList.remove("show");
    $("reactBtn").setAttribute("aria-expanded", "false");
    return;
  }
  if (e.key !== "Tab") return;
  // فوکوس داخل شیت باز می‌ماند؛ چتِ حالت چت‌تنها رابط اصلی است، نه مودال.
  var wraps = Array.prototype.slice.call(
    document.querySelectorAll(".sheetWrap:not([hidden])")).filter(function (w) {
      return !(chatOnly && w.id === "chatSheet");
    });
  var open = wraps[wraps.length - 1];
  if (!open) return;
  var items = Array.prototype.slice.call(open.querySelectorAll(
    "button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]"))
    .filter(function (el) {
      return el.offsetParent !== null || el.getClientRects().length;
    });
  if (!items.length) return;
  var first = items[0], last = items[items.length - 1];
  if (e.shiftKey && document.activeElement === first) {
    e.preventDefault(); last.focus({ preventScroll: true });
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault(); first.focus({ preventScroll: true });
  } else if (!open.contains(document.activeElement)) {
    e.preventDefault(); first.focus({ preventScroll: true });
  }
});
$("copyLinkBtn").onclick = function () { copyText(roomLink(), t("copied")); };
$("copyCodeBtn").onclick = function () { copyText(room, t("copied")); };
$("nativeShareBtn").onclick = async function () {
  try { await navigator.share({ title: t("appName"), url: roomLink() }); } catch (e) {}
};
$("shareBtn").onclick = openShare;
$("waitingInviteBtn").onclick = openShare;
var __lastTyping = 0; document.addEventListener("input", function (e) { if (e.target && e.target.id === "chatInput" && ws && ws.readyState === 1 && Date.now() - __lastTyping > 2000) { __lastTyping = Date.now(); try { ws.send(JSON.stringify({ type: "typing" })); } catch (err) {} } });
document.addEventListener("touchstart", function (e) { var m = e.target.closest && e.target.closest(".msg"); if (m) m.__tx = e.touches[0].clientX; }, { passive: true });
document.addEventListener("touchend", function (e) { var m = e.target.closest && e.target.closest(".msg"); if (!m || m.__tx === undefined) return; var dx = e.changedTouches[0].clientX - m.__tx; if (Math.abs(dx) > 60) { var txt = m.querySelector(".txt"); var inp = $("chatInput"); if (txt && inp && txt.textContent) { inp.value = "«" + txt.textContent.slice(0, 60) + "» "; inp.focus(); } } }, { passive: true });
var callStartedAt = 0; setInterval(function () { var el = $("callTimer"); if (!el) return; if (document.body.classList.contains("incall")) { if (!callStartedAt) callStartedAt = Date.now(); var sec = Math.floor((Date.now()-callStartedAt)/1000); var q = navigator.onLine ? "🟢" : "🔴"; el.textContent = q + " " + String(Math.floor(sec/60)).padStart(2,"0") + ":" + String(sec%60).padStart(2,"0"); } else callStartedAt = 0; }, 1000);
$("leaveBtn").onclick = function () { if (navigator.vibrate) navigator.vibrate(60); leaving = true; location.reload(); };
/* --- ورود با تأیید تلگرام --- */
var loginPollTimer = null;
function showLogin() {
  $("loginBox").hidden = false;
  $("joinBtn").disabled = true;
}
function hideLogin(user) {
  me = user;
  $("loginBox").hidden = true;
  $("joinBtn").disabled = !!entryBusy;
  startLobbyMedia(); // رسانه‌ی لابی فقط بعد از لاگین گرفته می‌شود
  if (user && user.username) {
    var photo = $("profilePhoto");
    photo.onerror = function () { photo.hidden = true; $("previewAvatar").style.display = "flex"; };
    photo.onload = function () { photo.hidden = false; $("previewAvatar").style.display = "none"; };
    photo.src = "https://t.me/i/userpic/320/" + encodeURIComponent(user.username) + ".jpg";
  }
  if (user && user.name && !$("name").value.trim()) {
    $("name").value = user.name.slice(0, 24);
    syncAvatar();
  }
}
function fetchTimeout(url, opts, ms) {
  var ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, ms || 8000) : null;
  var o = Object.assign({}, opts || {});
  if (ctrl) o.signal = ctrl.signal;
  return fetch(url, o).finally(function () { if (timer) clearTimeout(timer); });
}
async function checkMe() {
  try {
    var res = await fetchTimeout("/api/me", { credentials: "same-origin" }, 8000);
    if (!res.ok) { showLogin(); return; }
    var data = await res.json();
    hideLogin(data.user);
  } catch (e) { showLogin(); }
}
$("loginBtn").onclick = async function () {
  var btn = $("loginBtn"), status = $("loginStatus");
  btn.disabled = true;
  status.textContent = t("loginWaiting");
  // پنجره همزمان با کلیک باز می‌شود تا مرورگر آن را پاپ‌آپ حساب نکند؛
  // بعد از گرفتن کد، همان پنجره به تلگرام هدایت می‌شود.
  var popup = null;
  try { popup = window.open("", "_blank"); } catch (e) {}
  try {
    var res = await fetchTimeout("/api/auth/start", { method: "POST",
      credentials: "same-origin" }, 8000);
    if (!res.ok) throw new Error("start");
    var data = await res.json();
    var tgUrl = "https://t.me/" + data.botUsername + "?start=login_" + data.code;
    if (popup && !popup.closed) {
      popup.location.href = tgUrl;
    } else {
      // پاپ‌آپ بلاک شد: لینک قابل کلیک نشان بده و دکمه را آزاد کن.
      status.textContent = "";
      var link = document.createElement("a");
      link.href = tgUrl; link.target = "_blank"; link.rel = "noopener";
      link.textContent = t("loginOpenLink");
      link.style.color = "var(--amber)"; link.style.fontWeight = "700";
      status.appendChild(link);
      btn.disabled = false;
    }
    clearInterval(loginPollTimer);
    var started = Date.now();
    loginPollTimer = setInterval(async function () {
      if (Date.now() - started > 10 * 60 * 1000) {
        clearInterval(loginPollTimer);
        status.textContent = t("loginExpired");
        btn.disabled = false;
        return;
      }
      try {
        var r = await fetchTimeout("/api/auth/poll?code=" + encodeURIComponent(data.code),
          { credentials: "same-origin" }, 8000);
        if (r.status === 410 || r.status === 404) {
          clearInterval(loginPollTimer);
          status.textContent = t("loginExpired");
          btn.disabled = false;
          return;
        }
        var d = await r.json();
        if (d.status === "approved") {
          clearInterval(loginPollTimer);
          hideLogin(d.user);
        } else {
          status.textContent = t("loginPending");
        }
      } catch (e) { /* تلاش بعدی */ }
    }, 2000);
  } catch (e) {
    if (popup && !popup.closed) popup.close();
    status.textContent = t("loginFailed");
    btn.disabled = false;
  }
};
$("roomCodeBtn").onclick = function () {
  var raw = $("roomCodeInput").value.trim();
  if (!raw) return;
  var rm = /[?&]room=([A-Za-z0-9-]{10,32})/.exec(raw);
  var code = (rm ? rm[1] : raw.split("#")[0].replace(/[^A-Za-z0-9-]/g, "")).toUpperCase();
  if (!/^[A-Z0-9-]{10,32}$/.test(code)) { setStatus(t("roomCodeBad")); return; }
  if (code === room) { setStatus(t("roomCodeSame")); return; }
  location.href = location.pathname + "?room=" + code;
};
$("roomCodeInput").addEventListener("keydown", function (e) {
  if (e.key === "Enter") $("roomCodeBtn").click();
});
async function enterChat() {
  if (chatOnly || document.body.classList.contains("incall")) return;
  if (!me) { showLogin(); showToast(t("loginHint")); return; }
  var token = beginEntry("chat");
  if (!token) return;
  clearChatList();
  myName = cleanName($("name").value, 24) || t("guest");
  try { localStorage.setItem("tamas-name", myName); } catch (e) {}
  startLobbyMedia();
  if (lobbyReady) await lobbyReady;
  if (token !== entryToken) return;
  if (lobbyRestore) await lobbyRestore;
  if (token !== entryToken) return;
  releaseLobbyMedia();
  chatOnly = true; leaving = false; kickedOut = false;
  document.body.classList.add("chatonly");
  $("drawer").hidden = true;
  syncTabs();
  $("chatSheet").hidden = false;
  unread = 0; $("chatUnread").classList.remove("show");
  fitChatSheet();
  setStatus(t("chatConnecting"));
  connectWs(false);
  endEntry(token);
}
$("tabChat").onclick = function () { enterChat(); };
$("tabCall").onclick = function () {
  if (entryBusy) return;
  if (chatOnly) returnToLobby("");
};
syncTabs();
function releaseMedia() {
  [localStream, screenStream].forEach(function (stream) {
    if (stream) stream.getTracks().forEach(function (tr) { try { tr.stop(); } catch (e) {} });
  });
  try { $("preview").srcObject = null; } catch (e) {}
  try { if (pc) pc.close(); } catch (e) {}
  try { if (ws) ws.close(); } catch (e) {}
}
window.addEventListener("pagehide", releaseMedia);
window.addEventListener("beforeunload", releaseMedia);
$("drawerBtn").onclick = function () {
  if (document.body.classList.contains("incall")) return;
  $("drawer").hidden = !$("drawer").hidden;
  $("drawerBtn").setAttribute("aria-expanded",
    $("drawer").hidden ? "false" : "true");
};
$("roomCodeToggle").onclick = function () {
  var row = $("roomCodeRow2");
  row.style.display = row.style.display === "none" ? "flex" : "none";
  $("roomCodeToggle").setAttribute("aria-expanded",
    row.style.display === "flex" ? "true" : "false");
  if (row.style.display === "flex") $("roomCodeInput").focus();
};
async function toggleE2ee() {
  e2eeOn = !e2eeOn; // تنها راه plain: انتخاب صریح همین دکمه
  if (e2eeOn) {
    // پیش از هر await فرستنده/گیرنده‌ی بی‌transform قفل می‌شود تا برگشت
    // از plain حتی یک فریم باز نفرستد.
    lockUnattachedSenders();
    receiverMeta.forEach(function (meta) {
      if (meta.track && !(meta.attached && meta.worker === e2eeWorker))
        meta.track.enabled = false;
    });
    e2eeFailed = false;
    syncE2ee(); sendState(); renderPeople(); updateVerifyCode();
    if (joinedRoom) scheduleRotation();
    await reattachEncryptedMedia();
    if (e2eeBroken()) setStatus(t("e2eeFailed"));
  } else {
    dropEpochs(); // عضو عادی کلید دوره نگه نمی‌دارد
    setStatus(t("plainSelfNote"));
    // در plain صریح ترک‌های قفل‌شده‌ی قبلی دوباره باز منتشر می‌شوند.
    senderMeta.forEach(function (meta) {
      if (!meta.needsRepublish || !meta.track ||
          meta.track.readyState !== "live") return;
      if (meta.slot === "video" && (!camPublish || audioOnly)) return;
      if (meta.slot === "audio" && !micPublish) return;
      if (meta.slot === "screen" && !screenStream) return;
      meta.needsRepublish = false;
      try {
        var replaced = meta.sender.replaceTrack(meta.track);
        if (replaced && replaced.catch) replaced.catch(function () {
          if (pc && sessionId) enqueue(function () {
            return publishTracks([{ track: meta.track, slot: meta.slot }]);
          }).catch(function () {});
        });
      } catch (e) {}
    });
    receiverMeta.forEach(function (meta) {
      if (meta.track && meta.track.readyState === "live")
        meta.track.enabled = !(audioOnly && meta.track.kind === "video");
    });
    syncE2ee(); sendState(); renderPeople(); updateVerifyCode();
    if (joinedRoom) scheduleRotation();
  }
  // تغییر حالت عادی عضویت مؤثر است: توزیع‌کننده کلید را می‌چرخاند تا عضو
  // عادی‌شده دوره‌ی بعد را نگیرد و برگشته به رمزنگاری دوره‌ی تازه بگیرد.
}
$("e2eeBtn").onclick = toggleE2ee;
$("e2eeCallBtn").onclick = toggleE2ee;
e2eeInit();
checkMe();
</script>
</body>
</html>`;

