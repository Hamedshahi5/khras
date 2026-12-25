// Regression tests for the small upstream security/accessibility package
// (SPARKY-CR 81626d13a4) adapted to Hamed's fork, plus the media fix.
// Run: node test/security-a11y.mjs
import fs from "node:fs";
import assert from "node:assert";

const src = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
const { __epochCryptoSrc } = await import("../src/worker.js");
const KhrasEpoch = eval(__epochCryptoSrc + "\nKhrasEpoch;");

let passed = 0, failed = 0;
function check(name, ok) {
  console.log((ok ? "PASS " : "FAIL ") + name);
  if (ok) passed++; else failed++;
}

// Canonical base64url: non-canonical spelling of same bytes is rejected.
const A = await KhrasEpoch.generateIdentity();
const B = await KhrasEpoch.generateIdentity();
check("generated pub is canonical", KhrasEpoch.validPub(A.pub));
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function nonCanonical(coord) {
  // 43-char coord: last char carries 2 unused bits; flip one unused bit.
  const last = alphabet.indexOf(coord[42]);
  return coord.slice(0, 42) + alphabet[last ^ 1];
}
const badPub = { x: nonCanonical(A.pub.x), y: A.pub.y };
check("non-canonical coord rejected", !KhrasEpoch.validPub(badPub));
check("non-canonical member not capable",
  !KhrasEpoch.capable({ pub: badPub, plain: false }));
check("server sanitizePub canonical",
  src.includes("const ok = (v) => canonicalB64u(v, 32);"));
let threw = false;
try { KhrasEpoch.unb64u(nonCanonical(A.pub.x)); } catch (e) { threw = true; }
check("unb64u rejects non-canonical", threw);
threw = false;
try { KhrasEpoch.unb64u("AB=C"); } catch (e) { threw = true; }
check("unb64u rejects padding/foreign chars", threw);

// Short epoch keys never wrap/derive.
const key = crypto.getRandomValues(new Uint8Array(32));
const short = crypto.getRandomValues(new Uint8Array(16));
check("validEpochKey 32 only",
  KhrasEpoch.validEpochKey(key) && !KhrasEpoch.validEpochKey(short) &&
  !KhrasEpoch.validEpochKey(null));
await assert.rejects(
  KhrasEpoch.wrapEpoch(A.privateKey, B.pub, 7, 1, "a", "b", short, "ctx"),
  /epoch-key-length/);
check("short epoch key cannot wrap", true);
assert.equal(await KhrasEpoch.chatDecrypt(short, 7, "a",
  "AAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAA", "mid-1"), null);
check("short epoch key cannot decrypt chat", true);
check("server relays only exact 64-char epoch ct",
  src.includes("ct.length !== 64") && src.includes("canonicalB64u(ct, 48)"));
check("setEpoch validates key length",
  src.includes("if (!KhrasEpoch.validEpochKey(keyBytes)) return false;"));

// Frame counter reserve: simultaneous duplicate blocked, failed decrypt
// releases without burning the window (no IV/counter burn).
const cg = KhrasEpoch.createCounterGuard();
check("reserve first frame", cg.reserve("9|a|video", 500));
check("simultaneous duplicate blocked", !cg.reserve("9|a|video", 500));
cg.release("9|a|video", 500);
check("release does not burn counter", cg.reserve("9|a|video", 500));
cg.commit("9|a|video", 500);
check("committed replay rejected", !cg.reserve("9|a|video", 500));
check("in-window reorder still ok", cg.accept("9|a|video", 499));
check("worker glue reserves before decrypt",
  src.includes("frameGuard.reserve(gk,parsed.counter)") &&
  src.includes("frameGuard.release(gk,parsed.counter)"));

// Epoch-id reuse with a different key purges worker caches.
check("epoch-id reuse purges frame/key caches",
  src.includes("if(oldKey&&!sameKey){ frameGuard.forgetEpoch(eid);"));
check("seen epoch-id different hash rejected (existing)",
  src.includes("if (seenHash && seenHash !== hash) return;"));

// Accessibility package.
check("Escape closes sheets", src.includes('if (e.key === "Escape")'));
check("Tab trapped inside open modal sheet",
  src.includes('document.querySelectorAll(".sheetWrap:not([hidden])")'));
check("chat-only sheet excluded from trap",
  src.includes('!(chatOnly && w.id === "chatSheet")'));
for (const id of ["lobbyMic", "lobbyCam", "setLockBtn", "setChatBtn",
                  "handBtn"]) {
  check("aria-pressed synced: " + id,
    src.includes('$("' + id + '").setAttribute("aria-pressed"'));
}
for (const v of ["sb", "ab", "lb"]) { // screenBtn/audioOnlyBtn/lockBtn in syncMore
  check("aria-pressed synced: " + v,
    src.includes(v + '.setAttribute("aria-pressed"'));
}
check("reactBtn aria-expanded synced",
  src.includes('$("reactBtn").setAttribute("aria-expanded", open'));
check("drawerBtn aria-expanded synced",
  src.includes('$("drawerBtn").setAttribute("aria-expanded",'));
for (const id of ["name", "roomCodeInput", "chatInput",
                  "roomPasswordInput", "passwordInput"]) {
  const ms = src.match(new RegExp('<input id="' + id + '"[^>]*>', "g")) || [];
  check("input has aria-label: " + id,
    ms.some((m) => m.includes("data-i18n-aria=")));
}
check("grapheme-safe avatar initial",
  src.includes("function firstGrapheme(text)") &&
  src.includes("initial.textContent = firstGrapheme(name)"));
check("no charAt(0) avatar initial left",
  !src.includes('initial.textContent = (name || "؟").trim().charAt(0);'));
check("focus-visible outline", src.includes("button:focus-visible"));
check("prefers-reduced-motion honoured",
  src.includes("@media (prefers-reduced-motion: reduce)"));
check("short room password marked aria-invalid",
  src.includes('$("roomPasswordInput").setAttribute("aria-invalid", "true");'));
check("reaction labels localized",
  src.includes('data-i18n-aria="reactLove"') &&
  src.includes('reactLove: "قلب"') && src.includes('reactLove: "Love"'));
check("max stepper labels localized",
  src.includes('data-i18n-aria="maxMinus"') &&
  src.includes('maxMinus: "Decrease max participants"'));

console.log(passed + " passed, " + failed + " failed");
process.exit(failed ? 1 : 0);
