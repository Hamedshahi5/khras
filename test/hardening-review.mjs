// Regression tests for the prepared upstream-hardening package
// (SPARKY-CR d6e5866 + 11a6c7a, adapted to Hamed's fork; not deployed).
// Run: node test/hardening-review.mjs
import fs from "node:fs";

const src = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");

// Extract the pure server helpers and evaluate them in isolation.
function extract(startMarker, endMarker) {
  const a = src.indexOf(startMarker);
  const b = src.indexOf(endMarker, a);
  if (a < 0 || b < 0) throw new Error("extract failed: " + startMarker);
  return src.slice(a, b);
}
const helpers = extract("function stripLoneSurrogates",
  "// Origin اگر آمده باشد");
const readJson = extract("async function readJsonBody",
  "// سطل نرخ درون‌حافظه‌ای");
const { cleanName, cleanChatText, sanitizeChatHistory, readJsonBody } =
  eval(helpers + "\n" + readJson +
    "\n({ cleanName, cleanChatText, sanitizeChatHistory, readJsonBody });");

let passed = 0, failed = 0;
function check(name, ok, extra) {
  console.log((ok ? "PASS " : "FAIL ") + name + (ok ? "" : " :: " + extra));
  if (ok) passed++; else failed++;
}
const lone = (t) =>
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(t);

// cleanName
check("invisible-only name is empty", cleanName("\u200b\u2060\ufeff\u2800") === "");
check("non-string name is empty", cleanName(42) === "" && cleanName(null) === "");
check("bidi controls stripped", cleanName("ab\u202ecd\u2066ef") === "abcdef");
check("tag chars stripped", cleanName("ab\u{E0041}cd") === "abcd");
check("lone surrogate stripped", cleanName("ab\uD83Dcd") === "abcd" &&
  !lone(cleanName("ab\uD83Dcd")));
check("ZWNJ inside Persian name kept",
  cleanName("می\u200cخواهم") === "می\u200cخواهم");
const fam = cleanName("a".repeat(23) + "👨‍👩‍👧");
check("ZWJ emoji at cap dropped whole, no lone surrogate",
  fam === "a".repeat(23) && !lone(fam) && !fam.endsWith("\u200d"), JSON.stringify(fam));
const comb = cleanName("e\u0301".repeat(30));
check("combining graphemes capped at 24 units",
  [...comb].length === 48 && comb === "e\u0301".repeat(24));
check("long name capped", cleanName("x".repeat(5000)).length === 24);
check("whitespace collapsed", cleanName("  a   b\tc ") === "a b c");

// cleanChatText
check("chat bidi/invisible stripped, newline kept",
  cleanChatText("hi\u202e there\nbye\u200b") === "hi there\nbye");
check("chat capped at 500 graphemes",
  cleanChatText("y".repeat(501)).length === 500);
const chatEmoji = cleanChatText("y".repeat(499) + "👨‍👩‍👧");
check("chat ZWJ emoji at cap not split",
  !lone(chatEmoji) && !chatEmoji.endsWith("\u200d"), JSON.stringify(chatEmoji.slice(-8)));
check("non-string chat empty", cleanChatText({}) === "");

// sanitizeChatHistory
check("non-array history -> []",
  sanitizeChatHistory("x").length === 0 && sanitizeChatHistory(null).length === 0);
const hist = sanitizeChatHistory([
  { from: "a", text: "hi" }, { from: "b", iv: "i", ct: "c" },
  { from: 3, text: "bad" }, "junk", { text: "no-from" }, null,
]);
check("history keeps only well-formed entries", hist.length === 2);
check("history sliced to last 100",
  sanitizeChatHistory(Array.from({ length: 150 },
    (_, i) => ({ from: "a", text: String(i) }))).length === 100);

// readJsonBody streaming cap: reader must be cancelled once over the cap,
// without pulling the remaining chunks.
let pulls = 0, cancelled = false;
const chunk = new TextEncoder().encode("x".repeat(600));
const fakeReq = {
  headers: { get: () => null },
  body: { getReader: () => ({
    read: async () => { pulls++; return pulls <= 10
      ? { done: false, value: chunk } : { done: true }; },
    cancel: async () => { cancelled = true; },
  }) },
};
const over = await readJsonBody(fakeReq, 1000);
check("chunked body over cap -> 413", over.ok === false && over.status === 413);
check("reader cancelled early, not fully buffered",
  cancelled && pulls <= 3, "pulls=" + pulls);
const okBody = new TextEncoder().encode(JSON.stringify({ a: 1 }));
const okReq = {
  headers: { get: () => null },
  body: { getReader: () => {
    let sent = false;
    return { read: async () => sent ? { done: true }
      : (sent = true, { done: false, value: okBody }),
      cancel: async () => {} };
  } },
};
const okRes = await readJsonBody(okReq, 1000);
check("chunked body under cap parses", okRes.ok === true && okRes.body.a === 1);

// Source-level checks for the client/UI part.
check("crowded class toggled at 6+ remotes",
  src.includes('classList.toggle("crowded", remotes >= 6)'));
check("crowded usage badge compact CSS",
  src.includes("body.crowded #usageBadge") &&
  src.includes("body.crowded #usageBadge .uDetail"));
check("more sheet opens at top",
  src.includes('$("moreSheet").querySelector(".sheet").scrollTop = 0'));
check("sheet focus uses preventScroll",
  (src.match(/focus\(\{ preventScroll: true \}\)/g) || []).length >= 9);
check("saved name bounded on load", src.includes("boundedName"));
check("cache bumped to v47", src.includes('const CACHE = "khras-shell-v47";'));

console.log(passed + " passed, " + failed + " failed");
process.exit(failed ? 1 : 0);
