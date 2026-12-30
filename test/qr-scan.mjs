// QR invite + in-app scanner tests. Run: node test/qr-scan.mjs
import fs from "node:fs";
import assert from "node:assert";
import vm from "node:vm";

const src = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
let passed = 0;
function check(name, ok) {
  assert.ok(ok, name);
  console.log("PASS " + name);
  passed++;
}

// UI is present in both lobby and in-call menus, with confirmation controls.
for (const id of ["qrCanvas", "downloadQrBtn", "showQrBtn", "scanQrBtn", "scanQrBtn2",
                  "scanSheet", "scanVideo", "scanFile", "scanConfirm",
                  "scanGoBtn", "scanAgainBtn", "scanImageBtn"]) {
  check("UI present: " + id, src.includes('id="' + id + '"'));
}
check("scanner strings localized",
  src.includes('scanTitle: "اسکن QR دعوت"') &&
  src.includes('scanTitle: "Scan invite QR"'));
check("confirmation required before navigation",
  src.includes('$("scanGoBtn").onclick = joinScannedRoom;') &&
  src.includes("showScanFound(parsed)"));
check("found room card and join button both select the room",
  src.includes('<button type="button" id="scanConfirm" hidden>') &&
  src.includes('$("scanConfirm").onclick = joinScannedRoom;') &&
  src.includes('$("scanGoBtn").hidden = false;'));
check("camera stage collapses so join controls stay visible",
  src.includes('#scanStage.found { display:none; }') &&
  src.includes('$("scanStage").classList.add("found");'));
check("camera tracks stopped on close",
  src.includes("function closeScan()") &&
  src.includes("scanStream.getTracks().forEach"));
check("cache bumped to v49", src.includes('const CACHE = "khras-shell-v49";'));
check("show-my-QR localized and wired",
  src.includes('showQr: "نمایش QR من"') &&
  src.includes('showQr: "Show my QR"') &&
  src.includes('$("showQrBtn").onclick = openShare;'));

// Extract the exact parser shipped in the page and exercise it.
const parseStart = src.indexOf("function parseScannedRoom(text) {");
const parseEnd = src.indexOf("\nvar scanStream", parseStart);
assert.ok(parseStart >= 0 && parseEnd > parseStart);
const parseScannedRoom = vm.runInNewContext(
  src.slice(parseStart, parseEnd) + "\nparseScannedRoom;",
  { URL, location: { origin: "https://khras.example" } });
check("plain room code accepted",
  parseScannedRoom("abcd2345efgh").code === "ABCD2345EFGH");
check("same-origin invite accepted",
  parseScannedRoom("https://khras.example/?room=ABCD2345EFGH").code ===
    "ABCD2345EFGH");
check("legacy key preserved",
  parseScannedRoom("https://khras.example/?room=ABCD2345EFGH#k=" +
    "A".repeat(43)).legacy === "A".repeat(43));
check("external invite rejected",
  parseScannedRoom("https://evil.example/?room=ABCD2345EFGH") === null);
check("non-room URL rejected",
  parseScannedRoom("https://khras.example/admin?room=ABCD2345EFGH") === null);
check("garbage rejected", parseScannedRoom("hello world!") === null);

// Round trip: generate a QR with the shipped generator, decode it with the
// exact jsQR bundle the worker serves as the scanner fallback.
const worker = (await import("../src/worker.js")).default;
const pageRes = await worker.fetch(
  new Request("https://khras.example/?room=ABCD2345EFGH"), {});
check("page serves", pageRes.status === 200);
const vendorRes = await worker.fetch(
  new Request("https://khras.example/vendor/jsqr-1.4.0.min.js"), {});
check("jsQR fallback serves", vendorRes.status === 200 &&
  (vendorRes.headers.get("content-type") || "").includes("javascript"));
const jsqrSrc = await vendorRes.text();
const sandbox = { self: {}, console };
sandbox.self = sandbox;
vm.runInNewContext(jsqrSrc, sandbox);
check("jsQR bundle loads", typeof sandbox.jsQR === "function");

const qrStart = src.indexOf("var QR_EC_PER_BLOCK");
const qrEnd = src.indexOf("\nfunction drawQr", qrStart);
assert.ok(qrStart >= 0 && qrEnd > qrStart);
const qrMatrix = vm.runInNewContext(
  src.slice(qrStart, qrEnd) + "\nqrMatrix;", { TextEncoder });
const invite = "https://khras.example/?room=ABCD2345EFGH";
const matrix = qrMatrix(invite);
check("QR matrix generated", Array.isArray(matrix) && matrix.length > 20);
const quiet = 4, cell = 8, size = (matrix.length + quiet * 2) * cell;
const data = new Uint8ClampedArray(size * size * 4);
for (let y = 0; y < size; y++) {
  for (let x = 0; x < size; x++) {
    const mx = Math.floor(x / cell) - quiet;
    const my = Math.floor(y / cell) - quiet;
    const dark = mx >= 0 && my >= 0 && mx < matrix.length &&
      my < matrix.length && matrix[my][mx];
    const v = dark ? 0 : 255, i = (y * size + x) * 4;
    data[i] = data[i + 1] = data[i + 2] = v;
    data[i + 3] = 255;
  }
}
const decoded = sandbox.jsQR(data, size, size);
check("generated QR decodes to invite", decoded && decoded.data === invite);
check("decoded invite parses to room",
  parseScannedRoom(decoded.data).code === "ABCD2345EFGH");

console.log(passed + " passed, 0 failed");
