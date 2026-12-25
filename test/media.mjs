// Regression test for upstream media fix (SPARKY-CR bbe94e50) adapted to fork.
// Unknown-owner track retry intentionally excluded: fork ontrack is E2EE fail-closed.
import fs from "node:fs";
const src = fs.readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
let passed = 0, failed = 0;
function check(name, ok) { console.log((ok?"PASS ":"FAIL ")+name); ok?passed++:failed++; }
check("hasTurnIce detected", src.includes("hasTurnIce = (ice.iceServers || []).some"));
check("waits for relay with TURN", src.includes("/ typ relay /.test(e.candidate.candidate)") && src.includes("else if (!hasTurnIce && / typ srflx /"));
check("ice cap longer with TURN", src.includes("setTimeout(done, hasTurnIce ? 6000 : 4000)"));
check("disconnected rebuild 8s", src.includes("iceDisconnectTimer = setTimeout") && src.includes('pc.connectionState === "disconnected") rebuild()'));
check("play retry on pointerdown", src.includes("function playRemoteVideo(video)") && src.includes('document.addEventListener("pointerdown", retry)'));
check("onunmute replay", src.includes("e.track.onunmute = function ()"));
check("unknown owner still fail-closed", src.includes('if (!entry) { e.track.enabled = false; return; }'));
check("retryCount reset", src.includes("entry.retryCount = 0;"));
check("mediaNotArriving fa/en", (src.match(/mediaNotArriving/g)||[]).length >= 3);
check("cache bumped", src.includes('khras-shell-v45'));
console.log(passed+" passed, "+failed+" failed"); process.exit(failed?1:0);
