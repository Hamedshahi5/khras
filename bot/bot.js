// Khras invite bot — creates a room link on /new. Token comes from a secret.
// ربات دعوت خراس — با /new لینک اتاق می‌سازد. توکن فقط از secret می‌آید.
export default {
  async fetch(request, env) {
    if (request.method !== "POST") return new Response("ok");
    let update;
    try { update = await request.json(); } catch (e) { return new Response("ok"); }
    const msg = update.message;
    if (!msg || !msg.chat || typeof msg.text !== "string") return new Response("ok");
    const cmd = msg.text.trim().split(/\s+/)[0].split("@")[0];
    if (cmd !== "/new" && cmd !== "/start") return new Response("ok");
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const rnd = new Uint32Array(12);
    crypto.getRandomValues(rnd);
    let code = "";
    for (let i = 0; i < 12; i++) code += chars[rnd[i] % chars.length];
    const url = (env.APP_URL || "").replace(/\/$/, "") + "/?room=" + code;
    await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/sendMessage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: msg.chat.id,
        text: "اتاق تماس آماده‌ست 👇\nYour call room is ready 👇",
        reply_markup: { inline_keyboard: [[{ text: "ورود به تماس · Join call", url }]] },
      }),
    });
    return new Response("ok");
  },
};
