# ربات تلگرام خراس (Khras Telegram bot)

ربات فقط لینک اتاق می‌سازد و در گروه می‌فرستد؛ خود تماس در مرورگر گوشی باز می‌شود
(ربات نمی‌تواند وارد تماس خود تلگرام شود و دوربین/میکروفون داخل مینی‌اپ قابل اعتماد نیست).

## راه‌اندازی

1. در تلگرام به [@BotFather](https://t.me/BotFather) پیام بدهید و با `/newbot` یک ربات تازه بسازید.
2. توکنی که BotFather می‌دهد را فقط به‌صورت secret روی Worker بگذارید؛ هرگز داخل کد یا گیت نه:

```bash
wrangler secret put BOT_TOKEN
wrangler secret put APP_URL   # نشانی خراس، مثل https://your-worker.workers.dev
wrangler deploy bot/bot.js
```

3. وب‌هوک را به ربات وصل کنید (توکن را خودتان در نشانی بگذارید):

```bash
curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<bot-worker>.workers.dev/"
```

4. ربات را به گروه اضافه کنید؛ هرکس `/new` بزند، لینک اتاق تازه در گروه می‌آید.

---

The bot only creates a room link and posts it in the group; the call itself opens
in the phone browser (a bot cannot join Telegram's own calls, and camera/mic
inside a mini-app is unreliable).

## Setup

1. Message [@BotFather](https://t.me/BotFather) and create a new bot with `/newbot`.
2. Store the token only as a Worker secret, never in code or git:

```bash
wrangler secret put BOT_TOKEN
wrangler secret put APP_URL   # your Khras URL, e.g. https://your-worker.workers.dev
wrangler deploy bot/bot.js
```

3. Point the webhook at the bot worker (insert your token yourself):

```bash
curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<bot-worker>.workers.dev/"
```

4. Add the bot to your group; anyone sending `/new` gets a fresh room link.
