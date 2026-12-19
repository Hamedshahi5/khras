<p align="center"><img src="logo.svg" width="84" height="84" alt="Khras logo"></p>

# خراس (Khras)

«خراس» در گویش سیستانی (زابلی) یعنی گفت‌وگو.

[فارسی](#فارسی) · [English](#english)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Hamedshahi5/khras)

## فارسی

> **فورک حامد (نسخه‌ی تأیید تلگرامی):** این نسخه بر پایه‌ی [خراس اصلی](https://github.com/SPARKY-CR/khras) (MIT) است و این‌ها را اضافه می‌کند:
> - ورود فقط برای افراد تأییدشده در ربات تلگرام؛ مدیر با دکمه‌ی تأیید/رد در ربات دسترسی می‌دهد (`/users`، `/approve <id>`، `/revoke <id>`) و نشست وب ۳۰ روزه است.
> - مالک ثابت اتاق، بن واقعی با شناسه‌ی تلگرام و رفع بن توسط میزبان، سقف اتمیک ۸ نفر.
> - سقف مصرف وزن‌دار بر اساس نفرات و ویدیوهای فعال (حدود ۵۴۰ گیگابایت) با هشدار ۸۰٪ و توقف سخت.
> - رمزنگاری سرتاسری دوره‌ای چت و رسانه: کلید هر دوره بین مرورگرها با ECDH ردوبدل می‌شود و به سرور نمی‌رسد؛ ورود با کد اتاق تنها کافی است و با هر ورود/خروج کلید می‌چرخد. حالت عادی (بدون رمزنگاری) فقط با انتخاب کاربر و با نشان ⚠️ برای همه است.
> - رمزنگاری سرتاسری انتخابی صدا و تصویر با همان کلید اتاق؛ اگر مرورگر پشتیبانی نکند یا کلید نباشد، صادقانه «حالت عادی» نشان داده می‌شود و کنار اسم افراد رمزنگاری‌شده 🔐 می‌آید.
> - تب‌های «تماس | چت» بالای صفحه: ورود مستقیم به چت اتاق بدون تماس و بدون دوربین/میکروفون، با پیام سیستمی «فلانی به چت پیوست/رفت»؛ کاربر چت‌تنها یک جای از سقف ۸ نفر را می‌گیرد و مصرف SFU ندارد.
> - کادر ورود کد اتاق دیگر، منوی کشویی ☰ زیر لوگو (میکروفون، دوربین، رمزنگاری، تنظیمات اتاق)، عکس پروفایل تلگرام در لابی، و آزادشدن دوربین/میکروفون هنگام بستن صفحه.
> - پیام خصوصی دونفره و پیام صوتی رمزنگاری‌شده داخل چت، نشان تایپ، پاسخ با سوایپ و اسکین نقطه‌ای پخش ویس.
> - حالت بدون توکن ربات: اگر `BOT_TOKEN` تنظیم نشده باشد، Worker توکن را نگه نمی‌دارد و در هر آپدیت تلگرام فقط یک پیام (مهم‌ترین پیام) از طریق پاسخ وبهوک فرستاده می‌شود.
>
> **راه‌اندازی ربات:** در BotFather یک ربات بسازید، `BOT_USERNAME` و `ADMIN_TELEGRAM_ID` (شناسه‌ی عددی تلگرام مدیر) و `APP_URL` را در `wrangler.toml` بگذارید، secretهای `AUTH_SECRET` و `WEBHOOK_SECRET` را با `wrangler secret put` ثبت کنید (`BOT_TOKEN` اختیاری است؛ بدون آن حالت بدون توکن فعال می‌شود)، بعد وبهوک را ست کنید:
> `curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<worker>.workers.dev/telegram/webhook&secret_token=<WEBHOOK_SECRET>"`
> مدیر با اولین `/start` خودکار تأیید می‌شود.

اتاق تماس صوتی و تصویری گروهیِ خودمان روی Cloudflare — بدون حساب، بدون نصب اپ، فقط با یک لینک. رابط کاربری فارسی و انگلیسی دارد.

### چرا؟

سرویس‌های تماس موجودند، اما بعضی جاها فیلترند و تماسشان فیلترشکن می‌خواهد. تماس روی Cloudflare برگزار می‌شود که فیلتر نیست؛ پس برای ورود به تماس فیلترشکن لازم نیست. جزئیات و دلیل‌ها در [سند معماری](ARCHITECTURE.md) است.

### چطور کار می‌کند؟

| بخش | کارش |
|---|---|
| صفحه‌ی اتاق | فارسی/انگلیسی، سبک AMOLED (مشکی واقعی؛ ویدیو برجسته می‌شود و باتری گوشی‌های OLED کمتر مصرف می‌شود)، تمام‌صفحه با دکمه‌های شناور و تصویر خودت کوچک در گوشه؛ منوی اشتراک‌گذاری داخل تماس با کیو‌آر کدِ ساخته‌شده روی خود گوشی (بدون سرویس بیرونی)، کپی لینک و کد اتاق |
| Worker | صفحه، اجازه‌ی ورود و صحبت با SFU از طرف مرورگر؛ کلید محرمانه هرگز به مرورگر نمی‌رسد |
| Durable Object | یک نمونه برای هر اتاق: حضور، اسم‌ها، سقف ۸ نفر، معرفی trackها |
| Cloudflare Realtime SFU | مرکز تماس؛ هر گوشی صدا و تصویرش را یک بار می‌فرستد و SFU برای بقیه پخش می‌کند |
| Cloudflare Realtime TURN | راه پشتیبان برای شبکه‌هایی که اتصال مستقیم را نمی‌گذارند؛ اعتبار کوتاه‌عمر از طرف Worker صادر می‌شود |

ورود فقط با لینک اتاق است؛ کد اتاق تصادفی و حدس‌نزدنی ساخته می‌شود. هر نفر بعد از ورود یک توکن کوتاه‌عمر می‌گیرد و فراخوانی‌های API فقط با همان توکن پذیرفته می‌شوند.

### رایگان ماندن

Worker و Durable Object روی پلن رایگان‌اند. SFU و TURN با هم ماهی ۱۰۰۰ گیگابایت ترافیک خروجی رایگان دارند (برای تماس ۵ نفره‌ی باکیفیت حدود ۱۰۰ ساعت در ماه) و بعد از آن هزینه دارد؛ سقف مصرف داخلی (حدود ۱۷٬۰۰۰ دقیقه‌ی شرکت‌کننده در ماه، تقریباً ۷۶۵ گیگابایت) پیش از رسیدن به قسمت پولی، اتاق تازه را می‌بندد.

### راه‌اندازی

سه راه، از راحت به فنی:

**راه ۱ — دکمه‌ی یک‌کلیکی (راحت‌ترین):** دکمه‌ی «Deploy to Cloudflare» بالای همین صفحه را بزنید، وارد حساب رایگان Cloudflare خودتان شوید و تأیید کنید. فقط یک قدم دستی می‌ماند: صفحه‌ی راه‌اندازی از شما چهار مقدار می‌خواهد که باید از داشبورد Cloudflare بگیرید و همان‌جا بچسبانید:

| مقدار | از کجا؟ |
|---|---|
| `SFU_APP_ID` و `SFU_APP_SECRET` | داشبورد Cloudflare ← بخش **Realtime** ← ساخت SFU app؛ شناسه و کلید محرمانه همان‌جا نشان داده می‌شود (کلید فقط یک بار دیده می‌شود) |
| `TURN_KEY_ID` و `TURN_KEY_SECRET` (اختیاری ولی پیشنهادی) | همان بخش **Realtime** ← ساخت TURN key |

**راه ۲ — اسکریپت خودکار (یک دستور):** خودش SFU app و کلید TURN می‌سازد، دیپلوی می‌کند و لینک آماده را نشان می‌دهد. فقط یک توکن API کلادفلر با کمترین اجازه‌ها لازم دارد (Workers Scripts: Edit، ‏Cloudflare Realtime: Edit، ‏Account Settings: Read):

```bash
git clone https://github.com/Hamedshahi5/khras && cd khras
./setup.sh
```

**راه ۳ — دستی:** کلیدها را فقط به‌صورت secret بگذارید، هرگز داخل کد یا فایل کانفیگ:

```bash
wrangler secret put SFU_APP_ID
wrangler secret put SFU_APP_SECRET
wrangler secret put TURN_KEY_ID       # اختیاری
wrangler secret put TURN_KEY_SECRET   # اختیاری
wrangler deploy
```

### تست

```bash
node test/sfu.mjs https://<your-worker>.workers.dev
```

تست، صفحه، ورود دو کلاینت به اتاق، احراز هویت API، گرفتن ICE (شامل TURN) و ساخت session واقعی روی SFU را بررسی می‌کند. صدا و تصویر واقعی فقط با گوشی واقعی قابل تست است.

### امکانات

| امکان | توضیح |
|---|---|
| لابی پیش از ورود | پیش‌نمایش محلی و کلید میکروفون/دوربین؛ تصویر خودکار فرستاده نمی‌شود و فقط با روشن کردن دوربین منتشر می‌شود |
| چت داخل تماس | با نشان پیام خوانده‌نشده و تاریخچه‌ی همان اتاق (حداکثر ۱۰۰ پیام؛ با خالی شدن اتاق پاک می‌شود) |
| اشتراک صفحه | با چیدمان برجسته (spotlight)؛ روی مرورگر گوشی که پشتیبانی نکند صادقانه گفته می‌شود |
| واکنش و دست بلند کردن | ایموجی شناور روی کاشی هر نفر |
| گوینده‌ی فعال | حلقه‌ی کهربایی دور کاشی کسی که حرف می‌زند |
| فقط صدا (کم‌مصرف) | تصویر نه فرستاده می‌شود نه گرفته |
| چرخوندن دوربین | جلو/پشت بدون قطع تماس |
| اتصال دوباره‌ی خودکار | قطع شدن شبکه، ورود دوباره به همان اتاق |
| کنترل میزبان | سازنده‌ی اتاق میزبان است: تنظیمات پیش از ورود (قفل، حداکثر نفرات، چت)، قفل و بیرون کردن و واگذاری میزبانی؛ غیرمیزبان کنترل‌ها را نمی‌بیند و اگر میزبان بدون واگذاری برود، قدیمی‌ترین عضو میزبان می‌شود |
| PWA | قابل نصب روی گوشی؛ فقط پوسته‌ی برنامه کش می‌شود، نه رسانه و API |

### امنیت

- session هر نفر به خودش و اتاقش قفل است؛ انتشار فقط روی session خودت و اشتراک فقط روی trackهای اعلام‌شده‌ی همان اتاق ممکن است. نام trackها را سرور می‌سازد.
- کد اتاق فقط ساخته‌شده و حداقل ۱۰ حرفی پذیرفته می‌شود؛ اتاق خالی بعد از مدتی منقضی می‌شود.
- سقف مصرف داخلی ماهانه پیش از رسیدن به ترافیک پولی، ورود تازه را می‌بندد؛ محدودیت نرخ ورود و API بر اساس IP و اتاق.
- توکن ورود ۶ ساعت اعتبار دارد و در هدر `Authorization: Bearer` فرستاده می‌شود؛ اعتبار TURN یک ساعت است.
- هدرهای امنیتی: CSP، `frame-ancestors 'none'`، `Referrer-Policy: no-referrer`، `nosniff` و Permissions-Policy محدود به خود سایت.
- چت فقط به‌صورت متن نمایش داده می‌شود (بدون اجرای HTML) و سقف طول و نرخ دارد.

### وضعیت

- نسخه‌ی SFU ساخته و دیپلوی شده است؛ تست خودکار بالا پاس می‌شود.
- تست صدا و تصویر با دو گوشی واقعی (وای‌فای و اینترنت موبایل، بدون فیلترشکن) هنوز انجام نشده است.
- ربات تلگرام برای فرستادن لینک در پوشه‌ی `bot/` آماده است و فقط به توکن BotFather نیاز دارد.
- قدم‌های بعدی: رمز یا تأیید ورود و کیفیت تطبیقی.

### الهام و اعتبار

ایده‌ی این پروژه از [meeting.rs](https://github.com/meeting-rs/meeting.rs) الهام گرفته شده است: یک اتاق ملاقات خصوصی WebRTC روی Cloudflare Workers. تماس یک پیاده‌سازی مستقل است (Worker جاوااسکریپتی + Cloudflare Realtime SFU برای تماس گروهی) و هیچ کدی از meeting.rs کپی نشده است. meeting.rs تحت مجوز GPL-3.0 منتشر شده و کد تماس، کار اصلی خودمان و تحت مجوز MIT است.

### مجوز

MIT — [LICENSE](LICENSE). فونت وزیرمتن تحت مجوز OFL-1.1 است.

---

## English

> **Hamed's fork (Telegram-approved):** based on the [original Khras](https://github.com/SPARKY-CR/khras) (MIT), adding:
> - Sign-in only for people approved in the Telegram bot; the admin approves/rejects with inline buttons (`/users`, `/approve <id>`, `/revoke <id>`); web sessions last 30 days.
> - Fixed room owner, real bans by Telegram id with host unban, atomic 8-person cap.
> - Weighted usage cap based on peers and active video (~540 GB) with an 80% warning and hard stop.
> - Epoch-based end-to-end encrypted chat and media: each epoch key is exchanged between browsers via ECDH and never reaches the server; the room code alone is enough to join, and the key rotates on every join/leave. Normal (unencrypted) mode is explicit opt-in, badged ⚠️ for everyone.
> - Optional end-to-end audio/video encryption using the same room key; if the browser lacks support or the key is missing, the UI honestly shows normal mode, and encrypted participants get a 🔐 badge.
> - Call | Chat tabs: join the room chat directly without a call and without camera/mic, with "joined/left the chat" system lines; a chat-only user takes one of the 8 room slots and uses no SFU egress.
> - Room-code entry, a ☰ drawer under the logo (mic, camera, encryption, room settings), Telegram profile photo in the lobby, and camera/mic release when the page closes.
> - Pairwise private messages and encrypted voice messages in chat, typing indicator, swipe-to-reply, and a minimal dot voice-player skin.
> - Tokenless bot mode: with no `BOT_TOKEN` set, the Worker never stores the bot token and each Telegram update delivers only one message (the most important one) via the webhook response.
>
> **Bot setup:** create a bot in BotFather, set `BOT_USERNAME`, `ADMIN_TELEGRAM_ID` (the admin's numeric Telegram id) and `APP_URL` in `wrangler.toml`, store `AUTH_SECRET` and `WEBHOOK_SECRET` with `wrangler secret put` (`BOT_TOKEN` is optional; without it, tokenless mode is used), then set the webhook:
> `curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<worker>.workers.dev/telegram/webhook&secret_token=<WEBHOOK_SECRET>"`
> The admin is auto-approved on their first `/start`.

"Khras" means "conversation" in the Sistani (Zaboli) dialect.

Our own group audio/video call room on Cloudflare — no account, no app install, just a link. The UI is available in Persian and English.

### Why?

Call services already exist, but in some places they are filtered and need a VPN to work. Khras runs on Cloudflare, which is not filtered, so joining a call needs no VPN. Details and reasoning are in the [architecture document](ARCHITECTURE.md) (Persian).

### How it works

| Part | Role |
|---|---|
| Room page | Persian/English, AMOLED style (true black; video stands out and OLED phones use less battery), full-screen with floating controls and a small self-view in the corner; in-call share menu with a QR code generated on the phone itself (no external service), copy link and room code |
| Worker | Serves the page, authorizes entry, and talks to the SFU on the browser's behalf; the secret key never reaches the browser |
| Durable Object | One instance per room: presence, names, 8-person cap, published-track announcements |
| Cloudflare Realtime SFU | The call center; each phone sends its audio/video once and the SFU distributes it to everyone else |
| Cloudflare Realtime TURN | Fallback for networks that block direct connections; short-lived credentials are issued by the Worker |

Entry is by room link only; the room code is random and hard to guess. After joining, each person gets a short-lived token, and API calls are accepted only with that token.

### Staying free

The Worker and Durable Object run on the free plan. SFU and TURN share 1,000 GB/month of free egress (roughly 100 hours of five-person high-quality calls) and cost money beyond that; an internal usage cap (~17,000 participant-minutes/month, roughly 765 GB) stops new rooms before paid territory.

### Setup

Three ways, easiest first:

**Way 1 — one-click button (easiest):** click "Deploy to Cloudflare" at the top of this page, sign in to your free Cloudflare account, and confirm. One manual step remains: the setup page asks for four values you copy from the Cloudflare dashboard:

| Value | Where from? |
|---|---|
| `SFU_APP_ID` and `SFU_APP_SECRET` | Cloudflare dashboard → **Realtime** → create an SFU app; the ID and secret are shown there (the secret only once) |
| `TURN_KEY_ID` and `TURN_KEY_SECRET` (optional, recommended) | Same **Realtime** section → create a TURN key |

**Way 2 — automatic script (one command):** creates the SFU app and TURN key, deploys, and prints your ready URL. Needs a Cloudflare API token with least-privilege permissions only (Workers Scripts: Edit, Cloudflare Realtime: Edit, Account Settings: Read):

```bash
git clone https://github.com/Hamedshahi5/khras && cd khras
./setup.sh
```

**Way 3 — manual:** set the keys only as secrets, never in code or config files:

```bash
wrangler secret put SFU_APP_ID
wrangler secret put SFU_APP_SECRET
wrangler secret put TURN_KEY_ID       # optional
wrangler secret put TURN_KEY_SECRET   # optional
wrangler deploy
```

### Test

```bash
node test/sfu.mjs https://<your-worker>.workers.dev
```

The test checks the page, two clients joining a room, API authentication, ICE retrieval (including TURN), and creating a real SFU session. Real audio/video can only be tested on real phones.

### Features

| Feature | What it does |
|---|---|
| Pre-join lobby | Local preview with mic/camera toggles; video is never sent automatically and publishes only when you turn the camera on |
| In-call chat | Unread badge plus room history (last 100 messages; deleted when the room empties) |
| Screen sharing | Spotlight layout; honestly reported as unsupported where the phone browser lacks it |
| Reactions and raise hand | Floating emoji on each person's tile |
| Active speaker | Amber ring around whoever is talking |
| Audio only (data saver) | Video is neither sent nor received |
| Camera flip | Front/back without dropping the call |
| Auto-reconnect | Network drops rejoin the same room |
| Host controls | The room creator is host: pre-join settings (lock, max participants, chat), lock, remove and hand over host; non-hosts never see the controls, and if the host leaves without handing over, the longest-present member becomes host |
| PWA | Installable; only the app shell is cached, never media or API |

### Security

- Each person's SFU session is locked to them and their room; publishing is allowed only on your own session and subscribing only to tracks announced in the same room. Track names are generated by the server.
- Only generated room codes of 10+ characters are accepted; empty rooms expire.
- An internal monthly usage cap stops new rooms before paid egress; join and API rate limits per IP and per room.
- Join tokens last 6 hours and travel in the `Authorization: Bearer` header; TURN credentials last 1 hour.
- Security headers: CSP, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `nosniff`, and a self-only Permissions-Policy.
- Chat renders as text only (no HTML execution) with length and rate caps.

### Status

- The SFU version is built and deployed; the automated test above passes.
- Real two-phone audio/video testing (Wi-Fi and mobile data, no VPN) has not been done yet.
- The Telegram invite bot is ready in `bot/` and only needs a BotFather token.
- Next steps: room password or join approval, and adaptive quality.

### Inspiration and credit

This project was inspired by [meeting.rs](https://github.com/meeting-rs/meeting.rs) — the idea of a private WebRTC meeting room on Cloudflare Workers. Khras is an independent implementation (a JavaScript Worker + Cloudflare Realtime SFU for group calls), and no code was copied from meeting.rs. meeting.rs is released under GPL-3.0; the Khras code is our own original work under the MIT license.

### License

MIT — [LICENSE](LICENSE). The Vazirmatn font is under the OFL-1.1 license.
