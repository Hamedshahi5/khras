<p align="center"><img src="logo.svg" width="84" height="84" alt="Khras logo"></p>

# خراس (Khras)

«خراس» در گویش سیستانی (زابلی) یعنی گفت‌وگو.

[فارسی](#فارسی) · [English](#english)

## فارسی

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

Worker و Durable Object روی پلن رایگان‌اند. SFU و TURN با هم ماهی ۱۰۰۰ گیگابایت ترافیک خروجی رایگان دارند (برای تماس ۵ نفره‌ی باکیفیت حدود ۱۰۰ ساعت در ماه) و بعد از آن هزینه دارد؛ سقف مصرف داخلی برای جلوگیری از ورود به قسمت پولی در قدم بعدی اضافه می‌شود.

### راه‌اندازی

1. در Cloudflare یک SFU app و (اختیاری) یک کلید TURN بسازید؛ هر دو از بخش Realtime یا API با اجازه‌ی `Calls Write` ساخته می‌شوند.
2. `wrangler.toml.example` را به `wrangler.toml` کپی کنید.
3. کلیدها را فقط به‌صورت secret بگذارید، هرگز داخل کد یا فایل کانفیگ:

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

### وضعیت

- نسخه‌ی SFU ساخته و دیپلوی شده است؛ تست خودکار بالا پاس می‌شود.
- تست صدا و تصویر با دو گوشی واقعی (وای‌فای و اینترنت موبایل، بدون فیلترشکن) هنوز انجام نشده است.
- قدم‌های بعدی: سقف مصرف داخلی، رمز یا تأیید ورود، ربات تلگرام برای فرستادن لینک، کیفیت تطبیقی و اشتراک صفحه.

### الهام و اعتبار

ایده‌ی این پروژه از [meeting.rs](https://github.com/meeting-rs/meeting.rs) الهام گرفته شده است: یک اتاق ملاقات خصوصی WebRTC روی Cloudflare Workers. تماس یک پیاده‌سازی مستقل است (Worker جاوااسکریپتی + Cloudflare Realtime SFU برای تماس گروهی) و هیچ کدی از meeting.rs کپی نشده است. meeting.rs تحت مجوز GPL-3.0 منتشر شده و کد تماس، کار اصلی خودمان و تحت مجوز MIT است.

### مجوز

MIT — [LICENSE](LICENSE). فونت وزیرمتن تحت مجوز OFL-1.1 است.

---

## English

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

The Worker and Durable Object run on the free plan. SFU and TURN share 1,000 GB/month of free egress (roughly 100 hours of five-person high-quality calls) and cost money beyond that; an internal usage cap to stay out of paid territory is a planned next step.

### Setup

1. Create an SFU app and (optionally) a TURN key in Cloudflare; both are created from the Realtime section or the API with the `Calls Write` permission.
2. Copy `wrangler.toml.example` to `wrangler.toml`.
3. Set the keys only as secrets, never in code or config files:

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

### Status

- The SFU version is built and deployed; the automated test above passes.
- Real two-phone audio/video testing (Wi-Fi and mobile data, no VPN) has not been done yet.
- Next steps: internal usage cap, room password or join approval, a Telegram bot to send the invite link, adaptive quality, and screen sharing.

### Inspiration and credit

This project was inspired by [meeting.rs](https://github.com/meeting-rs/meeting.rs) — the idea of a private WebRTC meeting room on Cloudflare Workers. Khras is an independent implementation (a JavaScript Worker + Cloudflare Realtime SFU for group calls), and no code was copied from meeting.rs. meeting.rs is released under GPL-3.0; the Khras code is our own original work under the MIT license.

### License

MIT — [LICENSE](LICENSE). The Vazirmatn font is under the OFL-1.1 license.
