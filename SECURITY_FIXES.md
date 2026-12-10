# edukidvision.ro security fixes: task brief for Claude Code

Source: security test run on 2026-12-08 (41 read-only checks: 24 passed, 7 failed, 3 need attention, 7 not run).
Dashboard: https://claude.ai/artifact/VGwgvoZ8tiUNTu4bzQRkxg

## Context for Claude Code

- **Stack (observed from outside):** Node.js + Express. Express's default `Cannot GET /x` 404 page appears, and the security headers match `helmet` defaults. Served behind Cloudflare. Static assets are in `/images/`, `/js/main.js`. Email is Google Workspace.
- **Routes seen:** `/`, `/noutati`, `/noutati/:slug`, `/cursuri/copii/:course`, `/cursuri/adulti/engleza`, `/politica-cookies`, `/cambridge/`, `POST /contact` (JSON from `js/main.js`), `GET/POST /admin/login`, `/admin/posts` (redirects to login when there's no session).
- **Contact form fields:** `name`, `email`, `phone`, `age`, `course` (select), `message`. Parents' personal data plus a child's age, so treat it as sensitive (GDPR).
- **Rules:**
  - Don't change page content, routes or styling except where a task says to.
  - Keep Google Analytics, the Google Maps embed and the YouTube embeds working.
  - Find where `helmet` is configured, where the Express app is created, and the `/contact` and `/admin/login` handlers before editing.
  - Make each task a separate commit.

---

## Code tasks (in priority order)

### 1. Protect the admin login from brute force (HIGH)
**Finding:** `/admin/login` is public, has no CAPTCHA, and no rate limit was visible. Lockout was not tested.

**Do:**
- Add `express-rate-limit` on `POST /admin/login`: 5 attempts per 15 minutes per IP. Return 429 with a generic message.
- The app is behind Cloudflare, so the client IP is `req.headers['cf-connecting-ip']`. Use it in `keyGenerator`, falling back to `req.ip`. Set `app.set('trust proxy', 1)` only if `req.ip` is used anywhere else.
- After 10 failed attempts for one username within an hour, lock that username for 15 minutes. In-memory is fine if there's a single process; leave a note otherwise.
- Wrong username and wrong password must give the same error message and take about the same time. Always run the password hash compare, even when the user doesn't exist.
- If the login form doesn't send a CSRF token, make sure the session cookie is `SameSite=Lax` or `Strict` (see task 3).

**Acceptance:** the 6th bad login within 15 minutes from one IP returns 429, and a valid login still works.

### 2. Add anti-bot protection and server-side validation to `POST /contact` (MEDIUM)
**Finding:** no CAPTCHA, honeypot or CSRF token. The browser only checks that fields aren't empty, and the server side wasn't tested.

**Do:**
- **Cloudflare Turnstile:**
  - Add the widget to `#contactForm`. Script: `https://challenges.cloudflare.com/turnstile/v0/api.js`.
  - Send the token with the JSON body from `js/main.js`.
  - On the server, verify it with `POST https://challenges.cloudflare.com/turnstile/v0/siteverify` (`secret`, `response`, `remoteip`).
  - Read `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET` from env. Never hard-code them; add both to `.env.example`.
  - Update the CSP: allow `https://challenges.cloudflare.com` in `script-src` and `frame-src`.
- **Honeypot:** add a hidden `website` field. If it's filled, return 200 and discard the submission.
- **Rate limit:** 5 submissions per IP per hour, using `cf-connecting-ip`.
- **Server-side validation** (reject with 400 and a Romanian error message the existing toast can show):
  - Body size: `express.json({ limit: '10kb' })` on this route.
  - `email` must be a valid address with no `\r` or `\n`. Reject any CR/LF in every field, which blocks email header injection.
  - Length limits: `name` ≤ 100, `phone` ≤ 20 (digits, spaces, `+`), `age` ≤ 3 digits, `message` ≤ 2000.
  - `course` must be one of the select's option values.
- **Email-injection check:** if a notification email is sent, user values must never go into headers (To, From, Subject, Reply-To) unsanitised. HTML-escape every value in an HTML email body.
- **Admin XSS check:** if submissions are shown anywhere in `/admin`, make sure they're rendered escaped, never as raw HTML.
- Update `js/main.js` to show the server's error message when the response is not ok.

**Acceptance:**
- A request without a valid Turnstile token gets 400.
- `email: "a@b.ro\r\nBcc: x@y.z"` gets 400.
- A 200 KB message gets 413 or 400.
- The 6th submission within an hour gets 429.
- A normal submission still works.

### 3. Session cookie flags (MEDIUM, verify)
Not checkable from outside. Find the session or auth cookie config and make sure it has `httpOnly: true`, `secure: true`, `sameSite: 'lax'` (or `'strict'` if the admin never arrives from external links), and a sensible `maxAge`. The session secret must come from env.

### 4. Remove `'unsafe-inline'` from the script CSP (MEDIUM)
**Finding:** `script-src`, `script-src-elem` and `script-src-attr` allow `'unsafe-inline'`, so an injected script would still run.

**Do:**
- Generate a per-request nonce: `res.locals.cspNonce = crypto.randomBytes(16).toString('base64')`.
- Pass it to helmet: `scriptSrc: ["'self'", (req, res) => \`'nonce-${res.locals.cspNonce}'\`, ...existing hosts]`.
- Add `nonce="..."` to every inline `<script>` in the templates or HTML, including the gtag snippet.
- Move inline `onclick=` and other `on*=` handlers into `/js` files with `addEventListener`. Then set `scriptSrcAttr: ["'none'"]`.
- Leave `style-src 'unsafe-inline'` alone (low risk).
- If pages are plain static HTML with no templating, move the inline scripts into `/js/*.js` files instead and drop `'unsafe-inline'`.

**Acceptance:**
- No CSP errors in the browser console on `/`, `/noutati`, a news article, a course page, `/admin/login`, and the admin pages after login.
- Google Analytics still sends.
- The contact form, map and YouTube embeds still work.

### 5. Custom 404 and error handler (LOW)
**Finding:** 404s show Express's default `Cannot GET /path` page, which reveals the framework.

**Do:**
- Add a final `app.use((req, res) => res.status(404)...)` that renders a branded 404 page in the site's style, in Romanian, with a link home.
- Add an error handler `(err, req, res, next)` that logs the error server-side and returns a generic 500 page. Never send `err.stack` to the client.

**Acceptance:** `/does-not-exist` returns 404 without the text "Cannot GET".

### 6. Add a Permissions-Policy header (LOW)
helmet doesn't set this header, so add a small middleware:

`Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()`

Check that the YouTube and Google Maps embeds still work.

---

## Manual tasks (not code: Cloudflare and DNS dashboards)

Claude Code can't do these from the repo. Do them by hand.

| Priority | Task | Where |
|---|---|---|
| **HIGH** | SPF: add TXT on `@` with `v=spf1 include:_spf.google.com -all` (add other senders, such as a mailing service, if you use any) | Cloudflare > DNS |
| **HIGH** | DMARC: add TXT on `_dmarc` with `v=DMARC1; p=quarantine; rua=mailto:<your-address>@edukidvision.ro`. Move to `p=reject` after 2–4 weeks of clean reports | Cloudflare > DNS |
| MEDIUM | Put `/admin*` behind Cloudflare Access (Zero Trust, free up to 50 users): one-time PIN to your email only | Cloudflare > Zero Trust > Access |
| MEDIUM | WAF rate-limiting rule: `POST /admin/login` and `POST /contact`, 5 requests per minute per IP, then block | Cloudflare > Security > WAF |
| MEDIUM | Turn on 2FA for the admin account (if the app supports it), the Cloudflare account, the Google Workspace admin, and the .ro registrar account | Each service |
| MEDIUM | Set minimum TLS to 1.2 and SSL mode to **Full (strict)** | Cloudflare > SSL/TLS |
| LOW | CAA records for `letsencrypt.org`, `pki.goog`, `digicert.com`, `ssl.com` | Cloudflare > DNS |
| LOW | Enable DNSSEC, then add the DS record at the .ro registrar | Cloudflare > DNS > Settings |
| LOW | Firewall the origin server so it only accepts Cloudflare IPs (prevents bypassing the WAF) | Hosting provider |

---

## Verification

After deploying:

1. Re-run the suite (`edukid-security-tests.zip`): `pytest -m "high or medium"`.
2. Test the form against **staging**: `ALLOW_FORM_SUBMIT=1 CONTACT_ENDPOINT=/contact CONTACT_JSON=1 TARGET=https://<staging> pytest tests/test_contact_form.py`.
3. Check DNS: `dig TXT edukidvision.ro` and `dig TXT _dmarc.edukidvision.ro`, or https://mxtoolbox.com/dmarc.aspx.
4. Ask Claude to re-run the browser checks and update the dashboard.
