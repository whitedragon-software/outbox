# Outbox

A single-file Cloudflare Worker that sends email through Resend from your own
domains: a compose form (To, CC and BCC) with live HTML preview and file
attachments, a complete send history in D1 with rendered previews and
downloadable attachments, whole-archive search, one-click CSV export and
import, and a usage dashboard that reads live from Resend so the numbers
always match the provider's — plus a database storage meter showing how much
of D1 the archive occupies and how much is left. All four pages share one
dashboard shell — sidebar navigation on desktop, a top bar on mobile — with
a light/dark theme toggle, light by default. Optional password login; the
sending-domain list lives in the database and is managed entirely from the
dashboard.

```
https://outbox.<username>.workers.dev/
```

- `_worker.js`: the Worker. Deploy this file as-is; no build step, no
  dependencies, no schema to run — it creates its own database tables on
  first use.
- `wrangler.jsonc`: config for CLI deploys only, including the D1 binding.
  The dashboard route needs none of it.
- `CHANGELOG.md`: what changed in each build.

---

## Deploy

Paste `_worker.js` into the Worker editor in the Cloudflare dashboard:
create a Worker, replace the boilerplate with the file's contents, then
create the database in the dashboard — Storage & Databases → D1 SQL
Database → Create, the name is up to you — and connect it there: open the
Worker's Settings → Bindings, add a D1 binding named `DB`, and point it at
that database. The binding name must be `DB`; the database itself can be
called anything. Under the same Settings, add the `RESEND_KEY` secret and,
optionally, a `PASSWORD` secret (login screen). Deploy, open the Worker's
URL, go to **Domains**, and add your first sending domain. Done — no
config file, no CLI. The free tier is enough.

Or deploy from the command line with a `wrangler.jsonc` (comments allowed):

```jsonc
{
  "name": "outbox",
  "main": "_worker.js",
  "compatibility_date": "2026-10-01",
  "d1_databases": [
    {
      "binding": "DB",               // the Worker reads this name — keep it
      "database_name": "outbox",     // the database's name as it was created
      "database_id": "00000000-0000-0000-0000-000000000000"  // replace with yours: npx wrangler d1 list
    }
  ]
}
```

The config carries the D1 binding now, so a CLI deploy is self-contained —
no trip through the dashboard's binding settings. Create the database first
(`npx wrangler d1 create outbox`, or reuse one that exists) and put its UUID
into `database_id`; `npx wrangler d1 list` shows the IDs, and
`database_name` must match the database's actual name. `binding` stays `DB` —
the name the Worker reads. If you set the Worker up in the dashboard and
later switch to `wrangler deploy`, fill in that database's ID first: the
config's binding is what a deploy applies.

```
npx wrangler secret put RESEND_KEY
npx wrangler secret put PASSWORD   # optional
npx wrangler deploy
```

Wrangler picks up `wrangler.jsonc` automatically — no flag needed. If you
ever have both a `wrangler.toml` and a `wrangler.jsonc` in the folder,
delete one, or Wrangler will complain about the ambiguity.

Every domain you add must also be verified in Resend (its dashboard,
Domains tab), or sends from it fail.

### Optional: access protection

Two independent mechanisms; either one is enough, and both unset means the
app is open.

**Password (`PASSWORD` secret).** Every page redirects to a login screen.
A correct password sets a signed session cookie — HttpOnly, Secure,
SameSite=Lax, valid 30 days — and returns you to the page you originally
asked for, where the cookie now keeps you signed in as promised (an
earlier build decoded the cookie's signature incorrectly, so no session
ever validated and the login screen looped forever — fixed in this
release). The post-login destination is checked to be a same-site path
(including the backslash trick browsers normalize into `//`, so it can
never redirect off site). The login screen itself gained a show/hide
password toggle and a one-shot submit guard — the button locks the moment
the form is first sent, so a double click cannot post twice — and both
degrade gracefully without JavaScript. The cookie's signing key is
derived from the password, so changing `PASSWORD` immediately logs out
every browser everywhere. A "Log out" link appears in the sidebar.

**Token (`AUTH_TOKEN` secret).** Pages require `?token=…`; API calls
require the `X-Auth-Token` header. Handy for curl and scripts, and for
browsers where cookies get wiped.

| Path | Purpose |
|---|---|
| `/` | Compose form. Open as `/?token=…` when a token is set. |
| `/login` | Password login (only active when `PASSWORD` is set). |
| `/logout` | Clears the session cookie (the sidebar's "Log out" link). |
| `/sent` | History, newest first, with search and an All / Sent / Failed filter; click a message to expand the full body, with a download link for each attachment. |
| `/sent/export` | CSV of the full send history (the "Export CSV" link on `/sent`). |
| `POST /sent/import` | CSV back into the archive (the "Import CSV" button on `/sent`) — adds rows, skips identical ones, never re-sends. |
| `/usage` | Live usage dashboard, read from Resend on every load, plus the database storage meter and its Size limit field. |
| `/domains` | The sending-domain list — add, remove, set the default. |
| `POST /send` | JSON API. Token in the `X-Auth-Token` header, or the session cookie. Optional `attachments` array. |
| `/attachments/:id` | Download one archived attachment (the links on `/sent`). |
| `POST /usage/sync` | Refresh delivery details for the 25 most recent sends. |
| `POST /usage/cap` | Set the database size limit shown on `/usage`: `{"cap":"500 MB"}` — `""` restores the default. |
| `POST /domains/add` | Add a sending domain: `{"domain":"example.com"}`. |
| `POST /domains/remove` | Remove one — the last remaining domain is refused. |
| `POST /domains/default` | Mark a domain as the default. |

Pages take the token via `?token=`; the form and dashboard then pass it
along in the `X-Auth-Token` header automatically, so links between pages
keep working. With `PASSWORD` set and no `AUTH_TOKEN`, the POST endpoints
need the session cookie — programmatic callers must log in first and send
the cookie along. The import form is the one exception: a file upload can't
set headers, so its action carries `?token=` like a page link.

---

## Using it

Open the Worker's URL, fill in the form, send. The "From address" field is
the local part only — the domain comes from your list on the **Domains**
page: the one you marked with *Set default*, or the oldest entry until you
pick one. With more than one domain, a picker appears next to the field;
the final address is shown live in the hint under the field and in the
sidebar. Multiple recipients, comma-separated; optional CC and BCC fields
sit right under it in the same comma-separated form, and empty means they
are simply not sent. Every attempt is logged, including failures with
Resend's error message.

For HTML email, check *Send as HTML* and paste your markup into the message
box, then press **Preview** to see it rendered exactly as the recipient
will — in a sandboxed frame, so scripts never run. *Back to editing*
returns to the source; toggling the HTML checkbox re-renders the preview
live. The preview also works for plain text (shown as it will arrive).

**Add files** under the message box attaches files to the send. One click
opens the file picker; several files can be picked in one go, and picking
again adds to the list instead of replacing it, so files gathered across
several picks all ride along. Each file shows its name and size with a
Remove button, duplicates of files already listed are skipped, and a file
that breaks a cap is refused on the spot with the reason — the caps are 10
files per message, 1.5 MB per file (D1 keeps about 2 MB in one row, so the
cap stays under it) and 25 MB of files per message (Resend's ceiling is 40
MB after base64 encoding, and base64 inflates by a third, so 25 MB raw
stays under it). Sent files are stored with the message in D1 and appear
on `/sent` with a download link each.

**Every file extension is accepted.** Outbox keeps no allowlist or
denylist of its own — the picker and the API take anything. What it does
handle is the blocklist Resend enforces on *sending* (published in their
knowledge base; 89 extensions including `.js`, `.exe`, `.bat`, `.msi`):
mail providers refuse those files as raw attachments, and Gmail or
Outlook block most of them at delivery too. A file with one of those
extensions therefore travels as a zip instead: `script.js` is sent and
archived as `script.js.zip`, with the original `script.js` inside, byte
for byte — the recipient extracts the exact file that was attached. The
compose list marks such files "will be sent as .zip" at pick time, the
confirmation says which files were wrapped, and `/sent` shows the zip's
download link with the original name beside it. If Resend ever refuses a
type that is not on the known list, every remaining raw file is zipped
the same way and the send is retried once before giving up. Zips only
appear for types that would otherwise fail — a `.png` or `.pdf` rides
as-is.

Programmatic use — `text`, `html`, or both (both = HTML with a plain-text
fallback part, which is friendliest to spam filters):

```
curl -X POST https://outbox.<username>.workers.dev/send \
  -H "Content-Type: application/json" \
  -d '{"to":"name@example.com","subject":"Hi",
       "html":"<p>Hello <b>from Outbox</b></p>",
       "text":"Hello from Outbox"}'
```

An optional `from_domain` field selects the sending domain; anything not
on your list is rejected with a 400 naming the allowed domains. Optional
`cc` and `bcc` fields behave exactly like `to` — comma-separated, the same
validation — and are omitted from the payload entirely when empty. The
50-recipient cap counts To, CC and BCC together.

`attachments` in the JSON carries files — an array of objects, each with
a `filename`, a `content_type` and base64-encoded `content`:

```
curl -X POST https://outbox.<username>.workers.dev/send \
  -H "Content-Type: application/json" \
  -d '{"to":"name@example.com","subject":"Report",
       "text":"The report is attached.",
       "attachments":[{"filename":"report.pdf",
                       "content_type":"application/pdf",
                       "content":"JVBERi0xLjcK..."}]}'
```

The same three caps apply — 10 files, 1.5 MB per file, 25 MB decoded in
total — and a send that breaks one is refused before anything is stored.
Any file extension is accepted; extensions on Resend's sending blocklist
(`.js` and the rest) are wrapped in a zip automatically, exactly as the
form does, and the response's `attachments_wrapped` array names the
original files that were substituted. The response's `attachments_saved`
field counts what was stored.

The `/usage` dashboard pulls the most recent sends straight from Resend's
own records, so its counts agree with Resend's dashboard even for emails
sent before the history feature existed — those get back-filled into
`/sent` on the first visit. On `/sent`, HTML messages display as the
rendered preview automatically, with the raw source collapsed under a
*Source* drop-down. The **Export CSV** link on `/sent` downloads the whole
archive — successes and failures both — as `outbox-export-<date>.csv`,
Excel- and Sheets-safe (RFC 4180 quoting, UTF-8 BOM, CRLF).

The same page also shows the database itself: how much of D1 the archive
occupies — attachments plus the text rows, or the real file size when
SQLite's `PRAGMA page_count` and `page_size` answer — measured against a
size limit and shown as used, free and the percentage of the cap, in MB
or GB, with a meter that turns red at 90%. The limit defaults to the
Workers Paid database size of 10 GB; because the Worker cannot tell which
plan you're on, a small **Size limit** field on the same page sets it —
type `500 MB` on the Free plan, or `10 GB`, or a bare number in MB — and
the percentage and free space recompute at once. Clearing the field
restores the default. The value lives in the `settings` table next to the
default domain, so it survives redeploys without any variable.

Search on `/sent` covers the entire archive — not just the newest 200 shown
by default. The box matches case-insensitively against subject, body, To,
CC, BCC, From, Reply-To, Resend ID and the error text, with `%` and `_`
treated as literal characters (no wildcard syntax to learn); the status
select narrows the results to Sent or Failed. A search returns at most 200
rows, with a match count and a *Clear* link above the list. The form is a
plain GET — it works with JavaScript disabled and carries the `?token=`
along in a hidden field — and **Export CSV** always exports everything,
search or not.

Import goes the other way: the **Import CSV** button beside *Export CSV*
posts a file back to `POST /sent/import`. It accepts exactly the export's
format — the same 14 columns in any order, as long as every name is
present — and refuses anything else (a wrong header, a non-CSV file,
anything over 25 MB) before writing a single row. Records already in the
archive are skipped when identical in every content field; a row that
differs in any of them is added, and the CSV's `id` is reused only when it
is still free. Nothing is ever re-sent — importing never calls Resend —
and a result page reports how many rows were imported, skipped or invalid,
with a reason for every rejection. Clicking the button opens the file
picker directly and picking a file submits at once: one click end to end,
with a single inline `onchange` as the only JavaScript.

---

## How it works

**Sending.** Input is validated (recipients — To, CC and BCC under the same
rules and the same combined cap — subject, body, Reply-To) before anything
leaves the Worker; the message must be `text` or `html`. The `from`
address is built as `local@` plus the chosen domain — the picker on the
form, `from_domain` in the API, the default otherwise — with the local part
sanitized and the domain checked against the stored list; Resend's response
is passed through — a 401 means a bad key, a 403 usually means the domain
isn't verified in Resend yet.

**Attachments.** Files are capped and validated before anything is
written — 10 per message, 1.5 MB per file, 25 MB decoded in total — then
stored in the `attachments` table beside the message row (filename,
content type, size, the bytes as a BLOB, the pre-zip name when one was
wrapped, indexed by email) in batches of 50 through `DB.batch`, and
passed to Resend as base64. Every extension is accepted; files whose
extension is on Resend's sending blocklist are wrapped in a stored
(uncompressed) zip first — built by a small dependency-free ZIP writer
inside the Worker, the original file inside byte for byte — and if
Resend still refuses an attachment type, the remaining raw files are
zipped the same way and the send retried once. The table is created by
the same first-use bootstrap as the rest of the schema, so existing
databases pick it up (and the `orig_filename` column) without a manual
migration. Downloads go through `GET /attachments/:id`, authed like the
pages, served with a UTF-8-safe `Content-Disposition` and no caching.
Attachment bytes count toward the storage figure on `/usage`; the CSV
export and import carry no attachment contents — the export keeps its 14
columns, so an export/import round-trip restores the history but not the
files.

**Domains.** The sending-domain list is a D1 table, edited only at
`/domains` — environment variables are never consulted. Add and remove as
you like; the default is whichever domain you mark with *Set default*
(the oldest entry until you pick one, and again if the default is removed).
Removing the last domain is refused. The list only gates what Outbox
offers; verifying a domain with Resend still happens in their dashboard.
Without a DB binding, `/domains` says so, and with no domains configured
the compose page links to `/domains` instead of a dead form — nothing
dead-ends.

**Access.** Optional, two ways: a `PASSWORD` secret gates every page behind
a login screen (signed 30-day session cookie whose key is derived from the
password — rotating it revokes every session at once), and `AUTH_TOKEN`
covers programmatic access (`?token=` on pages, `X-Auth-Token` on POSTs).
Either credential is enough; with neither set, Outbox is open. All secret
comparisons — header token, query token, password, cookie signature — are
constant-time, and a failed login pauses half a second. The post-login
redirect is confined to same-site paths: protocol-relative starts and
backslashes (which browsers read as `/`) are refused, so the `next`
parameter can never be turned into an open redirect.

**History.** Every send attempt — success *and* failure — is written to D1
in the same request. The `emails` table is created automatically on first
use (`CREATE TABLE IF NOT EXISTS`, so it never touches existing data), the
`delivery_status`, `content_type`, `cc_addresses` and `bcc_addresses`
columns are added by `ALTER TABLE` migrations whose "duplicate column"
errors are expected and swallowed, and the same first-use bootstrap creates
the `domains`, `settings` and `attachments` tables. DB writes are wrapped
so a logging failure never turns a delivered email into an error: the form
shows a "could not save to history" warning instead. When both `text` and
`html` are sent, the HTML part is what gets archived. The whole table
exports as CSV from `/sent/export`, authed like the pages so the `?token=`
travels with the link — and imports back the same way at `/sent/import`: a
multipart upload parsed with the same RFC 4180 rules, validated against
the export's 14-column header, and written in batches of 50 through
`DB.batch`. Duplicate protection compares each row's full content —
timestamp, status, delivery status, from, to, cc, bcc, reply-to, subject,
content type, body, error and Resend ID — against the archive (by `id`, by
Resend ID, or by full content when the row carries neither) and against
earlier rows of the same file: only records identical in every field are
skipped, and anything that differs is appended, under a fresh id whenever
the CSV's own id is already taken. Imports only ever add — nothing in the
archive is updated or deleted, Resend is never called, and no schema
change is involved.

**Usage.** `/usage` calls Resend's list endpoint on every page load and
computes all numbers from Resend's own records — the one exception is
"Rejected (worker log)", since sends Resend refused outright never enter
Resend's list. The Worker then reconciles D1 against Resend's list,
importing sends it never logged and refreshing delivery statuses;
reconciliation is best-effort and never blocks the page. If Resend is
unreachable, the page falls back to D1 stats with a red warning naming the
data source. The response shape is handled defensively (`{"data": [...]}` 
or a bare array); if Resend changes it, `/usage` degrades to the fallback
rather than breaking. The storage card is the one number that comes from
D1 rather than Resend: the archive's size against the limit stored in
`settings` — 10 GB by default, settable on the page — shown used, free and
as a percentage, with the meter turning red at 90%.

**Previews.** Both the compose-page preview and the `/sent` history preview
use an iframe with an empty `sandbox` attribute — scripts, forms and
navigation inside the message cannot run. The message body is also
HTML-escaped everywhere it appears outside those frames. Preview panes stay
white in both themes: that is how the recipient sees the message.

**Pages.** All four pages share one dashboard shell: sidebar navigation on
desktop (current page highlighted, configured domains shown at the bottom)
that collapses into a sticky top bar with tab navigation below 860 px, plus
a light/dark theme toggle — light is the default, the choice is remembered
per browser in localStorage, and the system color-scheme preference is
deliberately not auto-detected. Everything is inline in the same file — no
external assets, no client-side dependencies; the icons are inline SVG.
Inline scripts read `DOMAINS` and `TOKEN` from Worker-side interpolations.

---

## Editing and verifying `_worker.js`

The page scripts live inside template literals, so **`node --check` on the
outer file does not validate them.** A syntax error in an inline script
kills that page in the browser while the Worker still deploys clean. The
outer file is also an ES module, so check it as `.mjs`. Always run both:

```
cp _worker.js .check.mjs && node --check .check.mjs && rm .check.mjs

python3 - << 'PY'
import re
src = open('_worker.js').read()
scripts = re.findall(r'<script>\n(.*?)</script>', src, re.DOTALL)
for i, s in enumerate(scripts):
    s = re.sub(r'\$\{[^}]*\}', 'null', s)
    open(f'.page{i}.mjs', 'w').write(s)
print(len(scripts), 'inline scripts extracted')
PY

for f in .page*.mjs; do node --check "$f"; done
rm -f .page*.mjs
```

There are four inline scripts: the shared theme script (it also drives the
login page's toggle — the login form itself is plain HTML, no script), the
compose script, the usage script and the domains script. The `${...}`
substitutions (`DOMAINS`, `TOKEN`) are Worker-side interpolations —
runtime-valid but invalid standalone JavaScript — so the extraction
replaces them with `null` before checking. The import form adds no script
block: its auto-submit is one inline `onchange` attribute.

---

## Quick test checklist

1. Fresh deploy: the compose page points you to `/domains`; add a domain
   there, and the hint under "From address" reads `noreply@<that domain>`
   and updates as you type.
2. Send a test email: green confirmation with a Resend ID.
3. `/sent`: the message is there, newest first; click it — from, to,
   subject and full body render; delivery status appears after a usage sync.
4. `/usage`: the "Sent (per Resend)" count matches the Resend dashboard,
   including emails sent before the history feature existed.
5. Break something on purpose: an unverified domain or bad key shows the
   real Resend error in the form, and the failed attempt is logged in
   `/sent` with a red dot.
6. With `AUTH_TOKEN` set: `/` without a token returns 401; `/?token=…`
   loads and the send button still works; `/sent`, `/usage` and `/domains`
   follow the sidebar links without losing the token.
7. Missing `RESEND_KEY`: a plain-text configuration error, not a 1102
   crash.
8. Check "Send as HTML", paste `<p><b>bold</b> and <i>italic</i></p>`, press
   Preview: the rendered text appears; "Back to editing" returns to the
   source. Send it: the email arrives formatted, and `/sent` shows the
   rendered preview with the source collapsed under the *Source* drop-down.
9. Toggle *Dark mode* (sidebar on desktop, top bar on mobile): every page
   switches theme, the button flips to *Light mode*, and reload keeps the
   choice; rendered email previews stay white either way. Shrink the window
   below ~860 px (or use the browser device toolbar): the sidebar collapses
   into a sticky top bar with Compose / Sent / Usage / Domains tabs, and
   the usage chart scrolls sideways instead of squashing its labels.
10. With `PASSWORD` set: `/` redirects to `/login`; a wrong password shows
    the error and stays put; the right one lands you on the page you
    originally requested; "Log out" (sidebar link) clears the session and
    the next visit redirects again. Change the password and reload — the
    old session is dead.
11. `/domains`: add a second domain — it appears in the compose picker and
    the sidebar footer; press *Set default* on it — it becomes the picker's
    preselection and the domain used when `from_domain` is omitted; remove
    it — gone for good. Try removing the last remaining domain: refused.
    `POST /send` with a `from_domain` not on the list returns a 400 naming
    the allowed domains.
12. `/sent` → *Export CSV*: `outbox-export-<date>.csv` downloads; opening
    it in a spreadsheet shows one row per logged attempt, non-ASCII
    subjects survive intact, failed rows carry Resend's error, and the CC
    and BCC columns close each row. Send a couple more emails and export
    again — the row count grows accordingly.
13. Fill in CC and BCC on the compose form and send: both addresses get
    their copy, `/sent` shows them, and leaving both fields empty behaves
    exactly as before.
14. On `/sent`, type a fragment of an old subject into the search box: it
    turns up even when it falls outside the newest 200 the page shows by
    default, with the match count above the list. Switch the status select
    to *Failed* — only failures match — and a `%` or `_` in the box matches
    literally, not as a wildcard. *Clear* brings back the plain newest-200
    view, and the page looks exactly as it did before searching.
15. `/sent` → *Import CSV*: import the file you just exported — every row
    is skipped as identical and the result page says so. Change one cell
    in one row (a subject word, say) and import again — that row is added
    under a fresh id while the rest are skipped. Try a non-CSV file or a
    renamed column header: refused with a message before anything is
    written, and nothing ever re-sends.
16. Press **Add files** on the compose form and pick two files: both land
    in the list with their sizes; pick one of them again — it is skipped
    as a duplicate, and the first stays put; **Remove** takes a file back
    out. Attach one and send: the email arrives carrying it, `/sent`
    shows it on the message, and the download link saves the original
    bytes.
17. On `/usage`, the storage line reads used, percentage and free against
    the size limit. Type `500 MB` into **Size limit** and save — the
    percentage jumps and the free space shrinks; a bare number counts as
    MB; clearing the field restores the 10 GB default. Try adding a file
    over 1.5 MB: refused at pick time with the reason.
18. Attach a `.js` file: the list marks it "will be sent as .zip"; send —
    the confirmation names it as zipped, the email carries `name.js.zip`,
    and `/sent` shows the download link with "contains name.js" beside it.
    Download it and extract: the original file comes out byte for byte.
    A `.png` attachment, by contrast, rides as-is with no zip note.
19. With `PASSWORD` set, open `/login`: press **Show** and the password
    becomes readable, press **Hide** to mask it again; submit and the
    button locks as "Signing in…" so a double click cannot post twice; a
    wrong password shows the red error above the field; the right one
    lands you on the page you asked for — and reloading it, or visiting
    any other tab, keeps you signed in instead of bouncing back to the
    login screen.

---

## Limitations

- **Without `AUTH_TOKEN` and `PASSWORD`, anyone with the URL can send email
  from your domain through your key.** There is no rate limiting on `/send`.
  Set one of them before sharing the URL.
- The token travels in the query string (`?token=…`), which can land in
  browser history and access logs. Comparisons are constant-time now, but
  the exposure itself remains — prefer `PASSWORD` login in browsers and
  keep `AUTH_TOKEN` for scripts.
- Login has no lockout: the half-second delay on a wrong password slows
  brute force but doesn't stop it. Pick a long password.
- Sessions can't be revoked individually — only all at once, by changing
  `PASSWORD`. The cookie is `Secure`, so over plain HTTP (e.g.
  `wrangler dev`) some browsers won't store it.
- Logging out is a plain GET link, so anything that gets your browser to
  follow a `/logout` link logs you out — an annoyance, not a leak.
- Domains can only be added at `/domains`, which needs the `DB` binding —
  without a database, no domains can be configured and sending is disabled.
  Adding a domain here only puts it on Outbox's list: Resend still has to
  verify it (their dashboard), otherwise you get Resend's 403.
- The CSV export is the D1 archive, not a copy of the original mail:
  bodies are single-part (only the HTML part when both were sent), so the
  file isn't re-importable *as email* — but it does round-trip into the
  archive through *Import CSV*, which restores the rows without re-sending
  anything. The whole table ships in one response, so a very large history
  could hit D1's response-size cap; imports are capped the same way at
  25 MB per file — split larger exports before bringing them back.
- Attachments are capped at 10 files, 1.5 MB each and 25 MB decoded per
  message — the per-file ceiling is what D1 stores in one row, the total
  Resend's 40 MB payload after base64. Files live in the database only:
  the CSV export keeps its 14 columns and carries no attachment contents,
  so an export/import round-trip restores the history but not the files.
  Every extension is accepted, but types on Resend's sending blocklist
  (`.js` among them) travel as a zip with the original inside — the
  substitution is reported in the response and on `/sent`, not optional.
- Import accepts only Outbox's own export format — the same 14 column
  names, header row required. Migrations from other tools mean reworking
  the file into that shape first.
- `/usage` shows the **100 most recent** sends Resend has on record; older
  history is not included (the page says so when it applies). Each page
  view costs one Resend API read, which counts against their rate limits.
- D1 publishes no size API, so the storage figure on `/usage` is the
  Worker's own measurement — the real file size when `PRAGMA page_count`
  and `page_size` answer, an estimate of attachment bytes plus a per-row
  text allowance otherwise. The default cap is the Workers Paid limit of
  10 GB; on the Free plan (500 MB) set **Size limit** on the Usage tab,
  or the percentage reads far lower than reality.
- "Rejected (worker log)" only counts failures *this worker* saw. If the
  same key is used by other apps, their sends appear in the Resend numbers
  but their failures are invisible here.
- No templates, no rich-text editor — HTML is written by hand, and
  nothing sanitizes what you send (it's your own content going to your own
  recipients). `Reply-To` is a single address.
- When both `text` and `html` are sent, only the HTML part is archived.
- At most 50 recipients per send — To, CC and BCC counted together.
- Resend's free plan allows 100 emails/day; the "Last 24 hours" card on
  `/usage` is the number to watch. D1 free-tier row limits are far above
  personal-mail volume.
- History, stats and the domain list reflect one database per environment:
  `wrangler dev` writes to the local D1 copy, production to the remote one.
  Sends made in dev do not appear in the deployed `/sent` (they still show
  in `/usage`, since that reads from Resend), and domain edits made in dev
  don't reach the deployed list.
- Dark mode is a per-browser preference (localStorage): it does not sync
  between devices, and with JavaScript disabled the pages stay light. The
  system color-scheme preference is never auto-detected, so a dark-mode OS
  still gets the light theme until you toggle.
