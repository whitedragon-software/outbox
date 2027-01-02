# Outbox

A single-file Cloudflare Worker that sends email through Resend from your own
domains: a compose form (To, CC and BCC) with live HTML preview and file
attachments of any type, a complete send history in Neon Postgres with
rendered previews, and a complete mailbox — receiving (incoming mail for
your domains lands in an inbox), replies that stay in the same thread,
starred mail, drafts, archive, spam, trash, custom folders and labels,
and a Settings hub for appearance, time and domains. The layout follows
ProtonMail and Outlook: land on the Inbox, write with a floating New
message composer, pick folders from the sidebar, adjust everything under
the gear in the top bar. all in a ProtonMail-style
interface with a dark sidebar, purple accents and the Inter typeface.
and downloadable attachments, whole-archive search, one-click CSV export and
import, an Automation tab — mailing lists plus scheduled sends ("every
Wednesday at 09:00, my timezone", or "every 6 hours" on a custom
interval) fired by a Cloudflare cron trigger — and a
usage dashboard that reads live from Resend so the numbers always match the
provider's, with a database storage meter showing how much of the Neon
database the archive
occupies and how much is left. All five pages share one redesigned dashboard
shell — sidebar navigation on desktop, a top bar on mobile — with a
light/dark theme toggle, light by default. Optional password login; the
sending-domain list lives in the database and is managed entirely from the
dashboard.

```
https://outbox.<username>.workers.dev/
```

- `_worker.js`: the Worker. Deploy this file as-is; no build step, no
  dependencies, no schema to run — it creates its own database tables on
  first use.
- `wrangler.jsonc`: config for CLI deploys only. The dashboard route
  needs none of it — even the database lives behind a secret now.
- `CHANGELOG.md`: what changed in each build.

---

## Deploy

Set up the database first. Create a free account at [neon.tech](https://neon.tech),
create a project, and copy the Postgres connection string it shows —
`postgresql://user:password@ep-xxxx.region.aws.neon.tech/neondb?sslmode=require`.
That string **is** the database credential, and it goes into the Worker as
the `NEON_KEY` secret — set exactly like `RESEND_KEY`.

Two things it is **not**: the Neon *API key* (`napi_…`, from the Neon
account settings) and a bare host. Neither carries the endpoint, the
credentials and the database name, so neither can open the database. And
if the connection string you copied names no database (no `/neondb` part),
set the optional **`NEON_DATABASE`** variable to the database name — Neon's
default is `neondb` — and the Worker completes the string itself.

If the database is ever unreachable or a secret is misconfigured, the
Worker answers with a plain-text page carrying the exact error — which
endpoint it tried, what Neon replied, what to check — never Cloudflare's
bare "Error 1101". Re-copy the connection string from Neon
(Project → Dashboard → Connection string) if the guidance points at
`NEON_KEY`.

Paste `_worker.js` into the Worker editor in the Cloudflare dashboard:
create a Worker, replace the boilerplate with the file's contents, then
open Settings → Variables and Secrets and add **`NEON_KEY`** as a *Secret*
with the Neon connection string as its value. Add the `RESEND_KEY` secret
and, optionally, a `PASSWORD` secret (login screen) the same way. For the
Automation tab, add a cron trigger on the same page: Settings → Trigger
events → Cron triggers → `* * * * *` (every minute — the scheduled-send
engine checks its schedules on each tick). Deploy, open the Worker's URL,
go to **Domains**, and add your first sending domain. Done — no config
file, no CLI, no Cloudflare database to create: the schema builds itself
in Neon on first use. The Neon free tier is enough.

For production volumes, Neon's pooled connection string (the one with
`-pooler` in the host) works unchanged — Outbox talks HTTP to Neon's SQL
endpoint, not raw TCP, so there are no connection limits to manage.

Or deploy from the command line with a `wrangler.jsonc` (comments allowed):

```jsonc
{
  "name": "outbox",
  "main": "_worker.js",
  "compatibility_date": "2026-10-01",
  "triggers": {
    "crons": ["* * * * *"]           // fires the Automation engine every minute
  }
}
```

The config carries no database binding at all now — the connection string
travels as the `NEON_KEY` secret, set once before the first deploy:

```
npx wrangler secret put NEON_KEY    # paste the Neon connection string
npx wrangler secret put RESEND_KEY
npx wrangler secret put PASSWORD    # optional
npx wrangler deploy
```

`NEON_DATABASE` (optional, a plain Variable is fine) is the only other
database knob: the Neon database name — `neondb` unless you created
another one — used when the connection string carries no database part.

`npx wrangler secret put` prompts for the value; paste the connection
string from the Neon dashboard. If you set the Worker up in the dashboard
and later switch to `wrangler deploy`, the secrets and the cron trigger you
made there stay put — the config only adds the cron trigger formally.

Wrangler picks up `wrangler.jsonc` automatically — no flag needed. The
config's `triggers.crons` entry registers the every-minute cron trigger the
Automation tab needs; a dashboard-only deploy registers it through
Settings → Trigger events instead. If you ever have both a `wrangler.toml`
and a `wrangler.jsonc` in the folder, delete one, or Wrangler will complain
about the ambiguity.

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
never redirect off site). The login screen's show/hide password toggle
and one-shot submit guard — the button locks the moment the form is first
sent, so a double click cannot post twice — are wired by event
delegation, which fixes an earlier build where both were attached before
the form existed in the page and clicking "Show" silently did nothing;
both still degrade gracefully without JavaScript. The cookie carries
`Secure` only when the app is actually served over https, so a correct
password now keeps you logged in on plain-HTTP origins too (`wrangler
dev`, http previews) instead of looping back to the login screen. The
cookie's signing key is derived from the password, so changing
`PASSWORD` immediately logs out every browser everywhere. A "Log out"
link appears in the sidebar.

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
| `/automation` | Mailing lists and scheduled sends — create lists, manage members, set up daily / weekly / monthly sends, run one now, pause or delete. |
| `POST /lists/add` | Create a mailing list: `{"name":"Weekly Digest"}`. |
| `POST /lists/remove` | Delete a list and its members — refused while a schedule still targets it. |
| `POST /lists/members/add` | Bulk-add members: `{"list_id":1,"emails":"a@b.com, c@d.com"}` (commas, semicolons or newlines). |
| `POST /lists/members/remove` | Remove one member by row id. |
| `/lists/:id/export` | CSV of one list's members (the "Export CSV" link). |
| `POST /automation/add` | Create a scheduled send (name, recipients, subject, body, from fields, schedule). |
| `POST /automation/update` | Edit one — the full form, or just `{"id":1,"active":0}` to pause. |
| `POST /automation/remove` | Delete a scheduled send. |
| `POST /automation/run` | Run one right now — a manual test send that never disturbs the schedule. |
| `POST /send` | JSON API. Token in the `X-Auth-Token` header, or the session cookie. Optional `attachments` array. |
| `/attachments/:id` | Download one archived attachment (the links on `/sent`). |
| `POST /usage/sync` | Refresh delivery details for the 25 most recent sends. |
| `POST /usage/cap` | Set the database size limit shown on `/usage`: `{"cap":"500 MB"}` — `""` restores the default. |
| `GET /inbox` | The Inbox page; `?thread=<id>` opens one conversation. |
| `GET /inbox/unread` | `{unread: n}` for the sidebar badge. |
| `POST /inbox/reply` | Reply within a thread: `{"thread":id,"name":"Your name","body":"…"}` — threading headers set, signature appended. |
| `POST /inbox/remove` | Move a whole thread to the trash: `{"thread":id}`. |
| `POST /inbox/restore` | Restore a trashed thread: `{"thread":id}`. |
| `POST /inbox/flag` | Thread-wide flags: `{"thread":id,"action":"star"\|"unstar"\|"archive"\|"spam"\|"trash"\|"inbox"\|"purge"\|"label"\|"unlabel","label":id}`. |
| `POST /inbox/draft` | Save a draft: `{"id"?,"to","subject","body"}` — an existing `id` updates it. |
| `POST /inbox/draft/delete` | Delete a draft: `{"id":id}`. |
| `GET /compose/modal` | The composer fragment the New message button loads. |
| `GET /settings` | The settings hub; `?s=appearance\|time\|domains\|labels` picks the section. |
| `POST /settings/appearance` | Save theme + accent: `{"theme":"dark","accent":"teal"}`. |
| `POST /settings/prefs` | Save time format + timezone: `{"time_format":"12h","display_timezone":"Asia/Shanghai"}`. |
| `POST /settings/labels/create` | Create a folder or label: `{"name","color","kind":"folder"\|"label"}`. |
| `POST /settings/labels/remove` | Delete one and un-tag its mail: `{"id":id}`. |
| `POST /inbox/purge` | Delete a trashed thread forever: `{"thread":id}`. |
| `GET /inbox/export` | CSV of every received message and reply, trashed ones included (a folder column marks where each lives). |
| `POST /settings/signature` | Save the signature template (`""` restores the default). |
| `email()` handler | Not an HTTP route — Cloudflare Email Routing invokes it for every inbound message. |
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
files per message, 10 MB per file and 25 MB of files per message. Postgres
on Neon has no practical per-row size limit (large values spill to TOAST),
so the caps follow Resend instead: its ceiling is 40 MB per message after
base64 encoding, and base64 inflates by a third, so 25 MB raw stays safely
under it. Sent files are stored with the message in the database
and appear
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

The same three caps apply — 10 files, 10 MB per file, 25 MB decoded in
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

The same page also shows the database itself: how much of the Neon
database the archive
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

## Automation

The **Automation** tab is two tools on one page: mailing lists and
scheduled sends. Everything is stored in Postgres next to the rest of the
archive; nothing here is configured through environment variables.

**Mailing lists** sit in the top card. Create one with a name, then open
it and paste members in — commas, semicolons or newlines all work, and
the result line counts what was added, skipped as a duplicate, or
refused as invalid (up to 500 members per list, duplicates never
inserted twice). Each member row has a Remove button, and **Export CSV**
downloads the list as `email` plus `added_at`. Deleting a list is
refused while any scheduled send still targets it — retarget or delete
those first.

**Scheduled sends** are the bottom card. A schedule has a name, a
message (plain text or HTML), sender fields (name, local part, domain —
the same list the compose form uses — and an optional Reply-To), an
audience (a mailing list, or up to 50 custom addresses), and the
schedule itself: **Daily**, **Weekly** (with a weekday picker) or
**Monthly** (day 1–28, safe in every month), a time of day, and a
timezone — the dropdown offers the common zones and the form preselects
your browser's own. "Every Wednesday at 09:00, Asia/Shanghai" is a
weekly schedule with Wednesday and 09:00 picked. New schedules start
**Active**; the checkbox turns one off before it ever runs.

**Custom intervals** are the fourth frequency. Pick *Custom interval* and
the form swaps the weekday, time and timezone fields for a length + unit
pair — minutes, hours or days, anywhere from 1 minute to 30 days. The
cadence is anchored to the moment you save: the first send goes out one
full interval later ("every 6 hours" saved at 14:23 fires at 20:23,
02:23, …), and the task row's next-run line shows that exact moment in
UTC. Editing the interval itself re-anchors the clock — the new cadence
starts from the save — while editing the message, audience or anything
else leaves it untouched. Interval schedules ignore timezones by design,
so that field is hidden for them, and saving never fires an immediate
send.

Each schedule row shows the summary ("Every Wednesday at 09:00
(Asia/Shanghai)"), its audience, the **next run** computed from the
current time in the schedule's own zone (interval schedules show the
exact UTC moment of their next slot instead), and the last result (sent /
failed counts, or the error Resend returned). Only active schedules
carry a next-run line — a paused one stops advertising a run it will not
make. The row buttons:
**Run now** sends immediately — a manual test that does not touch the
schedule's rhythm — **Pause**/**Resume** flips the Active flag without
touching anything else, **Edit** loads the schedule back into the form
above (Save changes / Cancel edit), and **Delete** removes it after a
confirmation.

**Making it fire needs one cron trigger.** The engine runs in the
Worker's `scheduled()` handler and expects to be woken every minute:
`* * * * *` in the dashboard's cron triggers, or the `triggers.crons`
entry in `wrangler.jsonc`. On each tick every active schedule is checked
against the wall clock **in its own timezone** (day-of-week rules and
the minute both evaluated locally, so DST is handled by the zone
itself); the ones whose minute has arrived send. Each occurrence fires
**exactly once** — the tick claims the occurrence in the database before
sending,
so overlapping ticks or a second trigger cannot double-send. Recipients
go out in batches of 50 (Resend's per-message cap), every batch is
logged like a normal send and marked **Scheduled** on `/sent`,
and the schedule row records the outcome. If the Worker is down at the
scheduled minute and comes back later the same day, the send still goes
out late; a whole day missed is skipped, not queued.

The export/import of the send history keeps its 14 columns — the
"Scheduled" marker lives in a `source` column outside the CSV
round-trip, so old exports still import cleanly.

---

## Receiving (new in 0.15.0, faster in 0.15.1)

Outbox takes incoming mail for your domains and threads it for replying.

**One-time setup** — in the Cloudflare dashboard, open the domain →
**Email → Email Routing** → enable it (Cloudflare adds the MX and SPF
records), then in **Routing rules** set the **catch-all** rule to
*Send to Worker* and pick the outbox Worker. From then on, every message
addressed to **any address at that domain** — `support@`, `hi@`,
`yourname@`, whatever — is delivered to the Worker, parsed, and stored in
the inbox in two database round trips. (The seconds of delay you may
notice between the sender pressing "send" and the message appearing are
Cloudflare Email Routing's own delivery pipeline — that part is outside
any Worker's control.) Mail addressed to domains that are not in your Domains list is
bounced. If the Worker is down when mail arrives, Email Routing queues and
retries it, so nothing is silently lost.

**The inbox.** The sidebar's Inbox link shows an unread counter on every
page. The thread list groups messages into conversations — sender,
subject, snippet, which mailbox received it, how many replies, when it
last moved. Opening a thread marks it read and shows the whole
conversation in order: plain text as text, HTML mail in a sandboxed
frame. Delete removes the whole conversation.

**Replying stays in the thread — twice over.** Every message in a
conversation carries a Reply button: answer the newest message, or jump
back and answer an older one — theirs or even one of your own replies —
and the threading headers point at exactly that message, with the
References chain cut there. The reply goes out as the mailbox that
received the mail (you reply as `support@your-domain` when that is what
they wrote to), with a name field that is remembered for next time, so
the other side's mail client threads it — and when they answer, their
answer joins the same thread here too.

**Trash.** "Move to trash" keeps a conversation but takes it out of the
inbox and the unread count; the Trash tab lists it (Restore to inbox /
Delete forever), and deleted threads stay reply-proof until restored.

**Signatures.** Every outgoing message gets a signature appended
automatically — and it has two parts: *your* signature (the compose page
has a Signature editor below the attachment picker; `{name}` / `{email}`
placeholders fill from the From fields, `[text](url)` becomes a link,
empty restores the default `{name} ({email})`) plus the automatic
"Sent from outbox" line that always rides underneath and can never double
up. Replies use the same signature; scheduled automation sends
deliberately do not.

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
written — 10 per message, 10 MB per file, 25 MB decoded in total — then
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

**Domains.** The sending-domain list is a Postgres table, edited only at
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

**History.** Every send attempt — success *and* failure — is written to
Postgres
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
Resend's list. The Worker then reconciles the database against Resend's
list,
importing sends it never logged and refreshing delivery statuses;
reconciliation is best-effort and never blocks the page. If Resend is
unreachable, the page falls back to database stats with a red warning
naming the
data source. The response shape is handled defensively (`{"data": [...]}` 
or a bare array); if Resend changes it, `/usage` degrades to the fallback
rather than breaking. The storage card is the one number that comes from
the database rather than Resend: the archive's size against the limit
stored in
`settings` — 10 GB by default, settable on the page — shown used, free and
as a percentage, with the meter turning red at 90%.

**Automation.** Lists, members and schedules live in their own Postgres
tables (`lists`, `list_members`, `automations`) created by the same
first-use bootstrap as the rest of the schema. The cron handler reads
every active automation, computes the current date and time in the
schedule's timezone through `Intl` (Workers ship full ICU, so any IANA
zone works and DST follows the zone), and when today matches the day
rule and the scheduled minute has arrived, claims the occurrence key
(`dateTHH:MM`) with a conditional `UPDATE` — the claim is the
double-send guard — and calls Resend in 50-recipient batches, logging
each batch through the same writer the compose form uses, tagged
`source = "automation"`. Run-now reuses the identical send path but
deliberately leaves the occurrence key alone. Custom intervals run on a
separate slot rule instead of the calendar: the schedule stores an anchor
(the minute it was saved) and a length in minutes, each slot
`anchor + k × length` gets a key claimed exactly like a calendar
occurrence, so the first send lands one full interval after the save and
no tick can double-send. Switching a schedule into or out of interval
mode — or changing the length — re-anchors it and pre-claims slot zero,
so saving never fires an immediate send. Validation on add/update
mirrors the compose rules: recipient format and caps, sender domain
against the stored list, Reply-To format, weekday 0–6, month-day 1–28,
`HH:MM` 24-hour time, and the timezone checked through `Intl` itself.

**Folders, labels and stars.** Every conversation carries a star
toggle and folder moves (Archive, Spam, Trash, back to Inbox) applied
thread-wide, stored on the inbox rows; the sidebar's folder views and
the Starred view are filtered queries over those flags. Custom folders
and labels live in a labels table — folders act as destinations (the
message's folder column holds the folder's id), labels ride on the
message as a comma-separated id list with boundary commas, so filtering
is a plain indexed lookup. Deleting a label rewrites the lists of every
message that carried it.

**Drafts.** Saving from the composer stores a `direction = 'draft'` row
in the inbox (recipient, subject, body); the Drafts view opens it back
into the composer pre-filled, and a successful send removes the draft —
the delivered message lives in the normal sent archive.

**Receiving.** The Worker exports an `email()` handler that Cloudflare
Email Routing invokes for every inbound message. The raw MIME arrives as
a stream, is parsed by postal-mime (vendored into the file, wrapped in
its own scope so its helpers cannot collide with the Worker's), and the
message — sender, mailbox, subject, text and HTML bodies, and the
threading headers — lands in the `inbox` table. The thread root is
resolved from `In-Reply-To` and the `References` chain before the insert,
so an answer to an answer joins its conversation automatically. Inbound
threads are read-marked when opened, and the sidebar badge counts
unopened conversations.

**Database.** Neon Postgres, reached over https with the same wire
protocol Neon's own serverless driver uses: queries POST to the account's
SQL endpoint (`api.<region>.aws.neon.tech/sql`) with the connection string
in a header — single queries as `{query, params}`, batches as one
transaction in a single round trip. The adapter keeps the storage layer's
shape (prepare → bind → all/first/run, plus batch) and translates the
placeholders, so page and route code is database-agnostic; `run()` maps
Postgres's `RETURNING` to the old `meta.last_row_id`, and `rowCount`
backs the change counts. Attachment bytes ride the JSON protocol as
base64 text and are decoded back to exact bytes on download. The schema
bootstrap is idempotent and batched into one round trip per fresh
isolate — tables via `CREATE ... IF NOT EXISTS`, columns via DO-blocks
that swallow the duplicate-column case, so a first hit and a millionth
hit run the same code.

**Previews.** Both the compose-page preview and the `/sent` history preview
use an iframe with an empty `sandbox` attribute — scripts, forms and
navigation inside the message cannot run. The message body is also
HTML-escaped everywhere it appears outside those frames. Preview panes stay
white in both themes: that is how the recipient sees the message.

**Pages.** All five pages share one redesigned dashboard shell: sidebar
navigation on desktop (current page highlighted in a soft accent tint,
configured domains shown at the bottom) that collapses into a sticky top
bar with tab navigation below 860 px, plus a light/dark theme toggle —
light is the default, the choice is remembered per browser in localStorage,
and the system color-scheme preference is deliberately not auto-detected.
The 0.13.0 restyle runs the whole dashboard through one new design system:
an indigo accent replaces the black-on-white look, cards, buttons and
inputs share one radius and spacing scale, focus rings and hover states are
consistent, status pills are tinted, the chart and meter use the accent,
dark mode gets a richer palette, and everything respects
`prefers-reduced-motion`. Everything is inline in the same file — no
external assets, no client-side dependencies; the icons are inline SVG.
Inline scripts read `DOMAINS`, `TOKEN`, `AUTOS` and the timezone list from
Worker-side interpolations.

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

There are five inline scripts: the shared theme script (it also drives the
login page's toggle — the login form itself is plain HTML, no script of its
own), the compose script, the automation script, the domains script and the
usage script. The `${...}`
substitutions (`DOMAINS`, `TOKEN`, `AUTOS`, `BLOCKED`) are Worker-side
interpolations — runtime-valid but invalid standalone JavaScript — so the
extraction replaces them with `null` before checking. The import form adds
no script block: its auto-submit is one inline `onchange` attribute.

---

## The mailbox (new in 0.16.0)

Outbox opens into the **Inbox** — the message list first, writing second,
exactly like a real mail client.

**The sidebar** carries the Outbox name with a purple **New message**
button right under it, then the folders: **Inbox** (unread badge),
**Starred**, **Drafts** (count), **Sent**, **Archive**, **Spam**,
**Trash** and **Snoozed**, then any custom **Folders** and **Labels**
you create in Settings, then **Automation** and **Usage**. Your domains and the delivery credit sit at
the bottom. A chevron in the header **collapses the rail to icons**
(Proton-style) and back — the choice is remembered, and the composer
pane reflows to use the wider space.

**The top bar** holds the folder-drawer button on small screens and, on
the right, the **Settings gear**, the theme toggle and Log out.

**New message** opens the **Proton Mail composer**: a full-height pane
that fills the whole window except the sidebar (no backdrop, no floating
card — on phones it covers everything). It carries a From selector
across your verified domains, the To row with **Cc / Bcc** buttons that
reveal the extra fields, the subject, the body, and an **Attach files**
button (the browser's localized file-picker control is hidden behind a
styled English button; picked files show as removable chips). Send
delivers through Resend with your signature and attachment rules intact;
**Save draft** keeps the message in the Drafts folder to finish later.
The composer fragment is prefetched after the mailbox settles, so the
window opens instantly. The full-page composer still exists at
`/compose` for direct links.

**A conversation** opens in place of the old list: every message carries
a Reply button (the threading headers point at that exact message), plus
thread-wide actions — star, archive, spam, trash — and the label picker.

## Settings (new in 0.16.0)

The gear in the top bar opens a Proton-style settings hub with a section
list on the left:

- **Appearance** — theme (System / Light / Dark), an accent palette
  (Purple / Indigo / Teal / Rose) and **Messages per page** (10 / 25 /
  50 / 100) driving the mailbox pager. All apply immediately; the
  top-bar theme toggle stays in sync with the setting.
- **Language & time** — 12/24-hour time format and a display timezone;
  mailbox timestamps convert in your browser (the archive itself stays
  UTC). The interface language is English for now.
- **Domain names** — the sending-domain list (formerly its own page;
  the old `/domains` links keep working). Each domain still needs to be
  verified in Resend before mail delivers.
- **Folders & labels** — create color-coded folders and labels with a
  swatch picker (colors render as colored dots everywhere, never as hex
  text); they appear in the sidebar instantly without a reload. Labels
  tag conversations without moving them; folders move them out of the
  inbox. Deleting un-tags everything it touched, also in place.
- **Dashboard ↗** — the usage meter lives at `/usage`, as always.

## Quick test checklist

1. Fresh deploy: you land in the **Inbox**. Open Settings → Domain names
   (gear in the top bar), add a domain, then use **New message** — the
   hint under "From address" on the full-page composer reads
   `noreply@<that domain>` and updates as you type.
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
    over 10 MB: refused at pick time with the reason.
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
20. On **Automation**, create a list ("Weekly Digest"), open it and paste
    `a@example.com, b@example.com, not-an-email` — two members land, the
    invalid one is named; paste them again — the duplicates are skipped,
    the count stays. Export CSV downloads the members; Remove takes a row
    out; Delete list works while nothing targets it.
21. Still on **Automation**, set up a schedule: pick the list, type a
    subject and a message, leave Weekly + Wednesday + 09:00, keep your
    timezone preselected. The row appears with "Every Wednesday at 09:00
    (...)", a next-run line and "Never run yet." Press **Run now** — the
    status line reports the send, `/sent` shows the message marked
    Scheduled, and the row's last-run line updates.
22. Add the `* * * * *` cron trigger (or deploy with `triggers.crons`),
    wait for the scheduled minute: the send fires once — and only once,
    even if you watch another tick go by. Pause the schedule, wait
    through a Wednesday: nothing sends; Resume brings it back.
23. Try a second schedule targeting **Custom addresses** (up to 50) and
    a monthly one on day 15 — the summaries read "Monthly on day 15 at
    ..." and each row keeps its own next-run line. Deleting the list a
    schedule targets is refused with a count of the schedules involved.
24. From a personal address, email `anything@your-domain.com`. The sidebar
    Inbox badge ticks up; the thread list shows the message with an unread
    pill; opening it shows the body and marks it read.
25. Reply from the thread — the form answers as the receiving mailbox, the
    signature rides along, and the reply appears in the same conversation.
    Answer from your personal mail client — the follow-up joins the same
    thread (the threading headers do the grouping). Delete the thread when
    done testing.
26. On a phone (or a narrow window), tap the menu button — the folder
    drawer slides in over a dimmed backdrop; opening a folder closes it.
    The Inbox/Trash tabs scroll sideways and keep their counts.
27. Move a thread to the trash — it leaves the inbox and the unread count;
    the Trash tab lists it, Restore brings it back, Delete forever purges
    it after a confirm. Export CSV on the inbox page downloads every
    received message and reply (trashed included) with a folder column.
28. Use the Reply button on an older message in a conversation — the
    threading headers point at that exact message. Reply to one of your
    own replies — it answers that reply's recipient.
29. Set one more schedule as **Custom interval** — say every 2 hours. The
    form swaps the weekday/time/timezone fields for a length + unit pair;
    the row reads "Every 2 hours (custom interval)" with a next-run line
    exactly one interval after you saved, and nothing fires immediately.
    Edit the length to 3 hours — the next-run line re-anchors from the
    new save. Pause the schedule — the next-run line disappears; Resume
    brings it back. Run now sends a manual copy without moving the
    schedule.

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
  `PASSWORD`. The cookie carries `Secure` only when the app is actually
  served over https (so plain-HTTP `wrangler dev` works); production
  deployments are https, where it is always set.
- Logging out is a plain GET link, so anything that gets your browser to
  follow a `/logout` link logs you out — an annoyance, not a leak.
- Domains can only be added at `/domains`, which needs the `DB` binding —
  without a database, no domains can be configured and sending is disabled.
  Adding a domain here only puts it on Outbox's list: Resend still has to
  verify it (their dashboard), otherwise you get Resend's 403.
- The CSV export is the database's send history, not a copy of the
  original mail:
  bodies are single-part (only the HTML part when both were sent), so the
  file isn't re-importable *as email* — but it does round-trip into the
  archive through *Import CSV*, which restores the rows without re-sending
  anything. The whole table ships in one response, so a very large history
  could hit response-size limits on very large archives; imports are
  capped the same way at
  25 MB per file — split larger exports before bringing them back.
- Attachments are capped at 10 files, 10 MB each and 25 MB decoded per
  message — the per-file ceiling predates the Neon switch and is kept for
  parity, the total
  Resend's 40 MB payload after base64. Files live in the database only:
  the CSV export keeps its 14 columns and carries no attachment contents,
  so an export/import round-trip restores the history but not the files.
  Every extension is accepted, but types on Resend's sending blocklist
  (`.js` among them) travel as a zip with the original inside — the
  substitution is reported in the response and on `/sent`, not optional.
- The interface language is English; the Language & time section covers
  time format and timezone only, for now.
- Inbound attachments are not stored yet: the parsed body (text and HTML)
  is kept, the attachments ride through parsing but are not archived, and
  download links do not exist for received mail.
- Receiving needs Cloudflare Email Routing on the domain — the domain's
  DNS must be on Cloudflare and its MX records point there. Domains you
  only verified in Resend (DNS elsewhere) cannot receive this way.
- **Moving from a 0.13.x build (Cloudflare D1): export the archive on
  the old build (*Export CSV* on `/sent`), deploy 0.14.0 with `NEON_KEY`,
  and import the file (*Import CSV*) — the history restores without
  re-sending, and the id sequence is re-synced so new sends continue
  after the imported ids. Attachments do not ride the CSV (as before) —
  their download links point at the old database and go away with it.
- Import accepts only Outbox's own export format — the same 14 column
  names, header row required. Migrations from other tools mean reworking
  the file into that shape first.
- `/usage` shows the **100 most recent** sends Resend has on record; older
  history is not included (the page says so when it applies). Each page
  view costs one Resend API read, which counts against their rate limits.
- The storage figure on `/usage` is the
  Worker's own measurement — the real file size when `PRAGMA page_count`
  and `page_size` answer, an estimate of attachment bytes plus a per-row
  text allowance otherwise. The default cap is the Workers Paid limit of
  10 GB; on Neon's free plan (0.5 GB) set **Size limit** on the Usage tab,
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
  `/usage` is the number to watch. Neon's free plan stores 0.5 GB — the
  storage meter on `/usage` is the line to watch as the archive grows.
- Automation needs the `* * * * *` cron trigger: without it, schedules
  sit idle forever (the page says nothing about the trigger — check
  Settings → Trigger events if nothing fires). A tick checks every
  active schedule, so each minute costs one small database read even
  when nothing is due. If the Worker misses the whole scheduled day (deploy
  downtime), that occurrence is skipped, not queued; a schedule can
  also fire late the same day if the Worker returns before midnight in
  its own zone. Interval schedules behave the same way one slot later:
  a missed slot is skipped, the current slot fires when the Worker
  returns.
- Interval cadences are anchored to the save, not to a clock time: "every
  6 hours" saved at 14:23 sends at 20:23, 02:23 and so on. There is no
  timezone to offset it with — that is by design; if you need a specific
  hour, use Daily with a time instead.
- Scheduled sends carry no attachments, no per-recipient customization
  and no open/click tracking — the message is sent verbatim to every
  member of the chosen list (or the custom address set), in batches of
  50. Lists cap at 500 members, so one run sends at most 10 messages.
- Run-now is a manual send: it does not claim or skip the schedule's
  own occurrence, so on a scheduled day a run-now plus the automatic
  tick means the audience receives the message twice by design.
- Deleting a mailing list is refused while a schedule targets it; a
  schedule whose list is somehow gone (row deleted out-of-band) fails
  its runs with "Mailing list is empty" until retargeted or deleted.
- With `NEON_KEY` set the same way in both places, `wrangler dev` and the
  deployed Worker share ONE database — dev sends appear in production
  `/sent` and vice versa. If you want them separate, give the dev Worker
  its own Neon project (its own connection string, its own secret).
- Dark mode is a per-browser preference (localStorage): it does not sync
  between devices, and with JavaScript disabled the pages stay light. The
  system color-scheme preference is never auto-detected, so a dark-mode OS
  still gets the light theme until you toggle.
