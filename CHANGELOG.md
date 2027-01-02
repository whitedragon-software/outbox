# Changelog

## 0.16.2

### Changed
- **The tab-strip subtitles are gone** ("Drafts are kept here…",
  "Receiving is powered by Cloudflare Email Routing…") — the list speaks
  for itself.
- **The message list is a full-width card with compact Proton rows.**
  Each conversation is a single tight bar — sender and date on top,
  subject, snippet and recipients inline below — inside a rounded card
  that still spans the whole window.
- **Usage moved into the sidebar** (More section, next to Automation).
- **The sidebar collapse works properly now**: an animated width
  transition with text clipped cleanly (no half-letter leftovers), the
  chevron flips direction, and when collapsed both the chevron and the
  logo expand the rail back.
- **The reading pane lost its chunkiness**: tighter toolbar, compact
  message headers and slimmer action rows.
- **Move / Label as are Proton-style dropdown menus now** — small
  animated menus with colored folder dots — in the conversation toolbar
  and on each individual message (replacing the clunky select boxes).
- **Folders & labels colors are picked with color swatches**, not hex
  text; creating or deleting a folder/label updates the page in place —
  no reload, no flashing.
- **Animations throughout**: the composer slides in, menus fade open,
  rows and swatches respond to hover; mobile spacing tightened (snippets
  hide on narrow screens).

### Added
- **Pagination, Proton-style.** Settings → Appearance has a "Messages
  per page" setting (10 / 25 / 50 / 100); the mailbox pages over
  conversations with a pager — `← Page x of y · n conversations →` — at
  the bottom of the list.

### Verified
- **232 checks** pass, including the pager with a two-thread inbox at
  page size 1, the page-size setting round-trip, the swatch picker and
  the no-reload label create/remove, plus every flow from 0.16.1 and
  0.16.0.

## 0.16.1

### Fixed
- **The sidebar collapse actually works now.** The collapse, theme-sync
  and mobile-drawer bindings ran while the page was still parsing (the
  shell script lives in <head>), so the elements did not exist yet and
  every listener silently no-oped — the collapse button did nothing and
  the mobile drawer button was dead too. All of them now wait for
  DOMContentLoaded, and the collapse chevron carries its real icon (it
  previously rendered as literal template text).
- The mailbox **fills the window edge-to-edge** the way Proton does: no
  floating card, no wasted margins — the tab strip, the message list and
  the reading view span the full content area on every mailbox page.

### Added
- **The Proton reading pane.** Opening a conversation shows the mail
  toolbar: **Mark as unread, Delete, Archive, Move to spam, Move to
  folder, Label as, Snooze** (with a Snoozed folder and unsnooze) and
  **previous / next conversation** arrows on the right.
- **Per-message widgets** under each message's From/To header lines:
  star, mark as unread, delete, move and label, plus a **⋯ dropdown**
  with Star, Archive, Move to spam, **Export** (.txt download),
  **Print**, **View message details**, **View headers** and **View HTML**
  (flips a message between its text and HTML rendering).
- **Mailing-list banner with Unsubscribe.** Inbound mail with
  List-Unsubscribe / List-Id headers shows a banner — "This message is
  from a mailing list" — with an **Unsubscribe** button on the right that
  follows the mailto: or https: target from the header.

### Changed (supersedes the first 0.16.1 drop)
- The composer keeps its earlier fixes: instant open (prefetch + cache),
  the full-height pane right of the sidebar, CC/BCC rows, the From
  selector and the English Attach files button over the hidden file
  input.

### Verified
- The integration suite grew to **226 checks**: the collapse control and
  its persistence, the full-bleed mailbox, the reading-pane toolbar and
  prev/next, snooze/unsnooze, per-message flags (unread/star/delete),
  export/print/details markup, the mailing-list detection, banner and
  unsubscribe target, and every 0.16.0 flow.

## 0.16.0

### Added
- **Outbox is a full mailbox now, not a plain sender.** Landing on the
  Worker opens the **Inbox** directly; the composer is no longer a page
  but a **New message button** (prominently under the Outbox name at the
  top of the sidebar) that floats a Proton-style composer window over
  the mailbox. The full-page composer remains at `/compose` for direct
  links and API-style use.
- **The Proton/Outlook folder rail.** The sidebar lists Inbox (with the
  unread badge), **Starred, Drafts, Sent, Archive, Spam and Trash**, then
  your own **Folders** and **Labels** sections, then Automation. The
  top-right carries a **Settings gear**; the theme toggle and Log out
  live in the top bar next to it.
- **Star, archive and spam.** Every thread gets a star toggle (in the
  list and in the conversation) and one-tap moves to Archive, Spam or
  Trash — all thread-wide, all reflected in the matching folder views.
- **Drafts.** The composer's Save draft stores the message (recipient,
  subject, body) in the Drafts folder; drafts open back into the
  composer pre-filled, send like normal mail, and clean themselves up
  afterwards. Sending a draft delivers it through the normal /send path
  with signatures and attachments intact.
- **Folders and labels.** Create custom folders and color-coded labels
  in Settings → Folders & labels; they appear in the sidebar (folders as
  destinations, labels as colored dots) and mail can be moved into a
  folder or tagged with a label from the conversation view. The sidebar
  entries filter the mailbox; deleting a label cleanly un-tags everything
  it touched.
- **Settings** (`/settings`, gear in the top bar) with Proton-style
  sections:
  - **Appearance** — theme (System / Light / Dark) and an accent palette
    (Purple / Indigo / Teal / Rose); both apply to every page immediately
    and persist. The top-bar theme toggle stays in sync.
  - **Language & time** — 12/24-hour time format and a display timezone
    (mailbox timestamps convert in the browser; the archive stays UTC).
    The interface language is English for now.
  - **Domain names** — the sending-domain list moved here from its old
    page (the old `/domains` routes keep working).
  - **Folders & labels** — the management described above.
  - The Usage dashboard remains at `/usage`, linked from the settings
    section list. Automation keeps its own sidebar entry.
- **A redesigned login page**: a brand panel with the product story next
  to the password card, stacking to a single column on phones.

### Changed
- The old Compose/Domains/Usage top navigation is gone — folders first,
  tools in Settings. `GET /` no longer shows the composer; it is the
  mailbox. Composer-to-send, `/send`, `/inbox`, search, CSV exports, the
  Automation engine and every 0.15.x route keep working unchanged.

### Verified
- The integration suite grew to **203 checks**: mailbox landing, the
  folder rail, star/archive/spam moves, drafts end-to-end (save → list →
  prefill → send → cleanup), folders & labels CRUD plus assignment and
  filtering, the composer modal (send path, draft prefill, caps), the
  settings sections and persistence (theme + accent rendered
  server-side), and everything from 0.15.x.

## 0.15.2

### Changed
- **ProtonMail-style interface.** The shell was re-skinned end to end: a
  dark charcoal sidebar in both the light and dark themes (light text,
  purple-tinted active item, the unread badge in Proton purple), a purple
  accent (#6d4aff light / #9d85ff dark) across every button, link, focus
  ring, tab, meter and chart, a purple-gradient brand mark, a cooler page
  background with softer card shadows, slightly larger headings, and
  HTML-mail frames that stay white in dark mode so received email renders
  the way its author intended. All functionality, ids and classes are
  unchanged — this is a reskin, verified by the full 165-check suite
  passing untouched.

## 0.15.1

### Added
- **Trash.** "Move to trash" replaces plain deletion: deleted threads land
  in a Trash tab on the inbox (with a live count), disappear from the
  inbox list and stop counting toward the unread badge, can be viewed but
  not replied to, and offer **Restore to inbox** and **Delete forever**
  (a real, confirmed purge). A database migration adds the flag to
  0.15.0-era inboxes.
- **Reply to any message in a thread.** Every message in a conversation —
  theirs *or* ours — carries a Reply button. Replying to an older message
  points the threading headers at exactly that message and cuts the
  References chain there; replying to one of our own replies answers its
  recipient. The reply form shows who is being answered ("the latest
  message" by default).
- **CSV export of the inbox.** `/inbox/export` (and an Export CSV button
  on the page) writes every received message and reply — trashed ones
  included, with a folder column saying where each lives now — alongside
  the existing sent-history export.
- **Better fonts.** The whole UI now sets Inter (loaded from Google Fonts
  with a graceful system-stack fallback when offline), with tuned
  antialiasing and legibility settings.

### Changed
- **Receiving is faster.** The email handler used to make five database
  round trips per message (schema, domain check, thread lookup, insert,
  thread-root back-fill); it now makes **two** — the domain check and the
  thread lookup ride in one batched call, and thread roots are resolved
  with `COALESCE(thread_root, id)` so no follow-up update is needed.
  Note that the seconds of delay between the sender hitting "send" and
  the message appearing are mostly Cloudflare Email Routing's own
  delivery pipeline, which is outside the Worker's control — the
  Worker-side share is now as small as it gets.
- **Signatures are split.** The compose editor now edits *your* signature
  only; the "Sent from outbox" line is added automatically underneath
  every outgoing message and can never double up — templates saved by
  0.15.0 that carry the line are normalized on read. The default user
  part is `{name} ({email})`.
- The empty inbox (and empty trash) got a real styled state — centered,
  padded, with the setup instructions readable instead of cramped against
  the card edge.

### Verified
- The integration suite grew to **165 checks**: trash/restore/purge
  flows, unread accounting, reply-to-specific-message threading (older
  messages and our own replies), CSV export contents and columns, the
  signature normalization, the single-batch inbound path, and everything
  from 0.15.0.

## 0.15.0

### Added
- **Receiving.** Outbox now takes incoming mail: Cloudflare Email Routing
  delivers messages addressed to any of your domains straight into the
  Worker's new `email()` handler, where they are parsed (with postal-mime
  v4.3.1, vendored into the single file and wrapped in its own scope) and
  stored in a new `inbox` table in Neon. Mail for domains that are not in
  the Domains list is bounced, not collected. The MIME parsing library
  rides inside `_worker.js` — no npm packages, no build step, the one-file
  deploy model holds.
- **The Inbox page** (`/inbox`): a thread list — sender, subject, snippet,
  which mailbox received it, reply count, last activity — with unread
  messages marked and an unread counter in the sidebar on every page (the
  badge fills itself from `/inbox/unread`). Opening a thread shows the
  whole conversation in order — plain-text bodies as text, HTML bodies in
  a sandboxed iframe — marks it read, and offers the reply form and a
  Delete-thread button.
- **Replies that stay in the thread.** The reply form sends from the
  mailbox that received the mail ("Re: " subject added automatically) and
  sets real threading headers: `In-Reply-To` points at the newest message
  in the thread, `References` carries the whole chain, and the reply gets
  its own generated `Message-ID` (`<outbox-…@your-domain>`). Mail clients
  group it correctly out there, and inside the inbox the reply lands in
  the same thread — including an inbound answer to our answer, which
  joins the existing thread through the References chain.
- **Customizable signatures, on by default.** Every outgoing message —
  compose, API sends and replies (automation schedules are deliberately
  left clean) — gets a signature appended automatically. The default is
  the two-line `{name} ({email})` + "Sent from outbox" with the GitHub
  link rendered as a real hyperlink in HTML mail; the compose page gained
  a Signature editor (stored in the settings table) where the template can
  be changed, `{name}` / `{email}` fill in from the sending identity, and
  `[text](url)` becomes a link in HTML (and "text (url)" in plain text).
  Saving an empty template restores the default.

### Verified
- The full integration suite grew to **141 checks** and passes against
  real PostgreSQL: inbound mail stored and threaded, unknown domains
  bounced, unread counting, read-on-open, replies with correct threading
  headers and signatures, their replies joining the same thread, the
  signature editor round-trip, and thread deletion.

### Limitations (new, documented)
- Inbound attachments are not stored yet — the message body is (text and
  HTML); the attachments ride in with the raw mail and are parsed for
  structure only.
- Receiving requires Cloudflare Email Routing enabled for the domain
  (its MX records point at Cloudflare) with the catch-all rule set to
  "Send to Worker" → outbox; the README walks through it.

## 0.14.1

### Changed
- **The last D1-era copy is gone from the interface.** The size-limit hint
  on `/usage` no longer describes "your D1 database: 500 MB on the Free
  plan, 10 GB on Workers Paid" — it now says to match the limit to the
  Neon plan (the free plan stores 0.5 GB, paid plans more). The sidebar
  footer and the page subtitles now read "delivered via Resend · stored
  on Neon", and a size above 10 GB is refused with a provider-neutral
  message. A handful of internal comments still describing D1 storage
  and PRAGMA introspection were corrected to describe the Postgres
  reality (the function behind the D1-fallback stats is also renamed to
  `getLocalStats`).
- **Attachment caps now follow Resend, not the database.** The old 1.5 MB
  per-file ceiling existed because D1 capped a single row near 2 MB;
  Postgres on Neon has no practical per-row size limit (large values
  spill to TOAST), so the per-file cap rises to **10 MB**. The 25 MB
  per-message total is unchanged — that one was already Resend-driven
  (40 MB per message after base64 encoding; base64 inflates by a third,
  so 25 MB raw stays safely under it). The compose page, the client-side
  checks and every error message reflect the new numbers.

### Verified
- The full integration suite (106 checks) passes against real PostgreSQL
  through the Neon wire-protocol bridge, including large-attachment
  sends; no test asserted the old 1.5 MB ceiling.

## 0.14.0

### Changed
- **The database provider is Neon Postgres.** Outbox no longer uses
  Cloudflare D1 at all — no binding, no `d1_databases` block, nothing to
  create in the Cloudflare dashboard. Instead the Worker takes a
  **`NEON_KEY`** secret: the Postgres connection string shown in the Neon
  dashboard, set exactly like `RESEND_KEY` (`wrangler secret put NEON_KEY`,
  or the dashboard's Variables and Secrets). Deploying to a fresh Worker is
  now: create a Neon project → copy the connection string → set the secret
  → paste the Worker. The schema builds itself in Neon on first use.
- The Worker speaks to Neon over https with the same wire protocol Neon's
  official serverless driver uses — queries POST to the account's SQL
  endpoint (the connection host's first label swapped for `api.`), with
  the connection string in a `Neon-Connection-String` header, single
  queries as `{query, params}` and batches as `{queries: [...]}` that the
  endpoint executes as one transaction in a single round trip. It is all
  hand-rolled inside the same single file: no npm driver, no build step,
  no dependencies.
- The storage layer keeps its shape so no route or page changed: the
  adapter still offers prepare → bind → all/first/run and batch, SQLite's
  `?` placeholders are translated to Postgres `$n` on the way out
  (string literals untouched), `run()` maps Postgres `RETURNING *` to the
  old `meta.last_row_id` contract (working for tables without an id
  column, like settings), and `rowCount` backs every change count. All
  the SQL was translated to Postgres dialect: `GROUP_CONCAT(x, sep)` →
  `string_agg`, `IFNULL` → `COALESCE`, `datetime('now')` defaults →
  `to_char(now() AT TIME ZONE 'UTC', ...)` (created_at keeps the exact
  same "YYYY-MM-DD HH:MM:SS" text format it has always had),
  `date(created_at)` → `substr`, `INSERT OR IGNORE` → `ON CONFLICT DO
  NOTHING`, and the per-day chart cutoffs are computed in JavaScript.
- Attachment bytes ride the JSON protocol as **base64 text** (the wire
  format carries no binary) and are decoded back to the exact original
  bytes on download — `/sent` links and byte counts are unchanged.
- The schema bootstrap is idempotent in Postgres terms and batched into
  **one round trip per fresh isolate**: tables via `CREATE ... IF NOT
  EXISTS`, column migrations via DO-blocks that swallow the
  duplicate-column case. ids are `SERIAL` (JSON-encoded as numbers, like
  D1's were), and importing a CSV re-syncs the id sequence
  (`setval(pg_get_serial_sequence(...))`) so fresh sends continue after
  imported ids instead of colliding.
- The storage meter on `/usage` now reports the **real on-disk size**
  via `pg_database_size(current_database())`, read in the same batched
  round trip as the attachment total and the message-row estimate — the
  old best-effort PRAGMAs are gone. The Size limit field works the same.
- Duplicate detection (domain add, list add) matches Postgres's error
  wording (`unique`/`duplicate`, case-insensitive) instead of SQLite's.

### Fixed
- **A misconfigured database crashed the deployed Worker with Cloudflare
  "Error 1101" and nothing to go on.** Every uncaught exception now lands
  in a plain-text page carrying the actual message — database trouble
  adds the full NEON_KEY guidance (what a valid key looks like, where to
  copy it), everything else shows the raw error. A broken secret is now
  a readable instruction on the page itself, not a blank 1101.
- `NEON_KEY` is validated before the first query: anything that is not a
  Postgres connection string — a Neon API key (`napi_…`), a bare host —
  is rejected immediately with a message showing exactly what to paste
  (`postgresql://user:password@ep-xxxx…/neondb?sslmode=require`),
  instead of a cryptic parse failure deep in the adapter.
- The Neon SQL endpoint now resolves with a fallback: the api.-swapped
  host (the current official-driver form) is tried first and, when it
  does not answer at all (DNS or network failures, 404s, gateway
  errors), the same request goes to the unswapped endpoint host; the
  form that answers is remembered for the isolate's lifetime. Real
  answers from a live endpoint — SQL errors (400) and auth failures
  (401/403) — are reported verbatim, since no other endpoint would
  change those.
- New optional variable **`NEON_DATABASE`**: the Neon database name
  (`neondb` by default), used when the connection string carries no
  database part — the Worker completes the string the wire protocol
  authenticates with. Set it as a plain Variable; it is not a secret.
- Every `COUNT(*)` aggregation is cast to `::int` (and the storage sums
  to `::bigint` with explicit `Number()` conversions): Postgres returns
  int8 as JSON text, and the text `"0"` is truthy in JavaScript —
  un-casted, every mailing-list deletion was refused and the member cap
  miscounted. Found and verified against real PostgreSQL.

### Removed
- The D1 binding, `d1_databases` config, and PRAGMA-based storage
  sizing.

### Verified
- The whole integration suite (100 checks — pages, sends, zip-wrapped
  attachments of every type, search, CSV export/import round-trip,
  mailing lists, calendar + interval schedules, the cron engine's
  exactly-once claim, login and sessions) runs the 0.14.0 Worker end to
  end against **real PostgreSQL** — PGlite, the actual Postgres engine
  compiled to WASM — behind a local bridge that speaks the Neon wire
  protocol byte-for-byte, through the Worker's own adapter. The 0.13.1
  build still passes its 99 checks unchanged.

## 0.13.1

### Added
- **Custom intervals for scheduled sends.** A fourth frequency — *Custom
  interval* — sits beside Daily / Weekly / Monthly: every N minutes,
  hours or days, from 1 minute to 30 days. The form swaps the
  weekday/time/timezone fields for a length + unit pair when it is
  picked, and the task list below reports the schedule like any other —
  "Every 6 hours (custom interval)" — with a next-run line and the same
  **Run now / Pause / Edit / Delete** controls. Interval schedules are
  timezone-agnostic by design: the cadence is anchored to the minute the
  schedule is saved, the first send goes out one full interval later
  ("every 6 hours" saved at 14:23 fires at 20:23, 02:23, …), and the
  next-run line shows the exact moment in UTC. Editing the interval — or
  switching a schedule into or out of interval mode — re-anchors that
  clock and pre-claims the new slot zero, so saving never fires an
  immediate send; editing anything else leaves the cadence untouched.
  The database learns two new `automations` columns (`interval_minutes`,
  `interval_anchor`) through the same idempotent bootstrap/migration
  pattern as everywhere else.
- The schedule engine gained the matching slot rule: interval schedules
  fire on the first tick of each new slot (anchor + k × interval), the
  slot key (`i<slot>@<anchor>`) is claimed before sending exactly like a
  calendar occurrence — so overlapping ticks or a second trigger can
  never double-send — and missed slots are skipped rather than queued,
  the same policy daily schedules have always had. Run now still sends a
  manual copy without touching the slots.

### Fixed
- **The login page's Show/Hide password toggle (and the submit guard)
  never activated.** The shared script wired both by element id while
  still running in `<head>` — before the login form existed in the DOM —
  so every lookup came back null and clicking "Show" did nothing, no
  matter how correct the password. Both are now wired by event
  delegation (click and submit bubble to the document), so they work no
  matter when the script runs; the guard also re-arms the button after
  four seconds if the request dies without ever navigating away.
- **A correct password could still fail to log you in over plain HTTP**
  (`wrangler dev`, http previews): the session cookie was always marked
  `Secure`, and browsers refuse to store a Secure cookie on a non-https
  origin — so the login POST succeeded, redirected, and the very next
  request bounced straight back to the login form. The cookie now
  carries `Secure` only when the Worker is actually serving https
  (production deployments always are), so local development keeps you
  logged in while production behavior is unchanged.
- **Editing a Daily or Monthly schedule showed the wrong form fields:**
  the fill-form routine never re-ran the field visibility logic (it only
  ran on manual change events), so a Monthly schedule opened for editing
  kept the Weekly weekday picker visible. The saved values were always
  correct — the visibility just never caught up. It re-syncs now, and
  the same pass drives the new interval fields.
- Paused schedules no longer advertise a "Next run" they will not keep;
  the next-run line appears only on active schedules.

### Changed
- **Pages load faster.** `/usage` now renders as soon as Resend answers:
  the D1 reconciliation (back-filling sends, refreshing delivery
  statuses) moved off the critical path into `ctx.waitUntil` background
  work, so a first visit no longer waits on a chain of database writes.
  The storage meter's three data reads collapsed into a single D1 batch
  (five round trips → three: one batched read plus the two best-effort
  PRAGMAs), the two PRAGMAs run concurrently, and the D1 fallback stats
  run their remaining reads concurrently instead of one after another.

## 0.13.0

### Added
- An **Automation** tab — the dashboard's fifth page — with mailing lists
  and scheduled sends on one page.
- Mailing lists: named recipient groups in D1 (`lists` + `list_members`).
  Create, delete (refused while a schedule still targets the list), bulk
  add members by pasting commas, semicolons or newlines — valid addresses
  are inserted, duplicates skipped, invalid ones reported back with the
  count of each — remove members one by one, and export a list's members
  as CSV through `GET /lists/:id/export` (authed like the pages, so the
  `?token=` rides in the link). 500 members per list; duplicates never
  insert twice (`INSERT OR IGNORE`, with the added/duplicate split
  reported).
- Scheduled sends: a named message (plain text or HTML) with the same
  sender fields as the compose form (name, local part, domain from the
  stored list, optional Reply-To), an audience — a mailing list or up to
  50 custom addresses — and a schedule: **Daily**, **Weekly** with a
  weekday picker (the user's "every Wednesday" case: Wednesday + a time)
  or **Monthly** on day 1–28, a `HH:MM` time and an IANA timezone with a
  curated dropdown that preselects the browser's own zone. Schedules are
  **Active** by default and can be paused, resumed, edited (the form
  reloads the stored values), deleted or run on demand — **Run now** is a
  manual send that never disturbs the schedule's rhythm. Every row shows
  the schedule summary, its audience with member count, the next run
  computed in the schedule's own timezone, and the last result (sent /
  failed counts or Resend's error).
- A cron-driven sending engine: the Worker gains a `scheduled()` handler
  meant to be paired with a `* * * * *` trigger (documented for both the
  dashboard flow — Settings → Trigger events — and `wrangler.jsonc`'s
  new `triggers.crons` entry). On each tick it reads the active
  automations, evaluates each schedule against the wall clock **in its
  own timezone** via `Intl` (any IANA zone; DST follows the zone), and
  fires the ones whose minute has arrived. Each occurrence is claimed
  with a conditional `UPDATE` on an occurrence key (`dateTHH:MM`) before
  sending, so overlapping ticks or duplicate triggers cannot double-send
  (verified in tests: the second tick in the same minute sends nothing).
  Recipients go out in batches of 50 — Resend's per-message cap — every
  batch is logged like a normal send, and the schedule records
  last_status / last_error / last_sent / last_failed / run_count. A day
  missed entirely is skipped, not queued; a Worker returning later the
  same day still sends late.
- A `source` column on the emails table (added by the same idempotent
  migration pattern): `compose`, `api` or `automation`. Automation sends
  carry a **Scheduled** marker on `/sent`. The CSV export keeps its
  14 columns, so the round-trip with older exports is unchanged.
- `POST /automation/add`, `POST /automation/update` (full edit or a
  partial body — `{"id":1,"active":0}` pauses), `POST /automation/remove`,
  `POST /automation/run`, `POST /lists/add`, `POST /lists/remove`,
  `POST /lists/members/add`, `POST /lists/members/remove`,
  `GET /lists/:id/export` — all authed like the existing POST endpoints
  (`X-Auth-Token` or session cookie), all validated server-side against
  the same rules the form enforces (weekday 0–6, month-day 1–28, 24-hour
  time, timezone checked through `Intl`, sender domain against the stored
  list, recipient caps).

### Changed
- **The whole dashboard got a design overhaul** — every page, not a
  reskin of one: a new indigo accent replaces the black-on-white palette,
  with one radius/spacing scale across cards, buttons and inputs; tinted
  active states in the sidebar (the current page is highlighted with a
  soft accent wash instead of a solid bar); real focus rings on inputs
  (`border + soft shadow ring` instead of the blunt outline) and
  consistent hover/active transitions everywhere; tinted status pills,
  an accent-colored chart and storage meter, refined stat cards with
  uppercase labels, softer shadows; a richer dark-mode palette with
  matching tints; and `prefers-reduced-motion` support. The layout
  pattern is unchanged — sidebar on desktop, sticky top bar with tabs on
  mobile — but every component inside it is lighter and more consistent.
- The login screen rides the new design system, keeping 0.12.0's
  show/hide password toggle and submit guard.
- The compose form's "Add files" hint now says any file type is accepted
  and names the zip behavior for blocked types.

## 0.12.0

### Added
- File attachments on sends: an "Add files" button on the compose form —
  one styled button like Import CSV's, the real input hidden but
  keyboard-reachable — opens the file picker. Several files can be picked
  in one go, and picking again adds to the list instead of replacing it;
  each file shows its name and size with a Remove button, duplicates of
  files already listed are skipped, and nothing leaves the browser until
  Send. The caps are enforced at pick time with a named reason for every
  refusal: 10 files per message, 1.5 MB per file (D1 keeps about 2 MB in
  one row, so the cap stays under it) and 25 MB of files per message
  (Resend's payload ceiling is 40 MB after base64 encoding, and base64
  inflates by a third, so 25 MB raw stays under it).
- The JSON API takes attachments too: an optional `attachments` array on
  `POST /send`, each entry a `filename`, a `content_type` and base64
  `content`, under the same three caps. A send that breaks a cap is
  refused before anything is written, and the response reports
  `attachments_saved`.
- Every file extension is accepted — no allowlist or denylist anywhere in
  Outbox, in the picker or the API. What the build handles instead is the
  blocklist Resend enforces on *sending* (their published list of 89
  extensions — `.js`, `.exe`, `.bat`, `.msi` and the rest): a raw file
  with one of those extensions is refused by Resend before it ever
  reaches a mailbox, and Gmail and Outlook block most of them at delivery
  too. A file with a blocked extension therefore travels as a zip:
  `script.js` is sent and archived as `script.js.zip` with the original
  `script.js` inside, byte for byte — the recipient extracts exactly what
  was attached. The wrapping uses a small dependency-free ZIP writer in
  the Worker (stored entries, CRC-32, UTF-8 filenames), the compose list
  marks such files "will be sent as .zip" at pick time, the response
  reports them in `attachments_wrapped`, and `/sent` shows the zip's
  download link with the original name beside it. If Resend refuses an
  attachment type that is not on the known list, the remaining raw files
  are zipped the same way and the send is retried once before giving up.
  Files without a blocked extension are untouched.
- The attachments table gained `orig_filename` (added by the same
  idempotent bootstrap/migration pattern as the other columns) so a
  zip-wrapped file can remember the name it came in with.
- Attachments are stored in the database and sent: validated files go to
  a new `attachments` table (id, email_id, filename, content type, size,
  the bytes as a BLOB, indexed by email_id) created by the same
  idempotent first-use bootstrap as the other tables, inserted in batches
  of 50 through `DB.batch`, and passed to Resend as base64 alongside the
  message.
- Archived attachments on `/sent`: every message that carried files shows
  an attachment line with one download link per file and its size, backed
  by `GET /attachments/:id` — authed like the pages (the `?token=` rides
  in the link, the session cookie works the same), served with
  `Content-Disposition: attachment` (an ASCII fallback name plus
  `filename*=UTF-8''` for non-ASCII ones) and `Cache-Control: no-store`.
- Database storage on `/usage`: a storage card under the send statistics
  shows how much of the D1 database the archive occupies — used, free and
  the percentage of the size limit, in MB or GB, with a meter bar that
  turns red at 90%. D1 publishes no size API, so the figure is the
  Worker's own measurement: the real file size when SQLite's
  `PRAGMA page_count` and `page_size` answer, otherwise attachment bytes
  plus a per-row text allowance.
- A size limit set on the page: the Worker cannot tell a Free plan from a
  Paid one, so the Usage tab gains a small "Size limit" field (the same
  page — not a new tab). It accepts `500 MB`, `10 GB` or a bare number in
  MB, with a floor of 1 MB and a ceiling of 10 GB (D1 caps a single
  database at 10 GB); saving stores it in the `settings` table as
  `db_cap_mb` — the same table that holds the default domain — the
  percentage and free space recompute at once, and clearing the field
  restores the default, the Workers Paid size of 10 GB. `POST /usage/cap`
  with `{"cap":"500 MB"}` (or `{"cap":""}` to clear) does it
  programmatically.

### Fixed
- **Logging in never actually kept you logged in.** The session cookie's
  hex signature was decoded with a sliding 16-character window instead of
  two characters per byte, so the decoded signature was garbage and the
  HMAC check failed on every request. The effect: you entered the correct
  password, were redirected with a fresh cookie — and the very next page
  load treated you as logged out and bounced you back to the login
  screen, forever. The decoder now reads two hex characters per byte, and
  a session survives exactly as the 30-day cookie promises.
- The attachment line on `/sent` never rendered: the SQL builds the
  per-message attachment summary with `char(31)` separators, but the
  renderer split it on `char(1)` — a stray control character that never
  matched, so every message showed zero attachments and no download
  links, even ones carrying files. The split now uses the very same
  byte the SQL joins with, and the line renders as intended (now with
  the pre-zip original name beside wrapped files).
- Adding a second attachment replaced the first: a file input replaces
  its whole selection on every pick, so each new `change` event threw
  away the files already listed. The compose script now keeps one
  persistent list that every pick adds to, skips files already on it,
  and clears the input's value after absorbing a pick — so picking the
  same file twice in a row still fires the next `change`.
- The login `next` parameter could be turned into an open redirect:
  `safeNext` rejected protocol-relative `//` starts, but browsers
  normalize backslashes to slashes in URLs, so a crafted
  `?next=/\evil.com` passed the check and hopped off site. Backslashes
  are now refused outright.

### Changed
- The login screen got easier to use: a Show/Hide toggle for the
  password field, a one-shot submit guard that locks the button as
  "Signing in…" the moment the form is first sent (double clicks can no
  longer post twice), the error box marked `role="alert"` for screen
  readers, and a slightly roomier card. Both conveniences run through
  the shared script and degrade gracefully without JavaScript — the
  form itself is still a plain HTML POST.

## 0.11.0

### Added
- CSV import of the send history: an "Import CSV" button beside
  "Export CSV" on `/sent`, posting the picked file to
  `POST /sent/import` (authed like the pages — the form action carries
  `?token=`, because a file upload can't set the `X-Auth-Token`
  header, and a password session works as everywhere else). The parser
  reads exactly what the export writes — the same 14 columns (id,
  date, status, delivery status, Resend ID, from, to, cc, bcc,
  reply-to, subject, content type, body and error), in any column
  order as long as every name is present — with RFC 4180 quoting, an
  optional UTF-8 BOM and CRLF or LF line endings. Files over 25 MB,
  non-CSV uploads and wrong headers are refused before anything is
  written, and `status` must be `sent` or `failed`. Rows are inserted
  in batches of 50 through `DB.batch`, and a result page reports how
  many rows were imported, skipped or invalid, with a reason for every
  rejection. Nothing is re-sent — importing never calls Resend — and
  no schema change or migration is needed.
- Duplicate protection: a row is written whenever it differs in any
  content field — timestamp, status, delivery status, from, to, cc,
  bcc, reply-to, subject, content type, body, error or Resend ID — and
  only records identical in every one of those fields are skipped.
  Identical rows are recognised against the archive by `id` or
  Resend ID where the row has one, by full content when it has
  neither, and against earlier rows of the same file. The import is
  append-only: the `id` from the CSV is reused only when it is still
  free, and a colliding row is stored under a fresh autoincrement `id`
  — existing records are never modified or deleted.
- One-click flow: the file input itself is visually hidden but stays
  keyboard-reachable (the button keeps the focus outline via
  `:focus-within`); clicking "Import CSV" opens the file picker
  directly and picking a file submits the form at once. The only
  JavaScript is a single inline `onchange` attribute — the form itself
  is a plain multipart POST, and the project still carries exactly its
  four inline scripts.

## 0.10.0

### Added
- Search and filter on `/sent`: a plain-HTML form at the top of the page
  with a text box and a status select (All / Sent / Failed), submitted as
  a plain GET so it carries the `?token=` along in a hidden field and
  works with JavaScript disabled. The search covers the entire archive,
  not just the newest 200 shown by default — subject, body, To, CC, BCC,
  From, Reply-To, Resend ID and the error text are all matched,
  case-insensitively. `%` and `_` in the box are matched literally (bound
  parameters with `ESCAPE '\'`, so input can't change the query).
  Matching still returns at most 200 rows, with a match count and a
  Clear link above the list.

## 0.9.0

### Added
- CC and BCC support: `POST /send` accepts two new optional fields, `cc`
  and `bcc`. Both work exactly like `to` — comma-separated, trimmed,
  validated against the same rules — and reach Resend as arrays; omit
  them and they never appear in the payload at all. The compose form
  grows two optional inputs under the To field, and empty inputs send
  nothing. The 50-recipient cap counts to + cc + bcc combined, so the
  new fields can't be used to bypass a limit that was always meant to
  apply per message.
- CC and BCC are archived and shown back: the `emails` table gains
  `cc_addresses` and `bcc_addresses` columns via the same idempotent
  migration as `delivery_status` and `content_type`, so existing
  databases upgrade in place and keep their data. Both appear on
  `/sent` when present, and the CSV export gains `cc` and `bcc` as the
  final two columns — every existing column keeps its position, so
  anything that already parses the export keeps working.

## 0.8.0

### Added
- CSV export of the send history: `GET /sent/export` (authed like the
  pages, so it works as a plain link) plus an "Export CSV" link on
  `/sent`. One row per attempt — successes and failures alike — with id,
  date, status, delivery status, Resend ID, from, to, reply-to, subject,
  content type, archived body and error. RFC 4180 quoting, UTF-8 with BOM
  so Excel keeps non-ASCII subjects intact, CRLF line endings, filename
  `outbox-export-YYYY-MM-DD.csv`. The export covers the entire archive,
  not just the newest 200 shown on `/sent`.

## 0.7.2

### Added
- Default-domain setting: "Set default" on any non-default row at
  `/domains` (stored in the `settings` table). The default is the domain
  preselected in the compose picker and assumed when `POST /send` omits
  `from_domain`. `POST /domains/default` with `{"domain":"example.com"}`
  does it programmatically. Removing the default domain falls back to the
  oldest entry.

### Changed
- Domains are configured only in the dashboard: the `DOMAIN1`/`DOMAIN2`
  variables no longer feed the list in any way — add domains at
  `/domains`. Lists seeded by earlier versions keep what they have.
- Trimmed page taglines: compose reads "Delivered via Resend", the usage
  dashboard "Live from Resend", and the Domains page dropped its explainer
  lines.
- Efficiency: `/usage` runs reconciliation, the rejected count and the
  domain read concurrently; `/sent` reads history and domains together;
  reconciliation looks up only the resend IDs present in Resend's list
  instead of every logged send; the delivery sync checks its 25 emails
  concurrently in batches of five (rate-limit friendly); `/send` runs its
  cheap validation before touching the database; the D1 fallback counts
  run in parallel.
- `/domains` without a DB binding now renders the page with a notice
  instead of a bare error, so the flow never dead-ends.

## 0.7.1

### Added
- Domain management in the dashboard at `/domains`: the sending-domain
  list lives in D1 (new `domains` table) and is edited there — add and
  remove, with the first entry marked as the default. `DOMAIN1`/`DOMAIN2`
  are imported into the list once on first run; afterwards the page is
  the source of truth, and removing a domain really removes it. The
  compose picker, the sidebar footer and `POST /send` validation all
  follow the stored list; `from_domain` outside it is a 400 naming the
  allowed domains. Removing the last remaining domain is refused.
  JSON endpoints `POST /domains/add` and `POST /domains/remove`, authed
  like the other POSTs. Without a DB binding, the environment variables
  keep working directly, as before.

### Changed
- "Log out" in the sidebar is now a link to `GET /logout`, which clears
  the session and returns to `/login`; `POST /logout` still works.
- With no domains configured, the compose page shows an in-page
  "add a domain" prompt instead of a plain error.

## 0.7.0

### Added
- Password protection: set a `PASSWORD` secret and every page sits behind
  a login screen. A correct password sets a signed session cookie —
  HttpOnly, Secure, SameSite=Lax, 30 days — whose signing key is derived
  from the password, so changing the password invalidates every session
  ever issued. A "Log out" button appears in the sidebar. `AUTH_TOKEN`
  keeps working alongside it: either credential grants access, and
  token-only setups behave exactly as before. With both unset the app
  stays open; with `PASSWORD` set and no `AUTH_TOKEN`, `POST /send` and
  `/usage/sync` need the session cookie.
- Second sending domain: set an optional `DOMAIN2` var and the compose
  form grows a domain picker next to the From address (the live preview
  follows it); `POST /send` accepts an optional `from_domain`, validated
  against the configured domains and defaulting to `DOMAIN1`. The sidebar
  footer lists every configured domain. Single-domain setups are
  unchanged.

### Changed
- Secret comparisons (`AUTH_TOKEN` in the header or query string, the
  login password, the session cookie) are now constant-time — previously
  a documented limitation. Failed logins also pause 500 ms.

## 0.6.0

### Added
- Dark mode with a light default: a "Dark mode / Light mode" toggle in the
  sidebar switches every page; the choice is remembered per browser in
  localStorage. The system color-scheme preference is deliberately not
  auto-detected — the first visit is always light. Light mode keeps the
  original palette; dark mode uses contrast-adjusted equivalents of the
  same green/red status colors.
- Mobile support: below 860 px the sidebar collapses into a sticky top bar
  (brand + theme toggle, with Compose / Sent / Usage as horizontally
  scrollable tabs); the usage chart scrolls sideways instead of squashing
  its date labels; stat cards and the delivery/recipients panels reflow to
  one column.

### Changed
- Dashboard layout for all three pages: a persistent sidebar with the
  current page highlighted, an Outbox brand mark, and the sending domain
  shown at the bottom. Page content sits in the main area under its own
  heading ("New message", "Sent messages", "API key usage") instead of a
  lone centered card; the inter-page links moved into the sidebar.
- All styling now runs on CSS custom properties so both themes share one
  ruleset. Rendered email previews — the sandboxed iframes and the compose
  plain-text preview — deliberately stay white in both themes: that is how
  the recipient sees the message.

## 0.5.0

### Added
- HTML email: a "Send as HTML" checkbox on the compose form, and `text`,
  `html` or both in the `POST /send` API — when both are given, the plain
  text is sent as the fallback part. Existing text-only calls are unchanged.
- Preview on the compose page: the Preview button renders the message as
  the recipient will see it — a sandboxed iframe for HTML (scripts blocked),
  plain text otherwise — and toggles back to editing. Toggling the HTML
  checkbox while previewing re-renders live.
- The compose page title is now "Outbox".
- `/sent` shows HTML messages as the rendered sandboxed preview
  automatically; the raw source sits collapsed under a "Source" drop-down.
  HTML messages are marked in the summary line.
- `content_type` column, added by the same idempotent migration as
  `delivery_status`. Rows imported from Resend during reconciliation are
  typed by whether Resend had `text` or `html` for them.

## 0.4.0

### Added
- `/usage` now reads live from Resend on every page load: the total, last
  24 h / 7 d / 30 d, the 14-day chart, delivery statuses and top recipients
  are all computed from Resend's own records (the 100 most recent sends).
- D1 reconciliation on every `/usage` visit: sends Resend knows about that
  the worker never logged are imported with their real timestamps and
  subjects, and stored delivery statuses are refreshed. Best-effort — it
  never blocks the page.
- "Rejected (worker log)" stat card, for attempts Resend refused outright:
  those never enter Resend's own list, so only the worker saw them.
- "Refresh from Resend" button on the dashboard.

### Changed
- Resend is now the source of truth for all send counts; D1 is the
  fallback. If Resend is unreachable, `/usage` shows local database stats
  with a red warning naming the data source instead of failing.

### Fixed
- Usage counts could disagree with Resend (three sent, one shown): the
  dashboard previously counted D1 rows, which only knew about sends logged
  after 0.2.0 — emails sent before that, or from `wrangler dev` (which
  writes to the local database copy), were invisible. Reconciliation also
  back-fills those missing sends into `/sent` on the first `/usage` visit.

## 0.3.0

### Added
- Usage dashboard at `/usage`: total attempts, sent, failed, last 24 h,
  7 days and 30 days, a 14-day bar chart (dark = sent, red = failed,
  hover for details) and the top recipients from the most recent 500
  messages.
- Delivery statuses from Resend: a sync button checks the 25 most recent
  sent emails and records the latest event (`delivered`, `bounce`,
  `complained`…). Statuses also show on the `/sent` page.
- `delivery_status` column, added by an idempotent migration
  (`ALTER TABLE`; the "duplicate column" error is expected and swallowed),
  so existing databases keep their data.
- Navigation links between the compose, history and usage pages.

## 0.2.1

### Fixed
- `D1_ERROR: no such table: emails` on a fresh database: the `emails` table
  is now created automatically on first use, before both the insert and the
  history query. Running a schema by hand is no longer required.

## 0.2.0

### Added
- Send history in D1 (binding `DB`): every attempt — success *and* failure —
  is written in the same request, with the full body, from/to addresses,
  Reply-To, subject, Resend ID, status, error message and timestamp.
- `/sent` page: the last 200 messages, newest first; click a message to
  expand the full body. Green dot for sent, red for failed, with the Resend
  error shown inline.
- DB writes are wrapped so a logging failure never turns a delivered email
  into a false error — the compose form shows a "could not save to history"
  warning instead.

## 0.1.0

### Added
- Initial release: a single-file Cloudflare Worker that sends email
  through the Resend API. No build step, no dependencies; the free tier
  is enough.
- White-background compose form: To (multiple, comma-separated, max 50),
  optional From name and local part (the domain is always `DOMAIN1`, with
  a live preview of the final address), optional Reply-To, subject and
  message.
- `POST /send` JSON endpoint for programmatic use.
- Input validation (recipients, subject, body, Reply-To); the from local
  part is sanitized to `[a-z0-9._-]` and defaults to `noreply`.
- Resend errors are passed through to the form: 401 means a bad key, 403
  usually means the domain isn't verified in Resend yet.
- Optional `AUTH_TOKEN` protection: pages require `?token=…`, API calls
  the `X-Auth-Token` header. **Unset, everything behaves as before.**
