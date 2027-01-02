const RESEND_ENDPOINT = "https://api.resend.com/emails";
const RESEND_LIST_LIMIT = 100;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const MAX_RECIPIENTS = 50;

// Attachments (0.12.0): stored with the attempt, sent via Resend in the
// same request. On Postgres (Neon) there is no practical per-row size
// limit — large values spill to TOAST — so the caps follow Resend
// instead: 40 MB per message after base64 encoding, and base64 adds a
// third, so 25 MB of raw files stays safely under it.
const MAX_ATTACHMENTS = 10;
const MAX_ATTACHMENT_BYTES = 10485760;                 // 10 MB per file
const MAX_ATTACHMENTS_TOTAL = 26214400;                // 25 MB raw per message
const DEFAULT_DB_CAP_BYTES = 10 * 1024 * 1024 * 1024;  // 10 GB (Neon paid plans; the free tier stores 0.5 GB)

// Every file extension Outbox accepts: all of them. There is no allowlist
// or denylist of our own. What the code below handles is the blocklist
// Resend itself enforces on SENDING (their knowledge base: "What
// attachment types are not supported?") — a raw .js/.exe/... attachment
// comes back with a refusal before it ever reaches a mailbox, and most
// mailbox providers (Gmail, Outlook) block the same types at delivery.
// The workaround every provider accepts: the exact same bytes inside a
// zip archive. Outbox therefore wraps such files in a stored (uncompressed)
// zip automatically — filename "script.js" travels as "script.js.zip" with
// the original file inside — and reports the substitution back to the
// sender. Extensions here are matched case-insensitively.
const BLOCKED_EXTS = new Set([
  "adp", "app", "asp", "bas", "bat", "cer", "chm", "cmd", "com", "cpl",
  "crt", "csh", "der", "exe", "fxp", "gadget", "hlp", "hta", "inf", "ins",
  "isp", "its", "js", "jse", "ksh", "lib", "lnk", "mad", "maf", "mag",
  "mam", "maq", "mar", "mas", "mat", "mau", "mav", "maw", "mda", "mdb",
  "mde", "mdt", "mdw", "mdz", "msc", "msh", "msh1", "msh2", "mshxml",
  "msh1xml", "msh2xml", "msi", "msp", "mst", "ops", "pcd", "pif", "plg",
  "prf", "prg", "reg", "scf", "scr", "sct", "shb", "shs", "sys", "ps1",
  "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "tmp", "url", "vb", "vbe",
  "vbs", "vps", "vsmacros", "vss", "vst", "vsw", "vxd", "ws", "wsc",
  "wsf", "wsh", "xnk",
]);

function extOf(name) {
  const m = /\.([A-Za-z0-9]{1,16})$/.exec(String(name || ""));
  return m ? m[1].toLowerCase() : "";
}

function isBlockedType(name) {
  return BLOCKED_EXTS.has(extOf(name));
}

// --- Minimal ZIP writer (stored entries, no dependencies) ---------------
// Enough of the ZIP format to wrap one file: local header, data, central
// directory record, end-of-central-directory. Entries are stored
// uncompressed (method 0), so the archive is the original bytes plus a
// little overhead — extraction yields the attached file byte for byte.

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function zipWrap(name, bytes) {
  const nameBytes = new TextEncoder().encode(String(name));
  const crc = crc32(bytes);
  // MS-DOS timestamp from UTC (ZIP fields carry no zone information).
  const now = new Date();
  const dosTime =
    (now.getUTCHours() << 11) | (now.getUTCMinutes() << 5) | (now.getUTCSeconds() >> 1);
  const dosDate =
    ((now.getUTCFullYear() - 1980) << 9) | ((now.getUTCMonth() + 1) << 5) | now.getUTCDate();

  const local = new Uint8Array(30 + nameBytes.length + bytes.length);
  const lv = new DataView(local.buffer);
  lv.setUint32(0, 0x04034b50, true);   // local file header signature
  lv.setUint16(4, 20, true);           // version needed to extract
  lv.setUint16(6, 0x0800, true);       // flags: UTF-8 filename
  lv.setUint16(8, 0, true);            // method: stored
  lv.setUint16(10, dosTime, true);
  lv.setUint16(12, dosDate, true);
  lv.setUint32(14, crc, true);
  lv.setUint32(18, bytes.length, true);  // compressed size
  lv.setUint32(22, bytes.length, true);  // uncompressed size
  lv.setUint16(26, nameBytes.length, true);
  lv.setUint16(28, 0, true);           // extra field length
  local.set(nameBytes, 30);
  local.set(bytes, 30 + nameBytes.length);

  const central = new Uint8Array(46 + nameBytes.length);
  const cv = new DataView(central.buffer);
  cv.setUint32(0, 0x02014b50, true);   // central directory signature
  cv.setUint16(4, 20, true);           // version made by
  cv.setUint16(6, 20, true);           // version needed
  cv.setUint16(8, 0x0800, true);       // flags: UTF-8 filename
  cv.setUint16(10, 0, true);           // method: stored
  cv.setUint16(12, dosTime, true);
  cv.setUint16(14, dosDate, true);
  cv.setUint32(16, crc, true);
  cv.setUint32(20, bytes.length, true);
  cv.setUint32(24, bytes.length, true);
  cv.setUint16(28, nameBytes.length, true);
  cv.setUint32(42, 0, true);           // local header offset
  central.set(nameBytes, 46);

  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);   // EOCD signature
  ev.setUint16(8, 1, true);            // entries on this disk
  ev.setUint16(10, 1, true);           // entries total
  ev.setUint32(12, central.length, true);
  ev.setUint32(16, local.length, true);

  const out = new Uint8Array(local.length + central.length + end.length);
  out.set(local, 0);
  out.set(central, local.length);
  out.set(end, local.length + central.length);
  return out;
}

// Attachment summary per archived message, computed inside the /sent query:
// the count for the list line, and id<US>filename<US>size<US>orig_filename
// quadruples (US = chr(31) on the Postgres side, a separator that cannot
// appear in real filenames) for the expanded view. string_agg needs the
// separator spelled out — the default would join multiple attachments
// with commas and the groups would fall apart. orig_filename is set when the
// file was wrapped in a zip (blocked type) and names the file inside.
const US = String.fromCharCode(31);
const ATTACHMENT_SUBSELECTS =
  "(SELECT COUNT(*)::int FROM attachments a WHERE a.email_id = emails.id) AS attachment_count, " +
  "(SELECT COALESCE(string_agg(a.id::text || chr(31) || a.filename || chr(31) || a.size::text || " +
  "chr(31) || COALESCE(a.orig_filename, ''), chr(31)), '') " +
  "FROM attachments a WHERE a.email_id = emails.id) AS attachment_files ";

// PASSWORD login sessions: 30-day signed cookies.
const SESSION_MAX_AGE_S = 30 * 24 * 60 * 60;
const SESSION_MAX_AGE_MS = SESSION_MAX_AGE_S * 1000;
const LOGIN_FAIL_DELAY_MS = 500;

// --- Automation (0.13.0): mailing lists and scheduled sends -------------
// The Automation tab keeps two things: mailing lists (named groups of
// recipient addresses) and scheduled sends (a message plus a schedule —
// daily, weekly on a chosen weekday like "every Wednesday", or monthly on
// a chosen day, at a chosen time in a chosen timezone). A Cloudflare cron
// trigger fires the Worker's scheduled() handler every minute; the
// handler checks every active schedule against the wall clock in its own
// timezone and sends the ones that are due, in batches of 50 recipients.
const MAX_LIST_MEMBERS = 500;   // per list; keeps a run inside cron limits
const DOW_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

// Curated timezone choices for the form's dropdown; the server accepts
// any IANA zone (validated through Intl), and the form adds the browser's
// own zone on top of this list when it is not already there.
const TZ_CHOICES = [
  "UTC",
  "Asia/Shanghai", "Asia/Hong_Kong", "Asia/Taipei", "Asia/Tokyo", "Asia/Seoul",
  "Asia/Singapore", "Asia/Bangkok", "Asia/Kolkata", "Asia/Dubai",
  "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Europe/Moscow",
  "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
  "America/Toronto", "America/Mexico_City", "America/Sao_Paulo",
  "Australia/Sydney", "Australia/Melbourne", "Pacific/Auckland",
];

const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

// --- Database (0.14.0): Neon Postgres ------------------------------------
// The archive lives in Postgres on Neon. NEON_KEY — the Postgres
// connection string shown in the Neon dashboard — is set as a secret
// exactly like RESEND_KEY, and queries travel over https using the same
// wire protocol the official serverless driver uses: a POST to the
// account's SQL endpoint (the connection host's first label swapped for
// "api.") with the connection string in a header. Single queries go out
// as {query, params}; arrays run as one transaction in one round trip.
// No extra packages, no build step, no D1 binding.
const NEON_TIMEZONE = "UTC";

function toPgPlaceholders(sql) {
  // SQLite-style "?" become Postgres "$n". Anything inside a single-quoted
  // literal is left alone, so `ESCAPE '\\'` and friends survive intact.
  let out = "";
  let inStr = false;
  let n = 0;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inStr) {
      out += ch;
      if (ch === "'") {
        if (sql[i + 1] === "'") { out += "'"; i++; }
        else inStr = false;
      }
      continue;
    }
    if (ch === "'") { inStr = true; out += ch; continue; }
    if (ch === "?") { n += 1; out += "$" + n; continue; }
    out += ch;
  }
  return out;
}

// Turns one wire-format result ({fields, rows: [[...]], rowCount}) into the
// {results, meta} shape the rest of the app already speaks. Values arrive
// as raw Postgres text (Neon-Raw-Text-Output), so the light type handling
// node-postgres would do happens here: ints and floats become numbers,
// booleans become true/false, and timestamps stay as
// "YYYY-MM-DD HH:MM:SS" text — created_at compares and slices exactly like
// it always has. int8 (COUNT/SUM aggregations) stays a string; the few
// places that do arithmetic convert explicitly with Number().
function processNeonResult(raw) {
  const fields = (raw && raw.fields) || [];
  const names = fields.map(function (f) { return f.name; });
  const oids = fields.map(function (f) { return f.dataTypeID; });
  const rows = (raw && raw.rows) || [];
  function cast(oid, v) {
    if (v === null || v === undefined) return null;
    if (oid === 16) return v === "t" || v === true;
    if (oid === 21 || oid === 23) return parseInt(v, 10);
    if (oid === 700 || oid === 701) return parseFloat(v);
    if (oid === 1114 || oid === 1184) return String(v).replace("T", " ").slice(0, 19);
    return typeof v === "string" ? v : String(v);
  }
  const results = rows.map(function (r) {
    const o = {};
    for (let i = 0; i < names.length; i++) o[names[i]] = cast(oids[i], r[i]);
    return o;
  });
  return {
    results: results,
    meta: {
      changes: (raw && raw.rowCount) || 0,
      last_row_id: null,
    },
  };
}

const NEON_KEY_HELP =
  "\n\nCheck the NEON_KEY secret. It must be the full Postgres connection " +
  "string from the Neon dashboard — it looks like " +
  "postgresql://user:password@ep-xxxx.region.aws.neon.tech/neondb?sslmode=require. " +
  "A Neon API key (napi_…) or a host alone is not enough: the string carries " +
  "the endpoint, the credentials AND the database. If yours names no " +
  "database, set the NEON_DATABASE variable to it (Neon's default is neondb). " +
  "Copy it again from Neon: Project → Dashboard → Connection string.";

function neonDb(env) {
  const raw = String(env.NEON_KEY || "").trim();
  if (!/^postgres(ql)?:\/\//i.test(raw)) {
    // Not a connection string at all — an API key, a bare host, anything
    // else. Fail with a message that says exactly what belongs here
    // instead of a cryptic exception.
    return {
      kind: "neon",
      invalid: "NEON_KEY is not a Postgres connection string — it must be the full connection string from the Neon dashboard (postgresql://user:password@ep-xxxx…/neondb?sslmode=require)." + NEON_KEY_HELP,
      prepare(sql) {
        const boom = async () => { throw new Error(this.invalid); };
        return { all: boom, first: boom, run: boom, bind: () => ({ all: boom, first: boom, run: boom }) };
      },
      async batch() { throw new Error(this.invalid); },
    };
  }

  let connStr = raw;
  let u = null;
  try {
    u = new URL(raw);
  } catch {}
  // NEON_DATABASE (optional): the database name — used when the
  // connection string carries none. Neon's default database is "neondb".
  if (u && (!u.pathname || u.pathname === "/")) {
    const db = String(env.NEON_DATABASE || "").trim() || "neondb";
    u.pathname = "/" + db;
    connStr = u.toString();
  }

  // SQL endpoint candidates, most-preferred first. The official driver
  // swaps the first label of the host for "api."
  // (ep-x.us-east-2.aws.neon.tech → api.us-east-2.aws.neon.tech); the
  // unswapped host serves the same /sql route on older setups, so it is
  // the fallback. Plain IPs and dot-less hosts — local test bridges —
  // keep their host, port included.
  const candidates = [];
  if (u) {
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname);
    const withPort = (h) => "https://" + h + (u.port ? ":" + u.port : "") + "/sql";
    if (isIp || u.hostname.indexOf(".") === -1) {
      candidates.push(withPort(u.hostname));
    } else {
      candidates.push(withPort(u.hostname.replace(/^[^.]+\./, "api.")));
      candidates.push(withPort(u.hostname));
    }
  }

  // The endpoint that actually answered — resolved on the first
  // successful query, then reused so later requests take one path.
  let liveEndpoint = null;

  async function postOne(endpoint, payload) {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Neon-Connection-String": connStr,
        "Neon-Array-Mode": "true",
        "Neon-Raw-Text-Output": "true",
      },
      body: JSON.stringify(payload),
    });
    return res;
  }

  async function postSQL(payload) {
    if (!candidates.length) {
      throw new Error("NEON_KEY could not be parsed as a URL." + NEON_KEY_HELP);
    }
    if (liveEndpoint) {
      // A network error against the live endpoint clears it so the next
      // call re-probes every candidate (a 400 stays: the endpoint answered,
      // the query itself failed).
      try {
        return await readOk(await postOne(liveEndpoint, payload));
      } catch (err) {
        if (err && err.sqlError) throw err;
        liveEndpoint = null;
        throw err;
      }
    }
    const problems = [];
    for (const endpoint of candidates) {
      let res;
      try {
        res = await postOne(endpoint, payload);
      } catch (err) {
        problems.push(endpoint + " — " + err.message);
        continue;
      }
      if (res.ok) {
        liveEndpoint = endpoint;
        return await readOk(res);
      }
      // 400/401/403 means the endpoint processed the request — the
      // failure is in the SQL or the credentials, and no other candidate
      // will change that; report it verbatim. Other statuses (404s,
      // gateway errors) look like routing problems, so the next
      // candidate gets a turn.
      if (res.status === 400 || res.status === 401 || res.status === 403) {
        const data = await res.json().catch(() => ({}));
        const message =
          (data && (data.message || data.error)) ||
            "the Neon SQL endpoint returned HTTP " + res.status + ".";
        throw new Error(
          "Neon answered from " + endpoint + " with: " + message + NEON_KEY_HELP
        );
      }
      problems.push(endpoint + " — HTTP " + res.status);
    }
    throw new Error(
      "Could not reach any Neon SQL endpoint — tried: " +
        problems.join("; ") + "." + NEON_KEY_HELP
    );
  }

  async function readOk(res) {
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(
        (data && (data.message || data.error)) ||
          "the Neon SQL endpoint returned HTTP " + res.status + "." + NEON_KEY_HELP
      );
      err.sqlError = true;
      throw err;
    }
    return data;
  }

  function makeStmt(sql, args) {
    const pgSql = toPgPlaceholders(sql);
    return {
      _sql: sql,
      _args: args,
      async all() {
        const raw = await postSQL({ query: pgSql, params: args });
        return processNeonResult(raw);
      },
      async first() {
        const r = await this.all();
        return r.results.length ? r.results[0] : null;
      },
      async run() {
        // Postgres exposes the new row through RETURNING; D1 reported the
        // generated id as meta.last_row_id, so the shim keeps that
        // contract. RETURNING * (not RETURNING id) keeps this working for
        // tables without an id column, like settings.
        const q = /^\s*INSERT\b/i.test(pgSql) && !/\bRETURNING\b/i.test(pgSql)
          ? pgSql + " RETURNING *"
          : pgSql;
        const raw = await postSQL({ query: q, params: args });
        const out = processNeonResult(raw);
        const first = out.results.length ? out.results[0] : null;
        const lastRowId =
          first && first.id !== undefined && first.id !== null ? Number(first.id) : null;
        return { meta: { changes: out.meta.changes, last_row_id: lastRowId } };
      },
    };
  }

  return {
    kind: "neon",
    prepare(sql) {
      const base = makeStmt(sql, []);
      const stmt = { all: base.all, first: base.first, run: base.run, _sql: sql, _args: [] };
      stmt.bind = function (...args) { return makeStmt(sql, args); };
      return stmt;
    },
    // One round trip; the endpoint runs the whole array as a transaction.
    // No RETURNING injection here — no batch caller reads a generated id.
    async batch(stmts) {
      const queries = stmts.map(function (s) {
        return { query: toPgPlaceholders(s._sql), params: s._args };
      });
      const raw = await postSQL({ queries: queries });
      const items = (raw && raw.results) || [];
      return stmts.map(function (s, i) {
        return processNeonResult(items[i] || {});
      });
    },
  };
}

// Hooks the adapter up wherever a database is expected. With no NEON_KEY
// the app behaves exactly like it did without a D1 binding — every page
// explains what is missing instead of dead-ending.
function ensureDb(env) {
  if (env.NEON_KEY && !env.DB) env.DB = neonDb(env);
}

// Anything that escapes a route lands here as a plain, readable page
// instead of "Error 1101". Database trouble gets the NEON_KEY guidance
// attached; everything else shows the raw message.
function unexpectedErrorPage(err) {
  const msg = String((err && err.message) || err || "unknown error");
  const dbish = /neon|postgres|database|sql|neon_key/i.test(msg);
  const body =
    "Outbox could not complete this request.\n\n" + msg +
    (dbish ? NEON_KEY_HELP : "") +
    "\n\nIf this keeps happening, check the Worker logs for the full exception.";
  return new Response(body, {
    status: 500,
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// RFC 4180: quote a CSV field only when it contains a comma, quote, CR or
// LF; embedded quotes are doubled. null/undefined become empty fields.
function csvField(v) {
  if (v === null || v === undefined) return "";
  const s = String(v);
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

// 1536 -> "1.5 KB", 1048576 -> "1.0 MB" — the units the storage meter and
// the attachment lists are shown in.
function humanBytes(n) {
  let v = Number(n) || 0;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return (u === 0 ? String(v) : v >= 100 ? v.toFixed(0) : v.toFixed(1)) + " " + units[u];
}

// Uint8Array -> base64, in chunks so large files don't blow the argument
// limit of String.fromCharCode.
function bytesToBase64(bytes) {
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

// "a@b.com, c@d.com " -> ["a@b.com", "c@d.com"]; empty pieces dropped.
// Used for To, Cc and Bcc alike — all three accept the same format.
function splitAddresses(v) {
  return String(v || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function redirect(location, status = 302) {
  return new Response(null, {
    status,
    headers: { Location: location, "Cache-Control": "no-store" },
  });
}

function sleep(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

// --- Access control (AUTH_TOKEN and/or PASSWORD) ------------------------
// Compares two strings without leaking contents through timing: hash both,
// then compare the digests with a data-independent loop.
async function constantTimeEqual(a, b) {
  const enc = new TextEncoder();
  const digests = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b))),
  ]);
  const x = new Uint8Array(digests[0]);
  const y = new Uint8Array(digests[1]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

let sessionKeyCache = null;

// The session signing key is derived from PASSWORD itself, so rotating the
// password invalidates every cookie ever issued.
async function sessionKey(env) {
  if (sessionKeyCache) return sessionKeyCache;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode("outbox-session-key:" + env.PASSWORD)
  );
  sessionKeyCache = await crypto.subtle.importKey(
    "raw", digest, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]
  );
  return sessionKeyCache;
}

async function sessionHmacHex(env, message) {
  const key = await sessionKey(env);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.prototype.map.call(new Uint8Array(sig), function (b) {
    return ("0" + b.toString(16)).slice(-2);
  }).join("");
}

// Inverse of bytesToBase64: attachment bytes ride through the JSON wire
// protocol as base64 text and come back out as exact original bytes.
function base64ToBytes(b64) {
  const bin = atob(String(b64 || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexToBytes(hex) {
  // Two hex characters per byte — the signature is 64 chars for 32 bytes.
  // (An earlier build slid a 16-char window and kept its last two chars,
  // decoding every signature into garbage so no session ever verified.)
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

async function hasValidSession(request, env) {
  if (!env.PASSWORD) return false;
  const m = /(?:^|;\s*)outbox_session=([0-9]+\.[0-9a-f]{64})/.exec(
    request.headers.get("Cookie") || ""
  );
  if (!m) return false;
  const parts = m[1].split(".");
  if (parseInt(parts[0], 10) < Date.now()) return false;
  const key = await sessionKey(env);
  return crypto.subtle.verify(
    "HMAC",
    key,
    hexToBytes(parts[1]),
    new TextEncoder().encode("outbox-session." + parts[0])
  );
}

// POST endpoints: the X-Auth-Token header (when AUTH_TOKEN is set) or a
// valid login session (when PASSWORD is set). With neither configured the
// endpoint stays open, exactly as before.
async function isAuthorized(request, env) {
  if (!env.AUTH_TOKEN && !env.PASSWORD) return true;
  if (env.AUTH_TOKEN && (await constantTimeEqual(request.headers.get("x-auth-token") || "", env.AUTH_TOKEN))) {
    return true;
  }
  if (env.PASSWORD && (await hasValidSession(request, env))) return true;
  return false;
}

// Pages: a valid ?token= (when AUTH_TOKEN is set) or a login session.
async function pageAuthOk(request, env, url) {
  if (!env.AUTH_TOKEN && !env.PASSWORD) return true;
  if (env.AUTH_TOKEN && (await constantTimeEqual(url.searchParams.get("token") || "", env.AUTH_TOKEN))) {
    return true;
  }
  if (env.PASSWORD && (await hasValidSession(request, env))) return true;
  return false;
}

// Returns null when a page request may proceed; otherwise the response to
// send instead — a login redirect when PASSWORD protection is on, or the
// old plain 401 for AUTH_TOKEN-only setups.
async function requirePage(request, env, url) {
  if (await pageAuthOk(request, env, url)) return null;
  if (env.PASSWORD) {
    return redirect("/login?next=" + encodeURIComponent(url.pathname + url.search));
  }
  return new Response("Unauthorized", { status: 401 });
}

// The post-login destination must be a same-site path: it starts with "/",
// is not protocol-relative ("//"), and carries no header-breaking chars.
// Backslashes are refused too — browsers normalize "\" to "/" in URLs, so
// "/\evil.com" would otherwise pass the "//" check and still redirect off
// site.
function safeNext(raw) {
  const s = String(raw || "");
  if (!s.startsWith("/") || s.startsWith("//") || /[\r\n\\]/.test(s)) return "/";
  return s;
}

// --- Auto schema creation + migration ------------------------------------
let schemaReady = false;

// Postgres DDL. Everything is idempotent: CREATE ... IF NOT EXISTS never
// errors on an existing table, and the column migrations run inside
// DO-blocks that swallow the "duplicate column" case — so the whole set
// travels as ONE batched transaction (a single round trip) on every
// fresh isolate. ids are SERIAL (int4), which Postgres JSON-encodes as
// numbers; created_at stays TEXT in the same "YYYY-MM-DD HH:MM:SS"
// format the archive has always used, so slicing and text comparisons
// keep working.
const PG_NOW_TEXT =
  "to_char(now() AT TIME ZONE '" + NEON_TIMEZONE + "', 'YYYY-MM-DD HH24:MI:SS')";

const PG_SCHEMA_STATEMENTS = [
  "CREATE TABLE IF NOT EXISTS emails (" +
    "id SERIAL PRIMARY KEY, " +
    "resend_id TEXT, " +
    "from_address TEXT NOT NULL, " +
    "to_addresses TEXT NOT NULL, " +
    "cc_addresses TEXT, " +
    "bcc_addresses TEXT, " +
    "reply_to TEXT, " +
    "subject TEXT NOT NULL, " +
    "body TEXT NOT NULL, " +
    "content_type TEXT, " +
    "status TEXT NOT NULL DEFAULT 'sent', " +
    "error TEXT, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
  "CREATE INDEX IF NOT EXISTS idx_emails_created ON emails (created_at DESC)",
  "CREATE TABLE IF NOT EXISTS domains (" +
    "id SERIAL PRIMARY KEY, " +
    "domain TEXT NOT NULL UNIQUE, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
  "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS attachments (" +
    "id SERIAL PRIMARY KEY, " +
    "email_id INTEGER NOT NULL, " +
    "filename TEXT NOT NULL, " +
    "content_type TEXT, " +
    "size INTEGER NOT NULL, " +
    "data TEXT NOT NULL, " +
    "orig_filename TEXT" +
    ")",
  "CREATE INDEX IF NOT EXISTS idx_attachments_email ON attachments (email_id)",
  "CREATE TABLE IF NOT EXISTS lists (" +
    "id SERIAL PRIMARY KEY, " +
    "name TEXT NOT NULL UNIQUE, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
  "CREATE TABLE IF NOT EXISTS list_members (" +
    "id SERIAL PRIMARY KEY, " +
    "list_id INTEGER NOT NULL, " +
    "email TEXT NOT NULL, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + "), " +
    "UNIQUE (list_id, email)" +
    ")",
  "CREATE INDEX IF NOT EXISTS idx_list_members_list ON list_members (list_id)",
  "CREATE TABLE IF NOT EXISTS inbox (" +
    "id SERIAL PRIMARY KEY, " +
    "direction TEXT NOT NULL DEFAULT 'in', " +
    "from_address TEXT NOT NULL, " +
    "from_name TEXT, " +
    "to_address TEXT NOT NULL, " +
    "subject TEXT NOT NULL DEFAULT '', " +
    "body TEXT NOT NULL DEFAULT '', " +
    "html_body TEXT, " +
    "message_id TEXT, " +
    "in_reply_to TEXT, " +
    "references_hdr TEXT, " +
    "thread_root INTEGER, " +
    "read INTEGER NOT NULL DEFAULT 0, " +
    "trashed INTEGER NOT NULL DEFAULT 0, " +
    "folder TEXT NOT NULL DEFAULT 'inbox', " +
    "starred INTEGER NOT NULL DEFAULT 0, " +
    "labels TEXT NOT NULL DEFAULT '', " +
    "list_unsub TEXT, " +
    "list_id TEXT, " +
    "resend_id TEXT, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
  "CREATE INDEX IF NOT EXISTS idx_inbox_thread ON inbox (thread_root)",
  "CREATE TABLE IF NOT EXISTS labels (" +
    "id SERIAL PRIMARY KEY, " +
    "name TEXT NOT NULL UNIQUE, " +
    "color TEXT NOT NULL DEFAULT '#6d4aff', " +
    "kind TEXT NOT NULL DEFAULT 'label', " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
  "CREATE TABLE IF NOT EXISTS automations (" +
    "id SERIAL PRIMARY KEY, " +
    "name TEXT NOT NULL, " +
    "subject TEXT NOT NULL, " +
    "body TEXT NOT NULL, " +
    "content_type TEXT NOT NULL DEFAULT 'text', " +
    "from_name TEXT, " +
    "from_local TEXT NOT NULL DEFAULT 'noreply', " +
    "from_domain TEXT NOT NULL, " +
    "reply_to TEXT, " +
    "list_id INTEGER, " +
    "to_addresses TEXT, " +
    "freq TEXT NOT NULL DEFAULT 'weekly', " +
    "weekday INTEGER, " +
    "monthday INTEGER, " +
    "time TEXT NOT NULL DEFAULT '09:00', " +
    "tz TEXT NOT NULL DEFAULT 'UTC', " +
    "active INTEGER NOT NULL DEFAULT 1, " +
    "interval_minutes INTEGER, " +
    "interval_anchor INTEGER, " +
    "last_run_key TEXT, " +
    "last_run_at TEXT, " +
    "last_status TEXT, " +
    "last_error TEXT, " +
    "last_sent INTEGER NOT NULL DEFAULT 0, " +
    "last_failed INTEGER NOT NULL DEFAULT 0, " +
    "run_count INTEGER NOT NULL DEFAULT 0, " +
    "created_at TEXT NOT NULL DEFAULT (" + PG_NOW_TEXT + ")" +
    ")",
];

// Column migrations for databases created by older builds. Each runs
// inside a DO-block that swallows the duplicate-column case, so a batch
// containing them can never abort.
function pgAddColumn(table, column, type) {
  return (
    "DO $$ BEGIN ALTER TABLE " + table + " ADD COLUMN " + column + " " + type +
    "; EXCEPTION WHEN duplicate_column THEN NULL; END $$;"
  );
}

const PG_COLUMN_MIGRATIONS = [
  pgAddColumn("emails", "delivery_status", "TEXT"),
  pgAddColumn("emails", "content_type", "TEXT"),
  pgAddColumn("emails", "cc_addresses", "TEXT"),
  pgAddColumn("emails", "bcc_addresses", "TEXT"),
  pgAddColumn("emails", "source", "TEXT"),
  pgAddColumn("attachments", "orig_filename", "TEXT"),
  pgAddColumn("automations", "interval_minutes", "INTEGER"),
  pgAddColumn("automations", "interval_anchor", "INTEGER"),
  pgAddColumn("inbox", "trashed", "INTEGER NOT NULL DEFAULT 0"),
  pgAddColumn("inbox", "folder", "TEXT NOT NULL DEFAULT 'inbox'"),
  pgAddColumn("inbox", "starred", "INTEGER NOT NULL DEFAULT 0"),
  pgAddColumn("inbox", "labels", "TEXT NOT NULL DEFAULT ''"),
  pgAddColumn("inbox", "list_unsub", "TEXT"),
  pgAddColumn("inbox", "list_id", "TEXT"),
  // one-time carry-over: 0.15.x marked trash with the trashed flag —
  // 0.16.0 keeps trash as a folder value instead
  "UPDATE inbox SET folder = 'trash' WHERE trashed = 1 AND folder = 'inbox'",
];

async function ensureSchema(env) {
  if (schemaReady || !env.DB) return;
  await env.DB.batch(
    PG_SCHEMA_STATEMENTS.concat(PG_COLUMN_MIGRATIONS).map(function (s) {
      return env.DB.prepare(s);
    })
  );
  schemaReady = true;
}

// The effective sending-domain list, the default first. Read from the
// single query; empty until domains are added at /domains. Without a DB
// binding there are no domains (the /domains page says so).
async function getDomains(env) {
  if (!env.DB) return [];
  await ensureSchema(env);
  try {
    const r = await env.DB.prepare(
      "SELECT d.domain FROM domains d " +
      "LEFT JOIN settings s ON s.key = 'default_domain' AND s.value = d.domain " +
      "ORDER BY CASE WHEN s.value IS NOT NULL THEN 0 ELSE 1 END, d.id ASC"
    ).all();
    if (r && r.results) return r.results.map(function (row) { return row.domain; });
  } catch {}
  return [];
}

// --- Routing ------------------------------------------------------------
export default {
  // Cron trigger entry point (0.13.0): pair the deploy with a
  // "* * * * *" trigger (dashboard: Settings → Trigger events → Cron
  // triggers, or "triggers": {"crons": ["* * * * *"]} in wrangler.jsonc)
  // and every minute this checks every active schedule in its own
  // timezone and sends the ones that are due.
  async scheduled(event, env, ctx) {
    ensureDb(env);
    await runDueAutomations(env);
  },

  // Cloudflare Email Routing delivers inbound mail here. Messages
  // addressed to any domain in the Domains list are parsed and stored in
  // the inbox table (threaded by Message-ID / In-Reply-To / References);
  // everything else is rejected so the sender gets a bounce.
  async email(message, env, ctx) {
    ensureDb(env);
    try {
      await handleInboundEmail(message, env);
    } catch (err) {
      try {
        message.setReject("Outbox could not store the message: " +
          String((err && err.message) || err));
      } catch {}
    }
  },

  async fetch(request, env, ctx) {
    ensureDb(env);
    try {
      return await handleRequest(request, env, ctx);
    } catch (err) {
      return unexpectedErrorPage(err);
    }
  },
};

// The full route dispatcher, kept separate so the exported fetch can turn
// any uncaught exception into a readable page — an unhandled throw would
// otherwise surface as Cloudflare's "Error 1101" with nothing to go on.
async function handleRequest(request, env, ctx) {
  const url = new URL(request.url);
    const showLogout = !!env.PASSWORD;
    // Secure only over https: browsers refuse to STORE a Secure cookie on
    // a plain-HTTP origin (wrangler dev, http previews), so a correct
    // password used to log you in and bounce you straight back out. On
    // https origins — every real deployment — the attribute is kept.
    const isHttps = url.protocol === "https:" ||
      /(^|,\s*)https/i.test(request.headers.get("x-forwarded-proto") || "");

    // Login (only active when PASSWORD is set)
    if (url.pathname === "/login") {
      if (!env.PASSWORD) return redirect("/");

      if (request.method === "GET") {
        if (await hasValidSession(request, env)) {
          return redirect(safeNext(url.searchParams.get("next")));
        }
        return new Response(renderLoginPage(safeNext(url.searchParams.get("next")), null), {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

      if (request.method === "POST") {
        let form = null;
        try {
          form = await request.formData();
        } catch {}
        const password = form ? String(form.get("password") || "") : "";
        const next = safeNext(form ? form.get("next") : "/");

        if (password && (await constantTimeEqual(password, env.PASSWORD))) {
          const exp = Date.now() + SESSION_MAX_AGE_MS;
          const sig = await sessionHmacHex(env, "outbox-session." + exp);
          return new Response(null, {
            status: 303,
            headers: {
              Location: next,
              "Cache-Control": "no-store",
              "Set-Cookie":
                "outbox_session=" + exp + "." + sig +
                "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + SESSION_MAX_AGE_S +
                (isHttps ? "; Secure" : ""),
            },
          });
        }

        await sleep(LOGIN_FAIL_DELAY_MS);
        return new Response(renderLoginPage(next, "Wrong password — try again."), {
          status: 401,
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
    }

    // Log out: clears the session cookie and returns to the login page.
    // GET is what the sidebar link uses; POST is kept for older callers.
    if (url.pathname === "/logout" && (request.method === "GET" || request.method === "POST")) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: env.PASSWORD ? "/login" : "/",
          "Cache-Control": "no-store",
          "Set-Cookie": "outbox_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (isHttps ? "; Secure" : ""),
        },
      });
    }

    // The mailbox: landing on / opens the Inbox (Proton-style).
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      return renderMailboxPage(env, token, showLogout, "inbox", null, url.searchParams.get("page"));
    }

    // The full-page composer (the New message button opens it as a modal
    // over the mailbox instead; this page stays for direct links).
    if (request.method === "GET" && url.pathname === "/compose") {
      if (!env.RESEND_KEY) {
        return new Response(
          "Worker is not configured. Set the RESEND_KEY environment variable.",
          { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }

      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      const domains = await getDomains(env);

      if (domains.length === 0) {
        const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
        const content =
          '<div class="page-head"><h1>New message</h1>' +
          '<p class="sub">Delivered via Resend · stored on Neon</p></div>' +
          '<div class="card">' +
          '<div class="warn">No sending domains are configured yet.</div>' +
          '<p class="muted">Add your first domain to start sending.</p>' +
          '<a class="btn" href="/domains' + tokenParam + '">Add a domain</a>' +
          "</div>";
        const sideNav = await buildMailboxNav(env, token, "compose");
        return new Response(
          renderShell({
            title: "New message — Outbox",
            active: "compose",
            mailboxMode: true,
            mailboxMode: true,
            sideNav: sideNav,
            token: token,
            domains: domains,
            showLogout: showLogout,
            content: content,
          }),
          { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
        );
      }

      return new Response(
        renderPage(domains, token, showLogout, await getSignatureTemplate(env), await getUiPrefs(env), await buildMailboxNav(env, token, "compose")),
        { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
      );
    }

    // Sent-messages history (with search, and the import-result banner
    // parameters that POST /sent/import redirects back with)
    if (request.method === "GET" && url.pathname === "/sent") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      if (!env.DB) {
        return new Response(
          "No database: set the NEON_KEY secret to your Neon connection string.",
          { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }

      await ensureSchema(env);

      // Search: a free-text query (matched against the message columns with
      // LIKE, user wildcards escaped) and/or a status filter. With neither
      // parameter the query is exactly what older builds ran.
      const q = String(url.searchParams.get("q") || "").trim();
      const statusParam = String(url.searchParams.get("status") || "").trim();
      const status = statusParam === "sent" || statusParam === "failed" ? statusParam : "";
      const filtered = q !== "" || status !== "";

      // Import outcome, carried here by the redirect after POST
      // /sent/import. Any of the count parameters present means: show it.
      const countParam = function (name) {
        const v = url.searchParams.get(name);
        return v !== null && /^\d+$/.test(v) ? parseInt(v, 10) : null;
      };
      const notice = {
        imported: countParam("imported"),
        skipped: countParam("skipped"),
        invalid: countParam("invalid"),
        errs: String(url.searchParams.get("errs") || ""),
      };
      const showNotice =
        notice.imported !== null || notice.skipped !== null || notice.invalid !== null;

      // History, the domain list and (when searching) the total match
      // count are independent — read them all at once.
      let rows = [];
      let domains = [];
      let totalMatches = null;
      try {
        const reads = [getDomains(env)];
        if (filtered) {
          const where = [];
          const binds = [];
          if (q !== "") {
            const likeCols = [
              "subject", "body", "to_addresses", "cc_addresses", "bcc_addresses",
              "from_address", "reply_to", "resend_id", "error",
            ];
            const pattern =
              "%" + q.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_") + "%";
            where.push("(" + likeCols.map(function (c) { return c + " LIKE ? ESCAPE '\\'"; }).join(" OR ") + ")");
            binds.push(pattern);
          }
          if (status !== "") {
            where.push("status = ?");
            binds.push(status);
          }
          const whereSql = where.length ? " WHERE " + where.join(" AND ") : "";
          reads.push(
            env.DB.prepare("SELECT *, " + ATTACHMENT_SUBSELECTS + "FROM emails" + whereSql + " ORDER BY id DESC LIMIT 200")
              .bind(...binds).all(),
            env.DB.prepare("SELECT COUNT(*)::int AS c FROM emails" + whereSql).bind(...binds).first()
          );
        } else {
          reads.push(env.DB.prepare("SELECT *, " + ATTACHMENT_SUBSELECTS + "FROM emails ORDER BY id DESC LIMIT 200").all());
        }
        const settled = await Promise.all(reads);
        domains = settled[0];
        rows = (settled[1] && settled[1].results) || [];
        if (filtered) totalMatches = settled[2] ? (settled[2].c || 0) : rows.length;
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }

      const prefs = await getUiPrefs(env);
      const sideNav = await buildMailboxNav(env, token, "sent");
      return new Response(
        renderSentPage(rows, token, domains, showLogout, {
          q: q,
          status: status,
          filtered: filtered,
          totalMatches: totalMatches,
          notice: showNotice ? notice : null,
          importError: String(url.searchParams.get("import_error") || ""),
        }, sideNav, prefs),
        { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
      );
    }

    // CSV export of the full send history
    if (request.method === "GET" && url.pathname === "/sent/export") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      if (!env.DB) {
        return new Response(
          "No database: set the NEON_KEY secret to your Neon connection string.",
          { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }

      await ensureSchema(env);

      let rows = [];
      try {
        // The whole archive, not just the newest 200 shown on /sent.
        const result = await env.DB.prepare("SELECT * FROM emails ORDER BY id DESC").all();
        rows = result.results || [];
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }

      const header =
        "id,date,status,delivery_status,resend_id,from,to,cc,bcc,reply_to,subject,content_type,body,error";
      const lines = rows.map(function (r) {
        return [
          r.id, r.created_at, r.status, r.delivery_status, r.resend_id,
          r.from_address, r.to_addresses, r.cc_addresses, r.bcc_addresses,
          r.reply_to, r.subject,
          r.content_type, r.body, r.error,
        ].map(csvField).join(",");
      });

      // UTF-8 BOM so Excel decodes non-ASCII subjects correctly; CRLF
      // line endings per RFC 4180.
      const csv = "\uFEFF" + [header].concat(lines).join("\r\n") + "\r\n";
      const filename = "outbox-export-" + new Date().toISOString().slice(0, 10) + ".csv";

      return new Response(csv, {
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="' + filename + '"',
          "Cache-Control": "no-store",
        },
      });
    }

    // Import sent emails from a CSV file — exactly the format
    // GET /sent/export writes. Appended to the archive with dedup.
    if (request.method === "POST" && url.pathname === "/sent/import") {
      return handleImport(request, env, url);
    }

    // Download one stored attachment. Authed like the pages: the links on
    // /sent carry ?token=, since a download link cannot send headers either.
    if (request.method === "GET" && url.pathname.startsWith("/attachments/")) {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      if (!env.DB) {
        return new Response("No database: set the NEON_KEY secret to your Neon connection string.", {
          status: 500,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      await ensureSchema(env);
      const m = /^\/attachments\/(\d+)$/.exec(url.pathname);
      if (!m) return new Response("Not found", { status: 404 });

      let row = null;
      try {
        row = await env.DB.prepare(
          "SELECT filename, content_type, size, data FROM attachments WHERE id = ?"
        ).bind(Number(m[1])).first();
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }
      if (!row) {
        return new Response("Attachment not found", {
          status: 404,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      // data rides as base64 text (the JSON wire protocol carries no
      // binary), so it is decoded back to the exact original bytes here.
      const bytes = base64ToBytes(String(row.data || ""));
      const name = String(row.filename || "attachment");
      const asciiName = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
      const safeType = /^[\w.\/+ -]{1,100}$/.test(String(row.content_type || ""))
        ? String(row.content_type)
        : "application/octet-stream";
      return new Response(bytes, {
        headers: {
          "Content-Type": safeType,
          "Content-Disposition":
            'attachment; filename="' + asciiName + '"; filename*=UTF-8\'\'' + encodeURIComponent(name),
          "Content-Length": String(bytes.byteLength),
          "Cache-Control": "no-store",
        },
      });
    }

    // Usage dashboard — reads live from Resend (with the local DB as fallback)
    if (request.method === "GET" && url.pathname === "/usage") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      if (!env.RESEND_KEY) {
        return new Response(
          "RESEND_KEY is not set.",
          { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }

      if (env.DB) await ensureSchema(env);

      const resend = await getResendStats(env);
      let stats;
      let domains;

      if (resend.ok) {
        // Reconciliation back-fills the database in the background so the page
        // renders as soon as Resend answers, instead of waiting on a
        // chain of database writes. Without a waitUntil-capable context
        // (tests, exotic runtimes) it runs inline as before.
        if (env.DB) {
          const reconcile = reconcileFromResend(env, resend.list);
          if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(reconcile);
          else await reconcile;
        }
        const settled = await Promise.all([getDomains(env), countRejected(env)]);
        domains = settled[0];
        stats = resend.stats;
        stats.cards.push({ num: settled[1], lbl: "Rejected (worker log)", bad: true });
      } else {
        stats = env.DB ? await getLocalStats(env) : emptyStats();
        stats.warning =
          "Could not read from Resend (" + resend.error + ") — showing local database stats instead.";
        domains = await getDomains(env);
      }

      // The storage meter reads the database directly; Resend being unreachable
      // doesn't affect it, and no database means no card at all.
      const storage = env.DB ? await getStorageInfo(env) : null;

      return new Response(renderUsagePage(stats, token, domains, showLogout, storage, await buildMailboxNav(env, token, "usage"), await getUiPrefs(env)), {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    // Refresh delivery details for the most recent emails
    if (request.method === "POST" && url.pathname === "/usage/sync") {
      if (!(await isAuthorized(request, env))) {
        return json({ success: false, error: "Unauthorized." }, 401);
      }
      if (!env.DB) {
        return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      }
      if (!env.RESEND_KEY) {
        return json({ success: false, error: "RESEND_KEY is not set." }, 500);
      }

      await ensureSchema(env);
      const result = await syncDeliveryStatuses(env);
      return json({ success: true, checked: result.checked, byStatus: result.byStatus });
    }

    // Save (or clear) the database size limit shown on the Usage page.
    // Written to the settings table — the meter reads it from there, no
    // environment variable is involved.
    if (request.method === "POST" && url.pathname === "/usage/cap") {
      if (!(await isAuthorized(request, env))) {
        return json({ success: false, error: "Unauthorized." }, 401);
      }
      if (!env.DB) {
        return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      }
      await ensureSchema(env);

      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }

      const parsed = parseCapInput(body && body.cap);
      if (parsed.error) return json({ success: false, error: parsed.error }, 400);

      try {
        await env.DB.prepare("DELETE FROM settings WHERE key = 'db_cap_mb'").run();
        if (parsed.mb !== undefined) {
          await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('db_cap_mb', ?)")
            .bind(String(parsed.mb))
            .run();
        }
      } catch (err) {
        return json({ success: false, error: "Could not save the limit: " + err.message }, 500);
      }
      return json({ success: true, cap_mb: parsed.mb === undefined ? null : parsed.mb });
    }

    // Domain management page
    if (request.method === "GET" && url.pathname === "/domains") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";

      // Without a DB binding nothing can be managed — but show the page
      // with a notice instead of a dead 500, so the flow never dead-ends.
      if (!env.DB) {
        const content =
          '<div class="page-head"><h1>Domains</h1></div>' +
          '<div class="card">' +
          '<div class="warn">Domain management needs a database — set the NEON_KEY secret to your Neon connection string.</div>' +
          '<p class="muted">Bind a database, then add your sending domains here.</p>' +
          "</div>";
        return new Response(
          renderShell({
            title: "Domains — Outbox",
            active: "domains",
            token: token,
            domains: [],
            showLogout: showLogout,
            content: content,
          }),
          { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
        );
      }

      const domains = await getDomains(env);
      return new Response(renderDomainsPage(domains, token, showLogout), {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    // Add a sending domain
    if (request.method === "POST" && url.pathname === "/domains/add") {
      if (!(await isAuthorized(request, env))) {
        return json({ success: false, error: "Unauthorized." }, 401);
      }
      if (!env.DB) {
        return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      }
      await ensureSchema(env);

      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }

      const domain = String((body && body.domain) || "")
        .trim()
        .toLowerCase()
        .replace(/\.$/, "");
      if (!DOMAIN_RE.test(domain) || domain.length > 253) {
        return json(
          { success: false, error: "That does not look like a domain (e.g. example.com)." },
          400
        );
      }

      try {
        const existing = await env.DB.prepare("SELECT id FROM domains WHERE domain = ?")
          .bind(domain)
          .first();
        if (existing) {
          return json({ success: false, error: domain + " is already on the list." }, 400);
        }
        await env.DB.prepare("INSERT INTO domains (domain) VALUES (?)").bind(domain).run();
      } catch (err) {
        return json({ success: false, error: "Could not save the domain: " + err.message }, 500);
      }
      return json({ success: true, domain: domain });
    }

    // Remove a sending domain (the last one is refused — compose needs it)
    if (request.method === "POST" && url.pathname === "/domains/remove") {
      if (!(await isAuthorized(request, env))) {
        return json({ success: false, error: "Unauthorized." }, 401);
      }
      if (!env.DB) {
        return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      }
      await ensureSchema(env);

      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }

      const domain = String((body && body.domain) || "").trim().toLowerCase();
      if (!domain) {
        return json({ success: false, error: "Which domain?" }, 400);
      }

      try {
        const countRow = await env.DB.prepare("SELECT COUNT(*)::int AS c FROM domains").first();
        if (countRow && countRow.c && countRow.c <= 1) {
          return json(
            { success: false, error: "At least one domain must remain — add another before removing this one." },
            400
          );
        }
        const result = await env.DB.prepare("DELETE FROM domains WHERE domain = ?")
          .bind(domain)
          .run();
        if (!result.meta || !result.meta.changes) {
          return json({ success: false, error: domain + " is not on the list." }, 400);
        }
      } catch (err) {
        return json({ success: false, error: "Could not update the list: " + err.message }, 500);
      }
      // If the default domain was just removed, the setting is dropped so
      // the oldest entry takes over. Best-effort.
      try {
        await env.DB.prepare(
          "DELETE FROM settings WHERE key = 'default_domain' AND value = ?"
        ).bind(domain).run();
      } catch {}
      return json({ success: true });
    }

    // Set the default sending domain
    if (request.method === "POST" && url.pathname === "/domains/default") {
      if (!(await isAuthorized(request, env))) {
        return json({ success: false, error: "Unauthorized." }, 401);
      }
      if (!env.DB) {
        return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      }
      await ensureSchema(env);

      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }

      const domain = String((body && body.domain) || "").trim().toLowerCase();
      if (!domain) {
        return json({ success: false, error: "Which domain?" }, 400);
      }

      try {
        const existing = await env.DB.prepare("SELECT id FROM domains WHERE domain = ?")
          .bind(domain)
          .first();
        if (!existing) {
          return json({ success: false, error: domain + " is not on the list." }, 400);
        }
        await env.DB.prepare("DELETE FROM settings WHERE key = 'default_domain'").run();
        await env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('default_domain', ?)"
        ).bind(domain).run();
      } catch (err) {
        return json({ success: false, error: "Could not save the default: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // --- Automation (0.13.0): mailing lists + scheduled sends ------------

    // The Automation tab
    if (request.method === "GET" && url.pathname === "/automation") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";

      if (!env.DB) {
        const content =
          '<div class="page-head"><h1>Automation</h1></div>' +
          '<div class="card">' +
          '<div class="warn">Automation needs a database — set the NEON_KEY secret to your Neon connection string.</div>' +
          '<p class="muted">Bind a database, then set up mailing lists and scheduled sends here.</p>' +
          "</div>";
        return new Response(
          renderShell({
            title: "Automation — Outbox",
            active: "automation",
            mailboxMode: true,
            token: token,
            domains: [],
            showLogout: showLogout,
            content: content,
          }),
          { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
        );
      }

      await ensureSchema(env);
      let domains = [];
      let lists = [];
      let memberRows = [];
      let autoRows = [];
      try {
        const reads = await Promise.all([
          getDomains(env),
          env.DB.prepare("SELECT * FROM lists ORDER BY id ASC").all(),
          env.DB.prepare("SELECT id, list_id, email, created_at FROM list_members ORDER BY list_id, id ASC").all(),
          env.DB.prepare("SELECT * FROM automations ORDER BY id DESC").all(),
        ]);
        domains = reads[0];
        lists = reads[1].results || [];
        memberRows = reads[2].results || [];
        autoRows = reads[3].results || [];
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }

      const members = {};
      const listCounts = {};
      for (const m of memberRows) {
        if (!members[m.list_id]) members[m.list_id] = [];
        members[m.list_id].push(m);
        listCounts[m.list_id] = (listCounts[m.list_id] || 0) + 1;
      }
      const autos = autoRows.map(function (a) {
        let target;
        if (a.list_id) {
          const l = lists.find(function (x) { return x.id === a.list_id; });
          const n = listCounts[a.list_id] || 0;
          target = (l ? l.name : "deleted list #" + a.list_id) + " · " + n + " member" + (n === 1 ? "" : "s");
        } else {
          target = String(a.to_addresses || "");
        }
        return Object.assign({}, a, {
          sched: scheduleText(a),
          next: nextRunText(a),
          target: target,
        });
      });

      return new Response(renderAutomationPage(domains, lists, members, autos, token, showLogout, await buildMailboxNav(env, token, "automation"), await getUiPrefs(env)), {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    // Create a scheduled send
    if (request.method === "POST" && url.pathname === "/automation/add") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      if (!env.RESEND_KEY) return json({ success: false, error: "RESEND_KEY is not set." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const parsed = await automationFromBody(env, body, null);
      if (parsed.error) return json({ success: false, error: parsed.error }, 400);
      const f = parsed.fields;
      try {
        await env.DB.prepare(
          "INSERT INTO automations (name, subject, body, content_type, from_name, from_local, from_domain, reply_to, list_id, to_addresses, freq, weekday, monthday, time, tz, active, interval_minutes, interval_anchor, last_run_key) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ).bind(
          f.name, f.subject, f.body, f.content_type, f.from_name || null, f.from_local,
          f.from_domain, f.reply_to || null, f.list_id, f.to_addresses,
          f.freq, f.weekday, f.monthday, f.time, f.tz, f.active,
          f.interval_minutes, f.interval_anchor, f.last_run_key
        ).run();
      } catch (err) {
        return json({ success: false, error: "Could not save the schedule: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Edit a scheduled send (the full form) or flip its Active flag
    if (request.method === "POST" && url.pathname === "/automation/update") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      if (!env.RESEND_KEY) return json({ success: false, error: "RESEND_KEY is not set." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "Which schedule?" }, 400);
      let existing = null;
      try {
        existing = await env.DB.prepare("SELECT * FROM automations WHERE id = ?").bind(id).first();
      } catch (err) {
        return json({ success: false, error: "Could not read the schedule: " + err.message }, 500);
      }
      if (!existing) return json({ success: false, error: "That schedule no longer exists." }, 404);
      const parsed = await automationFromBody(env, body, existing);
      if (parsed.error) return json({ success: false, error: parsed.error }, 400);
      const f = parsed.fields;
      try {
        await env.DB.prepare(
          "UPDATE automations SET name = ?, subject = ?, body = ?, content_type = ?, from_name = ?, " +
          "from_local = ?, from_domain = ?, reply_to = ?, list_id = ?, to_addresses = ?, freq = ?, " +
          "weekday = ?, monthday = ?, time = ?, tz = ?, active = ?, " +
          "interval_minutes = ?, interval_anchor = ?, last_run_key = ? WHERE id = ?"
        ).bind(
          f.name, f.subject, f.body, f.content_type, f.from_name || null, f.from_local,
          f.from_domain, f.reply_to || null, f.list_id, f.to_addresses,
          f.freq, f.weekday, f.monthday, f.time, f.tz, f.active,
          f.interval_minutes, f.interval_anchor, f.last_run_key, id
        ).run();
      } catch (err) {
        return json({ success: false, error: "Could not save the schedule: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Delete a scheduled send
    if (request.method === "POST" && url.pathname === "/automation/remove") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "Which schedule?" }, 400);
      try {
        const result = await env.DB.prepare("DELETE FROM automations WHERE id = ?").bind(id).run();
        if (!result.meta || !result.meta.changes) {
          return json({ success: false, error: "That schedule no longer exists." }, 404);
        }
      } catch (err) {
        return json({ success: false, error: "Could not delete the schedule: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Run a scheduled send right now (a manual test send — it does not
    // touch the occurrence key, so the schedule itself keeps its rhythm)
    if (request.method === "POST" && url.pathname === "/automation/run") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      if (!env.RESEND_KEY) return json({ success: false, error: "RESEND_KEY is not set." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "Which schedule?" }, 400);
      let a = null;
      try {
        a = await env.DB.prepare("SELECT * FROM automations WHERE id = ?").bind(id).first();
      } catch (err) {
        return json({ success: false, error: "Could not read the schedule: " + err.message }, 500);
      }
      if (!a) return json({ success: false, error: "That schedule no longer exists." }, 404);
      const outcome = await runAutomation(env, a);
      await recordRun(env, a, outcome);
      return json({
        success: true,
        sent: outcome.sent,
        failed: outcome.failed,
        error: outcome.error || null,
      });
    }

    // Create a mailing list
    if (request.method === "POST" && url.pathname === "/lists/add") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const name = String((body && body.name) || "").trim();
      if (!name || name.length > 80) {
        return json({ success: false, error: "Give the list a name (up to 80 characters)." }, 400);
      }
      try {
        await env.DB.prepare("INSERT INTO lists (name) VALUES (?)").bind(name).run();
      } catch (err) {
        if (/unique|duplicate/i.test(String(err.message || err))) {
          return json({ success: false, error: "A list called " + JSON.stringify(name) + " already exists." }, 400);
        }
        return json({ success: false, error: "Could not save the list: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Delete a mailing list — refused while a schedule still targets it
    if (request.method === "POST" && url.pathname === "/lists/remove") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "Which list?" }, 400);
      try {
        const used = await env.DB.prepare("SELECT COUNT(*)::int AS c FROM automations WHERE list_id = ?")
          .bind(id).first();
        if (used && used.c) {
          return json(
            { success: false, error: used.c + " scheduled send" + (used.c === 1 ? "" : "s") + " still target" + (used.c === 1 ? "s" : "") + " this list — retarget or delete " + (used.c === 1 ? "it" : "them") + " first." },
            400
          );
        }
        const batch = [
          env.DB.prepare("DELETE FROM list_members WHERE list_id = ?").bind(id),
          env.DB.prepare("DELETE FROM lists WHERE id = ?").bind(id),
        ];
        const results = await env.DB.batch(batch);
        if (!results[1].meta || !results[1].meta.changes) {
          return json({ success: false, error: "That list no longer exists." }, 404);
        }
      } catch (err) {
        return json({ success: false, error: "Could not delete the list: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Add members to a mailing list — comma-, semicolon- or newline-
    // separated, any mix. Valid addresses are inserted (duplicates
    // silently skipped), the rest are reported back with reasons.
    if (request.method === "POST" && url.pathname === "/lists/members/add") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const listId = parseInt(body && body.list_id, 10);
      if (isNaN(listId)) return json({ success: false, error: "Which list?" }, 400);
      let list = null;
      try {
        list = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(listId).first();
      } catch (err) {
        return json({ success: false, error: "Could not read the list: " + err.message }, 500);
      }
      if (!list) return json({ success: false, error: "That list no longer exists." }, 404);

      const pieces = String((body && body.emails) || "")
        .split(/[\s,;]+/)
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
      if (pieces.length === 0) {
        return json({ success: false, error: "Paste at least one email address." }, 400);
      }
      const invalid = [];
      const valid = [];
      const seen = new Set();
      for (const p of pieces) {
        if (!EMAIL_RE.test(p)) { invalid.push(p); continue; }
        const key = p.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        valid.push(key);
      }

      let added = 0;
      let duplicates = 0;
      try {
        const countRow = await env.DB.prepare("SELECT COUNT(*)::int AS c FROM list_members WHERE list_id = ?")
          .bind(listId).first();
        const current = countRow ? Number(countRow.c || 0) : 0;
        if (current + valid.length > MAX_LIST_MEMBERS) {
          return json(
            { success: false, error: "That would exceed the " + MAX_LIST_MEMBERS + "-member cap per list (currently " + current + ")." },
            400
          );
        }
        for (let i = 0; i < valid.length; i += 50) {
          const chunk = valid.slice(i, i + 50);
          const results = await env.DB.batch(
            chunk.map(function (e) {
              return env.DB.prepare(
                "INSERT INTO list_members (list_id, email) VALUES (?, ?) ON CONFLICT DO NOTHING"
              ).bind(listId, e);
            })
          );
          for (const r of results) {
            if (r.meta && r.meta.changes) added++;
            else duplicates++;
          }
        }
      } catch (err) {
        return json({ success: false, error: "Could not save the members: " + err.message }, 500);
      }
      return json({ success: true, added: added, duplicates: duplicates, invalid: invalid });
    }

    // Remove one member
    if (request.method === "POST" && url.pathname === "/lists/members/remove") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database: set the NEON_KEY secret to your Neon connection string." }, 500);
      await ensureSchema(env);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "Which member?" }, 400);
      try {
        const result = await env.DB.prepare("DELETE FROM list_members WHERE id = ?").bind(id).run();
        if (!result.meta || !result.meta.changes) {
          return json({ success: false, error: "That member no longer exists." }, 404);
        }
      } catch (err) {
        return json({ success: false, error: "Could not remove the member: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // CSV export of one mailing list's members (a plain link, authed like
    // the pages so ?token= rides along).
    if (request.method === "GET" && /^\/lists\/(\d+)\/export$/.test(url.pathname)) {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      if (!env.DB) {
        return new Response("No database: set the NEON_KEY secret to your Neon connection string.", {
          status: 500,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      await ensureSchema(env);
      const id = Number(/^\/lists\/(\d+)\/export$/.exec(url.pathname)[1]);
      let list = null;
      let rows = [];
      try {
        list = await env.DB.prepare("SELECT name FROM lists WHERE id = ?").bind(id).first();
        const r = await env.DB.prepare("SELECT email, created_at FROM list_members WHERE list_id = ? ORDER BY id ASC")
          .bind(id).all();
        rows = r.results || [];
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }
      if (!list) return new Response("List not found", { status: 404 });

      const lines = rows.map(function (r) {
        return [r.email, r.created_at].map(csvField).join(",");
      });
      const csv = "\uFEFF" + ["email,added_at"].concat(lines).join("\r\n") + "\r\n";
      const safeName = String(list.name).replace(/[^\w -]/g, "").trim().replace(/\s+/g, "-") || "list";
      return new Response(csv, {
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="' + safeName + '-members.csv"',
          "Cache-Control": "no-store",
        },
      });
    }

    // --- Inbox (0.15.0) ---------------------------------------------------
    if (request.method === "GET" && url.pathname === "/inbox/unread") {
      if (!(await isAuthorized(request, env))) return json({ unread: 0 });
      if (!env.DB) return json({ unread: 0 });
      try {
        await ensureSchema(env);
        const r = await env.DB.prepare(
          "SELECT COUNT(*)::int AS c FROM inbox WHERE direction = 'in' AND read = 0 AND trashed = 0"
        ).first();
        return json({ unread: (r && Number(r.c)) || 0 });
      } catch {
        return json({ unread: 0 });
      }
    }

    if (request.method === "GET" && url.pathname === "/inbox") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      if (!env.DB) {
        const content =
          '<div class="page-head"><h1>Inbox</h1>' +
          '<p class="sub">Incoming mail for your domains, threaded and ready to reply.</p></div>' +
          '<div class="card">' +
          '<div class="warn">The inbox needs a database — set the NEON_KEY secret to your Neon connection string.</div>' +
          "</div>";
        return new Response(
          renderShell({
            title: "Mailbox — Outbox",
            active: "inbox",
            mailboxMode: true,
            token: token,
            domains: [],
            showLogout: showLogout,
            content: content,
          }),
          { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
        );
      }
      const token = url.searchParams.get("token") || "";
      const threadParam = url.searchParams.get("thread") || "";
      let box = url.searchParams.get("box") || "inbox";
      const folder = url.searchParams.get("folder") || "";
      const label = url.searchParams.get("label") || "";
      if (folder && /^\d+$/.test(folder)) box = "folder:" + folder;
      else if (label && /^\d+$/.test(label)) box = "label:" + label;
      return renderMailboxPage(env, token, showLogout, box, threadParam, url.searchParams.get("page"));
    }

    if (request.method === "POST" && url.pathname === "/inbox/reply") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const thread = parseInt(body && body.thread, 10);
      const name = String((body && body.name) || "").trim().slice(0, 100).replace(/["<>]/g, "");
      const replyBody = String((body && body.body) || "").trim().slice(0, 200000);
      if (isNaN(thread)) return json({ success: false, error: "thread is required." }, 400);
      if (!replyBody) return json({ success: false, error: "The reply cannot be empty." }, 400);

      await ensureSchema(env);
      const inbound = await env.DB.prepare(
        "SELECT * FROM inbox WHERE id = ? AND direction = 'in'"
      ).bind(thread).first();
      if (!inbound) return json({ success: false, error: "That thread no longer exists." }, 404);

      const mailbox = String(inbound.to_address || "").toLowerCase().trim();
      const mailDomain = mailbox.split("@").pop() || "";
      const domOk = await env.DB.prepare("SELECT 1 FROM domains WHERE domain = ?").bind(mailDomain).first();
      if (!domOk) {
        return json({
          success: false,
          error: "Replies must come from one of your domains — " + mailbox + " is not in the Domains list.",
        }, 400);
      }
      const sender = String(inbound.from_address || "");
      if (!sender) return json({ success: false, error: "The thread has no sender to reply to." }, 400);

      // Threading headers: by default the reply answers the newest
      // message of the thread; an explicit reply_to answers THAT message
      // — whoever wrote it (their mail or our own reply) — and the chain
      // is cut at exactly that point, so every mail client groups it
      // correctly.
      let target = null;
      const replyToMid = String((body && body.reply_to) || "").trim();
      if (replyToMid) {
        target = await env.DB.prepare(
          "SELECT * FROM inbox WHERE message_id = ? AND COALESCE(thread_root, id) = ? LIMIT 1"
        ).bind(replyToMid, inbound.thread_root || inbound.id).first();
        if (!target) {
          return json({ success: false, error: "That message is no longer part of the thread." }, 404);
        }
      }
      const chain = await env.DB.prepare(
        "SELECT id, message_id, direction, from_address, to_address FROM inbox " +
        "WHERE COALESCE(thread_root, id) = ? AND message_id IS NOT NULL ORDER BY id ASC"
      ).bind(inbound.thread_root || inbound.id).all();
      const chainRows = (chain.results || []).filter(function (r) {
        return !target || Number(r.id) <= Number(target.id);
      });
      const refs = chainRows.map(function (r) { return String(r.message_id); });
      const lastMid = target && target.message_id
        ? String(target.message_id)
        : (refs.length ? refs[refs.length - 1] : null);
      const references = refs.join(" ");
      // The reply goes to whoever the target message is about: the sender
      // of an inbound message, or the recipient of one of our own replies.
      const recipient = target
        ? String(target.direction === "in" ? target.from_address : target.to_address)
        : sender;
      const rnd = Array.from(crypto.getRandomValues(new Uint8Array(8)))
        .map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      const messageId = "<outbox-" + Date.now() + "." + rnd + "@" + mailDomain + ">";

      const sigTemplate = await getSignatureTemplate(env);
      const subject = String(inbound.subject || "(no subject)");
      const replySubject = /^re:/i.test(subject) ? subject : "Re: " + subject;
      const textBody = replyBody + "\n\n" + renderSignature(sigTemplate, name, mailbox, false);
      const htmlBody =
        "<p>" + escapeHtml(replyBody).replace(/\r?\n/g, "<br>") + "</p>" +
        renderSignature(sigTemplate, name, mailbox, true);

      const payload = {
        from: name ? name + " <" + mailbox + ">" : mailbox,
        to: [recipient],
        subject: replySubject,
        text: textBody,
        html: htmlBody,
        headers: { "Message-ID": messageId },
      };
      if (lastMid) payload.headers["In-Reply-To"] = lastMid;
      if (references) payload.headers["References"] = references;

      let res;
      try {
        res = await fetch(RESEND_ENDPOINT, {
          method: "POST",
          headers: {
            Authorization: "Bearer " + env.RESEND_KEY,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(payload),
        });
      } catch (err) {
        return json({ success: false, error: "Could not reach Resend: " + err.message }, 500);
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        return json({
          success: false,
          error: (data && data.message) || "Resend refused the reply (HTTP " + res.status + ").",
        }, 502);
      }

      await env.DB.prepare(
        "INSERT INTO inbox (direction, from_address, from_name, to_address, subject, body, html_body, message_id, in_reply_to, references_hdr, thread_root, resend_id) " +
        "VALUES ('reply', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(
        mailbox, name || null, recipient, replySubject, textBody, htmlBody,
        messageId, lastMid, references, inbound.thread_root || inbound.id,
        (data && data.id) || null
      ).run();

      // Remember the name for the next reply.
      try {
        await env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('reply_name', ?) " +
          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(name).run();
      } catch {}

      return json({ success: true, resend_id: (data && data.id) || null });
    }

    if (request.method === "POST" && url.pathname === "/inbox/remove") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const thread = parseInt(body && body.thread, 10);
      if (isNaN(thread)) return json({ success: false, error: "thread is required." }, 400);
      await ensureSchema(env);
      const row = await env.DB.prepare(
        "SELECT COALESCE(thread_root, id) AS root FROM inbox WHERE id = ?"
      ).bind(thread).first();
      if (!row) return json({ success: true, trashed: 0 });
      const up = await env.DB.prepare(
        "UPDATE inbox SET folder = 'trash', trashed = 1 WHERE COALESCE(thread_root, id) = ?"
      ).bind(row.root).run();
      return json({ success: true, trashed: (up.meta && up.meta.changes) || 0 });
    }

    // Restore a trashed thread back into the inbox.
    if (request.method === "POST" && url.pathname === "/inbox/restore") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const thread = parseInt(body && body.thread, 10);
      if (isNaN(thread)) return json({ success: false, error: "thread is required." }, 400);
      await ensureSchema(env);
      const row = await env.DB.prepare(
        "SELECT COALESCE(thread_root, id) AS root FROM inbox WHERE id = ?"
      ).bind(thread).first();
      if (!row) return json({ success: false, error: "That thread no longer exists." }, 404);
      const up = await env.DB.prepare(
        "UPDATE inbox SET folder = 'inbox', trashed = 0 WHERE COALESCE(thread_root, id) = ?"
      ).bind(row.root).run();
      return json({ success: true, restored: (up.meta && up.meta.changes) || 0 });
    }

    // Delete forever: only from the trash, and only on purpose.
    if (request.method === "POST" && url.pathname === "/inbox/purge") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const thread = parseInt(body && body.thread, 10);
      if (isNaN(thread)) return json({ success: false, error: "thread is required." }, 400);
      await ensureSchema(env);
      const row = await env.DB.prepare(
        "SELECT COALESCE(thread_root, id) AS root FROM inbox WHERE id = ?"
      ).bind(thread).first();
      if (!row) return json({ success: true, purged: 0 });
      const del = await env.DB.prepare(
        "DELETE FROM inbox WHERE COALESCE(thread_root, id) = ?"
      ).bind(row.root).run();
      return json({ success: true, purged: (del.meta && del.meta.changes) || 0 });
    }

    // CSV export of the inbox: every received message and reply, trashed
    // ones included, with a folder column saying where each lives now.
    if (request.method === "GET" && url.pathname === "/inbox/export") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      if (!env.DB) {
        return new Response(
          "No database: set the NEON_KEY secret to your Neon connection string.",
          { status: 500, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
      }
      await ensureSchema(env);
      let rows = [];
      try {
        const result = await env.DB.prepare(
          "SELECT * FROM inbox ORDER BY id ASC"
        ).all();
        rows = result.results || [];
      } catch (err) {
        return new Response("Failed to read from the database: " + err.message, { status: 500 });
      }
      const header =
        "id,folder,direction,thread,date,from_name,from,to,subject,body,message_id,in_reply_to";
      const lines = rows.map(function (r) {
        return [
          r.id,
          r.trashed ? "trash" : "inbox",
          r.direction,
          r.thread_root || r.id,
          r.created_at,
          r.from_name,
          r.from_address,
          r.to_address,
          r.subject,
          r.body,
          r.message_id,
          r.in_reply_to,
        ].map(csvField).join(",");
      });
      const csv = "\uFEFF" + [header].concat(lines).join("\r\n") + "\r\n";
      const filename = "outbox-inbox-" + new Date().toISOString().slice(0, 10) + ".csv";
      return new Response(csv, {
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="' + filename + '"',
          "Cache-Control": "no-store",
        },
      });
    }

    if (request.method === "POST" && url.pathname === "/settings/signature") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const tpl = String((body && body.template) === undefined ? "" : body.template);
      if (tpl.length > 4000) {
        return json({ success: false, error: "The signature is limited to 4000 characters." }, 400);
      }
      try {
        await ensureSchema(env);
        await env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('signature_template', ?) " +
          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(tpl).run();
      } catch (err) {
        return json({ success: false, error: "Could not save the signature: " + err.message }, 500);
      }
      return json({ success: true, template: tpl });
    }

    // --- Settings (0.16.0) ---------------------------------------------
    if (request.method === "GET" && url.pathname === "/settings") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      const section = url.searchParams.get("s") || "appearance";
      return renderSettingsPage(env, token, showLogout, section);
    }

    if (request.method === "POST" && url.pathname === "/settings/appearance") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const writes = [];
      if (["system", "light", "dark"].includes(body && body.theme)) {
        writes.push(env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('ui_theme', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(body.theme));
      }
      if (body && ACCENT_PALETTES[body.accent]) {
        writes.push(env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('ui_accent', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(body.accent));
      }
      if (!writes.length) return json({ success: false, error: "Nothing to save." }, 400);
      try {
        await ensureSchema(env);
        await env.DB.batch(writes);
      } catch (err) {
        return json({ success: false, error: "Could not save: " + err.message }, 500);
      }
      return json({ success: true });
    }

    if (request.method === "POST" && url.pathname === "/settings/prefs") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const writes = [];
      if (["24h", "12h"].includes(body && body.time_format)) {
        writes.push(env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('time_format', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(body.time_format));
      }
      if (body && body.display_timezone !== undefined) {
        writes.push(env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('display_timezone', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(String(body.display_timezone || "").slice(0, 60)));
      }
      if (body && body.page_size !== undefined) {
        const ps = parseInt(body.page_size, 10);
        if (isNaN(ps) || ps < 1 || ps > 200) {
          return json({ success: false, error: "Messages per page must be between 1 and 200." }, 400);
        }
        writes.push(env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('page_size', ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ).bind(ps));
      }
      if (!writes.length) return json({ success: false, error: "Nothing to save." }, 400);
      try {
        await ensureSchema(env);
        await env.DB.batch(writes);
      } catch (err) {
        return json({ success: false, error: "Could not save: " + err.message }, 500);
      }
      return json({ success: true });
    }

    if (request.method === "POST" && url.pathname === "/settings/labels/create") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const name = String((body && body.name) || "").trim().slice(0, 60);
      const kind = body && body.kind === "folder" ? "folder" : "label";
      const color = /^#[0-9a-fA-F]{6}$/.test(String((body && body.color) || ""))
        ? String(body.color) : "#6d4aff";
      if (!name) return json({ success: false, error: "A name is required." }, 400);
      await ensureSchema(env);
      try {
        const ins = await env.DB.prepare(
          "INSERT INTO labels (name, color, kind) VALUES (?, ?, ?) RETURNING id, name, color, kind"
        ).bind(name, color, kind).run();
        const row = (ins.results && ins.results[0]) || null;
        return json({ success: true, id: row ? row.id : null, name: row ? row.name : name, color: row ? row.color : color, kind: row ? row.kind : kind });
      } catch (err) {
        if (/unique|duplicate/i.test(String(err.message || err))) {
          return json({ success: false, error: "A folder or label with that name already exists." }, 400);
        }
        return json({ success: false, error: "Could not create it: " + err.message }, 500);
      }
    }

    if (request.method === "POST" && url.pathname === "/settings/labels/remove") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try { body = await request.json(); } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "id is required." }, 400);
      await ensureSchema(env);
      try {
        await env.DB.prepare("DELETE FROM labels WHERE id = ?").bind(id).run();
        // strip the label from every message that carries it
        const rows = await env.DB.prepare(
          "SELECT id, labels FROM inbox WHERE labels LIKE ?"
        ).bind("%," + id + ",%").all();
        for (const r of (rows.results || [])) {
          const rest = String(r.labels || "").split(",").filter(function (x) { return x && x !== String(id); }).join(",");
          await env.DB.prepare("UPDATE inbox SET labels = ? WHERE id = ?").bind(rest, r.id).run();
        }
      } catch (err) {
        return json({ success: false, error: "Could not delete it: " + err.message }, 500);
      }
      return json({ success: true });
    }

    // Thread flags: star/unstar and folder moves (archive/spam/trash/
    // inbox) plus the confirmed purge. Everything is thread-wide.
    if (request.method === "POST" && url.pathname === "/inbox/flag") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const thread = parseInt(body && body.thread, 10);
      const action = String((body && body.action) || "");
      if (isNaN(thread)) return json({ success: false, error: "thread is required." }, 400);
      await ensureSchema(env);
      const row = await env.DB.prepare(
        "SELECT COALESCE(thread_root, id) AS root FROM inbox WHERE id = ?"
      ).bind(thread).first();
      if (!row) return json({ success: false, error: "That message no longer exists." }, 404);
      const root = row.root;

      if (action === "star" || action === "unstar") {
        await env.DB.prepare(
          "UPDATE inbox SET starred = CASE WHEN starred = 1 THEN 0 ELSE 1 END " +
          "WHERE COALESCE(thread_root, id) = ?"
        ).bind(root).run();
        return json({ success: true, action: action });
      }
      if (action === "archive" || action === "spam" || action === "inbox" || action === "trash") {
        const folder = action === "inbox" ? "inbox" : action;
        const upd = await env.DB.prepare(
          "UPDATE inbox SET folder = ?, trashed = CASE WHEN ? = 'trash' THEN 1 ELSE 0 END " +
          "WHERE COALESCE(thread_root, id) = ?"
        ).bind(folder, folder, root).run();
        return json({ success: true, moved: (upd.meta && upd.meta.changes) || 0 });
      }
      if (action === "label" || action === "unlabel") {
        const lid = parseInt(body && body.label, 10);
        if (isNaN(lid)) return json({ success: false, error: "label id is required." }, 400);
        const rows = await env.DB.prepare(
          "SELECT id, labels FROM inbox WHERE COALESCE(thread_root, id) = ?"
        ).bind(root).all();
        for (const r of (rows.results || [])) {
          // labels ride with boundary commas (",3,17,") so any position matches
          const parts = String(r.labels || "").split(",").filter(Boolean);
          const has = parts.indexOf(String(lid)) !== -1;
          let next;
          if (action === "label" && !has) next = "," + parts.concat([String(lid)]).join(",") + ",";
          else if (action === "unlabel" && has) next = "," + parts.filter(function (p) { return p !== String(lid); }).join(",") + ",";
          else continue;
          await env.DB.prepare("UPDATE inbox SET labels = ? WHERE id = ?").bind(next === "," ? "" : next, r.id).run();
        }
        return json({ success: true, action: action });
      }
      if (action === "unread") {
        await env.DB.prepare(
          "UPDATE inbox SET read = 0 WHERE COALESCE(thread_root, id) = ? AND direction = 'in'"
        ).bind(root).run();
        return json({ success: true, action: action });
      }
      if (action === "snooze" || action === "unsnooze") {
        const folder = action === "snooze" ? "snoozed" : "inbox";
        await env.DB.prepare(
          "UPDATE inbox SET folder = ? WHERE COALESCE(thread_root, id) = ?"
        ).bind(folder, root).run();
        return json({ success: true, action: action });
      }
      if (action === "folder") {
        const fid = parseInt(body && body.folder, 10);
        if (isNaN(fid)) return json({ success: false, error: "folder id is required." }, 400);
        await env.DB.prepare(
          "UPDATE inbox SET folder = ? WHERE COALESCE(thread_root, id) = ?"
        ).bind(String(fid), root).run();
        return json({ success: true, action: action });
      }
      if (action === "purge") {
        const del = await env.DB.prepare(
          "DELETE FROM inbox WHERE COALESCE(thread_root, id) = ?"
        ).bind(root).run();
        return json({ success: true, purged: (del.meta && del.meta.changes) || 0 });
      }
      return json({ success: false, error: "Unknown action." }, 400);
    }

    // Drafts: save (insert or update), then open/send/delete from the
    // Drafts view. A draft is an inbox row with direction = 'draft'.
    if (request.method === "POST" && url.pathname === "/inbox/draft") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const to = String((body && body.to) || "").trim().slice(0, 2000);
      const subject = String((body && body.subject) || "").trim().slice(0, 500);
      const draftBody = String((body && body.body) === undefined ? "" : body.body).slice(0, 400000);
      const id = parseInt(body && body.id, 10);
      await ensureSchema(env);
      if (!isNaN(id)) {
        const up = await env.DB.prepare(
          "UPDATE inbox SET to_address = ?, subject = ?, body = ? WHERE id = ? AND direction = 'draft'"
        ).bind(to, subject, draftBody, id).run();
        return json({ success: true, id: id, updated: (up.meta && up.meta.changes) || 0 });
      }
      const ins = await env.DB.prepare(
        "INSERT INTO inbox (direction, from_address, to_address, subject, body, folder) " +
        "VALUES ('draft', '', ?, ?, ?, 'drafts') RETURNING id"
      ).bind(to, subject, draftBody).run();
      return json({ success: true, id: (ins.meta && ins.meta.last_row_id) || null });
    }

    if (request.method === "POST" && url.pathname === "/inbox/draft/delete") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      if (isNaN(id)) return json({ success: false, error: "id is required." }, 400);
      await ensureSchema(env);
      const del = await env.DB.prepare(
        "DELETE FROM inbox WHERE id = ? AND direction = 'draft'"
      ).bind(id).run();
      return json({ success: true, deleted: (del.meta && del.meta.changes) || 0 });
    }

    // Per-message flags (the reading pane's message-level widgets): mark
    // read/unread, star, delete the single message, move it, label it.
    if (request.method === "POST" && url.pathname === "/inbox/msgflag") {
      if (!(await isAuthorized(request, env))) return json({ success: false, error: "Unauthorized." }, 401);
      if (!env.DB) return json({ success: false, error: "No database configured." }, 500);
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ success: false, error: "Request body must be valid JSON." }, 400);
      }
      const id = parseInt(body && body.id, 10);
      const action = String((body && body.action) || "");
      if (isNaN(id)) return json({ success: false, error: "id is required." }, 400);
      await ensureSchema(env);
      const exists = await env.DB.prepare("SELECT id FROM inbox WHERE id = ?").bind(id).first();
      if (!exists) return json({ success: false, error: "That message no longer exists." }, 404);

      if (action === "read" || action === "unread") {
        await env.DB.prepare("UPDATE inbox SET read = ? WHERE id = ?")
          .bind(action === "read" ? 1 : 0, id).run();
        return json({ success: true });
      }
      if (action === "star" || action === "unstar") {
        await env.DB.prepare("UPDATE inbox SET starred = ? WHERE id = ?")
          .bind(action === "star" ? 1 : 0, id).run();
        return json({ success: true });
      }
      if (action === "delete") {
        await env.DB.prepare("DELETE FROM inbox WHERE id = ?").bind(id).run();
        return json({ success: true });
      }
      if (action === "archive" || action === "spam" || action === "trash" || action === "inbox") {
        const folder = action === "inbox" ? "inbox" : action;
        await env.DB.prepare(
          "UPDATE inbox SET folder = ?, trashed = CASE WHEN ? = 'trash' THEN 1 ELSE 0 END WHERE id = ?"
        ).bind(folder, folder, id).run();
        return json({ success: true });
      }
      if (action === "snooze" || action === "unsnooze") {
        await env.DB.prepare("UPDATE inbox SET folder = ? WHERE id = ?")
          .bind(action === "snooze" ? "snoozed" : "inbox", id).run();
        return json({ success: true });
      }
      if (action === "folder") {
        const fid = parseInt(body && body.folder, 10);
        if (isNaN(fid)) return json({ success: false, error: "folder id is required." }, 400);
        await env.DB.prepare("UPDATE inbox SET folder = ? WHERE id = ?")
          .bind(String(fid), id).run();
        return json({ success: true });
      }
      if (action === "label" || action === "unlabel") {
        const lid = parseInt(body && body.label, 10);
        if (isNaN(lid)) return json({ success: false, error: "label id is required." }, 400);
        const row = await env.DB.prepare("SELECT labels FROM inbox WHERE id = ?").bind(id).first();
        const parts = String(row.labels || "").split(",").filter(Boolean);
        const has = parts.indexOf(String(lid)) !== -1;
        let next;
        if (action === "label" && !has) next = "," + parts.concat([String(lid)]).join(",") + ",";
        else if (action === "unlabel" && has) next = "," + parts.filter(function (p) { return p !== String(lid); }).join(",") + ",";
        else return json({ success: true });
        await env.DB.prepare("UPDATE inbox SET labels = ? WHERE id = ?")
          .bind(next === "," ? "" : next, id).run();
        return json({ success: true });
      }
      return json({ success: false, error: "Unknown action." }, 400);
    }

    // The composer fragment the New message button loads into the overlay.
    if (request.method === "GET" && url.pathname === "/compose/modal") {
      const denied = await requirePage(request, env, url);
      if (denied) return denied;
      const token = url.searchParams.get("token") || "";
      const draftId = parseInt(url.searchParams.get("draft"), 10);
      let draft = null;
      if (!isNaN(draftId) && env.DB) {
        try {
          draft = await env.DB.prepare(
            "SELECT * FROM inbox WHERE id = ? AND direction = 'draft'"
          ).bind(draftId).first();
        } catch {}
      }
      const domains = env.DB ? await getDomains(env) : [];
      return new Response(
        renderComposerModal(token, domains, draft),
        { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
      );
    }

    // The send endpoint
    if (request.method === "POST" && url.pathname === "/send") {
      return handleSend(request, env);
    }

  return new Response("Not found", { status: 404 });
}

// --- Sending + automatic DB write ---------------------------------------
async function handleSend(request, env) {
  // Optional protection: the X-Auth-Token header, or a PASSWORD login session.
  if (!(await isAuthorized(request, env))) {
    return json({ success: false, error: "Unauthorized." }, 401);
  }

  // Two intake formats: the compose form posts multipart/form-data (file
  // uploads can't ride in JSON), the API stays pure JSON — its attachments
  // are {filename, content(base64), content_type?} objects. Both end up as
  // the same `fields` map plus a `files` list of raw byte arrays.
  const isMultipart = String(request.headers.get("content-type") || "")
    .toLowerCase()
    .includes("multipart/form-data");
  const FIELD_KEYS = ["to", "cc", "bcc", "from_name", "from_local", "from_domain", "reply_to", "subject", "text", "html"];
  let fields = {};
  const files = [];
  if (isMultipart) {
    let form;
    try {
      form = await request.formData();
    } catch {
      return json({ success: false, error: "The upload could not be read." }, 400);
    }
    for (const key of FIELD_KEYS) {
      fields[key] = String(form.get(key) || "");
    }
    for (const f of form.getAll("attachments")) {
      if (typeof f === "string") continue;
      if (!f.name && !f.size) continue; // nothing picked
      files.push({
        name: f.name || "attachment",
        type: f.type || "",
        bytes: new Uint8Array(await f.arrayBuffer()),
      });
    }
  } else {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, error: "Request body must be valid JSON." }, 400);
    }
    body = body && typeof body === "object" ? body : {};
    for (const key of FIELD_KEYS) {
      fields[key] = String(body[key] || "");
    }
    const apiFiles = Array.isArray(body.attachments) ? body.attachments : [];
    for (const a of apiFiles) {
      if (!a || typeof a !== "object") continue;
      let bytes = null;
      try {
        const bin = atob(String(a.content || "").replace(/\s+/g, ""));
        bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      } catch {
        return json({ success: false, error: "attachments[].content must be valid base64." }, 400);
      }
      files.push({ name: String(a.filename || "attachment"), type: String(a.content_type || ""), bytes: bytes });
    }
  }

  const recipients = splitAddresses(fields.to);
  const cc = splitAddresses(fields.cc);
  const bcc = splitAddresses(fields.bcc);
  const subject = fields.subject.trim();
  // let, not const: the signature is appended to these before sending.
  let text = fields.text.trim();
  let html = fields.html.trim();
  const replyTo = fields.reply_to.trim();
  const fromName = fields.from_name.trim().replace(/["<>]/g, "");
  const fromLocal =
    (fields.from_local || "noreply").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "") ||
    "noreply";

  // Cheap validation first — nothing below touches the database until the
  // payload is otherwise well-formed.
  if (recipients.length === 0 || !recipients.every((e) => EMAIL_RE.test(e))) {
    return json({ success: false, error: "Please provide valid recipient email address(es)." }, 400);
  }
  if (cc.length > 0 && !cc.every((e) => EMAIL_RE.test(e))) {
    return json({ success: false, error: "Please provide valid Cc email address(es)." }, 400);
  }
  if (bcc.length > 0 && !bcc.every((e) => EMAIL_RE.test(e))) {
    return json({ success: false, error: "Please provide valid Bcc email address(es)." }, 400);
  }
  // One shared cap across all three lists — Resend allows 50 recipients
  // per message counting To, Cc and Bcc together.
  if (recipients.length + cc.length + bcc.length > MAX_RECIPIENTS) {
    return json(
      { success: false, error: "Too many recipients (max " + MAX_RECIPIENTS + " across To, Cc and Bcc)." },
      400
    );
  }
  if (!subject) return json({ success: false, error: "Subject is required." }, 400);
  if (!text && !html) {
    return json({ success: false, error: "Message cannot be empty (provide text or html)." }, 400);
  }
  if (replyTo && !EMAIL_RE.test(replyTo)) {
    return json({ success: false, error: "Reply-To must be a valid email address." }, 400);
  }

  // Attachment caps: enforced before anything is stored or sent. The
  // per-file limit was set for parity with the old row-capped storage; the total
  // keeps the base64 payload under Resend's 40 MB message limit.
  if (files.length > MAX_ATTACHMENTS) {
    return json(
      { success: false, error: "Too many attachments (max " + MAX_ATTACHMENTS + " files)." },
      400
    );
  }
  let totalBytes = 0;
  for (const f of files) {
    if (f.bytes.byteLength > MAX_ATTACHMENT_BYTES) {
      return json(
        { success: false, error: '"' + f.name + '" is ' + humanBytes(f.bytes.byteLength) + " — single files are capped at " + humanBytes(MAX_ATTACHMENT_BYTES) + "." },
        400
      );
    }
    totalBytes += f.bytes.byteLength;
  }
  if (totalBytes > MAX_ATTACHMENTS_TOTAL) {
    return json(
      { success: false, error: "Attachments total " + humanBytes(totalBytes) + " — the per-message cap is " + humanBytes(MAX_ATTACHMENTS_TOTAL) + "." },
      400
    );
  }

  // The sending domain must be on the stored list; the first entry is the
  // default. One DB read, only for valid payloads.
  const allowedDomains = await getDomains(env);
  if (allowedDomains.length === 0) {
    return json(
      { success: false, error: "No sending domains are configured — add one on the Domains page." },
      400
    );
  }
  const fromDomain = String(fields.from_domain || allowedDomains[0]).trim().toLowerCase();
  if (!allowedDomains.includes(fromDomain)) {
    return json(
      { success: false, error: "from_domain must be one of: " + allowedDomains.join(", ") + "." },
      400
    );
  }

  const from = fromName
    ? fromName + " <" + fromLocal + "@" + fromDomain + ">"
    : fromLocal + "@" + fromDomain;

  // Wrap attachment types mail providers refuse as raw files (the Resend
  // blocklist above): each becomes "<original name>.zip" with the original
  // file inside, byte for byte. Everything else rides as-is, so the
  // substitution only ever touches files that would otherwise fail.
  const wrapped = [];
  for (const f of files) {
    const orig = f.name;
    if (isBlockedType(orig)) {
      f.bytes = zipWrap(orig, f.bytes);
      f.name = orig + ".zip";
      f.type = "application/zip";
      f.orig = orig;
      wrapped.push(orig);
    }
  }

  // The signature rides on every outgoing message: {name}/{email} come
  // from the sending identity, the template from settings (compose page).
  const sigTemplate = await getSignatureTemplate(env);
  const sigEmail = fromLocal + "@" + fromDomain;
  if (html) html += renderSignature(sigTemplate, fromName, sigEmail, true);
  if (text) text += "\n\n" + renderSignature(sigTemplate, fromName, sigEmail, false);

  const buildPayload = function (fileList) {
    const p = { from, to: recipients, subject };
    if (text) p.text = text;
    if (html) p.html = html;
    if (replyTo) p.reply_to = replyTo;
    if (cc.length) p.cc = cc;
    if (bcc.length) p.bcc = bcc;
    if (fileList.length) {
      p.attachments = fileList.map(function (f) {
        const a = { filename: f.name, content: bytesToBase64(f.bytes) };
        if (f.type) a.content_type = f.type;
        return a;
      });
    }
    return p;
  };

  async function attemptSend(payload) {
    let res;
    try {
      res = await fetch(RESEND_ENDPOINT, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + env.RESEND_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });
    } catch (err) {
      return { ok: false, network: true, error: "Could not reach Resend: " + err.message };
    }
    const data = await res.json().catch(() => ({}));
    if (res.ok) return { ok: true, id: (data && data.id) || null };
    return {
      ok: false,
      error: (data && data.message) || "Resend returned HTTP " + res.status + ".",
    };
  }

  await ensureSchema(env);

  // One flow for every outcome: Resend is called — retrying once with the
  // remaining files zipped when it refuses an attachment type — the
  // attempt is archived, and the files that rode with it are stored next
  // to it. Both archive writes are best-effort: a logging problem never
  // breaks a delivered email; the response just carries a warning flag.
  let result = await attemptSend(buildPayload(files));

  // Resend refused an attachment type that was not on the known blocklist:
  // zip every remaining raw file the same way (the original bytes survive
  // inside each archive) and try exactly once more before giving up.
  if (
    !result.ok && !result.network &&
    /attachment|file type|not allowed|blocked/i.test(result.error || "") &&
    files.some(function (f) { return !f.orig; })
  ) {
    for (const f of files) {
      if (f.orig) continue;
      const orig = f.name;
      f.bytes = zipWrap(orig, f.bytes);
      f.name = orig + ".zip";
      f.type = "application/zip";
      f.orig = orig;
      wrapped.push(orig);
    }
    result = await attemptSend(buildPayload(files));
  }

  let resendId = null;
  let status = "sent";
  let errMsg = null;
  let httpStatus = 200;
  if (result.ok) {
    resendId = result.id;
  } else {
    status = "failed";
    errMsg = result.error;
    httpStatus = 502;
  }

  // What gets archived: the HTML part when present, otherwise the text.
  const storedBody = html || text;
  const contentType = html ? "html" : "text";

  const rowId = await logEmail(env, resendId, from, recipients, cc, bcc, replyTo,
    subject, storedBody, contentType, status, errMsg, isMultipart ? "compose" : "api");
  const attachmentsSaved = files.length ? await storeAttachments(env, rowId, files) : true;

  const out = { success: status === "sent", id: resendId, saved: rowId !== null };
  if (files.length) out.attachments_saved = attachmentsSaved;
  if (wrapped.length) out.attachments_wrapped = wrapped;
  if (errMsg) out.error = errMsg;
  return json(out, httpStatus);
}

// --- Signature (0.15.0) ---------------------------------------------------
// Every outgoing message (compose, API sends and replies) gets a
// signature appended automatically. The template is customizable on the
// compose page and stored in the settings table; {name} and {email} are
// filled from the sending identity, and [text](url) turns into a real
// link in HTML mail (and "text (url)" in plain-text mail).
const SIGNATURE_OUTBOX_LINK = "https://github.com/whitedragon-software/outbox";
const DEFAULT_USER_SIGNATURE = "{name} ({email})";

// The signature has two parts: the user's own template (customizable on
// the compose page, stored in settings) and the automatic "Sent from
// outbox" line that always rides underneath it. Templates saved by
// 0.15.0 carry the outbox line inside them — it is stripped on read and
// appended again below, so it can never double up.
function normalizeUserSignature(tpl) {
  let s = String(tpl || "").replace(/\r\n/g, "\n");
  s = s.replace(
    /(?:\n?\s*Sent from \[outbox\]\(https:\/\/github\.com\/whitedragon-software\/outbox\)\s*)+$/i,
    ""
  ).replace(
    /(?:\n?\s*Sent from outbox \(https:\/\/github\.com\/whitedragon-software\/outbox\)\s*)+$/i,
    ""
  );
  s = s.trim();
  return s || DEFAULT_USER_SIGNATURE;
}

async function getSignatureTemplate(env) {
  try {
    const r = await env.DB.prepare(
      "SELECT value FROM settings WHERE key = 'signature_template'"
    ).first();
    return normalizeUserSignature(r && r.value);
  } catch {
    return DEFAULT_USER_SIGNATURE;
  }
}

function renderSignature(tpl, name, email, html) {
  let s = normalizeUserSignature(tpl)
    .split("{name}").join(String(name || "").trim())
    .split("{email}").join(String(email || "").trim());
  if (html) {
    s = escapeHtml(s)
      .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, function (m, t, u) {
        return '<a href="' + u.replace(/"/g, "%22") + '">' + t + "</a>";
      })
      .replace(/\r?\n/g, "<br>");
    s += '<br>Sent from <a href="' + SIGNATURE_OUTBOX_LINK + '">outbox</a>';
    return (
      '<p style="margin:20px 0 0;padding-top:10px;border-top:1px solid #e2e2e2;' +
      'color:#666;font-size:0.9em">' + s + "</p>"
    );
  }
  s += "\nSent from outbox (" + SIGNATURE_OUTBOX_LINK + ")";
  return s.replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, "$1 ($2)");
}

// --- Receiving (0.15.0) ---------------------------------------------------
// Inbound mail flows in through Cloudflare Email Routing's email()
// handler above. Each message is parsed with the vendored postal-mime
// library and stored in the inbox table; replies stay in the same thread
// via Message-ID / In-Reply-To / References, both for the mail clients
// out there and for the inbox view here.
// Walks the References chain looking for a known thread. The direct
// In-Reply-To lookup rides in the email handler's batch; this walk only
// runs when that came up empty.
async function findThreadRoot(env, references) {
  const refs = String(references || "").split(/\s+/).filter(Boolean);
  for (const ref of refs) {
    try {
      const r = await env.DB.prepare(
        "SELECT thread_root FROM inbox WHERE message_id = ? LIMIT 1"
      ).bind(ref).first();
      if (r && r.thread_root) return Number(r.thread_root);
    } catch {}
  }
  return null;
}

async function handleInboundEmail(message, env) {
  if (!env.DB) {
    try { message.setReject("Outbox has no database configured (NEON_KEY missing)."); } catch {}
    return;
  }
  const rawBuf = await new Response(message.raw).arrayBuffer();
  const parsed = await new PostalMime().parse(rawBuf);

  const to = String(message.to || "").toLowerCase().trim();
  const domain = to.split("@").pop() || "";
  await ensureSchema(env);
  const from = parsed.from && parsed.from.address
    ? String(parsed.from.address).toLowerCase().trim()
    : String(message.from || "").toLowerCase().trim();
  const fromName = parsed.from && parsed.from.name ? String(parsed.from.name) : null;
  const subject = String(parsed.subject || "(no subject)");
  const text = parsed.text ? String(parsed.text) : "";
  const html = parsed.html ? String(parsed.html) : null;
  const mid = parsed.messageId ? String(parsed.messageId) : null;
  const irt = parsed.inReplyTo ? String(parsed.inReplyTo) : null;
  const refs = parsed.references ? String(parsed.references) : null;

  // Mailing-list markers: List-Unsubscribe (a mailto: or https: target)
  // and List-Id — they power the banner and the Unsubscribe button.
  let listUnsub = null;
  let listId = null;
  try {
    (parsed.headers || []).forEach(function (h) {
      const k = String(h.key || "").toLowerCase();
      const v = String(h.value || "").trim();
      if (k === "list-unsubscribe" && v) listUnsub = v;
      if (k === "list-id" && v) listId = v.slice(0, 200);
    });
  } catch {}

  // Latency matters here — this runs while the sender's mail client is
  // waiting on the SMTP hand-off — so the checks ride in ONE batched
  // round trip: the domain check and the thread lookup together. A thread
  // root of NULL means "this message starts its own thread"; every
  // reader coalesces with COALESCE(thread_root, id), so no follow-up
  // UPDATE is needed. Two round trips total per message.
  const checks = await env.DB.batch([
    env.DB.prepare("SELECT 1 AS ok FROM domains WHERE domain = ?").bind(domain),
    env.DB.prepare("SELECT COALESCE(thread_root, id) AS root FROM inbox WHERE message_id = ? LIMIT 1").bind(irt || null),
  ]);
  const known = checks[0].results.length ? checks[0].results[0] : null;
  if (!known) {
    // Not one of our mailboxes — bounce instead of silently collecting.
    try { message.setReject("Not an Outbox mailbox: " + to); } catch {}
    return;
  }
  let root = checks[1].results.length && checks[1].results[0].root
    ? Number(checks[1].results[0].root) : null;
  // Longer References chains (a reply to a reply to a reply…) still walk
  // the chain — rare, and it costs a round trip only when the direct
  // In-Reply-To lookup came up empty.
  if (!root && refs) {
    root = await findThreadRoot(env, null, refs);
  }

  await env.DB.prepare(
    "INSERT INTO inbox (direction, from_address, from_name, to_address, subject, body, html_body, message_id, in_reply_to, references_hdr, thread_root, list_unsub, list_id) " +
    "VALUES ('in', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(from, fromName, to, subject, text, html, mid, irt, refs, root, listUnsub, listId).run();
}

// Links the attachment files to the archived attempt. Returns false
// (without throwing) when they could not be stored, mirroring logEmail.
async function storeAttachments(env, rowId, files) {
  if (!env.DB || rowId === null) return false;
  await ensureSchema(env);
  try {
    const statements = files.map(function (f) {
      return env.DB.prepare(
        "INSERT INTO attachments (email_id, filename, content_type, size, data, orig_filename) VALUES (?, ?, ?, ?, ?, ?)"
      ).bind(rowId, f.name, f.type || null, f.bytes.byteLength, bytesToBase64(f.bytes), f.orig || null);
    });
    for (let i = 0; i < statements.length; i += 50) {
      await env.DB.batch(statements.slice(i, i + 50));
    }
    return true;
  } catch {
    return false;
  }
}

// Writes the message into the database and returns the new row's id, so the
// attachments can be linked to it. Returns null (without throwing) if the
// database is unavailable, so a logging problem never breaks the send.
// source names what sent the message ("compose", "api", "automation");
// null for rows imported from Resend or older builds.
async function logEmail(env, resendId, from, recipients, cc, bcc, replyTo, subject, body, contentType, status, error, source) {
  if (!env.DB) return null;
  await ensureSchema(env);
  try {
    const result = await env.DB.prepare(
      "INSERT INTO emails (resend_id, from_address, to_addresses, cc_addresses, bcc_addresses, reply_to, subject, body, content_type, status, error, source) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(resendId, from, recipients.join(", "),
        cc && cc.length ? cc.join(", ") : null,
        bcc && bcc.length ? bcc.join(", ") : null,
        replyTo || null, subject, body, contentType, status, error, source || null)
      .run();
    return result && result.meta && result.meta.last_row_id ? result.meta.last_row_id : null;
  } catch {
    return null;
  }
}

// Validates and normalizes the JSON body of /automation/add and
// /automation/update against the same rules the Automation page enforces.
// With `existing` (an automations row) the body may be partial — missing
// fields keep their stored values, which is how the Active toggle works.
// Returns { error } or { fields } ready for the INSERT/UPDATE.
async function automationFromBody(env, body, existing) {
  const b = body && typeof body === "object" ? body : {};
  const merged = existing ? Object.assign({}, existing, b) : b;
  const fields = {};

  fields.name = String(merged.name || "").trim();
  if (!fields.name || fields.name.length > 120) {
    return { error: "Give the schedule a name (up to 120 characters)." };
  }

  fields.subject = String(merged.subject || "").trim();
  if (!fields.subject) return { error: "Subject is required." };

  fields.body = String(merged.body === undefined || merged.body === null ? "" : merged.body);
  if (!fields.body.trim()) return { error: "Message cannot be empty." };

  fields.content_type = merged.content_type === "html" ? "html" : "text";

  fields.from_name = String(merged.from_name || "").trim().replace(/["<>]/g, "");
  fields.from_local =
    String(merged.from_local || "noreply").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "") ||
    "noreply";

  const allowedDomains = await getDomains(env);
  if (allowedDomains.length === 0) {
    return { error: "No sending domains are configured — add one on the Domains page." };
  }
  fields.from_domain = String(merged.from_domain || allowedDomains[0]).trim().toLowerCase();
  if (!allowedDomains.includes(fields.from_domain)) {
    return { error: "from_domain must be one of: " + allowedDomains.join(", ") + "." };
  }

  fields.reply_to = String(merged.reply_to || "").trim();
  if (fields.reply_to && !EMAIL_RE.test(fields.reply_to)) {
    return { error: "Reply-To must be a valid email address." };
  }

  // Recipients: a mailing list id, or a custom comma-separated set.
  const rawListId = merged.list_id;
  const listId = parseInt(rawListId, 10);
  if (rawListId !== undefined && rawListId !== null && String(rawListId) !== "" && !isNaN(listId)) {
    let list = null;
    try {
      list = await env.DB.prepare("SELECT id FROM lists WHERE id = ?").bind(listId).first();
    } catch (err) {
      return { error: "Could not read the mailing list: " + err.message };
    }
    if (!list) return { error: "That mailing list no longer exists." };
    fields.list_id = listId;
    fields.to_addresses = null;
  } else {
    const custom = splitAddresses(merged.to_addresses);
    if (custom.length === 0) {
      return { error: "Pick a mailing list or enter at least one recipient address." };
    }
    if (!custom.every((e) => EMAIL_RE.test(e))) {
      return { error: "Recipients must be valid email addresses." };
    }
    if (custom.length > MAX_RECIPIENTS) {
      return {
        error: "At most " + MAX_RECIPIENTS + " recipients here — for a bigger audience, use a mailing list.",
      };
    }
    fields.list_id = null;
    fields.to_addresses = custom.join(", ");
  }

  fields.freq = merged.freq === "daily" || merged.freq === "weekly" ||
    merged.freq === "monthly" || merged.freq === "interval"
    ? merged.freq
    : "weekly";

  if (fields.freq === "interval") {
    // Custom interval: every N minutes — the form sends the length in
    // minutes (1 minute to 30 days). Timezone-agnostic by design: the
    // cadence is anchored to the minute the schedule was saved, the
    // first send goes out one full interval later, and each send after
    // that one interval apart. Editing the interval (or switching into
    // interval mode) re-anchors the clock and pre-claims slot zero, so
    // saving never fires an immediate send.
    const iv = parseInt(merged.interval_minutes, 10);
    if (isNaN(iv) || iv < 1 || iv > 43200) {
      return { error: "Interval must be between 1 minute and 30 days (43200 minutes)." };
    }
    fields.weekday = null;
    fields.monthday = null;
    fields.time = "00:00";
    fields.tz = "UTC";
    fields.interval_minutes = iv;
    const changed = !existing || existing.freq !== "interval" ||
      Number(existing.interval_minutes) !== iv || !existing.interval_anchor;
    const nowMin = Math.floor(Date.now() / 60000);
    if (changed) {
      fields.interval_anchor = nowMin;
      fields.last_run_key = "i0@" + nowMin;
    } else {
      fields.interval_anchor = Number(existing.interval_anchor);
      fields.last_run_key = existing.last_run_key || null;
    }
  } else {
    fields.interval_minutes = null;
    fields.interval_anchor = null;
    // Keep whatever occurrence key a calendar schedule already claimed —
    // editing today's already-sent 09:00 to 10:00 naturally fires again
    // at 10:00, while a body-only edit never re-sends today.
    fields.last_run_key = existing ? (existing.last_run_key || null) : null;
    if (fields.freq === "weekly") {
      const wd = parseInt(merged.weekday, 10);
      if (isNaN(wd) || wd < 0 || wd > 6) {
        return { error: "Weekday must be 0 (Sunday) through 6 (Saturday)." };
      }
      fields.weekday = wd;
      fields.monthday = null;
    } else if (fields.freq === "monthly") {
      const md = parseInt(merged.monthday, 10);
      if (isNaN(md) || md < 1 || md > 28) {
        return { error: "Day of month must be 1 through 28 (safe in every month)." };
      }
      fields.monthday = md;
      fields.weekday = null;
    } else {
      fields.weekday = null;
      fields.monthday = null;
    }

    fields.time = String(merged.time || "").trim();
    if (!TIME_RE.test(fields.time)) {
      return { error: 'Time must look like "09:00" (24-hour).' };
    }

    fields.tz = String(merged.tz || "UTC").trim() || "UTC";
    if (!validTz(fields.tz)) {
      return { error: "That timezone is not a valid IANA zone (e.g. Asia/Shanghai)." };
    }
  }

  if (merged.active === undefined || merged.active === null) {
    fields.active = existing ? (existing.active ? 1 : 0) : 1;
  } else {
    fields.active = merged.active ? 1 : 0;
  }

  return { fields };
}

// --- CSV import (POST /sent/import) --------------------------------------
// Accepts exactly the format GET /sent/export writes: the same 14 columns
// (the header must name all of them, in any order), RFC 4180 quoting, UTF-8
// with or without a BOM, CRLF or LF. The import is append-only with
// duplicate protection: a row is written whenever it differs in any content
// field — timestamp, status, delivery status, from, to, cc, bcc, reply-to,
// subject, content type, body, error or Resend ID — and only records
// identical in every one of those fields are skipped. Identical rows are
// recognised against the archive by id or resend_id, by full content when
// the row carries no resend_id, and against earlier rows of the same file.
// The id from the CSV is reused only when it is still free; everything else
// is stored under a fresh autoincrement id, so nothing already in the
// archive is ever modified or deleted. Nothing is re-sent through Resend
// and no schema change is involved.

const IMPORT_COLUMNS = [
  "id", "date", "status", "delivery_status", "resend_id", "from", "to",
  "cc", "bcc", "reply_to", "subject", "content_type", "body", "error",
];
const MAX_IMPORT_BYTES = 25 * 1024 * 1024;

const IMPORT_INSERT_SQL =
  "INSERT INTO emails (id, created_at, status, delivery_status, resend_id, from_address, " +
  "to_addresses, cc_addresses, bcc_addresses, reply_to, subject, content_type, body, error) " +
  "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
const IMPORT_INSERT_AUTO_SQL =
  "INSERT INTO emails (created_at, status, delivery_status, resend_id, from_address, " +
  "to_addresses, cc_addresses, bcc_addresses, reply_to, subject, content_type, body, error) " +
  "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

// null/undefined and "" are the same thing once a value leaves the database
// or the CSV, so every comparison normalizes both sides through this.
function normValue(v) {
  return v === null || v === undefined ? "" : String(v);
}

// Parses a CSV string into rows of string fields. RFC 4180: a field may be
// double-quoted and then contain commas, doubled quotes and newlines;
// records end with CRLF, LF or a lone CR; the UTF-8 BOM is stripped.
function parseCsv(text) {
  const s = String(text || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field); field = "";
    } else if (ch === "\r" || ch === "\n") {
      row.push(field); field = "";
      rows.push(row); row = [];
      if (ch === "\r" && s[i + 1] === "\n") i++;
    } else {
      field += ch;
    }
  }
  if (field !== "" || row.length > 0) { row.push(field); rows.push(row); }
  return rows;
}

// Turns parsed CSV rows into validated records. Returns { error } for
// structural problems that refuse the whole file, or { records, reasons,
// invalid } — records ready to merge, reasons explaining every rejected
// row by row number.
function parseImportCsv(text) {
  const rows = parseCsv(text);
  if (rows.length === 0) return { error: "That file is empty." };

  const header = rows[0].map(function (c) { return c.trim().toLowerCase(); });
  if (header.length !== IMPORT_COLUMNS.length) {
    return {
      error: "The header row must name exactly the " + IMPORT_COLUMNS.length +
        " columns of an Outbox export (id, date, status, ...).",
    };
  }
  const col = {};
  for (let c = 0; c < header.length; c++) col[header[c]] = c;
  for (const name of IMPORT_COLUMNS) {
    if (col[name] === undefined) {
      return {
        error: 'The header row is missing the "' + name + '" column — this does not look like an Outbox export.',
      };
    }
  }

  const records = [];
  const reasons = [];
  let invalid = 0;
  for (let r = 1; r < rows.length; r++) {
    const cells = rows[r];
    const rowNo = r + 1; // line number as a spreadsheet shows it
    if (cells.length === 1 && cells[0].trim() === "") {
      invalid++;
      reasons.push("Row " + rowNo + ": empty row.");
      continue;
    }
    if (cells.length !== IMPORT_COLUMNS.length) {
      invalid++;
      reasons.push("Row " + rowNo + ": expected " + IMPORT_COLUMNS.length + " columns, found " + cells.length + ".");
      continue;
    }
    const cell = function (name) { return normValue(cells[col[name]]); };
    const id = cell("id").trim();
    if (id !== "" && !/^\d+$/.test(id)) {
      invalid++;
      reasons.push("Row " + rowNo + ": id must be empty or a number.");
      continue;
    }
    const status = cell("status").trim().toLowerCase();
    if (status !== "sent" && status !== "failed") {
      invalid++;
      reasons.push('Row ' + rowNo + ': status must be "sent" or "failed".');
      continue;
    }
    records.push({
      rowNo: rowNo,
      id: id,
      created_at: cell("date").trim(),
      status: status,
      delivery_status: cell("delivery_status").trim(),
      resend_id: cell("resend_id").trim(),
      from_address: cell("from"),
      to_addresses: cell("to"),
      cc_addresses: cell("cc"),
      bcc_addresses: cell("bcc"),
      reply_to: cell("reply_to"),
      subject: cell("subject"),
      content_type: cell("content_type").trim(),
      body: cell("body"),
      error: cell("error"),
    });
  }
  return { records: records, reasons: reasons, invalid: invalid };
}

// The fingerprint of a CSV record: every content field in a fixed order
// (everything except the surrogate id). Stored rows hash through
// rowFingerprint with NULLs normalized to "", so a missing value compares
// equal no matter which side it comes from.
function importTupleKey(c) {
  return JSON.stringify([
    c.created_at, c.status, c.delivery_status, c.from_address, c.to_addresses,
    c.cc_addresses, c.bcc_addresses, c.reply_to, c.subject, c.content_type,
    c.body, c.error, c.resend_id,
  ]);
}

function rowFingerprint(row) {
  return JSON.stringify([
    normValue(row.created_at), normValue(row.status), normValue(row.delivery_status),
    normValue(row.from_address), normValue(row.to_addresses), normValue(row.cc_addresses),
    normValue(row.bcc_addresses), normValue(row.reply_to), normValue(row.subject),
    normValue(row.content_type), normValue(row.body), normValue(row.error),
    normValue(row.resend_id),
  ]);
}

// After the import the browser is sent back to /sent, which renders the
// outcome as a banner. The token rides along so token-auth setups can
// still open the page.
function importRedirect(url, result, error) {
  const params = new URLSearchParams();
  const token = url.searchParams.get("token") || "";
  if (token) params.set("token", token);
  if (error) {
    params.set("import_error", String(error).slice(0, 300));
  } else {
    params.set("imported", String(result.imported));
    params.set("skipped", String(result.skipped));
    params.set("invalid", String(result.invalid));
    if (result.reasons && result.reasons.length) {
      let errs = result.reasons.slice(0, 3).join(" | ");
      if (result.reasons.length > 3 || errs.length > 380) errs = errs.slice(0, 380) + "...";
      params.set("errs", errs);
    }
  }
  const qs = params.toString();
  return redirect("/sent" + (qs ? "?" + qs : ""), 303);
}

// The import endpoint. A multipart upload cannot send the X-Auth-Token
// header, so it authenticates like a page does: the PASSWORD session
// cookie, or the ?token= carried in the form's action URL.
async function handleImport(request, env, url) {
  if (!(await pageAuthOk(request, env, url))) {
    if (env.PASSWORD) return redirect("/login?next=" + encodeURIComponent("/sent"));
    return new Response("Unauthorized", { status: 401 });
  }
  if (!env.DB) return importRedirect(url, null, "No database: set the NEON_KEY secret to your Neon connection string.");
  await ensureSchema(env);

  let form;
  try {
    form = await request.formData();
  } catch {
    return importRedirect(url, null, "The upload could not be read.");
  }
  const file = form.get("csv");
  if (!file || typeof file === "string") {
    return importRedirect(url, null, "Choose a CSV file first.");
  }
  if (file.size > MAX_IMPORT_BYTES) {
    return importRedirect(url, null, "That file is larger than 25 MB — split it first.");
  }

  let text;
  try {
    text = await file.text();
  } catch {
    return importRedirect(url, null, "The file could not be read as text.");
  }

  const parsed = parseImportCsv(text);
  if (parsed.error) return importRedirect(url, null, parsed.error);

  const recs = parsed.records;
  const reasons = parsed.reasons.slice();
  let invalid = parsed.invalid;
  let imported = 0;
  let skipped = 0;

  // Pass 1 — preload the archive rows this file can be matched against:
  // every stored id and resend_id the file mentions, fetched in chunks of
  // 50 with their content fingerprints.
  const idNums = [];
  const seenIds = new Set();
  const resendIds = [];
  const seenResends = new Set();
  const existingIds = new Set();
  for (const rec of recs) {
    if (rec.id !== "" && !seenIds.has(rec.id)) { seenIds.add(rec.id); idNums.push(Number(rec.id)); }
    if (rec.resend_id !== "" && !seenResends.has(rec.resend_id)) {
      seenResends.add(rec.resend_id);
      resendIds.push(rec.resend_id);
    }
  }

  const byId = new Map();
  const byRid = new Map();
  const FP_COLS =
    "id, resend_id, created_at, status, delivery_status, from_address, " +
    "to_addresses, cc_addresses, bcc_addresses, reply_to, subject, " +
    "content_type, body, error";
  try {
    for (let i = 0; i < idNums.length; i += 50) {
      const chunk = idNums.slice(i, i + 50);
      const marks = chunk.map(function () { return "?"; }).join(",");
      const found = await env.DB.prepare(
        "SELECT " + FP_COLS + " FROM emails WHERE id IN (" + marks + ")"
      ).bind(...chunk).all();
      for (const row of found.results || []) {
        existingIds.add(Number(row.id));
        byId.set(Number(row.id), rowFingerprint(row));
      }
    }
    for (let i = 0; i < resendIds.length; i += 50) {
      const chunk = resendIds.slice(i, i + 50);
      const marks = chunk.map(function () { return "?"; }).join(",");
      const found = await env.DB.prepare(
        "SELECT " + FP_COLS + " FROM emails WHERE resend_id IN (" + marks + ")"
      ).bind(...chunk).all();
      for (const row of found.results || []) {
        if (!byRid.has(row.resend_id)) byRid.set(row.resend_id, rowFingerprint(row));
      }
    }
  } catch (err) {
    return importRedirect(url, null, "Could not read the database: " + err.message);
  }

  // Pass 2 — decide, don't write. The first occurrence of a record wins:
  // identical rows are skipped, rows that differ in any content field are
  // queued as new inserts.
  const nowSql = new Date().toISOString().slice(0, 19).replace("T", " ");
  const seenContent = new Set();
  const toInsert = [];

  for (const c of recs) {
    const key = importTupleKey(c);
    if (
      seenContent.has(key) ||
      (c.id !== "" && byId.get(Number(c.id)) === key) ||
      (c.resend_id !== "" && byRid.get(c.resend_id) === key)
    ) {
      skipped++;
      continue;
    }
    if (c.resend_id === "") {
      // No Resend ID to match on — identical content in the archive is the
      // one duplicate shape left to catch. NULL and "" normalize equal.
      try {
        const dup = await env.DB.prepare(
          "SELECT 1 FROM emails WHERE COALESCE(created_at,'') = ? AND status = ? " +
          "AND COALESCE(delivery_status,'') = ? AND from_address = ? AND to_addresses = ? " +
          "AND COALESCE(cc_addresses,'') = ? AND COALESCE(bcc_addresses,'') = ? " +
          "AND COALESCE(reply_to,'') = ? AND subject = ? AND COALESCE(content_type,'') = ? " +
          "AND body = ? AND COALESCE(error,'') = ? LIMIT 1"
        ).bind(
          c.created_at, c.status, c.delivery_status, c.from_address, c.to_addresses,
          c.cc_addresses, c.bcc_addresses, c.reply_to, c.subject, c.content_type,
          c.body, c.error
        ).first();
        if (dup) { skipped++; continue; }
      } catch (err) {
        return importRedirect(url, null, "Could not read the database: " + err.message);
      }
    }
    seenContent.add(key);
    toInsert.push(c);
    imported++;
  }

  // Pass 3 — write in batches of 50. The CSV id is honored only when it is
  // still free; a colliding row gets a fresh autoincrement id, so nothing
  // already in the archive is modified or deleted.
  if (toInsert.length) {
    try {
      const statements = toInsert.map(function (c) {
        const binds = [
          c.created_at !== "" ? c.created_at : nowSql,
          c.status,
          c.delivery_status === "" ? null : c.delivery_status,
          c.resend_id === "" ? null : c.resend_id,
          c.from_address,
          c.to_addresses,
          c.cc_addresses === "" ? null : c.cc_addresses,
          c.bcc_addresses === "" ? null : c.bcc_addresses,
          c.reply_to === "" ? null : c.reply_to,
          c.subject,
          c.content_type === "" ? null : c.content_type,
          c.body,
          c.error === "" ? null : c.error,
        ];
        if (c.id !== "" && !existingIds.has(Number(c.id))) {
          return env.DB.prepare(IMPORT_INSERT_SQL).bind(Number(c.id), ...binds);
        }
        return env.DB.prepare(IMPORT_INSERT_AUTO_SQL).bind(...binds);
      });
      for (let i = 0; i < statements.length; i += 50) {
        await env.DB.batch(statements.slice(i, i + 50));
      }
      // Imported rows carry explicit ids, which Postgres ignores when
      // advancing its id sequence — sync it, or the next fresh insert
      // would collide with an imported id.
      try {
        await env.DB.prepare(
          "SELECT setval(pg_get_serial_sequence('emails', 'id'), " +
          "GREATEST((SELECT COALESCE(MAX(id), 0) FROM emails), 1), true)"
        ).first();
      } catch {}
    } catch (err) {
      return importRedirect(url, null, "Could not write to the database: " + err.message);
    }
  }

  return importRedirect(url, { imported: imported, skipped: skipped, invalid: invalid, reasons: reasons });
}

// --- Live stats straight from Resend ------------------------------------
async function getResendStats(env) {
  let body;
  try {
    const res = await fetch(
      "https://api.resend.com/emails?limit=" + RESEND_LIST_LIMIT,
      { headers: { Authorization: "Bearer " + env.RESEND_KEY } }
    );
    if (!res.ok) {
      return { ok: false, error: "Resend API returned HTTP " + res.status };
    }
    body = await res.json().catch(() => null);
  } catch (err) {
    return { ok: false, error: "network error: " + err.message };
  }

  const list = body && Array.isArray(body.data) ? body.data : Array.isArray(body) ? body : [];
  if (!Array.isArray(list)) {
    return { ok: false, error: "unexpected response format" };
  }

  const now = Date.now();
  const DAY = 86400000;
  let last24h = 0, last7d = 0, last30d = 0;
  const dayMap = {};
  const recip = {};
  const statusMap = {};

  for (const e of list) {
    if (!e) continue;
    const t = e.created_at ? new Date(e.created_at).getTime() : NaN;
    if (!isNaN(t)) {
      const age = now - t;
      if (age <= DAY) last24h++;
      if (age <= 7 * DAY) last7d++;
      if (age <= 30 * DAY) last30d++;
      const key = new Date(t).toISOString().slice(0, 10);
      dayMap[key] = (dayMap[key] || 0) + 1;
    }
    const ev = e.last_event || e.status || null;
    if (ev) statusMap[ev] = (statusMap[ev] || 0) + 1;
    const tos = Array.isArray(e.to) ? e.to : e.to ? [String(e.to)] : [];
    for (const a of tos) {
      const s = String(a).trim();
      if (s) recip[s] = (recip[s] || 0) + 1;
    }
  }

  const perDay = [];
  const today = new Date();
  for (let i = 13; i >= 0; i--) {
    const d = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - i));
    const key = d.toISOString().slice(0, 10);
    perDay.push({ day: key, count: dayMap[key] || 0, failed: 0 });
  }

  const delivery = Object.keys(statusMap)
    .map(function (k) { return { s: k, c: statusMap[k] }; })
    .sort(function (a, b) { return b.c - a.c; });

  const topRecipients = Object.keys(recip)
    .map(function (k) { return [k, recip[k]]; })
    .sort(function (a, b) { return b[1] - a[1]; })
    .slice(0, 5);

  return {
    ok: true,
    list: list,
    stats: {
      source: "resend",
      warning: null,
      note:
        list.length >= RESEND_LIST_LIMIT
          ? "Showing the " + RESEND_LIST_LIMIT + " most recent emails Resend has on record — older sends are not included."
          : null,
      cards: [
        { num: list.length, lbl: "Sent (per Resend)" },
        { num: last24h, lbl: "Last 24 hours" },
        { num: last7d, lbl: "Last 7 days" },
        { num: last30d, lbl: "Last 30 days" },
      ],
      perDay: perDay,
      delivery: delivery,
      topRecipients: topRecipients,
    },
  };
}

// Back-fills the database with emails Resend knows about that the worker never logged,
// and refreshes stored delivery statuses. Best-effort: never throws.
async function reconcileFromResend(env, list) {
  if (!env.DB || !Array.isArray(list)) return;
  try {
    // Only the resend IDs present in this list can match anything — look
    // up exactly those rows (in chunks) instead of every send ever logged.
    const ids = [];
    for (const e of list) {
      if (e && e.id) ids.push(String(e.id));
    }
    if (ids.length === 0) return;

    const existing = {};
    for (let i = 0; i < ids.length; i += 50) {
      const chunk = ids.slice(i, i + 50);
      const placeholders = chunk.map(function () { return "?"; }).join(",");
      const r = await env.DB.prepare(
        "SELECT id, resend_id, delivery_status FROM emails WHERE resend_id IN (" + placeholders + ")"
      )
        .bind(...chunk)
        .all();
      for (const row of r.results || []) existing[row.resend_id] = row;
    }

    for (const e of list) {
      if (!e || !e.id) continue;
      const ev = e.last_event || null;
      const row = existing[e.id];

      if (row) {
        if (ev && row.delivery_status !== ev) {
          await env.DB.prepare("UPDATE emails SET delivery_status = ? WHERE id = ?")
            .bind(ev, row.id).run();
        }
        continue;
      }

      const tos = Array.isArray(e.to) ? e.to : e.to ? [String(e.to)] : [];
      const ccs = Array.isArray(e.cc) ? e.cc : e.cc ? [String(e.cc)] : [];
      const bccs = Array.isArray(e.bcc) ? e.bcc : e.bcc ? [String(e.bcc)] : [];
      const replyTo = Array.isArray(e.reply_to)
        ? e.reply_to.join(", ")
        : e.reply_to
        ? String(e.reply_to)
        : null;
      const created = e.created_at ? new Date(e.created_at) : new Date();
      const createdSql = isNaN(created.getTime())
        ? new Date().toISOString().slice(0, 19).replace("T", " ")
        : created.toISOString().slice(0, 19).replace("T", " ");
      const storedBody = e.text ? String(e.text) : e.html ? String(e.html) : "(imported from Resend)";
      const contentType = e.text ? "text" : e.html ? "html" : null;

      await env.DB.prepare(
        "INSERT INTO emails (resend_id, from_address, to_addresses, cc_addresses, bcc_addresses, reply_to, subject, body, content_type, status, error, created_at, delivery_status) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'sent', NULL, ?, ?)"
      )
        .bind(
          e.id,
          String(e.from || "unknown"),
          tos.join(", "),
          ccs.length ? ccs.join(", ") : null,
          bccs.length ? bccs.join(", ") : null,
          replyTo,
          String(e.subject || "(no subject)"),
          storedBody,
          contentType,
          createdSql,
          ev
        )
        .run();
    }
  } catch {
    // Reconciliation is best-effort; never break the dashboard over it
  }
}

// "Rejected (worker log)": attempts Resend refused outright — they never
// enter Resend's list, so only the worker saw them.
async function countRejected(env) {
  if (!env.DB) return 0;
  try {
    const r = await env.DB.prepare(
      "SELECT COUNT(*)::int AS c FROM emails WHERE status = 'failed'"
    ).first();
    return r && r.c ? r.c : 0;
  } catch {
    return 0;
  }
}

// --- Local-DB fallback stats (used only if Resend is unreachable) --------
async function getLocalStats(env) {
  const scalar = async (sql, args) => {
    try {
      const r = await env.DB.prepare(sql).bind(...(args || [])).first();
      return r && r.c ? Number(r.c) : 0;
    } catch {
      return 0;
    }
  };

  // Cutoffs are computed here in the same "YYYY-MM-DD HH:MM:SS" text the
  // created_at column uses, so the comparisons stay plain text compares.
  const cut = (days) =>
    new Date(Date.now() - days * 86400000).toISOString().slice(0, 19).replace("T", " ");
  const counts = await Promise.all([
    scalar("SELECT COUNT(*)::int AS c FROM emails"),
    scalar("SELECT COUNT(*)::int AS c FROM emails WHERE status = 'sent'"),
    scalar("SELECT COUNT(*)::int AS c FROM emails WHERE status = 'failed'"),
    scalar("SELECT COUNT(*)::int AS c FROM emails WHERE status = 'sent' AND created_at >= ?", [cut(1)]),
    scalar("SELECT COUNT(*)::int AS c FROM emails WHERE status = 'sent' AND created_at >= ?", [cut(7)]),
    scalar("SELECT COUNT(*)::int AS c FROM emails WHERE status = 'sent' AND created_at >= ?", [cut(30)]),
  ]);
  const total = counts[0];
  const sent = counts[1];
  const failed = counts[2];
  const last24h = counts[3];
  const last7d = counts[4];
  const last30d = counts[5];

  // The three heavier reads run concurrently with each other (each is
  // individually best-effort, matching the previous per-read try/catch).
  const safeAll = async (sql, args) => {
    try {
      return await env.DB.prepare(sql).bind(...(args || [])).all();
    } catch {
      return { results: [] };
    }
  };
  const [perDayRes, recipRes, deliveryRes] = await Promise.all([
    safeAll(
      "SELECT substr(created_at, 1, 10) AS day, COUNT(*)::int AS c, " +
      "SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END)::int AS f " +
      "FROM emails WHERE created_at >= ? GROUP BY 1 ORDER BY 1",
      [cut(13)]
    ),
    safeAll("SELECT to_addresses FROM emails ORDER BY id DESC LIMIT 500"),
    safeAll(
      "SELECT delivery_status AS s, COUNT(*)::int AS c " +
      "FROM emails WHERE delivery_status IS NOT NULL GROUP BY delivery_status ORDER BY c DESC"
    ),
  ]);

  const perDayMap = {};
  for (const row of perDayRes.results || []) {
    perDayMap[row.day] = { c: row.c || 0, f: row.f || 0 };
  }

  const perDay = [];
  const now = new Date();
  for (let i = 13; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i));
    const key = d.toISOString().slice(0, 10);
    const entry = perDayMap[key];
    perDay.push({ day: key, count: entry ? entry.c : 0, failed: entry ? entry.f : 0 });
  }

  const recipCounts = {};
  for (const row of recipRes.results || []) {
    for (const addr of String(row.to_addresses || "").split(",")) {
      const a = addr.trim();
      if (a) recipCounts[a] = (recipCounts[a] || 0) + 1;
    }
  }
  const topRecipients = Object.keys(recipCounts)
    .map(function (k) { return [k, recipCounts[k]]; })
    .sort(function (a, b) { return b[1] - a[1]; })
    .slice(0, 5);

  const delivery = deliveryRes.results || [];

  return {
    source: "d1",
    warning: null,
    note: null,
    cards: [
      { num: total, lbl: "Total attempts" },
      { num: sent, lbl: "Sent OK" },
      { num: failed, lbl: "Failed", bad: true },
      { num: last24h, lbl: "Last 24 hours" },
      { num: last7d, lbl: "Last 7 days" },
      { num: last30d, lbl: "Last 30 days" },
    ],
    perDay: perDay,
    delivery: delivery,
    topRecipients: topRecipients,
  };
}

function emptyStats() {
  return {
    source: "d1",
    warning: null,
    note: null,
    cards: [],
    perDay: [],
    delivery: [],
    topRecipients: [],
  };
}

// Checks the 25 most recent sent emails against Resend's API and records
// their latest delivery event (delivered / bounced / complained / ...).
// The lookups are independent — they run concurrently, in batches of five
// to stay friendly to Resend's rate limits.
async function syncDeliveryStatuses(env) {
  let results = [];
  try {
    const r = await env.DB.prepare(
      "SELECT id, resend_id FROM emails " +
      "WHERE status = 'sent' AND resend_id IS NOT NULL ORDER BY id DESC LIMIT 25"
    ).all();
    results = r.results || [];
  } catch {}

  let checked = 0;
  const byStatus = {};
  for (let i = 0; i < results.length; i += 5) {
    const batch = results.slice(i, i + 5);
    await Promise.all(
      batch.map(async function (row) {
        try {
          const res = await fetch(
            "https://api.resend.com/emails/" + encodeURIComponent(row.resend_id),
            { headers: { Authorization: "Bearer " + env.RESEND_KEY } }
          );
          if (!res.ok) return;
          const body = await res.json().catch(() => null);
          const d = body && body.data ? body.data : body;
          const ev = d && (d.last_event || d.status) ? (d.last_event || d.status) : "unknown";
          await env.DB.prepare("UPDATE emails SET delivery_status = ? WHERE id = ?")
            .bind(ev, row.id).run();
          checked++;
          byStatus[ev] = (byStatus[ev] || 0) + 1;
        } catch {
          // Skip this email and keep going
        }
      })
    );
  }
  return { checked, byStatus };
}

// --- Database storage (the /usage meter) ---------------------------------
// On Postgres (Neon) the real on-disk size comes from
// pg_database_size(current_database()), read in the same batch as the
// attachment total and the message-row estimate; the estimate remains the
// fallback when the size query is unavailable.
// The cap the meter divides by is the limit saved on the Usage page
// (settings table); until one is saved the Workers Paid maximum is assumed.

// Turns what the Size limit field contains into megabytes: "500 MB",
// "10 GB", a bare number (megabytes). Empty means "back to the default".
// Anything else is refused, with an example in the message.
function parseCapInput(raw) {
  const s = String(raw === undefined || raw === null ? "" : raw).trim().toLowerCase();
  if (s === "") return { clear: true };
  const m = /^([0-9]+(?:\.[0-9]+)?)\s*(kb|mb|gb)?$/.exec(s);
  if (!m) {
    return { error: 'Use a size like "500 MB" or "10 GB" — a number alone is megabytes.' };
  }
  let mb = Number(m[1]);
  if (m[2] === "kb") mb /= 1024;
  if (m[2] === "gb") mb *= 1024;
  mb = Math.round(mb);
  if (mb < 1) return { error: "The limit must be at least 1 MB." };
  if (mb > 10240) {
    return { error: "The size limit cannot be set higher than 10 GB." };
  }
  return { mb: mb };
}

async function getStorageInfo(env) {
  const out = {
    files: 0,
    attachmentBytes: 0,
    textBytes: 0,
    dbBytes: null,
    capBytes: DEFAULT_DB_CAP_BYTES,
    capIsDefault: true,
  };
  // One batched round trip. Postgres answers the real on-disk size with
  // pg_database_size — no more best-effort PRAGMAs — and the SUMs ride
  // as int8 text, so the few aggregates convert explicitly with Number().
  try {
    const results = await env.DB.batch([
      env.DB.prepare(
        "SELECT COUNT(*)::int AS n, COALESCE(SUM(size), 0)::bigint AS b FROM attachments"
      ),
      env.DB.prepare("SELECT value FROM settings WHERE key = 'db_cap_mb'"),
      env.DB.prepare(
        "SELECT COALESCE(SUM(" +
        "LENGTH(COALESCE(body, '')) + LENGTH(COALESCE(subject, '')) + " +
        "LENGTH(COALESCE(to_addresses, '')) + LENGTH(COALESCE(cc_addresses, '')) + " +
        "LENGTH(COALESCE(bcc_addresses, '')) + LENGTH(COALESCE(from_address, '')) + " +
        "LENGTH(COALESCE(reply_to, '')) + LENGTH(COALESCE(resend_id, '')) + " +
        "LENGTH(COALESCE(delivery_status, '')) + LENGTH(COALESCE(content_type, '')) + " +
        "LENGTH(COALESCE(error, '')) + 96), 0)::bigint AS b FROM emails"
      ),
      env.DB.prepare("SELECT pg_database_size(current_database())::bigint AS size"),
    ]);
    const rows = (i) => (results && results[i] && results[i].results ? results[i].results[0] : null);
    const a = rows(0);
    out.files = Number((a && a.n) || 0);
    out.attachmentBytes = Number((a && a.b) || 0);
    // The saved limit — the Size limit field writes it here as megabytes.
    // Nothing stored (or an unreadable value) keeps the default cap.
    const c = rows(1);
    const mb = Number(c && c.value);
    if (mb > 0) {
      out.capBytes = mb * 1024 * 1024;
      out.capIsDefault = false;
    }
    const t = rows(2);
    out.textBytes = Number((t && t.b) || 0);
    const s = rows(3);
    const size = Number((s && s.size) || 0);
    if (size > 0) out.dbBytes = size;
  } catch {}
  return out;
}

// --- Automation engine ----------------------------------------------------
// Schedules are evaluated in each automation's own timezone using Intl
// (Workers ship full ICU). The wall clock in the target zone decides
// everything: which day it is (weekday / day-of-month rules) and whether
// the scheduled minute has arrived.

function validTz(tz) {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

// The current (or given) instant broken into the parts that matter in a
// zone: date key "YYYY-MM-DD", hour, minute, weekday (0 = Sunday).
// Returns null for a zone Intl refuses, so callers can degrade safely.
function zonedNow(tz, date) {
  try {
    const parts = {};
    const fmt = new Intl.DateTimeFormat("en-US", {
      timeZone: tz,
      hourCycle: "h23",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      weekday: "short",
    });
    for (const p of fmt.formatToParts(date || new Date())) parts[p.type] = p.value;
    const dow = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }[parts.weekday];
    if (dow === undefined) return null;
    return {
      dateKey: parts.year + "-" + parts.month + "-" + parts.day,
      hh: parseInt(parts.hour, 10),
      mm: parseInt(parts.minute, 10),
      dow: dow,
    };
  } catch {
    return null;
  }
}

function timeMinutes(time) {
  const m = TIME_RE.exec(String(time || ""));
  if (!m) return -1;
  return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
}

function dayMatches(a, z) {
  if (a.freq === "daily") return true;
  if (a.freq === "weekly") return z.dow === a.weekday;
  if (a.freq === "monthly") return parseInt(z.dateKey.slice(8, 10), 10) === a.monthday;
  return false;
}

// The occurrence key of a schedule right now. Interval schedules work in
// slots: anchor + k × interval_minutes, keyed "i<slot>@<anchor>" — the
// first tick inside a new slot fires, later ticks in the same slot see the
// claimed key and do nothing. Calendar schedules key "dateTHH:MM" in their
// own zone, but only when today is a scheduled day AND the scheduled
// minute has already arrived. Storing the fired key makes every send
// idempotent — a second cron tick in the same minute, or a Run-now button,
// never duplicates it.
function occurrenceKeyFor(a) {
  if (a.freq === "interval") {
    const M = Number(a.interval_minutes) || 0;
    const anchor = Number(a.interval_anchor) || 0;
    if (M < 1 || anchor < 1) return null;
    const nowMin = Math.floor(Date.now() / 60000);
    const slot = Math.floor((nowMin - anchor) / M);
    if (slot < 0) return null; // clock skew / just saved
    return "i" + slot + "@" + anchor;
  }
  const z = zonedNow(a.tz);
  if (!z) return null;
  if (!dayMatches(a, z)) return null;
  const sched = timeMinutes(a.time);
  if (sched < 0 || z.hh * 60 + z.mm < sched) return null;
  return z.dateKey + "T" + a.time;
}

// The next future occurrence, for display: walks forward day by day (a
// day at a time, +1 minute so DST shifts can never repeat a date) until
// a scheduled day with a time still ahead of now — today counts when the
// minute has not passed yet.
function nextRunFor(a) {
  let cursor = new Date();
  for (let i = 0; i < 400; i++) {
    const z = zonedNow(a.tz, cursor);
    if (!z) return null;
    if (dayMatches(a, z)) {
      const sched = timeMinutes(a.time);
      if (sched >= 0 && (i > 0 || z.hh * 60 + z.mm < sched)) {
        return {
          dateKey: z.dateKey,
          dow: z.dow,
          hh: Math.floor(sched / 60),
          mm: sched % 60,
        };
      }
    }
    cursor = new Date(cursor.getTime() + 24 * 3600 * 1000 + 60000);
  }
  return null;
}

function scheduleText(a) {
  if (a.freq === "interval") {
    const M = Number(a.interval_minutes) || 0;
    if (M < 1) return "Custom interval";
    if (M % 1440 === 0) {
      const d = M / 1440;
      return "Every " + d + " day" + (d === 1 ? "" : "s") + " (custom interval)";
    }
    if (M % 60 === 0) {
      const h = M / 60;
      return "Every " + h + " hour" + (h === 1 ? "" : "s") + " (custom interval)";
    }
    return "Every " + M + " minute" + (M === 1 ? "" : "s") + " (custom interval)";
  }
  const zone = a.tz || "UTC";
  if (a.freq === "daily") return "Every day at " + a.time + " (" + zone + ")";
  if (a.freq === "weekly") {
    const day = DOW_NAMES[a.weekday] || "?";
    return "Every " + day + " at " + a.time + " (" + zone + ")";
  }
  return "Monthly on day " + a.monthday + " at " + a.time + " (" + zone + ")";
}

function nextRunText(a) {
  if (a.freq === "interval") {
    const M = Number(a.interval_minutes) || 0;
    const anchor = Number(a.interval_anchor) || 0;
    if (M < 1 || anchor < 1) return null;
    const nowMin = Math.floor(Date.now() / 60000);
    const slot = Math.max(0, Math.floor((nowMin - anchor) / M));
    const next = new Date((anchor + (slot + 1) * M) * 60000);
    return next.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }
  const next = nextRunFor(a);
  if (!next) return null;
  const hh = ("0" + next.hh).slice(-2);
  const mm = ("0" + next.mm).slice(-2);
  return DOW_NAMES[next.dow] + " " + next.dateKey + " " + hh + ":" + mm + " (" + (a.tz || "UTC") + ")";
}

// Sends one automation's message to its audience: mailing list members or
// custom addresses, in batches of 50 (Resend's per-message recipient
// cap). Every batch is sent through Resend and logged in the database with
// source = "automation", so /sent shows them like any other message.
// Returns { ok, sent, failed, error } — never throws.
async function runAutomation(env, a) {
  let recipients = [];
  try {
    if (a.list_id) {
      const r = await env.DB.prepare(
        "SELECT email FROM list_members WHERE list_id = ? ORDER BY id"
      ).bind(a.list_id).all();
      recipients = (r.results || [])
        .map(function (row) { return String(row.email || "").trim(); })
        .filter(function (e) { return e && EMAIL_RE.test(e); });
      if (recipients.length === 0) {
        return { ok: false, sent: 0, failed: 0, error: "Mailing list is empty — add members first." };
      }
    } else {
      recipients = splitAddresses(a.to_addresses);
      if (recipients.length === 0) {
        return { ok: false, sent: 0, failed: 0, error: "No recipients configured." };
      }
    }
  } catch (err) {
    return { ok: false, sent: 0, failed: 0, error: "Could not read recipients: " + err.message };
  }

  const fromName = String(a.from_name || "").replace(/["<>]/g, "");
  const from = fromName
    ? fromName + " <" + a.from_local + "@" + a.from_domain + ">"
    : a.from_local + "@" + a.from_domain;
  const body = String(a.body || "");
  const contentType = a.content_type === "html" ? "html" : "text";

  let sent = 0;
  let failed = 0;
  let lastErr = null;
  for (let i = 0; i < recipients.length; i += MAX_RECIPIENTS) {
    const chunk = recipients.slice(i, i + MAX_RECIPIENTS);
    const payload = { from, to: chunk, subject: String(a.subject || "") };
    if (contentType === "html") payload.html = body;
    else payload.text = body;
    if (a.reply_to) payload.reply_to = a.reply_to;
    try {
      const res = await fetch(RESEND_ENDPOINT, {
        method: "POST",
        headers: {
          Authorization: "Bearer " + env.RESEND_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        sent++;
        await logEmail(env, (data && data.id) || null, from, chunk, [], [],
          a.reply_to || null, a.subject, body, contentType, "sent", null, "automation");
      } else {
        failed++;
        lastErr = (data && data.message) || "Resend returned HTTP " + res.status + ".";
        await logEmail(env, null, from, chunk, [], [],
          a.reply_to || null, a.subject, body, contentType, "failed", lastErr, "automation");
      }
    } catch (err) {
      failed++;
      lastErr = "Could not reach Resend: " + err.message;
      await logEmail(env, null, from, chunk, [], [],
        a.reply_to || null, a.subject, body, contentType, "failed", lastErr, "automation");
    }
  }
  return { ok: failed === 0, sent, failed, error: lastErr };
}

// Records the outcome of a run on the automation row (best-effort).
async function recordRun(env, a, outcome) {
  try {
    await env.DB.prepare(
      "UPDATE automations SET last_status = ?, last_error = ?, last_sent = ?, last_failed = ?, " +
      "run_count = run_count + 1 WHERE id = ?"
    ).bind(
      outcome.ok ? "ok" : "error",
      outcome.error || null,
      outcome.sent,
      outcome.failed,
      a.id
    ).run();
  } catch {
    // never let bookkeeping break a run
  }
}

// The cron tick: every active schedule is checked against the clock in
// its own zone; the ones whose minute has arrived fire exactly once (the
// occurrence key is claimed atomically before sending, so overlapping
// ticks or a duplicate trigger cannot double-send).
async function runDueAutomations(env) {
  if (!env.DB || !env.RESEND_KEY) return { ran: 0 };
  await ensureSchema(env);
  let rows = [];
  try {
    const r = await env.DB.prepare("SELECT * FROM automations WHERE active = 1").all();
    rows = r.results || [];
  } catch {
    return { ran: 0 };
  }
  let ran = 0;
  for (const a of rows) {
    try {
      const key = occurrenceKeyFor(a);
      if (!key || a.last_run_key === key) continue;
      const claim = await env.DB.prepare(
        "UPDATE automations SET last_run_key = ?, last_run_at = ? " +
        "WHERE id = ? AND (last_run_key IS NULL OR last_run_key <> ?)"
      ).bind(key, new Date().toISOString(), a.id, key).run();
      if (!claim.meta || !claim.meta.changes) continue; // another tick claimed it
      ran++;
      const outcome = await runAutomation(env, a);
      await recordRun(env, a, outcome);
    } catch (err) {
      await recordRun(env, a, { ok: false, sent: 0, failed: 0, error: String(err.message || err) });
    }
  }
  return { ran };
}

// --- Pages: shared dashboard shell --------------------------------------
// All pages render through renderShell(): sidebar navigation on desktop
// that collapses into a sticky top bar with tab navigation below 860px,
// plus a light/dark theme toggle. Light is the default; the choice is
// stored per browser in localStorage ("outbox-theme"); the system
// color-scheme preference is deliberately not auto-detected. All colors go
// through CSS custom properties. Rendered email previews (the sandboxed
// iframes and the plain-text preview) deliberately stay white in both
// themes — that is how the recipient sees the message.

const ICON_BRAND =
  '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<rect x="2.5" y="4.75" width="19" height="14.5" rx="2.5"/><path d="M3 6.5l9 6.5 9-6.5"/></svg>';
const ICON_COMPOSE =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/></svg>';
const ICON_STAR =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>';
const ICON_ARCHIVE =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<rect x="2" y="3" width="20" height="5" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>';
const ICON_SPAM =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M8.43 3.5H15.57L20.5 8.43v7.14L15.57 20.5H8.43L3.5 15.57V8.43L8.43 3.5z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>';
const ICON_DRAFTS =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>';
const ICON_COLLAPSE =
  '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="m11 17-5-5 5-5"/><path d="m18 17-5-5 5-5"/></svg>';
const ICON_TRASH =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';
const ICON_SETTINGS =
  '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>';
const ICON_LABEL =
  '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M12 2H2v10l9.29 9.29a1 1 0 0 0 1.42 0l8.58-8.58a1 1 0 0 0 0-1.42L12 2z"/><circle cx="7" cy="7" r="1.2"/></svg>';
const ICON_MENU =
  '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" aria-hidden="true">' +
  '<path d="M3 6h18M3 12h18M3 18h18"/></svg>';
const ICON_INBOX =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 7 10 6L22 7"/></svg>';
const ICON_SENT =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M22 12h-6l-2 3h-4l-2-3H2"/>' +
  '<path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>';
const ICON_USAGE =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M12 20V10"/><path d="M18 20V4"/><path d="M6 20v-4"/></svg>';
const ICON_DOMAINS =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/>' +
  '<path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>';
const ICON_MOON =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
const ICON_SUN =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<circle cx="12" cy="12" r="4"/>' +
  '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const ICON_LOGOUT =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>' +
  '<polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>';
const ICON_AUTOMATION =
  '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
  'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
  '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>';

// Restores the saved theme before first paint, and flips it on any click of
// #theme-toggle (the shell and the login page both carry that button).
// The login page's conveniences — the show/hide password toggle and the
// one-shot submit guard — are wired through the same delegated listeners:
// this script runs in <head>, before the login form exists, so anything
// attached by element id at parse time never fires (that is exactly why
// the "Show" button used to do nothing).
const THEME_SCRIPT = `<script>
(function () {
  try {
    var t = localStorage.getItem("outbox-theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    }
  } catch (e) {}
  function togglePassword(btn) {
    var input = document.getElementById("password");
    if (!input) return;
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
    btn.setAttribute("aria-pressed", show ? "true" : "false");
    input.focus();
  }
  document.addEventListener("click", function (e) {
    var el = e.target;
    while (el && el.nodeType === 1) {
      if (el.id === "theme-toggle") {
        var root = document.documentElement;
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        try { localStorage.setItem("outbox-theme", next); } catch (err) {}
        return;
      }
      if (el.id === "pw-toggle") {
        togglePassword(el);
        return;
      }
      if (el === document.body) return;
      el = el.parentNode;
    }
  });
  // Composer overlay: the New message button (and draft rows) fetch the
  // composer fragment and float it over the mailbox, Proton-style.
  function closeComposer() {
    var ov = document.getElementById("composer-overlay");
    if (ov) { ov.hidden = true; ov.innerHTML = ""; }
    document.body.classList.remove("composer-open");
  }
  // The composer fragment is fetched once and cached: after the first
  // load (or the idle prefetch below) New message opens instantly. A
  // draft prefill needs a fresh fetch with the draft id.
  window.__composerCache = null;
  window.__composerPrefetch = function () {
    if (window.__composerCache) return;
    var tok = new URLSearchParams(window.location.search).get("token");
    fetch("/compose/modal" + (tok ? "?token=" + encodeURIComponent(tok) : ""))
      .then(function (r) { return r.ok ? r.text() : Promise.reject(new Error("HTTP " + r.status)); })
      .then(function (html) { window.__composerCache = html; })
      .catch(function () {});
  };
  window.openComposer = function (draftId) {
    var ov = document.getElementById("composer-overlay");
    if (!ov) return;
    document.body.classList.add("composer-open");
    if (!draftId && window.__composerCache) {
      ov.innerHTML = '<div class="composer-window">' + window.__composerCache + "</div>";
      ov.hidden = false;
      var s0 = ov.querySelector("script");
      if (s0) {
        var n0 = document.createElement("script");
        n0.textContent = s0.textContent;
        ov.appendChild(n0);
      }
      return;
    }
    ov.innerHTML = '<div class="composer-loading">Loading…</div>';
    ov.hidden = false;
    var tok = new URLSearchParams(window.location.search).get("token");
    fetch("/compose/modal" + (draftId ? "?draft=" + encodeURIComponent(draftId) + "&" : "?") +
      (tok ? "token=" + encodeURIComponent(tok) : ""))
      .then(function (r) { return r.ok ? r.text() : Promise.reject(new Error("HTTP " + r.status)); })
      .then(function (html) {
        if (!draftId) window.__composerCache = html;
        ov.innerHTML = '<div class="composer-window">' + html + "</div>";
        var s = ov.querySelector("script");
        if (s) {
          var n = document.createElement("script");
          n.textContent = s.textContent;
          ov.appendChild(n);
        }
      })
      .catch(function (err) {
        ov.innerHTML = '<div class="composer-loading">Could not open the composer: ' +
          String(err.message || err) + '</div>';
        setTimeout(closeComposer, 2500);
      });
  };
  // Prefetch the composer shortly after the mailbox settles.
  if (document.querySelector("[data-open-composer]")) {
    if (window.requestIdleCallback) window.requestIdleCallback(window.__composerPrefetch, { timeout: 2000 });
    else setTimeout(window.__composerPrefetch, 900);
  }
  window.closeComposer = closeComposer;
  document.addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("[data-open-composer]") : null;
    if (b) { e.preventDefault(); window.openComposer(); }
    var d = e.target.closest ? e.target.closest("[data-open-draft]") : null;
    if (d) { e.preventDefault(); window.openComposer(d.getAttribute("data-open-draft")); }
    var c = e.target.closest ? e.target.closest("[data-close-composer]") : null;
    if (c) { e.preventDefault(); closeComposer(); }
  });
  // Bindings that need the DOM (this script runs in <head>) — collapse,
  // the theme persistence ping and the mobile drawer all wait for it.
  document.addEventListener("DOMContentLoaded", function () {
    // Sidebar collapse: shrink to an icon rail, remember the choice.
    var colBtn = document.querySelector("[data-sidebar-collapse]");
    if (colBtn) {
      try { if (localStorage.getItem("outbox-sidebar-collapsed") === "1") document.body.classList.add("sidebar-collapsed"); } catch {}
      colBtn.addEventListener("click", function () {
        var collapsed = document.body.classList.toggle("sidebar-collapsed");
        try { localStorage.setItem("outbox-sidebar-collapsed", collapsed ? "1" : "0"); } catch {}
      });
      // when collapsed, tapping the logo (or anything in the brand row
      // that is not the chevron) expands the rail back
      var brandRow = document.querySelector(".sidebar .brand");
      if (brandRow) brandRow.addEventListener("click", function (e) {
        if (!document.body.classList.contains("sidebar-collapsed")) return;
        if (e.target.closest("[data-sidebar-collapse]")) return;
        e.preventDefault();
        document.body.classList.remove("sidebar-collapsed");
        try { localStorage.setItem("outbox-sidebar-collapsed", "0"); } catch {}
      });
    }
    // The theme toggle also remembers the choice server-side on mailbox
    // pages, so the Appearance setting and the quick toggle stay in sync.
    var themeBtn = document.getElementById("theme-toggle");
    if (themeBtn && document.querySelector(".prefs-ping")) {
      themeBtn.addEventListener("click", function () {
        setTimeout(function () {
          var mode = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
          var tok = new URLSearchParams(window.location.search).get("token");
          fetch("/settings/appearance" + (tok ? "?token=" + encodeURIComponent(tok) : ""), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ theme: mode })
          }).catch(function () {});
        }, 50);
      });
    }
    // Drawer: the menu button slides the folder list in on small screens;
    // the backdrop and any nav link close it again.
    var menuBtn = document.getElementById("menu-btn");
    var backdrop = document.getElementById("drawer-backdrop");
    if (menuBtn && backdrop) {
      menuBtn.addEventListener("click", function () {
        document.body.classList.toggle("drawer-open");
      });
      backdrop.addEventListener("click", function () {
        document.body.classList.remove("drawer-open");
      });
      Array.prototype.forEach.call(document.querySelectorAll(".nav-link"), function (a) {
        a.addEventListener("click", function () {
          document.body.classList.remove("drawer-open");
        });
      });
    }
  });
  // Row stars sit inside thread links — intercept, flip, and persist
  // without navigating away.
  document.addEventListener("click", function (e) {
    var s = e.target.closest ? e.target.closest("[data-star]") : null;
    if (!s) return;
    e.preventDefault();
    e.stopPropagation();
    var tok = new URLSearchParams(window.location.search).get("token");
    fetch("/inbox/flag" + (tok ? "?token=" + encodeURIComponent(tok) : ""), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ thread: s.getAttribute("data-thread"), action: s.getAttribute("data-star") === "1" ? "star" : "unstar" })
    }).then(function () {
      s.classList.toggle("on");
      s.setAttribute("data-star", s.getAttribute("data-star") === "1" ? "0" : "1");
    }).catch(function () {});
  });
  // Inbox badge: every shell page carries the (hidden) unread counter;
  // a tiny fetch fills it once the page exists.
  document.addEventListener("DOMContentLoaded", function () {
    var badge = document.getElementById("nav-unread");
    if (!badge) return;
    var tok = new URLSearchParams(window.location.search).get("token");
    fetch("/inbox/unread" + (tok ? "?token=" + encodeURIComponent(tok) : ""))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (d && d.unread) {
          badge.textContent = d.unread > 99 ? "99+" : String(d.unread);
          badge.hidden = false;
        }
      })
      .catch(function () {});
  });
  // Double-submit guard: submit bubbles to the document, so this catches
  // the login form whenever it is sent. A timeout re-arms the button if
  // the request dies without navigating away.
  document.addEventListener("submit", function (e) {
    var f = e.target;
    if (!f || f.id !== "login-form") return;
    var b = f.querySelector('button[type="submit"]');
    if (!b) return;
    b.disabled = true;
    b.textContent = "Signing in\\u2026";
    setTimeout(function () {
      b.disabled = false;
      b.textContent = "Log in";
    }, 4000);
  });
})();
</script>`;

const SHARED_CSS = `
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  html { color-scheme: light; }
  html[data-theme="dark"] { color-scheme: dark; }

  :root {
    --bg: #f6f7f9;
    --bg-soft: #fbfbfc;
    --fg: #14181f;
    --muted: #646d7d;
    --border: #e5e8ee;
    --border-strong: #c8cdd8;
    --card: #ffffff;
    --accent: #4f46e5;
    --accent-hover: #4338ca;
    --accent-soft: #eef1fe;
    --accent-fg: #ffffff;
    --ghost-bg: #ffffff;
    --ghost-hover: #f1f3f7;
    --input-bg: #ffffff;
    --input-border: #ccd2dd;
    --focus: #4f46e5;
    --ring: rgba(79, 70, 229, 0.22);
    --hover: #f1f3f7;
    --ok: #0e9268;
    --ok-soft: #e6f5ef;
    --err: #d92c20;
    --err-soft: #fdeeed;
    --chart-bar: var(--accent);
    --code-bg: #f7f8fa;
    --code-border: #e8eaef;
    --shadow: 0 1px 2px rgba(16, 24, 40, 0.05), 0 1px 3px rgba(16, 24, 40, 0.06);
  }
  html[data-theme="dark"] {
    --bg: #0c0e12;
    --bg-soft: #101319;
    --fg: #e8eaf0;
    --muted: #98a1b3;
    --border: #242a35;
    --border-strong: #3a4252;
    --card: #12151b;
    --accent: #818cf8;
    --accent-hover: #9da7fb;
    --accent-soft: rgba(129, 140, 248, 0.14);
    --accent-fg: #0c0e12;
    --ghost-bg: transparent;
    --ghost-hover: #1a1f28;
    --input-bg: #0e1117;
    --input-border: #3a4252;
    --focus: #818cf8;
    --ring: rgba(129, 140, 248, 0.30);
    --hover: #1a1f28;
    --ok: #34d399;
    --ok-soft: rgba(52, 211, 153, 0.12);
    --err: #f0716a;
    --err-soft: rgba(240, 113, 106, 0.12);
    --chart-bar: var(--accent);
    --code-bg: #0e1117;
    --code-border: #242a35;
    --shadow: none;
  }

  body {
    margin: 0;
    background: var(--bg);
    color: var(--fg);
    font-family: "Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI",
    Roboto, "Helvetica Neue", Arial, sans-serif;
    font-feature-settings: "cv05", "cv11";
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  @media (prefers-reduced-motion: reduce) {
    * { transition: none !important; animation: none !important; }
  }

  .shell { display: flex; min-height: 100vh; }
  .main-col { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .topbar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 16px;
    background: var(--card);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 25;
  }
  .topbar-brand {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-weight: 700;
    font-size: 15px;
    letter-spacing: -0.01em;
  }
  .topbar-brand .brand-icon { width: 26px; height: 26px; border-radius: 8px; }
  /* The mailbox fills the window edge-to-edge, the way Proton does —
     no floating card, no wasted margins. */
  .mail-mode .main { padding: 0; max-width: none; }
  .mail-mode .content { max-width: none; padding: 0; }
  .mail-mode .inbox-tabs { padding: 0 18px; margin-bottom: 0; }
  .mail-mode .inbox-sub { padding: 10px 18px 0; margin: 0; }
  .mail-mode .inbox-list {
    margin: 0 14px 24px;
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 0;
    background: var(--card);
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .mail-mode .inbox-tabs { padding: 0 20px; }
  .mail-mode .thread-row:last-child { border-bottom: none; }
  .mail-mode .inbox-empty { background: var(--card); margin: 0 14px 24px; border-radius: 12px; border: 1px solid var(--border); }
  .mail-mode .thread-row { background: var(--card); border-bottom: 1px solid var(--border); }
  .mail-mode .thread-row:hover { background: var(--hover); }
  .mail-mode .open-head, .mail-mode .thread-msgs, .mail-mode .reply-card,
  .mail-mode .inbox-empty { max-width: 900px; margin-left: auto; margin-right: auto; }
  .mail-mode .open-head { padding: 16px 18px 0; }
  .mail-mode .thread-msgs { padding: 0 18px; }
  .mail-mode .reply-card { margin-bottom: 24px; }
  .mail-mode .inbox-empty { padding-top: 60px; }
  .topbar-space { flex: 1; }
  /* Proton reading-pane widgets */
  .thread-toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding: 7px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-soft);
  }
  .thread-toolbar .icon-btn { min-width: 28px; height: 28px; font-size: 12px; }
  .mini-menu .icon-btn { min-width: 0; height: 28px; padding: 0 8px; }
  .thread-toolbar-space { flex: 1; }
  .thread-arrow { display: inline-flex; gap: 6px; margin-left: 4px; }
  .icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 28px;
    height: 28px;
    padding: 0 5px;
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    border-radius: 8px;
    font: inherit;
    font-size: 12.5px;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .icon-btn:hover { background: var(--hover); color: var(--fg); }
  .icon-btn.on, span.icon-btn.on { color: #f5a623; background: transparent; }
  .mini-select {
    width: auto;
    flex: none;
    padding: 6px 8px;
    font-size: 12.5px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--card);
    color: var(--fg);
  }
  .mini-menu { position: relative; display: inline-block; }
  .mini-menu summary { list-style: none; cursor: pointer; font-size: 12.5px; }
  .mini-menu summary::-webkit-details-marker { display: none; }
  .mini-menu .menu-caret { font-size: 9px; margin-left: 4px; opacity: 0.7; }
  .mini-menu[open] .more-menu { animation: menuIn 0.14s ease; }
  .mini-menu[open] > summary.icon-btn { background: var(--hover); color: var(--fg); }
  @keyframes menuIn { from { opacity: 0; transform: translateY(-3px); } to { opacity: 1; transform: none; } }
  .more-note { display: block; padding: 8px 12px; font-size: 12px; }
  .more-menu .folder-dot { display: inline-block; margin-right: 8px; vertical-align: middle; }
  .msg-more { position: relative; display: inline-block; }
  .msg-more summary { list-style: none; cursor: pointer; font-size: 16px; letter-spacing: 1px; }
  .msg-more summary::-webkit-details-marker { display: none; }
  .more-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 30;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow);
    display: flex;
    flex-direction: column;
    min-width: 190px;
    padding: 4px;
  }
  .more-menu button {
    text-align: left;
    border: none;
    background: transparent;
    color: var(--fg);
    font: inherit;
    font-size: 13px;
    padding: 8px 12px;
    border-radius: 7px;
    cursor: pointer;
  }
  .more-menu button:hover { background: var(--hover); }
  .ml-banner {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    padding: 10px 18px;
    background: var(--accent-soft);
    color: var(--fg);
    font-size: 13px;
    border-bottom: 1px solid var(--border);
  }
  .ml-banner .btn { margin-left: auto; }
  .pager {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    padding: 10px 16px 18px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .swatch-row { display: flex; gap: 8px; align-items: center; }
  .swatch {
    width: 24px;
    height: 24px;
    border-radius: 50%;
    border: 2px solid transparent;
    cursor: pointer;
    transition: transform 0.12s ease, border-color 0.12s ease;
  }
  .swatch:hover { transform: scale(1.12); }
  .swatch.active { border-color: var(--fg); }
  @media (max-width: 640px) {
    .thread-row { padding: 9px 12px; }
    .thread-line2 .thread-snippet { display: none; }
    .msg-actions .mini-menu summary.icon-btn { padding: 0 6px; }
    .thread-toolbar { padding: 8px 12px; }
    .mail-mode .inbox-list, .mail-mode .inbox-empty { margin: 0 8px 16px; }
    .pager { flex-wrap: wrap; }
  }
  .msg-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px 0;
  }
  .msg { margin: 0 0 6px; }
  .msg .msg-body { padding: 10px 12px; font-size: 13.5px; }
  .msg .msg-frame { min-height: 240px; margin: 8px 12px 12px; }
  .msg-from-line strong { font-size: 13.5px; }
  .msg-from-line .row-star { width: 18px; height: 18px; vertical-align: middle; }
  .msg-to-line { font-size: 12px; margin-top: 1px; }
  .msg-actions { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; justify-content: flex-end; }
  .msg-details {
    margin: 10px 14px 0;
    padding: 10px 12px;
    background: var(--bg-soft);
    border: 1px solid var(--border);
    border-radius: 10px;
    font-size: 12.5px;
  }
  .msg-details > div { display: flex; gap: 12px; padding: 2px 0; }
  .msg-details > div > span:first-child { flex: none; width: 90px; color: var(--muted); font-weight: 600; }
  .msg-details > div > span:last-child { word-break: break-all; }
  .topbar .theme-toggle, .topbar .logout-btn { width: auto; }
  .menu-btn {
    display: none;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--ghost-bg);
    color: var(--fg);
    cursor: pointer;
    transition: background 0.14s ease, border-color 0.14s ease;
  }
  .menu-btn:hover { background: var(--hover); border-color: var(--border-strong); }
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(12, 14, 18, 0.45);
    z-index: 35;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.18s ease;
  }
  @media (min-width: 861px) {
    .drawer-backdrop { display: none; }
  }

  .sidebar {
    flex: none;
    width: 236px;
    background: var(--bg-soft);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding: 20px 14px 18px;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 2px 8px 18px;
    font-size: 15.5px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .brand-icon {
    flex: none;
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: var(--accent-soft);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .nav { display: flex; flex-direction: column; gap: 3px; }
  .nav-link {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 12px;
    border-radius: 10px;
    color: var(--fg);
    text-decoration: none;
    font-size: 13.5px;
    font-weight: 500;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .nav-link svg { flex: none; opacity: 0.72; }
  .nav-link:hover { background: var(--hover); }
  .nav-link.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
  .nav-link.active svg { opacity: 1; }
  .nav-badge { margin-left: auto; background: var(--accent); color: #fff; border-radius: 999px; padding: 1px 7px; font-size: 11px; font-weight: 700; line-height: 1.4; }
  .side-collapse {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 26px;
    height: 26px;
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    border-radius: 7px;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .side-collapse:hover { background: var(--hover); color: var(--fg); }
  /* Collapsed: an icon-only rail, Proton-style */
  .sidebar {
    transition: width 0.22s ease, padding 0.22s ease;
    overflow-x: hidden;
    overflow-y: auto;
    scrollbar-gutter: stable;
  }
  .sidebar .brand, .sidebar .nav-link, .sidebar .new-msg-btn { white-space: nowrap; }
  .sidebar .nav-link span, .sidebar .nav-section, .sidebar .side-foot,
  .sidebar .brand span:last-child {
    transition: opacity 0.16s ease;
  }
  body.sidebar-collapsed .sidebar { width: 64px; padding-left: 8px; padding-right: 8px; }
  body.sidebar-collapsed .sidebar .brand span:last-child,
  body.sidebar-collapsed .sidebar .new-msg-btn span,
  body.sidebar-collapsed .sidebar .nav-link span,
  body.sidebar-collapsed .sidebar .nav-section,
  body.sidebar-collapsed .sidebar .side-foot { display: none; }
  body.sidebar-collapsed .sidebar .new-msg-btn { padding: 11px 0; }
  body.sidebar-collapsed .sidebar .new-msg-btn svg { margin: 0 auto; }
  body.sidebar-collapsed .sidebar .nav-link { justify-content: center; padding: 10px 0; position: relative; }
  body.sidebar-collapsed .sidebar .nav-badge { position: absolute; top: 2px; right: 2px; margin: 0; padding: 0 5px; font-size: 9px; }
  body.sidebar-collapsed .sidebar .folder-dot { margin: 0 auto; }
  body.sidebar-collapsed .side-collapse { transform: scaleX(-1); }
  /* collapsed rail: the logo and the chevron both expand it back */
  body.sidebar-collapsed .sidebar .brand { justify-content: center; }
  body.sidebar-collapsed .sidebar .brand .brand-icon { cursor: pointer; }
  .new-msg-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 9px;
    width: 100%;
    padding: 11px 14px;
    margin: 0 0 16px;
    background: var(--accent);
    color: var(--accent-fg);
    border: 1px solid var(--accent);
    border-radius: 12px;
    font: inherit;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    box-shadow: 0 2px 10px var(--ring);
    transition: background 0.14s ease, border-color 0.14s ease, transform 0.1s ease;
  }
  .new-msg-btn:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
  .new-msg-btn:active { transform: translateY(0.5px); }
  .nav-section {
    padding: 14px 12px 6px;
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .folder-dot { flex: none; width: 10px; height: 10px; border-radius: 50%; }
  .topbar-link {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    border-radius: 9px;
    color: var(--fg);
    text-decoration: none;
    transition: background 0.14s ease;
  }
  .topbar-link:hover { background: var(--hover); }
  /* Proton Mail arrangement: the composer fills the whole window except
     the sidebar — a full-height pane, no backdrop, no centering. */
  .composer-overlay {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    left: var(--side-w, 236px);
    z-index: 60;
    background: var(--bg);
    display: flex;
    flex-direction: column;
  }
  body.sidebar-collapsed .composer-overlay { left: 64px; }
  .composer-loading { margin: auto; color: var(--muted); font-size: 14px; }
  .composer-window {
    width: 100%;
    height: 100%;
    overflow-y: auto;
    background: var(--card);
    display: flex;
    flex-direction: column;
    padding: 0;
    animation: composerIn 0.22s ease;
  }
  @keyframes composerIn { from { transform: translateY(18px); opacity: 0; } to { transform: none; opacity: 1; } }
  .composer-head {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-soft);
  }
  .composer-title { font-size: 14.5px; }
  .composer-head-space { flex: 1; }
  .composer-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    border-radius: 8px;
    transform: rotate(90deg);
  }
  .composer-close:hover { background: var(--hover); color: var(--fg); }
  .composer-fields { padding: 4px 20px 0; }
  .composer-row { display: flex; align-items: center; gap: 10px; border-bottom: 1px solid var(--border); }
  .composer-label { flex: none; width: 62px; margin: 0; font-size: 12.5px; color: var(--muted); }
  .composer-input {
    flex: 1;
    border: none;
    border-radius: 0;
    background: transparent;
    padding: 11px 2px;
    box-shadow: none;
    font: inherit;
    font-size: 13.5px;
  }
  .composer-input:focus { box-shadow: none; }
  .composer-row:focus-within { border-bottom-color: var(--accent); }
  .composer-ccbtn {
    flex: none;
    border: none;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    padding: 4px 6px;
    border-radius: 6px;
  }
  .composer-ccbtn:hover { color: var(--accent); background: var(--accent-soft); }
  .composer-bodywrap { flex: 1; display: flex; padding: 0 20px; min-height: 0; }
  .composer-textarea {
    flex: 1;
    border: none;
    resize: none;
    background: transparent;
    padding: 14px 2px;
    font: inherit;
    font-size: 14px;
    line-height: 1.65;
    min-height: 0;
  }
  .composer-textarea:focus { outline: none; }
  .composer-attach {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 20px;
    border-top: 1px solid var(--border);
  }
  .sr-only-input {
    position: absolute;
    width: 1px;
    height: 1px;
    opacity: 0;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }
  .composer-file-list { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; padding: 0; margin: 0; }
  .file-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border: 1px solid var(--border);
    border-radius: 999px;
    font-size: 12px;
    background: var(--bg-soft);
  }
  .file-remove { border: none; background: transparent; color: var(--muted); cursor: pointer; font-size: 14px; padding: 0 2px; }
  .file-remove:hover { color: var(--err); }
  .composer-foot {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 20px;
    border-top: 1px solid var(--border);
    background: var(--bg-soft);
  }
  .composer-space { flex: 1; }
  .composer-hint { font-size: 12px; color: var(--muted); margin: 0; }
  @media (max-width: 860px) {
    .composer-overlay { left: 0; }
    body.sidebar-collapsed .composer-overlay { left: 0; }
  }
  .composer-hint { font-size: 12px; color: var(--muted); margin: 2px 0 10px; }
  .composer-foot { display: flex; align-items: center; gap: 10px; padding: 4px 0 14px; }
  .composer-space { flex: 1; }
  .open-head { margin-bottom: 10px; }
  .open-head h1 { font-size: 19px; margin-bottom: 2px; }
  .open-head .sub { font-size: 12.5px; }
  .open-head-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  .row-star, .star-btn {
    flex: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border: none;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    border-radius: 8px;
    transition: color 0.14s ease, transform 0.1s ease;
  }
  .row-star:hover, .star-btn:hover { color: var(--accent); background: var(--accent-soft); }
  .row-star.on, .star-btn.on { color: #f5a623; }
  .thread-top .row-star { width: 22px; height: 22px; }
  @media (min-width: 720px) {
    .composer-overlay { align-items: center; padding: 20px; }
    .composer-window { border-radius: 14px; }
  }

  .side-bottom { margin-top: auto; padding-top: 14px; display: flex; flex-direction: column; gap: 10px; }
  .theme-toggle {
    display: flex;
    align-items: center;
    width: 100%;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--ghost-bg);
    color: var(--fg);
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.14s ease, border-color 0.14s ease;
  }
  .theme-toggle:hover { background: var(--ghost-hover); border-color: var(--border-strong); }
  .theme-toggle .when-light,
  .theme-toggle .when-dark { display: none; align-items: center; gap: 9px; }
  html:not([data-theme="dark"]) .theme-toggle .when-light { display: flex; }
  html[data-theme="dark"] .theme-toggle .when-dark { display: flex; }
  .logout-btn {
    display: flex;
    align-items: center;
    gap: 9px;
    width: 100%;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--ghost-bg);
    color: var(--fg);
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    transition: background 0.14s ease, border-color 0.14s ease;
  }
  .logout-btn:hover { background: var(--ghost-hover); border-color: var(--border-strong); }
  .side-foot { padding: 0 10px; font-size: 12px; color: var(--muted); line-height: 1.5; }
  .foot-domain {
    color: var(--fg);
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .foot-domain + .foot-domain { margin-top: 1px; }

  .main { flex: 1; min-width: 0; padding: 34px 24px 60px; }
  .content { max-width: 720px; margin: 0 auto; }
  .content.narrow { max-width: 620px; }
  .content.wide { max-width: 1020px; }
  .page-head { margin: 0 0 22px; }
  .page-head h1 { font-size: 21px; margin: 0 0 4px; letter-spacing: -0.02em; }
  .page-head .sub { color: var(--muted); font-size: 13.5px; margin: 0; }

  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 22px;
    box-shadow: var(--shadow);
  }
  .card h2 { font-size: 13px; margin: 0 0 14px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .grid-2 { margin-top: 16px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }

  .btn {
    padding: 10px 16px;
    font: inherit;
    font-size: 13.5px;
    font-weight: 600;
    color: var(--accent-fg);
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 10px;
    cursor: pointer;
    transition: background 0.14s ease, border-color 0.14s ease, box-shadow 0.14s ease;
  }
  .btn:hover:not(:disabled) { background: var(--accent-hover); border-color: var(--accent-hover); }
  .btn:active:not(:disabled) { transform: translateY(0.5px); }
  .btn:disabled { opacity: 0.55; cursor: default; }
  .btn.block { width: 100%; }
  .btn.small { padding: 7px 13px; font-size: 12.5px; border-radius: 9px; }
  .btn.ghost {
    color: var(--fg);
    background: var(--ghost-bg);
    border-color: var(--border-strong);
  }
  .btn.ghost:hover:not(:disabled) { background: var(--ghost-hover); border-color: var(--border-strong); }
  a.btn { display: inline-block; text-decoration: none; }

  label { display: block; font-size: 12.5px; font-weight: 600; margin: 14px 0 6px; }
  input, textarea, select {
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    font-size: 14px;
    color: var(--fg);
    background: var(--input-bg);
    border: 1px solid var(--input-border);
    border-radius: 10px;
    transition: border-color 0.14s ease, box-shadow 0.14s ease;
  }
  select { cursor: pointer; }
  input:focus, textarea:focus, select:focus {
    outline: none;
    border-color: var(--focus);
    box-shadow: 0 0 0 3px var(--ring);
  }
  input[type="checkbox"] { width: 16px; height: 16px; padding: 0; margin: 0; accent-color: var(--accent); }
  textarea { min-height: 150px; resize: vertical; }

  .status { margin-top: 16px; font-size: 14px; min-height: 20px; }
  .status.success { color: var(--ok); }
  .status.error { color: var(--err); }
  .muted { color: var(--muted); font-size: 13px; }
  .warn {
    border: 1px solid var(--err);
    background: var(--err-soft);
    color: var(--err);
    padding: 10px 14px;
    border-radius: 10px;
    font-size: 13px;
    margin: 0 0 16px;
  }

  a:focus-visible, button:focus-visible, summary:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  @media (min-width: 861px) {
    .main { padding: 40px 40px 72px; }
  }
  @media (max-width: 640px) {
    .grid-2 { grid-template-columns: 1fr; }
  }
  /* Proton-style mobile: a drawer holds the folders; the top bar carries
     the menu button, the brand and the quick actions. */
  @media (max-width: 860px) {
    .menu-btn { display: inline-flex; }
    .topbar { padding: 8px 12px; }
    .sidebar {
      position: fixed;
      inset: 0 auto 0 0;
      width: 252px;
      height: 100vh;
      transform: translateX(-105%);
      transition: transform 0.2s ease;
      z-index: 40;
      border-right: 1px solid var(--border);
      box-shadow: 0 10px 30px rgba(12, 14, 18, 0.18);
      overflow-y: auto;
      padding-top: 14px;
    }
    body.drawer-open .sidebar { transform: none; }
    body.drawer-open .drawer-backdrop { opacity: 1; pointer-events: auto; }
    .side-bottom { margin-top: auto; padding-top: 14px; }
    .nav { flex: none; }
    .main { padding: 18px 14px 48px; }
    .card { padding: 16px; }
    .inbox-tabs { overflow-x: auto; scrollbar-width: none; }
    .inbox-tabs::-webkit-scrollbar { display: none; }
    .composer-overlay { left: 0; }
    body.sidebar-collapsed .composer-overlay { left: 0; }
  }
  @media (max-width: 480px) {
    .theme-toggle .btn-label, .logout-btn .btn-label { display: none; }
  }
`;

const INBOX_CSS = `
  .inbox-list { padding: 0; }
  .thread-row { display: block; padding: 7px 14px; border-bottom: 1px solid var(--border); text-decoration: none; color: inherit; transition: background 0.12s ease; }
  .thread-row .thread-top { margin-bottom: 1px; }
  .thread-line2 { display: block; font-size: 12.5px; line-height: 1.45; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .thread-line2 .thread-snippet { font-size: 12px; }
  .thread-row:last-child { border-bottom: 0; }
  .thread-row:hover { background: var(--hover); }
  .thread-unread .thread-subject { font-weight: 700; }
  .thread-top { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
  .thread-when { margin-left: auto; font-size: 12px; }
  .thread-subject { margin: 4px 0 2px; }
  .unread-pill { background: var(--accent-soft); color: var(--accent); font-size: 11px; font-weight: 700; border-radius: 999px; padding: 1px 8px; vertical-align: middle; }
  .thread-snippet { font-size: 13px; margin-top: 2px; }
  .thread-meta { font-size: 12px; margin-top: 4px; }
  .thread-msgs { display: flex; flex-direction: column; gap: 14px; margin: 12px 0 16px; }
  .msg { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .msg-reply { border-left: 3px solid var(--accent); }
  .msg-in { border-left: 3px solid var(--border-strong); }
  .msg-head { font-size: 13px; margin-bottom: 10px; display: flex; gap: 8px; flex-wrap: wrap; align-items: baseline; }
  .msg-when { margin-left: auto; font-size: 12px; }
  .msg-body { white-space: pre-wrap; font-size: 14px; line-height: 1.55; word-break: break-word; }
  .msg-frame { width: 100%; min-height: 320px; border: 1px solid var(--border); border-radius: 8px; background: #fff; }
  .reply-card textarea { min-height: 120px; resize: vertical; margin-bottom: 10px; }
  .reply-foot { display: flex; gap: 10px; align-items: center; margin-top: 4px; }
  .inbox-unread-note { margin: -6px 0 10px; }
  .inbox-empty { padding: 34px 24px; text-align: center; }
  .inbox-empty .muted { max-width: 460px; margin: 0 auto; line-height: 1.6; }
  .inbox-tabs { display: flex; align-items: center; gap: 2px; border-bottom: 2px solid var(--border); margin-bottom: 14px; }
  .inbox-tab { display: inline-flex; align-items: center; gap: 7px; padding: 11px 18px; margin-bottom: -2px; border-bottom: 2px solid transparent; color: var(--muted); font-size: 13.5px; font-weight: 600; text-decoration: none; white-space: nowrap; }
  .inbox-tab:hover { color: var(--fg); }
  .inbox-tab.active { color: var(--accent); border-bottom-color: var(--accent); }
  .tab-count { background: var(--accent-soft); color: var(--accent); border-radius: 999px; padding: 0 8px; font-size: 11px; font-weight: 700; line-height: 1.7; }
  .inbox-tab.active .tab-count { background: var(--accent); color: var(--accent-fg); }
  .inbox-tabs-space { flex: 1; }
  .inbox-export { margin-bottom: 8px; white-space: nowrap; }
  .inbox-sub { margin-top: 10px; }
  .msg-foot { margin-top: 10px; display: flex; justify-content: flex-end; }
`;

// The Inbox page (0.15.0): the thread list, or one conversation with its
// reply form when ?thread= is given. Replies POST to /inbox/reply and
// reuse the normal sending path (Resend) with the threading headers set,
// so mail clients and this inbox agree on what belongs together.
async function renderMailboxPage(env, token, showLogout, view, threadId, pageParam) {
  await ensureSchema(env);
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  // Function-level scope on purpose: msgCard (defined below, outside the
  // thread branch) closes over these — block-scoped consts in the thread
  // branch would be invisible to it.
  let foldersList = [];
  let labelsList = [];
  if (env.DB) {
    try {
      const lres = await env.DB.prepare("SELECT * FROM labels ORDER BY kind DESC, name ASC").all();
      foldersList = (lres.results || []).filter(function (r) { return r.kind === "folder"; });
      labelsList = (lres.results || []).filter(function (r) { return r.kind === "label"; });
    } catch {}
  }
  const extraCss = INBOX_CSS;
  let content = "";

  const isoUtc = (t) => String(t || "").slice(0, 19).replace(" ", "T") + "Z";
  const fmtTime = (t) =>
    '<span data-utc="' + isoUtc(t) + '">' + escapeHtml(String(t || "").slice(0, 16)) + " UTC</span>";
  // One message in a conversation: a From/To header block, the Proton
  // per-message action row (star, mark unread, delete, move, label, ⋯
  // menu) and a collapsible details panel.
  const msgCard = function (m) {
    const isDraft = m.direction === "draft";
    const label = escapeHtml(m.from_name || m.from_address);
    const meta =
      '<div class="msg-meta">' +
      '<div class="msg-from-line"><strong>' + escapeHtml(m.from_name || "") + '</strong> ' +
      '<span class="muted">&lt;' + escapeHtml(m.from_address) + '&gt;</span>' +
      (m.starred ? '<span class="row-star on">' + ICON_STAR + "</span>" : "") +
      "</div>" +
      '<div class="msg-to-line muted">to &lt;' + escapeHtml(m.to_address) + '&gt;</div>' +
      "</div>";
    const moveSel =
      '<details class="mini-menu"><summary class="icon-btn" title="Move message">Move' +
      '<span class="menu-caret">&#9662;</span></summary><div class="more-menu">' +
      '<button type="button" data-msg-move="' + m.id + '" data-value="inbox">Move to inbox</button>' +
      '<button type="button" data-msg-move="' + m.id + '" data-value="archive">Archive</button>' +
      '<button type="button" data-msg-move="' + m.id + '" data-value="spam">Move to spam</button>' +
      '<button type="button" data-msg-move="' + m.id + '" data-value="trash">Move to trash</button>' +
      foldersList.map(function (f) {
        return '<button type="button" data-msg-move="' + m.id + '" data-value="' + f.id + '">' +
          '<span class="folder-dot" style="background:' + escapeHtml(f.color) + '"></span>' +
          escapeHtml(f.name) + "</button>";
      }).join("") +
      "</div></details>";
    const labelSel =
      '<details class="mini-menu"><summary class="icon-btn" title="Label message">Label as' +
      '<span class="menu-caret">&#9662;</span></summary><div class="more-menu">' +
      labelsList.map(function (l) {
        const has = ("," + String(m.labels || "") + ",").indexOf("," + l.id + ",") !== -1;
        return '<button type="button" data-msg-label="' + m.id + '" data-value="' + l.id + '"' +
          (has ? " data-has=\"1\"" : "") + '><span class="folder-dot" style="background:' +
          escapeHtml(l.color) + '"></span>' + (has ? "Remove " : "Apply ") + escapeHtml(l.name) + "</button>";
      }).join("") +
      (labelsList.length ? "" : '<span class="muted more-note">Create labels in Settings.</span>') +
      "</div></details>";
    const actions = isDraft
      ? '<button type="button" class="btn ghost small" data-open-draft="' + m.id + '">Continue draft</button>' +
        '<button type="button" class="btn ghost small" data-draft-delete="' + m.id + '">Delete draft</button>'
      :
      '<span class="icon-btn" data-msg-star="' + m.id + '" data-on="' + (m.starred ? 1 : 0) +
        '" title="Star">' + ICON_STAR + "</span>" +
      '<button type="button" class="icon-btn" data-msgflag="unread" data-mid="' + m.id +
        '" title="Mark as unread">' + ICON_INBOX + "</button>" +
      '<button type="button" class="icon-btn" data-msgflag="delete" data-mid="' + m.id +
        '" title="Delete">' + ICON_TRASH + "</button>" +
      moveSel +
      labelSel +
      '<details class="msg-more"><summary class="icon-btn" title="More">⋯</summary>' +
      '<div class="more-menu">' +
      '<button type="button" data-msgflag="star" data-mid="' + m.id + '">Star</button>' +
      '<button type="button" data-msgflag="archive" data-mid="' + m.id + '">Archive</button>' +
      '<button type="button" data-msgflag="spam" data-mid="' + m.id + '">Move to spam</button>' +
      '<button type="button" data-export="' + m.id + '">Export</button>' +
      '<button type="button" data-print="' + m.id + '">Print</button>' +
      '<button type="button" data-details="' + m.id + '">View message details</button>' +
      '<button type="button" data-headers="' + m.id + '">View headers</button>' +
      (m.html_body ? '<button type="button" data-viewhtml="' + m.id + '">View HTML</button>' : "") +
      "</div></details>";

    const bodyHtml = m.html_body
      ? '<iframe class="msg-frame" sandbox="" srcdoc="' + escapeHtml(m.html_body) + '"></iframe>'
      : '<div class="msg-body">' + escapeHtml(m.body || "") + "</div>";
    const details =
      '<div class="msg-details" data-details-panel="' + m.id + '" hidden>' +
      "<div><span>From</span><span>" + escapeHtml((m.from_name || "") + " <" + m.from_address + ">") + "</span></div>" +
      "<div><span>To</span><span>" + escapeHtml(m.to_address) + "</span></div>" +
      "<div><span>Subject</span><span>" + escapeHtml(m.subject || "(no subject)") + "</span></div>" +
      "<div><span>Date</span><span>" + escapeHtml(m.created_at) + " UTC</span></div>" +
      (m.message_id ? "<div><span>Message-ID</span><span>" + escapeHtml(m.message_id) + "</span></div>" : "") +
      (m.in_reply_to ? "<div><span>In-Reply-To</span><span>" + escapeHtml(m.in_reply_to) + "</span></div>" : "") +
      (m.references_hdr ? "<div><span>References</span><span>" + escapeHtml(m.references_hdr) + "</span></div>" : "") +
      "<div><span>Headers</span><span class='muted'>Stored headers only — Message-ID, threading and date. The raw source is not archived.</span></div>" +
      "</div>";

    return '<div class="msg ' + (m.direction === "reply" ? "msg-reply" : "msg-in") + '" data-msg-row="' + m.id + '">' +
      '<div class="msg-top">' + meta + '<div class="msg-actions">' + actions + "</div></div>" +
      details + bodyHtml + "</div>";
  };

  if (threadId && !isNaN(threadId)) {
    const inbound = await env.DB.prepare(
      "SELECT * FROM inbox WHERE id = ?"
    ).bind(threadId).first();

    if (!inbound) {
      content =
        '<div class="page-head"><h1>Mailbox</h1></div>' +
        '<div class="card"><div class="warn">That message no longer exists.</div>' +
        '<p class="muted"><a href="/inbox' + tokenParam + '">Back to the inbox</a></p></div>';
    } else {
      const rootId = inbound.thread_root || inbound.id;
      await env.DB.prepare(
        "UPDATE inbox SET read = 1 WHERE COALESCE(thread_root, id) = ? AND direction = 'in'"
      ).bind(rootId).run();
      const msgs = await env.DB.prepare(
        "SELECT * FROM inbox WHERE COALESCE(thread_root, id) = ? ORDER BY id ASC"
      ).bind(rootId).all();
      const rn = await env.DB.prepare(
        "SELECT value FROM settings WHERE key = 'reply_name'"
      ).first();

      // Proton's prev/next conversation arrows: the thread order of the
      // inbox, newest first, and where this one sits in it.
      const order = await env.DB.prepare(
        "SELECT COALESCE(thread_root, id) AS root, MAX(created_at) AS last_at FROM inbox " +
        "WHERE direction = 'in' GROUP BY COALESCE(thread_root, id) ORDER BY last_at DESC LIMIT 200"
      ).all();
      const roots = (order.results || []).map(function (r) { return Number(r.root); });
      const idx = roots.indexOf(Number(rootId));
      const prevId = idx > 0 ? roots[idx - 1] : null;
      const nextId = idx >= 0 && idx < roots.length - 1 ? roots[idx + 1] : null;

      const sender = escapeHtml(
        (inbound.from_name ? inbound.from_name + " " : "") + "<" + inbound.from_address + ">"
      );
      const mailbox = escapeHtml(inbound.to_address);
      const msgHtml = (msgs.results || []).map(msgCard).join("");
      const isDraft = inbound.direction === "draft";
      const trashed = inbound.folder === "trash";
      const starred = inbound.starred ? 1 : 0;

      // Mailing-list banner (Proton shows one with an Unsubscribe button)
      let mlBanner = "";
      if (inbound.list_unsub || inbound.list_id) {
        const listName = inbound.list_id
          ? escapeHtml(String(inbound.list_id).replace(/[<>]/g, "").split(".").slice(0, 2).join("."))
          : "";
        mlBanner =
          '<div class="ml-banner">' +
          '<span>' + (listName
            ? "This message is from the mailing list <strong>" + listName + "</strong>."
            : "This message is from a mailing list.") + "</span>" +
          (inbound.list_unsub
            ? '<button type="button" class="btn small ml-unsubscribe" data-unsub="' +
              escapeHtml(inbound.list_unsub) + '">Unsubscribe</button>'
            : "") +
          "</div>";
      }

      const menuBtn = (label) =>
        '<summary class="icon-btn">' + label + ICON_MENU + "</summary>";
      const moveSel =
        '<details class="mini-menu"><summary class="icon-btn" title="Move to folder">Move' +
        '<span class="menu-caret">&#9662;</span></summary><div class="more-menu">' +
        '<button type="button" data-thread-move="' + inbound.id + '" data-value="inbox">Move to inbox</button>' +
        '<button type="button" data-thread-move="' + inbound.id + '" data-value="archive">Archive</button>' +
        '<button type="button" data-thread-move="' + inbound.id + '" data-value="spam">Move to spam</button>' +
        '<button type="button" data-thread-move="' + inbound.id + '" data-value="trash">Move to trash</button>' +
        foldersList.map(function (f) {
          return '<button type="button" data-thread-move="' + inbound.id + '" data-value="' + f.id + '">' +
            '<span class="folder-dot" style="background:' + escapeHtml(f.color) + '"></span>' +
            escapeHtml(f.name) + "</button>";
        }).join("") +
        "</div></details>";
      const labelSel =
        '<details class="mini-menu"><summary class="icon-btn" title="Label as">Label as' +
        '<span class="menu-caret">&#9662;</span></summary><div class="more-menu">' +
        labelsList.map(function (l) {
          const has = ("," + String(inbound.labels || "") + ",").indexOf("," + l.id + ",") !== -1;
          return '<button type="button" data-thread-label="' + inbound.id + '" data-value="' + l.id + '"' +
            (has ? " data-has=\"1\"" : "") + '><span class="folder-dot" style="background:' +
            escapeHtml(l.color) + '"></span>' + (has ? "Remove " : "Apply ") + escapeHtml(l.name) + "</button>";
        }).join("") +
        (labelsList.length ? "" : '<span class="muted more-note">Create labels in Settings.</span>') +
        "</div></details>";

      const toolbar = isDraft
        ? '<button type="button" class="btn small" data-open-draft="' + inbound.id + '">Continue draft</button>' +
          '<button type="button" class="btn ghost small" data-draft-delete="' + inbound.id + '">Delete draft</button>'
        : trashed
        ? '<button type="button" class="btn small" data-flag="inbox">Restore to inbox</button>' +
          '<button type="button" class="btn ghost small" data-flag="purge">Delete forever</button>'
        :
        '<button type="button" class="icon-btn" data-flag="unread" title="Mark as unread">' + ICON_INBOX + "</button>" +
        '<button type="button" class="icon-btn" data-flag="trash" title="Delete">' + ICON_TRASH + "</button>" +
        '<button type="button" class="icon-btn" data-flag="archive" title="Archive">' + ICON_ARCHIVE + "</button>" +
        '<button type="button" class="icon-btn" data-flag="spam" title="Move to spam">' + ICON_SPAM + "</button>" +
        moveSel +
        labelSel +
        '<button type="button" class="icon-btn" data-flag="snooze" title="Snooze">' + ICON_SETTINGS + "</button>" +
        '<span class="thread-arrow">' +
        (prevId ? '<a class="btn ghost small" href="/inbox?thread=' + prevId + tokenParam + '" title="Previous conversation">&uarr;</a>' : '<span class="icon-btn" style="opacity:0.4">' + ICON_SETTINGS.replace('stroke-width="2"', 'stroke-width="2" opacity="0.4"') + "</span>") +
        (nextId ? '<a class="btn ghost small" href="/inbox?thread=' + nextId + tokenParam + '" title="Next conversation">&darr;</a>' : "") +
        "</span>";

      const serialized = (msgs.results || []).map(function (m) {
        return {
          id: m.id,
          from_name: m.from_name || "",
          from_address: m.from_address || "",
          to_address: m.to_address || "",
          subject: m.subject || "",
          body: m.body || "",
          html_body: m.html_body || "",
          created_at: m.created_at || "",
          message_id: m.message_id || "",
          in_reply_to: m.in_reply_to || "",
          references_hdr: m.references_hdr || "",
        };
      });

      content =
        mlBanner +
        '<div class="thread-toolbar">' +
        '<a class="btn ghost small" href="/inbox' + tokenParam + '">&larr; Inbox</a>' +
        '<span class="thread-toolbar-space"></span>' +
        toolbar +
        "</div>" +
        '<div class="open-head">' +
        "<h1>" + escapeHtml(inbound.subject || "(no subject)") + "</h1>" +
        '<p class="sub">' + (isDraft
          ? "Draft"
          : "Thread with " + sender + " · to " + mailbox) + "</p></div>" +
        '<div class="thread-msgs">' + msgHtml + "</div>" +
        (!isDraft && !trashed
          ? '<div class="card reply-card">' +
        "<h2>Reply</h2>" +
        '<p class="muted">From <strong>' + mailbox + "</strong> — replying to <span id=\"reply-target\">the latest message</span>. The signature is added automatically.</p>" +
        '<form id="reply-form">' +
        '<input id="reply-name" type="text" placeholder="Your name" value="' +
        escapeHtml((rn && rn.value) || "") + '">' +
        '<textarea id="reply-body" rows="6" placeholder="Your reply…" required></textarea>' +
        '<div class="reply-foot">' +
        '<button type="submit" class="btn">Send reply</button>' +
        "</div>" +
        '<div class="status" id="reply-status"></div>' +
        "</form></div>"
          : "") +
        '<script>window.__THREAD = ' + JSON.stringify({
          thread: inbound.id,
          root: rootId,
          token: token,
          messages: serialized,
        }).replace(/</g, "\\u003c") + ';</scr' + 'ipt>' +
        "<script>(function () {" +
        'var T = window.__THREAD || { messages: [] };' +
        'function tokenQ() { var t = new URLSearchParams(window.location.search).get("token"); return t ? "?token=" + encodeURIComponent(t) : ""; }' +
        'function post(url, payload) { return fetch(url + tokenQ(), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) }).then(function (r) { return r.json(); }); }' +
        'function setStatus(el, msg, kind) { if (!el) return; el.textContent = msg; el.className = "status " + (kind || ""); }' +
        // thread-level flags (toolbar)
        'document.querySelectorAll(".thread-toolbar [data-flag]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "b.disabled = true;" +
        "post('/inbox/flag', { thread: T.thread, action: b.getAttribute('data-flag') }).then(function (d) {" +
        "if (d && d.success) { window.location.href = '/inbox' + tokenQ(); }" +
        "else { b.disabled = false; }" +
        "}); }); });" +
        // thread move / label selects
        'document.querySelectorAll("[data-thread-move]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "b.disabled = true;" +
        "post('/inbox/flag', { thread: T.thread, action: isNaN(parseInt(b.getAttribute('data-value'), 10)) ? b.getAttribute('data-value') : 'folder', folder: b.getAttribute('data-value') }).then(function (d) {" +
        "if (d && d.success) { location.reload(); } else { b.disabled = false; }" +
        "}); }); });" +
        'document.querySelectorAll("[data-thread-label]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "post('/inbox/flag', { thread: T.thread, action: b.getAttribute('data-has') ? 'unlabel' : 'label', label: b.getAttribute('data-value') }).then(function (d) {" +
        "if (d && d.success) { location.reload(); }" +
        "}); }); });" +
        // per-message flags (reading pane widgets)
        'document.querySelectorAll("[data-msgflag]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "e_stop(b);" +
        "post('/inbox/msgflag', { id: b.getAttribute('data-mid'), action: b.getAttribute('data-msgflag') }).then(function (d) {" +
        "if (d && d.success) { location.reload(); } else { b.disabled = false; }" +
        "}); });" +
        "function e_stop(b) { b.disabled = true; }" +
        "});" +
        'document.querySelectorAll("[data-msg-star]").forEach(function (s) {' +
        "s.addEventListener('click', function () {" +
        "post('/inbox/msgflag', { id: s.getAttribute('data-msg-star'), action: s.getAttribute('data-on') === '1' ? 'unstar' : 'star' }).then(function () { s.classList.toggle('on'); s.setAttribute('data-on', s.getAttribute('data-on') === '1' ? '0' : '1'); });" +
        "}); });" +
        'document.querySelectorAll("[data-msg-move]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "b.disabled = true;" +
        "post('/inbox/msgflag', { id: b.getAttribute('data-msg-move'), action: isNaN(parseInt(b.getAttribute('data-value'), 10)) ? b.getAttribute('data-value') : 'folder', folder: b.getAttribute('data-value') }).then(function (d) {" +
        "if (d && d.success) { location.reload(); } else { b.disabled = false; }" +
        "}); }); });" +
        'document.querySelectorAll("[data-msg-label]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "post('/inbox/msgflag', { id: b.getAttribute('data-msg-label'), action: b.getAttribute('data-has') ? 'unlabel' : 'label', label: b.getAttribute('data-value') }).then(function (d) {" +
        "if (d && d.success) { location.reload(); }" +
        "}); }); });" +
        // 3-dot menu: export / print / details / headers / view html
        'function findMsg(id) { return T.messages.filter(function (m) { return String(m.id) === String(id); })[0]; }' +
        'document.querySelectorAll("[data-export]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var m = findMsg(b.getAttribute("data-export")); if (!m) return;' +
        'var text = "From: " + (m.from_name ? m.from_name + " <" + m.from_address + ">" : m.from_address) + "\\r\\n" +' +
        '"To: " + m.to_address + "\\r\\n" + "Subject: " + m.subject + "\\r\\n" + "Date: " + m.created_at + " UTC\\r\\n" +' +
        '(m.message_id ? "Message-ID: " + m.message_id + "\\r\\n" : "") + "\\r\\n" + m.body;' +
        'var blob = new Blob([text], { type: "text/plain" });' +
        'var a = document.createElement("a"); a.href = URL.createObjectURL(blob);' +
        'a.download = "message-" + m.id + ".txt"; a.click();' +
        "}); });" +
        'document.querySelectorAll("[data-print]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var m = findMsg(b.getAttribute("data-print")); if (!m) return;' +
        'var w = window.open("", "_blank", "width=720,height=800");' +
        'if (!w) return;' +
        'w.document.write("<pre style=\\"font-family:inherit;white-space:pre-wrap\\"><b>" + (m.subject || "(no subject)") + "</b>\\n\\n" +' +
        '"From: " + (m.from_name ? m.from_name + " <" + m.from_address + ">" : m.from_address) + "\\n" + "To: " + m.to_address + "\\n\\n" + (m.body || "") + "</pre>");' +
        'w.document.close(); w.focus(); w.print();' +
        "}); });" +
        'document.querySelectorAll("[data-details]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var p = document.querySelector("[data-details-panel=\\"' + '" + b.getAttribute("data-details") + "\\"]");' +
        'if (p) p.hidden = !p.hidden;' +
        "}); });" +
        'document.querySelectorAll("[data-headers]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var p = document.querySelector("[data-details-panel=\\"' + '" + b.getAttribute("data-headers") + "\\"]");' +
        'if (p) { p.hidden = false; }' +
        "}); });" +
        'document.querySelectorAll("[data-viewhtml]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var m = findMsg(b.getAttribute("data-viewhtml")); if (!m) return;' +
        'var row = document.querySelector("[data-msg-row=\\"' + '" + m.id + "\\"]");' +
        'if (!row) return;' +
        'var frame = row.querySelector(".msg-frame");' +
        'var text = row.querySelector(".msg-body");' +
        "if (frame) { frame.outerHTML = '<div class=\"msg-body\">' + (m.body || \"\").replace(/[<>&]/g, function (c) { return { \"<\": \"&lt;\", \">\": \"&gt;\", \"&\": \"&amp;\" }[c]; }) + \"</div>\"; }" +
        "else if (text) { text.outerHTML = '<iframe class=\"msg-frame\" sandbox=\"\" srcdoc=\"' + m.html_body.replace(/\"/g, \"&quot;\") + '\"></iframe>'; }" +
        "}); });" +
        // mailing-list unsubscribe
        'document.querySelectorAll("[data-unsub]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        'var v = b.getAttribute("data-unsub") || "";' +
        'var mail = /<mailto:([^>]+)>/.exec(v) || /(^mailto:[^,>\\s]+)/.exec(v);' +
        'var http = /<https?:\\/\\/[^>]+>/.exec(v) || /(^https?:\\/\\/[^,>\\s]+)/.exec(v);' +
        "if (mail) { window.location.href = mail[1].indexOf(\"mailto:\") === 0 ? mail[1] : \"mailto:\" + mail[1]; }" +
        "else if (http) { window.open(http[0], \"_blank\"); }" +
        "}); });" +
        // reply form (unchanged behavior)
        'var form = document.getElementById("reply-form");' +
        'var status = document.getElementById("reply-status");' +
        'if (form) form.addEventListener("submit", function (e) {' +
        "e.preventDefault();" +
        'var name = document.getElementById("reply-name").value;' +
        'var body = document.getElementById("reply-body").value;' +
        'if (!body.trim()) { setStatus(status, \'Write a reply first.\', \'error\'); return; }' +
        'var btn = form.querySelector("button[type=submit]"); btn.disabled = true;' +
        "post('/inbox/reply', { thread: T.thread, name: name, body: body, reply_to: (window.replyTarget && window.replyTarget.mid) || '' }).then(function (d) {" +
        "if (d && d.success) { setStatus(status, 'Reply sent — it is in the thread below. Reloading…', 'ok'); setTimeout(function () { location.reload(); }, 900); }" +
        'else { setStatus(status, (d && d.error) || \'Could not send the reply.\', \'error\'); btn.disabled = false; }' +
        '}).catch(function (err) { setStatus(status, \'Network error: \' + err, \'error\'); btn.disabled = false; });' +
        "});" +
        'document.querySelectorAll(".msg-reply-btn").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "window.replyTarget = { mid: b.getAttribute('data-mid'), who: b.getAttribute('data-who') };" +
        'var t = document.getElementById("reply-target");' +
        "if (t) t.textContent = window.replyTarget.who + ' — that exact message';" +
        'var ta = document.getElementById("reply-body");' +
        "if (ta) { ta.focus(); ta.scrollIntoView({ behavior: 'smooth', block: 'center' }); }" +
        "});" +
        "});" +
        'document.querySelectorAll("[data-draft-delete]").forEach(function (b) {' +
        "b.addEventListener('click', function () {" +
        "if (!window.confirm('Delete this draft?')) return;" +
        "post('/inbox/draft/delete', { id: b.getAttribute('data-draft-delete') }).then(function () { window.location.href = '/inbox?box=drafts' + tokenQ(); });" +
        "}); });" +
        "})();</scr" + "ipt>";
    }
  } else {
    // ----- list views -----
    const boxNames = {
      inbox: "Inbox", starred: "Starred", drafts: "Drafts",
      archive: "Archive", spam: "Spam", trash: "Trash", snoozed: "Snoozed",
    };
    const where = view === "inbox"
      ? "i.direction = 'in' AND i.folder = 'inbox'"
      : view === "starred"
        ? "i.starred = 1 AND i.folder <> 'trash' AND i.direction <> 'draft'"
        : view === "drafts"
          ? "i.direction = 'draft'"
          : view === "archive" || view === "spam" || view === "trash" || view === "snoozed"
            ? "i.direction = 'in' AND i.folder = '" + view + "'"
            : view === "snoozed"
              ? "i.direction = 'in' AND i.folder = 'snoozed'"
            : view.indexOf("folder:") === 0
              ? "i.direction = 'in' AND i.folder = '" + parseInt(view.slice(7), 10) + "'"
              : view.indexOf("label:") === 0
                ? "i.direction = 'in' AND i.labels LIKE '%," + parseInt(view.slice(6), 10) + ",%'"
                : "i.direction = 'in' AND i.folder = 'inbox'";
    const unread = await env.DB.prepare(
      "SELECT COUNT(*)::int AS c FROM inbox WHERE direction = 'in' AND folder = 'inbox' AND read = 0"
    ).first();
    const prefs = await getUiPrefs(env);
    const pageSize = prefs.pageSize;
    const pageQ = parseInt(pageParam, 10);
    const pageNo = !isNaN(pageQ) && pageQ > 0 ? pageQ : 1;
    const total = await env.DB.prepare(
      "SELECT COUNT(DISTINCT COALESCE(i.thread_root, i.id))::int AS c FROM inbox i WHERE " + where
    ).first();
    const totalThreads = (total && Number(total.c)) || 0;
    const pageCount = Math.max(1, Math.ceil(totalThreads / pageSize));
    const safePage = Math.min(pageNo, pageCount);
    const offset = (safePage - 1) * pageSize;
    // Page over THREADS (Proton-style), not raw rows: pick the page of
    // thread roots by recency, then load their representative rows.
    const rootsRes = await env.DB.prepare(
      "SELECT COALESCE(thread_root, id) AS root, MAX(created_at) AS last_at FROM inbox i WHERE " + where + " " +
      "GROUP BY COALESCE(thread_root, i.id) ORDER BY last_at DESC LIMIT " + pageSize + " OFFSET " + offset
    ).all();
    const roots = (rootsRes.results || []).map(function (r) { return Number(r.root); });
    let threads = { results: [] };
    if (roots.length) {
      const inList = roots.join(",");
      const detail = await env.DB.prepare(
        "SELECT i.id, i.direction, i.from_address, i.from_name, i.to_address, i.subject, i.body, i.read, i.starred, i.folder, i.created_at, " +
        "(SELECT COUNT(*)::int FROM inbox r WHERE r.thread_root = COALESCE(i.thread_root, i.id) AND r.direction = 'reply') AS reply_count, " +
        "(SELECT MAX(created_at) FROM inbox m WHERE m.thread_root = COALESCE(i.thread_root, i.id)) AS last_at " +
        "FROM inbox i WHERE i.id IN (" + inList + ")"
      ).all();
      const byId = {};
      (detail.results || []).forEach(function (r) { byId[Number(r.id)] = r; });
      threads = { results: roots.map(function (rid) { return byId[rid]; }).filter(Boolean) };
    }
    const rows = (threads.results || []).map(function (t) {
      const snippet = String(t.body || "").replace(/\s+/g, " ").slice(0, 110);
      const unreadDot = t.read || t.direction === "draft" ? "" : '<span class="unread-pill">unread</span>';
      const sender = t.direction === "draft"
        ? escapeHtml(t.to_address || "(no recipient yet)")
        : escapeHtml(t.from_name || t.from_address);
      const opener = t.direction === "draft"
        ? '<a class="thread-row" href="#" data-open-draft="' + t.id + '">'
        : '<a class="thread-row' + (t.read ? "" : " thread-unread") + '" href="/inbox?thread=' + t.id + tokenParam + '">';
      return opener +
        '<div class="thread-top"><span class="row-star' + (t.starred ? " on" : "") + '" data-thread="' + t.id + '" data-star="' + (t.starred ? 0 : 1) + '">' + ICON_STAR + "</span>" +
        "<strong>" + sender + "</strong>" +
        '<span class="thread-when">' + fmtTime(t.last_at || t.created_at) + "</span></div>" +
        '<div class="thread-line2"><span class="thread-subject">' + escapeHtml(t.subject || "(no subject)") + "</span>" + unreadDot +
        (t.direction !== "draft" ? '<span class="muted thread-meta">· to ' + escapeHtml(t.to_address) + "</span>" : "") +
        (t.reply_count ? '<span class="muted thread-meta">· ' + t.reply_count + (t.reply_count === 1 ? " reply" : " replies") + "</span>" : "") +
        (snippet ? '<span class="muted thread-snippet">— ' + escapeHtml(snippet) + "…</span>" : "") +
        "</div>" +
        "</a>";
    }).join("");

    const tabs = ["inbox", "starred", "drafts", "archive", "spam", "trash", "snoozed"].map(function (b) {
      const active = view === b;
      return '<a class="inbox-tab' + (active ? " active" : "") + '" href="/inbox?box=' + b +
        (token ? "&token=" + encodeURIComponent(token) : "") + '">' + (boxNames[b] || b) + "</a>";
    }).join("");

    content =
      '<div class="inbox-tabs">' + tabs + "</div>" +
      '<div class="card inbox-list">' +
      (rows || (view === "trash"
        ? '<div class="inbox-empty"><p class="muted">The trash is empty.</p></div>'
        : view === "drafts"
          ? '<div class="inbox-empty"><p class="muted">No drafts. Use New message and pick Save draft.</p></div>'
          : view === "starred"
            ? '<div class="inbox-empty"><p class="muted">Nothing starred yet — tap the star on any conversation.</p></div>'
            : '<div class="inbox-empty">' +
              '<p class="muted">' + (view === "inbox"
                ? "Nothing here yet. Turn on Email Routing for your domain " +
                  "(Cloudflare dashboard → Email → Email Routing → enable, then point the " +
                  "catch-all rule at this Worker) and mail to any address at your domains " +
                  "lands right here."
                : "Nothing in " + (boxNames[view] || view) + ".") + "</p></div>")) +
      "</div>" +
      (pageCount > 1
        ? '<div class="pager">' +
          (safePage > 1
            ? '<a class="btn ghost small" href="/inbox?box=' + view + "&page=" + (safePage - 1) + (token ? "&token=" + encodeURIComponent(token) : "") + '">&larr;</a>'
            : '<span class="icon-btn" style="opacity:0.4">&larr;</span>') +
          '<span class="pager-info">Page ' + safePage + " of " + pageCount + " · " + totalThreads + " conversations</span>" +
          (safePage < pageCount
            ? '<a class="btn ghost small" href="/inbox?box=' + view + "&page=" + (safePage + 1) + (token ? "&token=" + encodeURIComponent(token) : "") + '">&rarr;</a>'
            : '<span class="icon-btn" style="opacity:0.4">&rarr;</span>') +
          "</div>"
        : "");
  }

  const sideNav = await buildMailboxNav(env, token, threadId && !isNaN(threadId)
    ? "inbox" : view);
  const prefs = await getUiPrefs(env);
  const timeScript = (prefs.timezone || prefs.timeFormat === "12h")
    ? "<scr" + "ipt>(function () {" +
      'var TZ = ' + JSON.stringify(prefs.timezone || "UTC") + ";" +
      "var H12 = " + (prefs.timeFormat === "12h" ? "true" : "false") + ";" +
      'document.querySelectorAll("[data-utc]").forEach(function (el) {' +
      'var d = new Date(el.getAttribute("data-utc"));' +
      "if (isNaN(d.getTime())) return;" +
      "try {" +
      'el.textContent = new Intl.DateTimeFormat("en-GB", { timeZone: TZ, year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", hour12: H12 }).format(d);' +
      "el.removeAttribute(\"data-utc\");" +
      "} catch (e) {}" +
      "});" +
      "})();</scr" + "ipt>"
    : "";
  return new Response(
    renderShell({
      title: "Mailbox — Outbox",
      active: view,
      mailboxMode: true,
      sideNav: sideNav,
      uiTheme: prefs.theme,
      uiAccent: prefs.accent,
      token: token,
      domains: [],
      showLogout: showLogout,
      content: content,
      extraCss: extraCss,
      script: timeScript,
    }),
    { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
  );
}


// The composer fragment loaded into the New message overlay. Carries its
// own tiny script: it posts the same /send endpoint the full composer
// uses (multipart), can save the message as a draft, and refreshes the
// mailbox when done.
// The composer fragment loaded by the New message button. In 0.16.1 it
// renders as a full-height pane right of the sidebar — the exact Proton
// Mail arrangement — with From, To, CC and BCC rows, a subject, the body,
// a hidden file input (so the browser's localized file-picker text never
// shows) and a footer with Save draft and Send.
function renderComposerModal(token, domains, draft) {
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");
  const domainsJson = JSON.stringify(domains || []).replace(/</g, "\\u003c");
  const draftJson = JSON.stringify(draft ? {
    id: draft.id,
    to: draft.to_address || "",
    subject: draft.subject || "",
    body: draft.body || "",
  } : null).replace(/</g, "\\u003c");
  return `
<div class="composer-head">
  <button type="button" class="composer-close" data-close-composer aria-label="Close the composer">${ICON_LOGOUT}</button>
  <strong class="composer-title">${draft ? "Edit draft" : "New message"}</strong>
  <span class="composer-head-space"></span>
  <button type="button" class="btn ghost small" data-close-composer>Minimize</button>
</div>
<div class="composer-fields">
  <div class="composer-row">
    <label class="composer-label" for="composer-from">From</label>
    <select id="composer-from" class="composer-input" aria-label="Sending address"></select>
  </div>
  <div class="composer-row">
    <label class="composer-label" for="composer-to">To</label>
    <input id="composer-to" name="to" type="text" class="composer-input" placeholder="name@example.com (comma-separate for multiple)" autocomplete="off" required>
    <button type="button" class="composer-ccbtn" data-show-field="cc">Cc</button>
    <button type="button" class="composer-ccbtn" data-show-field="bcc">Bcc</button>
  </div>
  <div class="composer-row composer-extra" id="composer-cc-row" hidden>
    <label class="composer-label" for="composer-cc">Cc</label>
    <input id="composer-cc" name="cc" type="text" class="composer-input" placeholder="name@example.com (comma-separate for multiple)" autocomplete="off">
  </div>
  <div class="composer-row composer-extra" id="composer-bcc-row" hidden>
    <label class="composer-label" for="composer-bcc">Bcc</label>
    <input id="composer-bcc" name="bcc" type="text" class="composer-input" placeholder="name@example.com (comma-separate for multiple)" autocomplete="off">
  </div>
  <div class="composer-row">
    <label class="composer-label" for="composer-subject">Subject</label>
    <input id="composer-subject" name="subject" type="text" class="composer-input" placeholder="Subject" autocomplete="off" required>
  </div>
</div>
<div class="composer-bodywrap">
  <textarea id="composer-text" name="text" class="composer-textarea" placeholder="Write your message…"></textarea>
</div>
<div class="composer-attach">
  <input id="composer-file" type="file" class="sr-only-input" multiple aria-label="Attach files">
  <button type="button" class="btn ghost small" id="composer-attach-btn">${ICON_ARCHIVE}<span>Attach files</span></button>
  <ul id="composer-file-list" class="composer-file-list" hidden></ul>
  <span class="composer-hint">Any file type, up to 10 files, 10 MB each, 25 MB total. Blocked types travel as a zip.</span>
</div>
<div class="composer-foot">
  <button type="button" class="btn ghost small" id="composer-save-draft">Save draft</button>
  <span class="composer-space"></span>
  <span class="status" id="composer-status"></span>
  <button type="submit" class="btn" id="composer-send">Send</button>
</div>
<form id="composer-form" hidden></form>
<script>
(function () {
  var TOKEN = ${tokenJson};
  var DOMAINS = ${domainsJson};
  var DRAFT = ${draftJson};
  var form = document.getElementById("composer-form");
  var toEl = document.getElementById("composer-to");
  var ccEl = document.getElementById("composer-cc");
  var bccEl = document.getElementById("composer-bcc");
  var subjEl = document.getElementById("composer-subject");
  var textEl = document.getElementById("composer-text");
  var status = document.getElementById("composer-status");
  function setStatus(msg, kind) { status.textContent = msg; status.className = "status " + (kind || ""); }
  function withToken(url) { return url + (TOKEN ? "?token=" + encodeURIComponent(TOKEN) : ""); }

  var fromSel = document.getElementById("composer-from");
  DOMAINS.forEach(function (d) {
    var o = document.createElement("option");
    o.value = d; o.textContent = "noreply@" + d;
    fromSel.appendChild(o);
  });
  if (DRAFT && DRAFT.to) {
    var m = /@([^.]+)/.exec(DRAFT.to);
    // prefill nothing here — the From stays the first verified domain
  }

  document.querySelectorAll("[data-show-field]").forEach(function (b) {
    b.addEventListener("click", function () {
      var row = document.getElementById("composer-" + b.getAttribute("data-show-field") + "-row");
      if (row) { row.hidden = false; b.style.display = "none"; var inp = row.querySelector("input"); if (inp) inp.focus(); }
    });
  });

  var fileInput = document.getElementById("composer-file");
  var attachBtn = document.getElementById("composer-attach-btn");
  var fileList = document.getElementById("composer-file-list");
  var files = [];
  attachBtn.addEventListener("click", function () { fileInput.click(); });
  fileInput.addEventListener("change", function () {
    Array.prototype.forEach.call(fileInput.files, function (f) { files.push(f); });
    fileInput.value = "";
    renderFiles();
  });
  function renderFiles() {
    fileList.hidden = files.length === 0;
    fileList.innerHTML = files.map(function (f, i) {
      var kb = f.size > 1048576 ? (f.size / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(f.size / 1024)) + " KB";
      return '<li class="file-chip">' + String(f.name).replace(/[<>&]/g, "") +
        ' <span class="muted">' + kb + '</span> <button type="button" class="file-remove" data-i="' + i + '" aria-label="Remove">×</button></li>';
    }).join("");
    fileList.querySelectorAll(".file-remove").forEach(function (b) {
      b.addEventListener("click", function () { files.splice(Number(b.getAttribute("data-i")), 1); renderFiles(); });
    });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (!DOMAINS.length) { setStatus("Add a sending domain first (Settings → Domain names).", "error"); return; }
    var total = 0, bad = null;
    for (var i = 0; i < files.length; i++) {
      total += files[i].size;
      if (files[i].size > 10485760) bad = files[i].name;
    }
    if (bad) { setStatus('"' + bad + '" is over the 10 MB per-file cap.', "error"); return; }
    if (files.length > 10) { setStatus("Up to 10 files per message.", "error"); return; }
    if (total > 26214400) { setStatus("Attachments are capped at 25 MB per message.", "error"); return; }
    var fd = new FormData();
    fd.append("to", toEl.value);
    if (ccEl.value.trim()) fd.append("cc", ccEl.value);
    if (bccEl.value.trim()) fd.append("bcc", bccEl.value);
    fd.append("subject", subjEl.value);
    fd.append("text", textEl.value);
    fd.append("from_local", "noreply");
    fd.append("from_domain", fromSel.value || DOMAINS[0]);
    files.forEach(function (f) { fd.append("attachments", f, f.name); });
    var btn = document.getElementById("composer-send");
    btn.disabled = true;
    setStatus("Sending…", "");
    fetch(withToken("/send"), { method: "POST", body: fd })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d && d.success) {
          setStatus("Sent — delivered via Resend.", "ok");
          deleteDraft().then(function () { setTimeout(function () { window.closeComposer(); window.location.reload(); }, 700); });
        } else {
          setStatus((d && d.error) || "Could not send the message.", "error");
          btn.disabled = false;
        }
      }).catch(function (err) {
        setStatus("Network error: " + err, "error");
        btn.disabled = false;
      });
  });

  function deleteDraft() {
    if (!DRAFT) return Promise.resolve();
    return fetch(withToken("/inbox/draft/delete"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: DRAFT.id })
    }).catch(function () {});
  }

  document.getElementById("composer-save-draft").addEventListener("click", function () {
    var btn = this;
    btn.disabled = true;
    setStatus("Saving…", "");
    fetch(withToken("/inbox/draft"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: DRAFT ? DRAFT.id : null, to: toEl.value, subject: subjEl.value, body: textEl.value })
    }).then(function (r) { return r.json(); }).then(function (d) {
      if (d && d.success) {
        DRAFT = { id: d.id, to: toEl.value, subject: subjEl.value, body: textEl.value };
        setStatus("Draft saved — find it in the Drafts folder.", "ok");
      } else {
        setStatus((d && d.error) || "Could not save the draft.", "error");
      }
      btn.disabled = false;
    }).catch(function (err) {
      setStatus("Network error: " + err, "error");
      btn.disabled = false;
    });
  });

  if (DRAFT) {
    toEl.value = DRAFT.to;
    subjEl.value = DRAFT.subject;
    textEl.value = DRAFT.body;
  }
  toEl.focus();
})();
</scr` + `ipt>`;
}



// The Proton-style folder navigation shared by every mailbox-era page:
// built-ins first, then the user's custom folders and labels. Counts are
// best-effort — a database hiccup renders the links without numbers.
async function buildMailboxNav(env, token, active) {
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  const navLink = function (href, key, label, icon, badge, color) {
    const isActive = active === key;
    const dot = color
      ? '<span class="folder-dot" style="background:' + escapeHtml(color) + '"></span>'
      : "";
    return (
      '<a class="nav-link' + (isActive ? " active" : "") + '" href="' + href + '"' +
      (isActive ? ' aria-current="page"' : "") + ">" +
      (color ? dot : icon) + "<span>" + label + "</span>" +
      (badge ? '<span class="nav-badge">' + badge + "</span>" : "") +
      "</a>"
    );
  };
  const section = (label) => '<div class="nav-section">' + label + "</div>";

  let unread = 0;
  let drafts = 0;
  let customRows = [];
  let dbOk = false;
  if (env.DB) {
    try {
      await ensureSchema(env);
      const res = await env.DB.batch([
        env.DB.prepare("SELECT COUNT(*)::int AS c FROM inbox WHERE direction = 'in' AND folder = 'inbox' AND read = 0"),
        env.DB.prepare("SELECT COUNT(*)::int AS c FROM inbox WHERE direction = 'draft'"),
        env.DB.prepare("SELECT * FROM labels ORDER BY kind DESC, name ASC"),
      ]);
      dbOk = true;
      unread = Number((res[0].results[0] && res[0].results[0].c) || 0);
      drafts = Number((res[1].results[0] && res[1].results[0].c) || 0);
      customRows = res[2].results || [];
    } catch {
      customRows = [];
    }
  }

  let nav =
    navLink("/inbox" + tokenParam, "inbox", "Inbox", ICON_INBOX, unread || "") +
    navLink("/inbox?box=starred" + tokenParam.replace("?", "&"), "starred", "Starred", ICON_STAR) +
    navLink("/inbox?box=drafts" + tokenParam.replace("?", "&"), "drafts", "Drafts", ICON_DRAFTS, drafts || "") +
    navLink("/sent" + tokenParam, "sent", "Sent", ICON_SENT) +
    navLink("/inbox?box=archive" + tokenParam.replace("?", "&"), "archive", "Archive", ICON_ARCHIVE) +
    navLink("/inbox?box=spam" + tokenParam.replace("?", "&"), "spam", "Spam", ICON_SPAM) +
    navLink("/inbox?box=trash" + tokenParam.replace("?", "&"), "trash", "Trash", ICON_TRASH);

  if (dbOk) {
    const folders = customRows.filter(function (r) { return r.kind === "folder"; });
    const labels = customRows.filter(function (r) { return r.kind === "label"; });
    if (folders.length) {
      nav += section("Folders");
      nav += folders.map(function (f) {
        return navLink("/inbox?folder=" + f.id + tokenParam.replace("?", "&"), "folder:" + f.id,
          f.name, null, "", f.color);
      }).join("");
    }
    if (labels.length) {
      nav += section("Labels");
      nav += labels.map(function (l) {
        return navLink("/inbox?label=" + l.id + tokenParam.replace("?", "&"), "label:" + l.id,
          l.name, null, "", l.color);
      }).join("");
    }
  }
  nav += section("More");
  nav += navLink("/automation" + tokenParam, "automation", "Automation", ICON_AUTOMATION);
  nav += navLink("/usage" + tokenParam, "usage", "Usage", ICON_USAGE);
  return nav;
}

// The shared composer overlay: every page can call openComposer() — the
// fragment is fetched (and cached) from /compose/modal, dropped into a
// fixed overlay, and removed on close. Drafts pass ?draft=<id>.
function composerOverlayHtml() {
  return '<div class="composer-overlay" id="composer-overlay" hidden></div>';
}

// Appearance preferences (Settings → Appearance): the theme mode and the
// accent palette, stored in settings and applied server-side on render.
const ACCENT_PALETTES = {
  purple: ["#6d4aff", "#5b3be0", "#efeaff", "rgba(109, 74, 255, 0.24)"],
  indigo: ["#4f46e5", "#4338ca", "#eef1fe", "rgba(79, 70, 229, 0.22)"],
  teal: ["#0d9488", "#0f766e", "#e6f5f3", "rgba(13, 148, 136, 0.22)"],
  rose: ["#e11d48", "#be123c", "#ffe9ee", "rgba(225, 29, 72, 0.22)"],
};

async function getUiPrefs(env) {
  let theme = "system";
  let accent = "purple";
  let timeFormat = "24h";
  let timezone = "";
  let pageSize = 25;
  if (env.DB) {
    try {
      const r = await env.DB.prepare(
        "SELECT key, value FROM settings WHERE key IN ('ui_theme', 'ui_accent', 'time_format', 'display_timezone', 'page_size')"
      ).all();
      (r.results || []).forEach(function (row) {
        if (row.key === "ui_theme" && ["system", "light", "dark"].includes(row.value)) theme = row.value;
        if (row.key === "ui_accent" && ACCENT_PALETTES[row.value]) accent = row.value;
        if (row.key === "time_format" && ["24h", "12h"].includes(row.value)) timeFormat = row.value;
        if (row.key === "display_timezone") timezone = String(row.value || "").slice(0, 60);
        if (row.key === "page_size") {
          const ps = parseInt(row.value, 10);
          if (!isNaN(ps) && ps >= 1 && ps <= 200) pageSize = ps;
        }
      });
    } catch {}
  }
  return { theme: theme, accent: accent, timeFormat: timeFormat, timezone: timezone, pageSize: pageSize };
}

function accentOverrideCss(name) {
  const c = ACCENT_PALETTES[name];
  if (!c) return "";
  return (
    ":root { --accent: " + c[0] + "; --accent-hover: " + c[1] + "; --accent-soft: " + c[2] +
    "; --focus: " + c[0] + "; --ring: " + c[3] + "; --chart-bar: var(--accent); } " +
    'html[data-theme="dark"] { --accent: ' + c[0] + "; --accent-hover: " + c[1] +
    "; --accent-soft: " + c[2] + "; --focus: " + c[0] + "; }"
  );
}

function htmlThemeAttr(theme) {
  return theme === "dark" ? ' data-theme="dark"' : theme === "light" ? ' data-theme="light"' : "";
}

const SETTINGS_CSS = `
  .settings-grid { display: flex; gap: 20px; align-items: flex-start; }
  .settings-nav { flex: none; width: 190px; display: flex; flex-direction: column; gap: 4px; }
  .set-nav-link { padding: 9px 13px; border-radius: 9px; color: var(--fg); text-decoration: none; font-size: 13.5px; font-weight: 500; }
  .set-nav-link:hover { background: var(--hover); }
  .set-nav-link.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
  .set-pane { flex: 1; min-width: 0; }
  .set-pane h2 { margin: 0 0 6px; font-size: 18px; letter-spacing: -0.01em; }
  .set-label { display: block; font-size: 12.5px; font-weight: 600; margin: 18px 0 6px; }
  .seg { display: flex; gap: 6px; flex-wrap: wrap; }
  .seg-btn {
    padding: 8px 16px;
    border: 1px solid var(--border-strong);
    border-radius: 9px;
    background: var(--ghost-bg);
    color: var(--fg);
    font: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    transition: background 0.14s ease, border-color 0.14s ease;
  }
  .seg-btn:hover { background: var(--hover); }
  .seg-btn.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); font-weight: 600; }
  .seg-btn .dot { width: 11px; height: 11px; border-radius: 50%; }
  .set-list { margin: 10px 0; }
  .set-row { display: flex; align-items: center; gap: 10px; padding: 9px 0; border-bottom: 1px solid var(--border); }
  .set-row:last-child { border-bottom: 0; }
  .set-row .btn { margin-left: auto; }
  .set-date { margin-left: auto; font-size: 12px; }
  .set-row .set-date + .btn { margin-left: 10px; }
  .set-form { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; align-items: center; }
  .set-form input[type=text] { flex: 1 1 180px; width: auto; }
  .set-form select { width: auto; flex: none; }
  .settings-flash { margin-bottom: 14px; }
  @media (max-width: 720px) {
    .settings-grid { flex-direction: column; }
    .settings-nav { width: 100%; flex-direction: row; flex-wrap: wrap; }
  }
`;

async function renderSettingsPage(env, token, showLogout, section, flash) {
  await ensureSchema(env);
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  const prefs = await getUiPrefs(env);
  const known = ["appearance", "time", "domains", "labels"].includes(section) ? section : "appearance";
  let content = "";
  let pane = "";
  let extraCss = SETTINGS_CSS;

  if (known === "appearance") {
    pane =
      '<h2>Appearance</h2>' +
      '<label class="set-label">Theme</label>' +
      '<div class="seg" role="radiogroup" aria-label="Theme">' +
      ["system", "light", "dark"].map(function (t) {
        return '<button type="button" class="seg-btn' + (prefs.theme === t ? " active" : "") +
          '" data-appearance="theme" data-value="' + t + '">' +
          t.charAt(0).toUpperCase() + t.slice(1) + "</button>";
      }).join("") + "</div>" +
      '<label class="set-label">Accent</label>' +
      '<div class="seg" role="radiogroup" aria-label="Accent color">' +
      ["purple", "indigo", "teal", "rose"].map(function (a) {
        return '<button type="button" class="seg-btn swatch' + (prefs.accent === a ? " active" : "") +
          '" data-appearance="accent" data-value="' + a + '"><span class="dot" style="background:' +
          ACCENT_PALETTES[a][0] + '"></span>' + a.charAt(0).toUpperCase() + a.slice(1) + "</button>";
      }).join("") + "</div>" +
      '<label class="set-label">Messages per page</label>' +
      '<select id="pagesize-select">' +
      [10, 25, 50, 100].map(function (n) {
        return '<option value="' + n + '"' + (prefs.pageSize === n ? " selected" : "") + ">" + n + "</option>";
      }).join("") + "</select>" +
      '<p class="muted">Changes apply immediately and are saved to your account.</p>' +
      '<div class="status" id="appearance-status"></div>';
  } else if (known === "time") {
    pane =
      "<h2>Language &amp; time</h2>" +
      '<p class="muted">The interface language is English right now; more translations may follow.</p>' +
      '<label class="set-label">Time format</label>' +
      '<div class="seg" role="radiogroup" aria-label="Time format">' +
      ["24h", "12h"].map(function (t) {
        return '<button type="button" class="seg-btn' + (prefs.timeFormat === t ? " active" : "") +
          '" data-prefs="time_format" data-value="' + t + '">' + (t === "24h" ? "24-hour" : "12-hour") + "</button>";
      }).join("") + "</div>" +
      '<label class="set-label">Display timezone</label>' +
      '<select id="tz-select">' +
      ["", "UTC", "Asia/Shanghai", "Asia/Hong_Kong", "Asia/Tokyo", "Asia/Singapore", "Asia/Kolkata", "Asia/Dubai",
       "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Moscow", "America/New_York", "America/Chicago",
       "America/Los_Angeles", "America/Sao_Paulo", "Australia/Sydney", "Pacific/Auckland"].map(function (tz) {
        return '<option value="' + tz + '"' + (prefs.timezone === tz ? " selected" : "") + ">" +
          (tz === "" ? "UTC (no conversion)" : tz) + "</option>";
      }).join("") + "</select>" +
      '<p class="muted">Mailbox and history timestamps convert in your browser; the archive itself stays in UTC.</p>' +
      '<div class="status" id="time-status"></div>';
  } else if (known === "domains") {
    let rows = [];
    try {
      const r = await env.DB.prepare(
        "SELECT d.domain, d.created_at, s.value AS is_default FROM domains d " +
        "LEFT JOIN settings s ON s.key = 'default_domain' AND s.value = d.domain " +
        "ORDER BY CASE WHEN s.value IS NOT NULL THEN 0 ELSE 1 END, d.id ASC"
      ).all();
      rows = r.results || [];
    } catch {}
    const list = rows.map(function (d) {
      return '<div class="set-row"><strong>' + escapeHtml(d.domain) + "</strong>" +
        (d.is_default ? '<span class="unread-pill">default</span>' : "") +
        '<span class="muted set-date">added ' + escapeHtml(String(d.created_at || "").slice(0, 10)) + "</span></div>";
    }).join("");
    pane =
      "<h2>Domain names</h2>" +
      '<p class="muted">Sending (and, with Email Routing, receiving) happens at these domains. ' +
      "Each one must be verified in Resend before mail delivers.</p>" +
      '<div class="set-list">' + (list || '<p class="muted">No domains yet — add your first one below.</p>') + "</div>" +
      '<form id="domain-add-form" class="set-form">' +
      '<input id="new-domain" type="text" placeholder="your-domain.com" required>' +
      '<button type="submit" class="btn">Add domain</button>' +
      "</form>" +
      '<div class="status" id="domain-status"></div>';
  } else {
    let rows = [];
    try {
      const r = await env.DB.prepare("SELECT * FROM labels ORDER BY kind DESC, name ASC").all();
      rows = r.results || [];
    } catch {}
    const item = function (l) {
      return '<div class="set-row"><span class="folder-dot" style="background:' + escapeHtml(l.color) + '"></span>' +
        "<strong>" + escapeHtml(l.name) + "</strong>" +
        '<span class="muted">' + (l.kind === "folder" ? "folder" : "label") + "</span>" +
        '<button type="button" class="btn ghost small" data-label-remove="' + l.id + '" data-name="' +
        escapeHtml(l.name) + '">Delete</button></div>';
    };
    pane =
      "<h2>Folders &amp; labels</h2>" +
      '<p class="muted">Folders sort mail out of the inbox; labels tag it without moving anything. ' +
      "They appear in the sidebar once created.</p>" +
      '<div class="set-list">' + (rows.map(item).join("") || '<p class="muted">No custom folders or labels yet.</p>') + "</div>" +
      '<form id="label-add-form" class="set-form">' +
      '<input id="label-name" type="text" placeholder="Name" required>' +
      '<select id="label-kind"><option value="folder">Folder</option><option value="label">Label</option></select>' +
      '<div class="swatch-row" role="radiogroup" aria-label="Color">' +
      ["#6d4aff", "#e11d48", "#0d9488", "#f59e0b", "#3b82f6", "#8b5cf6"].map(function (c, i) {
        return '<button type="button" class="swatch' + (i === 0 ? " active" : "") +
          '" data-color="' + c + '" style="background:' + c + '" aria-label="Color ' + c + '"></button>';
      }).join("") + "</div>" +
      '<button type="submit" class="btn">Create</button>' +
      "</form>" +
      '<div class="status" id="label-status"></div>';
  }

  const sideNav = await buildMailboxNav(env, token, "settings");
  const sectionLink = (key, label) =>
    '<a class="set-nav-link' + (known === key ? " active" : "") + '" href="/settings?s=' + key + tokenParam.replace("?", "&") + '">' + escapeHtml(label) + "</a>";
  const flashHtml = flash
    ? '<div class="status ok settings-flash">' + escapeHtml(flash) + "</div>"
    : "";

  content =
    flashHtml +
    '<div class="settings-grid">' +
    '<aside class="settings-nav">' +
    sectionLink("appearance", "Appearance") +
    sectionLink("time", "Language & time") +
    sectionLink("domains", "Domain names") +
    sectionLink("labels", "Folders & labels") +
    '<a class="set-nav-link" href="/usage' + tokenParam + '">Dashboard ↗</a>' +
    "</aside>" +
    '<div class="card set-pane">' + pane + "</div>" +
    "</div>" +
    "<script>(function () {" +
    'var token = ' + JSON.stringify(token) + ";" +
    'function post(url, payload) { return fetch(url + (token ? "?token=" + encodeURIComponent(token) : ""), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) }).then(function (r) { return r.json(); }); }' +
    'function status(el, msg, kind) { el.textContent = msg; el.className = "status " + (kind || ""); }' +
    'var ps = document.getElementById("pagesize-select");' +
    'if (ps) ps.addEventListener("change", function () {' +
    "post('/settings/prefs', { page_size: ps.value }).then(function (d) {" +
    'var s = document.getElementById("appearance-status"); status(s, "Saved — the mailbox reloads with " + ps.value + " per page.", "ok");' +
    "}); });" +
    'document.querySelectorAll("[data-appearance]").forEach(function (b) {' +
    "b.addEventListener('click', function () {" +
    'var payload = {}; payload[b.getAttribute("data-appearance")] = b.getAttribute("data-value");' +
    "post('/settings/appearance', payload).then(function (d) {" +
    "if (d && d.success) { if (payload.theme && payload.theme !== 'system') { document.documentElement.setAttribute('data-theme', payload.theme); }" +
    'var s = document.getElementById("appearance-status"); status(s, "Saved — applied to every page.", "ok"); }' +
    "}); }); });" +
    'document.querySelectorAll("[data-prefs]").forEach(function (b) {' +
    "b.addEventListener('click', function () {" +
    'var payload = {}; payload[b.getAttribute("data-prefs")] = b.getAttribute("data-value");' +
    "post('/settings/prefs', payload).then(function (d) {" +
    'var s = document.getElementById("time-status"); status(s, "Saved.", "ok");' +
    "}); }); });" +
    'var tz = document.getElementById("tz-select");' +
    'if (tz) tz.addEventListener("change", function () {' +
    "post('/settings/prefs', { display_timezone: tz.value }).then(function (d) {" +
    'var s = document.getElementById("time-status"); status(s, "Saved — timestamps convert on reload.", "ok");' +
    "}); });" +
    'var df = document.getElementById("domain-add-form");' +
    'if (df) df.addEventListener("submit", function (e) {' +
    "e.preventDefault();" +
    'var v = document.getElementById("new-domain").value;' +
    'var s = document.getElementById("domain-status");' +
    "post('/domains/add', { domain: v }).then(function (d) {" +
    "if (d && d.success) { status(s, 'Domain added — verify it in Resend before sending.', 'ok'); setTimeout(function () { location.reload(); }, 800); }" +
    "else { status(s, (d && d.error) || 'Could not add the domain.', 'error'); }" +
    "}); });" +
    'var lf = document.getElementById("label-add-form");' +
    'if (lf) lf.addEventListener("submit", function (e) {' +
    "e.preventDefault();" +
    'var s = document.getElementById("label-status");' +
    "document.querySelectorAll(\"#label-add-form .swatch\").forEach(function (b) {" +
    "b.addEventListener('click', function () {" +
    "document.querySelectorAll(\"#label-add-form .swatch\").forEach(function (x) { x.classList.remove('active'); });" +
    "b.classList.add('active');" +
    "}); });" +
    "post('/settings/labels/create', { name: document.getElementById(\"label-name\").value, kind: document.getElementById(\"label-kind\").value, color: (document.querySelector(\"#label-add-form .swatch.active\") || {}).getAttribute ? document.querySelector(\"#label-add-form .swatch.active\").getAttribute(\"data-color\") : \"#6d4aff\" }).then(function (d) {" +
    "if (d && d.success) {" +
    "var row = document.createElement('div'); row.className = 'set-row';" +
    "row.innerHTML = '<span class=\"folder-dot\" style=\"background:' + d.color + '\"></span><strong>' +" +
    "String(d.name).replace(/[<>&]/g, '') + '</strong><span class=\"muted\">' + d.kind + '</span>';" +
    "var list = document.querySelector('.set-list'); if (list && list.querySelector('.muted')) list.innerHTML = '';" +
    "if (list) list.appendChild(row);" +
    "document.getElementById(\"label-name\").value = '';" +
    "status(s, 'Created — it is in the sidebar now.', 'ok');" +
    "} else { status(s, (d && d.error) || 'Could not create it.', 'error'); }" +
    "}); });" +
    'document.querySelectorAll("[data-label-remove]").forEach(function (b) {' +
    "b.addEventListener('click', function () {" +
    "if (!window.confirm(\"Delete \" + b.getAttribute(\"data-name\") + \"? Mail keeps its other labels.\")) return;" +
    "post('/settings/labels/remove', { id: b.getAttribute(\"data-label-remove\") }).then(function (d) {" +
    "if (d && d.success) { var row = b.closest('.set-row'); if (row) row.remove(); }" +
    "}); });" +
    "});" +
    'var closeMenus = function (e) {' +
    'document.querySelectorAll("details.mini-menu[open], details.msg-more[open]").forEach(function (d) {' +
    "if (!d.contains(e.target)) d.removeAttribute(\"open\");" +
    "}); };" +
    "document.addEventListener('click', closeMenus);" +
    "})();</scr" + "ipt>";

  return new Response(
    renderShell({
      title: "Settings — Outbox",
      active: "settings",
      mailboxMode: true,
      sideNav: sideNav,
      uiTheme: prefs.theme,
      uiAccent: prefs.accent,
      token: token,
      domains: [],
      showLogout: showLogout,
      content: content,
      extraCss: extraCss,
    }),
    { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
  );
}

function renderShell(o) {
  const token = o.token || "";
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  const navLink = function (href, key, label, icon, badge) {
    const active = o.active === key;
    return (
      '<a class="nav-link' + (active ? " active" : "") + '" href="' + href + '"' +
      (active ? ' aria-current="page"' : "") + ">" +
      icon + "<span>" + label + "</span>" +
      (badge ? '<span class="nav-badge" id="nav-unread" hidden></span>' : "") +
      "</a>"
    );
  };
  // Mailbox mode: the page passes a prebuilt folder navigation (Inbox,
  // Starred, Drafts… + custom folders and labels). Without one, the shell
  // falls back to the plain tool links so every route keeps working.
  const nav = o.sideNav !== undefined
    ? o.sideNav
    :
    navLink("/" + tokenParam, "compose", "Compose", ICON_COMPOSE) +
    navLink("/inbox" + tokenParam, "inbox", "Inbox", ICON_INBOX, true) +
    navLink("/sent" + tokenParam, "sent", "Sent", ICON_SENT) +
    navLink("/automation" + tokenParam, "automation", "Automation", ICON_AUTOMATION) +
    navLink("/usage" + tokenParam, "usage", "Usage", ICON_USAGE) +
    navLink("/domains" + tokenParam, "domains", "Domains", ICON_DOMAINS);
  const footDomains = (o.domains || [])
    .map(function (d) { return '<div class="foot-domain">' + escapeHtml(d) + "</div>"; })
    .join("");
  const foot = '<div class="side-foot">' + footDomains + "delivered via Resend · stored on Neon</div>";
  const logout = o.showLogout
    ? '<a class="logout-btn" href="/logout">' +
      ICON_LOGOUT + '<span class="btn-label">Log out</span></a>'
    : "";

  return `<!DOCTYPE html>
<html lang="en"${htmlThemeAttr(o.uiTheme)}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">
<title>${o.title}</title>
<style>
 ${SHARED_CSS}
 ${o.uiAccent ? accentOverrideCss(o.uiAccent) : ""}
 ${o.extraCss || ""}
</style>
 ${THEME_SCRIPT}
</head>
<body>
<div class="shell">
  <aside class="sidebar" id="sidebar">
    <div class="brand">
      <span class="brand-icon">${ICON_BRAND}</span>
      <span>Outbox</span>
      ${o.mailboxMode ? '<button type="button" class="side-collapse" data-sidebar-collapse aria-label="Collapse or expand the sidebar" title="Collapse sidebar">' + ICON_COLLAPSE + "</button>" : ""}
    </div>
    ${o.mailboxMode ? '<button type="button" class="new-msg-btn" data-open-composer>' + ICON_COMPOSE + "<span>New message</span></button>" : ""}
    <nav class="nav">${nav}</nav>
    <div class="side-bottom">
      ${foot}
    </div>
  </aside>
  <div class="main-col${o.mailboxMode ? " mail-mode" : ""}">
    <header class="topbar">
      <button type="button" class="menu-btn" id="menu-btn" aria-label="Open the navigation menu">${ICON_MENU}</button>
      <span class="topbar-brand"><span class="brand-icon">${ICON_BRAND}</span><span>Outbox</span></span>
      <span class="topbar-space"></span>
      ${o.mailboxMode ? '<a class="topbar-link" href="/settings' + tokenParam + '" aria-label="Settings" title="Settings">' + ICON_SETTINGS + "</a>" : ""}
      <button type="button" class="theme-toggle" id="theme-toggle" aria-label="Switch color theme">
        <span class="when-light">${ICON_MOON}<span class="btn-label">Dark mode</span></span>
        <span class="when-dark">${ICON_SUN}<span class="btn-label">Light mode</span></span>
      </button>
      ${logout}
    </header>
    ${o.mailboxMode ? '<span class="prefs-ping" hidden></span>' : ""}
    <main class="main">
      <div class="content ${o.width || ""}">${o.content}</div>
    </main>
  </div>
</div>
<div class="drawer-backdrop" id="drawer-backdrop"></div>
${o.mailboxMode ? composerOverlayHtml() : ""}
 ${o.script || ""}
</body>
</html>`;
}

// The login page stands apart from the shell (no navigation until you are
// in), but shares its CSS and the theme toggle. Plain HTML form POST; the
// shared script adds only the show/hide password toggle and the one-shot
// submit guard (both degrade gracefully without JavaScript).
function renderLoginPage(next, error) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log in — Outbox</title>
<style>
 ${SHARED_CSS}
  .login-wrap { min-height: 100vh; display: flex; align-items: stretch; justify-content: center; }
  .login-hero {
    flex: 1.1;
    display: flex;
    flex-direction: column;
    justify-content: center;
    padding: 48px 6%;
    background: linear-gradient(150deg, var(--accent-soft) 0%, var(--bg-soft) 60%, var(--bg) 100%);
    border-right: 1px solid var(--border);
  }
  .login-hero .login-brand { font-size: 17px; font-weight: 700; margin-bottom: 26px; }
  .hero-title {
    font-size: 34px;
    line-height: 1.15;
    letter-spacing: -0.02em;
    font-weight: 700;
    margin: 0 0 18px;
  }
  .hero-points { list-style: none; padding: 0; margin: 0; color: var(--muted); font-size: 14.5px; line-height: 1.7; }
  .hero-points li { padding-left: 22px; position: relative; margin: 8px 0; }
  .hero-points li::before { content: "✓"; position: absolute; left: 0; color: var(--accent); font-weight: 700; }
  .login-side { flex: 1; display: flex; align-items: center; justify-content: center; padding: 32px 16px; }
  .login-card { width: 100%; max-width: 380px; padding: 30px; box-shadow: var(--shadow); }
  .login-title { margin: 0 0 4px; font-size: 22px; letter-spacing: -0.01em; }
  @media (max-width: 760px) {
    .login-wrap { flex-direction: column; }
    .login-hero { border-right: none; border-bottom: 1px solid var(--border); padding: 34px 24px 26px; }
    .hero-title { font-size: 26px; }
    .hero-points { display: none; }
    .login-side { padding: 26px 16px; }
  }
  .login-brand { display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
  .login-card .sub { color: var(--muted); font-size: 14px; margin: 6px 0 4px; }
  .login-card .warn { margin: 12px 0 0; }
  .login-card form { margin-top: 4px; }
  .login-card .btn { margin-top: 18px; }
  .login-hint { margin: 14px 0 0; text-align: center; }
  .login-theme { position: fixed; top: 14px; right: 14px; }
  .login-theme .theme-toggle { width: auto; padding: 8px 12px; }
  .pw-row { position: relative; }
  .pw-row input { padding-right: 64px; }
  #pw-toggle {
    position: absolute;
    right: 6px;
    top: 50%;
    transform: translateY(-50%);
    border: none;
    background: none;
    color: var(--muted);
    font: inherit;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    padding: 6px 8px;
    border-radius: 6px;
  }
  #pw-toggle:hover { color: var(--fg); }
</style>
 ${THEME_SCRIPT}
</head>
<body>
<div class="login-theme">
  <button type="button" class="theme-toggle" id="theme-toggle" aria-label="Switch color theme">
    <span class="when-light">${ICON_MOON}<span class="btn-label">Dark mode</span></span>
    <span class="when-dark">${ICON_SUN}<span class="btn-label">Light mode</span></span>
  </button>
</div>
<div class="login-wrap">
  <div class="login-hero">
    <div class="login-brand"><span class="brand-icon">${ICON_BRAND}</span><span>Outbox</span></div>
    <p class="hero-title">Your mailbox,<br>delivered.</p>
    <ul class="hero-points">
      <li>Send and receive from your own domains</li>
      <li>Threads, drafts, stars, folders and labels</li>
      <li>An archive that stays yours, on Neon</li>
    </ul>
  </div>
  <div class="login-side">
    <div class="card login-card">
      <h1 class="login-title">Welcome back</h1>
      <p class="sub">Enter the password to continue.</p>
      ${error ? '<div class="warn" role="alert">' + escapeHtml(error) + "</div>" : ""}
      <form method="post" action="/login" id="login-form">
        <label for="password">Password</label>
        <div class="pw-row">
          <input id="password" type="password" name="password" required autofocus autocomplete="current-password" spellcheck="false">
          <button type="button" id="pw-toggle" aria-pressed="false" aria-label="Show or hide the password">Show</button>
        </div>
        <input type="hidden" name="next" value="${escapeHtml(next)}">
        <button type="submit" class="btn block">Log in</button>
      </form>
      <p class="muted login-hint">Stays signed in for 30 days on this browser.</p>
    </div>
  </div>
</div>
</body>
</html>`;
}

function renderPage(domains, token, showLogout, sigTemplate, prefs, sideNav) {
  const domainsJson = JSON.stringify(domains).replace(/</g, "\\u003c");
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");
  const blockedJson = JSON.stringify(Array.from(BLOCKED_EXTS)).replace(/</g, "\\u003c");
  const sigJson = JSON.stringify(normalizeUserSignature(sigTemplate)).replace(/</g, "\\u003c");

  // The picker appears with two or more domains; the first is the default.
  const domainOptions = domains
    .map(function (d, i) {
      return (
        '<option value="' + escapeHtml(d) + '"' + (i === 0 ? " selected" : "") + ">" +
        escapeHtml(d) + "</option>"
      );
    })
    .join("");
  const fromControl = domains.length > 1
    ? '<div class="from-row">' +
      '<input id="from_local" type="text" value="noreply">' +
      '<select id="from_domain" aria-label="Sending domain">' + domainOptions + "</select></div>"
    : '<input id="from_local" type="text" value="noreply">';

  const content = `
<div class="page-head">
  <h1>New message</h1>
  <p class="sub">Delivered via Resend · stored on Neon</p>
</div>
<div class="card">
  <form id="send-form">
    <label for="to">To</label>
    <input id="to" type="text" placeholder="name@example.com (comma-separate for multiple)" required>
    <label for="cc">Cc</label>
    <input id="cc" type="text" placeholder="Optional, comma-separate for multiple">
    <label for="bcc">Bcc</label>
    <input id="bcc" type="text" placeholder="Optional, comma-separate for multiple">
    <label for="from_name">From name</label>
    <input id="from_name" type="text" placeholder="Optional, e.g. My App">
    <label for="from_local">From address</label>
    ${fromControl}
    <div class="hint" id="from-preview"></div>
    <label for="reply_to">Reply-To</label>
    <input id="reply_to" type="email" placeholder="Optional">
    <label for="subject">Subject</label>
    <input id="subject" type="text" required>
    <label for="message" id="message-label">Message</label>
    <textarea id="message" required></textarea>
    <div class="row">
      <label class="checkrow"><input type="checkbox" id="as_html"> Send as HTML</label>
      <button type="button" id="preview-btn" class="btn ghost small">Preview</button>
    </div>
    <iframe id="preview-frame" class="preview-frame" sandbox="" hidden></iframe>
    <pre id="preview-text" class="preview-text" hidden></pre>
    <label for="attachments">Attachments</label>
    <div class="attach-row">
      <input id="attachments" type="file" multiple aria-label="Files to attach">
      <label for="attachments" class="btn ghost small">Add files</label>
    </div>
    <ul id="attachment-list" class="attach-list" hidden></ul>
    <div class="hint" id="attachment-hint">Optional — any file type accepted. Up to 10 files, 10 MB each, 25 MB total. Types email providers refuse (like .js or .exe) travel as a .zip with the original file inside. Archived with the message in your database and sent via Resend.</div>
    <details class="sig-editor">
      <summary>Signature</summary>
      <p class="hint">Your signature — added automatically to every outgoing message, with "Sent from outbox" always underneath it. {name} and {email} fill in from the From fields; [text](url) becomes a link. Empty restores the default.</p>
      <textarea id="sig-template" rows="4"></textarea>
      <div class="row"><button type="button" id="sig-save" class="btn ghost small">Save signature</button></div>
      <div class="status" id="sig-status"></div>
    </details>
    <button id="submit-btn" type="submit" class="btn block">Send email</button>
  </form>
  <div class="status" id="status"></div>
</div>`;

  const extraCss = `
  .hint { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .from-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .from-row input { flex: 1 1 150px; min-width: 0; }
  .from-row select { flex: 0 1 auto; max-width: 100%; }
  .row { display: flex; justify-content: space-between; align-items: center; margin-top: 14px; gap: 12px; flex-wrap: wrap; }
  .checkrow { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; margin: 0; cursor: pointer; }
  .preview-frame, .preview-text {
    width: 100%;
    border: 1px solid var(--input-border);
    border-radius: 8px;
    margin-top: 12px;
  }
  /* Rendered previews stay white in both themes: that is how the
     recipient sees the message. */
  .preview-frame { height: 260px; display: block; background: #ffffff; }
  .preview-text {
    min-height: 150px;
    padding: 12px;
    white-space: pre-wrap;
    word-wrap: break-word;
    font: inherit;
    font-size: 14px;
    color: #1a1a1a;
    background: #ffffff;
  }
  #submit-btn { margin-top: 22px; }
  /* The picker is one button: the real input is visually hidden (but stays
     keyboard-reachable — :focus-within moves the focus outline onto the
     button), and every picked file is listed underneath with a Remove. */
  .attach-row input[type="file"] {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
    border: 0;
  }
  .attach-row label { display: inline-block; margin: 0; }
  .attach-row:focus-within label { outline: 2px solid var(--focus); outline-offset: 2px; }
  .attach-list { list-style: none; margin: 10px 0 0; padding: 0; }
  .attach-list li {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 7px 0;
    border-bottom: 1px solid var(--border);
    font-size: 13.5px;
  }
  .attach-list li:last-child { border-bottom: none; }
  .attach-list .att-name { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; }
  .attach-list .att-note { flex: none; color: var(--muted); font-size: 12px; }
  .attach-list .att-size { flex: none; color: var(--muted); }
  .attach-list button {
    flex: none;
    border: none;
    background: none;
    color: var(--err);
    font: inherit;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    padding: 2px 4px;
  }
  .attach-list button:hover { text-decoration: underline; }
  .hint.err { color: var(--err); }
  .sig-editor { margin: 14px 0; }
  .sig-editor summary { cursor: pointer; font-weight: 600; font-size: 13px; }
  .sig-editor textarea { min-height: 90px; margin-top: 8px; font-family: inherit; }
`;

  const script = `<script>
(function () {
  var DOMAINS = ${domainsJson};
  var TOKEN = ${tokenJson};
  var BLOCKED = ${blockedJson};
  var SIG_TEMPLATE = ${sigJson};
  var sigTa = document.getElementById("sig-template");
  var sigStatus = document.getElementById("sig-status");
  var sigSave = document.getElementById("sig-save");
  if (sigTa && sigSave) {
    sigTa.value = SIG_TEMPLATE;
    sigSave.addEventListener("click", function () {
      sigSave.disabled = true;
      var tok = new URLSearchParams(window.location.search).get("token");
      fetch("/settings/signature" + (tok ? "?token=" + encodeURIComponent(tok) : ""), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ template: sigTa.value })
      }).then(function (r) { return r.json(); }).then(function (d) {
        sigSave.disabled = false;
        if (d && d.success) {
          sigStatus.textContent = "Signature saved — it rides on every outgoing message.";
          sigStatus.className = "status ok";
        } else {
          sigStatus.textContent = (d && d.error) || "Could not save the signature.";
          sigStatus.className = "status error";
        }
      }).catch(function (err) {
        sigSave.disabled = false;
        sigStatus.textContent = "Network error: " + err;
        sigStatus.className = "status error";
      });
    });
  }
  // Mirrors the server's list of extensions mail providers refuse as raw
  // files — those are sent wrapped in a zip with the original inside, so
  // the list row says so up front.
  function extBlocked(name) {
    var m = /\\.([A-Za-z0-9]{1,16})$/.exec(String(name || ""));
    var ext = m ? m[1].toLowerCase() : "";
    for (var i = 0; i < BLOCKED.length; i++) {
      if (BLOCKED[i] === ext) return true;
    }
    return false;
  }
  var form = document.getElementById("send-form");
  var statusBox = document.getElementById("status");
  var localInput = document.getElementById("from_local");
  var domainSel = document.getElementById("from_domain");
  var fromPreview = document.getElementById("from-preview");
  var btn = document.getElementById("submit-btn");
  var htmlBox = document.getElementById("as_html");
  var msgLabel = document.getElementById("message-label");
  var messageBox = document.getElementById("message");
  var previewBtn = document.getElementById("preview-btn");
  var previewFrame = document.getElementById("preview-frame");
  var previewText = document.getElementById("preview-text");
  var previewing = false;
  var attInput = document.getElementById("attachments");
  var attHint = document.getElementById("attachment-hint");
  var attList = document.getElementById("attachment-list");
  var ATT_MAX_FILES = 10;
  var ATT_MAX_FILE = 10485760;  /* 10 MB — kept in sync with the server */
  var ATT_MAX_TOTAL = 26214400; /* 25 MB */
  var ATT_HINT = "Optional — up to 10 files, 10 MB each, 25 MB total. Archived with the message in your database and sent via Resend.";
  // A file input replaces its whole selection on every pick, which is why
  // a second pass used to cover the first. The list therefore lives in the
  // "picked" array instead: every change ADDS to it and then clears the
  // input, which also makes re-picking the very same file fire the next
  // change.
  var picked = [];

  function fmtSize(n) {
    if (n >= 1073741824) return (n / 1073741824).toFixed(1) + " GB";
    if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
    if (n >= 1024) return Math.round(n / 1024) + " KB";
    return n + " B";
  }

  function pickedBytes() {
    var t = 0;
    for (var i = 0; i < picked.length; i++) t += picked[i].size;
    return t;
  }

  function sameFile(a, b) {
    return a.name === b.name && a.size === b.size && a.lastModified === b.lastModified;
  }

  // One row per picked file, each with its own Remove button. Rows are
  // built with createElement/textContent — filenames are never trusted
  // as HTML.
  function renderAttachmentList() {
    while (attList.firstChild) attList.removeChild(attList.firstChild);
    for (var i = 0; i < picked.length; i++) {
      (function (idx) {
        var li = document.createElement("li");
        var name = document.createElement("span");
        name.className = "att-name";
        name.textContent = picked[idx].name;
        if (extBlocked(picked[idx].name)) {
          var note = document.createElement("span");
          note.className = "att-note";
          note.textContent = "will be sent as .zip";
          li.appendChild(name);
          li.appendChild(note);
        } else {
          li.appendChild(name);
        }
        var size = document.createElement("span");
        size.className = "att-size";
        size.textContent = fmtSize(picked[idx].size);
        var rm = document.createElement("button");
        rm.type = "button";
        rm.textContent = "Remove";
        rm.addEventListener("click", function () {
          picked.splice(idx, 1);
          showPicked("");
        });
        li.appendChild(size);
        li.appendChild(rm);
        attList.appendChild(li);
      })(i);
    }
    attList.hidden = picked.length === 0;
  }

  // "N files, X total" — plus, when a pick had to refuse files, why.
  function showPicked(refused) {
    renderAttachmentList();
    if (!picked.length) {
      attHint.textContent = refused || ATT_HINT;
      attHint.className = refused ? "hint err" : "hint";
      return;
    }
    attHint.textContent = picked.length + " file" + (picked.length === 1 ? "" : "s") + ", " +
      fmtSize(pickedBytes()) + " total" + (refused ? " — " + refused : "");
    attHint.className = refused ? "hint err" : "hint";
  }

  attInput.addEventListener("change", function () {
    var incoming = Array.prototype.slice.call(attInput.files);
    attInput.value = "";  // reset now so any later pick fires a fresh change
    var refused = [];
    for (var i = 0; i < incoming.length; i++) {
      var f = incoming[i];
      var dup = false;
      for (var j = 0; j < picked.length; j++) {
        if (sameFile(picked[j], f)) { dup = true; break; }
      }
      if (dup) {
        refused.push('"' + f.name + '" is already on the list');
      } else if (f.size > ATT_MAX_FILE) {
        refused.push('"' + f.name + '" is over ' + fmtSize(ATT_MAX_FILE) + " and was not added");
      } else if (picked.length >= ATT_MAX_FILES) {
        refused.push('"' + f.name + '" would exceed ' + ATT_MAX_FILES + " files and was not added");
      } else if (pickedBytes() + f.size > ATT_MAX_TOTAL) {
        refused.push('"' + f.name + '" would push the total over ' + fmtSize(ATT_MAX_TOTAL) + " and was not added");
      } else {
        picked.push(f);
      }
    }
    showPicked(refused.length ? refused.join("; ") : "");
  });

  function updatePreview() {
    var local = (localInput.value || "").trim().toLowerCase() || "noreply";
    var domain = domainSel ? domainSel.value : DOMAINS[0];
    fromPreview.textContent = "Will be sent as: " + local + "@" + domain;
  }
  localInput.addEventListener("input", updatePreview);
  if (domainSel) domainSel.addEventListener("change", updatePreview);
  updatePreview();

  function renderPreview() {
    if (htmlBox.checked) {
      previewFrame.hidden = false;
      previewText.hidden = true;
      previewFrame.srcdoc = messageBox.value || "<p>(empty message)</p>";
    } else {
      previewFrame.hidden = true;
      previewText.hidden = false;
      previewText.textContent = messageBox.value || "(empty message)";
    }
  }

  function exitPreview() {
    previewing = false;
    previewFrame.hidden = true;
    previewText.hidden = true;
    messageBox.hidden = false;
    previewBtn.textContent = "Preview";
  }

  htmlBox.addEventListener("change", function () {
    msgLabel.textContent = htmlBox.checked ? "Message (HTML)" : "Message";
    if (previewing) renderPreview();
  });

  previewBtn.addEventListener("click", function () {
    if (previewing) {
      exitPreview();
    } else {
      previewing = true;
      renderPreview();
      messageBox.hidden = true;
      previewBtn.textContent = "Back to editing";
    }
  });

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (picked.length > ATT_MAX_FILES || pickedBytes() > ATT_MAX_TOTAL) {
      statusBox.textContent = "Error: the attachment list breaks the caps — remove a file and try again.";
      statusBox.className = "status error";
      return;
    }
    btn.disabled = true;
    btn.textContent = "Sending...";
    statusBox.textContent = "";
    statusBox.className = "status";

    var fd = new FormData();
    fd.append("to", document.getElementById("to").value);
    fd.append("cc", document.getElementById("cc").value);
    fd.append("bcc", document.getElementById("bcc").value);
    fd.append("from_name", document.getElementById("from_name").value);
    fd.append("from_local", localInput.value);
    fd.append("reply_to", document.getElementById("reply_to").value);
    fd.append("subject", document.getElementById("subject").value);
    if (domainSel) fd.append("from_domain", domainSel.value);
    fd.append(htmlBox.checked ? "html" : "text", messageBox.value);
    for (var i = 0; i < picked.length; i++) {
      fd.append("attachments", picked[i]);
    }

    fetch("/send", {
      method: "POST",
      headers: { "X-Auth-Token": TOKEN },
      body: fd
    })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (data.success) {
          var msg = "Email sent!" + (data.id ? " (Resend ID: " + data.id + ")" : "");
          if (data.saved === false) msg += " — warning: could not save to history.";
          if (data.attachments_saved === false) msg += " — warning: attachments could not be saved to history.";
          if (data.attachments_wrapped && data.attachments_wrapped.length) {
            msg += " — sent as .zip: " + data.attachments_wrapped.join(", ") +
              " (email providers refuse this file type; the original file is inside each zip).";
          }
          statusBox.textContent = msg;
          statusBox.className = "status success";
          form.reset();
          picked = [];
          attInput.value = "";
          showPicked("");
          updatePreview();
          msgLabel.textContent = "Message";
          exitPreview();
        } else {
          statusBox.textContent = "Error: " + (data.error || "Unknown error");
          statusBox.className = "status error";
        }
      })
      .catch(function (err) {
        statusBox.textContent = "Error: " + err.message;
        statusBox.className = "status error";
      })
      .finally(function () {
        btn.disabled = false;
        btn.textContent = "Send email";
      });
  });
})();
</script>`;

  return renderShell({
    title: "New message — Outbox",
    active: "compose",
    mailboxMode: true,
    sideNav: sideNav,
    uiTheme: prefs.theme,
    uiAccent: prefs.accent,
    token: token,
    domains: domains,
    showLogout: showLogout,
    width: "narrow",
    content: content,
    extraCss: extraCss,
    script: script,
  });
}

function renderDomainsPage(domains, token, showLogout) {
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");

  const listHtml = domains.length
    ? domains
        .map(function (d, i) {
          const isDefault = i === 0;
          return (
            '<div class="domain-row">' +
            '<div class="domain-left">' +
            '<span class="domain-name">' + escapeHtml(d) + "</span>" +
            (isDefault ? '<span class="default-pill">default</span>' : "") +
            "</div>" +
            '<div class="domain-actions">' +
            (isDefault
              ? ""
              : '<button type="button" class="btn ghost small default-btn" data-domain="' +
                escapeHtml(d) + '">Set default</button>') +
            '<button type="button" class="btn ghost small remove-btn" data-domain="' +
            escapeHtml(d) + '">Remove</button>' +
            "</div>" +
            "</div>"
          );
        })
        .join("")
    : '<p class="muted">No domains yet — add the first one above.</p>';

  const content = `
<div class="page-head">
  <h1>Domains</h1>
</div>
<div class="card">
  <form id="add-form">
    <label for="add-domain">Add a domain</label>
    <div class="add-row">
      <input id="add-domain" type="text" placeholder="example.com" autocomplete="off" spellcheck="false">
      <button id="add-btn" type="submit" class="btn">Add</button>
    </div>
  </form>
  <div class="status" id="status"></div>
  <div class="domain-list">${listHtml}</div>
</div>`;

  const extraCss = `
  .add-row { display: flex; gap: 8px; }
  .add-row input { flex: 1; min-width: 0; }
  .add-row .btn { flex: none; }
  .domain-list { margin-top: 18px; }
  .domain-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 0;
    border-bottom: 1px solid var(--border);
  }
  .domain-row:last-child { border-bottom: none; }
  .domain-left { display: flex; align-items: center; gap: 10px; min-width: 0; flex-wrap: wrap; }
  .domain-name { font-weight: 600; font-size: 14px; overflow-wrap: anywhere; }
  .domain-actions { display: flex; gap: 8px; flex: none; flex-wrap: wrap; }
  .default-pill {
    border: 1px solid var(--border-strong);
    color: var(--muted);
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
`;

  const script = `<script>
(function () {
  var TOKEN = ${tokenJson};
  var form = document.getElementById("add-form");
  var input = document.getElementById("add-domain");
  var addBtn = document.getElementById("add-btn");
  var statusBox = document.getElementById("status");

  function setStatus(msg, cls) {
    statusBox.textContent = msg;
    statusBox.className = "status" + (cls ? " " + cls : "");
  }

  function post(path, payload, btn, onDone) {
    if (btn) btn.disabled = true;
    fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Auth-Token": TOKEN },
      body: JSON.stringify(payload)
    })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (btn) btn.disabled = false;
        if (data.success) { onDone(); return; }
        setStatus("Error: " + (data.error || "Unknown error"), "error");
      })
      .catch(function (err) {
        if (btn) btn.disabled = false;
        setStatus("Error: " + err.message, "error");
      });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var domain = (input.value || "").trim();
    if (!domain) return;
    post("/domains/add", { domain: domain }, addBtn, function () { location.reload(); });
  });

  function wire(sel, path) {
    var btns = document.querySelectorAll(sel);
    for (var i = 0; i < btns.length; i++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          post(path, { domain: btn.getAttribute("data-domain") }, btn, function () {
            location.reload();
          });
        });
      })(btns[i]);
    }
  }
  wire(".remove-btn", "/domains/remove");
  wire(".default-btn", "/domains/default");
})();
</script>`;

  return renderShell({
    title: "Domains — Outbox",
    active: "domains",
    token: token,
    domains: domains,
    showLogout: showLogout,
    width: "narrow",
    content: content,
    extraCss: extraCss,
    script: script,
  });
}

// The /automation page (0.13.0): mailing lists on top, scheduled sends
// below. The schedule form doubles as the edit form — Edit fills it from
// AUTOS and switches it into update mode. All rows the server renders go
// through escapeHtml; the client script builds nothing from raw HTML.
function renderAutomationPage(domains, lists, members, autos, token, showLogout, sideNav, prefs) {
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");
  const autosJson = JSON.stringify(autos).replace(/</g, "\\u003c");

  // Mailing lists: one <details> per list with member management inside.
  const listHtml = lists.length
    ? lists
        .map(function (l) {
          const rows = members[l.id] || [];
          const memberRows = rows.length
            ? rows
                .map(function (m) {
                  return (
                    '<div class="member-row">' +
                    '<span class="member-email">' + escapeHtml(m.email) + "</span>" +
                    '<span class="muted member-date">' + escapeHtml(String(m.created_at || "").slice(0, 10)) + "</span>" +
                    '<button type="button" class="member-del" data-id="' + Number(m.id) + '">Remove</button>' +
                    "</div>"
                  );
                })
                .join("")
            : '<p class="muted member-empty">No members yet — paste some addresses below.</p>';
          const count = rows.length;
          return (
            '<details class="mlist" data-id="' + Number(l.id) + '">' +
            "<summary>" +
            '<span class="mlist-name">' + escapeHtml(l.name) + "</span>" +
            '<span class="mlist-count">' + count + " member" + (count === 1 ? "" : "s") + "</span>" +
            "</summary>" +
            '<div class="mlist-body">' +
            '<div class="mlist-actions">' +
            '<a class="btn ghost small" href="/lists/' + Number(l.id) + '/export' + tokenParam + '">Export CSV</a>' +
            '<button type="button" class="btn ghost small list-del" data-id="' + Number(l.id) + '">Delete list</button>' +
            "</div>" +
            '<div class="member-rows">' + memberRows + "</div>" +
            '<label for="members-add-' + Number(l.id) + '">Add members</label>' +
            '<textarea id="members-add-' + Number(l.id) + '" class="members-add" rows="3" ' +
            'placeholder="name@example.com, other@example.com — commas, semicolons or newlines"></textarea>' +
            '<div class="members-foot"><button type="button" class="btn small members-add-btn" data-id="' + Number(l.id) + '">Add members</button>' +
            '<span class="muted members-result"></span></div>' +
            "</div></details>"
          );
        })
        .join("")
    : '<p class="muted">No lists yet — create the first one above.</p>';

  // The schedule form's recipient picker: every list, plus a custom option.
  const targetOptions = lists
    .map(function (l) {
      const n = (members[l.id] || []).length;
      return '<option value="list:' + Number(l.id) + '">' + escapeHtml(l.name) + " (" + n + ")</option>";
    })
    .join("");

  const domainOptions = domains
    .map(function (d, i) {
      return '<option value="' + escapeHtml(d) + '"' + (i === 0 ? " selected" : "") + ">" + escapeHtml(d) + "</option>";
    })
    .join("");
  const fromControl = domains.length > 1
    ? '<input id="auto-from-name" type="text" placeholder="Name (optional)">' +
      '<input id="auto-from-local" type="text" value="noreply">' +
      '<select id="auto-from-domain" aria-label="Sending domain">' + domainOptions + "</select>"
    : '<input id="auto-from-name" type="text" placeholder="Name (optional)">' +
      '<input id="auto-from-local" type="text" value="noreply">';

  const dowOptions = DOW_NAMES.map(function (d, i) {
    return '<option value="' + i + '">' + d + "</option>";
  }).join("");
  const tzOptions = TZ_CHOICES.map(function (z) {
    return '<option value="' + escapeHtml(z) + '"' + (z === "UTC" ? " selected" : "") + ">" + escapeHtml(z) + "</option>";
  }).join("");

  // Scheduled sends: one row each with status, schedule, next run and
  // last-run outcome, plus the row actions.
  const autoHtml = autos.length
    ? autos
        .map(function (a) {
          const active = !!a.active;
          let lastLine;
          if (a.last_status === "ok") {
            lastLine = "Last run: sent " + a.last_sent + ", failed " + a.last_failed;
          } else if (a.last_status === "error") {
            lastLine = a.last_error ? "Last error: " + a.last_error : "Last run failed.";
          } else {
            lastLine = "Never run yet.";
          }
          return (
            '<div class="auto-row" data-id="' + Number(a.id) + '">' +
            '<div class="auto-main">' +
            '<div class="auto-title"><strong>' + escapeHtml(a.name) + "</strong>" +
            '<span class="auto-pill ' + (active ? "on" : "off") + '">' + (active ? "Active" : "Paused") + "</span>" +
            (a.content_type === "html" ? '<span class="auto-pill html">HTML</span>' : "") +
            "</div>" +
            '<div class="auto-meta muted">' + escapeHtml(a.sched) + " &middot; to " + escapeHtml(a.target) + "</div>" +
            '<div class="auto-meta muted">' +
            (a.active && a.next ? "Next run: " + escapeHtml(a.next) + " &middot; " : "") +
            escapeHtml(lastLine) + "</div>" +
            "</div>" +
            '<div class="auto-actions">' +
            '<button type="button" class="btn ghost small auto-run">Run now</button>' +
            '<button type="button" class="btn ghost small auto-toggle" data-active="' + (active ? "1" : "0") + '">' + (active ? "Pause" : "Resume") + "</button>" +
            '<button type="button" class="btn ghost small auto-edit">Edit</button>' +
            '<button type="button" class="btn ghost small auto-del">Delete</button>' +
            "</div></div>"
          );
        })
        .join("")
    : '<p class="muted">No scheduled sends yet — set one up above.</p>';

  const content =
    '<div class="page-head"><h1>Automation</h1>' +
    '<p class="sub">Mailing lists and scheduled sends. Calendar schedules follow their own timezone; custom intervals run from the moment you save. Everything is checked every minute.</p></div>' +
    '<div class="card">' +
    "<h2>Mailing lists</h2>" +
    '<form id="list-form"><div class="add-row">' +
    '<input id="list-name" type="text" placeholder="New list name, e.g. Weekly digest" autocomplete="off">' +
    '<button id="list-add-btn" type="submit" class="btn">Create list</button>' +
    "</div></form>" +
    '<div class="status" id="list-status"></div>' +
    '<div class="mlist-wrap">' + listHtml + "</div>" +
    "</div>" +
    '<div class="card sends-card">' +
    "<h2>Scheduled sends</h2>" +
    (domains.length === 0
      ? '<div class="warn">A sending domain is needed before anything can go out — <a href="/domains' + tokenParam + '">add one on the Domains page</a>.</div>'
      : "") +
    (domains.length > 0
      ? '<form id="auto-form">' +
        '<label for="auto-name">Name</label>' +
        '<input id="auto-name" type="text" placeholder="Weekly digest" required>' +
        '<label for="auto-target">Recipients</label>' +
        '<select id="auto-target">' +
        (targetOptions || "") +
        '<option value="__custom__">Custom addresses…</option>' +
        "</select>" +
        '<textarea id="auto-custom" rows="2" hidden placeholder="name@example.com, other@example.com (max 50)"></textarea>' +
        '<label for="auto-subject">Subject</label>' +
        '<input id="auto-subject" type="text" required>' +
        '<label for="auto-body">Message</label>' +
        '<div class="ctype-row"><select id="auto-ctype" aria-label="Message type">' +
        '<option value="text">Plain text</option><option value="html">HTML</option></select></div>' +
        '<textarea id="auto-body" required></textarea>' +
        '<label>From</label>' +
        '<div class="from-row">' + fromControl + "</div>" +
        '<label for="auto-reply-to">Reply-To</label>' +
        '<input id="auto-reply-to" type="email" placeholder="Optional">' +
        '<label>Schedule</label>' +
        '<div class="sched-row">' +
        '<select id="auto-freq" aria-label="Frequency">' +
        '<option value="weekly">Weekly</option><option value="daily">Daily</option><option value="monthly">Monthly</option>' +
        '<option value="interval">Custom interval</option></select>' +
        '<select id="auto-weekday" aria-label="Weekday">' + dowOptions + "</select>" +
        '<input id="auto-monthday" type="number" min="1" max="28" value="1" aria-label="Day of month" hidden>' +
        '<input id="auto-time" type="time" value="09:00" aria-label="Time of day">' +
        '<select id="auto-tz" aria-label="Timezone">' + tzOptions + "</select>" +
        "</div>" +
        '<div class="sched-row" id="interval-row" hidden>' +
        '<input id="auto-interval-value" type="number" min="1" max="43200" value="6" aria-label="Interval length">' +
        '<select id="auto-interval-unit" aria-label="Interval unit">' +
        '<option value="60">Hours</option><option value="1">Minutes</option><option value="1440">Days</option>' +
        "</select>" +
        '<span class="muted interval-hint">First send one interval after saving; editing the interval restarts the clock.</span>' +
        "</div>" +
        '<label class="checkrow"><input type="checkbox" id="auto-active" checked> Active</label>' +
        '<div class="auto-form-foot">' +
        '<button id="auto-submit" type="submit" class="btn">Create schedule</button>' +
        '<button type="button" id="auto-cancel" class="btn ghost small" hidden>Cancel edit</button>' +
        "</div>" +
        "</form>" +
        '<div class="status" id="auto-status"></div>'
      : "") +
    '<div class="auto-list">' + autoHtml + "</div>" +
    "</div>";

  const extraCss = `
  .add-row { display: flex; gap: 8px; }
  .add-row input { flex: 1; min-width: 0; }
  .add-row .btn { flex: none; }
  .mlist-wrap { margin-top: 4px; }
  .mlist { border-bottom: 1px solid var(--border); padding: 6px 0; }
  .mlist:last-child { border-bottom: none; }
  .mlist summary {
    cursor: pointer;
    list-style: none;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 2px;
    border-radius: 8px;
  }
  .mlist summary::-webkit-details-marker { display: none; }
  .mlist summary:hover { color: var(--accent); }
  .mlist-name { font-weight: 600; font-size: 14px; }
  .mlist-count {
    flex: none;
    color: var(--accent);
    background: var(--accent-soft);
    font-size: 11.5px;
    font-weight: 600;
    padding: 2px 9px;
    border-radius: 999px;
  }
  .mlist-body { padding: 6px 2px 10px; }
  .mlist-actions { display: flex; gap: 8px; margin-bottom: 10px; }
  .member-row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 6px 2px;
    border-bottom: 1px dashed var(--border);
    font-size: 13.5px;
  }
  .member-row:last-child { border-bottom: none; }
  .member-email { flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere; }
  .member-date { flex: none; font-size: 12px; }
  .member-row button, .list-del, .auto-del {
    border: none;
    background: none;
    color: var(--err);
    font: inherit;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    padding: 2px 4px;
  }
  .member-row button:hover, .list-del:hover, .auto-del:hover { text-decoration: underline; }
  .members-add { min-height: 64px; font-size: 13.5px; }
  .members-foot { display: flex; align-items: center; gap: 10px; margin-top: 8px; }
  .ctype-row { display: flex; margin-bottom: 8px; }
  .ctype-row select { width: auto; padding: 6px 10px; font-size: 13px; }
  .from-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .from-row input { flex: 1 1 130px; min-width: 0; }
  .from-row select { flex: 0 1 auto; max-width: 100%; }
  .sched-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .sched-row select, .sched-row input { width: auto; flex: 1 1 110px; min-width: 0; }
  .sched-row .interval-hint { flex: 1 1 100%; font-size: 12px; align-self: center; }
  #auto-weekday { flex: 1.4 1 150px; }
  #auto-tz { flex: 1.6 1 180px; }
  .checkrow { display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: 600; margin: 16px 0 0; cursor: pointer; }
  .auto-form-foot { display: flex; align-items: center; gap: 10px; margin-top: 16px; }
  .sends-card { margin-top: 16px; }
  .auto-list { margin-top: 6px; }
  .auto-row {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 14px;
    padding: 14px 2px;
    border-bottom: 1px solid var(--border);
  }
  .auto-row:last-child { border-bottom: none; }
  .auto-main { min-width: 0; }
  .auto-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 14.5px; }
  .auto-meta { margin: 3px 0 0; font-size: 12.5px; }
  .auto-pill {
    flex: none;
    font-size: 11px;
    font-weight: 600;
    padding: 2px 9px;
    border-radius: 999px;
    letter-spacing: 0.02em;
  }
  .auto-pill.on { color: var(--ok); background: var(--ok-soft); }
  .auto-pill.off { color: var(--muted); background: var(--hover); }
  .auto-pill.html { color: var(--accent); background: var(--accent-soft); }
  .auto-actions { display: flex; gap: 7px; flex: none; flex-wrap: wrap; justify-content: flex-end; }
  @media (max-width: 720px) {
    .auto-row { flex-direction: column; }
    .auto-actions { justify-content: flex-start; }
  }
`;

  const script = `<script>
(function () {
  var TOKEN = ${tokenJson};
  var AUTOS = ${autosJson};
  var DOW = ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"];
  var form = document.getElementById("auto-form");
  var listForm = document.getElementById("list-form");
  var listStatus = document.getElementById("list-status");
  var autoStatus = document.getElementById("auto-status");
  var editingId = null;

  function setStatus(box, msg, cls) {
    box.textContent = msg;
    box.className = "status" + (cls ? " " + cls : "");
  }

  function post(path, payload, btn, onDone, onFail) {
    if (btn) btn.disabled = true;
    fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Auth-Token": TOKEN },
      body: JSON.stringify(payload || {})
    })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (btn) btn.disabled = false;
        if (data.success) { if (onDone) onDone(data); return; }
        if (onFail) onFail(data);
        else setStatus(autoStatus, "Error: " + (data.error || "Unknown error"), "error");
      })
      .catch(function (err) {
        if (btn) btn.disabled = false;
        setStatus(autoStatus, "Error: " + err.message, "error");
      });
  }

  // --- Mailing lists ---
  if (listForm) {
    listForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var input = document.getElementById("list-name");
      var name = (input.value || "").trim();
      if (!name) return;
      post("/lists/add", { name: name }, document.getElementById("list-add-btn"),
        function () { location.reload(); },
        function (data) { setStatus(listStatus, "Error: " + (data.error || "Unknown error"), "error"); });
    });
  }

  document.addEventListener("click", function (e) {
    var el = e.target;
    if (!el || el.nodeType !== 1) return;

    if (el.classList.contains("list-del")) {
      e.preventDefault();
      if (!confirm("Delete this list and its members?")) return;
      post("/lists/remove", { id: Number(el.getAttribute("data-id")) }, el,
        function () { location.reload(); },
        function (data) { setStatus(listStatus, "Error: " + (data.error || "Unknown error"), "error"); });
      return;
    }

    if (el.classList.contains("member-del")) {
      e.preventDefault();
      post("/lists/members/remove", { id: Number(el.getAttribute("data-id")) }, el,
        function () { location.reload(); },
        function (data) { setStatus(listStatus, "Error: " + (data.error || "Unknown error"), "error"); });
      return;
    }

    if (el.classList.contains("members-add-btn")) {
      e.preventDefault();
      var details = el.closest(".mlist");
      var ta = details ? details.querySelector(".members-add") : null;
      var result = details ? details.querySelector(".members-result") : null;
      var emails = ta ? ta.value : "";
      if (!emails.trim()) { if (result) result.textContent = "Paste at least one address first."; return; }
      post("/lists/members/add", { list_id: Number(el.getAttribute("data-id")), emails: emails }, el,
        function (data) {
          var note = "Added " + data.added;
          if (data.duplicates) note += ", " + data.duplicates + " duplicate" + (data.duplicates === 1 ? "" : "s") + " skipped";
          if (data.invalid && data.invalid.length) note += " — invalid: " + data.invalid.join(", ");
          location.reload();
        },
        function (data) { if (result) result.textContent = data.error || "Could not add."; });
      return;
    }

    // --- Scheduled send row actions ---
    if (el.classList.contains("auto-run")) {
      e.preventDefault();
      var row = el.closest(".auto-row");
      var id = Number(row.getAttribute("data-id"));
      el.disabled = true;
      el.textContent = "Sending…";
      post("/automation/run", { id: id }, el, function (data) {
        el.disabled = false;
        el.textContent = "Run now";
        if (data.sent || data.failed) {
          var msg = "Run finished: sent " + data.sent + ", failed " + data.failed + ".";
          if (data.error) msg += " (" + data.error + ")";
          setStatus(autoStatus, msg, data.failed ? "error" : "success");
        } else {
          setStatus(autoStatus, "Nothing was sent: " + (data.error || "no recipients."), "error");
        }
      }, function () {
        el.disabled = false;
        el.textContent = "Run now";
      });
      return;
    }

    if (el.classList.contains("auto-toggle")) {
      e.preventDefault();
      var trow = el.closest(".auto-row");
      var tid = Number(trow.getAttribute("data-id"));
      var nowActive = el.getAttribute("data-active") === "1";
      post("/automation/update", { id: tid, active: nowActive ? 0 : 1 }, el,
        function () { location.reload(); },
        function (data) { setStatus(autoStatus, "Error: " + (data.error || "Unknown error"), "error"); });
      return;
    }

    if (el.classList.contains("auto-edit")) {
      e.preventDefault();
      var erow = el.closest(".auto-row");
      var eid = Number(erow.getAttribute("data-id"));
      for (var i = 0; i < AUTOS.length; i++) {
        if (Number(AUTOS[i].id) === eid) { fillForm(AUTOS[i]); break; }
      }
      return;
    }

    if (el.classList.contains("auto-del")) {
      e.preventDefault();
      var drow = el.closest(".auto-row");
      var did = Number(drow.getAttribute("data-id"));
      if (!confirm("Delete this scheduled send?")) return;
      post("/automation/remove", { id: did }, el,
        function () { location.reload(); },
        function (data) { setStatus(autoStatus, "Error: " + (data.error || "Unknown error"), "error"); });
      return;
    }
  });

  // --- Schedule form ---
  var targetSel = document.getElementById("auto-target");
  var customBox = document.getElementById("auto-custom");
  var freqSel = document.getElementById("auto-freq");
  var weekdaySel = document.getElementById("auto-weekday");
  var monthdayBox = document.getElementById("auto-monthday");
  var submitBtn = document.getElementById("auto-submit");
  var cancelBtn = document.getElementById("auto-cancel");

  function syncTarget() {
    var custom = !targetSel || targetSel.value === "__custom__";
    if (customBox) customBox.hidden = !custom;
  }
  function syncFreq() {
    if (!freqSel) return;
    var f = freqSel.value;
    if (weekdaySel) weekdaySel.hidden = f !== "weekly";
    if (monthdayBox) monthdayBox.hidden = f !== "monthly";
    var timeBox = document.getElementById("auto-time");
    var tzBox = document.getElementById("auto-tz");
    var ivRow = document.getElementById("interval-row");
    if (timeBox) timeBox.hidden = f === "interval";
    if (tzBox) tzBox.hidden = f === "interval";
    if (ivRow) ivRow.hidden = f !== "interval";
  }
  if (targetSel) targetSel.addEventListener("change", syncTarget);
  if (freqSel) freqSel.addEventListener("change", syncFreq);
  syncTarget();
  syncFreq();

  // Preselect the browser's own timezone when it is a known IANA zone
  // (added to the dropdown on the fly if it is not one of the choices).
  var tzSel = document.getElementById("auto-tz");
  try {
    var local = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (local && tzSel) {
      var has = false;
      for (var i = 0; i < tzSel.options.length; i++) {
        if (tzSel.options[i].value === local) { has = true; break; }
      }
      if (!has) {
        var opt = document.createElement("option");
        opt.value = local;
        opt.textContent = local;
        tzSel.insertBefore(opt, tzSel.options[1] || null);
      }
    }
  } catch (e) {}

  function fillForm(a) {
    editingId = a.id;
    document.getElementById("auto-name").value = a.name || "";
    if (a.list_id) {
      targetSel.value = "list:" + a.list_id;
    } else {
      targetSel.value = "__custom__";
      customBox.value = a.to_addresses || "";
    }
    syncTarget();
    document.getElementById("auto-subject").value = a.subject || "";
    document.getElementById("auto-ctype").value = a.content_type === "html" ? "html" : "text";
    document.getElementById("auto-body").value = a.body || "";
    document.getElementById("auto-from-name").value = a.from_name || "";
    document.getElementById("auto-from-local").value = a.from_local || "noreply";
    var domSel = document.getElementById("auto-from-domain");
    if (domSel && a.from_domain) domSel.value = a.from_domain;
    document.getElementById("auto-reply-to").value = a.reply_to || "";
    freqSel.value = a.freq || "weekly";
    if (a.weekday !== null && a.weekday !== undefined) weekdaySel.value = String(a.weekday);
    if (a.monthday !== null && a.monthday !== undefined) monthdayBox.value = String(a.monthday);
    if (freqSel.value === "interval") {
      var ivm = Number(a.interval_minutes) || 60;
      var iUnit = "1", iVal = ivm;
      if (ivm > 0 && ivm % 1440 === 0) { iUnit = "1440"; iVal = ivm / 1440; }
      else if (ivm > 0 && ivm % 60 === 0) { iUnit = "60"; iVal = ivm / 60; }
      document.getElementById("auto-interval-value").value = iVal;
      document.getElementById("auto-interval-unit").value = iUnit;
    }
    document.getElementById("auto-time").value = a.time || "09:00";
    tzSel.value = a.tz || "UTC";
    // Re-sync the field visibility: fillForm can run long after the page
    // loaded, and the frequency selects only re-sync on change events —
    // without this, editing a Monthly schedule showed Weekly's fields.
    syncFreq();
    document.getElementById("auto-active").checked = !!a.active;
    submitBtn.textContent = "Save changes";
    cancelBtn.hidden = false;
    setStatus(autoStatus, "Editing " + (a.name || "schedule") + " — the form above holds its values.", "");
    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function resetForm() {
    editingId = null;
    form.reset();
    submitBtn.textContent = "Create schedule";
    cancelBtn.hidden = true;
    syncTarget();
    syncFreq();
  }
  if (cancelBtn) cancelBtn.addEventListener("click", function () { resetForm(); setStatus(autoStatus, "", ""); });

  if (form) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var payload = {
        name: document.getElementById("auto-name").value,
        subject: document.getElementById("auto-subject").value,
        body: document.getElementById("auto-body").value,
        content_type: document.getElementById("auto-ctype").value,
        from_name: document.getElementById("auto-from-name").value,
        from_local: document.getElementById("auto-from-local").value,
        reply_to: document.getElementById("auto-reply-to").value,
        freq: freqSel.value,
        weekday: Number(weekdaySel.value),
        monthday: Number(monthdayBox.value),
        time: document.getElementById("auto-time").value,
        tz: tzSel.value,
        active: document.getElementById("auto-active").checked ? 1 : 0,
      };
      if (targetSel.value === "__custom__") {
        payload.list_id = null;
        payload.to_addresses = customBox.value;
      } else {
        payload.list_id = Number(String(targetSel.value).slice(4));
        payload.to_addresses = "";
      }
      if (freqSel.value === "interval") {
        payload.interval_minutes =
          Number(document.getElementById("auto-interval-value").value) *
          Number(document.getElementById("auto-interval-unit").value);
      }
      var domSel2 = document.getElementById("auto-from-domain");
      if (domSel2) payload.from_domain = domSel2.value;
      if (editingId !== null) payload.id = editingId;
      submitBtn.disabled = true;
      submitBtn.textContent = "Saving…";
      post(editingId === null ? "/automation/add" : "/automation/update", payload, submitBtn,
        function () { location.reload(); },
        function (data) {
          submitBtn.disabled = false;
          submitBtn.textContent = editingId === null ? "Create schedule" : "Save changes";
          setStatus(autoStatus, "Error: " + (data.error || "Unknown error"), "error");
        });
    });
  }
})();
</script>`;

  return renderShell({
    title: "Automation — Outbox",
    active: "automation",
    mailboxMode: true,
    sideNav: sideNav,
    uiTheme: prefs.theme,
    uiAccent: prefs.accent,
    token: token,
    domains: domains,
    showLogout: showLogout,
    width: "wide",
    content: content,
    extraCss: extraCss,
    script: script,
  });
}

// The /sent page: import and export sit together in the page head, the
// search form sits at the top of the card, then the message list. Plain
// HTML only — no inline script runs on this page.
// view: { q, status, filtered, totalMatches, notice, importError } — the
// last two carry the outcome shown after POST /sent/import.
function renderSentPage(rows, token, domains, showLogout, view, sideNav, prefs) {
  const v = view || { q: "", status: "", filtered: false, totalMatches: null, notice: null, importError: "" };
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";

  const items = rows.length
    ? rows
        .map(function (r) {
          const ok = r.status === "sent";
          const isHtml = r.content_type === "html";
          const attCount = Number(r.attachment_count || 0);
          const attPairs = [];
          if (r.attachment_files) {
            // Quadruples of id<US>filename<US>size<US>orig_filename, joined
            // by the same separator — the SQL builds them with char(31),
            // so the split must use the very same byte (0x1F).
            const parts = String(r.attachment_files).split(US);
            for (let i = 0; i + 3 < parts.length; i += 4) {
              attPairs.push({
                id: parts[i],
                name: parts[i + 1],
                size: Number(parts[i + 2]),
                orig: parts[i + 3],
              });
            }
          }
          const attLine = attPairs.length
            ? '<p><strong>Attachments:</strong> ' +
              attPairs
                .map(function (a) {
                  return '<a href="/attachments/' + encodeURIComponent(a.id) + tokenParam + '">' +
                    escapeHtml(a.name) + "</a> <span class=\"muted\">(" + humanBytes(a.size) + ")" +
                    (a.orig ? " — contains " + escapeHtml(a.orig) : "") + "</span>";
                })
                .join(", ") +
              "</p>"
            : "";
          return (
            '<details class="msg">' +
            "<summary>" +
            '<span class="dot ' + (ok ? "ok" : "fail") + '"></span>' +
            "<strong>" + escapeHtml(r.subject || "") + "</strong>" +
            '<span class="meta">to ' + escapeHtml(r.to_addresses || "") +
            (isHtml ? " &middot; HTML" : "") +
            (r.source === "automation" ? " &middot; Scheduled" : "") +
            (attCount ? " &middot; " + attCount + " attachment" + (attCount === 1 ? "" : "s") : "") +
            " &middot; " + escapeHtml(r.created_at || "") + " UTC</span>" +
            "</summary>" +
            '<div class="msg-body">' +
            "<p><strong>From:</strong> " + escapeHtml(r.from_address || "") + "</p>" +
            (r.cc_addresses ? "<p><strong>Cc:</strong> " + escapeHtml(r.cc_addresses) + "</p>" : "") +
            (r.bcc_addresses ? "<p><strong>Bcc:</strong> " + escapeHtml(r.bcc_addresses) + "</p>" : "") +
            (r.reply_to ? "<p><strong>Reply-To:</strong> " + escapeHtml(r.reply_to) + "</p>" : "") +
            (r.resend_id ? "<p><strong>Resend ID:</strong> " + escapeHtml(r.resend_id) + "</p>" : "") +
            (r.delivery_status ? "<p><strong>Delivery:</strong> " + escapeHtml(r.delivery_status) + "</p>" : "") +
            attLine +
            (!ok && r.error ? '<p class="err"><strong>Error:</strong> ' + escapeHtml(r.error) + "</p>" : "") +
            (isHtml
              ? '<iframe class="preview" sandbox="" srcdoc="' + escapeHtml(r.body || "") + '"></iframe>' +
                '<details class="src"><summary>Source</summary>' +
                '<pre class="body">' + escapeHtml(r.body || "") + "</pre></details>"
              : '<pre class="body">' + escapeHtml(r.body || "") + "</pre>") +
            "</div></details>"
          );
        })
        .join("")
    : '<p class="muted">' + (v.filtered ? "No messages match this search." : "No messages sent yet.") + "</p>";

  const matches = v.totalMatches === null ? rows.length : v.totalMatches;
  const sub = v.filtered
    ? "Found " + matches + " matching message" + (matches === 1 ? "" : "s") +
      (matches > rows.length ? " — showing the newest 200." : ".")
    : "Last " + rows.length + " message" + (rows.length === 1 ? "" : "s") + " (most recent first).";

  // Import lives right beside Export: the file input is visually hidden but
  // stays keyboard-reachable (the button keeps the focus outline via
  // :focus-within); clicking "Import CSV" opens the picker directly and
  // picking a file submits the form at once — a single inline onchange
  // attribute, so this page still ships no script block. The action carries
  // ?token= because a multipart upload cannot send the X-Auth-Token header.
  const importForm =
    '<form class="import-form" method="post" action="/sent/import' + tokenParam + '" ' +
    'enctype="multipart/form-data">' +
    '<input id="import-csv" type="file" name="csv" accept=".csv,text/csv" ' +
    'aria-label="CSV file to import" ' +
    'onchange="if (this.files.length) this.form.submit()">' +
    '<label for="import-csv" class="btn ghost small" ' +
    'title="Import a CSV in the export format — identical records are skipped, differing rows are added.">' +
    "Import CSV</label>" +
    "</form>";

  const filterForm =
    '<form class="filter-form" method="GET" action="/sent">' +
    (token ? '<input type="hidden" name="token" value="' + escapeHtml(token) + '">' : "") +
    '<input type="search" name="q" value="' + escapeHtml(v.q) + '" placeholder="Search subject, body, addresses, error..." aria-label="Search sent messages">' +
    '<select name="status" aria-label="Filter by status">' +
    '<option value=""' + (v.status === "" ? " selected" : "") + ">All</option>" +
    '<option value="sent"' + (v.status === "sent" ? " selected" : "") + ">Sent</option>" +
    '<option value="failed"' + (v.status === "failed" ? " selected" : "") + ">Failed</option>" +
    "</select>" +
    '<button type="submit" class="btn small">Search</button>' +
    (v.filtered ? '<a class="btn ghost small" href="/sent' + tokenParam + '">Clear</a>' : "") +
    "</form>";

  let banner = "";
  if (v.importError) {
    banner =
      '<div class="import-notice bad"><strong>Import failed:</strong> ' +
      escapeHtml(v.importError) + "</div>";
  } else if (v.notice) {
    const n = v.notice;
    const parts = [];
    if (n.imported) parts.push(n.imported + " added");
    if (n.skipped) parts.push(n.skipped + " duplicate" + (n.skipped === 1 ? "" : "s") + " skipped");
    if (n.invalid) parts.push(n.invalid + " invalid");
    banner =
      '<div class="import-notice' + (n.invalid ? " bad" : "") + '"><strong>Import finished:</strong> ' +
      escapeHtml(parts.length ? parts.join(", ") : "nothing to add") + "." +
      (n.errs ? '<div class="reasons">' + escapeHtml(n.errs) + "</div>" : "") +
      "</div>";
  }

  const content =
    '<div class="page-head"><div class="head-row">' +
    '<div><h1>Sent messages</h1><p class="sub">' + sub + "</p></div>" +
    '<div class="head-actions">' +
    importForm +
    '<a class="btn ghost small" href="/sent/export' + tokenParam + '">Export CSV</a>' +
    "</div></div></div>" +
    '<div class="card">' +
    banner +
    filterForm +
    items +
    "</div>";

  const extraCss = `
  .head-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
  .head-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .import-form { display: flex; align-items: center; gap: 0; }
  .import-form input[type="file"] {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
    border: 0;
  }
  .import-form label { display: inline-block; margin: 0; }
  .import-form:focus-within label { outline: 2px solid var(--focus); outline-offset: 2px; }
  .msg-body a { color: var(--fg); font-weight: 600; }
  .msg-body a:hover { color: var(--muted); }
  .filter-form { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 0 0 16px; }
  .filter-form input[type="search"] { flex: 1 1 200px; min-width: 0; }
  .filter-form select { flex: 0 0 auto; width: auto; cursor: pointer; }
  .filter-form .btn { flex: none; }
  .import-notice {
    border: 1px solid var(--ok);
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 13.5px;
    margin: 0 0 16px;
  }
  .import-notice.bad { border-color: var(--err); }
  .import-notice .reasons { color: var(--muted); font-size: 12.5px; margin-top: 4px; overflow-wrap: anywhere; }
  .msg { border-bottom: 1px solid var(--border); padding: 12px 0; }
  .msg:last-of-type { border-bottom: none; }
  .msg summary { cursor: pointer; list-style: none; display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; }
  .msg summary::-webkit-details-marker { display: none; }
  .dot { width: 9px; height: 9px; border-radius: 50%; flex: none; align-self: center; }
  .dot.ok { background: var(--ok); }
  .dot.fail { background: var(--err); }
  .meta { color: var(--muted); font-size: 12.5px; width: 100%; margin-left: 17px; }
  .msg-body { margin: 12px 0 4px 17px; font-size: 14px; }
  .msg-body p { margin: 4px 0; }
  .msg-body .err { color: var(--err); }
  /* Rendered email previews stay white in both themes (see compose page). */
  iframe.preview {
    width: 100%;
    height: 240px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #ffffff;
    margin: 10px 0 0;
    display: block;
  }
  details.src { margin-top: 10px; }
  details.src summary { cursor: pointer; font-size: 13px; color: var(--muted); user-select: none; }
  details.src summary:hover { color: var(--fg); }
  pre.body {
    white-space: pre-wrap;
    word-wrap: break-word;
    font: inherit;
    background: var(--code-bg);
    border: 1px solid var(--code-border);
    border-radius: 8px;
    padding: 12px;
    margin: 10px 0 0;
  }
`;

  return renderShell({
    title: "Sent Messages — Outbox",
    active: "sent",
    mailboxMode: true,
    sideNav: sideNav,
    uiTheme: prefs.theme,
    uiAccent: prefs.accent,
    token: token,
    domains: domains,
    showLogout: showLogout,
    content: content,
    extraCss: extraCss,
    script: "",
  });
}

function renderUsagePage(stats, token, domains, showLogout, storage, sideNav, prefs) {
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");

  const isResend = stats.source === "resend";

  const cards = (stats.cards || [])
    .map(function (c) {
      return (
        '<div class="stat"><div class="num' + (c.bad ? " bad" : "") + '">' + c.num +
        '</div><div class="lbl">' + escapeHtml(c.lbl) + "</div></div>"
      );
    })
    .join("");

  const maxCount = Math.max.apply(
    null,
    [1].concat((stats.perDay || []).map(function (d) { return d.count; }))
  );
  const bars = (stats.perDay || [])
    .map(function (d) {
      const totalH = Math.max(2, Math.round((d.count / maxCount) * 90));
      const failH = d.count > 0 ? Math.round((d.failed / d.count) * totalH) : 0;
      const tip = d.count + " sent" + (d.failed ? ", " + d.failed + " failed" : "");
      return (
        '<div class="bar-col" title="' + escapeHtml(tip) + '">' +
        '<span class="bar-num">' + d.count + "</span>" +
        '<div class="bar" style="height:' + totalH + 'px">' +
        (failH > 0 ? '<div class="bar-fail" style="height:' + Math.max(failH, 3) + 'px"></div>' : "") +
        "</div>" +
        '<span class="bar-label">' + escapeHtml(d.day.slice(5)) + "</span></div>"
      );
    })
    .join("");

  const pillCls = { delivered: "ok", bounce: "fail", bounced: "fail", complained: "fail", rejected: "fail", deferred: "fail" };
  const pills = (stats.delivery || []).length
    ? (stats.delivery || [])
        .map(function (d) {
          return (
            '<span class="pill ' + (pillCls[d.s] || "") + '">' +
            escapeHtml(d.s) + " &middot; " + d.c + "</span>"
          );
        })
        .join("")
    : '<span class="muted">No delivery data available yet.</span>';

  const topRec = (stats.topRecipients || []).length
    ? '<ol class="top">' +
      (stats.topRecipients || [])
        .map(function (r) {
          return "<li><span>" + escapeHtml(r[0]) + '</span><span class="muted">' + r[1] + "</span></li>";
        })
        .join("") +
      "</ol>"
    : '<span class="muted">No recipients yet.</span>';

  const sub = isResend
    ? "Live from Resend"
    : "Local database stats (Resend was unreachable).";

  // Storage meter: how much of the Neon database is still free. The used
  // number is the real on-disk size from pg_database_size, otherwise the
  // data estimate (attachments + message text). The limit it divides by
  // is whatever was saved in the Size limit field below — stored in the
  // settings table, not a variable.
  let storageCard = "";
  if (storage) {
    const used = storage.dbBytes !== null ? storage.dbBytes : storage.attachmentBytes + storage.textBytes;
    const pct = Math.max(0, Math.min(100, (used / storage.capBytes) * 100));
    const pctText = pct >= 10 ? Math.round(pct) + "%" : pct.toFixed(1) + "%";
    const free = Math.max(0, storage.capBytes - used);
    const source = storage.dbBytes !== null
      ? "the actual database file"
      : "attachment bytes (" + humanBytes(storage.attachmentBytes) + ") plus message text (" + humanBytes(storage.textBytes) + ")";
    const capMb = Math.round(storage.capBytes / 1048576);
    storageCard =
      '<div class="card storage-card">' +
      "<h2>Database storage</h2>" +
      '<div class="storage-line"><strong>' + humanBytes(used) + " used</strong> (" + pctText + ") of " +
      humanBytes(storage.capBytes) + " — <strong>" + humanBytes(free) + " free</strong></div>" +
      '<div class="meter" role="img" aria-label="Database ' + pctText + ' full">' +
      '<div class="meter-fill' + (pct >= 90 ? " bad" : "") + '" style="width:' + Math.max(pct, 0.5) + '%"></div></div>' +
      '<p class="muted">' + storage.files + " attachment" + (storage.files === 1 ? "" : "s") +
      " stored. Measured from " + source + ".</p>" +
      '<div class="cap-form">' +
      '<label for="db-cap">Size limit</label>' +
      '<div class="cap-row">' +
      '<input id="db-cap" type="text" inputmode="decimal" autocomplete="off" spellcheck="false"' +
      ' placeholder="e.g. 500 MB"' +
      (storage.capIsDefault ? "" : ' value="' + capMb + ' MB"') + ">" +
      '<button id="cap-btn" type="button" class="btn small">Save limit</button>' +
      "</div>" +
      '<p class="muted">Set the limit to match your Neon plan — the free plan stores 0.5 GB, paid plans ' +
      "more. Accepts MB or GB (\"500 MB\", \"10 GB\"); a number alone is megabytes. Saving an empty " +
      "field goes back to the default (" + humanBytes(DEFAULT_DB_CAP_BYTES) + ").</p>" +
      '<div class="status" id="cap-status"></div>' +
      "</div>" +
      "</div>";
  }

  const content =
    '<div class="page-head"><h1>API key usage</h1><p class="sub">' + sub + "</p></div>" +
    (stats.warning ? '<div class="warn">' + escapeHtml(stats.warning) + "</div>" : "") +
    (stats.note ? '<p class="muted">' + escapeHtml(stats.note) + "</p>" : "") +
    '<div class="stat-grid">' + cards + "</div>" +
    '<div class="card">' +
    "<h2>Last 14 days</h2>" +
    '<div class="chart-scroll"><div class="chart">' + bars + "</div></div>" +
    '<p class="muted">Hover a bar for details. Dates are MM-DD (UTC).</p>' +
    "</div>" +
    '<div class="grid-2">' +
    '<div class="card">' +
    "<h2>Delivery status</h2>" +
    "<div>" + pills + "</div>" +
    '<div class="sync-row">' +
    '<button id="refresh-btn" type="button" class="btn small">Refresh from Resend</button>' +
    "</div>" +
    "</div>" +
    '<div class="card">' +
    "<h2>Top recipients</h2>" +
    topRec +
    "</div>" +
    "</div>" +
    storageCard;

  const extraCss = `
  .stat-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }
  .stat {
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 12px;
    text-align: center;
    background: var(--card);
    box-shadow: var(--shadow);
  }
  .stat .num { font-size: 24px; font-weight: 700; }
  .stat .num.bad { color: var(--err); }
  .stat .lbl { font-size: 11.5px; color: var(--muted); margin-top: 2px; }

  .chart-scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; }
  .chart { display: flex; gap: 6px; align-items: flex-end; margin-top: 8px; min-width: 480px; }
  .bar-col { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; min-width: 0; }
  .bar-num { font-size: 10px; color: var(--muted); margin-bottom: 2px; }
  .bar { position: relative; width: 100%; max-width: 30px; background: var(--chart-bar); border-radius: 3px 3px 0 0; }
  .bar-fail { position: absolute; bottom: 0; left: 0; width: 100%; background: var(--err); }
  .bar-label { font-size: 10px; color: var(--muted); margin-top: 4px; }

  .pill {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    margin: 0 6px 6px 0;
    background: var(--hover);
    color: var(--fg);
  }
  .pill.ok { background: var(--ok-soft); color: var(--ok); }
  .pill.fail { background: var(--err-soft); color: var(--err); }

  ol.top { margin: 0; padding: 0; list-style: none; counter-reset: rec; }
  ol.top li {
    counter-increment: rec;
    display: flex;
    justify-content: space-between;
    gap: 12px;
    padding: 6px 0;
    border-bottom: 1px solid var(--border);
    font-size: 14px;
  }
  ol.top li:last-child { border-bottom: none; }
  ol.top li::before { content: counter(rec); color: var(--muted); font-size: 12px; min-width: 14px; padding-top: 2px; }

  .sync-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 12px; }

  .storage-card { margin-top: 16px; }
  .storage-line { font-size: 14px; margin: 2px 0 10px; }
  .meter { height: 8px; background: var(--border); border-radius: 999px; overflow: hidden; }
  .meter-fill { height: 100%; background: var(--chart-bar); border-radius: 999px; }
  .meter-fill.bad { background: var(--err); }

  .cap-form { margin-top: 16px; }
  .cap-form label { margin: 0 0 6px; }
  .cap-row { display: flex; gap: 8px; }
  .cap-row input { flex: 1; min-width: 0; }
  .cap-row .btn { flex: none; }
  .cap-form .status { margin-top: 8px; min-height: 0; }
`;

  const script = `<script>
(function () {
  var TOKEN = ${tokenJson};
  var btn = document.getElementById("refresh-btn");
  btn.addEventListener("click", function () {
    btn.disabled = true;
    btn.textContent = "Refreshing...";
    fetch("/usage/sync", { method: "POST", headers: { "X-Auth-Token": TOKEN } })
      .then(function () { location.reload(); })
      .catch(function () { location.reload(); });
  });

  // The Size limit field: saving stores the value in the settings table
  // (as megabytes) and reloads so the meter re-renders with it; saving an
  // empty field removes the stored limit.
  var capInput = document.getElementById("db-cap");
  var capBtn = document.getElementById("cap-btn");
  var capStatus = document.getElementById("cap-status");
  if (capBtn && capInput) {
    capBtn.addEventListener("click", saveCap);
    capInput.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); saveCap(); }
    });
  }

  function saveCap() {
    capBtn.disabled = true;
    capBtn.textContent = "Saving...";
    capStatus.textContent = "";
    capStatus.className = "status";
    fetch("/usage/cap", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Auth-Token": TOKEN },
      body: JSON.stringify({ cap: capInput.value })
    })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (data.success) { location.reload(); return; }
        capBtn.disabled = false;
        capBtn.textContent = "Save limit";
        capStatus.textContent = "Error: " + (data.error || "Unknown error");
        capStatus.className = "status error";
      })
      .catch(function (err) {
        capBtn.disabled = false;
        capBtn.textContent = "Save limit";
        capStatus.textContent = "Error: " + err.message;
        capStatus.className = "status error";
      });
  }
})();
</script>`;

  return renderShell({
    title: "API Usage — Outbox",
    active: "usage",
    mailboxMode: true,
    sideNav: sideNav,
    uiTheme: prefs.theme,
    uiAccent: prefs.accent,
    token: token,
    domains: domains,
    showLogout: showLogout,
    width: "wide",
    content: content,
    extraCss: extraCss,
    script: script,
  });
}

// --- Embedded postal-mime v4.3.1 (vendored, MIT license) -----------------
// Parses raw inbound MIME into structured messages (headers, text, html,
// attachment metadata) inside the Worker runtime. Bundled into this single
// file with esbuild from npm postal-mime@4.3.1 so the one-file deploy
// model holds. The whole library lives in an IIFE so its internal helpers
// (escapeHtml and friends) can never collide with the Worker's own.
// https://github.com/niclas-nickchen/postal-mime · MIT
const PostalMime = (function () {
// node_modules/postal-mime/dist/esm/decode-strings.js
var textEncoder = new TextEncoder();
var isWsp = (c) => c === 32 || c === 9;
var base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var base64Lookup = new Uint8Array(256);
for (let i = 0; i < base64Chars.length; i++) {
  base64Lookup[base64Chars.charCodeAt(i)] = i;
}
function decodeBase64(base64) {
  let len = base64.length;
  while (len > 0 && base64.charAt(len - 1) === "=") {
    len--;
  }
  if (len % 4 === 1) {
    len--;
  }
  const remainder = len % 4;
  const bufferLength = Math.floor(len / 4) * 3 + (remainder ? remainder - 1 : 0);
  const arrayBuffer = new ArrayBuffer(bufferLength);
  const bytes = new Uint8Array(arrayBuffer);
  let p = 0;
  for (let i = 0; i < len; i += 4) {
    let encoded1 = base64Lookup[base64.charCodeAt(i)];
    let encoded2 = base64Lookup[base64.charCodeAt(i + 1)];
    let encoded3 = base64Lookup[base64.charCodeAt(i + 2)];
    let encoded4 = base64Lookup[base64.charCodeAt(i + 3)];
    bytes[p++] = encoded1 << 2 | encoded2 >> 4;
    if (p < bufferLength) {
      bytes[p++] = (encoded2 & 15) << 4 | encoded3 >> 2;
    }
    if (p < bufferLength) {
      bytes[p++] = (encoded3 & 3) << 6 | encoded4 & 63;
    }
  }
  return arrayBuffer;
}
var charsetAliases = /* @__PURE__ */ new Map([
  // Hebrew. The logical and explicit ordering variants share the iso-8859-8 index.
  ["iso88598i", "iso-8859-8"],
  ["iso88598e", "iso-8859-8"],
  // Japanese. WHATWG shift_jis is the Windows-31J index, so cp932 text decodes
  // identically, including the NEC and IBM extension rows.
  ["shiftjis", "shift_jis"],
  ["windows31j", "shift_jis"],
  ["mskanji", "shift_jis"],
  ["eucjp", "euc-jp"],
  // ISO-2022-JP, including the -1 / -2 supersets. Escape sequences outside plain
  // ISO-2022-JP (JIS X 0212, the non-Japanese G2 sets, and the SO/SI katakana shifts
  // cp50222 uses) decode to replacement characters, but the Japanese text around them
  // still comes out right.
  ["iso2022jp", "iso-2022-jp"],
  ["iso2022jp1", "iso-2022-jp"],
  ["iso2022jp2", "iso-2022-jp"],
  ["junet", "iso-2022-jp"],
  // Korean. The WHATWG euc-kr index is the extended cp949 / UHC index.
  ["euckr", "euc-kr"],
  ["uhc", "euc-kr"],
  // Thai.
  ["tis620", "windows-874"]
]);
var codePageAliases = /* @__PURE__ */ new Map([
  ["932", "shift_jis"],
  ["936", "gbk"],
  ["949", "euc-kr"],
  ["950", "big5"],
  ["874", "windows-874"],
  // Microsoft's EUC-JP and ISO-2022-JP variants. euc-jp and iso-2022-jp cover
  // everything they can express.
  ["51932", "euc-jp"],
  ["50220", "iso-2022-jp"],
  ["50221", "iso-2022-jp"],
  ["50222", "iso-2022-jp"]
]);
var codePagePattern = /^(?:cp|windows|ms|ibm)(\d+)$/;
function normalizeCharset(charset) {
  return charset.replace(/^(?:x-ms-|x-|cs)/, "").replace(/[\s._-]+/g, "");
}
var ENCODING_LABELS = new Set([
  // UTF-8
  "unicode-1-1-utf-8 unicode11utf8 unicode20utf8 utf-8 utf8 x-unicode20utf8",
  // IBM866
  "866 cp866 csibm866 ibm866",
  // ISO-8859-2
  "csisolatin2 iso-8859-2 iso-ir-101 iso8859-2 iso88592 iso_8859-2 iso_8859-2:1987 l2 latin2",
  // ISO-8859-3
  "csisolatin3 iso-8859-3 iso-ir-109 iso8859-3 iso88593 iso_8859-3 iso_8859-3:1988 l3 latin3",
  // ISO-8859-4
  "csisolatin4 iso-8859-4 iso-ir-110 iso8859-4 iso88594 iso_8859-4 iso_8859-4:1988 l4 latin4",
  // ISO-8859-5
  "csisolatincyrillic cyrillic iso-8859-5 iso-ir-144 iso8859-5 iso88595 iso_8859-5 iso_8859-5:1988",
  // ISO-8859-6
  "arabic asmo-708 csiso88596e csiso88596i csisolatinarabic ecma-114 iso-8859-6 iso-8859-6-e",
  "iso-8859-6-i iso-ir-127 iso8859-6 iso88596 iso_8859-6 iso_8859-6:1987",
  // ISO-8859-7
  "csisolatingreek ecma-118 elot_928 greek greek8 iso-8859-7 iso-ir-126 iso8859-7 iso88597 iso_8859-7",
  "iso_8859-7:1987 sun_eu_greek",
  // ISO-8859-8
  "csiso88598e csisolatinhebrew hebrew iso-8859-8 iso-8859-8-e iso-ir-138 iso8859-8 iso88598 iso_8859-8",
  "iso_8859-8:1988 visual",
  // ISO-8859-8-I
  "csiso88598i iso-8859-8-i logical",
  // ISO-8859-10
  "csisolatin6 iso-8859-10 iso-ir-157 iso8859-10 iso885910 l6 latin6",
  // ISO-8859-13
  "iso-8859-13 iso8859-13 iso885913",
  // ISO-8859-14
  "iso-8859-14 iso8859-14 iso885914",
  // ISO-8859-15
  "csisolatin9 iso-8859-15 iso8859-15 iso885915 iso_8859-15 l9",
  // ISO-8859-16
  "iso-8859-16",
  // KOI8-R
  "cskoi8r koi koi8 koi8-r koi8_r",
  // KOI8-U
  "koi8-ru koi8-u",
  // macintosh
  "csmacintosh mac macintosh x-mac-roman",
  // windows-874
  "dos-874 iso-8859-11 iso8859-11 iso885911 tis-620 windows-874",
  // windows-1250
  "cp1250 windows-1250 x-cp1250",
  // windows-1251
  "cp1251 windows-1251 x-cp1251",
  // windows-1252
  "ansi_x3.4-1968 ascii cp1252 cp819 csisolatin1 ibm819 iso-8859-1 iso-ir-100 iso8859-1 iso88591",
  "iso_8859-1 iso_8859-1:1987 l1 latin1 us-ascii windows-1252 x-cp1252",
  // windows-1253
  "cp1253 windows-1253 x-cp1253",
  // windows-1254
  "cp1254 csisolatin5 iso-8859-9 iso-ir-148 iso8859-9 iso88599 iso_8859-9 iso_8859-9:1989 l5 latin5",
  "windows-1254 x-cp1254",
  // windows-1255
  "cp1255 windows-1255 x-cp1255",
  // windows-1256
  "cp1256 windows-1256 x-cp1256",
  // windows-1257
  "cp1257 windows-1257 x-cp1257",
  // windows-1258
  "cp1258 windows-1258 x-cp1258",
  // x-mac-cyrillic
  "x-mac-cyrillic x-mac-ukrainian",
  // GBK
  "chinese csgb2312 csiso58gb231280 gb2312 gb_2312 gb_2312-80 gbk iso-ir-58 x-gbk",
  // gb18030
  "gb18030",
  // Big5
  "big5 big5-hkscs cn-big5 csbig5 x-x-big5",
  // EUC-JP
  "cseucpkdfmtjapanese euc-jp x-euc-jp",
  // ISO-2022-JP
  "csiso2022jp iso-2022-jp",
  // Shift_JIS
  "csshiftjis ms932 ms_kanji shift-jis shift_jis sjis windows-31j x-sjis",
  // EUC-KR
  "cseuckr csksc56011987 euc-kr iso-ir-149 korean ks_c_5601-1987 ks_c_5601-1989 ksc5601 ksc_5601",
  "windows-949",
  // replacement
  "csiso2022kr hz-gb-2312 iso-2022-cn iso-2022-cn-ext iso-2022-kr replacement",
  // x-user-defined
  "x-user-defined"
].join(" ").split(" "));
var REPLACEMENT_LABELS = /* @__PURE__ */ new Set([
  "csiso2022kr",
  "hz-gb-2312",
  "iso-2022-cn",
  "iso-2022-cn-ext",
  "iso-2022-kr",
  "replacement"
]);
var replacementDecoder = {
  encoding: "replacement",
  decode: (input) => input && input.byteLength ? "\uFFFD" : ""
};
var UTF16_LABELS = /* @__PURE__ */ new Map([
  ["utf-16", "utf-16"],
  ["utf16", "utf-16"],
  ["utf_16", "utf-16"],
  ["utf-16le", "utf-16le"],
  ["utf-16be", "utf-16be"]
]);
function resolveLabel(charset) {
  charset = (charset || "utf8").trim().toLowerCase();
  if (ENCODING_LABELS.has(charset)) {
    return charset;
  }
  const utf16 = UTF16_LABELS.get(charset);
  if (utf16) {
    return utf16;
  }
  const normalized = normalizeCharset(charset);
  const codePage = normalized.match(codePagePattern);
  const alias = codePage && codePageAliases.get(codePage[1]) || charsetAliases.get(normalized) || normalized;
  return ENCODING_LABELS.has(alias) ? alias : null;
}
var decoders = /* @__PURE__ */ new Map();
function tryDecoder(label) {
  if (REPLACEMENT_LABELS.has(label)) {
    return replacementDecoder;
  }
  let decoder = decoders.get(label);
  if (decoder === void 0) {
    decoder = null;
    try {
      decoder = new TextDecoder(label);
    } catch {
    }
    decoders.set(label, decoder);
  }
  return decoder;
}
var utf8Decoder = new TextDecoder();
function findDecoder(charset) {
  const label = resolveLabel(charset);
  return label ? tryDecoder(label) : null;
}
function getDecoder(charset) {
  return findDecoder(charset) || tryDecoder("windows-1252") || utf8Decoder;
}
var UTF16_ENCODINGS = /* @__PURE__ */ new Set(["utf-16le", "utf-16be"]);
var UTF16_UNORDERED_LABELS = /* @__PURE__ */ new Set(["utf-16"]);
function bomByteOrder(bytes) {
  if (bytes[0] === 254 && bytes[1] === 255) {
    return "utf-16be";
  }
  if (bytes[0] === 255 && bytes[1] === 254) {
    return "utf-16le";
  }
  return null;
}
function isUtf8(bytes) {
  for (let i = 0; i < bytes.length; ) {
    const lead = bytes[i];
    if (lead < 128) {
      i++;
      continue;
    }
    let count;
    if (lead >= 194 && lead <= 223) {
      count = 1;
    } else if (lead >= 224 && lead <= 239) {
      count = 2;
    } else if (lead >= 240 && lead <= 244) {
      count = 3;
    } else {
      return false;
    }
    if (i + count >= bytes.length) {
      return false;
    }
    const second = bytes[i + 1];
    const min = lead === 224 ? 160 : lead === 240 ? 144 : 128;
    const max = lead === 237 ? 159 : lead === 244 ? 143 : 191;
    if (second < min || second > max) {
      return false;
    }
    for (let k = 2; k <= count; k++) {
      if ((bytes[i + k] & 192) !== 128) {
        return false;
      }
    }
    i += count + 1;
  }
  return true;
}
function decodeUtf8OrWindows1252(bytes, utf8 = utf8Decoder) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return isUtf8(view) ? utf8.decode(view) : getDecoder("windows-1252").decode(view);
}
function decodeCharset(bytes, charset) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const label = resolveLabel(charset);
  let decoder = label ? tryDecoder(label) : null;
  if (label && UTF16_UNORDERED_LABELS.has(label)) {
    const order = bomByteOrder(view);
    decoder = order && tryDecoder(order) || decoder;
  }
  return decoder ? decoder.decode(view) : decodeUtf8OrWindows1252(view);
}
var META_PRESCAN_BYTES = 1024;
var CHARSET_ATTRIBUTE = /charset\s*=\s*["']?\s*([^\s"';>]+)/;
function sniffHtmlCharset(bytes) {
  const head = utf8Decoder.decode(bytes.subarray(0, META_PRESCAN_BYTES)).toLowerCase();
  let pos = 0;
  while ((pos = head.indexOf("<meta", pos)) >= 0) {
    let end = head.indexOf(">", pos);
    if (end < 0) {
      end = head.length;
    }
    const match2 = CHARSET_ATTRIBUTE.exec(head.slice(pos, end));
    if (match2) {
      return match2[1];
    }
    pos = end;
  }
  return null;
}
function decodeText(bytes, charset, html) {
  const view = new Uint8Array(bytes);
  if (charset) {
    return decodeCharset(view, charset);
  }
  const sniffed = html ? sniffHtmlCharset(view) : null;
  const decoder = sniffed ? findDecoder(sniffed) : null;
  if (!decoder || UTF16_ENCODINGS.has(decoder.encoding)) {
    return decodeUtf8OrWindows1252(view);
  }
  return (decoder.encoding === "x-user-defined" ? getDecoder("windows-1252") : decoder).decode(view);
}
async function blobToArrayBuffer(blob) {
  if ("arrayBuffer" in blob) {
    return await blob.arrayBuffer();
  }
  const fr = new FileReader();
  return new Promise((resolve, reject) => {
    fr.onload = () => {
      resolve(fr.result);
    };
    fr.onerror = () => {
      reject(fr.error);
    };
    fr.readAsArrayBuffer(blob);
  });
}
function hexNibble(c) {
  if (c >= 48 && c <= 57) {
    return c - 48;
  }
  if (c >= 97 && c <= 102) {
    return c - 97 + 10;
  }
  if (c >= 65 && c <= 70) {
    return c - 65 + 10;
  }
  return -1;
}
function foldLineBreaks(str) {
  return str.replace(/[\r\n]+/g, " ");
}
function decodeWord(charset, encoding, str) {
  let splitPos = charset.indexOf("*");
  if (splitPos >= 0) {
    charset = charset.slice(0, splitPos);
  }
  encoding = encoding.toUpperCase();
  let byteStr;
  if (encoding === "Q") {
    str = str.replace(/=\s+([0-9a-fA-F])/g, "=$1").replace(/[_\s]/g, " ");
    let buf = textEncoder.encode(str);
    let encodedBytes = [];
    for (let i = 0, len = buf.length; i < len; i++) {
      let c = buf[i];
      if (i <= len - 2 && c === 61) {
        let high = hexNibble(buf[i + 1]);
        let low = hexNibble(buf[i + 2]);
        if (high >= 0 && low >= 0) {
          encodedBytes.push(high << 4 | low);
          i += 2;
          continue;
        }
      }
      encodedBytes.push(c);
    }
    byteStr = new ArrayBuffer(encodedBytes.length);
    let dataView = new DataView(byteStr);
    for (let i = 0, len = encodedBytes.length; i < len; i++) {
      dataView.setUint8(i, encodedBytes[i]);
    }
  } else if (encoding === "B") {
    byteStr = decodeBase64(str.replace(/[^a-zA-Z0-9\+\/=]+/g, ""));
  } else {
    byteStr = textEncoder.encode(str);
  }
  return foldLineBreaks(decodeCharset(byteStr, charset));
}
var ENCODED_WORD_PATTERN = "=\\?([^?\\s]+)\\?([QqBb])\\?([^?]*)\\?=";
var ENCODED_WORD_REGEX = new RegExp(ENCODED_WORD_PATTERN, "g");
var WORD_SEPARATOR_REGEX = /^[ \t\r\n]+$/;
var ENCODED_WORDS_ONLY_REGEX = new RegExp(`^(?:${ENCODED_WORD_PATTERN}\\s*)+$`);
function isEncodedWordsOnly(str) {
  return ENCODED_WORDS_ONLY_REGEX.test(str);
}
function splitEncodedWords(str) {
  const tokens = [];
  ENCODED_WORD_REGEX.lastIndex = 0;
  let pos = 0;
  let match2;
  while (match2 = ENCODED_WORD_REGEX.exec(str)) {
    if (match2.index > pos) {
      tokens.push({ text: str.substring(pos, match2.index) });
    }
    tokens.push({ charset: match2[1], encoding: match2[2], encodedText: match2[3] });
    pos = match2.index + match2[0].length;
  }
  if (pos < str.length) {
    tokens.push({ text: str.substring(pos) });
  }
  return tokens;
}
function canJoinWords(left, right) {
  const encoding = left.encoding.toUpperCase();
  if (left.charset !== right.charset || encoding !== right.encoding.toUpperCase()) {
    return false;
  }
  if (encoding === "B") {
    return left.encodedText.length % 4 === 0 && !left.padded;
  }
  return true;
}
function renderTokens(tokens, joinWords) {
  let result = "";
  let pending = null;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.text !== void 0) {
      const nextToken = tokens[i + 1];
      if (pending && nextToken && nextToken.text === void 0 && WORD_SEPARATOR_REGEX.test(token.text)) {
        continue;
      }
      if (pending) {
        result += decodeWord(pending.charset, pending.encoding, pending.encodedText);
        pending = null;
      }
      result += token.text;
      continue;
    }
    if (pending && joinWords && canJoinWords(pending, token)) {
      pending.encodedText += token.encodedText;
      pending.padded = token.encodedText.endsWith("=");
      continue;
    }
    if (pending) {
      result += decodeWord(pending.charset, pending.encoding, pending.encodedText);
    }
    pending = {
      charset: token.charset,
      encoding: token.encoding,
      encodedText: token.encodedText,
      padded: token.encodedText.endsWith("=")
    };
  }
  if (pending) {
    result += decodeWord(pending.charset, pending.encoding, pending.encodedText);
  }
  return result;
}
function decodeWords(str) {
  const tokens = splitEncodedWords((str || "").toString());
  const result = renderTokens(tokens, true);
  return result.indexOf("\uFFFD") < 0 ? result : renderTokens(tokens, false);
}
function decodeURIComponentWithCharset(encodedStr, charset) {
  charset = charset || "utf-8";
  let encodedBytes = [];
  for (let i = 0; i < encodedStr.length; i++) {
    let c = encodedStr.charAt(i);
    const high = c === "%" ? hexNibble(encodedStr.charCodeAt(i + 1)) : -1;
    const low = high >= 0 ? hexNibble(encodedStr.charCodeAt(i + 2)) : -1;
    if (low >= 0) {
      encodedBytes.push(high << 4 | low);
      i += 2;
    } else if (c.charCodeAt(0) > 126) {
      const bytes = textEncoder.encode(c);
      for (let j = 0; j < bytes.length; j++) {
        encodedBytes.push(bytes[j]);
      }
    } else {
      encodedBytes.push(c.charCodeAt(0));
    }
  }
  const byteStr = new ArrayBuffer(encodedBytes.length);
  const dataView = new DataView(byteStr);
  for (let i = 0, len = encodedBytes.length; i < len; i++) {
    dataView.setUint8(i, encodedBytes[i]);
  }
  return decodeCharset(byteStr, charset);
}
function decodeParameterValueContinuations(header) {
  let paramKeys = /* @__PURE__ */ new Map();
  Object.keys(header.params).forEach((key) => {
    let match2 = key.match(/\*((\d+)\*?)?$/);
    if (!match2) {
      return;
    }
    let actualKey = key.slice(0, match2.index).toLowerCase();
    let nr = Number(match2[2]) || 0;
    let paramVal = paramKeys.get(actualKey);
    if (!paramVal) {
      paramVal = {
        charset: null,
        values: []
      };
      paramKeys.set(actualKey, paramVal);
    }
    let value = header.params[key];
    let encoded = match2[0].charAt(match2[0].length - 1) === "*";
    if (nr === 0 && encoded && (match2 = value.match(/^([^']*)'[^']*'(.*)$/))) {
      paramVal.charset = match2[1] || "utf-8";
      value = match2[2];
    }
    paramVal.values.push({ nr, value, encoded });
    delete header.params[key];
  });
  paramKeys.forEach((paramVal, key) => {
    if (Object.prototype.hasOwnProperty.call(header.params, key)) {
      return;
    }
    let result = "";
    let pending = "";
    for (let part of paramVal.values.sort((a, b) => a.nr - b.nr)) {
      if (part.encoded) {
        pending += part.value;
        continue;
      }
      if (pending) {
        result += decodeURIComponentWithCharset(pending, paramVal.charset);
        pending = "";
      }
      result += part.value;
    }
    if (pending) {
      result += decodeURIComponentWithCharset(pending, paramVal.charset);
    }
    header.params[key] = result;
  });
}

// node_modules/postal-mime/dist/esm/pass-through-decoder.js
var PassThroughDecoder = class {
  constructor() {
    this.chunks = [];
    this.runBuffer = null;
    this.runStart = 0;
    this.runEnd = 0;
    this.pendingLineBreak = null;
  }
  // Whether the bytes sit in the run's buffer right at the end of the run
  continuesRun(bytes) {
    return bytes.buffer === this.runBuffer && bytes.byteOffset === this.runEnd;
  }
  flushRun() {
    if (this.runBuffer && this.runEnd > this.runStart) {
      this.chunks.push(new Uint8Array(this.runBuffer, this.runStart, this.runEnd - this.runStart));
    }
    this.runBuffer = null;
  }
  update(line, lineBreak) {
    const pending = this.pendingLineBreak;
    if (pending && this.continuesRun(pending) && line.buffer === this.runBuffer && line.byteOffset === this.runEnd + pending.byteLength) {
      this.runEnd = line.byteOffset + line.byteLength;
    } else {
      this.flushRun();
      if (pending) {
        this.chunks.push(pending);
      }
      this.runBuffer = line.buffer;
      this.runStart = line.byteOffset;
      this.runEnd = line.byteOffset + line.byteLength;
    }
    this.pendingLineBreak = lineBreak;
  }
  // A part ended by the end of the message has no boundary to own its final line
  // break, so there it stays content
  finalize(boundaryEnded = false) {
    const pending = this.pendingLineBreak;
    if (!boundaryEnded && pending) {
      if (this.continuesRun(pending)) {
        this.runEnd += pending.byteLength;
      } else {
        this.flushRun();
        this.chunks.push(pending);
      }
    }
    this.flushRun();
    return blobToArrayBuffer(new Blob(this.chunks, { type: "application/octet-stream" }));
  }
};

// node_modules/postal-mime/dist/esm/chunk-writer.js
var ChunkWriter = class {
  constructor(maxChunkSize = 100 * 1024) {
    this.maxChunkSize = maxChunkSize;
    this.buffer = null;
    this.bufferPos = 0;
    this.chunks = [];
  }
  writeByte(byte) {
    if (!this.buffer || this.bufferPos >= this.buffer.length) {
      this.flush();
      this.buffer ??= new Uint8Array(this.maxChunkSize);
    }
    this.buffer[this.bufferPos++] = byte;
  }
  // Copied in runs rather than a byte at a time
  writeBytes(bytes, start = 0, end = bytes.length) {
    while (start < end) {
      if (!this.buffer || this.bufferPos >= this.buffer.length) {
        this.flush();
        this.buffer ??= new Uint8Array(this.maxChunkSize);
      }
      const count = Math.min(end - start, this.buffer.length - this.bufferPos);
      this.buffer.set(bytes.subarray(start, start + count), this.bufferPos);
      this.bufferPos += count;
      start += count;
    }
  }
  /**
   * Keeps a buffer the caller hands over and will not touch again. A large one is kept as
   * a chunk of its own instead of being copied, a small one is copied like any other write.
   */
  append(bytes) {
    if (bytes.length >= this.maxChunkSize / 2) {
      this.flush();
      this.chunks.push(bytes);
    } else {
      this.writeBytes(bytes);
    }
  }
  flush() {
    if (this.buffer && this.bufferPos) {
      this.chunks.push(this.buffer.slice(0, this.bufferPos));
      this.bufferPos = 0;
    }
  }
  finalize() {
    this.flush();
    return blobToArrayBuffer(new Blob(this.chunks, { type: "application/octet-stream" }));
  }
};

// node_modules/postal-mime/dist/esm/base64-decoder.js
var Base64Decoder = class {
  constructor(opts) {
    opts = opts || {};
    this.decoder = opts.decoder || new TextDecoder();
    this.maxChunkSize = 100 * 1024;
    this.output = new ChunkWriter();
    this.remainder = "";
  }
  pushChunk(base64Str) {
    if (base64Str.length) {
      this.output.append(new Uint8Array(decodeBase64(base64Str)));
    }
  }
  flushRemainder() {
    this.pushChunk(this.remainder);
    this.remainder = "";
  }
  update(buffer) {
    let str = this.decoder.decode(buffer).replace(/[^a-zA-Z0-9+/=]+/g, "");
    let start = 0;
    let end;
    while ((end = str.indexOf("=", start)) >= 0) {
      this.remainder += str.substring(start, end);
      this.flushRemainder();
      start = end + 1;
    }
    this.remainder += str.substring(start);
    if (this.remainder.length >= this.maxChunkSize) {
      const alignedLength = Math.floor(this.remainder.length / 4) * 4;
      this.pushChunk(this.remainder.substring(0, alignedLength));
      this.remainder = this.remainder.substring(alignedLength);
    }
  }
  finalize() {
    this.flushRemainder();
    return this.output.finalize();
  }
};

// node_modules/postal-mime/dist/esm/qp-decoder.js
var CHR_EQUALS = 61;
var QPDecoder = class {
  constructor() {
    this.output = new ChunkWriter();
    this.pendingLineBreak = null;
  }
  writeLineBreak() {
    if (this.pendingLineBreak) {
      this.output.writeBytes(this.pendingLineBreak);
    }
  }
  // Quoted-printable source is 7 bit by definition, so it is decoded byte by byte and
  // the result is handed on as bytes. Running the body charset over the encoded source
  // instead corrupted every part whose charset was not ASCII compatible: the same
  // content that decoded correctly in base64 came out as mojibake in quoted-printable.
  //
  // As in PassThroughDecoder, a hard line break is only written once the next line
  // arrives, so the CRLF that belongs to a following boundary is not decoded as content,
  // and the break written is the one the line came with.
  update(line, lineBreak) {
    this.writeLineBreak();
    let len = line.length;
    while (len > 0 && isWsp(line[len - 1])) {
      len--;
    }
    const softBreak = len > 0 && line[len - 1] === CHR_EQUALS;
    if (softBreak) {
      len--;
    }
    let literalStart = 0;
    for (let i = 0; i < len; i++) {
      if (line[i] !== CHR_EQUALS || i + 2 >= len) {
        continue;
      }
      const high = hexNibble(line[i + 1]);
      const low = hexNibble(line[i + 2]);
      if (high < 0 || low < 0) {
        continue;
      }
      this.output.writeBytes(line, literalStart, i);
      this.output.writeByte(high << 4 | low);
      i += 2;
      literalStart = i + 1;
    }
    this.output.writeBytes(line, literalStart, len);
    this.pendingLineBreak = softBreak ? null : lineBreak;
  }
  // see PassThroughDecoder.finalize
  finalize(boundaryEnded = false) {
    if (!boundaryEnded) {
      this.writeLineBreak();
    }
    return this.output.finalize();
  }
};

// node_modules/postal-mime/dist/esm/errors.js
var ERROR_TYPES = {
  EINVALIDOPTION: TypeError,
  EINVALIDINPUT: TypeError,
  EPARSERREUSED: Error,
  EMAXNESTINGDEPTH: Error,
  EMAXHEADERSIZE: Error,
  EMAXPARTCOUNT: Error,
  EMAXFORWARDEDADDRESSES: Error
};
function createError(code, message) {
  const error = new ERROR_TYPES[code](message);
  error.code = code;
  return error;
}

// node_modules/postal-mime/dist/esm/mime-node.js
var headerDecoder = new TextDecoder("utf-8", { ignoreBOM: true });
var FLOWED_JOIN_INTERVAL = 4096;
var HEADER_LINE_MIN_COST = 64;
var trimWsp = (str) => {
  let start = 0;
  let end = str.length;
  while (start < end && isWsp(str.charCodeAt(start))) {
    start++;
  }
  while (end > start && isWsp(str.charCodeAt(end - 1))) {
    end--;
  }
  return str.slice(start, end);
};
var FIELD_START = /^(?:From |[!-9;-~]*[ \t]*:)/;
var CONTENT_HEADERS = /* @__PURE__ */ new Set([
  "content-type",
  "content-transfer-encoding",
  "content-disposition",
  "content-id",
  "content-description"
]);
var MimeNode = class {
  constructor(options) {
    this.options = options;
    this.postalMime = options.postalMime;
    const limits = this.postalMime.limits;
    this.postalMime.counters.partCount++;
    if (this.postalMime.counters.partCount > limits.maxPartCount) {
      throw createError("EMAXPARTCOUNT", `Maximum MIME part count of ${limits.maxPartCount} parts exceeded`);
    }
    this.childNodes = [];
    this.finalizedChildCount = 0;
    if (options.parentNode) {
      this.parentNode = options.parentNode;
      this.depth = this.parentNode.depth + 1;
      if (this.depth > limits.maxNestingDepth) {
        throw createError("EMAXNESTINGDEPTH", `Maximum MIME nesting depth of ${limits.maxNestingDepth} levels exceeded`);
      }
      options.parentNode.childNodes.push(this);
    } else {
      this.depth = 0;
    }
    this.state = "header";
    this.headerLines = [];
    const parentMultipartType = options.parentMultipartType || null;
    const defaultContentType = parentMultipartType === "digest" ? "message/rfc822" : "text/plain";
    this.contentType = {
      value: defaultContentType,
      parsed: { value: defaultContentType, params: {} },
      multipart: false
    };
    this.contentTransferEncoding = {
      value: "8bit",
      encoding: ""
    };
    this.contentDisposition = {
      value: "",
      parsed: { value: "", params: {} }
    };
    this.headers = [];
    this.rawHeaderLines = [];
    this.contentDecoder = null;
    this.content = null;
  }
  // `transferEncoding` is the lowercased token of the header, see processHeaders. It is
  // matched whole: `x-base64` or `7bit-base64` is no encoding Python or mailparser
  // decode, and decoding it here rendered as markup a body every other reader keeps as
  // inert base64
  setupContentDecoder(transferEncoding) {
    if (transferEncoding === "base64") {
      this.contentDecoder = new Base64Decoder();
    } else if (transferEncoding === "quoted-printable") {
      this.contentDecoder = new QPDecoder();
    } else {
      this.contentDecoder = new PassThroughDecoder();
    }
  }
  // `boundaryEnded` tells that the part was ended by a multipart boundary, which owns
  // the line break after the last line of the part (RFC 2046 5.1.1)
  async finalize(boundaryEnded = false) {
    if (this.state === "finished") {
      return;
    }
    if (this.state === "header") {
      this.endHeaders();
    }
    this.postalMime.boundaries.remove(this);
    await this.finalizeChildNodes(boundaryEnded);
    this.content = this.contentDecoder ? await this.contentDecoder.finalize(boundaryEnded) : null;
    this.contentDecoder = null;
    this.state = "finished";
  }
  async finalizeChildNodes(boundaryEnded = false) {
    while (this.finalizedChildCount < this.childNodes.length) {
      await this.childNodes[this.finalizedChildCount++].finalize(boundaryEnded);
    }
  }
  // Strip RFC 822 comments (parenthesized text) from structured header values.
  //
  // Inside an unquoted parameter value a parenthesis that continues the current token is
  // content, because `filename=Invoice(1).pdf` is a filename and not a token followed by
  // a comment, and deleting the parens silently renames the attachment.
  stripComments(str) {
    let result = "";
    let depth = 0;
    let escaped = false;
    let inQuote = false;
    let commentStart = -1;
    let inParameterValue = false;
    let runStart = 0;
    const drop = (i) => {
      result += str.slice(runStart, i);
      runStart = i + 1;
    };
    let keptAny = false;
    let endsWithWsp = false;
    const keep = (i) => {
      keptAny = true;
      endsWithWsp = isWsp(str.charCodeAt(i));
    };
    const opensComment = () => !inParameterValue || !keptAny || endsWithWsp;
    for (let i = 0; i < str.length; i++) {
      const chr = str.charAt(i);
      if (escaped) {
        escaped = false;
      } else if (chr === "\\") {
        escaped = true;
      } else if (chr === '"' && depth === 0) {
        inQuote = !inQuote;
      } else if (!inQuote) {
        if (chr === "(" && opensComment()) {
          if (depth === 0) {
            commentStart = i;
          }
          depth++;
          drop(i);
          continue;
        }
        if (chr === ")" && depth > 0) {
          depth--;
          drop(i);
          continue;
        }
        if (depth === 0) {
          if (chr === "=") {
            inParameterValue = true;
          } else if (chr === ";") {
            inParameterValue = false;
          }
        }
      }
      if (depth === 0) {
        keep(i);
      } else {
        drop(i);
      }
    }
    if (depth === 0) {
      return result + str.slice(runStart);
    }
    return str.indexOf(";", commentStart) < 0 ? result + str.slice(runStart) : str;
  }
  parseStructuredHeader(str) {
    str = this.stripComments(str);
    let response = {
      value: "",
      params: {}
    };
    let key = false;
    let value = "";
    let stage = "value";
    let pendingSpace = "";
    let quoteClosed = false;
    let quote = false;
    let escaped = false;
    let chr;
    const flushSpace = () => {
      if (value.length) {
        value += pendingSpace;
      }
      pendingSpace = "";
    };
    let runStart = -1;
    const closeRun = (end) => {
      if (runStart >= 0) {
        value += str.slice(runStart, end);
        runStart = -1;
      }
    };
    const addChr = (i) => {
      if (runStart < 0) {
        flushSpace();
        runStart = i;
      }
    };
    const takeValue = () => {
      const result = value;
      value = "";
      pendingSpace = "";
      quoteClosed = false;
      return result;
    };
    const storeParam = (name, result) => {
      if (name && !Object.prototype.hasOwnProperty.call(response.params, name)) {
        response.params[name] = result;
      }
    };
    const storeValue = () => {
      const result = takeValue();
      if (key === false) {
        response.value = result;
      } else {
        storeParam(key, result);
      }
    };
    const storeEmptyKey = () => {
      storeParam(takeValue().trim().toLowerCase(), "");
    };
    for (let i = 0, len = str.length; i < len; i++) {
      chr = str.charAt(i);
      switch (stage) {
        case "key":
          if (chr === "=") {
            closeRun(i);
            key = takeValue().trim().toLowerCase();
            stage = "value";
            break;
          }
          if (chr === ";") {
            closeRun(i);
            storeEmptyKey();
            break;
          }
          if (runStart < 0) {
            runStart = i;
          }
          break;
        case "value":
          if (quoteClosed && chr !== ";") {
            escaped = false;
            break;
          }
          if (escaped) {
            addChr(i);
          } else if (quote && chr === "\\") {
            closeRun(i);
            escaped = true;
            continue;
          } else if (quote && chr === quote) {
            closeRun(i);
            quote = false;
            quoteClosed = true;
          } else if (!quote && chr === '"') {
            closeRun(i);
            quote = chr;
            flushSpace();
          } else if (!quote && chr === ";") {
            closeRun(i);
            storeValue();
            stage = "key";
          } else if (!quote && (chr === " " || chr === "	")) {
            closeRun(i);
            pendingSpace += chr;
          } else {
            addChr(i);
          }
          escaped = false;
          break;
      }
    }
    closeRun(str.length);
    if (stage === "value") {
      storeValue();
    } else {
      storeEmptyKey();
    }
    if (response.value) {
      response.value = response.value.toLowerCase();
    }
    decodeParameterValueContinuations(response);
    return response;
  }
  // Unfolds format=flowed text (RFC 3676 4.1). A line is read as its quote marks, one
  // space of stuffing and its content, in that order, and a line whose content ends in a
  // space is flowed: the next line of the same quote depth continues its paragraph. The
  // paragraph ends at a fixed line, at a change of quote depth and at the signature
  // separator, which is neither flowed nor fixed. Joining a quoted paragraph used to
  // leave the quote marks of the continuation lines inside the text, so a quoted reply
  // read `> one > two` instead of `> one two`.
  //
  // The quote marks and stuffing of the first line of a paragraph are kept as they were
  // written, so a fixed quoted line comes out exactly as it went in. An unquoted stuffed
  // line loses its stuffing, which is all the stuffing is for.
  decodeFlowedText(str, delSp) {
    const chunks = [];
    let parts = [];
    let flowed = false;
    let depth = 0;
    for (let lineStart = 0; lineStart <= str.length; ) {
      let lineEnd = str.indexOf("\n", lineStart);
      if (lineEnd < 0) {
        lineEnd = str.length;
      }
      const line = str.slice(lineStart, lineEnd);
      let quoteDepth = 0;
      while (line.charCodeAt(quoteDepth) === 62) {
        quoteDepth++;
      }
      const contentStart = line.charCodeAt(quoteDepth) === 32 ? quoteDepth + 1 : quoteDepth;
      const content = line.slice(contentStart);
      const isSignature = content === "-- ";
      if (flowed && quoteDepth === depth && !isSignature) {
        if (delSp) {
          const last = parts[parts.length - 1];
          parts[parts.length - 1] = last.slice(0, -1);
        }
        parts.push(content);
      } else {
        if (lineStart) {
          parts.push("\n");
        }
        parts.push(quoteDepth ? line : content);
      }
      flowed = !isSignature && content.endsWith(" ");
      depth = quoteDepth;
      if (parts.length >= FLOWED_JOIN_INTERVAL) {
        const last = parts.pop();
        chunks.push(parts.join(""));
        parts = [last];
      }
      lineStart = lineEnd + 1;
    }
    chunks.push(parts.join(""));
    return chunks.join("");
  }
  getTextContent() {
    if (!this.content) {
      return "";
    }
    let str = decodeText(this.content, this.contentType.parsed.params.charset, this.contentType.parsed.value === "text/html").replace(/\r\n/g, "\n");
    if (this.contentType.parsed.value === "text/plain" && /^flowed$/i.test(this.contentType.parsed.params.format)) {
      str = this.decodeFlowedText(str, /^yes$/i.test(this.contentType.parsed.params.delsp));
    }
    return str;
  }
  processHeaders() {
    let foldedLines = [];
    for (let line of this.headerLines) {
      if (foldedLines.length && /^[ \t]/.test(line)) {
        foldedLines[foldedLines.length - 1].push(line);
      } else {
        foldedLines.push([line]);
      }
    }
    let seenContentHeaders = /* @__PURE__ */ new Set();
    for (let parts of foldedLines) {
      let rawLine = parts.join("\n");
      let sep = rawLine.indexOf(":");
      let rawKey = sep < 0 ? rawLine : rawLine.slice(0, sep);
      this.rawHeaderLines.push({
        key: rawKey.toLowerCase(),
        line: rawLine
      });
      let unfoldedLine = parts.join("");
      sep = unfoldedLine.indexOf(":");
      let key = sep < 0 ? unfoldedLine : unfoldedLine.slice(0, sep);
      let value = sep < 0 ? "" : trimWsp(foldLineBreaks(unfoldedLine.slice(sep + 1)));
      this.headers.push({ key: key.toLowerCase(), originalKey: key, value });
      const lowerKey = key.toLowerCase();
      if (CONTENT_HEADERS.has(lowerKey) && !seenContentHeaders.has(lowerKey)) {
        seenContentHeaders.add(lowerKey);
        switch (lowerKey) {
          case "content-type":
            this.contentType.value = value;
            break;
          case "content-transfer-encoding":
            this.contentTransferEncoding.value = value;
            break;
          case "content-disposition":
            this.contentDisposition.value = value;
            break;
          case "content-id":
            this.contentId = value;
            break;
          case "content-description":
            this.contentDescription = value;
            break;
        }
      }
    }
    this.contentType.parsed = this.parseStructuredHeader(this.contentType.value);
    this.contentType.multipart = /^multipart\//i.test(this.contentType.parsed.value) ? this.contentType.parsed.value.slice(this.contentType.parsed.value.indexOf("/") + 1) : false;
    let boundary = this.contentType.multipart ? (this.contentType.parsed.params.boundary || "").trimEnd() : "";
    if (/[^\x00-\x7f]/.test(boundary)) {
      boundary = "";
    }
    if (this.contentType.multipart && !boundary) {
      this.contentType.parsed.value = "text/plain";
      this.contentType.multipart = false;
    }
    if (this.contentType.multipart) {
      this.postalMime.boundaries.push(boundary, this);
    }
    this.contentDisposition.parsed = this.parseStructuredHeader(this.contentDisposition.value);
    const disposition = this.contentDisposition.parsed.value;
    const dispositionEnd = disposition.search(/[ \t]/);
    if (dispositionEnd >= 0) {
      this.contentDisposition.parsed.value = disposition.slice(0, dispositionEnd);
    }
    this.contentTransferEncoding.encoding = (this.stripComments(this.contentTransferEncoding.value).toLowerCase().match(/^[ \t]*([\w-]+)/) || ["", ""])[1];
    this.setupContentDecoder(this.contentTransferEncoding.encoding);
    this.headerLines = [];
  }
  // Ends the header section and sets up the body
  endHeaders() {
    this.state = "body";
    this.processHeaders();
  }
  // Returns true when the line was not consumed: the headers ended with the line before
  // it, and the parser has to read it again, since the boundary this part declares was
  // not known yet when the line was checked for one
  feed(line, lineBreak) {
    switch (this.state) {
      case "header": {
        if (!line.length) {
          this.endHeaders();
          return false;
        }
        this.postalMime.counters.headerSize += Math.max(line.length, HEADER_LINE_MIN_COST);
        const maxHeadersSize = this.postalMime.limits.maxHeadersSize;
        if (this.postalMime.counters.headerSize > maxHeadersSize) {
          throw createError("EMAXHEADERSIZE", `Maximum header size of ${maxHeadersSize} bytes exceeded`);
        }
        const text = decodeUtf8OrWindows1252(line, headerDecoder);
        if (!isWsp(line[0]) && !FIELD_START.test(text)) {
          this.endHeaders();
          return true;
        }
        this.headerLines.push(text);
        break;
      }
      case "body":
        if (this.contentDecoder) {
          this.contentDecoder.update(line, lineBreak);
        }
        break;
    }
    return false;
  }
};

// node_modules/postal-mime/dist/esm/boundary-stack.js
var keyDecoder = new TextDecoder("utf-8", { ignoreBOM: true });
var BoundaryStack = class {
  constructor() {
    this.byValue = /* @__PURE__ */ new Map();
    this.byNode = /* @__PURE__ */ new Map();
    this.lengths = /* @__PURE__ */ new Map();
    this.nextOrder = 0;
  }
  get size() {
    return this.byNode.size;
  }
  /** Registers the boundary of a multipart node, which must be ASCII and not end in whitespace */
  push(value, node) {
    const boundary = { value, node, order: this.nextOrder++ };
    const list = this.byValue.get(value);
    if (list) {
      list.push(boundary);
    } else {
      this.byValue.set(value, [boundary]);
    }
    this.byNode.set(node, boundary);
    this.lengths.set(value.length, (this.lengths.get(value.length) || 0) + 1);
  }
  /** Removes the boundary of a node, if it registered one */
  remove(node) {
    const boundary = this.byNode.get(node);
    if (!boundary) {
      return;
    }
    this.byNode.delete(node);
    const list = this.byValue.get(boundary.value);
    if (list.length === 1) {
      this.byValue.delete(boundary.value);
    } else {
      list.splice(list.indexOf(boundary), 1);
    }
    const count = this.lengths.get(boundary.value.length) - 1;
    if (count) {
      this.lengths.set(boundary.value.length, count);
    } else {
      this.lengths.delete(boundary.value.length);
    }
  }
  /**
   * Finds the boundary a line delimits or terminates: `--` and the boundary, optionally
   * `--`, then optional whitespace (RFC 2046 5.1.1). When the line matches more than one
   * open boundary, the outermost wins: a boundary may not appear inside the parts it
   * delimits, and when a nested multipart declares the boundary of an ancestor anyway, or
   * one that the ancestor's terminator matches, the ancestor's delimiter is the one every
   * other parser reads the line as. Reading it as the nested one instead gave the nested
   * multipart parts, and an attachment after the ancestor's terminator, that Python and
   * Go leave in the epilogue.
   */
  match(line) {
    if (!this.byNode.size || line.length <= 2 || line[0] !== 45 || line[1] !== 45) {
      return null;
    }
    let end = line.length;
    while (end > 2 && isWsp(line[end - 1])) {
      end--;
    }
    const delimiter = this.find(line, end);
    const terminator = end - 2 >= 2 && line[end - 1] === 45 && line[end - 2] === 45 ? this.find(line, end - 2) : null;
    if (terminator && (!delimiter || terminator.order < delimiter.order)) {
      return { node: terminator.node, isTerminator: true };
    }
    return delimiter ? { node: delimiter.node, isTerminator: false } : null;
  }
  // the outermost open boundary equal to line[2..end]
  find(line, end) {
    if (!this.lengths.has(end - 2)) {
      return null;
    }
    const list = this.byValue.get(keyDecoder.decode(line.subarray(2, end)));
    return list ? list[0] : null;
  }
};

// node_modules/postal-mime/dist/esm/html-entities.js
var htmlEntities = {
  "&AElig": "\xC6",
  "&AElig;": "\xC6",
  "&AMP": "&",
  "&AMP;": "&",
  "&Aacute": "\xC1",
  "&Aacute;": "\xC1",
  "&Abreve;": "\u0102",
  "&Acirc": "\xC2",
  "&Acirc;": "\xC2",
  "&Acy;": "\u0410",
  "&Afr;": "\u{1D504}",
  "&Agrave": "\xC0",
  "&Agrave;": "\xC0",
  "&Alpha;": "\u0391",
  "&Amacr;": "\u0100",
  "&And;": "\u2A53",
  "&Aogon;": "\u0104",
  "&Aopf;": "\u{1D538}",
  "&ApplyFunction;": "\u2061",
  "&Aring": "\xC5",
  "&Aring;": "\xC5",
  "&Ascr;": "\u{1D49C}",
  "&Assign;": "\u2254",
  "&Atilde": "\xC3",
  "&Atilde;": "\xC3",
  "&Auml": "\xC4",
  "&Auml;": "\xC4",
  "&Backslash;": "\u2216",
  "&Barv;": "\u2AE7",
  "&Barwed;": "\u2306",
  "&Bcy;": "\u0411",
  "&Because;": "\u2235",
  "&Bernoullis;": "\u212C",
  "&Beta;": "\u0392",
  "&Bfr;": "\u{1D505}",
  "&Bopf;": "\u{1D539}",
  "&Breve;": "\u02D8",
  "&Bscr;": "\u212C",
  "&Bumpeq;": "\u224E",
  "&CHcy;": "\u0427",
  "&COPY": "\xA9",
  "&COPY;": "\xA9",
  "&Cacute;": "\u0106",
  "&Cap;": "\u22D2",
  "&CapitalDifferentialD;": "\u2145",
  "&Cayleys;": "\u212D",
  "&Ccaron;": "\u010C",
  "&Ccedil": "\xC7",
  "&Ccedil;": "\xC7",
  "&Ccirc;": "\u0108",
  "&Cconint;": "\u2230",
  "&Cdot;": "\u010A",
  "&Cedilla;": "\xB8",
  "&CenterDot;": "\xB7",
  "&Cfr;": "\u212D",
  "&Chi;": "\u03A7",
  "&CircleDot;": "\u2299",
  "&CircleMinus;": "\u2296",
  "&CirclePlus;": "\u2295",
  "&CircleTimes;": "\u2297",
  "&ClockwiseContourIntegral;": "\u2232",
  "&CloseCurlyDoubleQuote;": "\u201D",
  "&CloseCurlyQuote;": "\u2019",
  "&Colon;": "\u2237",
  "&Colone;": "\u2A74",
  "&Congruent;": "\u2261",
  "&Conint;": "\u222F",
  "&ContourIntegral;": "\u222E",
  "&Copf;": "\u2102",
  "&Coproduct;": "\u2210",
  "&CounterClockwiseContourIntegral;": "\u2233",
  "&Cross;": "\u2A2F",
  "&Cscr;": "\u{1D49E}",
  "&Cup;": "\u22D3",
  "&CupCap;": "\u224D",
  "&DD;": "\u2145",
  "&DDotrahd;": "\u2911",
  "&DJcy;": "\u0402",
  "&DScy;": "\u0405",
  "&DZcy;": "\u040F",
  "&Dagger;": "\u2021",
  "&Darr;": "\u21A1",
  "&Dashv;": "\u2AE4",
  "&Dcaron;": "\u010E",
  "&Dcy;": "\u0414",
  "&Del;": "\u2207",
  "&Delta;": "\u0394",
  "&Dfr;": "\u{1D507}",
  "&DiacriticalAcute;": "\xB4",
  "&DiacriticalDot;": "\u02D9",
  "&DiacriticalDoubleAcute;": "\u02DD",
  "&DiacriticalGrave;": "`",
  "&DiacriticalTilde;": "\u02DC",
  "&Diamond;": "\u22C4",
  "&DifferentialD;": "\u2146",
  "&Dopf;": "\u{1D53B}",
  "&Dot;": "\xA8",
  "&DotDot;": "\u20DC",
  "&DotEqual;": "\u2250",
  "&DoubleContourIntegral;": "\u222F",
  "&DoubleDot;": "\xA8",
  "&DoubleDownArrow;": "\u21D3",
  "&DoubleLeftArrow;": "\u21D0",
  "&DoubleLeftRightArrow;": "\u21D4",
  "&DoubleLeftTee;": "\u2AE4",
  "&DoubleLongLeftArrow;": "\u27F8",
  "&DoubleLongLeftRightArrow;": "\u27FA",
  "&DoubleLongRightArrow;": "\u27F9",
  "&DoubleRightArrow;": "\u21D2",
  "&DoubleRightTee;": "\u22A8",
  "&DoubleUpArrow;": "\u21D1",
  "&DoubleUpDownArrow;": "\u21D5",
  "&DoubleVerticalBar;": "\u2225",
  "&DownArrow;": "\u2193",
  "&DownArrowBar;": "\u2913",
  "&DownArrowUpArrow;": "\u21F5",
  "&DownBreve;": "\u0311",
  "&DownLeftRightVector;": "\u2950",
  "&DownLeftTeeVector;": "\u295E",
  "&DownLeftVector;": "\u21BD",
  "&DownLeftVectorBar;": "\u2956",
  "&DownRightTeeVector;": "\u295F",
  "&DownRightVector;": "\u21C1",
  "&DownRightVectorBar;": "\u2957",
  "&DownTee;": "\u22A4",
  "&DownTeeArrow;": "\u21A7",
  "&Downarrow;": "\u21D3",
  "&Dscr;": "\u{1D49F}",
  "&Dstrok;": "\u0110",
  "&ENG;": "\u014A",
  "&ETH": "\xD0",
  "&ETH;": "\xD0",
  "&Eacute": "\xC9",
  "&Eacute;": "\xC9",
  "&Ecaron;": "\u011A",
  "&Ecirc": "\xCA",
  "&Ecirc;": "\xCA",
  "&Ecy;": "\u042D",
  "&Edot;": "\u0116",
  "&Efr;": "\u{1D508}",
  "&Egrave": "\xC8",
  "&Egrave;": "\xC8",
  "&Element;": "\u2208",
  "&Emacr;": "\u0112",
  "&EmptySmallSquare;": "\u25FB",
  "&EmptyVerySmallSquare;": "\u25AB",
  "&Eogon;": "\u0118",
  "&Eopf;": "\u{1D53C}",
  "&Epsilon;": "\u0395",
  "&Equal;": "\u2A75",
  "&EqualTilde;": "\u2242",
  "&Equilibrium;": "\u21CC",
  "&Escr;": "\u2130",
  "&Esim;": "\u2A73",
  "&Eta;": "\u0397",
  "&Euml": "\xCB",
  "&Euml;": "\xCB",
  "&Exists;": "\u2203",
  "&ExponentialE;": "\u2147",
  "&Fcy;": "\u0424",
  "&Ffr;": "\u{1D509}",
  "&FilledSmallSquare;": "\u25FC",
  "&FilledVerySmallSquare;": "\u25AA",
  "&Fopf;": "\u{1D53D}",
  "&ForAll;": "\u2200",
  "&Fouriertrf;": "\u2131",
  "&Fscr;": "\u2131",
  "&GJcy;": "\u0403",
  "&GT": ">",
  "&GT;": ">",
  "&Gamma;": "\u0393",
  "&Gammad;": "\u03DC",
  "&Gbreve;": "\u011E",
  "&Gcedil;": "\u0122",
  "&Gcirc;": "\u011C",
  "&Gcy;": "\u0413",
  "&Gdot;": "\u0120",
  "&Gfr;": "\u{1D50A}",
  "&Gg;": "\u22D9",
  "&Gopf;": "\u{1D53E}",
  "&GreaterEqual;": "\u2265",
  "&GreaterEqualLess;": "\u22DB",
  "&GreaterFullEqual;": "\u2267",
  "&GreaterGreater;": "\u2AA2",
  "&GreaterLess;": "\u2277",
  "&GreaterSlantEqual;": "\u2A7E",
  "&GreaterTilde;": "\u2273",
  "&Gscr;": "\u{1D4A2}",
  "&Gt;": "\u226B",
  "&HARDcy;": "\u042A",
  "&Hacek;": "\u02C7",
  "&Hat;": "^",
  "&Hcirc;": "\u0124",
  "&Hfr;": "\u210C",
  "&HilbertSpace;": "\u210B",
  "&Hopf;": "\u210D",
  "&HorizontalLine;": "\u2500",
  "&Hscr;": "\u210B",
  "&Hstrok;": "\u0126",
  "&HumpDownHump;": "\u224E",
  "&HumpEqual;": "\u224F",
  "&IEcy;": "\u0415",
  "&IJlig;": "\u0132",
  "&IOcy;": "\u0401",
  "&Iacute": "\xCD",
  "&Iacute;": "\xCD",
  "&Icirc": "\xCE",
  "&Icirc;": "\xCE",
  "&Icy;": "\u0418",
  "&Idot;": "\u0130",
  "&Ifr;": "\u2111",
  "&Igrave": "\xCC",
  "&Igrave;": "\xCC",
  "&Im;": "\u2111",
  "&Imacr;": "\u012A",
  "&ImaginaryI;": "\u2148",
  "&Implies;": "\u21D2",
  "&Int;": "\u222C",
  "&Integral;": "\u222B",
  "&Intersection;": "\u22C2",
  "&InvisibleComma;": "\u2063",
  "&InvisibleTimes;": "\u2062",
  "&Iogon;": "\u012E",
  "&Iopf;": "\u{1D540}",
  "&Iota;": "\u0399",
  "&Iscr;": "\u2110",
  "&Itilde;": "\u0128",
  "&Iukcy;": "\u0406",
  "&Iuml": "\xCF",
  "&Iuml;": "\xCF",
  "&Jcirc;": "\u0134",
  "&Jcy;": "\u0419",
  "&Jfr;": "\u{1D50D}",
  "&Jopf;": "\u{1D541}",
  "&Jscr;": "\u{1D4A5}",
  "&Jsercy;": "\u0408",
  "&Jukcy;": "\u0404",
  "&KHcy;": "\u0425",
  "&KJcy;": "\u040C",
  "&Kappa;": "\u039A",
  "&Kcedil;": "\u0136",
  "&Kcy;": "\u041A",
  "&Kfr;": "\u{1D50E}",
  "&Kopf;": "\u{1D542}",
  "&Kscr;": "\u{1D4A6}",
  "&LJcy;": "\u0409",
  "&LT": "<",
  "&LT;": "<",
  "&Lacute;": "\u0139",
  "&Lambda;": "\u039B",
  "&Lang;": "\u27EA",
  "&Laplacetrf;": "\u2112",
  "&Larr;": "\u219E",
  "&Lcaron;": "\u013D",
  "&Lcedil;": "\u013B",
  "&Lcy;": "\u041B",
  "&LeftAngleBracket;": "\u27E8",
  "&LeftArrow;": "\u2190",
  "&LeftArrowBar;": "\u21E4",
  "&LeftArrowRightArrow;": "\u21C6",
  "&LeftCeiling;": "\u2308",
  "&LeftDoubleBracket;": "\u27E6",
  "&LeftDownTeeVector;": "\u2961",
  "&LeftDownVector;": "\u21C3",
  "&LeftDownVectorBar;": "\u2959",
  "&LeftFloor;": "\u230A",
  "&LeftRightArrow;": "\u2194",
  "&LeftRightVector;": "\u294E",
  "&LeftTee;": "\u22A3",
  "&LeftTeeArrow;": "\u21A4",
  "&LeftTeeVector;": "\u295A",
  "&LeftTriangle;": "\u22B2",
  "&LeftTriangleBar;": "\u29CF",
  "&LeftTriangleEqual;": "\u22B4",
  "&LeftUpDownVector;": "\u2951",
  "&LeftUpTeeVector;": "\u2960",
  "&LeftUpVector;": "\u21BF",
  "&LeftUpVectorBar;": "\u2958",
  "&LeftVector;": "\u21BC",
  "&LeftVectorBar;": "\u2952",
  "&Leftarrow;": "\u21D0",
  "&Leftrightarrow;": "\u21D4",
  "&LessEqualGreater;": "\u22DA",
  "&LessFullEqual;": "\u2266",
  "&LessGreater;": "\u2276",
  "&LessLess;": "\u2AA1",
  "&LessSlantEqual;": "\u2A7D",
  "&LessTilde;": "\u2272",
  "&Lfr;": "\u{1D50F}",
  "&Ll;": "\u22D8",
  "&Lleftarrow;": "\u21DA",
  "&Lmidot;": "\u013F",
  "&LongLeftArrow;": "\u27F5",
  "&LongLeftRightArrow;": "\u27F7",
  "&LongRightArrow;": "\u27F6",
  "&Longleftarrow;": "\u27F8",
  "&Longleftrightarrow;": "\u27FA",
  "&Longrightarrow;": "\u27F9",
  "&Lopf;": "\u{1D543}",
  "&LowerLeftArrow;": "\u2199",
  "&LowerRightArrow;": "\u2198",
  "&Lscr;": "\u2112",
  "&Lsh;": "\u21B0",
  "&Lstrok;": "\u0141",
  "&Lt;": "\u226A",
  "&Map;": "\u2905",
  "&Mcy;": "\u041C",
  "&MediumSpace;": "\u205F",
  "&Mellintrf;": "\u2133",
  "&Mfr;": "\u{1D510}",
  "&MinusPlus;": "\u2213",
  "&Mopf;": "\u{1D544}",
  "&Mscr;": "\u2133",
  "&Mu;": "\u039C",
  "&NJcy;": "\u040A",
  "&Nacute;": "\u0143",
  "&Ncaron;": "\u0147",
  "&Ncedil;": "\u0145",
  "&Ncy;": "\u041D",
  "&NegativeMediumSpace;": "\u200B",
  "&NegativeThickSpace;": "\u200B",
  "&NegativeThinSpace;": "\u200B",
  "&NegativeVeryThinSpace;": "\u200B",
  "&NestedGreaterGreater;": "\u226B",
  "&NestedLessLess;": "\u226A",
  "&NewLine;": "\n",
  "&Nfr;": "\u{1D511}",
  "&NoBreak;": "\u2060",
  "&NonBreakingSpace;": "\xA0",
  "&Nopf;": "\u2115",
  "&Not;": "\u2AEC",
  "&NotCongruent;": "\u2262",
  "&NotCupCap;": "\u226D",
  "&NotDoubleVerticalBar;": "\u2226",
  "&NotElement;": "\u2209",
  "&NotEqual;": "\u2260",
  "&NotEqualTilde;": "\u2242\u0338",
  "&NotExists;": "\u2204",
  "&NotGreater;": "\u226F",
  "&NotGreaterEqual;": "\u2271",
  "&NotGreaterFullEqual;": "\u2267\u0338",
  "&NotGreaterGreater;": "\u226B\u0338",
  "&NotGreaterLess;": "\u2279",
  "&NotGreaterSlantEqual;": "\u2A7E\u0338",
  "&NotGreaterTilde;": "\u2275",
  "&NotHumpDownHump;": "\u224E\u0338",
  "&NotHumpEqual;": "\u224F\u0338",
  "&NotLeftTriangle;": "\u22EA",
  "&NotLeftTriangleBar;": "\u29CF\u0338",
  "&NotLeftTriangleEqual;": "\u22EC",
  "&NotLess;": "\u226E",
  "&NotLessEqual;": "\u2270",
  "&NotLessGreater;": "\u2278",
  "&NotLessLess;": "\u226A\u0338",
  "&NotLessSlantEqual;": "\u2A7D\u0338",
  "&NotLessTilde;": "\u2274",
  "&NotNestedGreaterGreater;": "\u2AA2\u0338",
  "&NotNestedLessLess;": "\u2AA1\u0338",
  "&NotPrecedes;": "\u2280",
  "&NotPrecedesEqual;": "\u2AAF\u0338",
  "&NotPrecedesSlantEqual;": "\u22E0",
  "&NotReverseElement;": "\u220C",
  "&NotRightTriangle;": "\u22EB",
  "&NotRightTriangleBar;": "\u29D0\u0338",
  "&NotRightTriangleEqual;": "\u22ED",
  "&NotSquareSubset;": "\u228F\u0338",
  "&NotSquareSubsetEqual;": "\u22E2",
  "&NotSquareSuperset;": "\u2290\u0338",
  "&NotSquareSupersetEqual;": "\u22E3",
  "&NotSubset;": "\u2282\u20D2",
  "&NotSubsetEqual;": "\u2288",
  "&NotSucceeds;": "\u2281",
  "&NotSucceedsEqual;": "\u2AB0\u0338",
  "&NotSucceedsSlantEqual;": "\u22E1",
  "&NotSucceedsTilde;": "\u227F\u0338",
  "&NotSuperset;": "\u2283\u20D2",
  "&NotSupersetEqual;": "\u2289",
  "&NotTilde;": "\u2241",
  "&NotTildeEqual;": "\u2244",
  "&NotTildeFullEqual;": "\u2247",
  "&NotTildeTilde;": "\u2249",
  "&NotVerticalBar;": "\u2224",
  "&Nscr;": "\u{1D4A9}",
  "&Ntilde": "\xD1",
  "&Ntilde;": "\xD1",
  "&Nu;": "\u039D",
  "&OElig;": "\u0152",
  "&Oacute": "\xD3",
  "&Oacute;": "\xD3",
  "&Ocirc": "\xD4",
  "&Ocirc;": "\xD4",
  "&Ocy;": "\u041E",
  "&Odblac;": "\u0150",
  "&Ofr;": "\u{1D512}",
  "&Ograve": "\xD2",
  "&Ograve;": "\xD2",
  "&Omacr;": "\u014C",
  "&Omega;": "\u03A9",
  "&Omicron;": "\u039F",
  "&Oopf;": "\u{1D546}",
  "&OpenCurlyDoubleQuote;": "\u201C",
  "&OpenCurlyQuote;": "\u2018",
  "&Or;": "\u2A54",
  "&Oscr;": "\u{1D4AA}",
  "&Oslash": "\xD8",
  "&Oslash;": "\xD8",
  "&Otilde": "\xD5",
  "&Otilde;": "\xD5",
  "&Otimes;": "\u2A37",
  "&Ouml": "\xD6",
  "&Ouml;": "\xD6",
  "&OverBar;": "\u203E",
  "&OverBrace;": "\u23DE",
  "&OverBracket;": "\u23B4",
  "&OverParenthesis;": "\u23DC",
  "&PartialD;": "\u2202",
  "&Pcy;": "\u041F",
  "&Pfr;": "\u{1D513}",
  "&Phi;": "\u03A6",
  "&Pi;": "\u03A0",
  "&PlusMinus;": "\xB1",
  "&Poincareplane;": "\u210C",
  "&Popf;": "\u2119",
  "&Pr;": "\u2ABB",
  "&Precedes;": "\u227A",
  "&PrecedesEqual;": "\u2AAF",
  "&PrecedesSlantEqual;": "\u227C",
  "&PrecedesTilde;": "\u227E",
  "&Prime;": "\u2033",
  "&Product;": "\u220F",
  "&Proportion;": "\u2237",
  "&Proportional;": "\u221D",
  "&Pscr;": "\u{1D4AB}",
  "&Psi;": "\u03A8",
  "&QUOT": '"',
  "&QUOT;": '"',
  "&Qfr;": "\u{1D514}",
  "&Qopf;": "\u211A",
  "&Qscr;": "\u{1D4AC}",
  "&RBarr;": "\u2910",
  "&REG": "\xAE",
  "&REG;": "\xAE",
  "&Racute;": "\u0154",
  "&Rang;": "\u27EB",
  "&Rarr;": "\u21A0",
  "&Rarrtl;": "\u2916",
  "&Rcaron;": "\u0158",
  "&Rcedil;": "\u0156",
  "&Rcy;": "\u0420",
  "&Re;": "\u211C",
  "&ReverseElement;": "\u220B",
  "&ReverseEquilibrium;": "\u21CB",
  "&ReverseUpEquilibrium;": "\u296F",
  "&Rfr;": "\u211C",
  "&Rho;": "\u03A1",
  "&RightAngleBracket;": "\u27E9",
  "&RightArrow;": "\u2192",
  "&RightArrowBar;": "\u21E5",
  "&RightArrowLeftArrow;": "\u21C4",
  "&RightCeiling;": "\u2309",
  "&RightDoubleBracket;": "\u27E7",
  "&RightDownTeeVector;": "\u295D",
  "&RightDownVector;": "\u21C2",
  "&RightDownVectorBar;": "\u2955",
  "&RightFloor;": "\u230B",
  "&RightTee;": "\u22A2",
  "&RightTeeArrow;": "\u21A6",
  "&RightTeeVector;": "\u295B",
  "&RightTriangle;": "\u22B3",
  "&RightTriangleBar;": "\u29D0",
  "&RightTriangleEqual;": "\u22B5",
  "&RightUpDownVector;": "\u294F",
  "&RightUpTeeVector;": "\u295C",
  "&RightUpVector;": "\u21BE",
  "&RightUpVectorBar;": "\u2954",
  "&RightVector;": "\u21C0",
  "&RightVectorBar;": "\u2953",
  "&Rightarrow;": "\u21D2",
  "&Ropf;": "\u211D",
  "&RoundImplies;": "\u2970",
  "&Rrightarrow;": "\u21DB",
  "&Rscr;": "\u211B",
  "&Rsh;": "\u21B1",
  "&RuleDelayed;": "\u29F4",
  "&SHCHcy;": "\u0429",
  "&SHcy;": "\u0428",
  "&SOFTcy;": "\u042C",
  "&Sacute;": "\u015A",
  "&Sc;": "\u2ABC",
  "&Scaron;": "\u0160",
  "&Scedil;": "\u015E",
  "&Scirc;": "\u015C",
  "&Scy;": "\u0421",
  "&Sfr;": "\u{1D516}",
  "&ShortDownArrow;": "\u2193",
  "&ShortLeftArrow;": "\u2190",
  "&ShortRightArrow;": "\u2192",
  "&ShortUpArrow;": "\u2191",
  "&Sigma;": "\u03A3",
  "&SmallCircle;": "\u2218",
  "&Sopf;": "\u{1D54A}",
  "&Sqrt;": "\u221A",
  "&Square;": "\u25A1",
  "&SquareIntersection;": "\u2293",
  "&SquareSubset;": "\u228F",
  "&SquareSubsetEqual;": "\u2291",
  "&SquareSuperset;": "\u2290",
  "&SquareSupersetEqual;": "\u2292",
  "&SquareUnion;": "\u2294",
  "&Sscr;": "\u{1D4AE}",
  "&Star;": "\u22C6",
  "&Sub;": "\u22D0",
  "&Subset;": "\u22D0",
  "&SubsetEqual;": "\u2286",
  "&Succeeds;": "\u227B",
  "&SucceedsEqual;": "\u2AB0",
  "&SucceedsSlantEqual;": "\u227D",
  "&SucceedsTilde;": "\u227F",
  "&SuchThat;": "\u220B",
  "&Sum;": "\u2211",
  "&Sup;": "\u22D1",
  "&Superset;": "\u2283",
  "&SupersetEqual;": "\u2287",
  "&Supset;": "\u22D1",
  "&THORN": "\xDE",
  "&THORN;": "\xDE",
  "&TRADE;": "\u2122",
  "&TSHcy;": "\u040B",
  "&TScy;": "\u0426",
  "&Tab;": "	",
  "&Tau;": "\u03A4",
  "&Tcaron;": "\u0164",
  "&Tcedil;": "\u0162",
  "&Tcy;": "\u0422",
  "&Tfr;": "\u{1D517}",
  "&Therefore;": "\u2234",
  "&Theta;": "\u0398",
  "&ThickSpace;": "\u205F\u200A",
  "&ThinSpace;": "\u2009",
  "&Tilde;": "\u223C",
  "&TildeEqual;": "\u2243",
  "&TildeFullEqual;": "\u2245",
  "&TildeTilde;": "\u2248",
  "&Topf;": "\u{1D54B}",
  "&TripleDot;": "\u20DB",
  "&Tscr;": "\u{1D4AF}",
  "&Tstrok;": "\u0166",
  "&Uacute": "\xDA",
  "&Uacute;": "\xDA",
  "&Uarr;": "\u219F",
  "&Uarrocir;": "\u2949",
  "&Ubrcy;": "\u040E",
  "&Ubreve;": "\u016C",
  "&Ucirc": "\xDB",
  "&Ucirc;": "\xDB",
  "&Ucy;": "\u0423",
  "&Udblac;": "\u0170",
  "&Ufr;": "\u{1D518}",
  "&Ugrave": "\xD9",
  "&Ugrave;": "\xD9",
  "&Umacr;": "\u016A",
  "&UnderBar;": "_",
  "&UnderBrace;": "\u23DF",
  "&UnderBracket;": "\u23B5",
  "&UnderParenthesis;": "\u23DD",
  "&Union;": "\u22C3",
  "&UnionPlus;": "\u228E",
  "&Uogon;": "\u0172",
  "&Uopf;": "\u{1D54C}",
  "&UpArrow;": "\u2191",
  "&UpArrowBar;": "\u2912",
  "&UpArrowDownArrow;": "\u21C5",
  "&UpDownArrow;": "\u2195",
  "&UpEquilibrium;": "\u296E",
  "&UpTee;": "\u22A5",
  "&UpTeeArrow;": "\u21A5",
  "&Uparrow;": "\u21D1",
  "&Updownarrow;": "\u21D5",
  "&UpperLeftArrow;": "\u2196",
  "&UpperRightArrow;": "\u2197",
  "&Upsi;": "\u03D2",
  "&Upsilon;": "\u03A5",
  "&Uring;": "\u016E",
  "&Uscr;": "\u{1D4B0}",
  "&Utilde;": "\u0168",
  "&Uuml": "\xDC",
  "&Uuml;": "\xDC",
  "&VDash;": "\u22AB",
  "&Vbar;": "\u2AEB",
  "&Vcy;": "\u0412",
  "&Vdash;": "\u22A9",
  "&Vdashl;": "\u2AE6",
  "&Vee;": "\u22C1",
  "&Verbar;": "\u2016",
  "&Vert;": "\u2016",
  "&VerticalBar;": "\u2223",
  "&VerticalLine;": "|",
  "&VerticalSeparator;": "\u2758",
  "&VerticalTilde;": "\u2240",
  "&VeryThinSpace;": "\u200A",
  "&Vfr;": "\u{1D519}",
  "&Vopf;": "\u{1D54D}",
  "&Vscr;": "\u{1D4B1}",
  "&Vvdash;": "\u22AA",
  "&Wcirc;": "\u0174",
  "&Wedge;": "\u22C0",
  "&Wfr;": "\u{1D51A}",
  "&Wopf;": "\u{1D54E}",
  "&Wscr;": "\u{1D4B2}",
  "&Xfr;": "\u{1D51B}",
  "&Xi;": "\u039E",
  "&Xopf;": "\u{1D54F}",
  "&Xscr;": "\u{1D4B3}",
  "&YAcy;": "\u042F",
  "&YIcy;": "\u0407",
  "&YUcy;": "\u042E",
  "&Yacute": "\xDD",
  "&Yacute;": "\xDD",
  "&Ycirc;": "\u0176",
  "&Ycy;": "\u042B",
  "&Yfr;": "\u{1D51C}",
  "&Yopf;": "\u{1D550}",
  "&Yscr;": "\u{1D4B4}",
  "&Yuml;": "\u0178",
  "&ZHcy;": "\u0416",
  "&Zacute;": "\u0179",
  "&Zcaron;": "\u017D",
  "&Zcy;": "\u0417",
  "&Zdot;": "\u017B",
  "&ZeroWidthSpace;": "\u200B",
  "&Zeta;": "\u0396",
  "&Zfr;": "\u2128",
  "&Zopf;": "\u2124",
  "&Zscr;": "\u{1D4B5}",
  "&aacute": "\xE1",
  "&aacute;": "\xE1",
  "&abreve;": "\u0103",
  "&ac;": "\u223E",
  "&acE;": "\u223E\u0333",
  "&acd;": "\u223F",
  "&acirc": "\xE2",
  "&acirc;": "\xE2",
  "&acute": "\xB4",
  "&acute;": "\xB4",
  "&acy;": "\u0430",
  "&aelig": "\xE6",
  "&aelig;": "\xE6",
  "&af;": "\u2061",
  "&afr;": "\u{1D51E}",
  "&agrave": "\xE0",
  "&agrave;": "\xE0",
  "&alefsym;": "\u2135",
  "&aleph;": "\u2135",
  "&alpha;": "\u03B1",
  "&amacr;": "\u0101",
  "&amalg;": "\u2A3F",
  "&amp": "&",
  "&amp;": "&",
  "&and;": "\u2227",
  "&andand;": "\u2A55",
  "&andd;": "\u2A5C",
  "&andslope;": "\u2A58",
  "&andv;": "\u2A5A",
  "&ang;": "\u2220",
  "&ange;": "\u29A4",
  "&angle;": "\u2220",
  "&angmsd;": "\u2221",
  "&angmsdaa;": "\u29A8",
  "&angmsdab;": "\u29A9",
  "&angmsdac;": "\u29AA",
  "&angmsdad;": "\u29AB",
  "&angmsdae;": "\u29AC",
  "&angmsdaf;": "\u29AD",
  "&angmsdag;": "\u29AE",
  "&angmsdah;": "\u29AF",
  "&angrt;": "\u221F",
  "&angrtvb;": "\u22BE",
  "&angrtvbd;": "\u299D",
  "&angsph;": "\u2222",
  "&angst;": "\xC5",
  "&angzarr;": "\u237C",
  "&aogon;": "\u0105",
  "&aopf;": "\u{1D552}",
  "&ap;": "\u2248",
  "&apE;": "\u2A70",
  "&apacir;": "\u2A6F",
  "&ape;": "\u224A",
  "&apid;": "\u224B",
  "&apos;": "'",
  "&approx;": "\u2248",
  "&approxeq;": "\u224A",
  "&aring": "\xE5",
  "&aring;": "\xE5",
  "&ascr;": "\u{1D4B6}",
  "&ast;": "*",
  "&asymp;": "\u2248",
  "&asympeq;": "\u224D",
  "&atilde": "\xE3",
  "&atilde;": "\xE3",
  "&auml": "\xE4",
  "&auml;": "\xE4",
  "&awconint;": "\u2233",
  "&awint;": "\u2A11",
  "&bNot;": "\u2AED",
  "&backcong;": "\u224C",
  "&backepsilon;": "\u03F6",
  "&backprime;": "\u2035",
  "&backsim;": "\u223D",
  "&backsimeq;": "\u22CD",
  "&barvee;": "\u22BD",
  "&barwed;": "\u2305",
  "&barwedge;": "\u2305",
  "&bbrk;": "\u23B5",
  "&bbrktbrk;": "\u23B6",
  "&bcong;": "\u224C",
  "&bcy;": "\u0431",
  "&bdquo;": "\u201E",
  "&becaus;": "\u2235",
  "&because;": "\u2235",
  "&bemptyv;": "\u29B0",
  "&bepsi;": "\u03F6",
  "&bernou;": "\u212C",
  "&beta;": "\u03B2",
  "&beth;": "\u2136",
  "&between;": "\u226C",
  "&bfr;": "\u{1D51F}",
  "&bigcap;": "\u22C2",
  "&bigcirc;": "\u25EF",
  "&bigcup;": "\u22C3",
  "&bigodot;": "\u2A00",
  "&bigoplus;": "\u2A01",
  "&bigotimes;": "\u2A02",
  "&bigsqcup;": "\u2A06",
  "&bigstar;": "\u2605",
  "&bigtriangledown;": "\u25BD",
  "&bigtriangleup;": "\u25B3",
  "&biguplus;": "\u2A04",
  "&bigvee;": "\u22C1",
  "&bigwedge;": "\u22C0",
  "&bkarow;": "\u290D",
  "&blacklozenge;": "\u29EB",
  "&blacksquare;": "\u25AA",
  "&blacktriangle;": "\u25B4",
  "&blacktriangledown;": "\u25BE",
  "&blacktriangleleft;": "\u25C2",
  "&blacktriangleright;": "\u25B8",
  "&blank;": "\u2423",
  "&blk12;": "\u2592",
  "&blk14;": "\u2591",
  "&blk34;": "\u2593",
  "&block;": "\u2588",
  "&bne;": "=\u20E5",
  "&bnequiv;": "\u2261\u20E5",
  "&bnot;": "\u2310",
  "&bopf;": "\u{1D553}",
  "&bot;": "\u22A5",
  "&bottom;": "\u22A5",
  "&bowtie;": "\u22C8",
  "&boxDL;": "\u2557",
  "&boxDR;": "\u2554",
  "&boxDl;": "\u2556",
  "&boxDr;": "\u2553",
  "&boxH;": "\u2550",
  "&boxHD;": "\u2566",
  "&boxHU;": "\u2569",
  "&boxHd;": "\u2564",
  "&boxHu;": "\u2567",
  "&boxUL;": "\u255D",
  "&boxUR;": "\u255A",
  "&boxUl;": "\u255C",
  "&boxUr;": "\u2559",
  "&boxV;": "\u2551",
  "&boxVH;": "\u256C",
  "&boxVL;": "\u2563",
  "&boxVR;": "\u2560",
  "&boxVh;": "\u256B",
  "&boxVl;": "\u2562",
  "&boxVr;": "\u255F",
  "&boxbox;": "\u29C9",
  "&boxdL;": "\u2555",
  "&boxdR;": "\u2552",
  "&boxdl;": "\u2510",
  "&boxdr;": "\u250C",
  "&boxh;": "\u2500",
  "&boxhD;": "\u2565",
  "&boxhU;": "\u2568",
  "&boxhd;": "\u252C",
  "&boxhu;": "\u2534",
  "&boxminus;": "\u229F",
  "&boxplus;": "\u229E",
  "&boxtimes;": "\u22A0",
  "&boxuL;": "\u255B",
  "&boxuR;": "\u2558",
  "&boxul;": "\u2518",
  "&boxur;": "\u2514",
  "&boxv;": "\u2502",
  "&boxvH;": "\u256A",
  "&boxvL;": "\u2561",
  "&boxvR;": "\u255E",
  "&boxvh;": "\u253C",
  "&boxvl;": "\u2524",
  "&boxvr;": "\u251C",
  "&bprime;": "\u2035",
  "&breve;": "\u02D8",
  "&brvbar": "\xA6",
  "&brvbar;": "\xA6",
  "&bscr;": "\u{1D4B7}",
  "&bsemi;": "\u204F",
  "&bsim;": "\u223D",
  "&bsime;": "\u22CD",
  "&bsol;": "\\",
  "&bsolb;": "\u29C5",
  "&bsolhsub;": "\u27C8",
  "&bull;": "\u2022",
  "&bullet;": "\u2022",
  "&bump;": "\u224E",
  "&bumpE;": "\u2AAE",
  "&bumpe;": "\u224F",
  "&bumpeq;": "\u224F",
  "&cacute;": "\u0107",
  "&cap;": "\u2229",
  "&capand;": "\u2A44",
  "&capbrcup;": "\u2A49",
  "&capcap;": "\u2A4B",
  "&capcup;": "\u2A47",
  "&capdot;": "\u2A40",
  "&caps;": "\u2229\uFE00",
  "&caret;": "\u2041",
  "&caron;": "\u02C7",
  "&ccaps;": "\u2A4D",
  "&ccaron;": "\u010D",
  "&ccedil": "\xE7",
  "&ccedil;": "\xE7",
  "&ccirc;": "\u0109",
  "&ccups;": "\u2A4C",
  "&ccupssm;": "\u2A50",
  "&cdot;": "\u010B",
  "&cedil": "\xB8",
  "&cedil;": "\xB8",
  "&cemptyv;": "\u29B2",
  "&cent": "\xA2",
  "&cent;": "\xA2",
  "&centerdot;": "\xB7",
  "&cfr;": "\u{1D520}",
  "&chcy;": "\u0447",
  "&check;": "\u2713",
  "&checkmark;": "\u2713",
  "&chi;": "\u03C7",
  "&cir;": "\u25CB",
  "&cirE;": "\u29C3",
  "&circ;": "\u02C6",
  "&circeq;": "\u2257",
  "&circlearrowleft;": "\u21BA",
  "&circlearrowright;": "\u21BB",
  "&circledR;": "\xAE",
  "&circledS;": "\u24C8",
  "&circledast;": "\u229B",
  "&circledcirc;": "\u229A",
  "&circleddash;": "\u229D",
  "&cire;": "\u2257",
  "&cirfnint;": "\u2A10",
  "&cirmid;": "\u2AEF",
  "&cirscir;": "\u29C2",
  "&clubs;": "\u2663",
  "&clubsuit;": "\u2663",
  "&colon;": ":",
  "&colone;": "\u2254",
  "&coloneq;": "\u2254",
  "&comma;": ",",
  "&commat;": "@",
  "&comp;": "\u2201",
  "&compfn;": "\u2218",
  "&complement;": "\u2201",
  "&complexes;": "\u2102",
  "&cong;": "\u2245",
  "&congdot;": "\u2A6D",
  "&conint;": "\u222E",
  "&copf;": "\u{1D554}",
  "&coprod;": "\u2210",
  "&copy": "\xA9",
  "&copy;": "\xA9",
  "&copysr;": "\u2117",
  "&crarr;": "\u21B5",
  "&cross;": "\u2717",
  "&cscr;": "\u{1D4B8}",
  "&csub;": "\u2ACF",
  "&csube;": "\u2AD1",
  "&csup;": "\u2AD0",
  "&csupe;": "\u2AD2",
  "&ctdot;": "\u22EF",
  "&cudarrl;": "\u2938",
  "&cudarrr;": "\u2935",
  "&cuepr;": "\u22DE",
  "&cuesc;": "\u22DF",
  "&cularr;": "\u21B6",
  "&cularrp;": "\u293D",
  "&cup;": "\u222A",
  "&cupbrcap;": "\u2A48",
  "&cupcap;": "\u2A46",
  "&cupcup;": "\u2A4A",
  "&cupdot;": "\u228D",
  "&cupor;": "\u2A45",
  "&cups;": "\u222A\uFE00",
  "&curarr;": "\u21B7",
  "&curarrm;": "\u293C",
  "&curlyeqprec;": "\u22DE",
  "&curlyeqsucc;": "\u22DF",
  "&curlyvee;": "\u22CE",
  "&curlywedge;": "\u22CF",
  "&curren": "\xA4",
  "&curren;": "\xA4",
  "&curvearrowleft;": "\u21B6",
  "&curvearrowright;": "\u21B7",
  "&cuvee;": "\u22CE",
  "&cuwed;": "\u22CF",
  "&cwconint;": "\u2232",
  "&cwint;": "\u2231",
  "&cylcty;": "\u232D",
  "&dArr;": "\u21D3",
  "&dHar;": "\u2965",
  "&dagger;": "\u2020",
  "&daleth;": "\u2138",
  "&darr;": "\u2193",
  "&dash;": "\u2010",
  "&dashv;": "\u22A3",
  "&dbkarow;": "\u290F",
  "&dblac;": "\u02DD",
  "&dcaron;": "\u010F",
  "&dcy;": "\u0434",
  "&dd;": "\u2146",
  "&ddagger;": "\u2021",
  "&ddarr;": "\u21CA",
  "&ddotseq;": "\u2A77",
  "&deg": "\xB0",
  "&deg;": "\xB0",
  "&delta;": "\u03B4",
  "&demptyv;": "\u29B1",
  "&dfisht;": "\u297F",
  "&dfr;": "\u{1D521}",
  "&dharl;": "\u21C3",
  "&dharr;": "\u21C2",
  "&diam;": "\u22C4",
  "&diamond;": "\u22C4",
  "&diamondsuit;": "\u2666",
  "&diams;": "\u2666",
  "&die;": "\xA8",
  "&digamma;": "\u03DD",
  "&disin;": "\u22F2",
  "&div;": "\xF7",
  "&divide": "\xF7",
  "&divide;": "\xF7",
  "&divideontimes;": "\u22C7",
  "&divonx;": "\u22C7",
  "&djcy;": "\u0452",
  "&dlcorn;": "\u231E",
  "&dlcrop;": "\u230D",
  "&dollar;": "$",
  "&dopf;": "\u{1D555}",
  "&dot;": "\u02D9",
  "&doteq;": "\u2250",
  "&doteqdot;": "\u2251",
  "&dotminus;": "\u2238",
  "&dotplus;": "\u2214",
  "&dotsquare;": "\u22A1",
  "&doublebarwedge;": "\u2306",
  "&downarrow;": "\u2193",
  "&downdownarrows;": "\u21CA",
  "&downharpoonleft;": "\u21C3",
  "&downharpoonright;": "\u21C2",
  "&drbkarow;": "\u2910",
  "&drcorn;": "\u231F",
  "&drcrop;": "\u230C",
  "&dscr;": "\u{1D4B9}",
  "&dscy;": "\u0455",
  "&dsol;": "\u29F6",
  "&dstrok;": "\u0111",
  "&dtdot;": "\u22F1",
  "&dtri;": "\u25BF",
  "&dtrif;": "\u25BE",
  "&duarr;": "\u21F5",
  "&duhar;": "\u296F",
  "&dwangle;": "\u29A6",
  "&dzcy;": "\u045F",
  "&dzigrarr;": "\u27FF",
  "&eDDot;": "\u2A77",
  "&eDot;": "\u2251",
  "&eacute": "\xE9",
  "&eacute;": "\xE9",
  "&easter;": "\u2A6E",
  "&ecaron;": "\u011B",
  "&ecir;": "\u2256",
  "&ecirc": "\xEA",
  "&ecirc;": "\xEA",
  "&ecolon;": "\u2255",
  "&ecy;": "\u044D",
  "&edot;": "\u0117",
  "&ee;": "\u2147",
  "&efDot;": "\u2252",
  "&efr;": "\u{1D522}",
  "&eg;": "\u2A9A",
  "&egrave": "\xE8",
  "&egrave;": "\xE8",
  "&egs;": "\u2A96",
  "&egsdot;": "\u2A98",
  "&el;": "\u2A99",
  "&elinters;": "\u23E7",
  "&ell;": "\u2113",
  "&els;": "\u2A95",
  "&elsdot;": "\u2A97",
  "&emacr;": "\u0113",
  "&empty;": "\u2205",
  "&emptyset;": "\u2205",
  "&emptyv;": "\u2205",
  "&emsp13;": "\u2004",
  "&emsp14;": "\u2005",
  "&emsp;": "\u2003",
  "&eng;": "\u014B",
  "&ensp;": "\u2002",
  "&eogon;": "\u0119",
  "&eopf;": "\u{1D556}",
  "&epar;": "\u22D5",
  "&eparsl;": "\u29E3",
  "&eplus;": "\u2A71",
  "&epsi;": "\u03B5",
  "&epsilon;": "\u03B5",
  "&epsiv;": "\u03F5",
  "&eqcirc;": "\u2256",
  "&eqcolon;": "\u2255",
  "&eqsim;": "\u2242",
  "&eqslantgtr;": "\u2A96",
  "&eqslantless;": "\u2A95",
  "&equals;": "=",
  "&equest;": "\u225F",
  "&equiv;": "\u2261",
  "&equivDD;": "\u2A78",
  "&eqvparsl;": "\u29E5",
  "&erDot;": "\u2253",
  "&erarr;": "\u2971",
  "&escr;": "\u212F",
  "&esdot;": "\u2250",
  "&esim;": "\u2242",
  "&eta;": "\u03B7",
  "&eth": "\xF0",
  "&eth;": "\xF0",
  "&euml": "\xEB",
  "&euml;": "\xEB",
  "&euro;": "\u20AC",
  "&excl;": "!",
  "&exist;": "\u2203",
  "&expectation;": "\u2130",
  "&exponentiale;": "\u2147",
  "&fallingdotseq;": "\u2252",
  "&fcy;": "\u0444",
  "&female;": "\u2640",
  "&ffilig;": "\uFB03",
  "&fflig;": "\uFB00",
  "&ffllig;": "\uFB04",
  "&ffr;": "\u{1D523}",
  "&filig;": "\uFB01",
  "&fjlig;": "fj",
  "&flat;": "\u266D",
  "&fllig;": "\uFB02",
  "&fltns;": "\u25B1",
  "&fnof;": "\u0192",
  "&fopf;": "\u{1D557}",
  "&forall;": "\u2200",
  "&fork;": "\u22D4",
  "&forkv;": "\u2AD9",
  "&fpartint;": "\u2A0D",
  "&frac12": "\xBD",
  "&frac12;": "\xBD",
  "&frac13;": "\u2153",
  "&frac14": "\xBC",
  "&frac14;": "\xBC",
  "&frac15;": "\u2155",
  "&frac16;": "\u2159",
  "&frac18;": "\u215B",
  "&frac23;": "\u2154",
  "&frac25;": "\u2156",
  "&frac34": "\xBE",
  "&frac34;": "\xBE",
  "&frac35;": "\u2157",
  "&frac38;": "\u215C",
  "&frac45;": "\u2158",
  "&frac56;": "\u215A",
  "&frac58;": "\u215D",
  "&frac78;": "\u215E",
  "&frasl;": "\u2044",
  "&frown;": "\u2322",
  "&fscr;": "\u{1D4BB}",
  "&gE;": "\u2267",
  "&gEl;": "\u2A8C",
  "&gacute;": "\u01F5",
  "&gamma;": "\u03B3",
  "&gammad;": "\u03DD",
  "&gap;": "\u2A86",
  "&gbreve;": "\u011F",
  "&gcirc;": "\u011D",
  "&gcy;": "\u0433",
  "&gdot;": "\u0121",
  "&ge;": "\u2265",
  "&gel;": "\u22DB",
  "&geq;": "\u2265",
  "&geqq;": "\u2267",
  "&geqslant;": "\u2A7E",
  "&ges;": "\u2A7E",
  "&gescc;": "\u2AA9",
  "&gesdot;": "\u2A80",
  "&gesdoto;": "\u2A82",
  "&gesdotol;": "\u2A84",
  "&gesl;": "\u22DB\uFE00",
  "&gesles;": "\u2A94",
  "&gfr;": "\u{1D524}",
  "&gg;": "\u226B",
  "&ggg;": "\u22D9",
  "&gimel;": "\u2137",
  "&gjcy;": "\u0453",
  "&gl;": "\u2277",
  "&glE;": "\u2A92",
  "&gla;": "\u2AA5",
  "&glj;": "\u2AA4",
  "&gnE;": "\u2269",
  "&gnap;": "\u2A8A",
  "&gnapprox;": "\u2A8A",
  "&gne;": "\u2A88",
  "&gneq;": "\u2A88",
  "&gneqq;": "\u2269",
  "&gnsim;": "\u22E7",
  "&gopf;": "\u{1D558}",
  "&grave;": "`",
  "&gscr;": "\u210A",
  "&gsim;": "\u2273",
  "&gsime;": "\u2A8E",
  "&gsiml;": "\u2A90",
  "&gt": ">",
  "&gt;": ">",
  "&gtcc;": "\u2AA7",
  "&gtcir;": "\u2A7A",
  "&gtdot;": "\u22D7",
  "&gtlPar;": "\u2995",
  "&gtquest;": "\u2A7C",
  "&gtrapprox;": "\u2A86",
  "&gtrarr;": "\u2978",
  "&gtrdot;": "\u22D7",
  "&gtreqless;": "\u22DB",
  "&gtreqqless;": "\u2A8C",
  "&gtrless;": "\u2277",
  "&gtrsim;": "\u2273",
  "&gvertneqq;": "\u2269\uFE00",
  "&gvnE;": "\u2269\uFE00",
  "&hArr;": "\u21D4",
  "&hairsp;": "\u200A",
  "&half;": "\xBD",
  "&hamilt;": "\u210B",
  "&hardcy;": "\u044A",
  "&harr;": "\u2194",
  "&harrcir;": "\u2948",
  "&harrw;": "\u21AD",
  "&hbar;": "\u210F",
  "&hcirc;": "\u0125",
  "&hearts;": "\u2665",
  "&heartsuit;": "\u2665",
  "&hellip;": "\u2026",
  "&hercon;": "\u22B9",
  "&hfr;": "\u{1D525}",
  "&hksearow;": "\u2925",
  "&hkswarow;": "\u2926",
  "&hoarr;": "\u21FF",
  "&homtht;": "\u223B",
  "&hookleftarrow;": "\u21A9",
  "&hookrightarrow;": "\u21AA",
  "&hopf;": "\u{1D559}",
  "&horbar;": "\u2015",
  "&hscr;": "\u{1D4BD}",
  "&hslash;": "\u210F",
  "&hstrok;": "\u0127",
  "&hybull;": "\u2043",
  "&hyphen;": "\u2010",
  "&iacute": "\xED",
  "&iacute;": "\xED",
  "&ic;": "\u2063",
  "&icirc": "\xEE",
  "&icirc;": "\xEE",
  "&icy;": "\u0438",
  "&iecy;": "\u0435",
  "&iexcl": "\xA1",
  "&iexcl;": "\xA1",
  "&iff;": "\u21D4",
  "&ifr;": "\u{1D526}",
  "&igrave": "\xEC",
  "&igrave;": "\xEC",
  "&ii;": "\u2148",
  "&iiiint;": "\u2A0C",
  "&iiint;": "\u222D",
  "&iinfin;": "\u29DC",
  "&iiota;": "\u2129",
  "&ijlig;": "\u0133",
  "&imacr;": "\u012B",
  "&image;": "\u2111",
  "&imagline;": "\u2110",
  "&imagpart;": "\u2111",
  "&imath;": "\u0131",
  "&imof;": "\u22B7",
  "&imped;": "\u01B5",
  "&in;": "\u2208",
  "&incare;": "\u2105",
  "&infin;": "\u221E",
  "&infintie;": "\u29DD",
  "&inodot;": "\u0131",
  "&int;": "\u222B",
  "&intcal;": "\u22BA",
  "&integers;": "\u2124",
  "&intercal;": "\u22BA",
  "&intlarhk;": "\u2A17",
  "&intprod;": "\u2A3C",
  "&iocy;": "\u0451",
  "&iogon;": "\u012F",
  "&iopf;": "\u{1D55A}",
  "&iota;": "\u03B9",
  "&iprod;": "\u2A3C",
  "&iquest": "\xBF",
  "&iquest;": "\xBF",
  "&iscr;": "\u{1D4BE}",
  "&isin;": "\u2208",
  "&isinE;": "\u22F9",
  "&isindot;": "\u22F5",
  "&isins;": "\u22F4",
  "&isinsv;": "\u22F3",
  "&isinv;": "\u2208",
  "&it;": "\u2062",
  "&itilde;": "\u0129",
  "&iukcy;": "\u0456",
  "&iuml": "\xEF",
  "&iuml;": "\xEF",
  "&jcirc;": "\u0135",
  "&jcy;": "\u0439",
  "&jfr;": "\u{1D527}",
  "&jmath;": "\u0237",
  "&jopf;": "\u{1D55B}",
  "&jscr;": "\u{1D4BF}",
  "&jsercy;": "\u0458",
  "&jukcy;": "\u0454",
  "&kappa;": "\u03BA",
  "&kappav;": "\u03F0",
  "&kcedil;": "\u0137",
  "&kcy;": "\u043A",
  "&kfr;": "\u{1D528}",
  "&kgreen;": "\u0138",
  "&khcy;": "\u0445",
  "&kjcy;": "\u045C",
  "&kopf;": "\u{1D55C}",
  "&kscr;": "\u{1D4C0}",
  "&lAarr;": "\u21DA",
  "&lArr;": "\u21D0",
  "&lAtail;": "\u291B",
  "&lBarr;": "\u290E",
  "&lE;": "\u2266",
  "&lEg;": "\u2A8B",
  "&lHar;": "\u2962",
  "&lacute;": "\u013A",
  "&laemptyv;": "\u29B4",
  "&lagran;": "\u2112",
  "&lambda;": "\u03BB",
  "&lang;": "\u27E8",
  "&langd;": "\u2991",
  "&langle;": "\u27E8",
  "&lap;": "\u2A85",
  "&laquo": "\xAB",
  "&laquo;": "\xAB",
  "&larr;": "\u2190",
  "&larrb;": "\u21E4",
  "&larrbfs;": "\u291F",
  "&larrfs;": "\u291D",
  "&larrhk;": "\u21A9",
  "&larrlp;": "\u21AB",
  "&larrpl;": "\u2939",
  "&larrsim;": "\u2973",
  "&larrtl;": "\u21A2",
  "&lat;": "\u2AAB",
  "&latail;": "\u2919",
  "&late;": "\u2AAD",
  "&lates;": "\u2AAD\uFE00",
  "&lbarr;": "\u290C",
  "&lbbrk;": "\u2772",
  "&lbrace;": "{",
  "&lbrack;": "[",
  "&lbrke;": "\u298B",
  "&lbrksld;": "\u298F",
  "&lbrkslu;": "\u298D",
  "&lcaron;": "\u013E",
  "&lcedil;": "\u013C",
  "&lceil;": "\u2308",
  "&lcub;": "{",
  "&lcy;": "\u043B",
  "&ldca;": "\u2936",
  "&ldquo;": "\u201C",
  "&ldquor;": "\u201E",
  "&ldrdhar;": "\u2967",
  "&ldrushar;": "\u294B",
  "&ldsh;": "\u21B2",
  "&le;": "\u2264",
  "&leftarrow;": "\u2190",
  "&leftarrowtail;": "\u21A2",
  "&leftharpoondown;": "\u21BD",
  "&leftharpoonup;": "\u21BC",
  "&leftleftarrows;": "\u21C7",
  "&leftrightarrow;": "\u2194",
  "&leftrightarrows;": "\u21C6",
  "&leftrightharpoons;": "\u21CB",
  "&leftrightsquigarrow;": "\u21AD",
  "&leftthreetimes;": "\u22CB",
  "&leg;": "\u22DA",
  "&leq;": "\u2264",
  "&leqq;": "\u2266",
  "&leqslant;": "\u2A7D",
  "&les;": "\u2A7D",
  "&lescc;": "\u2AA8",
  "&lesdot;": "\u2A7F",
  "&lesdoto;": "\u2A81",
  "&lesdotor;": "\u2A83",
  "&lesg;": "\u22DA\uFE00",
  "&lesges;": "\u2A93",
  "&lessapprox;": "\u2A85",
  "&lessdot;": "\u22D6",
  "&lesseqgtr;": "\u22DA",
  "&lesseqqgtr;": "\u2A8B",
  "&lessgtr;": "\u2276",
  "&lesssim;": "\u2272",
  "&lfisht;": "\u297C",
  "&lfloor;": "\u230A",
  "&lfr;": "\u{1D529}",
  "&lg;": "\u2276",
  "&lgE;": "\u2A91",
  "&lhard;": "\u21BD",
  "&lharu;": "\u21BC",
  "&lharul;": "\u296A",
  "&lhblk;": "\u2584",
  "&ljcy;": "\u0459",
  "&ll;": "\u226A",
  "&llarr;": "\u21C7",
  "&llcorner;": "\u231E",
  "&llhard;": "\u296B",
  "&lltri;": "\u25FA",
  "&lmidot;": "\u0140",
  "&lmoust;": "\u23B0",
  "&lmoustache;": "\u23B0",
  "&lnE;": "\u2268",
  "&lnap;": "\u2A89",
  "&lnapprox;": "\u2A89",
  "&lne;": "\u2A87",
  "&lneq;": "\u2A87",
  "&lneqq;": "\u2268",
  "&lnsim;": "\u22E6",
  "&loang;": "\u27EC",
  "&loarr;": "\u21FD",
  "&lobrk;": "\u27E6",
  "&longleftarrow;": "\u27F5",
  "&longleftrightarrow;": "\u27F7",
  "&longmapsto;": "\u27FC",
  "&longrightarrow;": "\u27F6",
  "&looparrowleft;": "\u21AB",
  "&looparrowright;": "\u21AC",
  "&lopar;": "\u2985",
  "&lopf;": "\u{1D55D}",
  "&loplus;": "\u2A2D",
  "&lotimes;": "\u2A34",
  "&lowast;": "\u2217",
  "&lowbar;": "_",
  "&loz;": "\u25CA",
  "&lozenge;": "\u25CA",
  "&lozf;": "\u29EB",
  "&lpar;": "(",
  "&lparlt;": "\u2993",
  "&lrarr;": "\u21C6",
  "&lrcorner;": "\u231F",
  "&lrhar;": "\u21CB",
  "&lrhard;": "\u296D",
  "&lrm;": "\u200E",
  "&lrtri;": "\u22BF",
  "&lsaquo;": "\u2039",
  "&lscr;": "\u{1D4C1}",
  "&lsh;": "\u21B0",
  "&lsim;": "\u2272",
  "&lsime;": "\u2A8D",
  "&lsimg;": "\u2A8F",
  "&lsqb;": "[",
  "&lsquo;": "\u2018",
  "&lsquor;": "\u201A",
  "&lstrok;": "\u0142",
  "&lt": "<",
  "&lt;": "<",
  "&ltcc;": "\u2AA6",
  "&ltcir;": "\u2A79",
  "&ltdot;": "\u22D6",
  "&lthree;": "\u22CB",
  "&ltimes;": "\u22C9",
  "&ltlarr;": "\u2976",
  "&ltquest;": "\u2A7B",
  "&ltrPar;": "\u2996",
  "&ltri;": "\u25C3",
  "&ltrie;": "\u22B4",
  "&ltrif;": "\u25C2",
  "&lurdshar;": "\u294A",
  "&luruhar;": "\u2966",
  "&lvertneqq;": "\u2268\uFE00",
  "&lvnE;": "\u2268\uFE00",
  "&mDDot;": "\u223A",
  "&macr": "\xAF",
  "&macr;": "\xAF",
  "&male;": "\u2642",
  "&malt;": "\u2720",
  "&maltese;": "\u2720",
  "&map;": "\u21A6",
  "&mapsto;": "\u21A6",
  "&mapstodown;": "\u21A7",
  "&mapstoleft;": "\u21A4",
  "&mapstoup;": "\u21A5",
  "&marker;": "\u25AE",
  "&mcomma;": "\u2A29",
  "&mcy;": "\u043C",
  "&mdash;": "\u2014",
  "&measuredangle;": "\u2221",
  "&mfr;": "\u{1D52A}",
  "&mho;": "\u2127",
  "&micro": "\xB5",
  "&micro;": "\xB5",
  "&mid;": "\u2223",
  "&midast;": "*",
  "&midcir;": "\u2AF0",
  "&middot": "\xB7",
  "&middot;": "\xB7",
  "&minus;": "\u2212",
  "&minusb;": "\u229F",
  "&minusd;": "\u2238",
  "&minusdu;": "\u2A2A",
  "&mlcp;": "\u2ADB",
  "&mldr;": "\u2026",
  "&mnplus;": "\u2213",
  "&models;": "\u22A7",
  "&mopf;": "\u{1D55E}",
  "&mp;": "\u2213",
  "&mscr;": "\u{1D4C2}",
  "&mstpos;": "\u223E",
  "&mu;": "\u03BC",
  "&multimap;": "\u22B8",
  "&mumap;": "\u22B8",
  "&nGg;": "\u22D9\u0338",
  "&nGt;": "\u226B\u20D2",
  "&nGtv;": "\u226B\u0338",
  "&nLeftarrow;": "\u21CD",
  "&nLeftrightarrow;": "\u21CE",
  "&nLl;": "\u22D8\u0338",
  "&nLt;": "\u226A\u20D2",
  "&nLtv;": "\u226A\u0338",
  "&nRightarrow;": "\u21CF",
  "&nVDash;": "\u22AF",
  "&nVdash;": "\u22AE",
  "&nabla;": "\u2207",
  "&nacute;": "\u0144",
  "&nang;": "\u2220\u20D2",
  "&nap;": "\u2249",
  "&napE;": "\u2A70\u0338",
  "&napid;": "\u224B\u0338",
  "&napos;": "\u0149",
  "&napprox;": "\u2249",
  "&natur;": "\u266E",
  "&natural;": "\u266E",
  "&naturals;": "\u2115",
  "&nbsp": "\xA0",
  "&nbsp;": "\xA0",
  "&nbump;": "\u224E\u0338",
  "&nbumpe;": "\u224F\u0338",
  "&ncap;": "\u2A43",
  "&ncaron;": "\u0148",
  "&ncedil;": "\u0146",
  "&ncong;": "\u2247",
  "&ncongdot;": "\u2A6D\u0338",
  "&ncup;": "\u2A42",
  "&ncy;": "\u043D",
  "&ndash;": "\u2013",
  "&ne;": "\u2260",
  "&neArr;": "\u21D7",
  "&nearhk;": "\u2924",
  "&nearr;": "\u2197",
  "&nearrow;": "\u2197",
  "&nedot;": "\u2250\u0338",
  "&nequiv;": "\u2262",
  "&nesear;": "\u2928",
  "&nesim;": "\u2242\u0338",
  "&nexist;": "\u2204",
  "&nexists;": "\u2204",
  "&nfr;": "\u{1D52B}",
  "&ngE;": "\u2267\u0338",
  "&nge;": "\u2271",
  "&ngeq;": "\u2271",
  "&ngeqq;": "\u2267\u0338",
  "&ngeqslant;": "\u2A7E\u0338",
  "&nges;": "\u2A7E\u0338",
  "&ngsim;": "\u2275",
  "&ngt;": "\u226F",
  "&ngtr;": "\u226F",
  "&nhArr;": "\u21CE",
  "&nharr;": "\u21AE",
  "&nhpar;": "\u2AF2",
  "&ni;": "\u220B",
  "&nis;": "\u22FC",
  "&nisd;": "\u22FA",
  "&niv;": "\u220B",
  "&njcy;": "\u045A",
  "&nlArr;": "\u21CD",
  "&nlE;": "\u2266\u0338",
  "&nlarr;": "\u219A",
  "&nldr;": "\u2025",
  "&nle;": "\u2270",
  "&nleftarrow;": "\u219A",
  "&nleftrightarrow;": "\u21AE",
  "&nleq;": "\u2270",
  "&nleqq;": "\u2266\u0338",
  "&nleqslant;": "\u2A7D\u0338",
  "&nles;": "\u2A7D\u0338",
  "&nless;": "\u226E",
  "&nlsim;": "\u2274",
  "&nlt;": "\u226E",
  "&nltri;": "\u22EA",
  "&nltrie;": "\u22EC",
  "&nmid;": "\u2224",
  "&nopf;": "\u{1D55F}",
  "&not": "\xAC",
  "&not;": "\xAC",
  "&notin;": "\u2209",
  "&notinE;": "\u22F9\u0338",
  "&notindot;": "\u22F5\u0338",
  "&notinva;": "\u2209",
  "&notinvb;": "\u22F7",
  "&notinvc;": "\u22F6",
  "&notni;": "\u220C",
  "&notniva;": "\u220C",
  "&notnivb;": "\u22FE",
  "&notnivc;": "\u22FD",
  "&npar;": "\u2226",
  "&nparallel;": "\u2226",
  "&nparsl;": "\u2AFD\u20E5",
  "&npart;": "\u2202\u0338",
  "&npolint;": "\u2A14",
  "&npr;": "\u2280",
  "&nprcue;": "\u22E0",
  "&npre;": "\u2AAF\u0338",
  "&nprec;": "\u2280",
  "&npreceq;": "\u2AAF\u0338",
  "&nrArr;": "\u21CF",
  "&nrarr;": "\u219B",
  "&nrarrc;": "\u2933\u0338",
  "&nrarrw;": "\u219D\u0338",
  "&nrightarrow;": "\u219B",
  "&nrtri;": "\u22EB",
  "&nrtrie;": "\u22ED",
  "&nsc;": "\u2281",
  "&nsccue;": "\u22E1",
  "&nsce;": "\u2AB0\u0338",
  "&nscr;": "\u{1D4C3}",
  "&nshortmid;": "\u2224",
  "&nshortparallel;": "\u2226",
  "&nsim;": "\u2241",
  "&nsime;": "\u2244",
  "&nsimeq;": "\u2244",
  "&nsmid;": "\u2224",
  "&nspar;": "\u2226",
  "&nsqsube;": "\u22E2",
  "&nsqsupe;": "\u22E3",
  "&nsub;": "\u2284",
  "&nsubE;": "\u2AC5\u0338",
  "&nsube;": "\u2288",
  "&nsubset;": "\u2282\u20D2",
  "&nsubseteq;": "\u2288",
  "&nsubseteqq;": "\u2AC5\u0338",
  "&nsucc;": "\u2281",
  "&nsucceq;": "\u2AB0\u0338",
  "&nsup;": "\u2285",
  "&nsupE;": "\u2AC6\u0338",
  "&nsupe;": "\u2289",
  "&nsupset;": "\u2283\u20D2",
  "&nsupseteq;": "\u2289",
  "&nsupseteqq;": "\u2AC6\u0338",
  "&ntgl;": "\u2279",
  "&ntilde": "\xF1",
  "&ntilde;": "\xF1",
  "&ntlg;": "\u2278",
  "&ntriangleleft;": "\u22EA",
  "&ntrianglelefteq;": "\u22EC",
  "&ntriangleright;": "\u22EB",
  "&ntrianglerighteq;": "\u22ED",
  "&nu;": "\u03BD",
  "&num;": "#",
  "&numero;": "\u2116",
  "&numsp;": "\u2007",
  "&nvDash;": "\u22AD",
  "&nvHarr;": "\u2904",
  "&nvap;": "\u224D\u20D2",
  "&nvdash;": "\u22AC",
  "&nvge;": "\u2265\u20D2",
  "&nvgt;": ">\u20D2",
  "&nvinfin;": "\u29DE",
  "&nvlArr;": "\u2902",
  "&nvle;": "\u2264\u20D2",
  "&nvlt;": "<\u20D2",
  "&nvltrie;": "\u22B4\u20D2",
  "&nvrArr;": "\u2903",
  "&nvrtrie;": "\u22B5\u20D2",
  "&nvsim;": "\u223C\u20D2",
  "&nwArr;": "\u21D6",
  "&nwarhk;": "\u2923",
  "&nwarr;": "\u2196",
  "&nwarrow;": "\u2196",
  "&nwnear;": "\u2927",
  "&oS;": "\u24C8",
  "&oacute": "\xF3",
  "&oacute;": "\xF3",
  "&oast;": "\u229B",
  "&ocir;": "\u229A",
  "&ocirc": "\xF4",
  "&ocirc;": "\xF4",
  "&ocy;": "\u043E",
  "&odash;": "\u229D",
  "&odblac;": "\u0151",
  "&odiv;": "\u2A38",
  "&odot;": "\u2299",
  "&odsold;": "\u29BC",
  "&oelig;": "\u0153",
  "&ofcir;": "\u29BF",
  "&ofr;": "\u{1D52C}",
  "&ogon;": "\u02DB",
  "&ograve": "\xF2",
  "&ograve;": "\xF2",
  "&ogt;": "\u29C1",
  "&ohbar;": "\u29B5",
  "&ohm;": "\u03A9",
  "&oint;": "\u222E",
  "&olarr;": "\u21BA",
  "&olcir;": "\u29BE",
  "&olcross;": "\u29BB",
  "&oline;": "\u203E",
  "&olt;": "\u29C0",
  "&omacr;": "\u014D",
  "&omega;": "\u03C9",
  "&omicron;": "\u03BF",
  "&omid;": "\u29B6",
  "&ominus;": "\u2296",
  "&oopf;": "\u{1D560}",
  "&opar;": "\u29B7",
  "&operp;": "\u29B9",
  "&oplus;": "\u2295",
  "&or;": "\u2228",
  "&orarr;": "\u21BB",
  "&ord;": "\u2A5D",
  "&order;": "\u2134",
  "&orderof;": "\u2134",
  "&ordf": "\xAA",
  "&ordf;": "\xAA",
  "&ordm": "\xBA",
  "&ordm;": "\xBA",
  "&origof;": "\u22B6",
  "&oror;": "\u2A56",
  "&orslope;": "\u2A57",
  "&orv;": "\u2A5B",
  "&oscr;": "\u2134",
  "&oslash": "\xF8",
  "&oslash;": "\xF8",
  "&osol;": "\u2298",
  "&otilde": "\xF5",
  "&otilde;": "\xF5",
  "&otimes;": "\u2297",
  "&otimesas;": "\u2A36",
  "&ouml": "\xF6",
  "&ouml;": "\xF6",
  "&ovbar;": "\u233D",
  "&par;": "\u2225",
  "&para": "\xB6",
  "&para;": "\xB6",
  "&parallel;": "\u2225",
  "&parsim;": "\u2AF3",
  "&parsl;": "\u2AFD",
  "&part;": "\u2202",
  "&pcy;": "\u043F",
  "&percnt;": "%",
  "&period;": ".",
  "&permil;": "\u2030",
  "&perp;": "\u22A5",
  "&pertenk;": "\u2031",
  "&pfr;": "\u{1D52D}",
  "&phi;": "\u03C6",
  "&phiv;": "\u03D5",
  "&phmmat;": "\u2133",
  "&phone;": "\u260E",
  "&pi;": "\u03C0",
  "&pitchfork;": "\u22D4",
  "&piv;": "\u03D6",
  "&planck;": "\u210F",
  "&planckh;": "\u210E",
  "&plankv;": "\u210F",
  "&plus;": "+",
  "&plusacir;": "\u2A23",
  "&plusb;": "\u229E",
  "&pluscir;": "\u2A22",
  "&plusdo;": "\u2214",
  "&plusdu;": "\u2A25",
  "&pluse;": "\u2A72",
  "&plusmn": "\xB1",
  "&plusmn;": "\xB1",
  "&plussim;": "\u2A26",
  "&plustwo;": "\u2A27",
  "&pm;": "\xB1",
  "&pointint;": "\u2A15",
  "&popf;": "\u{1D561}",
  "&pound": "\xA3",
  "&pound;": "\xA3",
  "&pr;": "\u227A",
  "&prE;": "\u2AB3",
  "&prap;": "\u2AB7",
  "&prcue;": "\u227C",
  "&pre;": "\u2AAF",
  "&prec;": "\u227A",
  "&precapprox;": "\u2AB7",
  "&preccurlyeq;": "\u227C",
  "&preceq;": "\u2AAF",
  "&precnapprox;": "\u2AB9",
  "&precneqq;": "\u2AB5",
  "&precnsim;": "\u22E8",
  "&precsim;": "\u227E",
  "&prime;": "\u2032",
  "&primes;": "\u2119",
  "&prnE;": "\u2AB5",
  "&prnap;": "\u2AB9",
  "&prnsim;": "\u22E8",
  "&prod;": "\u220F",
  "&profalar;": "\u232E",
  "&profline;": "\u2312",
  "&profsurf;": "\u2313",
  "&prop;": "\u221D",
  "&propto;": "\u221D",
  "&prsim;": "\u227E",
  "&prurel;": "\u22B0",
  "&pscr;": "\u{1D4C5}",
  "&psi;": "\u03C8",
  "&puncsp;": "\u2008",
  "&qfr;": "\u{1D52E}",
  "&qint;": "\u2A0C",
  "&qopf;": "\u{1D562}",
  "&qprime;": "\u2057",
  "&qscr;": "\u{1D4C6}",
  "&quaternions;": "\u210D",
  "&quatint;": "\u2A16",
  "&quest;": "?",
  "&questeq;": "\u225F",
  "&quot": '"',
  "&quot;": '"',
  "&rAarr;": "\u21DB",
  "&rArr;": "\u21D2",
  "&rAtail;": "\u291C",
  "&rBarr;": "\u290F",
  "&rHar;": "\u2964",
  "&race;": "\u223D\u0331",
  "&racute;": "\u0155",
  "&radic;": "\u221A",
  "&raemptyv;": "\u29B3",
  "&rang;": "\u27E9",
  "&rangd;": "\u2992",
  "&range;": "\u29A5",
  "&rangle;": "\u27E9",
  "&raquo": "\xBB",
  "&raquo;": "\xBB",
  "&rarr;": "\u2192",
  "&rarrap;": "\u2975",
  "&rarrb;": "\u21E5",
  "&rarrbfs;": "\u2920",
  "&rarrc;": "\u2933",
  "&rarrfs;": "\u291E",
  "&rarrhk;": "\u21AA",
  "&rarrlp;": "\u21AC",
  "&rarrpl;": "\u2945",
  "&rarrsim;": "\u2974",
  "&rarrtl;": "\u21A3",
  "&rarrw;": "\u219D",
  "&ratail;": "\u291A",
  "&ratio;": "\u2236",
  "&rationals;": "\u211A",
  "&rbarr;": "\u290D",
  "&rbbrk;": "\u2773",
  "&rbrace;": "}",
  "&rbrack;": "]",
  "&rbrke;": "\u298C",
  "&rbrksld;": "\u298E",
  "&rbrkslu;": "\u2990",
  "&rcaron;": "\u0159",
  "&rcedil;": "\u0157",
  "&rceil;": "\u2309",
  "&rcub;": "}",
  "&rcy;": "\u0440",
  "&rdca;": "\u2937",
  "&rdldhar;": "\u2969",
  "&rdquo;": "\u201D",
  "&rdquor;": "\u201D",
  "&rdsh;": "\u21B3",
  "&real;": "\u211C",
  "&realine;": "\u211B",
  "&realpart;": "\u211C",
  "&reals;": "\u211D",
  "&rect;": "\u25AD",
  "&reg": "\xAE",
  "&reg;": "\xAE",
  "&rfisht;": "\u297D",
  "&rfloor;": "\u230B",
  "&rfr;": "\u{1D52F}",
  "&rhard;": "\u21C1",
  "&rharu;": "\u21C0",
  "&rharul;": "\u296C",
  "&rho;": "\u03C1",
  "&rhov;": "\u03F1",
  "&rightarrow;": "\u2192",
  "&rightarrowtail;": "\u21A3",
  "&rightharpoondown;": "\u21C1",
  "&rightharpoonup;": "\u21C0",
  "&rightleftarrows;": "\u21C4",
  "&rightleftharpoons;": "\u21CC",
  "&rightrightarrows;": "\u21C9",
  "&rightsquigarrow;": "\u219D",
  "&rightthreetimes;": "\u22CC",
  "&ring;": "\u02DA",
  "&risingdotseq;": "\u2253",
  "&rlarr;": "\u21C4",
  "&rlhar;": "\u21CC",
  "&rlm;": "\u200F",
  "&rmoust;": "\u23B1",
  "&rmoustache;": "\u23B1",
  "&rnmid;": "\u2AEE",
  "&roang;": "\u27ED",
  "&roarr;": "\u21FE",
  "&robrk;": "\u27E7",
  "&ropar;": "\u2986",
  "&ropf;": "\u{1D563}",
  "&roplus;": "\u2A2E",
  "&rotimes;": "\u2A35",
  "&rpar;": ")",
  "&rpargt;": "\u2994",
  "&rppolint;": "\u2A12",
  "&rrarr;": "\u21C9",
  "&rsaquo;": "\u203A",
  "&rscr;": "\u{1D4C7}",
  "&rsh;": "\u21B1",
  "&rsqb;": "]",
  "&rsquo;": "\u2019",
  "&rsquor;": "\u2019",
  "&rthree;": "\u22CC",
  "&rtimes;": "\u22CA",
  "&rtri;": "\u25B9",
  "&rtrie;": "\u22B5",
  "&rtrif;": "\u25B8",
  "&rtriltri;": "\u29CE",
  "&ruluhar;": "\u2968",
  "&rx;": "\u211E",
  "&sacute;": "\u015B",
  "&sbquo;": "\u201A",
  "&sc;": "\u227B",
  "&scE;": "\u2AB4",
  "&scap;": "\u2AB8",
  "&scaron;": "\u0161",
  "&sccue;": "\u227D",
  "&sce;": "\u2AB0",
  "&scedil;": "\u015F",
  "&scirc;": "\u015D",
  "&scnE;": "\u2AB6",
  "&scnap;": "\u2ABA",
  "&scnsim;": "\u22E9",
  "&scpolint;": "\u2A13",
  "&scsim;": "\u227F",
  "&scy;": "\u0441",
  "&sdot;": "\u22C5",
  "&sdotb;": "\u22A1",
  "&sdote;": "\u2A66",
  "&seArr;": "\u21D8",
  "&searhk;": "\u2925",
  "&searr;": "\u2198",
  "&searrow;": "\u2198",
  "&sect": "\xA7",
  "&sect;": "\xA7",
  "&semi;": ";",
  "&seswar;": "\u2929",
  "&setminus;": "\u2216",
  "&setmn;": "\u2216",
  "&sext;": "\u2736",
  "&sfr;": "\u{1D530}",
  "&sfrown;": "\u2322",
  "&sharp;": "\u266F",
  "&shchcy;": "\u0449",
  "&shcy;": "\u0448",
  "&shortmid;": "\u2223",
  "&shortparallel;": "\u2225",
  "&shy": "\xAD",
  "&shy;": "\xAD",
  "&sigma;": "\u03C3",
  "&sigmaf;": "\u03C2",
  "&sigmav;": "\u03C2",
  "&sim;": "\u223C",
  "&simdot;": "\u2A6A",
  "&sime;": "\u2243",
  "&simeq;": "\u2243",
  "&simg;": "\u2A9E",
  "&simgE;": "\u2AA0",
  "&siml;": "\u2A9D",
  "&simlE;": "\u2A9F",
  "&simne;": "\u2246",
  "&simplus;": "\u2A24",
  "&simrarr;": "\u2972",
  "&slarr;": "\u2190",
  "&smallsetminus;": "\u2216",
  "&smashp;": "\u2A33",
  "&smeparsl;": "\u29E4",
  "&smid;": "\u2223",
  "&smile;": "\u2323",
  "&smt;": "\u2AAA",
  "&smte;": "\u2AAC",
  "&smtes;": "\u2AAC\uFE00",
  "&softcy;": "\u044C",
  "&sol;": "/",
  "&solb;": "\u29C4",
  "&solbar;": "\u233F",
  "&sopf;": "\u{1D564}",
  "&spades;": "\u2660",
  "&spadesuit;": "\u2660",
  "&spar;": "\u2225",
  "&sqcap;": "\u2293",
  "&sqcaps;": "\u2293\uFE00",
  "&sqcup;": "\u2294",
  "&sqcups;": "\u2294\uFE00",
  "&sqsub;": "\u228F",
  "&sqsube;": "\u2291",
  "&sqsubset;": "\u228F",
  "&sqsubseteq;": "\u2291",
  "&sqsup;": "\u2290",
  "&sqsupe;": "\u2292",
  "&sqsupset;": "\u2290",
  "&sqsupseteq;": "\u2292",
  "&squ;": "\u25A1",
  "&square;": "\u25A1",
  "&squarf;": "\u25AA",
  "&squf;": "\u25AA",
  "&srarr;": "\u2192",
  "&sscr;": "\u{1D4C8}",
  "&ssetmn;": "\u2216",
  "&ssmile;": "\u2323",
  "&sstarf;": "\u22C6",
  "&star;": "\u2606",
  "&starf;": "\u2605",
  "&straightepsilon;": "\u03F5",
  "&straightphi;": "\u03D5",
  "&strns;": "\xAF",
  "&sub;": "\u2282",
  "&subE;": "\u2AC5",
  "&subdot;": "\u2ABD",
  "&sube;": "\u2286",
  "&subedot;": "\u2AC3",
  "&submult;": "\u2AC1",
  "&subnE;": "\u2ACB",
  "&subne;": "\u228A",
  "&subplus;": "\u2ABF",
  "&subrarr;": "\u2979",
  "&subset;": "\u2282",
  "&subseteq;": "\u2286",
  "&subseteqq;": "\u2AC5",
  "&subsetneq;": "\u228A",
  "&subsetneqq;": "\u2ACB",
  "&subsim;": "\u2AC7",
  "&subsub;": "\u2AD5",
  "&subsup;": "\u2AD3",
  "&succ;": "\u227B",
  "&succapprox;": "\u2AB8",
  "&succcurlyeq;": "\u227D",
  "&succeq;": "\u2AB0",
  "&succnapprox;": "\u2ABA",
  "&succneqq;": "\u2AB6",
  "&succnsim;": "\u22E9",
  "&succsim;": "\u227F",
  "&sum;": "\u2211",
  "&sung;": "\u266A",
  "&sup1": "\xB9",
  "&sup1;": "\xB9",
  "&sup2": "\xB2",
  "&sup2;": "\xB2",
  "&sup3": "\xB3",
  "&sup3;": "\xB3",
  "&sup;": "\u2283",
  "&supE;": "\u2AC6",
  "&supdot;": "\u2ABE",
  "&supdsub;": "\u2AD8",
  "&supe;": "\u2287",
  "&supedot;": "\u2AC4",
  "&suphsol;": "\u27C9",
  "&suphsub;": "\u2AD7",
  "&suplarr;": "\u297B",
  "&supmult;": "\u2AC2",
  "&supnE;": "\u2ACC",
  "&supne;": "\u228B",
  "&supplus;": "\u2AC0",
  "&supset;": "\u2283",
  "&supseteq;": "\u2287",
  "&supseteqq;": "\u2AC6",
  "&supsetneq;": "\u228B",
  "&supsetneqq;": "\u2ACC",
  "&supsim;": "\u2AC8",
  "&supsub;": "\u2AD4",
  "&supsup;": "\u2AD6",
  "&swArr;": "\u21D9",
  "&swarhk;": "\u2926",
  "&swarr;": "\u2199",
  "&swarrow;": "\u2199",
  "&swnwar;": "\u292A",
  "&szlig": "\xDF",
  "&szlig;": "\xDF",
  "&target;": "\u2316",
  "&tau;": "\u03C4",
  "&tbrk;": "\u23B4",
  "&tcaron;": "\u0165",
  "&tcedil;": "\u0163",
  "&tcy;": "\u0442",
  "&tdot;": "\u20DB",
  "&telrec;": "\u2315",
  "&tfr;": "\u{1D531}",
  "&there4;": "\u2234",
  "&therefore;": "\u2234",
  "&theta;": "\u03B8",
  "&thetasym;": "\u03D1",
  "&thetav;": "\u03D1",
  "&thickapprox;": "\u2248",
  "&thicksim;": "\u223C",
  "&thinsp;": "\u2009",
  "&thkap;": "\u2248",
  "&thksim;": "\u223C",
  "&thorn": "\xFE",
  "&thorn;": "\xFE",
  "&tilde;": "\u02DC",
  "&times": "\xD7",
  "&times;": "\xD7",
  "&timesb;": "\u22A0",
  "&timesbar;": "\u2A31",
  "&timesd;": "\u2A30",
  "&tint;": "\u222D",
  "&toea;": "\u2928",
  "&top;": "\u22A4",
  "&topbot;": "\u2336",
  "&topcir;": "\u2AF1",
  "&topf;": "\u{1D565}",
  "&topfork;": "\u2ADA",
  "&tosa;": "\u2929",
  "&tprime;": "\u2034",
  "&trade;": "\u2122",
  "&triangle;": "\u25B5",
  "&triangledown;": "\u25BF",
  "&triangleleft;": "\u25C3",
  "&trianglelefteq;": "\u22B4",
  "&triangleq;": "\u225C",
  "&triangleright;": "\u25B9",
  "&trianglerighteq;": "\u22B5",
  "&tridot;": "\u25EC",
  "&trie;": "\u225C",
  "&triminus;": "\u2A3A",
  "&triplus;": "\u2A39",
  "&trisb;": "\u29CD",
  "&tritime;": "\u2A3B",
  "&trpezium;": "\u23E2",
  "&tscr;": "\u{1D4C9}",
  "&tscy;": "\u0446",
  "&tshcy;": "\u045B",
  "&tstrok;": "\u0167",
  "&twixt;": "\u226C",
  "&twoheadleftarrow;": "\u219E",
  "&twoheadrightarrow;": "\u21A0",
  "&uArr;": "\u21D1",
  "&uHar;": "\u2963",
  "&uacute": "\xFA",
  "&uacute;": "\xFA",
  "&uarr;": "\u2191",
  "&ubrcy;": "\u045E",
  "&ubreve;": "\u016D",
  "&ucirc": "\xFB",
  "&ucirc;": "\xFB",
  "&ucy;": "\u0443",
  "&udarr;": "\u21C5",
  "&udblac;": "\u0171",
  "&udhar;": "\u296E",
  "&ufisht;": "\u297E",
  "&ufr;": "\u{1D532}",
  "&ugrave": "\xF9",
  "&ugrave;": "\xF9",
  "&uharl;": "\u21BF",
  "&uharr;": "\u21BE",
  "&uhblk;": "\u2580",
  "&ulcorn;": "\u231C",
  "&ulcorner;": "\u231C",
  "&ulcrop;": "\u230F",
  "&ultri;": "\u25F8",
  "&umacr;": "\u016B",
  "&uml": "\xA8",
  "&uml;": "\xA8",
  "&uogon;": "\u0173",
  "&uopf;": "\u{1D566}",
  "&uparrow;": "\u2191",
  "&updownarrow;": "\u2195",
  "&upharpoonleft;": "\u21BF",
  "&upharpoonright;": "\u21BE",
  "&uplus;": "\u228E",
  "&upsi;": "\u03C5",
  "&upsih;": "\u03D2",
  "&upsilon;": "\u03C5",
  "&upuparrows;": "\u21C8",
  "&urcorn;": "\u231D",
  "&urcorner;": "\u231D",
  "&urcrop;": "\u230E",
  "&uring;": "\u016F",
  "&urtri;": "\u25F9",
  "&uscr;": "\u{1D4CA}",
  "&utdot;": "\u22F0",
  "&utilde;": "\u0169",
  "&utri;": "\u25B5",
  "&utrif;": "\u25B4",
  "&uuarr;": "\u21C8",
  "&uuml": "\xFC",
  "&uuml;": "\xFC",
  "&uwangle;": "\u29A7",
  "&vArr;": "\u21D5",
  "&vBar;": "\u2AE8",
  "&vBarv;": "\u2AE9",
  "&vDash;": "\u22A8",
  "&vangrt;": "\u299C",
  "&varepsilon;": "\u03F5",
  "&varkappa;": "\u03F0",
  "&varnothing;": "\u2205",
  "&varphi;": "\u03D5",
  "&varpi;": "\u03D6",
  "&varpropto;": "\u221D",
  "&varr;": "\u2195",
  "&varrho;": "\u03F1",
  "&varsigma;": "\u03C2",
  "&varsubsetneq;": "\u228A\uFE00",
  "&varsubsetneqq;": "\u2ACB\uFE00",
  "&varsupsetneq;": "\u228B\uFE00",
  "&varsupsetneqq;": "\u2ACC\uFE00",
  "&vartheta;": "\u03D1",
  "&vartriangleleft;": "\u22B2",
  "&vartriangleright;": "\u22B3",
  "&vcy;": "\u0432",
  "&vdash;": "\u22A2",
  "&vee;": "\u2228",
  "&veebar;": "\u22BB",
  "&veeeq;": "\u225A",
  "&vellip;": "\u22EE",
  "&verbar;": "|",
  "&vert;": "|",
  "&vfr;": "\u{1D533}",
  "&vltri;": "\u22B2",
  "&vnsub;": "\u2282\u20D2",
  "&vnsup;": "\u2283\u20D2",
  "&vopf;": "\u{1D567}",
  "&vprop;": "\u221D",
  "&vrtri;": "\u22B3",
  "&vscr;": "\u{1D4CB}",
  "&vsubnE;": "\u2ACB\uFE00",
  "&vsubne;": "\u228A\uFE00",
  "&vsupnE;": "\u2ACC\uFE00",
  "&vsupne;": "\u228B\uFE00",
  "&vzigzag;": "\u299A",
  "&wcirc;": "\u0175",
  "&wedbar;": "\u2A5F",
  "&wedge;": "\u2227",
  "&wedgeq;": "\u2259",
  "&weierp;": "\u2118",
  "&wfr;": "\u{1D534}",
  "&wopf;": "\u{1D568}",
  "&wp;": "\u2118",
  "&wr;": "\u2240",
  "&wreath;": "\u2240",
  "&wscr;": "\u{1D4CC}",
  "&xcap;": "\u22C2",
  "&xcirc;": "\u25EF",
  "&xcup;": "\u22C3",
  "&xdtri;": "\u25BD",
  "&xfr;": "\u{1D535}",
  "&xhArr;": "\u27FA",
  "&xharr;": "\u27F7",
  "&xi;": "\u03BE",
  "&xlArr;": "\u27F8",
  "&xlarr;": "\u27F5",
  "&xmap;": "\u27FC",
  "&xnis;": "\u22FB",
  "&xodot;": "\u2A00",
  "&xopf;": "\u{1D569}",
  "&xoplus;": "\u2A01",
  "&xotime;": "\u2A02",
  "&xrArr;": "\u27F9",
  "&xrarr;": "\u27F6",
  "&xscr;": "\u{1D4CD}",
  "&xsqcup;": "\u2A06",
  "&xuplus;": "\u2A04",
  "&xutri;": "\u25B3",
  "&xvee;": "\u22C1",
  "&xwedge;": "\u22C0",
  "&yacute": "\xFD",
  "&yacute;": "\xFD",
  "&yacy;": "\u044F",
  "&ycirc;": "\u0177",
  "&ycy;": "\u044B",
  "&yen": "\xA5",
  "&yen;": "\xA5",
  "&yfr;": "\u{1D536}",
  "&yicy;": "\u0457",
  "&yopf;": "\u{1D56A}",
  "&yscr;": "\u{1D4CE}",
  "&yucy;": "\u044E",
  "&yuml": "\xFF",
  "&yuml;": "\xFF",
  "&zacute;": "\u017A",
  "&zcaron;": "\u017E",
  "&zcy;": "\u0437",
  "&zdot;": "\u017C",
  "&zeetrf;": "\u2128",
  "&zeta;": "\u03B6",
  "&zfr;": "\u{1D537}",
  "&zhcy;": "\u0436",
  "&zigrarr;": "\u21DD",
  "&zopf;": "\u{1D56B}",
  "&zscr;": "\u{1D4CF}",
  "&zwj;": "\u200D",
  "&zwnj;": "\u200C"
};

// node_modules/postal-mime/dist/esm/text-format.js
var C1_ENTITY_REPLACEMENTS = /* @__PURE__ */ new Map([
  [128, 8364],
  [130, 8218],
  [131, 402],
  [132, 8222],
  [133, 8230],
  [134, 8224],
  [135, 8225],
  [136, 710],
  [137, 8240],
  [138, 352],
  [139, 8249],
  [140, 338],
  [142, 381],
  [145, 8216],
  [146, 8217],
  [147, 8220],
  [148, 8221],
  [149, 8226],
  [150, 8211],
  [151, 8212],
  [152, 732],
  [153, 8482],
  [154, 353],
  [155, 8250],
  [156, 339],
  [158, 382],
  [159, 376]
]);
function decodeHTMLEntities(str) {
  return str.replace(/&(#\d+|#x[a-f0-9]+|[a-z]+\d*);?/gi, (match2, entity) => {
    if (typeof htmlEntities[match2] === "string") {
      return htmlEntities[match2];
    }
    if (entity.charAt(0) !== "#" || match2.charAt(match2.length - 1) !== ";") {
      return match2;
    }
    let codePoint;
    if (entity.charAt(1).toLowerCase() === "x") {
      codePoint = parseInt(entity.slice(2), 16);
    } else {
      codePoint = parseInt(entity.slice(1), 10);
    }
    let output = "";
    if (codePoint === 0 || codePoint >= 55296 && codePoint <= 57343 || codePoint > 1114111) {
      return "\uFFFD";
    }
    codePoint = C1_ENTITY_REPLACEMENTS.get(codePoint) ?? codePoint;
    if (codePoint > 65535) {
      codePoint -= 65536;
      output += String.fromCharCode(codePoint >>> 10 & 1023 | 55296);
      codePoint = 56320 | codePoint & 1023;
    }
    output += String.fromCharCode(codePoint);
    return output;
  });
}
var hexByte = (value) => value.toString(16).toUpperCase().padStart(2, "0");
function escapeHtml(str) {
  return str.trim().replace(/[<>"'?&]/g, (c) => "&#x" + hexByte(c.charCodeAt(0)) + ";");
}
var MAILTO_UNSAFE = /[^A-Za-z0-9\-._~!$'()*+,;:@]+/g;
var PERCENT_ENCODED = Array.from({ length: 256 }, (_, byte) => "%" + hexByte(byte));
function encodeMailto(address) {
  return address.replace(MAILTO_UNSAFE, (run) => Array.from(textEncoder.encode(run), (byte) => PERCENT_ENCODED[byte]).join(""));
}
function textToHtml(str) {
  let html = escapeHtml(str).replace(/\n/g, "<br />");
  return "<div>" + html + "</div>";
}
function createFinder(str, regex) {
  let searchedFrom = Infinity;
  let found = null;
  return (pos) => {
    if (pos < searchedFrom || found && pos > found.index) {
      regex.lastIndex = pos;
      found = regex.exec(str);
      searchedFrom = pos;
    }
    return found;
  };
}
function throughLastTag(str, process) {
  const end = str.lastIndexOf(">") + 1;
  return process(str.slice(0, end)) + str.slice(end);
}
function replaceClosedTags(str, pattern, replacement) {
  return throughLastTag(str, (head) => head.replace(pattern, replacement));
}
function replaceTags(str, prefix, pattern, replacement) {
  const parts = [];
  let copied = 0;
  let searchFrom = 0;
  while (true) {
    prefix.lastIndex = searchFrom;
    const candidate = prefix.exec(str);
    if (!candidate) {
      break;
    }
    const start = candidate.index;
    const gt = str.indexOf(">", start);
    if (gt < 0) {
      break;
    }
    pattern.lastIndex = start;
    const match2 = pattern.exec(str);
    if (!match2) {
      searchFrom = gt + 1;
      continue;
    }
    parts.push(str.slice(copied, start), replacement(...match2));
    copied = searchFrom = start + match2[0].length;
  }
  parts.push(str.slice(copied));
  return parts.join("");
}
function replaceBlocks(str, open, openToGt, close, closeToGt, replacement) {
  const nextGt = createFinder(str, />/g);
  const nextClose = createFinder(str, close);
  const parts = [];
  let copied = 0;
  let searchFrom = 0;
  while (true) {
    open.lastIndex = searchFrom;
    const opener = open.exec(str);
    if (!opener) {
      break;
    }
    const start = opener.index;
    searchFrom = start + 1;
    let from = start + opener[0].length;
    if (openToGt) {
      const gt = nextGt(from);
      if (!gt) {
        break;
      }
      from = gt.index + 1;
    }
    const closer = nextClose(from);
    if (!closer) {
      break;
    }
    let end = closer.index + closer[0].length;
    if (closeToGt) {
      const gt = nextGt(end);
      if (!gt) {
        break;
      }
      end = gt.index + 1;
    }
    parts.push(str.slice(copied, start), replacement);
    copied = searchFrom = end;
  }
  parts.push(str.slice(copied));
  return parts.join("");
}
function stripThroughLastTag(str, prefix) {
  const limit = str.lastIndexOf(">");
  let last = -1;
  prefix.lastIndex = 0;
  let match2;
  while ((match2 = prefix.exec(str)) && match2.index < limit) {
    last = match2.index;
  }
  return last < 0 ? str : str.slice(str.indexOf(">", last) + 1);
}
function stripFromFirstTag(str, prefix) {
  prefix.lastIndex = 0;
  const match2 = prefix.exec(str);
  return match2 && match2.index < str.lastIndexOf(">") ? str.slice(0, match2.index) : str;
}
function htmlToText(str) {
  str = str.replace(/\r\n|[\n\r\u2028\u2029]/g, "");
  str = replaceBlocks(str, /<!--/g, false, /-->/g, false, " ");
  str = replaceClosedTags(str, /<br\b[^>]*>/gi, "\n");
  str = replaceClosedTags(str, /<\/?(p|div|table|tr|td|th)\b[^>]*>/gi, "\n\n");
  str = replaceBlocks(str, /<script\b/gi, true, /<\/script\b/gi, true, " ");
  str = replaceBlocks(str, /<style\b/gi, true, /<\/style\b/gi, true, " ");
  str = stripThroughLastTag(str, /<body\b/gi);
  str = stripThroughLastTag(str, /<\/head\b/gi);
  str = stripThroughLastTag(str, /<!doctype\b/gi);
  str = stripFromFirstTag(str, /<\/body\b/gi);
  str = stripFromFirstTag(str, /<\/html\b/gi);
  str = throughLastTag(str, (head) => replaceTags(head, /<a\b/gi, /<a\b[^>]*href\s*=\s*["']?([^\s"']+)[^>]*>/iy, (match2, href) => ` (${href}) `));
  str = replaceClosedTags(str, /<\/?(span|em|i|strong|b|u|a)\b[^>]*>/gi, "");
  str = replaceTags(str, /<li\b/gi, /<li\b[^>]*>[\n\u0001\s]*/iy, () => "* ");
  str = replaceClosedTags(str, /<hr\b[^>]*>/g, "\n-------------\n");
  str = replaceClosedTags(str, /<[^>]*>/g, " ");
  str = str.replace(/\u0001/g, "\n").replace(/[ \t]+/g, " ").replace(/^\s+$/gm, "").replace(/\n\n+/g, "\n\n").replace(/^\n+/, "\n").replace(/\n+$/, "\n");
  str = decodeHTMLEntities(str);
  return str;
}
var dateFormatter = null;
function formatDate(date) {
  if (typeof Intl === "undefined") {
    return date;
  }
  const parsed = new Date(date);
  if (isNaN(parsed.getTime())) {
    return date;
  }
  dateFormatter ??= new Intl.DateTimeFormat("default", {
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    second: "numeric",
    hour12: false
  });
  return dateFormatter.format(parsed);
}
function formatTextAddress(address) {
  return (address.name ? [address.name, `<${address.address}>`] : [address.address]).join(" ");
}
function formatTextAddresses(addresses) {
  let parts = [];
  let processAddress = (address, partCounter) => {
    if (partCounter) {
      parts.push(", ");
    }
    if (address.group) {
      let groupStart = `${address.name}:`;
      let groupEnd = `;`;
      parts.push(groupStart);
      address.group.forEach(processAddress);
      parts.push(groupEnd);
    } else {
      parts.push(formatTextAddress(address));
    }
  };
  addresses.forEach(processAddress);
  return parts.join("");
}
function formatHtmlAddress(address) {
  return `<a href="mailto:${escapeHtml(encodeMailto(address.address))}" class="postal-email-address">${escapeHtml(address.name || `<${address.address}>`)}</a>`;
}
function formatHtmlAddresses(addresses) {
  let parts = [];
  let processAddress = (address, partCounter) => {
    if (partCounter) {
      parts.push('<span class="postal-email-address-separator">, </span>');
    }
    if (address.group) {
      let groupStart = `<span class="postal-email-address-group">${escapeHtml(address.name)}:</span>`;
      let groupEnd = `<span class="postal-email-address-group">;</span>`;
      parts.push(groupStart);
      address.group.forEach(processAddress);
      parts.push(groupEnd);
    } else {
      parts.push(formatHtmlAddress(address));
    }
  };
  addresses.forEach(processAddress);
  return parts.join(" ");
}
function foldLines(str, lineLength, afterSpace) {
  str = (str || "").toString();
  lineLength = lineLength || 76;
  let pos = 0, len = str.length, result = "", line, match2;
  while (pos < len) {
    line = str.slice(pos, pos + lineLength);
    if (line.length < lineLength) {
      result += line;
      break;
    }
    if (match2 = line.match(/^[^\n\r]*(\r?\n|\r)/)) {
      line = match2[0];
      result += line;
      pos += line.length;
      continue;
    } else if ((match2 = line.match(/(\s+)[^\s]*$/)) && match2[0].length - (afterSpace ? (match2[1] || "").length : 0) < line.length) {
      line = line.slice(0, line.length - (match2[0].length - (afterSpace ? (match2[1] || "").length : 0)));
    } else if (match2 = str.slice(pos + line.length).match(/^[^\s]+(\s*)/)) {
      line = line + match2[0].slice(0, match2[0].length - (!afterSpace ? (match2[1] || "").length : 0));
    }
    result += line;
    pos += line.length;
    if (pos < len) {
      result += "\r\n";
    }
  }
  return result;
}
function formatTextHeader(message) {
  let rows = [];
  if (message.from) {
    rows.push({ key: "From", val: formatTextAddresses([message.from]) });
  }
  if (message.subject) {
    rows.push({ key: "Subject", val: message.subject });
  }
  if (message.date) {
    rows.push({ key: "Date", val: formatDate(message.date) });
  }
  if (message.to && message.to.length) {
    rows.push({ key: "To", val: formatTextAddresses(message.to) });
  }
  if (message.cc && message.cc.length) {
    rows.push({ key: "Cc", val: formatTextAddresses(message.cc) });
  }
  if (message.bcc && message.bcc.length) {
    rows.push({ key: "Bcc", val: formatTextAddresses(message.bcc) });
  }
  let maxKeyLength = rows.map((r) => r.key.length).reduce((acc, cur) => {
    return cur > acc ? cur : acc;
  }, 0);
  const lines = rows.flatMap((row) => {
    let sepLen = maxKeyLength - row.key.length;
    let prefix = `${row.key}: ${" ".repeat(sepLen)}`;
    let emptyPrefix = `${" ".repeat(row.key.length + 1)} ${" ".repeat(sepLen)}`;
    let foldedLines = foldLines(row.val, 80, true).split(/\r?\n/).map((line) => line.trim());
    return foldedLines.map((line, i) => `${i ? emptyPrefix : prefix}${line}`);
  });
  let maxLineLength = lines.map((r) => r.length).reduce((acc, cur) => {
    return cur > acc ? cur : acc;
  }, 0);
  let lineMarker = "-".repeat(maxLineLength);
  let template = `
${lineMarker}
${lines.join("\n")}
${lineMarker}
`;
  return template;
}
function formatHtmlHeader(message) {
  let rows = [];
  if (message.from) {
    rows.push(
      // through the plural formatter, because `From:` may hold RFC 5322 group syntax
      // and a group has no address of its own
      `<div class="postal-email-header-key">From</div><div class="postal-email-header-value">${formatHtmlAddresses([message.from])}</div>`
    );
  }
  if (message.subject) {
    rows.push(`<div class="postal-email-header-key">Subject</div><div class="postal-email-header-value postal-email-header-subject">${escapeHtml(message.subject)}</div>`);
  }
  if (message.date) {
    rows.push(`<div class="postal-email-header-key">Date</div><div class="postal-email-header-value postal-email-header-date" data-date="${escapeHtml(message.date)}">${escapeHtml(formatDate(message.date))}</div>`);
  }
  if (message.to && message.to.length) {
    rows.push(`<div class="postal-email-header-key">To</div><div class="postal-email-header-value">${formatHtmlAddresses(message.to)}</div>`);
  }
  if (message.cc && message.cc.length) {
    rows.push(`<div class="postal-email-header-key">Cc</div><div class="postal-email-header-value">${formatHtmlAddresses(message.cc)}</div>`);
  }
  if (message.bcc && message.bcc.length) {
    rows.push(`<div class="postal-email-header-key">Bcc</div><div class="postal-email-header-value">${formatHtmlAddresses(message.bcc)}</div>`);
  }
  let template = `<div class="postal-email-header">${rows.length ? '<div class="postal-email-header-row">' : ""}${rows.join('</div>\n<div class="postal-email-header-row">')}${rows.length ? "</div>" : ""}</div>`;
  return template;
}

// node_modules/postal-mime/dist/esm/address-parser.js
var ATOM = 1;
var QUOTED = 2;
var LITERAL = 3;
var ODD = 4;
var BAD = 5;
var GAP_WSP = 1;
var GAP_COMMENT = 2;
var GAP_HARD = 4;
var GAP_CONTROL = 8;
var AT = 64;
var DOT = 46;
var LT = 60;
var GT = 62;
var COMMA = 44;
var COLON = 58;
var SEMICOLON = 59;
var SPECIALS = '()<>[]:;@\\,."';
var ODD_CHAR = /[\s\u0080-\u009f\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;
var LITERAL_CHAR = /[A-Za-z0-9.:-]/;
var DOT_ATOM = /^[^\s"(),.:;<>@[\\\]\x00-\x1f\x7f]+(?:\.[^\s"(),.:;<>@[\\\]\x00-\x1f\x7f]+)*$/;
var CONTROL_CHAR = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
function isDotAtom(text) {
  return DOT_ATOM.test(text) && !ODD_CHAR.test(text);
}
function quoteString(value) {
  return '"' + value.replace(/["\\]/g, "\\$&") + '"';
}
var Tokens = class {
  constructor(str) {
    this.count = 0;
    this.tail = 0;
    this.slots = new Int32Array(32);
    this.comments = [];
    this.str = str;
  }
  push(kind, start, end, gap) {
    const at = this.count * 4;
    if (at + 4 > this.slots.length) {
      const grown = new Int32Array(this.slots.length * 2);
      grown.set(this.slots);
      this.slots = grown;
    }
    this.slots[at] = kind;
    this.slots[at + 1] = start;
    this.slots[at + 2] = end;
    this.slots[at + 3] = gap;
    this.count++;
  }
  kind(i) {
    return i < this.count ? this.slots[i * 4] : 0;
  }
  start(i) {
    return this.slots[i * 4 + 1];
  }
  end(i) {
    return this.slots[i * 4 + 2];
  }
  gap(i) {
    return i < this.count ? this.slots[i * 4 + 3] : this.tail;
  }
  text(i) {
    return this.str.slice(this.start(i), this.end(i));
  }
};
function foldLength(str, i) {
  if (str.charCodeAt(i) === 13 && str.charCodeAt(i + 1) !== 10) {
    return 0;
  }
  const next = str.charCodeAt(i) === 13 ? i + 2 : i + 1;
  const code = str.charCodeAt(next);
  return code === 32 || code === 9 ? next - i : 0;
}
function skipDelimited(str, i) {
  const quoted = str.charCodeAt(i) === 34;
  let depth = 1;
  for (i++; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 92) {
      i++;
    } else if (quoted ? code === 34 : code === 41) {
      if (!--depth) {
        return i + 1;
      }
    } else if (!quoted && code === 40) {
      depth++;
    }
  }
  return -1;
}
function skipLiteral(str, i) {
  const inner = (at) => {
    while (str[at] === " " || str[at] === "	") {
      at++;
    }
    return at;
  };
  const from = inner(i + 1);
  let to = from;
  while (to < str.length && LITERAL_CHAR.test(str[to])) {
    to++;
  }
  const close = inner(to);
  return to > from && str[close] === "]" ? close + 1 : -1;
}
function hasHardBreak(str, from, to) {
  for (let i = from; i < to; i++) {
    const code = str.charCodeAt(i);
    if (code === 13 || code === 10) {
      const fold = foldLength(str, i);
      if (!fold) {
        return true;
      }
      i += fold - 1;
    } else if (code < 32 && code !== 9 || code === 127) {
      return true;
    }
  }
  return false;
}
function tokenize(str) {
  const tokens = new Tokens(str);
  const len = str.length;
  let gap = 0;
  let i = 0;
  const push = (kind, end) => {
    tokens.push(kind, i, end, gap);
    gap = 0;
    i = end;
  };
  while (i < len) {
    const code = str.charCodeAt(i);
    if (code === 32 || code === 9) {
      gap |= GAP_WSP;
      i++;
    } else if (code === 13 || code === 10) {
      const fold = foldLength(str, i);
      gap |= fold ? GAP_WSP : GAP_WSP | GAP_HARD;
      i += fold || 1;
    } else if (code < 32 || code === 127) {
      gap |= GAP_HARD | GAP_CONTROL;
      i++;
    } else if (code === 40) {
      const end = skipDelimited(str, i);
      if (end < 0) {
        push(BAD, len);
      } else {
        tokens.comments.push(tokens.count, i, end);
        gap |= hasHardBreak(str, i, end) ? GAP_COMMENT | GAP_HARD : GAP_COMMENT;
        i = end;
      }
    } else if (code === 34) {
      const end = skipDelimited(str, i);
      push(end < 0 ? BAD : QUOTED, end < 0 ? len : end);
    } else if (code === 91 && tokens.count && tokens.kind(tokens.count - 1) === AT) {
      const end = skipLiteral(str, i);
      push(end < 0 ? code : LITERAL, end < 0 ? i + 1 : end);
    } else if (SPECIALS.includes(str[i])) {
      push(code, i + 1);
    } else {
      const odd = code >= 128 && ODD_CHAR.test(str[i]);
      let end = i + 1;
      while (end < len) {
        const next = str.charCodeAt(end);
        if (next <= 32 || next === 127 || SPECIALS.includes(str[end]) || (next >= 128 && ODD_CHAR.test(str[end])) !== odd) {
          break;
        }
        end++;
      }
      push(odd ? ODD : ATOM, end);
    }
  }
  tokens.tail = gap;
  return tokens;
}
function unquote(text) {
  return text.slice(1, -1).replace(/\\([\s\S])/g, "$1").replace(/\r?\n(?=[ \t])/g, "").replace(/[\r\n]+/g, " ").replace(/[\x00-\x08\x0b-\x1f\x7f]+/g, "");
}
function collapse(text) {
  return text.replace(/[\x00-\x08\x0e-\x1f\x7f]+/g, "").replace(/\s+/g, " ").trim();
}
function changesWhenMapped(spec) {
  if (!/[^\x00-\x7f]/.test(spec.local + spec.domain)) {
    return false;
  }
  const map = (text) => text.replace(/[^\x00-\x7f]/gu, (char) => char.normalize("NFKC"));
  const delimiters = map((spec.local + spec.domain).replace(/[\x00-\x7f]+/g, ""));
  const domain = map(spec.domain).replace(/\p{Default_Ignorable_Code_Point}+/gu, "").replace(/\u3002/g, ".");
  return /[\s"(),:;<>@[\\\]]/.test(delimiters) || /^\.|\.\.|\.$/.test(domain);
}
var Parser = class {
  constructor(str) {
    this.commentAt = 0;
    this.tokens = tokenize(str);
  }
  /** Gap in front of a token of a range, there is none past the end of it */
  gapWithin(i, to) {
    return i < to ? this.tokens.gap(i) : 0;
  }
  /** local-part = word *("." word), up to and with the '@'. Doubled and trailing dots are read over when all words are atoms */
  localPart(i, to) {
    const t = this.tokens;
    const words = [];
    let gaps = 0;
    let quoted = false;
    let doubledDots = false;
    for (; ; ) {
      const kind = i < to ? t.kind(i) : 0;
      if (kind === ATOM || kind === QUOTED) {
        if (kind === QUOTED && hasHardBreak(t.str, t.start(i), t.end(i))) {
          return null;
        }
        quoted = quoted || kind === QUOTED;
        words.push(kind === QUOTED ? unquote(t.text(i)) : t.text(i));
        gaps |= this.gapWithin(++i, to);
      } else if (words.length && (kind === DOT || kind === AT)) {
        words.push("");
        doubledDots = true;
      } else {
        return null;
      }
      const separator = i < to ? t.kind(i) : 0;
      if (separator !== DOT && separator !== AT || doubledDots && quoted) {
        return null;
      }
      gaps |= this.gapWithin(++i, to);
      if (separator === AT) {
        const local = words.join(".");
        return {
          next: i,
          text: doubledDots || isDotAtom(local) ? local : quoteString(local),
          gaps,
          tolerated: doubledDots
        };
      }
    }
  }
  /** domain = domain-literal / atom *("." atom). A dot at the very end of the range is read over */
  domain(i, to) {
    const t = this.tokens;
    if (i < to && t.kind(i) === LITERAL) {
      return { next: i + 1, text: t.text(i).replace(/[ \t]+/g, ""), gaps: 0, tolerated: false };
    }
    let text = "";
    let gaps = 0;
    while (i < to && t.kind(i) === ATOM) {
      text += t.text(i++);
      if (i >= to || t.kind(i) !== DOT) {
        return { next: i, text, gaps, tolerated: false };
      }
      gaps |= t.gap(i);
      if (i + 1 === to && !t.gap(i)) {
        return { next: to, text, gaps, tolerated: true };
      }
      text += ".";
      gaps |= this.gapWithin(++i, to);
    }
    return null;
  }
  /**
   * addr-spec = local-part "@" domain (RFC 5322 3.4.1), obs-local-part and obs-domain included.
   * The one definition of an address: every form goes through here. null when it does not match.
   */
  addrSpec(from, to) {
    const local = this.localPart(from, to);
    const domain = local && this.domain(local.next, to);
    if (!local || !domain) {
      return null;
    }
    const gaps = local.gaps | domain.gaps;
    const tolerated = local.tolerated || domain.tolerated;
    if (gaps & GAP_HARD || tolerated && (gaps || local.text.startsWith('"'))) {
      return null;
    }
    return { next: domain.next, local: local.text, domain: domain.text, compact: !gaps, tolerated };
  }
  /** Narrows a range to what is left once the invisible characters at its edges are taken off */
  trim(from, to) {
    const t = this.tokens;
    while (from < to && t.kind(from) === ODD) {
      from++;
    }
    while (to > from && t.kind(to - 1) === ODD) {
      to--;
    }
    return [from, to];
  }
  /** The addr-spec that takes up all of a range, null when there is none */
  whole(from, to) {
    const spec = this.addrSpec(from, to);
    return spec && spec.next === to && !changesWhenMapped(spec) ? spec : null;
  }
  /**
   * Start of the last '@' of a range together with what is written up against the front of it,
   * -1 unless whitespace parts it from a word in front
   */
  lastWordWithAt(from, to) {
    const t = this.tokens;
    let start = to - 1;
    while (start >= from && t.kind(start) !== AT) {
      start--;
    }
    while (start > from && !t.gap(start) && [ATOM, QUOTED, DOT].includes(t.kind(start - 1))) {
      start--;
    }
    const parted = start > from && t.gap(start) & GAP_WSP && !(t.gap(start) & GAP_HARD);
    return parted && [ATOM, QUOTED, LITERAL].includes(t.kind(start - 1)) ? start : -1;
  }
  /**
   * Reads a range that has to be an address as a whole, loose words in front of it aside
   *
   * @return The address with the range of the words in front of it, null when there is none
   */
  content(first, end) {
    const [from, to] = this.trim(first, end);
    const spec = this.whole(from, to);
    if (spec) {
      return { address: `${spec.local}@${spec.domain}`, leadFrom: from, leadTo: from };
    }
    const start = this.lastWordWithAt(from, to);
    const last = start > from ? this.whole(start, to) : null;
    if (!last || !last.compact || last.tolerated) {
      return null;
    }
    const address = `${last.local}@${last.domain}`;
    if (!this.namesDomain(from, start)) {
      return { address, leadFrom: from, leadTo: start };
    }
    return this.onlyRepeats(from, start, last) ? { address, leadFrom: start, leadTo: start } : null;
  }
  /** Whether unquoted text holds an '@' with something behind it a reader could take for a domain */
  namesDomain(from, to) {
    const t = this.tokens;
    for (let i = from; i < to; i++) {
      if (t.kind(i) === AT && i + 1 < to) {
        return true;
      }
    }
    return false;
  }
  /** Whether a range holds nothing but '>' */
  onlyClosers(from, to) {
    while (from < to && this.tokens.kind(from) === GT) {
      from++;
    }
    return from === to;
  }
  /** Whether a range only spells an address again, any number of times */
  onlyRepeats(from, to, spec) {
    while (from < to) {
      const again = this.addrSpec(from, to);
      if (!again || !again.compact || again.local !== spec.local || again.domain !== spec.domain) {
        return false;
      }
      from = again.next;
    }
    return true;
  }
  /** obs-route = *(CFWS / ",") "@" domain *("," [CFWS] ["@" domain]) ":" (RFC 5322 4.4). Offset past the ':', or i when there is none */
  route(i) {
    const t = this.tokens;
    let at = i;
    let seen = false;
    for (; ; ) {
      if (t.kind(at) === COMMA) {
        at++;
      } else if (t.kind(at) === AT) {
        seen = true;
        at++;
        if (t.kind(at) === LITERAL) {
          at++;
        } else {
          while (t.kind(at) === ATOM) {
            at++;
            if (t.kind(at) !== DOT) {
              break;
            }
            at++;
          }
        }
      } else {
        return seen && t.kind(at) === COLON ? at + 1 : i;
      }
    }
  }
  /** Display text of a range: words as they stand, quotes and comments taken out */
  name(from, to, brackets = true) {
    const t = this.tokens;
    const parts = [];
    for (let i = from; i < to; i++) {
      if (i > from && t.gap(i) & (GAP_WSP | GAP_COMMENT)) {
        parts.push(" ");
      }
      if (brackets || t.kind(i) !== LT && t.kind(i) !== GT) {
        parts.push(t.kind(i) === QUOTED ? unquote(t.text(i)) : t.text(i).replace(/\s+/g, " "));
      }
    }
    return parts.join("").trim();
  }
  /** Comments of the entry that ends at token `to`. The cursor only moves forward */
  comments(to) {
    const list = this.tokens.comments;
    const found = [];
    while (this.commentAt < list.length && list[this.commentAt] <= to) {
      found.push(collapse(unquote(this.tokens.str.slice(list[this.commentAt + 1], list[this.commentAt + 2]))));
      this.commentAt += 3;
    }
    return found.filter((text) => text).join(" ");
  }
  /** The field as written between two separators */
  source(from, to) {
    const t = this.tokens;
    return t.str.slice(from ? t.end(from - 1) : 0, to < t.count ? t.start(to) : t.str.length);
  }
  /** An entry that names no mailbox, its text is kept as the name */
  refuse(from, to, comment) {
    const raw = this.source(from, to);
    if (from < to && raw.includes("@")) {
      return { address: "", name: CONTROL_CHAR.test(raw) ? this.controlledName(from, to) : collapse(raw) };
    }
    return { address: "", name: this.name(from, to, false) || comment };
  }
  /** Whether a range, or a gap at its edges, holds a control character. Comments do not count */
  hasControl(from, to) {
    const t = this.tokens;
    for (let i = from; i <= to; i++) {
      if (t.gap(i) & GAP_CONTROL || i < to && t.kind(i) === QUOTED && CONTROL_CHAR.test(t.text(i))) {
        return true;
      }
    }
    return false;
  }
  /** Name of an entry that is refused for a control character. Cleaned, its address would look like a valid one */
  controlledName(from, to) {
    const [first, last] = this.trim(from, to);
    const start = this.brackets(from, to)?.nameTo ?? this.lastWordWithAt(first, last);
    const name = this.name(from, start < 0 ? to : start);
    return decodeWords(name).includes("@") ? "" : name;
  }
  /** Finds the last '<' of an entry and what belongs to it, null when the entry has no '<' */
  brackets(from, to) {
    const t = this.tokens;
    let open = to - 1;
    while (open >= from && t.kind(open) !== LT) {
      open--;
    }
    if (open < from) {
      return null;
    }
    let nameTo = open;
    while (nameTo > from && t.kind(nameTo - 1) === LT) {
      nameTo--;
    }
    const start = this.route(open + 1);
    let close = start;
    while (close < to && t.kind(close) !== GT) {
      close++;
    }
    let next = close;
    while (next < to && (t.kind(next) === GT || t.kind(next) === ODD)) {
      next++;
    }
    return { nameTo, start, close, next };
  }
  /** The mailbox of an entry with angle brackets, null when it names none */
  bracketed({ nameTo, start, close, next }, from, to) {
    if (next < to || close === to && to !== this.tokens.count) {
      return null;
    }
    const read = this.content(start, close);
    if (!read || !this.namesDomain(from, nameTo)) {
      return read;
    }
    const named = this.content(from, nameTo)?.address;
    return named === read.address || named === `'${read.address}'` ? read : null;
  }
  entry(from, to, comment) {
    if (from < to && this.tokens.kind(to - 1) === BAD) {
      return this.refuse(from, to, comment);
    }
    const brackets = this.brackets(from, to);
    if (!brackets && isEncodedWordsOnly(this.source(from, to).trim())) {
      return { address: "", name: collapse(this.source(from, to)) };
    }
    if (this.hasControl(brackets ? brackets.start : from, brackets ? brackets.close : to)) {
      return { address: "", name: this.controlledName(from, to) };
    }
    const read = brackets ? this.bracketed(brackets, from, to) : this.content(from, to);
    if (!read) {
      return this.refuse(from, to, comment);
    }
    const words = [brackets ? this.name(from, brackets.nameTo) : "", this.name(read.leadFrom, read.leadTo)];
    const name = words.filter((text) => text).join(" ") || comment;
    return { address: read.address, name: name === read.address ? "" : name };
  }
  /** address-list, obs-addr-list, group, and ';' as a separator outside of groups */
  list() {
    const t = this.tokens;
    const result = [];
    let group = null;
    let from = 0;
    let phrase = true;
    let afterGroup = false;
    let fragments = [];
    for (let i = 0; i <= t.count; i++) {
      const kind = t.kind(i);
      if (i < t.count) {
        if (kind === LT) {
          phrase = false;
          i = this.route(i + 1) - 1;
          continue;
        } else if (kind !== COMMA && kind !== SEMICOLON && (kind !== COLON || !phrase)) {
          phrase = phrase && kind !== AT;
          continue;
        }
      }
      const comment = this.comments(i);
      const target = group ? group.group : result;
      if (kind === COLON) {
        fragments = [];
        if (!group) {
          group = { name: this.name(from, i) || comment, group: [] };
          result.push(group);
        }
        afterGroup = false;
      } else if (i > from && result.length && this.onlyClosers(from, i)) {
        fragments = [];
      } else if (i > from || comment && !afterGroup) {
        const entry = this.entry(from, i, comment);
        if (entry.address && entry.name && fragments.length && t.kind(from) !== LT) {
          entry.name = fragments.map((fragment) => fragment.name).concat(entry.name).join(", ");
          target.length -= fragments.length;
        }
        if (entry.address || !entry.name || this.source(from, i).includes("@")) {
          fragments = [];
        } else {
          fragments.push(entry);
        }
        target.push(entry);
        afterGroup = false;
      }
      if (kind === SEMICOLON && group) {
        group = null;
        fragments = [];
        afterGroup = true;
      }
      from = i + 1;
      phrase = true;
    }
    return result;
  }
};
function decodeName(entry) {
  const name = decodeWords(entry.name);
  return { address: entry.address, name: name === entry.address ? "" : name };
}
function addressParser(str, options) {
  const list = new Parser((str || "").toString()).list();
  if (options?.flatten) {
    return list.flatMap((entry) => entry.group ? entry.group.map(decodeName) : [decodeName(entry)]);
  }
  return list.map((entry) => entry.group ? { name: decodeWords(entry.name), group: entry.group.map(decodeName) } : decodeName(entry));
}
var address_parser_default = addressParser;

// node_modules/postal-mime/dist/esm/base64-encoder.js
function base64ArrayBuffer(arrayBuffer) {
  let base64 = "";
  const encodings = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const bytes = new Uint8Array(arrayBuffer);
  const byteLength = bytes.byteLength;
  const byteRemainder = byteLength % 3;
  const mainLength = byteLength - byteRemainder;
  let a, b, c, d;
  let chunk;
  for (let i = 0; i < mainLength; i = i + 3) {
    chunk = bytes[i] << 16 | bytes[i + 1] << 8 | bytes[i + 2];
    a = (chunk & 16515072) >> 18;
    b = (chunk & 258048) >> 12;
    c = (chunk & 4032) >> 6;
    d = chunk & 63;
    base64 += encodings[a] + encodings[b] + encodings[c] + encodings[d];
  }
  if (byteRemainder === 1) {
    chunk = bytes[mainLength];
    a = (chunk & 252) >> 2;
    b = (chunk & 3) << 4;
    base64 += encodings[a] + encodings[b] + "==";
  } else if (byteRemainder === 2) {
    chunk = bytes[mainLength] << 8 | bytes[mainLength + 1];
    a = (chunk & 64512) >> 10;
    b = (chunk & 1008) >> 4;
    c = (chunk & 15) << 2;
    base64 += encodings[a] + encodings[b] + encodings[c] + "=";
  }
  return base64;
}

// node_modules/postal-mime/dist/esm/otp-token.js
var MAX_FIELD_LENGTH = 8192;
var NUMBER = /-?(?:\d{1,12}\.\d{1,3}|\d{1,15})/y;
var STRING = /"((?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\])*)"/y;
var TOKEN = /[A-Za-z*][!#$%&'*+\-.^_`|~0-9A-Za-z:/]*/y;
var BYTE_SEQUENCE = /:[A-Za-z0-9+/=]*:/y;
var BOOLEAN = /\?[01]/y;
var DATE = /@-?\d{1,15}/y;
var DISPLAY_STRING = /%"((?:[\x20\x21\x23\x24\x26-\x7e]|%[0-9a-f]{2})*)"/y;
var KEY = /[a-z*][a-z0-9_\-.*]*/y;
var SPACES = / */y;
function match(cursor, re) {
  re.lastIndex = cursor.pos;
  const result = re.exec(cursor.input);
  if (result) {
    cursor.pos = re.lastIndex;
  }
  return result;
}
function parseString(cursor) {
  const result = match(cursor, STRING);
  return result && result[1].replace(/\\(["\\])/g, "$1");
}
function isDisplayString(cursor) {
  const result = match(cursor, DISPLAY_STRING);
  if (!result) {
    return false;
  }
  try {
    decodeURIComponent(result[1]);
    return true;
  } catch {
    return false;
  }
}
function parseBareItem(cursor) {
  const c = cursor.input.charAt(cursor.pos);
  switch (c) {
    case '"':
      return parseString(cursor) ?? false;
    case ":":
      return !!match(cursor, BYTE_SEQUENCE);
    case "?":
      return !!match(cursor, BOOLEAN);
    case "@":
      return !!match(cursor, DATE);
    case "%":
      return isDisplayString(cursor);
  }
  return !!match(cursor, c === "-" || c >= "0" && c <= "9" ? NUMBER : TOKEN);
}
function parseStringItem(value) {
  const cursor = { input: value, pos: 0 };
  match(cursor, SPACES);
  const item = parseString(cursor);
  if (item === null) {
    return null;
  }
  const params = /* @__PURE__ */ new Map();
  while (cursor.input[cursor.pos] === ";") {
    cursor.pos++;
    match(cursor, SPACES);
    const key = match(cursor, KEY);
    if (!key) {
      return null;
    }
    let paramValue = true;
    if (cursor.input[cursor.pos] === "=") {
      cursor.pos++;
      paramValue = parseBareItem(cursor);
      if (paramValue === false) {
        return null;
      }
    }
    params.set(key[0], paramValue);
  }
  match(cursor, SPACES);
  return cursor.pos === cursor.input.length ? { value: item, params } : null;
}
function isOtpOrigin(origin) {
  let url;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.origin !== origin || !/^([a-z0-9_-]+\.)*[a-z0-9_-]+$|^\[[0-9a-f:.]+\]$/.test(url.hostname)) {
    return false;
  }
  const isLoopback = /^(localhost|.+\.localhost|127(\.\d+){3}|\[::1\])$/.test(url.hostname);
  return url.protocol === "https:" || url.protocol === "http:" && isLoopback;
}
function getOtp(headers) {
  let otpHeader;
  for (const header of headers) {
    if (header.key === "otp-token") {
      if (otpHeader) {
        return void 0;
      }
      otpHeader = header;
    }
  }
  if (!otpHeader || otpHeader.value.length > MAX_FIELD_LENGTH) {
    return void 0;
  }
  const parsed = parseStringItem(otpHeader.value);
  const origin = parsed?.params.get("origin");
  if (!parsed?.value || typeof origin !== "string" || !isOtpOrigin(origin)) {
    return void 0;
  }
  return { code: parsed.value, origin };
}

// node_modules/postal-mime/dist/esm/postal-mime.js
function isReadableStream(value) {
  return !!value && typeof value.getReader === "function";
}
function isBlob(value) {
  return value instanceof Blob || Object.prototype.toString.call(value) === "[object Blob]";
}
function isArrayBuffer(value) {
  const tag = Object.prototype.toString.call(value);
  return tag === "[object ArrayBuffer]" || tag === "[object SharedArrayBuffer]";
}
var ATTACHMENT_ENCODINGS = /* @__PURE__ */ new Set(["arraybuffer", "base64", "utf8"]);
function parseAttachmentEncoding(value) {
  const encoding = String(value || "").replace(/[-_\s]/g, "").toLowerCase() || "arraybuffer";
  if (!ATTACHMENT_ENCODINGS.has(encoding)) {
    throw createError("EINVALIDOPTION", `Unknown attachment encoding ${encoding}`);
  }
  return encoding;
}
function renderEntry(textEntry, textType, convert) {
  if (textEntry.type === "subMessage") {
    return textType === "html" ? formatHtmlHeader(textEntry.value) : formatTextHeader(textEntry.value);
  }
  if (!convert) {
    return textEntry.value;
  }
  return textType === "html" ? textToHtml(textEntry.value) : htmlToText(textEntry.value);
}
var LINE_FEED = new Uint8Array([10]);
var MAX_NESTING_DEPTH = 256;
var MAX_HEADERS_SIZE = 2 * 1024 * 1024;
var MAX_PART_COUNT = 1e4;
var MAX_RFC822_NESTING_DEPTH = 10;
var MAX_FORWARDED_ADDRESSES = 1e4;
function countAddresses(addresses) {
  if (!addresses) {
    return 0;
  }
  let count = 0;
  for (const address of Array.isArray(addresses) ? addresses : [addresses]) {
    count += 1 + (address.group ? address.group.length : 0);
  }
  return count;
}
function parseLimitOption(value, defaultValue, name, min = 0) {
  if (value === void 0 || value === null) {
    return defaultValue;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < min) {
    throw createError("EINVALIDOPTION", `${name} must be a ${min ? "positive" : "non-negative"} integer`);
  }
  return value;
}
function parseLimits(options) {
  return {
    maxNestingDepth: parseLimitOption(options.maxNestingDepth, MAX_NESTING_DEPTH, "maxNestingDepth"),
    maxHeadersSize: parseLimitOption(options.maxHeadersSize, MAX_HEADERS_SIZE, "maxHeadersSize"),
    // The root part is always counted, so a limit of zero can parse nothing, not even
    // an empty message, and it threw EMAXPARTCOUNT from the constructor, where only
    // EINVALIDOPTION is thrown
    maxPartCount: parseLimitOption(options.maxPartCount, MAX_PART_COUNT, "maxPartCount", 1),
    // A limit of 0 disables inline parsing entirely, so every message/rfc822 part
    // becomes an attachment.
    maxRfc822NestingDepth: parseLimitOption(options.maxRfc822NestingDepth, MAX_RFC822_NESTING_DEPTH, "maxRfc822NestingDepth"),
    maxForwardedAddresses: parseLimitOption(options.maxForwardedAddresses, MAX_FORWARDED_ADDRESSES, "maxForwardedAddresses")
  };
}
var PostalMime = class _PostalMime {
  /**
   * Parses a raw email message
   *
   * @param buf Raw email message
   * @param options Parser options
   * @returns The parsed email
   */
  // async so that an invalid option rejects the returned promise instead of throwing
  // synchronously, which would escape a `.catch()` chain
  static async parse(buf, options) {
    const parser = new _PostalMime(options);
    return parser.parse(buf);
  }
  constructor(options, parent) {
    this.options = options || {};
    this.rfc822NestingDepth = parent ? parent.rfc822NestingDepth + 1 : 0;
    this.limits = parent ? parent.limits : parseLimits(this.options);
    this.counters = parent ? parent.counters : { headerSize: 0, partCount: 0, forwardedAddresses: 0 };
    this.root = this.currentNode = new MimeNode({ postalMime: this });
    this.boundaries = new BoundaryStack();
    this.textContent = {};
    this.textMap = /* @__PURE__ */ new Map();
    this.textTypes = /* @__PURE__ */ new Set();
    this.attachments = [];
    this.forceRfc822Attachments = false;
    this.attachmentEncoding = parseAttachmentEncoding(this.options.attachmentEncoding);
    this.started = false;
  }
  /** @internal */
  async finalize() {
    await this.root.finalize();
  }
  /** @internal */
  async processLine(line, lineBreak, isFinal) {
    const match2 = this.boundaries.match(line);
    if (match2) {
      if (match2.isTerminator) {
        await match2.node.finalize(true);
        this.currentNode = match2.node.parentNode || this.root;
      } else {
        await match2.node.finalizeChildNodes(true);
        this.currentNode = new MimeNode({
          postalMime: this,
          parentNode: match2.node,
          parentMultipartType: match2.node.contentType.multipart
        });
      }
      if (isFinal) {
        return this.finalize();
      }
      return;
    }
    if (this.currentNode.feed(line, lineBreak)) {
      return this.processLine(line, lineBreak, isFinal);
    }
    if (isFinal) {
      return this.finalize();
    }
  }
  // Reads the next line without its line break. The break itself, the exact bytes between
  // the line and the next one, is returned alongside, because the body decoders write it
  // back out: a part has to keep the line endings it was sent with, see PassThroughDecoder.
  /** @internal */
  readLine() {
    let startPos = this.readPos;
    let endPos = this.readPos;
    while (this.readPos < this.av.length) {
      const c = this.av[this.readPos++];
      if (c !== 13 && c !== 10) {
        endPos = this.readPos;
      }
      if (c === 10) {
        return {
          bytes: new Uint8Array(this.buf, startPos, endPos - startPos),
          lineBreak: this.av.subarray(endPos, this.readPos),
          done: this.readPos >= this.av.length
        };
      }
    }
    return {
      bytes: new Uint8Array(this.buf, startPos, endPos - startPos),
      lineBreak: LINE_FEED,
      done: this.readPos >= this.av.length
    };
  }
  // Records a text part or a nested message under the node that selects it
  /** @internal */
  addTextEntry(selector, textType, item) {
    let textEntry = this.textMap.get(selector);
    if (!textEntry) {
      textEntry = {};
      this.textMap.set(selector, textEntry);
    }
    const entries = textEntry[textType] || [];
    textEntry[textType] = entries;
    entries.push(item);
    this.textTypes.add(textType);
  }
  // Sorts every leaf of the tree into text content, nested messages and attachments.
  // `alternative` is the closest enclosing multipart/alternative, if any: its text parts
  // are collected under the alternative itself, so that the body is assembled from one
  // representation of it rather than from every one. `related` tells whether the part
  // sits inside a multipart/related, where a Content-ID makes it an inline resource
  /** @internal */
  async collectNode(node, alternative, related) {
    if (!node.contentType.multipart) {
      const inlineRfc822 = this.isInlineMessageRfc822(node);
      const rfc822DepthExceeded = inlineRfc822 && this.rfc822NestingDepth >= this.limits.maxRfc822NestingDepth;
      if (inlineRfc822 && !rfc822DepthExceeded) {
        await this.collectSubMessage(node);
      } else if (this.isInlineTextNode(node)) {
        const textType = node.contentType.parsed.value === "text/html" ? "html" : "plain";
        this.addTextEntry(alternative || node, textType, { type: "text", value: node.getTextContent() });
      } else if (node.content) {
        this.collectAttachment(node, node.content, related, rfc822DepthExceeded);
      }
    } else if (node.contentType.multipart === "alternative") {
      alternative = node;
    } else if (node.contentType.multipart === "related") {
      related = true;
    }
    for (let childNode of node.childNodes) {
      await this.collectNode(childNode, alternative, related);
    }
  }
  // Parses an inline message/rfc822 part with a nested parser and takes over its text
  // parts and attachments
  /** @internal */
  async collectSubMessage(node) {
    const subParser = new _PostalMime({
      // Options that decide how a part is classified stay with the parser that
      // was configured, the limits and their counters come from this parser.
      // Attachments are encoded by the parent parser, so raw buffers are kept here.
      attachmentEncoding: "arraybuffer"
    }, this);
    const subMessage = await subParser.parse(node.content || new ArrayBuffer(0));
    this.counters.forwardedAddresses += countAddresses(subMessage.from) + countAddresses(subMessage.to) + countAddresses(subMessage.cc) + countAddresses(subMessage.bcc);
    if (this.counters.forwardedAddresses > this.limits.maxForwardedAddresses) {
      throw createError("EMAXFORWARDEDADDRESSES", `Maximum forwarded address count of ${this.limits.maxForwardedAddresses} addresses exceeded`);
    }
    const hasPlain = subParser.textTypes.has("plain");
    const hasHtml = subParser.textTypes.has("html");
    if (hasPlain || !hasHtml) {
      this.addTextEntry(node, "plain", { type: "subMessage", value: subMessage });
    }
    if (hasHtml) {
      this.addTextEntry(node, "html", { type: "subMessage", value: subMessage });
    }
    subParser.textMap.forEach((subTextEntry, subTextNode) => {
      this.textMap.set(subTextNode, subTextEntry);
    });
    for (let attachment of subMessage.attachments) {
      this.attachments.push(attachment);
    }
  }
  /** @internal */
  collectAttachment(node, content, related, rfc822DepthExceeded) {
    const filename = node.contentDisposition.parsed.params.filename || node.contentType.parsed.params.name || null;
    const attachment = {
      // An RFC 2231 filename is percent decoded without folding, since the same decoder
      // produces the boundary, so the fold happens here, see foldLineBreaks
      filename: filename ? decodeWords(foldLineBreaks(filename)) : null,
      mimeType: node.contentType.parsed.value,
      disposition: node.contentDisposition.parsed.value || null
    };
    if (related && node.contentId && !rfc822DepthExceeded) {
      attachment.related = true;
    }
    if (rfc822DepthExceeded) {
      attachment.rfc822DepthExceeded = true;
    }
    if (node.contentDescription) {
      attachment.description = decodeWords(node.contentDescription);
    }
    if (node.contentId) {
      attachment.contentId = node.contentId;
    }
    switch (node.contentType.parsed.value) {
      // Special handling for calendar events
      case "text/calendar":
      case "application/ics": {
        if (node.contentType.parsed.params.method) {
          attachment.method = node.contentType.parsed.params.method.toString().toUpperCase().trim();
        }
        const decodedText = node.getTextContent();
        let end = decodedText.length;
        while (end > 0 && decodedText.charCodeAt(end - 1) === 10) {
          end--;
        }
        attachment.content = textEncoder.encode(decodedText.slice(0, end) + "\n");
        break;
      }
      // Regular attachments
      default:
        attachment.content = content;
    }
    this.attachments.push(attachment);
  }
  // Joins the collected text parts into the plain and html bodies
  /** @internal */
  renderTextContent() {
    const textContent = {};
    this.textMap.forEach((mapEntry) => {
      this.textTypes.forEach((textType) => {
        const output = textContent[textType] || [];
        textContent[textType] = output;
        const ownEntries = mapEntry[textType];
        const entries = ownEntries || mapEntry[textType === "html" ? "plain" : "html"] || [];
        for (const textEntry of entries) {
          output.push(renderEntry(textEntry, textType, !ownEntries));
        }
      });
    });
    Object.keys(textContent).forEach((textType) => {
      this.textContent[textType] = textContent[textType].join("\n");
    });
  }
  /** @internal */
  isInlineTextNode(node) {
    if (node.contentDisposition.parsed.value === "attachment") {
      return false;
    }
    switch (node.contentType.parsed.value) {
      case "text/html":
      case "text/plain":
        return true;
      case "text/calendar":
      case "text/csv":
      default:
        return false;
    }
  }
  /** @internal */
  isInlineMessageRfc822(node) {
    if (this.forceRfc822Attachments || node.contentType.parsed.value !== "message/rfc822") {
      return false;
    }
    const encoding = node.contentTransferEncoding.encoding;
    if (encoding === "base64" || encoding === "quoted-printable") {
      return false;
    }
    let disposition = node.contentDisposition.parsed.value || (this.options.rfc822Attachments ? "attachment" : "inline");
    return disposition === "inline";
  }
  // A delivery status or feedback report carries the offending message as a part. It is
  // evidence rather than content, so it is not inlined into the body of the report
  /** @internal */
  hasReportParts() {
    let found = false;
    let walk = (node) => {
      if (!node.contentType.multipart) {
        if (["message/delivery-status", "message/feedback-report"].includes(node.contentType.parsed.value)) {
          found = true;
        }
      }
      for (let childNode of node.childNodes) {
        walk(childNode);
      }
    };
    walk(this.root);
    return found;
  }
  /** @internal */
  async resolveStream(stream) {
    let chunkLen = 0;
    let chunks = [];
    const reader = stream.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!ArrayBuffer.isView(value)) {
        const error = createError("EINVALIDINPUT", "Stream chunks must be Uint8Array values");
        reader.cancel(error).catch(() => {
        });
        throw error;
      }
      chunks.push(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
      chunkLen += value.byteLength;
    }
    const result = new Uint8Array(chunkLen);
    let chunkPointer = 0;
    for (let chunk of chunks) {
      result.set(chunk, chunkPointer);
      chunkPointer += chunk.length;
    }
    return result;
  }
  /** @internal */
  async resolveInput(buf) {
    let input = buf;
    if (isReadableStream(input)) {
      input = await this.resolveStream(input);
    }
    input = input || new ArrayBuffer(0);
    if (typeof input === "string") {
      input = textEncoder.encode(input);
    }
    if (isBlob(input)) {
      input = await blobToArrayBuffer(input);
    }
    if (ArrayBuffer.isView(input)) {
      return input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength);
    }
    if (!isArrayBuffer(input)) {
      throw createError("EINVALIDINPUT", "Unsupported email input type");
    }
    return input;
  }
  // Properties are added in the order the output has always had them, so the required
  // ones are filled in below rather than in the literal
  /** @internal */
  buildMessage() {
    const headers = this.root.headers;
    const message = {
      headers: headers.map((entry) => ({
        key: entry.key,
        originalKey: entry.originalKey,
        value: entry.value
      }))
    };
    for (const key of ["from", "sender"]) {
      const addressHeader = headers.find((line) => line.key === key);
      if (addressHeader && addressHeader.value) {
        const addresses = address_parser_default(addressHeader.value);
        if (addresses && addresses.length) {
          message[key] = addresses[0];
        }
      }
    }
    for (const [key, camelKey] of [
      ["delivered-to", "deliveredTo"],
      ["return-path", "returnPath"]
    ]) {
      const addressHeader = headers.find((line) => line.key === key);
      if (addressHeader && addressHeader.value) {
        const addresses = address_parser_default(addressHeader.value);
        if (addresses && addresses.length && addresses[0].address) {
          message[camelKey] = addresses[0].address;
        }
      }
    }
    for (const [key, camelKey] of [
      ["to", "to"],
      ["cc", "cc"],
      ["bcc", "bcc"],
      ["reply-to", "replyTo"]
    ]) {
      const addresses = [];
      for (const entry of headers) {
        if (entry.key === key && entry.value) {
          for (const address of address_parser_default(entry.value)) {
            addresses.push(address);
          }
        }
      }
      if (addresses.length) {
        message[camelKey] = addresses;
      }
    }
    for (const [key, camelKey] of [
      ["subject", "subject"],
      ["message-id", "messageId"],
      ["in-reply-to", "inReplyTo"],
      ["references", "references"]
    ]) {
      const header = headers.find((line) => line.key === key);
      if (header && header.value) {
        message[camelKey] = decodeWords(header.value);
      }
    }
    let dateHeader = headers.find((line) => line.key === "date");
    if (dateHeader) {
      let date = new Date(dateHeader.value);
      message.date = date.toString() === "Invalid Date" ? dateHeader.value : date.toISOString();
    }
    const otp = getOtp(headers);
    if (otp) {
      message.otp = otp;
    }
    if (this.textContent.html) {
      message.html = this.textContent.html;
    }
    if (this.textContent.plain) {
      message.text = this.textContent.plain;
    }
    message.attachments = this.attachments;
    message.headerLines = this.root.rawHeaderLines.slice();
    return message;
  }
  // Every attachment holds binary content at this point, since nested parsers are
  // created with the arraybuffer encoding. The string check narrows the public content
  // type rather than handling a reachable case
  /** @internal */
  encodeAttachments() {
    switch (this.attachmentEncoding) {
      case "arraybuffer":
        break;
      case "base64":
        for (let attachment of this.attachments) {
          if (attachment.content && typeof attachment.content !== "string") {
            attachment.content = base64ArrayBuffer(attachment.content);
            attachment.encoding = "base64";
          }
        }
        break;
      case "utf8": {
        let attachmentDecoder = new TextDecoder("utf8");
        for (let attachment of this.attachments) {
          if (attachment.content && typeof attachment.content !== "string") {
            attachment.content = attachmentDecoder.decode(attachment.content);
            attachment.encoding = "utf8";
          }
        }
        break;
      }
    }
  }
  /**
   * Parses a raw email message. A parser instance can be used once
   *
   * @param buf Raw email message
   * @returns The parsed email
   */
  async parse(buf) {
    if (this.started) {
      throw createError("EPARSERREUSED", "Can not reuse parser, create a new PostalMime object");
    }
    this.started = true;
    this.buf = await this.resolveInput(buf);
    this.av = new Uint8Array(this.buf);
    this.readPos = 0;
    while (this.readPos < this.av.length) {
      const line = this.readLine();
      await this.processLine(line.bytes, line.lineBreak, line.done);
    }
    this.forceRfc822Attachments = Boolean(this.options.forceRfc822Attachments) || this.hasReportParts();
    await this.collectNode(this.root, false, false);
    if (this.rfc822NestingDepth === 0) {
      this.renderTextContent();
    }
    const message = this.buildMessage();
    this.encodeAttachments();
    return message;
  }
};

return PostalMime;
})();
