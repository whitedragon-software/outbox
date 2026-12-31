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

    // The email form
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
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
        return new Response(
          renderShell({
            title: "Outbox",
            active: "compose",
            token: token,
            domains: domains,
            showLogout: showLogout,
            content: content,
          }),
          { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
        );
      }

      return new Response(renderPage(domains, token, showLogout), {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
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

      return new Response(
        renderSentPage(rows, token, domains, showLogout, {
          q: q,
          status: status,
          filtered: filtered,
          totalMatches: totalMatches,
          notice: showNotice ? notice : null,
          importError: String(url.searchParams.get("import_error") || ""),
        }),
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

      return new Response(renderUsagePage(stats, token, domains, showLogout, storage), {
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

      return new Response(renderAutomationPage(domains, lists, members, autos, token, showLogout), {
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
  const text = fields.text.trim();
  const html = fields.html.trim();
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
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  @media (prefers-reduced-motion: reduce) {
    * { transition: none !important; animation: none !important; }
  }

  .shell { display: flex; min-height: 100vh; }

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
  @media (max-width: 860px) {
    .shell { flex-direction: column; }
    .sidebar {
      width: 100%;
      height: auto;
      position: sticky;
      top: 0;
      z-index: 30;
      border-right: none;
      border-bottom: 1px solid var(--border);
      padding: 10px 14px;
      display: grid;
      grid-template-columns: 1fr auto;
      grid-template-areas: "brand side" "nav nav";
      row-gap: 6px;
      align-items: center;
      overflow: visible;
    }
    .brand { grid-area: brand; padding: 2px 0; font-size: 15px; }
    .brand-icon { width: 30px; height: 30px; border-radius: 9px; }
    .side-bottom { grid-area: side; margin-top: 0; padding-top: 0; flex-direction: row; gap: 6px; align-items: center; }
    .side-foot { display: none; }
    .theme-toggle { width: auto; padding: 8px 12px; }
    .logout-btn { width: auto; padding: 8px 12px; }
    .nav {
      grid-area: nav;
      flex-direction: row;
      gap: 6px;
      overflow-x: auto;
      padding-bottom: 2px;
      scrollbar-width: none;
    }
    .nav::-webkit-scrollbar { display: none; }
    .nav-link { flex: none; padding: 8px 12px; font-size: 13.5px; }
    .main { padding: 22px 16px 52px; }
    .card { padding: 18px; }
  }
  @media (max-width: 480px) {
    .theme-toggle .btn-label, .logout-btn .btn-label { display: none; }
  }
`;

function renderShell(o) {
  const token = o.token || "";
  const tokenParam = token ? "?token=" + encodeURIComponent(token) : "";
  const navLink = function (href, key, label, icon) {
    const active = o.active === key;
    return (
      '<a class="nav-link' + (active ? " active" : "") + '" href="' + href + '"' +
      (active ? ' aria-current="page"' : "") + ">" +
      icon + "<span>" + label + "</span></a>"
    );
  };
  const nav =
    navLink("/" + tokenParam, "compose", "Compose", ICON_COMPOSE) +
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
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${o.title}</title>
<style>
 ${SHARED_CSS}
 ${o.extraCss || ""}
</style>
 ${THEME_SCRIPT}
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <span class="brand-icon">${ICON_BRAND}</span>
      <span>Outbox</span>
    </div>
    <nav class="nav">${nav}</nav>
    <div class="side-bottom">
      <button type="button" class="theme-toggle" id="theme-toggle" aria-label="Switch color theme">
        <span class="when-light">${ICON_MOON}<span class="btn-label">Dark mode</span></span>
        <span class="when-dark">${ICON_SUN}<span class="btn-label">Light mode</span></span>
      </button>
      ${logout}
      ${foot}
    </div>
  </aside>
  <main class="main">
    <div class="content ${o.width || ""}">${o.content}</div>
  </main>
</div>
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
  .login-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px 16px; }
  .login-card { width: 100%; max-width: 360px; padding: 28px; }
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
  <div class="card login-card">
    <div class="login-brand"><span class="brand-icon">${ICON_BRAND}</span><span>Outbox</span></div>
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
</body>
</html>`;
}

function renderPage(domains, token, showLogout) {
  const domainsJson = JSON.stringify(domains).replace(/</g, "\\u003c");
  const tokenJson = JSON.stringify(token || "").replace(/</g, "\\u003c");
  const blockedJson = JSON.stringify(Array.from(BLOCKED_EXTS)).replace(/</g, "\\u003c");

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
`;

  const script = `<script>
(function () {
  var DOMAINS = ${domainsJson};
  var TOKEN = ${tokenJson};
  var BLOCKED = ${blockedJson};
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
    title: "Outbox",
    active: "compose",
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
function renderAutomationPage(domains, lists, members, autos, token, showLogout) {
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
function renderSentPage(rows, token, domains, showLogout, view) {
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
    token: token,
    domains: domains,
    showLogout: showLogout,
    content: content,
    extraCss: extraCss,
    script: "",
  });
}

function renderUsagePage(stats, token, domains, showLogout, storage) {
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
    token: token,
    domains: domains,
    showLogout: showLogout,
    width: "wide",
    content: content,
    extraCss: extraCss,
    script: script,
  });
}
