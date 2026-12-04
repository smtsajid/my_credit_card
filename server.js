/**
 * SMS Webhook API (Node.js + Express + MongoDB)
 * Receives card/wallet SMS JSON from the Android app, stores it in MongoDB,
 * and exposes read APIs. Run: npm install && npm start
 */
const crypto = require("crypto");
const express = require("express");
const { MongoClient } = require("mongodb");

// ---- Configuration: edit here, or override with environment variables (e.g. on Render) ----
const MONGO_URI = process.env.MONGO_URI ||
  "mongodb+srv://smt:sajid6615@smt.i6ia8sx.mongodb.net/?retryWrites=true&w=majority&appName=smt";
const MONGO_DB = process.env.MONGO_DB || "smswebhook";
const MONGO_COLLECTION = process.env.MONGO_COLLECTION || "transactions";
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "6L9t1oAze5_ejGIpDCiw31D-"; // app "Secret" field
const API_KEY = "kOSh1yCfuVLu6z0mrttItqJ8";               // X-API-Key for /api/*
const PORT = parseInt(process.env.PORT || "8000", 10);
// ---------------------------------------------------------------------------------------------

const BD_OFFSET_MS = 6 * 3600 * 1000; // Bangladesh is UTC+6, no DST
const app = express();
app.use(express.json({ limit: "256kb" }));

// ------------------------------------------------------------------ database
let colPromise = null;
function getCol() {
  if (!colPromise) {
    colPromise = (async () => {
      const client = new MongoClient(MONGO_URI, { serverSelectionTimeoutMS: 8000 });
      await client.connect();
      const col = client.db(MONGO_DB).collection(MONGO_COLLECTION);
      await col.createIndex({ trx_id: 1 }, { unique: true });
      await col.createIndex({ txn_time: -1 });
      await col.createIndex({ card_last4: 1 });
      await col.createIndex({ client_id: 1 });
      return col;
    })().catch((e) => { colPromise = null; throw e; }); // retry on next request
  }
  return colPromise;
}

// ------------------------------------------------------------------ helpers
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const digest = (s) => crypto.createHash("sha256").update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(digest(a), digest(b));

function requireWebhookSecret(req, _res, next) {
  if (WEBHOOK_SECRET && !same(req.get("x-webhook-secret") || "", WEBHOOK_SECRET))
    return next(new HttpError(401, "Invalid webhook secret"));
  next();
}
function requireApiKey(req, _res, next) {
  const given = req.get("x-api-key") || req.query.api_key || "";
  if (API_KEY && !same(given, API_KEY)) return next(new HttpError(401, "Invalid API key"));
  next();
}

const num = (v) => {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(String(v).replace(/,/g, ""));
  return Number.isFinite(n) ? n : null;
};

/** 'dd/MM/yyyy HH:mm' (Bangladesh time) -> Date (UTC instant) or null */
function parseLocal(s) {
  if (!s) return null;
  const m = /^(\d{2})\/(\d{2})\/(\d{2}|\d{4})\s+(\d{2}):(\d{2})$/.exec(String(s).trim());
  if (!m) return null;
  const year = m[3].length === 2 ? 2000 + +m[3] : +m[3];
  return new Date(Date.UTC(year, +m[2] - 1, +m[1], +m[4], +m[5]) - BD_OFFSET_MS);
}
/** Date -> ISO string with +06:00 offset */
const iso = (d) => (d instanceof Date ? new Date(d.getTime() + BD_OFFSET_MS).toISOString().replace(/\.\d{3}Z$/, "+06:00") : d ?? null);
const dayOf = (d) => new Date(d.getTime() + BD_OFFSET_MS).toISOString().slice(0, 10);

function dayBounds(d, end = false) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) throw new HttpError(400, "Dates must be YYYY-MM-DD");
  const [y, mo, da] = d.split("-").map(Number);
  const start = Date.UTC(y, mo - 1, da) - BD_OFFSET_MS;
  return new Date(end ? start + 86400000 : start);
}

function publicDoc(doc, includeRaw = false) {
  const { _id, ...out } = doc;
  for (const k of ["txn_time", "created_at", "received_at_dt"]) if (k in out) out[k] = iso(out[k]);
  if (!includeRaw) delete out.raw;
  return out;
}

const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const optNum = (v, name) => {
  if (v === undefined || v === "") return undefined;
  const n = Number(v);
  if (!Number.isFinite(n)) throw new HttpError(400, `${name} must be a number`);
  return n;
};

function buildFilter(q) {
  const f = {};
  if (q.card) f.card_last4 = String(q.card);
  if (q.client_id) f.client_id = String(q.client_id);
  if (q.type) f.$or = [{ type: String(q.type) }, { card_txn_type: String(q.type) }];
  if (q.direction) f.direction = String(q.direction);
  if (q.merchant) f.merchant = { $regex: esc(q.merchant), $options: "i" };
  if (q.q) {
    const rx = { $regex: esc(q.q), $options: "i" };
    f.$and = [{ $or: [{ merchant: rx }, { raw: rx }, { trx_id: rx }] }];
  }
  if (q.date_from || q.date_to) {
    f.txn_time = {};
    if (q.date_from) f.txn_time.$gte = dayBounds(String(q.date_from));
    if (q.date_to) f.txn_time.$lt = dayBounds(String(q.date_to), true);
  }
  const min = optNum(q.min_amount, "min_amount"), max = optNum(q.max_amount, "max_amount");
  if (min !== undefined || max !== undefined) {
    f.amount = {};
    if (min !== undefined) f.amount.$gte = min;
    if (max !== undefined) f.amount.$lte = max;
  }
  return f;
}

// ------------------------------------------------------------------ webhook
app.post("/webhook", requireWebhookSecret, wrap(async (req, res) => {
  const p = req.body;
  if (!p || typeof p !== "object" || Array.isArray(p) || !p.trx_id)
    throw new HttpError(400, "JSON body with trx_id is required");

  const recDt = typeof p.received_at === "number" ? new Date(p.received_at) : null;
  const txnTime = parseLocal(p.datetime) || recDt || new Date();
  const trxId = String(p.trx_id);

  const doc = {
    type: p.type || "received",
    card_txn_type: p.card_txn_type ?? null,
    direction: p.direction || (p.type === "received" || !p.type ? "credit" : null),
    amount: num(p.amount),
    currency: p.currency || "BDT",
    merchant: p.merchant ?? null,
    card_last4: p.card_last4 ?? null,
    client_id: p.client_id ?? null,
    balance: num(p.balance),
    available_limit: num(p.available_limit),
    fee: num(p.fee),
    from_number: p.from_number ?? null,
    ref: p.ref ?? null,
    sms_sender: p.sms_sender ?? null,
    datetime_local: p.datetime ?? null,
    txn_time: txnTime,
    day: dayOf(txnTime),
    received_at_dt: recDt,
    raw: p.raw ?? null,
    created_at: new Date(),
  };
  // Idempotent: the app retries until it gets 2xx, so duplicates are simply ignored.
  const r = await (await getCol()).updateOne({ trx_id: trxId }, { $setOnInsert: doc }, { upsert: true });
  res.json({ ok: true, trx_id: trxId, duplicate: r.upsertedCount === 0 });
}));

// ------------------------------------------------------------------ data view APIs
app.get("/", (_req, res) => res.json({ service: "sms-webhook-api", status: "ok" }));

app.get("/health", wrap(async (_req, res) => {
  const col = await getCol();
  await col.db.command({ ping: 1 });
  res.json({ status: "ok" });
}));

// app.get("/api/transactions", requireApiKey, wrap(async (req, res) => {
//   const q = req.query;
//   const filter = buildFilter(q);
//   const page = Math.max(1, parseInt(q.page || "1", 10) || 1);
//   const limit = Math.min(500, Math.max(1, parseInt(q.limit || "10", 10) || 10));
//   const sort = q.sort === "asc" ? 1 : -1;
//   const includeRaw = q.include_raw === "true" || q.include_raw === "1";
//   const col = await getCol();
//   const total = await col.countDocuments(filter);
//   const items = await col.find(filter).sort({ txn_time: sort }).skip((page - 1) * limit).limit(limit).toArray();
//   res.json({ page, limit, total, pages: Math.ceil(total / limit), items: items.map((d) => publicDoc(d, includeRaw)) });
// }));

// app.get("/api/transactions/:trx_id", requireApiKey, wrap(async (req, res) => {
//   const d = await (await getCol()).findOne({ trx_id: req.params.trx_id });
//   if (!d) throw new HttpError(404, "Not found");
//   res.json(publicDoc(d, req.query.include_raw !== "false"));
// }));

// app.get("/api/summary", requireApiKey, wrap(async (req, res) => {
//   const filter = buildFilter({ card: req.query.card, client_id: req.query.client_id,
//                                date_from: req.query.date_from, date_to: req.query.date_to });
//   const top = Math.min(100, Math.max(1, parseInt(req.query.top || "10", 10) || 10));
//   const col = await getCol();
//   const agg = (groupId, byTotal = true, limit = 0) => {
//     const pipe = [
//       { $match: filter },
//       { $group: { _id: groupId, total: { $sum: { $ifNull: ["$amount", 0] } }, count: { $sum: 1 } } },
//       { $sort: byTotal ? { total: -1 } : { _id: 1 } },
//     ];
//     if (limit) pipe.push({ $limit: limit });
//     return col.aggregate(pipe).toArray();
//   };
//   const r2 = (n) => Math.round(n * 100) / 100;
//   const [totals, byDir, byDay, merchants, latest] = await Promise.all([
//     agg(null), agg("$direction"), agg("$day", false), agg("$merchant", true, top),
//     col.find(filter).sort({ txn_time: -1 }).limit(1).toArray(),
//   ]);
//   res.json({
//     count: totals[0]?.count ?? 0,
//     total_amount: totals[0] ? r2(totals[0].total) : 0,
//     by_direction: Object.fromEntries(byDir.map((r) => [r._id || "unknown", { total: r2(r.total), count: r.count }])),
//     by_day: byDay.map((r) => ({ day: r._id, total: r2(r.total), count: r.count })),
//     top_merchants: merchants.filter((r) => r._id).map((r) => ({ merchant: r._id, total: r2(r.total), count: r.count })),
//     latest: latest[0] ? publicDoc(latest[0]) : null,
//   });
// }));

// app.get("/api/cards", requireApiKey, wrap(async (_req, res) => {
//   const rows = await (await getCol()).aggregate([
//     { $match: { card_last4: { $ne: null } } },
//     { $group: { _id: { card_last4: "$card_last4", client_id: "$client_id" }, count: { $sum: 1 },
//                 total: { $sum: { $ifNull: ["$amount", 0] } }, last_txn: { $max: "$txn_time" } } },
//     { $sort: { last_txn: -1 } },
//   ]).toArray();
//   res.json(rows.map((r) => ({ card_last4: r._id.card_last4, client_id: r._id.client_id, count: r.count,
//                               total_amount: Math.round(r.total * 100) / 100, last_txn: iso(r.last_txn) })));
// }));

// app.get("/api/export.csv", requireApiKey, wrap(async (req, res) => {
//   const filter = buildFilter({ card: req.query.card, client_id: req.query.client_id,
//                                date_from: req.query.date_from, date_to: req.query.date_to });
//   const cols = ["datetime_local", "type", "direction", "merchant", "amount", "currency",
//                 "card_last4", "client_id", "balance", "available_limit", "fee", "trx_id"];
//   const cell = (v) => {
//     if (v === null || v === undefined) return "";
//     const s = String(v);
//     return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
//   };
//   res.set({ "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": "attachment; filename=transactions.csv" });
//   res.write(cols.join(",") + "\r\n");
//   const cursor = (await getCol()).find(filter).sort({ txn_time: 1 });
//   for await (const d of cursor) res.write(cols.map((c) => cell(d[c])).join(",") + "\r\n");
//   res.end();
// }));

// ------------------------------------------------------------------ errors
app.use((req, _res, next) => next(new HttpError(404, "Not found")));
app.use((err, _req, res, _next) => {
  if (err.type === "entity.parse.failed") return res.status(400).json({ detail: "Body must be JSON" });
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ detail: status >= 500 ? "Server error" : err.message });
});

app.listen(PORT, "0.0.0.0", () => console.log(`SMS Webhook API listening on :${PORT}`));
