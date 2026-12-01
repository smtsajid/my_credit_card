"""SMS Webhook API: receives card/wallet SMS from the Android app, stores them in MongoDB,
and exposes read APIs. Run: pip install -r requirements.txt && python server.py"""
import csv
import hmac
import io
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pymongo import ASCENDING, DESCENDING, MongoClient

# ---- Configuration (edit here; no .env file needed) ----
MONGO_URI = "mongodb+srv://smt:sajid999@smt.i6ia8sx.mongodb.net/?retryWrites=true&w=majority&appName=smt"
MONGO_DB = "smswebhook"
MONGO_COLLECTION = "transactions"
WEBHOOK_SECRET = "6L9t1oAze5_ejGIpDCiw31D-"   # put this in the Android app's "Secret" field
API_KEY = "kOSh1yCfuVLu6z0mrttItqJ8"          # send as X-API-Key to the /api/* view endpoints (empty = open)
# ---------------------------------------------------------

BD_TZ = timezone(timedelta(hours=6))               # Bangladesh has no DST

app = FastAPI(title="SMS Webhook API", version="1.0.0")
_client: Optional[MongoClient] = None
col = None  # set lazily; tests may assign a mock collection here


def get_col():
    global _client, col
    if col is None:
        _client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        col = _client[MONGO_DB][MONGO_COLLECTION]
        col.create_index("trx_id", unique=True)
        col.create_index([("txn_time", DESCENDING)])
        col.create_index("card_last4")
        col.create_index("client_id")
    return col


# ------------------------------------------------------------------ auth
def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def require_webhook_secret(x_webhook_secret: str = Header(default="")):
    if WEBHOOK_SECRET and not _same(x_webhook_secret, WEBHOOK_SECRET):
        raise HTTPException(401, "Invalid webhook secret")


def require_api_key(x_api_key: str = Header(default=""), api_key: str = Query(default="")):
    if API_KEY and not (_same(x_api_key, API_KEY) or _same(api_key, API_KEY)):
        raise HTTPException(401, "Invalid API key")


# ------------------------------------------------------------------ helpers
def _num(v: Any) -> Optional[float]:
    if v in (None, ""):
        return None
    try:
        return float(str(v).replace(",", ""))
    except ValueError:
        return None


def _parse_local(s: Optional[str]) -> Optional[datetime]:
    """'dd/MM/yyyy HH:mm' (Bangladesh time) -> aware UTC datetime."""
    if not s:
        return None
    for fmt in ("%d/%m/%Y %H:%M", "%d/%m/%y %H:%M"):
        try:
            return datetime.strptime(s.strip(), fmt).replace(tzinfo=BD_TZ).astimezone(timezone.utc)
        except ValueError:
            pass
    return None


def _day_bounds(d: str, end: bool = False) -> datetime:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
        raise HTTPException(400, "Dates must be YYYY-MM-DD")
    start = datetime.strptime(d, "%Y-%m-%d").replace(tzinfo=BD_TZ)
    return (start + timedelta(days=1) if end else start).astimezone(timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(BD_TZ).isoformat()


def _public(doc: dict, include_raw: bool = False) -> dict:
    out = {k: v for k, v in doc.items() if k != "_id"}
    for k in ("txn_time", "created_at", "received_at_dt"):
        if k in out:
            out[k] = _iso(out[k])
    if not include_raw:
        out.pop("raw", None)
    return out


def _build_filter(card, client_id, type_, direction, merchant, q, date_from, date_to,
                  min_amount, max_amount) -> dict:
    f: dict = {}
    if card:
        f["card_last4"] = card
    if client_id:
        f["client_id"] = client_id
    if type_:
        f["$or"] = [{"type": type_}, {"card_txn_type": type_}]
    if direction:
        f["direction"] = direction
    if merchant:
        f["merchant"] = {"$regex": re.escape(merchant), "$options": "i"}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        f.setdefault("$and", []).append({"$or": [{"merchant": rx}, {"raw": rx}, {"trx_id": rx}]})
    if date_from or date_to:
        r: dict = {}
        if date_from:
            r["$gte"] = _day_bounds(date_from)
        if date_to:
            r["$lt"] = _day_bounds(date_to, end=True)
        f["txn_time"] = r
    if min_amount is not None or max_amount is not None:
        r = {}
        if min_amount is not None:
            r["$gte"] = min_amount
        if max_amount is not None:
            r["$lte"] = max_amount
        f["amount"] = r
    return f


# ------------------------------------------------------------------ webhook
@app.post("/webhook", dependencies=[Depends(require_webhook_secret)])
async def webhook(request: Request):
    try:
        p = await request.json()
    except Exception:
        raise HTTPException(400, "Body must be JSON")
    if not isinstance(p, dict) or not p.get("trx_id"):
        raise HTTPException(400, "trx_id is required")

    txn_time = _parse_local(p.get("datetime"))
    rec_ms = p.get("received_at")
    rec_dt = datetime.fromtimestamp(rec_ms / 1000, tz=timezone.utc) if isinstance(rec_ms, (int, float)) else None
    if txn_time is None:
        txn_time = rec_dt or datetime.now(timezone.utc)

    doc = {
        "trx_id": str(p["trx_id"]),
        "type": p.get("type") or "received",
        "card_txn_type": p.get("card_txn_type"),
        "direction": p.get("direction") or ("credit" if p.get("type") == "received" else None),
        "amount": _num(p.get("amount")),
        "currency": p.get("currency") or "BDT",
        "merchant": p.get("merchant"),
        "card_last4": p.get("card_last4"),
        "client_id": p.get("client_id"),
        "balance": _num(p.get("balance")),
        "available_limit": _num(p.get("available_limit")),
        "fee": _num(p.get("fee")),
        "from_number": p.get("from_number"),
        "ref": p.get("ref"),
        "sms_sender": p.get("sms_sender"),
        "datetime_local": p.get("datetime"),
        "txn_time": txn_time,
        "day": txn_time.astimezone(BD_TZ).strftime("%Y-%m-%d"),
        "received_at_dt": rec_dt,
        "raw": p.get("raw"),
    }
    # Idempotent: the app retries until it gets 2xx, so duplicates are simply ignored.
    res = get_col().update_one(
        {"trx_id": doc["trx_id"]},
        {"$setOnInsert": {**doc, "created_at": datetime.now(timezone.utc)}},
        upsert=True,
    )
    return {"ok": True, "trx_id": doc["trx_id"], "duplicate": res.upserted_id is None}


# ------------------------------------------------------------------ data view APIs
@app.get("/health")
def health():
    get_col().database.command("ping")
    return {"status": "ok"}


@app.get("/api/transactions", dependencies=[Depends(require_api_key)])
def list_transactions(
    card: Optional[str] = Query(None, description="Card last 4 digits, e.g. 8814"),
    client_id: Optional[str] = Query(None, description="Card/client ID, e.g. 2351905"),
    type: Optional[str] = Query(None, description="received | card | credit_card_charge | debit_card_charge | atm_withdrawal"),
    direction: Optional[str] = Query(None, description="debit | credit"),
    merchant: Optional[str] = None,
    q: Optional[str] = Query(None, description="Search merchant / raw SMS / trx id"),
    date_from: Optional[str] = Query(None, description="YYYY-MM-DD (Bangladesh time)"),
    date_to: Optional[str] = Query(None, description="YYYY-MM-DD inclusive"),
    min_amount: Optional[float] = None,
    max_amount: Optional[float] = None,
    sort: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    include_raw: bool = False,
):
    f = _build_filter(card, client_id, type, direction, merchant, q, date_from, date_to, min_amount, max_amount)
    c = get_col()
    total = c.count_documents(f)
    cur = (c.find(f).sort("txn_time", ASCENDING if sort == "asc" else DESCENDING)
           .skip((page - 1) * limit).limit(limit))
    return {"page": page, "limit": limit, "total": total,
            "pages": (total + limit - 1) // limit,
            "items": [_public(d, include_raw) for d in cur]}


@app.get("/api/transactions/{trx_id}", dependencies=[Depends(require_api_key)])
def get_transaction(trx_id: str, include_raw: bool = True):
    d = get_col().find_one({"trx_id": trx_id})
    if not d:
        raise HTTPException(404, "Not found")
    return _public(d, include_raw)


@app.get("/api/summary", dependencies=[Depends(require_api_key)])
def summary(card: Optional[str] = None, client_id: Optional[str] = None,
            date_from: Optional[str] = None, date_to: Optional[str] = None,
            top: int = Query(10, ge=1, le=100)):
    f = _build_filter(card, client_id, None, None, None, None, date_from, date_to, None, None)
    c = get_col()

    def agg(group_id, sort_by="total", limit=None):
        pipe = [{"$match": f},
                {"$group": {"_id": group_id, "total": {"$sum": {"$ifNull": ["$amount", 0]}}, "count": {"$sum": 1}}},
                {"$sort": {sort_by: -1} if sort_by == "total" else {"_id": 1}}]
        if limit:
            pipe.append({"$limit": limit})
        return list(c.aggregate(pipe))

    totals = agg(None)
    by_dir = {(r["_id"] or "unknown"): {"total": round(r["total"], 2), "count": r["count"]}
              for r in agg("$direction")}
    latest = c.find(f).sort("txn_time", DESCENDING).limit(1)
    latest = next(iter(latest), None)
    return {
        "count": totals[0]["count"] if totals else 0,
        "total_amount": round(totals[0]["total"], 2) if totals else 0,
        "by_direction": by_dir,
        "by_day": [{"day": r["_id"], "total": round(r["total"], 2), "count": r["count"]}
                   for r in agg("$day", sort_by="_id")],
        "top_merchants": [{"merchant": r["_id"], "total": round(r["total"], 2), "count": r["count"]}
                          for r in agg("$merchant", limit=top) if r["_id"]],
        "latest": _public(latest) if latest else None,
    }


@app.get("/api/cards", dependencies=[Depends(require_api_key)])
def cards():
    pipe = [{"$match": {"card_last4": {"$ne": None}}},
            {"$group": {"_id": {"card_last4": "$card_last4", "client_id": "$client_id"},
                        "count": {"$sum": 1}, "total": {"$sum": {"$ifNull": ["$amount", 0]}},
                        "last_txn": {"$max": "$txn_time"}}},
            {"$sort": {"last_txn": -1}}]
    return [{"card_last4": r["_id"]["card_last4"], "client_id": r["_id"]["client_id"],
             "count": r["count"], "total_amount": round(r["total"], 2), "last_txn": _iso(r["last_txn"])}
            for r in get_col().aggregate(pipe)]


@app.get("/api/export.csv", dependencies=[Depends(require_api_key)])
def export_csv(card: Optional[str] = None, client_id: Optional[str] = None,
               date_from: Optional[str] = None, date_to: Optional[str] = None):
    f = _build_filter(card, client_id, None, None, None, None, date_from, date_to, None, None)
    cols = ["datetime_local", "type", "direction", "merchant", "amount", "currency",
            "card_last4", "client_id", "balance", "available_limit", "fee", "trx_id"]

    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        yield buf.getvalue(); buf.seek(0); buf.truncate()
        for d in get_col().find(f).sort("txn_time", ASCENDING):
            w.writerow([d.get(k, "") if d.get(k) is not None else "" for k in cols])
            yield buf.getvalue(); buf.seek(0); buf.truncate()

    return StreamingResponse(gen(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=transactions.csv"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
