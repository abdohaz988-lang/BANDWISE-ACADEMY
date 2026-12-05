"""BandWise IELTS Academy - backend: accounts, student data, Chargily payments."""
import csv
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import Flask, abort, g, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "bandwise.db"))
BASE_URL = os.environ.get("BASE_URL", "http://localhost:5000").rstrip("/")
CHARGILY_KEY = os.environ.get("CHARGILY_SECRET_KEY", "")
CHARGILY_MODE = os.environ.get("CHARGILY_MODE", "test")  # "test" or "live"
EUR_TO_DZD = float(os.environ.get("EUR_TO_DZD", "0") or 0)  # must be set to take payments

# Keep these in sync with LV / OFFER in static/index.html.
LEVELS = {"A1": 200, "A2": 180, "B1": 160, "B2": 140, "C1": 120}  # EUR per year
OFFER_PCT = 20
OFFER_END = datetime(2026, 12, 6, 23, 59, 59, tzinfo=timezone(timedelta(hours=1)))
ACCESS_DAYS = 365

secret = os.environ.get("SECRET_KEY")
if not secret:
    if os.environ.get("DEV") == "1":
        secret = os.urandom(32).hex()
        print("WARNING: no SECRET_KEY set, using a throwaway one (DEV=1).", file=sys.stderr)
    else:
        sys.exit("SECRET_KEY is required. Generate one: python -c \"import secrets;print(secrets.token_hex(32))\"")

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=secret,
    MAX_CONTENT_LENGTH=64 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=BASE_URL.startswith("https://"),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
)
if os.environ.get("BEHIND_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bandwise")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  pw_hash TEXT NOT NULL,
  first_name TEXT NOT NULL, last_name TEXT NOT NULL,
  phone TEXT, wilaya TEXT, level TEXT, exam TEXT, target_band TEXT,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS progress(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  data TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  level TEXT NOT NULL, amount_eur INTEGER NOT NULL, amount_dzd INTEGER NOT NULL,
  offer_pct INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  checkout_id TEXT UNIQUE,
  created_at INTEGER NOT NULL, paid_at INTEGER, expires_at INTEGER);
CREATE INDEX IF NOT EXISTS orders_user ON orders(user_id);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    c = sqlite3.connect(DB_PATH)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    c.commit()
    c.close()


init_db()

# ---------- helpers ----------
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^[+0-9 ()\-]{6,20}$")
BANDS = {"5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5"}
_hits = {}


def too_many(key, limit, window):
    now = time.time()
    arr = [t for t in _hits.get(key, []) if now - t < window]
    if len(arr) >= limit:
        _hits[key] = arr
        return True
    arr.append(now)
    _hits[key] = arr
    return False


def err(code, status):
    return jsonify(error=code), status


def body():
    j = request.get_json(silent=True)
    return j if isinstance(j, dict) else {}


def s(v, n):
    return v.strip()[:n] if isinstance(v, str) else ""


def user_json(u):
    return {"fn": u["first_name"], "ln": u["last_name"], "em": u["email"], "ph": u["phone"] or "",
            "wl": u["wilaya"] or "", "lv": u["level"] or "", "ex": u["exam"] or "", "tb": u["target_band"] or ""}


def subscription(uid):
    r = db().execute("SELECT level, expires_at FROM orders WHERE user_id=? AND status='paid' AND expires_at>? "
                     "ORDER BY expires_at DESC LIMIT 1", (uid, int(time.time()))).fetchone()
    return {"level": r["level"], "expires": r["expires_at"]} if r else None


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_session(uid):
    session.clear()
    session.permanent = True
    session["uid"] = uid


def auth_payload(u):
    return jsonify(user=user_json(u), subscription=subscription(u["id"]))


# ---------- security ----------
@app.before_request
def csrf_guard():
    # Browsers cannot add custom headers cross-site without a CORS preflight (we allow none).
    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path != "/api/chargily/webhook":
        if request.headers.get("X-Requested-With") != "bandwise":
            abort(403)


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if request.path.startswith("/api/"):
        r.headers["Cache-Control"] = "no-store"
    if BASE_URL.startswith("https://"):
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r


# ---------- pages ----------
@app.get("/")
def index():
    return send_from_directory(os.path.join(BASE_DIR, "static"), "index.html")


@app.get("/healthz")
def healthz():
    return "ok"


# ---------- accounts ----------
@app.post("/api/register")
def register():
    if too_many("reg|" + (request.remote_addr or ""), 10, 3600):
        return err("rate_limited", 429)
    j = body()
    fn, ln, em = s(j.get("fn"), 40), s(j.get("ln"), 40), s(j.get("em"), 80).lower()
    pw = j.get("pw") if isinstance(j.get("pw"), str) else ""
    ph, wl = s(j.get("ph"), 20), s(j.get("wl"), 60)
    lv, ex, tb = s(j.get("lv"), 4), s(j.get("ex"), 20), s(j.get("tb"), 4)
    if not fn or not ln:
        return err("invalid_name", 400)
    if not EMAIL_RE.match(em):
        return err("invalid_email", 400)
    if not (8 <= len(pw) <= 128):
        return err("weak_password", 400)
    if ph and not PHONE_RE.match(ph):
        ph = ""
    lv = lv if (lv in LEVELS or lv == "?") else "?"
    ex = ex if ex in ("Academic", "General Training") else "Academic"
    tb = tb if tb in BANDS else "7"
    try:
        cur = db().execute(
            "INSERT INTO users(email,pw_hash,first_name,last_name,phone,wilaya,level,exam,target_band,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (em, generate_password_hash(pw), fn, ln, ph, wl, lv, ex, tb, int(time.time())))
        db().commit()
    except sqlite3.IntegrityError:
        return err("email_taken", 409)
    login_session(cur.lastrowid)
    return auth_payload(current_user()), 201


_DUMMY = generate_password_hash("not-a-real-password")


@app.post("/api/login")
def login():
    j = body()
    em = s(j.get("em"), 80).lower()
    pw = j.get("pw") if isinstance(j.get("pw"), str) else ""
    if too_many("login|%s|%s" % (request.remote_addr, em), 8, 900):
        return err("rate_limited", 429)
    u = db().execute("SELECT * FROM users WHERE email=?", (em,)).fetchone()
    ok = check_password_hash(u["pw_hash"] if u else _DUMMY, pw[:128])
    if not (u and ok):
        return err("bad_credentials", 401)
    login_session(u["id"])
    return auth_payload(u)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    u = current_user()
    if not u:
        return jsonify(user=None, subscription=None)
    return auth_payload(u)


# ---------- student progress ----------
@app.get("/api/progress")
def get_progress():
    u = current_user()
    if not u:
        return err("unauthorized", 401)
    r = db().execute("SELECT data FROM progress WHERE user_id=?", (u["id"],)).fetchone()
    return jsonify(progress=json.loads(r["data"]) if r else None)


@app.put("/api/progress")
def put_progress():
    u = current_user()
    if not u:
        return err("unauthorized", 401)
    j = request.get_json(silent=True)
    if not isinstance(j, dict):
        return err("invalid", 400)
    raw = json.dumps(j, separators=(",", ":"))
    if len(raw) > 20000:
        return err("too_large", 413)
    db().execute("INSERT INTO progress(user_id,data,updated_at) VALUES(?,?,?) "
                 "ON CONFLICT(user_id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
                 (u["id"], raw, int(time.time())))
    db().commit()
    return jsonify(ok=True)


@app.delete("/api/progress")
def del_progress():
    u = current_user()
    if not u:
        return err("unauthorized", 401)
    db().execute("DELETE FROM progress WHERE user_id=?", (u["id"],))
    db().commit()
    return jsonify(ok=True)


# ---------- payments (Chargily Pay v2: CIB / Edahabia) ----------
def price_eur(level):
    base = LEVELS[level]
    if datetime.now(timezone.utc) < OFFER_END:
        return (base * (100 - OFFER_PCT) + 50) // 100, OFFER_PCT
    return base, 0


def chargily_post(path, payload):
    base = "https://pay.chargily.net/api/v2" if CHARGILY_MODE == "live" else "https://pay.chargily.net/test/api/v2"
    req = urllib.request.Request(base + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + CHARGILY_KEY, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


@app.post("/api/checkout")
def checkout():
    u = current_user()
    if not u:
        return err("unauthorized", 401)
    if not CHARGILY_KEY or EUR_TO_DZD <= 0:
        return err("payments_not_configured", 503)
    j = body()
    level = s(j.get("level"), 4)
    if level not in LEVELS:
        return err("invalid_level", 400)
    if subscription(u["id"]):
        return err("already_active", 409)
    if too_many("co|%s" % u["id"], 10, 3600):
        return err("rate_limited", 429)
    eur, pct = price_eur(level)
    dzd = int(round(eur * EUR_TO_DZD / 10.0)) * 10
    cur = db().execute("INSERT INTO orders(user_id,level,amount_eur,amount_dzd,offer_pct,created_at) VALUES(?,?,?,?,?,?)",
                       (u["id"], level, eur, dzd, pct, int(time.time())))
    oid = cur.lastrowid
    db().commit()
    try:
        ch = chargily_post("/checkouts", {
            "amount": dzd, "currency": "dzd",
            "description": "BandWise IELTS %s - 1 year" % level,
            "success_url": BASE_URL + "/?paid=1", "failure_url": BASE_URL + "/?paid=0",
            "webhook_endpoint": BASE_URL + "/api/chargily/webhook",
            "locale": "ar" if j.get("lang") == "ar" else "en",
            "metadata": {"order_id": oid},
        })
        url, cid = ch["checkout_url"], ch["id"]
    except (urllib.error.URLError, KeyError, ValueError) as e:
        log.error("chargily checkout failed for order %s: %s", oid, e)
        db().execute("UPDATE orders SET status='error' WHERE id=?", (oid,))
        db().commit()
        return err("payment_provider_error", 502)
    db().execute("UPDATE orders SET checkout_id=? WHERE id=?", (cid, oid))
    db().commit()
    return jsonify(checkout_url=url)


@app.post("/api/chargily/webhook")
def webhook():
    raw = request.get_data()
    sig = request.headers.get("signature", "")
    expected = hmac.new(CHARGILY_KEY.encode(), raw, hashlib.sha256).hexdigest() if CHARGILY_KEY else ""
    if not expected or not hmac.compare_digest(sig, expected):
        return err("bad_signature", 403)
    try:
        ev = json.loads(raw)
        typ, data = str(ev.get("type", "")), ev.get("data") or {}
        cid = data.get("id")
    except (ValueError, AttributeError):
        return err("invalid", 400)
    o = db().execute("SELECT * FROM orders WHERE checkout_id=?", (cid,)).fetchone()
    if not o:
        return jsonify(ok=True)  # unknown checkout: acknowledge so it is not retried forever
    if typ == "checkout.paid":
        if int(data.get("amount") or 0) < o["amount_dzd"]:
            log.error("amount mismatch on order %s: got %s expected %s", o["id"], data.get("amount"), o["amount_dzd"])
            db().execute("UPDATE orders SET status='mismatch' WHERE id=? AND status!='paid'", (o["id"],))
        else:
            now = int(time.time())
            db().execute("UPDATE orders SET status='paid', paid_at=?, expires_at=? WHERE id=? AND status!='paid'",
                         (now, now + ACCESS_DAYS * 86400, o["id"]))
    elif typ.startswith("checkout."):
        db().execute("UPDATE orders SET status=? WHERE id=? AND status='pending'", (typ.split(".", 1)[1][:20], o["id"]))
    db().commit()
    return jsonify(ok=True)


# ---------- owner tools ----------
def export_students(out=sys.stdout):
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    w = csv.writer(out)
    w.writerow(["id", "email", "first_name", "last_name", "phone", "wilaya", "level", "exam", "target_band",
                "registered", "paid_level", "access_until"])
    now = int(time.time())
    for u in c.execute("SELECT * FROM users ORDER BY id"):
        o = c.execute("SELECT level, expires_at FROM orders WHERE user_id=? AND status='paid' AND expires_at>? "
                      "ORDER BY expires_at DESC LIMIT 1", (u["id"], now)).fetchone()
        iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")
        w.writerow([u["id"], u["email"], u["first_name"], u["last_name"], u["phone"], u["wilaya"], u["level"],
                    u["exam"], u["target_band"], iso(u["created_at"]),
                    o["level"] if o else "", iso(o["expires_at"]) if o else ""])
    c.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "export":
        export_students()
    else:
        app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
