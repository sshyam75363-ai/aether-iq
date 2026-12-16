import os
import json
import urllib.request
import urllib.error
import sqlite3
import csv
import io
import hashlib
import secrets
import jwt
import psycopg
from contextlib import contextmanager
from datetime import datetime
from pydantic import BaseModel
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from google import genai
from google.genai import types
app = FastAPI(title="AetherIQ Enterprise Secured API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB = "aetheriq.db"
SECRET_KEY = os.environ.get("SECRET_KEY", "aetheriq-permanent-secret-2026")
ALGORITHM = "HS256"
DATABASE_URL = os.environ.get("DATABASE_URL")


class HybridRow(dict):
    def __init__(self, cols, vals):
        super().__init__(zip(cols, vals))
        self._vals = vals

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._vals[key]
        return super().__getitem__(key)


class CloudCursor:
    def __init__(self, cur, is_pg):
        self.cur = cur
        self.is_pg = is_pg
        self.rowcount = cur.rowcount

    def _wrap(self, row):
        if row is None or not self.is_pg:
            return row
        cols = [desc[0] for desc in self.cur.description]
        return HybridRow(cols, row)

    def fetchall(self):
        rows = self.cur.fetchall()
        return [self._wrap(r) for r in rows] if self.is_pg else rows

    def fetchone(self):
        return self._wrap(self.cur.fetchone())


class CloudConn:
    def __init__(self):
        self.is_pg = bool(DATABASE_URL)
        if self.is_pg:
            clean_url = DATABASE_URL.replace("&channel_binding=require", "").replace("?channel_binding=require", "")
            self.conn = psycopg.connect(clean_url)
        else:
            self.conn = sqlite3.connect(DB, timeout=5.0)
            self.conn.row_factory = sqlite3.Row

    def _convert_query(self, query: str) -> str:
        query = query.replace("?", "%s")
        query = query.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
        if "INSERT OR IGNORE" in query:
            query = query.replace("INSERT OR IGNORE", "INSERT") + " ON CONFLICT DO NOTHING"
        return query

    def execute(self, query, params=()):
        if self.is_pg:
            q_upper = query.strip().upper()
            if q_upper.startswith("PRAGMA"):
                return self
            if q_upper == "BEGIN IMMEDIATE":
                query = "BEGIN"
            query = self._convert_query(query)
            cur = self.conn.cursor()
            cur.execute(query, params)
            return CloudCursor(cur, True)
        return self.conn.execute(query, params)

    def executemany(self, query, seq_of_params):
        if self.is_pg:
            query = self._convert_query(query)
            cur = self.conn.cursor()
            cur.executemany(query, seq_of_params)
            return CloudCursor(cur, True)
        return self.conn.executemany(query, seq_of_params)

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self.conn.commit()
        else:
            self.conn.rollback()
        self.conn.close()


def get_conn():
    return CloudConn()


@contextmanager
def acid_transaction():
    with CloudConn() as conn:
        yield conn


# --- SECURITY HELPERS (Salted PBKDF2 Hashing & JWT) ---
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return f"{salt}${dk}"


def verify_password(password: str, stored: str) -> bool:
    salt, dk = stored.split("$")
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return secrets.compare_digest(check, dk)


def create_token(username: str, role: str, plan: str) -> str:
    payload = {
        "sub": username,
        "role": role,
        "plan": plan,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def log_audit(username: str, action: str):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_logs (username, action, timestamp) VALUES (?,?,?)",
            (username, action, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )


# --- DATABASE INITIALIZATION (Neon PostgreSQL + SQLite fallback) ---
def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password_hash TEXT,
                role TEXT DEFAULT 'user',
                plan TEXT DEFAULT 'Free'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner TEXT NOT NULL DEFAULT 'shyam@aetheriq.com',
                month TEXT,
                region TEXT,
                channel TEXT,
                revenue REAL,
                profit REAL,
                orders INTEGER,
                source TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                action TEXT,
                timestamp TEXT
            )
        """)

        # Ensure owner column exists if migrating an older table
        if conn.is_pg:
            conn.execute("ALTER TABLE metrics ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT 'shyam@aetheriq.com'")
        else:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(metrics)").fetchall()]
            if "owner" not in cols:
                conn.execute("ALTER TABLE metrics ADD COLUMN owner TEXT NOT NULL DEFAULT 'shyam@aetheriq.com'")

        # Seed permanent Admin & Shyam accounts safely
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
            ("admin", hash_password("admin123"), "admin", "Enterprise"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
            ("shyam@aetheriq.com", hash_password("@Shyam007"), "user", "Free"),
        )

        # Seed starter Business Records once (owned by shyam@aetheriq.com)
        if conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0] == 0:
            seed_data = [
                ("shyam@aetheriq.com", "Jan", "North", "Web Store", 42000, 14500, 310, "Cloud DB"),
                ("shyam@aetheriq.com", "Feb", "South", "Mobile App", 51000, 18200, 420, "Cloud DB"),
                ("shyam@aetheriq.com", "Mar", "West",  "B2B Direct", 64000, 24000, 190, "Cloud DB"),
                ("shyam@aetheriq.com", "Apr", "North", "Web Store", 58000, 19800, 390, "Cloud DB"),
                ("shyam@aetheriq.com", "May", "South", "Mobile App", 73000, 28900, 540, "Cloud DB"),
                ("shyam@aetheriq.com", "Jun", "Global","Marketplace", 89000, 34200, 680, "Cloud DB"),
            ]
            conn.executemany(
                "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
                seed_data,
            )


init_db()


# --- AUTH DEPENDENCIES ---
def get_current_user(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")
    token = authorization.split(" ")[1]
    try:
        data = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        with get_conn() as conn:
            user = conn.execute(
                "SELECT username, role, plan FROM users WHERE username = ?",
                (data["sub"],),
            ).fetchone()
            if not user:
                raise HTTPException(status_code=401, detail="User not found")
            return dict(user)
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Expired or tampered JWT token")


def require_admin(user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


def require_pro(user: dict = Depends(get_current_user)):
    if user["plan"] == "Free" and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Upgrade to Pro Plan to unlock this feature")
    return user


# --- MODELS ---
class AuthReq(BaseModel):
    username: str
    password: str


class ForgotPasswordReq(BaseModel):
    username: str
    new_password: str


class Record(BaseModel):
    month: str
    region: str
    channel: str
    revenue: float
    profit: float
    orders: int
    source: str = "Manual"


class PlanReq(BaseModel):
    plan: str


class ChatRequest(BaseModel):
    message: str


# --- AUTH & SUBSCRIPTION ROUTES ---
@app.post("/api/register")
def register(req: AuthReq):
    username = req.username.strip()
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
                (username, hash_password(req.password), "user", "Free"),
            )
        log_audit(username, "Registered new account (Free Plan)")
        return {"status": "registered"}
    except Exception as e:
        err = str(e).lower()
        if "unique" in err or "duplicate" in err or isinstance(e, sqlite3.IntegrityError):
            raise HTTPException(status_code=400, detail="Username already exists")
        raise HTTPException(status_code=500, detail="Could not create account")


@app.post("/api/login")
def login(req: AuthReq):
    username = req.username.strip()
    with get_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_token(user["username"], user["role"], user["plan"])
    log_audit(user["username"], "Logged in securely via JWT")
    return {
        "token": token,
        "username": user["username"],
        "role": user["role"],
        "plan": user["plan"],
    }


@app.post("/api/forgot-password")
def forgot_password(req: ForgotPasswordReq):
    username = req.username.strip()
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (hash_password(req.new_password), username),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Account not found")
    log_audit(username, "Reset account password")
    return {"status": "password_updated"}


@app.post("/api/subscribe")
def upgrade_plan(req: PlanReq, user: dict = Depends(get_current_user)):
    if req.plan not in ["Free", "Pro", "Enterprise"]:
        raise HTTPException(status_code=400, detail="Invalid plan")
    with get_conn() as conn:
        conn.execute("UPDATE users SET plan = ? WHERE username = ?", (req.plan, user["username"]))
    log_audit(user["username"], f"Upgraded subscription to {req.plan}")
    new_token = create_token(user["username"], user["role"], req.plan)
    return {"status": "upgraded", "plan": req.plan, "token": new_token}


# --- SECURED PER-USER ANALYTICS & RECORD CRUD ROUTES ---
@app.get("/api/analytics")
def get_analytics(region: str = "ALL", user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        if user["role"] == "admin":
            if region == "ALL":
                rows = [dict(r) for r in conn.execute("SELECT * FROM metrics ORDER BY id ASC").fetchall()]
            else:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM metrics WHERE region = ? ORDER BY id ASC",
                        (region,),
                    ).fetchall()
                ]
        else:
            if region == "ALL":
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM metrics WHERE owner = ? ORDER BY id ASC",
                        (user["username"],),
                    ).fetchall()
                ]
            else:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM metrics WHERE owner = ? AND region = ? ORDER BY id ASC",
                        (user["username"], region),
                    ).fetchall()
                ]

    total_rev = sum(r["revenue"] for r in rows)
    total_profit = sum(r["profit"] for r in rows)
    total_orders = sum(r["orders"] for r in rows)
    return {
        "user": user,
        "kpis": {
            "total_revenue": total_rev,
            "total_profit": total_profit,
            "total_orders": total_orders,
            "profit_margin": round((total_profit / total_rev) * 100, 1) if total_rev else 0,
            "avg_order_value": round(total_rev / total_orders) if total_orders else 0,
        },
        "records": rows,
    }


@app.get("/api/records")
def list_my_records(user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM metrics WHERE owner = ? ORDER BY id DESC",
                (user["username"],),
            ).fetchall()
        ]
    return {"records": rows}


@app.post("/api/records")
def add_my_record(rec: Record, user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
            (user["username"], rec.month.strip(), rec.region.strip(), rec.channel.strip(),
             rec.revenue, rec.profit, rec.orders, rec.source or "Manual"),
        )
    log_audit(user["username"], f"Added record ({rec.month} - {rec.channel})")
    return {"status": "created"}


@app.put("/api/records/{record_id}")
def edit_my_record(record_id: int, rec: Record, user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        if user["role"] == "admin":
            cur = conn.execute(
                "UPDATE metrics SET month=?, region=?, channel=?, revenue=?, profit=?, orders=? WHERE id=?",
                (rec.month.strip(), rec.region.strip(), rec.channel.strip(),
                 rec.revenue, rec.profit, rec.orders, record_id),
            )
        else:
            cur = conn.execute(
                "UPDATE metrics SET month=?, region=?, channel=?, revenue=?, profit=?, orders=? WHERE id=? AND owner=?",
                (rec.month.strip(), rec.region.strip(), rec.channel.strip(),
                 rec.revenue, rec.profit, rec.orders, record_id, user["username"]),
            )
        if cur.rowcount == 0:
            raise HTTPException(status_code=403, detail="Record not found or not owned by you")
    log_audit(user["username"], f"Edited record ID #{record_id}")
    return {"status": "updated"}


@app.delete("/api/records/{record_id}")
def delete_my_record(record_id: int, user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        if user["role"] == "admin":
            cur = conn.execute("DELETE FROM metrics WHERE id = ?", (record_id,))
        else:
            cur = conn.execute(
                "DELETE FROM metrics WHERE id = ? AND owner = ?",
                (record_id, user["username"]),
            )
        if cur.rowcount == 0:
            raise HTTPException(status_code=403, detail="Record not found or not owned by you")
    log_audit(user["username"], f"Deleted record ID #{record_id}")
    return {"status": "deleted"}


@app.post("/api/ingest")
def ingest_record(rec: Record, user: dict = Depends(require_pro)):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
            (user["username"], rec.month, rec.region, rec.channel,
             rec.revenue, rec.profit, rec.orders, rec.source or "External API"),
        )
    log_audit(user["username"], f"Synced API record ({rec.month})")
    return {"status": "success"}


@app.post("/api/upload-csv")
async def upload_csv(file: UploadFile = File(...), user: dict = Depends(require_pro)):
    content = (await file.read()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    with get_conn() as conn:
        for raw_row in reader:
            row = {k.strip().lower(): v for k, v in raw_row.items() if k}
            conn.execute(
                "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
                (user["username"], row["month"].strip(), row["region"].strip(), row["channel"].strip(),
                 float(row["revenue"]), float(row["profit"]), int(row["orders"]), "CSV Upload"),
            )
    log_audit(user["username"], f"Uploaded CSV file: {file.filename}")
    return {"status": "success"}


# --- AI CHAT ROUTE (Connected to SNS Agent Workbench) ---
# --- DIRECT FAST GEMINI CHAT ROUTE (Replaces SNS Public Chat Endpoint) ---
AETHERIQ_ASSISTANT_GUIDE = """
You are AetherIQ AI, a fast and helpful assistant built into the AetherIQ analytics web app.
Answer customer queries clearly and concisely using AetherIQ's features and the user's dashboard records:
- Accounts & Auth: Sign in with JWT authentication, register a Free account, or reset passwords via Forgot Password.
- Dashboard & Records: View KPIs (Total Revenue, Total Profit, Total Orders, Profit Margin, Average Order Value), filter by region, and add, edit, or delete personal metric records.
- Data Import & Export: Pro and Enterprise users (and admins) can upload CSV files (month, region, channel, revenue, profit, orders), sync live API data, and export JSON.
- Plans & Admin: Plans include Free, Pro, and Enterprise; Admin users can access Admin Overview, audit logs, and global records.
Rules: Base all metric numbers strictly on the provided dashboard records. If no records exist yet, say so clearly and explain how to add or upload data. Keep replies clear, direct, and easy to scan.
"""
@app.post("/api/ai-chat")
async def ai_chat(req: ChatRequest, authorization: str = Header(None)):
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not gemini_key:
        return {"reply": "GEMINI_API_KEY is missing in Render Environment settings."}

    owner_filter = None
    if authorization and authorization.startswith("Bearer "):
        try:
            data = jwt.decode(authorization.split(" ")[1], SECRET_KEY, algorithms=[ALGORITHM])
            if data.get("role") != "admin":
                owner_filter = data.get("sub")
        except jwt.InvalidTokenError:
            pass

    try:
        with get_conn() as conn:
            if owner_filter:
                rows = conn.execute(
                    "SELECT month, region, channel, revenue, profit, orders, source FROM metrics WHERE owner = ? ORDER BY id ASC",
                    (owner_filter,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT month, region, channel, revenue, profit, orders, source FROM metrics ORDER BY id ASC"
                ).fetchall()

        if rows:
            records_text = "\n".join(
                [
                    f"- {r['month']} | Region: {r['region']} | Channel: {r['channel']} | Revenue: {r['revenue']} | Profit: {r['profit']} | Orders: {r['orders']} | Source: {r['source']}"
                    for r in rows
                ]
            )
        else:
            records_text = "No dashboard records found yet for this account."

        client = genai.Client(api_key=gemini_key)
        for model_name in ("gemini-3.5-flash-lite", "gemini-3.8-flash"):
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=f"Dashboard Records:\n{records_text}\n\nUser Question: {req.message}",
                    config=types.GenerateContentConfig(
                        system_instruction=AETHERIQ_ASSISTANT_GUIDE,
                        max_output_tokens=300,
                        temperature=0.25,
                        thinking_config=types.ThinkingConfig(thinking_level="low"),
                    ),
                )
                reply_text = (response.text or "").strip()
                if reply_text:
                    return {"reply": reply_text}
            except Exception:
                continue

        return {"reply": "Gemini is momentarily busy. Please send your message again."}
    except Exception as e:
        return {"reply": f"Gemini Chat Error: {str(e)}"}

# --- ADMIN ONLY ROUTES ---
@app.get("/api/admin/overview")
def admin_overview(admin: dict = Depends(require_admin)):
    with get_conn() as conn:
        users = [dict(u) for u in conn.execute("SELECT id, username, role, plan FROM users ORDER BY id ASC").fetchall()]
        logs = [dict(l) for l in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20").fetchall()]
        record_count = conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0]
    return {"users": users, "logs": logs, "record_count": record_count}


@app.delete("/api/admin/records/{record_id}")
def delete_record(record_id: int, admin: dict = Depends(require_admin)):
    with get_conn() as conn:
        conn.execute("DELETE FROM metrics WHERE id = ?", (record_id,))
    log_audit(admin["username"], f"Deleted record ID #{record_id}")
    return {"status": "deleted"}


@app.get("/")
def serve_root():
    return FileResponse("../frontend/landing.html")


app.mount("/", StaticFiles(directory="../frontend", html=True), name="frontend")
