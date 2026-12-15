import os
from pydantic import BaseModel
from google import genai
from google.genai import types
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from datetime import datetime, timedelta, timezone
import sqlite3, csv, io, hashlib, secrets, jwt
from contextlib import contextmanager
app = FastAPI(title="AetherIQ Enterprise Secured API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB = "aetheriq.db"
SECRET_KEY = "aetheriq-super-secret-jwt-key-change-in-prod"
ALGORITHM = "HS256"
@contextmanager
def acid_transaction():
    # isolation_level=None lets us control BEGIN/COMMIT/ROLLBACK manually
    conn = sqlite3.connect(DB, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        # Enforce Durability, Concurrency (WAL), and Foreign Key Consistency
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")

        # Isolation: Lock writes immediately to prevent race conditions
        conn.execute("BEGIN IMMEDIATE;")
        yield conn
        # Atomicity & Durability: Commit all steps together
        conn.execute("COMMIT;")
    except Exception:
        # Atomicity: Undo everything if ANY step fails
        conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()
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
        "exp": datetime.now(timezone.utc) + timedelta(hours=6),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def get_conn():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def log_audit(username: str, action: str):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_logs (username, action, timestamp) VALUES (?,?,?)",
            (username, action, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )

# --- DATABASE INITIALIZATION ---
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
                month TEXT, region TEXT, channel TEXT,
                revenue REAL, profit REAL, orders INTEGER, source TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT, action TEXT, timestamp TEXT
            )
        """)
        # Seed default Admin & Demo User
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
                ("admin", hash_password("admin123"), "admin", "Enterprise"),
            )
            conn.execute(
                "INSERT INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
                ("shyam", hash_password("user123"), "user", "Free"),
            )
        # Seed default Business Records
        if conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0] == 0:
            seed_data = [
                ("Jan", "North", "Web Store", 42000, 14500, 310, "SQL DB"),
                ("Feb", "South", "Mobile App", 51000, 18200, 420, "SQL DB"),
                ("Mar", "West",  "B2B Direct", 64000, 24000, 190, "SQL DB"),
                ("Apr", "North", "Web Store", 58000, 19800, 390, "SQL DB"),
                ("May", "South", "Mobile App", 73000, 28900, 540, "SQL DB"),
                ("Jun", "Global","Marketplace", 89000, 34200, 680, "SQL DB"),
            ]
            conn.executemany(
                "INSERT INTO metrics (month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?)",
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
            user = conn.execute("SELECT username, role, plan FROM users WHERE username = ?", (data["sub"],)).fetchone()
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

class Record(BaseModel):
    month: str
    region: str
    channel: str
    revenue: float
    profit: float
    orders: int
    source: str = "External API"

class PlanReq(BaseModel):
    plan: str

# --- AUTH & SUBSCRIPTION ROUTES ---
@app.post("/api/register")
def register(req: AuthReq):
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
                (req.username.strip(), hash_password(req.password), "user", "Free"),
            )
        log_audit(req.username, "Registered new account (Free Plan)")
        return {"status": "registered"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username already exists")

@app.post("/api/login")
def login(req: AuthReq):
    with get_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (req.username.strip(),)).fetchone()
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_token(user["username"], user["role"], user["plan"])
    log_audit(user["username"], "Logged in securely via JWT")
    return {"token": token, "username": user["username"], "role": user["role"], "plan": user["plan"]}

@app.post("/api/subscribe")
def upgrade_plan(req: PlanReq, user: dict = Depends(get_current_user)):
    if req.plan not in ["Free", "Pro", "Enterprise"]:
        raise HTTPException(status_code=400, detail="Invalid plan")
    with get_conn() as conn:
        conn.execute("UPDATE users SET plan = ? WHERE username = ?", (req.plan, user["username"]))
    log_audit(user["username"], f"Upgraded subscription to {req.plan}")
    new_token = create_token(user["username"], user["role"], req.plan)
    return {"status": "upgraded", "plan": req.plan, "token": new_token}

# --- SECURED ANALYTICS ROUTES ---
@app.get("/api/analytics")
def get_analytics(region: str = "ALL", user: dict = Depends(get_current_user)):
    with get_conn() as conn:
        if region == "ALL":
            rows = [dict(r) for r in conn.execute("SELECT * FROM metrics").fetchall()]
        else:
            rows = [dict(r) for r in conn.execute("SELECT * FROM metrics WHERE region = ?", (region,)).fetchall()]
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

@app.post("/api/ingest")
def ingest_record(rec: Record, user: dict = Depends(require_pro)):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO metrics (month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?)",
            (rec.month, rec.region, rec.channel, rec.revenue, rec.profit, rec.orders, rec.source),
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
                "INSERT INTO metrics (month, region, channel, revenue, profit, orders, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (row["month"].strip(), row["region"].strip(), row["channel"].strip(),
                 float(row["revenue"]), float(row["profit"]), int(row["orders"]), "CSV Upload"),
            )
    log_audit(user["username"], f"Uploaded CSV file: {file.filename}")
    return {"status": "success"}

# --- ADMIN ONLY ROUTES ---
class ChatRequest(BaseModel):
    message: str
@app.post("/api/ai-chat")
async def ai_chat(req: ChatRequest):
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return {"reply": "GEMINI_API_KEY is missing in Render Environment settings."}

    try:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT month, region, channel, revenue, profit, orders, source FROM metrics"
            ).fetchall()

        records_text = "\n".join(
            [f"{r[0]} | {r[1]} | {r[2]} | Revenue: ${r[3]} | Profit: ${r[4]} | Orders: {r[5]} | Source: {r[6]}" for r in rows]
        )

        client = genai.Client(api_key=api_key)
        last_error = ""
        for model_name in ["gemini-4-hydrogen", "gemini-3.5-flash-lite", "gemini-3.8-flash"]:
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=f"Dashboard Data:\n{records_text}\n\nQuestion: {req.message}",
                    config=types.GenerateContentConfig(
                        system_instruction="You are AetherIQ AI, a concise business data assistant. Answer using only the dashboard data provided in 2 to 4 clear sentences.",
                    ),
                )
                return {"reply": response.text}
            except Exception as model_err:
                last_error = str(model_err)
                continue

        return {"reply": f"Models are temporarily busy. Please try again in a few seconds. ({last_error})"}
    except Exception as e:
        return {"reply": f"AI Error: {str(e)}"}
@app.get("/api/admin/overview")
def admin_overview(admin: dict = Depends(require_admin)):
    with get_conn() as conn:
        users = [dict(u) for u in conn.execute("SELECT id, username, role, plan FROM users").fetchall()]
        logs = [dict(l) for l in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20").fetchall()]
        record_count = conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0]
    return {"users": users, "logs": logs, "record_count": record_count}

@app.delete("/api/admin/records/{record_id}")
def delete_record(record_id: int, admin: dict = Depends(require_admin)):
    with get_conn() as conn:
        conn.execute("DELETE FROM metrics WHERE id = ?", (record_id,))
    log_audit(admin["username"], f"Deleted record ID #{record_id}")
    return {"status": "deleted"}
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
@app.get("/")
def root():
    return RedirectResponse(url="/login.html")

app.mount("/", StaticFiles(directory="../frontend", html=True), name="frontend")
