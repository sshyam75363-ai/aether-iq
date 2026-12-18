import os
import json
import time
import random
import threading
import urllib.request
import urllib.error
import sqlite3
import csv
import io
import zipfile
import xml.etree.ElementTree as ET
import hashlib
import secrets
import jwt
import psycopg
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, Any, Optional, List
from pydantic import BaseModel
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Header, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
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


# ==============================================================================
# 1. ACID & BASE TELEMETRY + BASE EVENTUAL CONSISTENCY CACHE
# ==============================================================================
ACID_STATS = {"committed": 0, "rolled_back": 0}
_acid_lock = threading.Lock()


class BASEAnalyticsCache:
    """
    BASE (Basically Available, Soft State, Eventually Consistent)
    In-memory TTL cache for read-heavy analytics queries.
    Serves fresh cached data within TTL, and falls back to stale data if DB fails.
    """
    def __init__(self, ttl_seconds: int = 30):
        self.ttl = ttl_seconds
        self._store: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.stale_serves = 0

    def get(self, key: str, allow_stale: bool = False) -> Optional[Any]:
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                self.misses += 1
                return None
            if time.time() <= entry["expires_at"]:
                self.hits += 1
                return entry["data"]
            if allow_stale:
                self.stale_serves += 1
                return entry["data"]
            self.misses += 1
            return None

    def set(self, key: str, data: Any):
        with self._lock:
            self._store[key] = {
                "data": data,
                "expires_at": time.time() + self.ttl,
            }

    def invalidate_all(self):
        with self._lock:
            self._store.clear()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "cached_keys": len(self._store),
                "ttl_seconds": self.ttl,
                "hits": self.hits,
                "misses": self.misses,
                "stale_serves": self.stale_serves,
            }


base_cache = BASEAnalyticsCache(ttl_seconds=30)


# ==============================================================================
# 2. FAULT TOLERANCE (CIRCUIT BREAKER + EXPONENTIAL BACKOFF WITH JITTER)
# ==============================================================================
class CircuitBreaker:
    """Stateful Circuit Breaker: CLOSED -> OPEN -> HALF_OPEN"""
    def __init__(self, failure_threshold: int = 3, recovery_timeout: int = 30):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.state = "CLOSED"
        self.failure_count = 0
        self.last_failure_time = 0.0
        self._lock = threading.Lock()

    def allow_request(self) -> bool:
        with self._lock:
            if self.state == "CLOSED":
                return True
            if self.state == "OPEN":
                if (time.time() - self.last_failure_time) >= self.recovery_timeout:
                    self.state = "HALF_OPEN"
                    return True
                return False
            return True  # HALF_OPEN allows a probe request

    def record_success(self):
        with self._lock:
            self.failure_count = 0
            self.state = "CLOSED"

    def record_failure(self):
        with self._lock:
            self.failure_count += 1
            self.last_failure_time = time.time()
            if self.failure_count >= self.failure_threshold:
                self.state = "OPEN"

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self.state,
                "failure_count": self.failure_count,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout_sec": self.recovery_timeout,
            }


ai_circuit_breaker = CircuitBreaker(failure_threshold=3, recovery_timeout=30)


def retry_with_backoff(fn, max_retries: int = 2, base_delay: float = 0.3):
    """Retries transient failures using exponential backoff + random jitter."""
    last_exc = None
    for attempt in range(max_retries + 1):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            if attempt < max_retries:
                delay = (base_delay * (2 ** attempt)) + random.uniform(0.05, 0.2)
                time.sleep(delay)
    raise last_exc


# ==============================================================================
# 3. FULL LOAD BALANCING ENGINE + TOKEN BUCKET RATE LIMITER
# ==============================================================================
class LoadBalancer:
    """
    Supports 4 load balancing strategies across AI model worker nodes:
    - round_robin
    - weighted_round_robin
    - least_connections
    - ip_hash
    """
    def __init__(self, nodes: List[Dict[str, Any]], strategy: str = "weighted_round_robin"):
        self.nodes = [
            {
                "name": n["name"],
                "weight": n.get("weight", 1),
                "active_connections": 0,
                "total_requests": 0,
                "failures": 0,
                "healthy": True,
            }
            for n in nodes
        ]
        self.strategy = strategy
        self._rr_index = 0
        self._weighted_pool: List[int] = []
        self._rebuild_weighted_pool()
        self._lock = threading.Lock()

    def _rebuild_weighted_pool(self):
        pool = []
        for idx, node in enumerate(self.nodes):
            if node["healthy"]:
                pool.extend([idx] * max(1, node["weight"]))
        self._weighted_pool = pool or list(range(len(self.nodes)))

    def set_strategy(self, strategy: str):
        valid = {"round_robin", "weighted_round_robin", "least_connections", "ip_hash"}
        if strategy not in valid:
            raise ValueError(f"Strategy must be one of {sorted(valid)}")
        with self._lock:
            self.strategy = strategy

    def acquire_node(self, client_ip: str = "127.0.0.1") -> Dict[str, Any]:
        with self._lock:
            healthy_indices = [i for i, n in enumerate(self.nodes) if n["healthy"]]
            if not healthy_indices:
                # Self-heal pool if all nodes were marked unhealthy
                for n in self.nodes:
                    n["healthy"] = True
                healthy_indices = list(range(len(self.nodes)))
                self._rebuild_weighted_pool()

            if self.strategy == "round_robin":
                idx = healthy_indices[self._rr_index % len(healthy_indices)]
                self._rr_index += 1
            elif self.strategy == "weighted_round_robin":
                idx = self._weighted_pool[self._rr_index % len(self._weighted_pool)]
                self._rr_index += 1
            elif self.strategy == "least_connections":
                idx = min(healthy_indices, key=lambda i: self.nodes[i]["active_connections"])
            elif self.strategy == "ip_hash":
                h = int(hashlib.md5(client_ip.encode()).hexdigest(), 16)
                idx = healthy_indices[h % len(healthy_indices)]
            else:
                idx = healthy_indices[0]

            node = self.nodes[idx]
            node["active_connections"] += 1
            node["total_requests"] += 1
            return node

    def release_node(self, node_name: str, failed: bool = False):
        with self._lock:
            for n in self.nodes:
                if n["name"] == node_name:
                    n["active_connections"] = max(0, n["active_connections"] - 1)
                    if failed:
                        n["failures"] += 1
                        if n["failures"] >= 3:
                            n["healthy"] = False
                            self._rebuild_weighted_pool()
                    else:
                        n["failures"] = 0
                        n["healthy"] = True
                    break

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "strategy": self.strategy,
                "nodes": [dict(n) for n in self.nodes],
            }


ai_load_balancer = LoadBalancer(
    nodes=[
        {"name": "gemini-3.5-flash-lite", "weight": 3},
        {"name": "gemini-3.8-flash", "weight": 2},
    ],
    strategy="weighted_round_robin",
)


class TokenBucketRateLimiter:
    """Per-IP Token Bucket rate limiter for /api/ routes."""
    def __init__(self, rate_per_sec: float = 2.0, capacity: int = 30):
        self.rate = rate_per_sec
        self.capacity = capacity
        self._buckets: Dict[str, Dict[str, float]] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            bucket = self._buckets.get(ip)
            if not bucket:
                self._buckets[ip] = {"tokens": float(self.capacity - 1), "last": now}
                return True
            elapsed = now - bucket["last"]
            bucket["tokens"] = min(float(self.capacity), bucket["tokens"] + elapsed * self.rate)
            bucket["last"] = now
            if bucket["tokens"] >= 1.0:
                bucket["tokens"] -= 1.0
                return True
            return False


rate_limiter = TokenBucketRateLimiter(rate_per_sec=2.0, capacity=30)


@app.middleware("http")
async def api_rate_limit_middleware(request: Request, call_next):
    # Only rate-limit /api/ routes so frontend HTML/CSS/JS/animations never throttle
    if request.url.path.startswith("/api/"):
        client_ip = request.client.host if request.client else "unknown"
        if not rate_limiter.allow(client_ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please slow down briefly."},
            )
    return await call_next(request)


# ==============================================================================
# 4. DATABASE LAYER (NEON POSTGRESQL + SQLITE WAL ACID FALLBACK)
# ==============================================================================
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
            self.conn = sqlite3.connect(DB, timeout=10.0)
            self.conn.row_factory = sqlite3.Row
            # Enforce SQLite ACID durability & concurrent read isolation (WAL)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")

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

    def rollback(self):
        self.conn.rollback()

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
    """
    Strict ACID transaction context manager:
    - Atomicity: All operations commit together or roll back completely.
    - Isolation: Explicit transaction boundary.
    - Durability: Committed to PostgreSQL or SQLite WAL.
    """
    conn = CloudConn()
    try:
        if not conn.is_pg and not conn.conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
        with _acid_lock:
            ACID_STATS["committed"] += 1
    except Exception:
        conn.rollback()
        with _acid_lock:
            ACID_STATS["rolled_back"] += 1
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
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def log_audit(username: str, action: str):
    """Non-blocking audit logger (called via BackgroundTasks for BASE eventual consistency)."""
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO audit_logs (username, action, timestamp) VALUES (?,?,?)",
                (username, action, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
    except Exception:
        pass  # Fault-tolerant: audit logging failure never crashes main request


# --- DATABASE INITIALIZATION (Neon PostgreSQL + SQLite fallback) ---
def init_db():
    with acid_transaction() as conn:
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

        if conn.is_pg:
            conn.execute("ALTER TABLE metrics ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT 'shyam@aetheriq.com'")
        else:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(metrics)").fetchall()]
            if "owner" not in cols:
                conn.execute("ALTER TABLE metrics ADD COLUMN owner TEXT NOT NULL DEFAULT 'shyam@aetheriq.com'")

        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
            ("admin", hash_password("admin123"), "admin", "Enterprise"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
            ("shyam@aetheriq.com", hash_password("@Shyam007"), "user", "Free"),
        )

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


def require_enterprise(user: dict = Depends(get_current_user)):
    if user["plan"] != "Enterprise" and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Upgrade to Enterprise Plan to unlock Folder Bulk Upload")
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


class LBStrategyReq(BaseModel):
    strategy: str


# --- FAULT TOLERANCE PROBES & SYSTEM TELEMETRY ---
@app.get("/healthz")
def liveness_probe():
    return {"status": "alive", "timestamp": datetime.now().isoformat()}


@app.get("/readyz")
def readiness_probe():
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
        return {"status": "ready", "database": "connected"}
    except Exception as e:
        return JSONResponse(status_code=503, content={"status": "unready", "error": str(e)})


@app.get("/api/system-health")
def system_health():
    with _acid_lock:
        acid_snapshot = dict(ACID_STATS)
    return {
        "acid_transactions": acid_snapshot,
        "base_cache": base_cache.stats(),
        "fault_tolerance": {
            "ai_circuit_breaker": ai_circuit_breaker.status(),
        },
        "load_balancer": ai_load_balancer.stats(),
    }


@app.post("/api/admin/lb-strategy")
def update_lb_strategy(req: LBStrategyReq, admin: dict = Depends(require_admin)):
    try:
        ai_load_balancer.set_strategy(req.strategy)
        return {"status": "updated", "strategy": req.strategy}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# --- AUTH & SUBSCRIPTION ROUTES (ACID WRITES + BASE BACKGROUND AUDIT) ---
@app.post("/api/register")
def register(req: AuthReq, background_tasks: BackgroundTasks):
    username = req.username.strip()
    try:
        with acid_transaction() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, plan) VALUES (?,?,?,?)",
                (username, hash_password(req.password), "user", "Free"),
            )
        background_tasks.add_task(log_audit, username, "Registered new account (Free Plan)")
        return {"status": "registered"}
    except Exception as e:
        err = str(e).lower()
        if "unique" in err or "duplicate" in err or isinstance(e, sqlite3.IntegrityError):
            raise HTTPException(status_code=400, detail="Username already exists")
        raise HTTPException(status_code=500, detail="Could not create account")


@app.post("/api/login")
def login(req: AuthReq, background_tasks: BackgroundTasks):
    username = req.username.strip()
    with get_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_token(user["username"], user["role"], user["plan"])
    background_tasks.add_task(log_audit, user["username"], "Logged in securely via JWT")
    return {
        "token": token,
        "username": user["username"],
        "role": user["role"],
        "plan": user["plan"],
    }


@app.post("/api/forgot-password")
def forgot_password(req: ForgotPasswordReq, background_tasks: BackgroundTasks):
    username = req.username.strip()
    with acid_transaction() as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (hash_password(req.new_password), username),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Account not found")
    background_tasks.add_task(log_audit, username, "Reset account password")
    return {"status": "password_updated"}


@app.post("/api/subscribe")
def upgrade_plan(req: PlanReq, background_tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    if req.plan not in ["Free", "Pro", "Enterprise"]:
        raise HTTPException(status_code=400, detail="Invalid plan")
    with acid_transaction() as conn:
        conn.execute("UPDATE users SET plan = ? WHERE username = ?", (req.plan, user["username"]))
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Upgraded subscription to {req.plan}")
    new_token = create_token(user["username"], user["role"], req.plan)
    return {"status": "upgraded", "plan": req.plan, "token": new_token}


# --- SECURED PER-USER ANALYTICS (BASE CACHED + STALE FALLBACK) & ACID CRUD ---
@app.get("/api/analytics")
def get_analytics(region: str = "ALL", user: dict = Depends(get_current_user)):
    cache_key = f"{'ADMIN' if user['role'] == 'admin' else user['username']}::{region}"
    cached = base_cache.get(cache_key)
    if cached is not None:
        return cached

    try:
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
        result = {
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
        base_cache.set(cache_key, result)
        return result
    except Exception:
        # BASE Graceful Degradation: serve stale cached analytics if DB is briefly unreachable
        stale = base_cache.get(cache_key, allow_stale=True)
        if stale is not None:
            return stale
        raise HTTPException(status_code=503, detail="Analytics temporarily unavailable")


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
def add_my_record(rec: Record, background_tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    with acid_transaction() as conn:
        conn.execute(
            "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
            (user["username"], rec.month.strip(), rec.region.strip(), rec.channel.strip(),
             rec.revenue, rec.profit, rec.orders, rec.source or "Manual"),
        )
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Added record ({rec.month} - {rec.channel})")
    return {"status": "created"}


@app.put("/api/records/{record_id}")
def edit_my_record(record_id: int, rec: Record, background_tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    with acid_transaction() as conn:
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
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Edited record ID #{record_id}")
    return {"status": "updated"}


@app.delete("/api/records/{record_id}")
def delete_my_record(record_id: int, background_tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    with acid_transaction() as conn:
        if user["role"] == "admin":
            cur = conn.execute("DELETE FROM metrics WHERE id = ?", (record_id,))
        else:
            cur = conn.execute(
                "DELETE FROM metrics WHERE id = ? AND owner = ?",
                (record_id, user["username"]),
            )
        if cur.rowcount == 0:
            raise HTTPException(status_code=403, detail="Record not found or not owned by you")
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Deleted record ID #{record_id}")
    return {"status": "deleted"}


@app.post("/api/ingest")
def ingest_record(rec: Record, background_tasks: BackgroundTasks, user: dict = Depends(require_pro)):
    with acid_transaction() as conn:
        conn.execute(
            "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
            (user["username"], rec.month, rec.region, rec.channel,
             rec.revenue, rec.profit, rec.orders, rec.source or "External API"),
        )
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Synced API record ({rec.month})")
    return {"status": "success"}


@app.post("/api/upload-csv")
async def upload_csv(background_tasks: BackgroundTasks, file: UploadFile = File(...), user: dict = Depends(require_pro)):
    content = (await file.read()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    # Strict ACID: all CSV rows succeed together or roll back completely on any bad row
    with acid_transaction() as conn:
        for raw_row in reader:
            row = {k.strip().lower(): v for k, v in raw_row.items() if k}
            conn.execute(
                "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
                (user["username"], row["month"].strip(), row["region"].strip(), row["channel"].strip(),
                 float(row["revenue"]), float(row["profit"]), int(row["orders"]), "CSV Upload"),
            )
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"Uploaded CSV file: {file.filename}")
    return {"status": "success"}


# --- MULTI-FORMAT FILE (.csv, .tsv, .json, .xlsx) & FOLDER BULK UPLOAD ---
def _parse_xlsx_bytes(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Zero-dependency .xlsx parser using Python's built-in zipfile + ElementTree."""
    rows_out = []
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        shared_strings = []
        if "xl/sharedStrings.xml" in zf.namelist():
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.findall(".//{http://schemas.openxmlformats.org/spreadsheetml/2006/main}si"):
                texts = [t.text or "" for t in si.findall(".//{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t")]
                shared_strings.append("".join(texts))

        sheet_name = next((n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")), None)
        if not sheet_name:
            return rows_out

        ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
        sheet_root = ET.fromstring(zf.read(sheet_name))
        all_rows = []
        for row_el in sheet_root.findall(f".//{ns}sheetData/{ns}row"):
            vals = []
            for c in row_el.findall(f"{ns}c"):
                t_attr = c.attrib.get("t")
                v_el = c.find(f"{ns}v")
                val = v_el.text if v_el is not None else ""
                if t_attr == "s" and val.isdigit():
                    val = shared_strings[int(val)]
                vals.append(val)
            if vals:
                all_rows.append(vals)

        if len(all_rows) < 2:
            return rows_out
        headers = [str(h).strip().lower() for h in all_rows[0]]
        for r in all_rows[1:]:
            rows_out.append(dict(zip(headers, r)))
    return rows_out


def _extract_rows_from_file(filename: str, raw_bytes: bytes) -> List[Dict[str, Any]]:
    name = filename.lower()
    if name.endswith(".json"):
        data = json.loads(raw_bytes.decode("utf-8-sig"))
        items = data.get("records", data) if isinstance(data, dict) else data
        return [{k.strip().lower(): v for k, v in item.items()} for item in items if isinstance(item, dict)]
    if name.endswith(".xlsx"):
        return _parse_xlsx_bytes(raw_bytes)
    delimiter = "\t" if name.endswith(".tsv") else ","
    reader = csv.DictReader(io.StringIO(raw_bytes.decode("utf-8-sig")), delimiter=delimiter)
    return [{k.strip().lower(): v for k, v in r.items() if k} for r in reader]


async def _ingest_uploaded_files(files: List[UploadFile], user: dict, source_label: str, background_tasks: BackgroundTasks):
    total_rows = 0
    processed_files = 0
    try:
        with acid_transaction() as conn:
            for f in files:
                raw = await f.read()
                parsed_rows = _extract_rows_from_file(f.filename or "", raw)
                if not parsed_rows:
                    continue
                processed_files += 1
                for row in parsed_rows:
                    conn.execute(
                        "INSERT INTO metrics (owner, month, region, channel, revenue, profit, orders, source) VALUES (?,?,?,?,?,?,?,?)",
                        (
                            user["username"],
                            str(row["month"]).strip(),
                            str(row["region"]).strip(),
                            str(row["channel"]).strip(),
                            float(row["revenue"]),
                            float(row["profit"]),
                            int(float(row["orders"])),
                            source_label,
                        ),
                    )
                    total_rows += 1
    except KeyError as e:
        raise HTTPException(status_code=400, detail=f"Missing required column: {e}")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Upload rolled back (ACID): {str(e)}")

    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, user["username"], f"{source_label}: {processed_files} file(s), {total_rows} rows")
    return {"status": "success", "files_processed": processed_files, "rows_added": total_rows}


@app.post("/api/upload-files")
async def upload_multiple_files(
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    user: dict = Depends(require_pro),
):
    return await _ingest_uploaded_files(files, user, "Multi-File Upload", background_tasks)


@app.post("/api/upload-folder")
async def upload_folder(
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    user: dict = Depends(require_enterprise),
):
    return await _ingest_uploaded_files(files, user, "Folder Bulk Upload", background_tasks)


# --- DIRECT FAST GEMINI CHAT ROUTE (LOAD-BALANCED + CIRCUIT BREAKER + FALLBACK) ---
AETHERIQ_ASSISTANT_GUIDE = """
You are AetherIQ AI, a fast and helpful assistant built into the AetherIQ analytics web app.
Answer customer queries clearly and concisely using AetherIQ's features and the user's dashboard records:
- Accounts & Auth: Sign in with JWT authentication, register a Free account, or reset passwords via Forgot Password.
- Dashboard & Records: View KPIs (Total Revenue, Total Profit, Total Orders, Profit Margin, Average Order Value), filter by region, and add, edit, or delete personal metric records.
- Data Import & Export: Pro and Enterprise users (and admins) can upload CSV files (month, region, channel, revenue, profit, orders), sync live API data, and export JSON.
- Plans & Admin: Plans include Free, Pro, and Enterprise; Admin users can access Admin Overview, audit logs, and global records.
Rules: Base all metric numbers strictly on the provided dashboard records. If no records exist yet, say so clearly and explain how to add or upload data. Keep replies clear, direct, and easy to scan.
"""


def _local_fallback_summary(rows) -> str:
    """Graceful degradation fallback when external AI is unavailable or circuit breaker is OPEN."""
    if not rows:
        return "AI service is currently recovering. You have no dashboard records yet—add a record or upload a CSV to get started."
    total_rev = sum(r["revenue"] for r in rows)
    total_profit = sum(r["profit"] for r in rows)
    total_orders = sum(r["orders"] for r in rows)
    best = max(rows, key=lambda r: r["profit"])
    return (
        f"AI service is temporarily in fallback mode. Here is your live dashboard summary:\n"
        f"- Total Revenue: ${total_rev:,.2f}\n"
        f"- Total Profit: ${total_profit:,.2f}\n"
        f"- Total Orders: {total_orders:,}\n"
        f"- Top Profit Channel: {best['channel']} ({best['month']}, ${best['profit']:,.2f} profit)"
    )


@app.post("/api/ai-chat")
async def ai_chat(req: ChatRequest, request: Request, authorization: str = Header(None)):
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

        if not ai_circuit_breaker.allow_request():
            return {"reply": _local_fallback_summary(rows)}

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
        client_ip = request.client.host if request.client else "127.0.0.1"

        # Try up to 2 load-balanced model nodes with exponential backoff
        for _ in range(2):
            node = ai_load_balancer.acquire_node(client_ip=client_ip)
            model_name = node["name"]
            try:
                def _call_model():
                    return client.models.generate_content(
                        model=model_name,
                        contents=f"Dashboard Records:\n{records_text}\n\nUser Question: {req.message}",
                        config=types.GenerateContentConfig(
                            system_instruction=AETHERIQ_ASSISTANT_GUIDE,
                            max_output_tokens=300,
                            temperature=0.25,
                            thinking_config=types.ThinkingConfig(thinking_level="low"),
                        ),
                    )

                response = retry_with_backoff(_call_model, max_retries=1, base_delay=0.25)
                reply_text = (response.text or "").strip()
                if reply_text:
                    ai_load_balancer.release_node(model_name, failed=False)
                    ai_circuit_breaker.record_success()
                    return {"reply": reply_text}
                ai_load_balancer.release_node(model_name, failed=True)
            except Exception:
                ai_load_balancer.release_node(model_name, failed=True)
                continue

        ai_circuit_breaker.record_failure()
        return {"reply": _local_fallback_summary(rows)}
    except Exception as e:
        ai_circuit_breaker.record_failure()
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
def delete_record(record_id: int, background_tasks: BackgroundTasks, admin: dict = Depends(require_admin)):
    with acid_transaction() as conn:
        conn.execute("DELETE FROM metrics WHERE id = ?", (record_id,))
    base_cache.invalidate_all()
    background_tasks.add_task(log_audit, admin["username"], f"Deleted record ID #{record_id}")
    return {"status": "deleted"}


@app.get("/")
def serve_root():
    return FileResponse("../frontend/landing.html")


app.mount("/", StaticFiles(directory="../frontend", html=True), name="frontend")
