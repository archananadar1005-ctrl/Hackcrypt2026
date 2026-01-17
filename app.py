import json
import logging
import time
import uuid
import os
from datetime import datetime, timedelta
from functools import wraps

import redis
import requests
import jwt
from celery import Celery
from flask import Flask, jsonify, render_template, request, make_response
from flask_cors import CORS
from scanner import IndustryScanner, run_bola_checks
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
import re

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# Flask App Setup
# -----------------------------------------------------------------------------

app = Flask(__name__, template_folder=".", static_folder=".", static_url_path="")

# Allow frontend (any origin) to call /api/*
CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)

# -----------------------------------------------------------------------------
# Redis (for Celery and custom progress storage)
# -----------------------------------------------------------------------------

redis_client = redis.Redis(
    host="localhost",
    port=6379,
    db=0,
    decode_responses=True,
)

# -----------------------------------------------------------------------------
# JWT Auth helpers
# -----------------------------------------------------------------------------

JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret")
JWT_ALG = "HS256"

def create_token(user_id, is_admin=False, is_premium=False):
    payload = {
        "sub": user_id,
        "admin": is_admin,
        "premium": is_premium,
        "exp": datetime.utcnow() + timedelta(days=7),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)

def decode_token(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except Exception:
        return None

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        token = auth_header.split(" ", 1)[1]
        payload = decode_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401
        request.user = payload
        return f(*args, **kwargs)
    return wrapper

# -----------------------------------------------------------------------------
# EXTRA HELPERS (to fix Pylance errors)
# -----------------------------------------------------------------------------

def verify_token(auth_header):
    """Extract user_id from Authorization header"""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1]
    payload = decode_token(token)
    return payload.get("sub") if payload else None

def get_user_scans(user_id):
    """Get user's scan count from Redis (fallback to 0)"""
    key = f"user_scans:{user_id}"
    try:
        return int(redis_client.get(key) or 0)
    except Exception:
        return 0

def is_premium_user(user_id):
    """Check if user has active premium (30 days)"""
    premium_key = f"user:{user_id}:premium_expires"
    expires = redis_client.get(premium_key)
    if expires:
        try:
            # decode_responses=True already returns str
            return datetime.fromisoformat(expires) > datetime.now()
        except Exception:
            return False
    return False

def activate_premium(user_id):
    """Activate 30-day premium"""
    expires = datetime.now() + timedelta(days=30)
    premium_key = f"user:{user_id}:premium_expires"
    redis_client.setex(
        premium_key,
        int(timedelta(days=30).total_seconds()),
        expires.isoformat(),
    )

# -----------------------------------------------------------------------------
# Celery Configuration (Redis broker + backend)
# -----------------------------------------------------------------------------

CELERY_BROKER_URL = "redis://localhost:6379/0"
CELERY_RESULT_BACKEND = "redis://localhost:6379/0"

celery = Celery(
    "app",
    broker=CELERY_BROKER_URL,
    backend=CELERY_RESULT_BACKEND,
)

celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    broker_connection_retry_on_startup=True,
)

# -----------------------------------------------------------------------------
# Celery Tasks
# -----------------------------------------------------------------------------

@celery.task(bind=True)
def run_scan_task(self, scan_id, target_url, auth_data=None, user_payload=None):
    """Background task to run the vulnerability scan."""
    logger.info("run_scan_task started: %s -> %s", scan_id, target_url)

    try:
        # Enforce per-user free scan limits (3 scans for non‑premium users)
        user_id = None
        is_premium = False
        if user_payload:
            user_id = user_payload.get("sub")
            is_premium = bool(user_payload.get("premium"))

        if user_id and not is_premium:
            key = f"user_scans:{user_id}"
            count = int(redis_client.get(key) or 0)
            if count >= 3:
                raise Exception("Free scan limit reached. Upgrade to premium.")
            redis_client.incr(key)

        # Progress callback to update Redis and task state
        def progress_callback(progress_data):
            try:
                redis_client.hset(
                    f"scan:{scan_id}",
                    mapping={
                        "stage": progress_data.get("stage"),
                        "progress": progress_data.get("progress"),
                        "status": "in_progress",
                    },
                )
            except Exception as e:
                logger.exception("Failed to write progress to Redis: %s", e)

            try:
                self.update_state(state="PROGRESS", meta=progress_data)
            except Exception as e:
                logger.exception("Failed to update Celery task state: %s", e)

        # Optional login flow: obtain cookies for authenticated crawling
        login_cfg = (auth_data or {}).get("login")
        if login_cfg:
            try:
                sess = requests.Session()
                payload = {
                    login_cfg.get("username_field", "username"): login_cfg.get(
                        "username", ""
                    ),
                    login_cfg.get("password_field", "password"): login_cfg.get(
                        "password", ""
                    ),
                }
                login_method = login_cfg.get("method", "POST").upper()
                if login_method == "POST":
                    r = sess.post(login_cfg["url"], data=payload, timeout=10)
                else:
                    r = sess.get(login_cfg["url"], params=payload, timeout=10)

                success_marker = login_cfg.get("success_indicator")
                if success_marker and success_marker not in r.text:
                    logger.warning("Login may have failed for scan %s", scan_id)

                auth_data = auth_data or {}
                cookies_dict = sess.cookies.get_dict()
                if cookies_dict:
                    existing = auth_data.get("cookies", {})
                    if isinstance(existing, dict):
                        existing.update(cookies_dict)
                        auth_data["cookies"] = existing
                    elif isinstance(existing, str) and existing.strip():
                        auth_data["cookies_dict"] = cookies_dict
                    else:
                        auth_data["cookies"] = cookies_dict
            except Exception as e:
                logger.exception("Login flow failed for scan %s: %s", scan_id, e)

        # Initialize and run scanner
        scanner = IndustryScanner(
            target_url,
            auth=auth_data,
            progress_callback=progress_callback,
        )

        logger.info("Scanner initialized for scan %s", scan_id)

        results = scanner.run_full_scan()
        summary = scanner.summarize_results()
        normalized = scanner.export_normalized_results()

        # Store final results
        redis_client.hset(
            f"scan:{scan_id}",
            mapping={
                "status": "completed",
                "results": json.dumps(results),
                "summary": json.dumps(summary),
                "normalized": json.dumps(normalized),
                "progress": 100,
                "stage": "Completed",
            },
        )

        logger.info("run_scan_task completed: %s", scan_id)

        return {
            "status": "completed",
            "results": results,
            "summary": summary,
            "normalized": normalized,
        }

    except Exception as e:
        logger.exception("run_scan_task failed: %s", e)
        redis_client.hset(
            f"scan:{scan_id}",
            mapping={
                "status": "failed",
                "error": str(e),
                "progress": 0,
                "stage": "Error",
            },
        )
        raise

@celery.task(bind=True)
def test_task(self, name="world"):
    """Simple test task for Celery worker verification."""
    logger.info("test_task started: %s", name)
    time.sleep(1)
    logger.info("test_task finished: %s", name)
    return {"ok": True, "name": name}

@celery.task(bind=True)
def run_bola_task(self, scan_id, target_url, primary_auth, secondary_auth):
    """
    Background task for BOLA / BAC testing with two identities.
    """
    from scanner import IndustryScanner  # local import to avoid circulars

    def make_progress(stage, progress):
        try:
            redis_client.hset(
                f"scan:{scan_id}",
                mapping={
                    "stage": stage,
                    "progress": progress,
                    "status": "in_progress",
                },
            )
            self.update_state(
                state="PROGRESS", meta={"stage": stage, "progress": progress}
            )
        except Exception:
            pass

    # Scanner A: primary identity (e.g., normal user)
    scanner_a = IndustryScanner(
        target_url,
        auth=primary_auth,
        progress_callback=lambda data: make_progress(
            f"BOLA - {data['stage']}", data["progress"]
        ),
    )

    # Scanner B: secondary identity (e.g., different user / role)
    scanner_b = IndustryScanner(target_url, auth=secondary_auth, progress_callback=None)

    # Phase 1: crawl as user A
    make_progress("BOLA - Crawling as User A", 10)
    resp = scanner_a.scan_reachability()
    if resp:
        scanner_a.check_security_headers(resp)
        scanner_a.crawl_endpoints(resp)

    # Classify sensitive/admin-like endpoints discovered by A
    try:
        scanner_a._classify_sensitive_endpoints()
        sensitive_urls = [e["url"] for e in scanner_a.sensitive_endpoints][:10]
        # Compare responses between A and B on those URLs
        ac_findings = scanner_a.compare_with_other_scanner(scanner_b, sensitive_urls)
    except Exception:
        ac_findings = []

    # Existing BOLA-specific checks
    bola_results = run_bola_checks(scanner_a, scanner_b)

    # Combine findings
    all_results = bola_results + ac_findings

    redis_client.hset(
        f"scan:{scan_id}",
        mapping={
            "status": "completed",
            "results": json.dumps(all_results),
            "progress": 100,
            "stage": "Completed (BOLA)",
            "url": target_url,
        },
    )

    return {"status": "completed", "results": all_results}

# -----------------------------------------------------------------------------
# Auth Routes (email/password + OTP skeleton)
# -----------------------------------------------------------------------------

@app.route("/login")
def login_page():
    """Serve login page."""
    return render_template("login.html")

# -----------------------------------------------------------------------------
# SCAN ROUTES WITH NEW HELPERS
# -----------------------------------------------------------------------------

@app.route("/api/scan", methods=["POST"])
def scan():
    """Scan endpoint with auth + premium limits"""
    auth = request.headers.get("Authorization")
    user_id = verify_token(auth)  # Now defined!

    if not user_id:
        return jsonify({"error": "Login required!"}), 401

    scan_count = get_user_scans(user_id)  # Now defined!

    if not is_premium_user(user_id) and scan_count >= 3:  # Now defined!
        return jsonify(
            {"error": "Free limit reached! Upgrade to Premium"}
        ), 402

    # Existing scan logic
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "URL required"}), 400

    scan_id = str(uuid.uuid4())
    redis_client.hset(
        f"scan:{scan_id}",
        mapping={
            "status": "queued",
            "progress": 0,
            "stage": "Initializing",
            "url": url,
            "userid": user_id,  # ← FIXED: Added userid for admin dashboard
            "created_at": datetime.now().isoformat(),  # ← FIXED: Added created_at timestamp
        },
    )

    # Queue Celery task
    task = run_scan_task.delay(scan_id, url, data.get("auth"), {"sub": user_id})
    redis_client.hset(f"scan:{scan_id}", "task_id", task.id)

    return jsonify({"scan_id": scan_id, "status": "queued"}), 202

@app.route("/api/activate-premium", methods=["POST"])
@require_auth
def activate_premium_endpoint():
    """Frontend calls this after UPI success"""
    user_id = request.user["sub"]
    activate_premium(user_id)
    return jsonify(
        {"success": True, "message": "Premium activated for 30 days!"}
    )

@app.route("/api/auth/google/start", methods=["GET"])
def google_start():
    # Stub endpoint so the button doesn't 404.
    # Later you can replace this with real Google OAuth redirect.
    return jsonify({"error": "Google OAuth not implemented yet"}), 501

@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400

    user_key = f"user:{email}"
    stored = redis_client.hgetall(user_key)

    # User must exist
    if not stored:
        return jsonify({"error": "User not found. Please register first."}), 404

    # Password must match
    stored_password = stored.get("password") or ""
    if stored_password != password:
        return jsonify({"error": "Invalid email or password."}), 401

    is_admin = stored.get("is_admin") == "1"
    is_premium = stored.get("is_premium") == "1"
    name = stored.get("name") or email

    token = create_token(email, is_admin=is_admin, is_premium=is_premium)
    redis_client.hincrby("stats:login_counts", email, 1)

    return jsonify(
        {
            "token": token,
            "user": {
                "id": email,
                "name": name,
                "email": email,
                "is_admin": is_admin,
            },
        }
    )

@app.route("/api/auth/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Email required"}), 400
    otp = str(uuid.uuid4().int)[-6:]
    redis_client.setex(f"otp:{email}", 600, otp)
    logger.info("OTP for %s is %s", email, otp)  # TODO: send email in real app
    return jsonify({"ok": True})

@app.route("/admin")
def admin_page():
    return render_template("admin.html")

@app.route("/api/auth/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    otp = data.get("otp") or ""
    new_password = data.get("new_password") or ""
    if not email or not otp or not new_password:
        return jsonify({"error": "Email, OTP and new_password required"}), 400
    stored = redis_client.get(f"otp:{email}")
    if not stored or stored != otp:
        return jsonify({"error": "Invalid OTP"}), 400
    # TODO: update password in user store
    redis_client.delete(f"otp:{email}")
    return jsonify({"ok": True})

@app.route("/api/admin/stats", methods=["GET"])
@require_auth
def admin_stats():
    if not request.user.get("admin"):
        return jsonify({"error": "Forbidden"}), 403
    login_counts = redis_client.hgetall("stats:login_counts")
    return jsonify(
        {
            "total_users": len(login_counts),
            "users": login_counts,
        }
    )

# -----------------------------------------------------------------------------
# Flask Routes (scanner)
# -----------------------------------------------------------------------------

@app.route("/")
def home():
    """Serve the main scanner page."""
    return render_template("index.html")

@app.route("/results")
def results():
    """Serve the results page."""
    return render_template("results.html")

@app.route("/api/auth/signup", methods=["POST"])
def auth_signup():
    data = request.get_json() or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not name or not email or not password:
        return jsonify({"error": "Name, email and password required"}), 400

    # Check if user already exists
    user_key = f"user:{email}"
    if redis_client.hget(user_key, "password"):
        return jsonify({"error": "User already exists. Please sign in."}), 400

    # For now store plain password; in real app hash it
    is_admin = email == "admin@threatlens.local"
    is_premium = is_admin

    redis_client.hset(
        user_key,
        mapping={
            "name": name,
            "email": email,
            "password": password,
            "is_admin": "1" if is_admin else "0",
            "is_premium": "1" if is_premium else "0",
        },
    )

    token = create_token(email, is_admin=is_admin, is_premium=is_premium)
    redis_client.hincrby("stats:login_counts", email, 1)

    return jsonify(
        {
            "token": token,
            "user": {
                "id": email,
                "name": name,
                "email": email,
                "is_admin": is_admin,
            },
        }
    )

@app.route("/api/scan/bola", methods=["POST"])
@require_auth
def start_bola_scan():
    """
    Start a BOLA-focused scan with two auth profiles.
    """
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    auth = data.get("auth", {}) or {}
    primary_auth = auth.get("primary") or {}
    secondary_auth = auth.get("secondary") or {}
    if not url:
        return jsonify({"error": "URL is required"}), 400

    scan_id = str(uuid.uuid4())
    redis_client.hset(
        f"scan:{scan_id}",
        mapping={
            "status": "queued",
            "progress": 0,
            "stage": "Initializing (BOLA)",
            "url": url,
            "userid": request.user["sub"],  # ← FIXED: Added userid consistency
            "created_at": datetime.now().isoformat(),  # ← FIXED: Added created_at
        },
    )

    try:
        task = run_bola_task.delay(scan_id, url, primary_auth, secondary_auth)
        redis_client.hset(f"scan:{scan_id}", "task_id", task.id)
    except Exception as e:
        logger.exception("Failed to queue run_bola_task: %s", e)
        redis_client.hset(
            f"scan:{scan_id}", mapping={"status": "failed", "error": str(e)}
        )
        return jsonify({"error": "Failed to queue BOLA scan."}), 503

    return (
        jsonify(
            {
                "scan_id": scan_id,
                "status": "queued",
                "message": "BOLA scan initiated. Use the scan_id to check progress.",
            }
        ),
        202,
    )

@app.route("/api/scan/<scan_id>", methods=["GET"])
def get_scan_status(scan_id):  # ← FIXED: Explicit scan_id parameter
    """Get current status and progress of a scan."""
    scan_data = redis_client.hgetall(f"scan:{scan_id}")
    if not scan_data:
        return jsonify({"error": "Scan not found"}), 404

    response = {
        "scan_id": scan_id,
        "status": scan_data.get("status", "unknown"),
        "progress": int(scan_data.get("progress", 0)),
        "stage": scan_data.get("stage", ""),
        "url": scan_data.get("url", ""),
    }

    if scan_data.get("status") == "completed" and scan_data.get("results"):
        response["results"] = json.loads(scan_data["results"])
    if scan_data.get("summary"):
        response["summary"] = json.loads(scan_data["summary"])
    if scan_data.get("normalized"):
        response["normalized"] = json.loads(scan_data["normalized"])

    if scan_data.get("error"):
        response["error"] = scan_data.get("error")

    return jsonify(response)

@app.route("/api/scan/<scan_id>/cancel", methods=["POST"])
def cancel_scan(scan_id):  # ← FIXED: Explicit scan_id parameter
    """Cancel an ongoing scan."""
    scan_data = redis_client.hgetall(f"scan:{scan_id}")
    if not scan_data:
        return jsonify({"error": "Scan not found"}), 404
    if scan_data.get("status") == "completed":
        return jsonify({"error": "Scan already completed"}), 400

    task_id = scan_data.get("task_id")
    try:
        if task_id:
            celery.control.revoke(task_id, terminate=True)
        else:
            celery.control.revoke(scan_id, terminate=True)
    except Exception:
        pass

    redis_client.hset(f"scan:{scan_id}", "status", "cancelled")
    return jsonify({"status": "cancelled"})


@app.route('/api/admin/scans', methods=['GET'])
@require_auth
def admin_scans():
    # ✅ FIXED: Proper admin check + detailed user scan data
    if not request.user.get('admin'):
        return jsonify({"error": "Forbidden - Admin only"}), 403
    
    keys = redisclient.keys("scan-*")
    scans = []
    
    for key in keys:
        scandata = redisclient.hgetall(key)
        if not scandata:
            continue
            
        scanid = key.decode().split('scan-')[1]
        url = scandata.get(b'url', b'unknown').decode('utf-8', 'ignore')
        userid = scandata.get(b'userid', b'unknown').decode('utf-8', 'ignore')
        status = scandata.get(b'status', b'unknown').decode('utf-8', 'ignore')
        createdat = scandata.get(b'createdat', b'unknown').decode('utf-8', 'ignore')
        
        # ✅ Get summary & results
        summary = "No summary"
        if scandata.get(b'summary'):
            try:
                summary = json.loads(scandata[b'summary'].decode('utf-8'))
                summary = f"{len(summary)} issues found"
            except:
                summary = "Summary unavailable"
        
        scans.append({
            'scanid': scanid,
            'url': url,
            'userid': userid,
            'status': status,
            'createdat': createdat,
            'summary': summary
        })
    
    # ✅ Sort by newest first
    scans.sort(key=lambda x: x['createdat'], reverse=True)
    
    return jsonify({'scans': scans[:100]})  # Last 100 scans


@app.route("/api/test-task", methods=["POST"])
def trigger_test_task():
    """Trigger a simple test Celery task."""
    data = request.get_json(silent=True) or {}
    name = data.get("name", "world")
    task = test_task.delay(name)
    return jsonify({"task_id": task.id}), 202

@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    try:
        redis_client.ping()
        return jsonify({"status": "healthy", "redis": "connected"}), 200
    except Exception:
        return jsonify({"status": "unhealthy", "redis": "disconnected"}), 503

@app.route("/api/scan/<scan_id>/report", methods=["GET"])
def get_scan_report_pdf(scan_id):  # ← FIXED: Explicit scan_id parameter
    """Generate PDF report for a completed scan."""
    scan_data = redis_client.hgetall(f"scan:{scan_id}")
    if not scan_data or "results" not in scan_data:
        return jsonify({"error": "Scan not found"}), 404

    results = json.loads(scan_data["results"])

    buffer = BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 40

    c.setFont("Helvetica-Bold", 16)
    c.drawString(40, y, f"Security Scan Report: {scan_id}")
    y -= 30

    c.setFont("Helvetica", 10)

    for f in results:
        lines = [
            f"Severity: {f.get('severity')} | Status: {f.get('status')}",
            f"Confidence: {f.get('confidence', 'Medium')}",
            f"Item: {f.get('item')}",
            f"Endpoint: {f.get('endpoint')} ({f.get('method')})",
            f"CVSS: {f.get('cvss_score')}  CWE: {f.get('cwe')}",
            f"Detail: {f.get('detail')}",
            f"Remediation: {f.get('remediation')}",
        ]
        evidence = f.get("evidence")
        if evidence:
            lines.append(f"Evidence: {evidence}")
        lines.append("")

        for line in lines:
            if y < 60:
                c.showPage()
                y = height - 40
                c.setFont("Helvetica", 10)
            c.drawString(40, y, line[:200])
            y -= 14

    c.showPage()
    c.save()

    pdf_bytes = buffer.getvalue()
    buffer.close()

    resp = make_response(pdf_bytes)
    resp.headers["Content-Type"] = "application/pdf"
    resp.headers["Content-Disposition"] = f'inline; filename="scan_{scan_id}.pdf"'
    return resp

# -----------------------------------------------------------------------------
# Error Handlers
# -----------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(500)
def server_error(e):
    logger.exception("Internal server error: %s", e)
    return jsonify({"error": "Internal server error"}), 500

# -----------------------------------------------------------------------------
# Dev entrypoint
# -----------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=True, port=8000, threaded=True)
