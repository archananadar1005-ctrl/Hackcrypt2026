# Industry-Level Web Vulnerability Scanner - Setup Guide

## Overview
This is a professional-grade security scanner with:
- ✅ **Async Scanning** (Celery + Redis background jobs)
- ✅ **Active Probing** (Time-based SQLi, Context-aware XSS)
- ✅ **Web Crawling** (Endpoint discovery, form detection)
- ✅ **Fingerprinting** (Technology detection, WAF detection)
- ✅ **CWE/CVE Mapping** (Industry vulnerability database)
- ✅ **Rate Limiting & WAF Evasion** (Politeness delays, User-Agent rotation)
- ✅ **Progress Tracking** (Real-time scan status polling)

---

## Prerequisites

### System Requirements
- Python 3.8+
- Redis server (for Celery task queue and result storage)

### Installation Steps

#### 1. **Install Redis** (Required for Celery)

**Windows:**
```bash
# Option 1: Using Windows Subsystem for Linux (WSL)
wsl redis-server

# Option 2: Using Chocolatey
choco install redis

# Option 3: Download and run from https://github.com/microsoftarchive/redis/releases
```

**Linux/Mac:**
```bash
brew install redis  # macOS
sudo apt install redis-server  # Ubuntu/Debian
```

#### 2. **Install Python Dependencies**
```bash
cd d:\.vscode\Hackathon
pip install -r requirements.txt
```

#### 3. **Rename Files**
```bash
# Backup old files
mv app.py app_old.py
mv index.html index_old.html
mv script.js script_old.js

# Use new files
mv app_new.py app.py
mv index_new.html index.html
```

---

## Running the Scanner

### Terminal 1: Redis Server
```bash
# Start Redis (leave running in the background)
redis-server
```

### Terminal 2: Flask Web Server
```bash
cd d:\.vscode\Hackathon
python app.py
```

### Terminal 3: Celery Worker (Background Task Processor)
```bash
cd d:\.vscode\Hackathon
python celery_worker.py
```

### Access the Scanner
Open your browser and go to:
```
http://localhost:8000
```

---

## Features Explained

### 1. **Asynchronous Scanning**
- Flask no longer waits for scans to complete
- Request returns immediately with a `scan_id`
- Frontend polls `/api/scan/<scan_id>` for progress
- Multiple concurrent scans supported (configurable worker concurrency)

### 2. **Active Probing Techniques**

#### Time-Based Blind SQL Injection
```
Payload: 1' AND (SELECT 1 FROM (SELECT(SLEEP(3)))a)-- 
Detection: If response delays 3+ seconds, SQLi confirmed
```

#### Context-Aware XSS
```
Payload: <img src=x onerror=alert('XSS')>
Detection: Checks if payload appears unescaped in response HTML
```

### 3. **Web Crawler Discovery**
- Finds all `<a>` links
- Extracts form endpoints and parameters
- Discovers API endpoints from JavaScript
- Only crawls same-domain URLs (prevents scanning the whole internet)

### 4. **Fingerprinting & WAF Detection**
- Detects: WordPress, Joomla, React, Angular, jQuery
- Identifies Web Application Firewalls:
  - Cloudflare
  - AWS WAF
  - ModSecurity
  - Akamai
  - F5

### 5. **CWE/CVE Mapping**
Each finding includes:
- **CWE** (Common Weakness Enumeration): e.g., CWE-89 for SQLi
- **CVSS Score**: Industry-standard severity rating
- **OWASP Top 10**: Mapping to OWASP vulnerability categories

### 6. **Rate Limiting & Politeness**
- 0.5 second delay between requests (prevents server overload)
- User-Agent rotation (looks like different browsers)
- Automatic connection retries with backoff
- WAF detection to warn about blocked scans

### 7. **Progress Tracking**
Real-time scanning progress with stages:
1. HTTPS Check (5%)
2. Reachability (10%)
3. Technology Fingerprinting (15%)
4. Security Headers (35%)
5. Endpoint Crawling (25%)
6. SQL Injection Testing (50%)
7. XSS Testing (60%)
8. Complete (100%)

---

## API Endpoints

### 1. **Start Scan**
```
POST /api/scan
Content-Type: application/json

{
  "url": "https://example.com",
  "auth": {
    "bearer_token": "optional-token",
    "cookies": "optional-cookies"
  }
}

Response:
{
  "scan_id": "uuid-string",
  "status": "queued",
  "message": "Scan initiated..."
}
```

### 2. **Get Scan Status**
```
GET /api/scan/<scan_id>

Response:
{
  "scan_id": "uuid",
  "status": "in_progress|completed|failed",
  "progress": 45,
  "stage": "SQL Injection Testing",
  "url": "https://example.com",
  "results": [...],  // if completed
  "error": "..."     // if failed
}
```

### 3. **Cancel Scan**
```
POST /api/scan/<scan_id>/cancel

Response:
{
  "status": "cancelled"
}
```

### 4. **Health Check**
```
GET /health

Response:
{
  "status": "healthy|unhealthy",
  "redis": "connected|disconnected"
}
```

---

## Example Scan Output

```json
{
  "item": "Possible SQL Injection (MySQL Time-based Blind)",
  "category": "Web Application",
  "severity": "Critical",
  "status": "Vulnerable",
  "detail": "Parameter 'id' on https://target.com/profile?id=1 responded with 3+ second delay",
  "cwe": "CWE-89",
  "owasp": ["Injection", "A03:2021 – Injection"],
  "cvss_score": 9.8,
  "cvss_rating": "Critical"
}
```

---

## Troubleshooting

### Redis Connection Error
```
Error: Cannot connect to Redis on localhost:6379
```
**Solution:** Make sure Redis is running:
```bash
redis-cli ping  # Should return "PONG"
```

### Celery Worker Not Processing Tasks
```
Error: Celery worker not running
```
**Solution:** Start the worker in a separate terminal:
```bash
python celery_worker.py
```

### Scan Timeout (5+ minutes with no progress)
- The target server may be slow or blocking requests
- WAF might be interfering (detected in results)
- Try with smaller target URLs or specific endpoints

### "Website Unreachable" Error
- Check if the URL is correct and accessible
- Try accessing it manually in a browser first
- Check if there's a firewall blocking the scanner

---

## Production Deployment

For production, replace the Flask development server with a WSGI server:

```bash
# Install gunicorn
pip install gunicorn

# Run Flask with Gunicorn
gunicorn -w 4 -b 0.0.0.0:8000 app:app

# Run Celery worker in a separate process manager (systemd, supervisor)
celery -A app_new.celery worker --loglevel=info
```

---

## Advanced Configuration

### Adjust Scan Concurrency
Edit `celery_worker.py`:
```python
# Change concurrency (number of concurrent scans)
'--concurrency=4',  # Up to 4 scans at once
```

### Adjust Request Timeout
Edit `scanner.py`:
```python
self.session.get(url, timeout=10)  # Increase timeout for slow servers
```

### Add More Payloads
Edit the `sqli_payloads` and `xss_payloads` dictionaries in `scanner.py`.

---

## Next Steps

1. **Integrate with Nuclei** (5000+ CVE templates)
   ```python
   import subprocess
   subprocess.run(["nuclei", "-u", target_url, "-json"])
   ```

2. **Add Port Scanning** with python-nmap
3. **Implement Headless Browser** scanning with Playwright
4. **Store Results** in a database (PostgreSQL, MongoDB)
5. **Generate PDF Reports** with reportlab

---

## Security Notice

⚠️ **Only scan websites you own or have permission to scan!**

Unauthorized security testing is illegal. Always get written permission before testing.

---

For questions or updates, refer to the scanner.py and app.py files.
