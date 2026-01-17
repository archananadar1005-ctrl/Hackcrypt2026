from flask import Flask, request, jsonify, render_template
import requests
from urllib.parse import urlparse, parse_qs
from flask_cors import CORS
from cvss import CVSS3  # pip install cvss [web:15]

app = Flask(__name__, template_folder=".", static_folder=".", static_url_path="")
CORS(app)

# -------------------------------------------------------------------
# CONFIG / CONSTANTS
# -------------------------------------------------------------------

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",  # legacy but still seen
]

# Simple map of “type of issue” -> example CVSS v3 vector (for demo)
# In real tools this comes from CVE data or rule definitions. [web:9][web:15]
ISSUE_TO_CVSS_VECTOR = {
    "Missing HTTPS": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "SQL Injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "XSS": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "Missing Security Header": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
}

OWASP_TOP10 = [
    "Broken Access Control",
    "Cryptographic Failures",
    "Injection",
    "Insecure Design",
    "Security Misconfiguration",
    "Vulnerable and Outdated Components",
    "Identification and Authentication Failures",
    "Software and Data Integrity Failures",
    "Security Logging and Monitoring Failures",
    "Server-Side Request Forgery (SSRF)",
]

# -------------------------------------------------------------------
# HELPER: RESULTS + CVSS
# -------------------------------------------------------------------

def calc_cvss(issue_key):
    """
    Calculate CVSS base score + severity label for a given type of issue.
    Uses example vectors only; real-world tools map CVEs -> vectors. [web:9][web:15]
    """
    vector = ISSUE_TO_CVSS_VECTOR.get(issue_key)
    if not vector:
        return None, None

    try:
        c = CVSS3(vector)
        score = c.scores()[0]      # base score
        severity = c.severities()[0]  # e.g., "LOW", "HIGH"
        return score, severity
    except Exception:
        return None, None


def add_result(results, item, category, severity, status, detail="", owasp_ref=None, cve_ids=None, issue_key=None):
    """
    Common result builder with optional mapping to CVSS and CVEs.
    - owasp_ref: list of OWASP Top 10 items related to this finding.
    - cve_ids:   list of CVE strings related to this check (if any).
    - issue_key: key to look up a CVSS vector in ISSUE_TO_CVSS_VECTOR.
    """
    cvss_score, cvss_rating = calc_cvss(issue_key) if issue_key else (None, None)

    results.append(
        {
            "item": item,
            "category": category,
            "severity": severity,  # “scanner severity” for UX
            "status": status,
            "detail": detail,
            "owasp": owasp_ref or [],
            "cves": cve_ids or [],       # placeholder list
            "cvss_score": cvss_score,    # numeric, e.g., 7.5
            "cvss_rating": cvss_rating,  # "LOW", "MEDIUM", etc.
        }
    )

# -------------------------------------------------------------------
# BASIC WEB CHECKS (HTTPS, REACHABILITY, HEADERS)
# -------------------------------------------------------------------

def check_https(url, results):
    if url.startswith("https://"):
        add_result(
            results,
            item="Uses HTTPS",
            category="Web Application",
            severity="Low",
            status="Secure",
            detail="Site is served over HTTPS.",
            owasp_ref=["Security Misconfiguration"],
        )
    else:
        add_result(
            results,
            item="Missing HTTPS",
            category="Web Application",
            severity="High",
            status="Vulnerable",
            detail="Site does not use HTTPS; traffic can be intercepted.",
            owasp_ref=["Security Misconfiguration", "Cryptographic Failures"],
            issue_key="Missing HTTPS",
        )


def check_reachable(url, results, auth_headers=None):
    try:
        response = requests.get(url, timeout=5, headers=auth_headers or {})
        add_result(
            results,
            item="Website Reachable",
            category="Web Application",
            severity="Low",
            status="OK",
            detail=f"Status code: {response.status_code}",
        )
        return response
    except Exception as e:
        add_result(
            results,
            item="Website Not Reachable",
            category="Web Application",
            severity="High",
            status="Error",
            detail=f"Connection failed: {e}",
        )
        return None


def check_security_headers(response, results):
    if response is None:
        return

    headers = response.headers

    for header_name in SECURITY_HEADERS:
        if header_name in headers:
            status = "Present"
            severity = "Low"
            detail = headers.get(header_name, "")
        else:
            status = "Missing"
            severity = "Medium"
            detail = "Header not set."

        add_result(
            results,
            item=f"Security Header: {header_name}",
            category="Web Application",
            severity=severity,
            status=status,
            detail=detail,
            owasp_ref=["Security Misconfiguration"],
            issue_key="Missing Security Header" if status == "Missing" else None,
        )

# -------------------------------------------------------------------
# VERY BASIC OWASP-TOP-10 STYLE URL CHECKS (SQLI / XSS)
# -------------------------------------------------------------------

def check_url_for_sql_injection(url, results):
    """
    Naive pattern-based check on query params.
    This is a toy example; real SQLi scanning needs active testing. [web:10][web:13]
    """
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    suspicious_tokens = ["'", "\"", ";", "--", "/*", "*/", " or ", " and ", " union ", " select "]

    suspicious_found = False
    for key, values in params.items():
        for value in values:
            lower_val = value.lower()
            for token in suspicious_tokens:
                if token in lower_val:
                    suspicious_found = True
                    add_result(
                        results,
                        item="Possible SQL Injection Pattern",
                        category="Web Application",
                        severity="High",
                        status="Suspicious",
                        detail=f"Parameter '{key}' contains token '{token.strip()}'.",
                        owasp_ref=["Injection"],
                        cve_ids=[],  # would be populated by real CVE correlation
                        issue_key="SQL Injection",
                    )
                    break

    if not suspicious_found:
        add_result(
            results,
            item="SQL Injection (URL params)",
            category="Web Application",
            severity="Medium",
            status="No obvious patterns",
            detail="No common SQL injection characters found in query parameters.",
            owasp_ref=["Injection"],
        )


def check_url_for_xss(url, results):
    """
    Naive pattern-based XSS check in URL parameters. [web:10][web:13]
    """
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    xss_tokens = ["<script", "onerror", "onload", "alert(", "javascript:"]

    suspicious_found = False
    for key, values in params.items():
        for value in values:
            lower_val = value.lower()
            for token in xss_tokens:
                if token in lower_val:
                    suspicious_found = True
                    add_result(
                        results,
                        item="Possible XSS Pattern",
                        category="Web Application",
                        severity="High",
                        status="Suspicious",
                        detail=f"Parameter '{key}' looks like it may contain XSS payload '{token}'.",
                        owasp_ref=["Injection", "Security Misconfiguration"],
                        issue_key="XSS",
                    )
                    break

    if not suspicious_found:
        add_result(
            results,
            item="Cross-Site Scripting (XSS, URL params)",
            category="Web Application",
            severity="Medium",
            status="No obvious patterns",
            detail="No common XSS payload strings found in query parameters.",
            owasp_ref=["Injection"],
        )

# -------------------------------------------------------------------
# ASSET DISCOVERY (PLACEHOLDER)
# -------------------------------------------------------------------

def asset_discovery(base_url):
    """
    Very simplified placeholder for asset discovery.
    Real tools use network scans, DNS, cloud APIs, etc. [web:13]
    """
    # For demo: just returns the given URL as a single “asset”.
    return [
        {
            "type": "web_app",
            "url": base_url,
            "note": "Discovery placeholder – real implementation would enumerate subdomains, APIs, etc.",
        }
    ]

# -------------------------------------------------------------------
# NON-WEB PLACEHOLDERS (OS / HW / CLOUD)
# -------------------------------------------------------------------

def add_non_web_placeholders(results):
    # Operating System & Software
    os_items = [
        "Buffer Overflow",
        "Memory Injection",
        "Race Condition (TOCTOU)",
        "Privilege Escalation",
        "Weak Authentication & Authorization",
        "Insecure File Permissions",
        "Unpatched OS Vulnerabilities",
        "Kernel Vulnerabilities",
        "Insecure Default Configuration",
        "Malicious Updates",
        "Zero-Day Vulnerability",
    ]
    for item in os_items:
        add_result(
            results,
            item=item,
            category="OS & Software",
            severity="Info",
            status="Not checked",
            detail="Requires host/system-level access, not available from URL-only scan.",
        )

    # Hardware
    hw_items = [
        "CPU Design Flaws (Spectre/Meltdown)",
        "Firmware / BIOS / UEFI Vulnerabilities",
        "Side-Channel Attacks",
        "Peripheral & Device Attacks",
        "Rowhammer Attack",
        "Physical Access Attacks",
        "Hardware Backdoors",
    ]
    for item in hw_items:
        add_result(
            results,
            item=item,
            category="Hardware",
            severity="Info",
            status="Not checked",
            detail="Requires hardware/physical analysis, outside web scanner scope.",
        )

    # Virtualization & Cloud
    cloud_items = [
        "VM Escape",
        "Hypervisor Vulnerabilities",
        "Shared Resource Attacks",
        "Insecure VM Configuration",
        "Snapshot & Image Vulnerabilities",
        "Resource Exhaustion (VM DoS)",
        "Cloud Misconfiguration",
        "IAM Vulnerabilities",
        "Cloud API Vulnerabilities",
        "Multi-Tenancy & Isolation Failures",
    ]
    for item in cloud_items:
        add_result(
            results,
            item=item,
            category="Virtualization & Cloud",
            severity="Info",
            status="Not checked",
            detail="Requires cloud account and configuration access, not just website URL.",
        )

    # Other
    other_items = [
        "Supply Chain Vulnerabilities",
        "Cryptography Vulnerabilities",
        "Mobile Device Vulnerabilities",
        "Social Engineering",
    ]
    for item in other_items:
        add_result(
            results,
            item=item,
            category="Other",
            severity="Info",
            status="Not checked",
            detail="Requires deeper code/infrastructure/people analysis.",
        )

# -------------------------------------------------------------------
# AUTHENTICATED vs UNAUTHENTICATED SCAN
# -------------------------------------------------------------------
# For now: supports a simple Bearer token header passed from client.
# In a real system you would store credentials securely and support
# session cookies, JWT, etc. [web:13][web:14]

def build_auth_headers(auth_data):
    if not auth_data:
        return None

    token = auth_data.get("bearer_token")
    if token:
        return {"Authorization": f"Bearer {token}"}
    return None

# -------------------------------------------------------------------
# MAIN SCAN ENDPOINT
# -------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/results")
def results():
    return render_template("results.html")

@app.route("/scan", methods=["POST"])
def scan():
    """
    Expected JSON:
    {
      "url": "https://target.com",
      "mode": "unauthenticated" | "authenticated",
      "auth": {
          "bearer_token": "optional-token-here"
      }
    }
    """
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    mode = data.get("mode", "unauthenticated")
    auth_data = data.get("auth")

    results = []

    if not url:
        return jsonify({"error": "URL is required"}), 400

    # 1) Asset Discovery (placeholder)
    discovered_assets = asset_discovery(url)

    # 2) Auth headers for authenticated mode
    auth_headers = build_auth_headers(auth_data) if mode == "authenticated" else None

    # 3) Basic web checks per asset (here only one web_app URL)
    check_https(url, results)
    resp = check_reachable(url, results, auth_headers=auth_headers)
    check_security_headers(resp, results)
    check_url_for_sql_injection(url, results)
    check_url_for_xss(url, results)

    # 4) Non-web categories shown as “Info”
    add_non_web_placeholders(results)

    # 5) Aggregate and also group by CVSS priority to act like industry tools
    #    (e.g., show what is Critical / High first). [web:13]
    high_priority = [r for r in results if (r.get("cvss_score") or 0) >= 9.0]
    medium_priority = [r for r in results if 4.0 <= (r.get("cvss_score") or 0) < 9.0]
    low_priority = [r for r in results if 0 < (r.get("cvss_score") or 0) < 4.0]
    no_score = [r for r in results if r.get("cvss_score") is None]

    response_body = {
        "scan_mode": mode,
        "assets": discovered_assets,
        "results": results,
        "prioritized": {
            "critical_high": high_priority,
            "medium": medium_priority,
            "low": low_priority,
            "no_score": no_score,
        },
        # Hint to the frontend / report generator on next steps
        "meta": {
            "owasp_top10": OWASP_TOP10,
            "notes": [
                "Use CVSS scores to decide remediation order.",
                "Run this scan regularly or integrate into CI/CD for automation.",
                "For real CVE mapping, integrate with NVD or other CVE feeds.",
                "Use authenticated mode to catch misconfigurations visible only to logged-in users.",
            ],
        },
    }

    return jsonify(response_body), 200


if __name__ == "__main__":
    # For production, expose via WSGI (gunicorn/uwsgi) and disable debug. [web:2][web:3][web:14]
    app.run(debug=True, port=8000)
