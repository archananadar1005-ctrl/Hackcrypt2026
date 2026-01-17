"""
Industry-Level Security Scanner Module
Implements modular scanning with active probing, crawling, and vulnerability detection
"""

import random
import re
import time
import uuid
import ssl
import socket
from copy import deepcopy
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup
from cvss import CVSS3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from js_crawler import browser_crawl


# ---------------------------------------------------------------------
# Vulnerability Database Mappings
# ---------------------------------------------------------------------


VULNERABILITY_DB = {
    "SQL Injection": {
        "cwe": "CWE-89",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "Critical",
        "remediation": (
            "Use parameterized queries and ORM APIs instead of string "
            "concatenation when building SQL statements."
        ),
    },
    "XSS": {
        "cwe": "CWE-79",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "severity": "High",
        "remediation": (
            "Properly encode user-controlled output in HTML, attribute, and "
            "JavaScript contexts and consider a strict Content-Security-Policy."
        ),
    },
    "Missing HTTPS": {
        "cwe": "CWE-295",
        "owasp": ["Security Misconfiguration", "A05:2021 – Security Misconfiguration"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "severity": "High",
        "remediation": (
            "Enable HTTPS, redirect HTTP to HTTPS, and configure HSTS with an "
            "appropriate max-age and includeSubDomains."
        ),
    },
    "Missing Security Header": {
        "cwe": "CWE-693",
        "owasp": ["Security Misconfiguration", "A05:2021 – Security Misconfiguration"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "severity": "Medium",
        "remediation": (
            "Add and tune modern security headers such as CSP, X-Frame-Options, "
            "X-Content-Type-Options, Referrer-Policy, and Permissions-Policy."
        ),
    },
    "Outdated Software": {
        "cwe": "CWE-1035",
        "owasp": [
            "Vulnerable and Outdated Components",
            "A06:2021 – Vulnerable and Outdated Components",
        ],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "Critical",
        "remediation": (
            "Keep frameworks, libraries, and server components patched and track them "
            "in a software bill of materials (SBOM)."
        ),
    },
    "Information Disclosure": {
        "cwe": "CWE-200",
        "owasp": ["Broken Access Control", "A01:2021 – Broken Access Control"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "severity": "High",
        "remediation": (
            "Avoid exposing detailed error messages, stack traces, and technology "
            "banners to untrusted users."
        ),
    },
    "Template Injection": {
        "cwe": "CWE-1336",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "Critical",
        "remediation": (
            "Avoid passing untrusted data directly into templates. Use safe template "
            "APIs and escape or whitelist variables."
        ),
    },
    "Command Injection / RCE": {
        "cwe": "CWE-77",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "Critical",
        "remediation": (
            "Avoid building shell commands with untrusted data. Use safe APIs for "
            "OS operations or strict allowlists and proper escaping."
        ),
    },
    "XML External Entity (XXE)": {
        "cwe": "CWE-611",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "remediation": (
            "Disable external entity resolution in XML parsers and use safe XML "
            "libraries with XXE protections enabled."
        ),
    },
    "XML Injection": {
        "cwe": "CWE-91",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "severity": "Medium",
        "remediation": (
            "Validate and sanitize XML input, enforce schemas, and avoid directly "
            "concatenating untrusted data into XML documents."
        ),
    },
    "Possible NoSQL Injection": {
        "cwe": "CWE-943",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "remediation": (
            "Avoid constructing NoSQL queries from untrusted JSON or strings. "
            "Use strict schema validation and parameterization where available."
        ),
    },
    "Possible LDAP Injection": {
        "cwe": "CWE-90",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "High",
        "remediation": (
            "Sanitize LDAP filters, escape special characters, and use parameterized "
            "APIs instead of string concatenation."
        ),
    },
    "Server-Side Request Forgery (SSRF)": {
        "cwe": "CWE-918",
        "owasp": ["Server-Side Request Forgery", "A10:2021 – SSRF"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "Critical",
        "remediation": (
            "Enforce allowlists for outbound destinations, block access to internal "
            "and metadata IP ranges, and avoid directly fetching user-supplied URLs."
        ),
    },
    "Client-Side Template Injection (CSTI)": {
        "cwe": "CWE-79",
        "owasp": ["Injection", "A03:2021 – Injection"],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "severity": "High",
        "remediation": (
            "Avoid exposing client-side template expressions to untrusted data "
            "and use strict templating APIs."
        ),
    },
}


# ---------------------------------------------------------------------
# WAF Detection & User Agents
# ---------------------------------------------------------------------


WAF_SIGNATURES = {
    "Cloudflare": ["CF-RAY", "cf_challenge", "cloudflare"],
    "AWS WAF": ["x-amzn-waf"],
    "ModSecurity": ["modsecurity"],
    "Akamai": ["x-akamai-"],
    "F5": ["TS", "BIGipServer"],
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_7_1 like Mac OS X) AppleWebKit/605.1.15",
]


# ---------------------------------------------------------------------
# Scanner Class
# ---------------------------------------------------------------------

class IndustryScanner:
    """Industry-level web vulnerability scanner with active probing and discovery"""

    # -----------------------------------------------------------------
    # Init / state
    # -----------------------------------------------------------------
    def __init__(self, target_url, auth=None, progress_callback=None):
        self.target = target_url.rstrip("/")
        self.parsed_url = urlparse(self.target)
        self.auth = auth or {}

        # Scan mode: fast / normal / deep
        self.mode = (self.auth.get("mode") or "normal").lower()
        if self.mode not in ("fast", "normal", "deep"):
            self.mode = "normal"

        self.progress_callback = progress_callback
        self.results = []
        self.discovered_endpoints = set()
        self.vulnerable_params = set()
        self._bola_candidates = []
        self._oast_probes = []

        # Additional state for advanced features
        self.injection_findings = []
        self.sensitive_endpoints = []
        self.login_endpoints = []
        self.password_reset_endpoints = []
        self.directory_listing_hits = []
        self.component_versions = []
        self.mass_assignment_candidates = []
        self.attack_log = []

        # Feature flags from auth
        self.deep_js_crawl = bool(self.auth.get("deep_js_crawl"))
        self.oast_base = self.auth.get("oast_base")

        # HTTP session
        self.session = self._create_session()
        self._apply_auth_to_session()

    
 # -----------------------------------------------------------------
# Orchestration
 # -----------------------------------------------------------------

    def run_full_scan(self):
        """
        Execute complete security scan (used by app.py / Celery)
        """
        self._update_progress("Initializing scan", 1)

        # Phase 1: Passive recon
        self.scan_https()
        response = self.scan_reachability()
        if not response:
            self._update_progress("Scan Complete", 100)
            return self.results

        self.check_security_headers(response)

        # Phase 2: Discovery (HTML)
        self.crawl_endpoints(response)

        # Phase 2b: JS-aware crawling (optional)
        if self.deep_js_crawl:
            self._update_progress("JS Crawling (Playwright)", 40)
            js_data = browser_crawl(self.target, auth=self.auth, max_pages=5, max_time=45)

            for url in js_data.get("urls", []):
                if urlparse(url).netloc == self.parsed_url.netloc:
                    self.discovered_endpoints.add(url)

            for url in js_data.get("api_calls", []):
                if urlparse(url).netloc == self.parsed_url.netloc:
                    self.discovered_endpoints.add(url)

            for url in js_data.get("api_calls", []):
                parsed = urlparse(url)
                qs = parse_qs(parsed.query)
                for name in qs.keys():
                    self.vulnerable_params.add((url.split("?", 1)[0], name, "GET"))

            # CSTI hits from browser_crawl
            for hit in js_data.get("csti_hits", []):
                self._add_finding(
                    "Client-Side Template Injection (CSTI)",
                    "Web Application",
                    f"Client-side template engine evaluated expressions in parameter '{hit.get('param')}' at {hit.get('url')}.",
                    "Client-Side Template Injection (CSTI)",
                    endpoint=hit.get("url"),
                    method="GET",
                    confidence="High",
                    evidence=hit.get("evidence"),
                )

        # Phase 3: Active probing (advanced first)
        self.test_sql_injection_advanced()
        self.test_xss_advanced()
        self.test_ssti_rce()
        # Optionally still run basic ones:
        # self.test_sql_injection()
        # self.test_xss()

        # Phase 3a: Advanced injection suite
        self.test_xml_xxe()
        self.test_nosql_ldap()

        # Phase 3b: Access control & design
        self.test_function_level_access_control()
        self.test_mass_assignment()
        self.check_rate_limiting()

        # Phase 3c: Crypto, misconfig, outdated components
        self.check_tls_config()
        self.check_password_handling()
        self.check_directory_listing()
        self._analyze_component_versions()

        # Phase 3d: SSRF
       # self.test_ssrf()

        # Phase 3e: OAST probes
        #self.inject_oast_probes()

        # Phase 4: Logging/monitoring heuristics
       # self._evaluate_logging_monitoring()

        # Phase 5: Process any out-of-band (OAST) callbacks
       # self.process_oast_results()

        self._update_progress("Scan Complete", 100)
        return self.results



    # -----------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------

    def _create_session(self):
        session = requests.Session()
        retry = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update({"User-Agent": random.choice(USER_AGENTS)})
        return session

    def _apply_auth_to_session(self):
        """Apply bearer token / cookies from auth dict."""
        try:
            if "bearer_token" in self.auth:
                self.session.headers["Authorization"] = f"Bearer {self.auth['bearer_token']}"
            if "cookies" in self.auth:
                cookies = self.auth["cookies"]
                if isinstance(cookies, dict):
                    self.session.cookies.update(cookies)
                else:
                    self.session.headers["Cookie"] = cookies
        except Exception:
            pass

    def _update_progress(self, stage, percent):
        if self.progress_callback:
            try:
                self.progress_callback({"stage": stage, "progress": percent})
            except Exception:
                pass

    def _add_finding(
        self,
        title,
        category,
        detail,
        issue_type,
        endpoint=None,
        method=None,
        request_sample=None,
        response_sample=None,
        confidence="Medium",
        evidence=None,
    ):
        """
        Add a finding with CWE/CVSS mapping, remediation and report-friendly context.
        """
        vuln = VULNERABILITY_DB.get(issue_type, {})
        cvss_score = None
        cvss_rating = None
        vector = vuln.get("cvss_vector")
        if vector:
            try:
                c = CVSS3(vector)
                cvss_score = c.scores()[0]
                cvss_rating = c.severities()[0]
            except Exception:
                pass

        finding = {
            "item": title,
            "category": category,
            "detail": detail,
            "severity": vuln.get("severity", "Medium"),
            "status": "Vulnerable"
            if vuln.get("severity", "Medium") in ("High", "Critical")
            else "Warning",
            "cwe": vuln.get("cwe"),
            "owasp": vuln.get("owasp", []),
            "cvss_score": cvss_score,
            "cvss_rating": cvss_rating,
            "remediation": vuln.get("remediation"),
            # request/response context
            "endpoint": endpoint,
            "method": method,
            "request": request_sample,
            "response_snippet": response_sample,
            # quality fields
            "confidence": confidence,
            "evidence": evidence,
        }
        self.results.append(finding)
        return finding
    def _has_similar_finding(self, title, endpoint, param=None):
        """
        Check if a similar finding already exists to avoid duplicates.
        """
        for f in self.results:
            if f.get("item") == title and f.get("endpoint") == endpoint:
                if not param:
                    return True
                # For param-specific issues, look for param in detail text
                detail = f.get("detail") or ""
                if param in detail:
                    return True
        return False

    # -----------------------------------------------------------------
    # Scan mode helpers
    # -----------------------------------------------------------------

    def _engine_param_limit(self, default):
        """
        Adjust how many parameters/endpoints each engine tests based on mode.
        """
        if self.mode == "fast":
            return max(1, default // 3)
        if self.mode == "deep":
            return default * 2
        return default  # normal

    def _engine_timeout(self, default):
        """
        Adjust per-request timeout based on mode.
        """
        if self.mode == "fast":
            return max(3, int(default * 0.5))
        if self.mode == "deep":
            return int(default * 1.5)
        return default

    # -----------------------------------------------------------------
    # OAST / Out-of-Band helper
    # -----------------------------------------------------------------

    def _register_oast_probe(self, probe_id, probe_type, endpoint, param, method):
        """
        Store metadata for a single OAST probe so we can correlate callbacks later.
        """
        self._oast_probes.append(
            {
                "id": probe_id,
                "type": probe_type,
                "endpoint": endpoint,
                "param": param,
                "method": method,
            }
        )


    def _poll_oast_server(self):
        """
        Poll a simple OAST server endpoint (if configured via self.oast_base)
        to see which probes got callbacks.

        Expected JSON from OAST server:
        {
          "hits": [
             { "id": "...", "timestamp": "...", "source_ip": "...", ... },
             ...
          ]
        }
        """
        if not self.oast_base:
            return []

        url = f"{self.oast_base.rstrip('/')}/api/hits"
        try:
            resp = requests.get(url, timeout=5)
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return []

        hits = data.get("hits", [])
        matched = []

        for hit in hits:
            hit_id = hit.get("id")
            if not hit_id:
                continue
            for probe in self._oast_probes:
                if probe.get("id") == hit_id:
                    matched.append({"hit": hit, "probe": probe})
        return matched

    def process_oast_results(self):
        """
        Turn OAST callbacks into concrete findings (SSRF, RCE, etc.).
        Call this late in run_full_scan.
        """
        matches = self._poll_oast_server()
        if not matches:
            return

        for item in matches:
            probe = item["probe"]
            probe_type = probe.get("type")
            endpoint = probe.get("endpoint")
            param = probe.get("param")
            method = probe.get("method") or "GET"

            if probe_type == "ssrf":
                title = "Out-of-band SSRF via OAST"
                issue_type = "Server-Side Request Forgery (SSRF)"
                detail = (
                    f"Parameter '{param}' at {endpoint} triggered an out-of-band HTTP "
                    f"request to the OAST server, indicating SSRF."
                )
            elif probe_type == "command_injection":
                title = "Out-of-band Command Injection / RCE"
                issue_type = "Command Injection / RCE"
                detail = (
                    f"Parameter '{param}' at {endpoint} appears to execute outbound "
                    f"commands (callback received by OAST server)."
                )
            else:
                title = "Out-of-band interaction detected"
                issue_type = "Information Disclosure"
                detail = (
                    f"Probe '{probe_type}' for parameter '{param}' at {endpoint} "
                    f"triggered a callback to the OAST server."
                )

            evidence = (
                f"OAST callback id={item['hit'].get('id')} from "
                f"{item['hit'].get('source_ip', 'unknown source')}."
            )

            self._add_finding(
                title=title,
                category="Web Application",
                detail=detail,
                issue_type=issue_type,
                endpoint=endpoint,
                method=method,
                request_sample=f"{method} {endpoint}?{param}=<OAST_PROBE>",
                response_sample=None,
                confidence="High",
                evidence=evidence,
            )


    # -----------------------------------------------------------------
    # Central injection engine
    # -----------------------------------------------------------------

    def probe_endpoint(self, endpoint, method, base_params, payloads, classify_func, timeout=8):
        """
        Shared probing helper for injection tests.

        - endpoint: URL string
        - method: 'GET' or 'POST'
        - base_params: dict of baseline params for the request
        - payloads: list of dicts with keys:
            { "param": name, "value": payload_value, "tag": arbitrary_tag }
        - classify_func: function(probe_context) -> signals_dict

        Returns:
            baseline_info, probe_results
        """
        baseline_params = deepcopy(base_params) if base_params else {}
        baseline_start = time.time()
        baseline_resp = None
        try:
            if method == "GET":
                baseline_resp = self.session.get(endpoint, params=baseline_params, timeout=timeout)
            else:
                baseline_resp = self.session.post(endpoint, data=baseline_params, timeout=timeout)
        except Exception:
            return None, []
        baseline_duration = time.time() - baseline_start
        baseline_body = baseline_resp.text or ""
        baseline_info = {
            "duration": baseline_duration,
            "status": baseline_resp.status_code,
            "length": len(baseline_body),
            "body": baseline_body,
        }

        probe_results = []

        for p in payloads:
            params = deepcopy(baseline_params)
            param_name = p.get("param")
            if param_name:
                params[param_name] = p.get("value")

            try:
                start = time.time()
                if method == "GET":
                    resp = self.session.get(endpoint, params=params, timeout=timeout)
                else:
                    resp = self.session.post(endpoint, data=params, timeout=timeout)
                duration = time.time() - start
                body = resp.text or ""
                result = {
                    "payload": p,
                    "duration": duration,
                    "status": resp.status_code,
                    "length": len(body),
                    "body": body,
                }
                result["signals"] = classify_func(
                    baseline=baseline_info,
                    probe=result,
                    endpoint=endpoint,
                    method=method,
                    params=params,
                )
                probe_results.append(result)
            except requests.exceptions.Timeout:
                result = {
                    "payload": p,
                    "duration": timeout,
                    "status": None,
                    "length": 0,
                    "body": "",
                    "signals": classify_func(
                        baseline=baseline_info,
                        probe={
                            "duration": timeout,
                            "status": None,
                            "length": 0,
                            "body": "",
                            "payload": p,
                        },
                        endpoint=endpoint,
                        method=method,
                        params=params,
                    ),
                }
                probe_results.append(result)
            except Exception:
                continue
            time.sleep(0.2)

        return baseline_info, probe_results

    def _score_injection_signals(self, signals):
        """
        signals: dict like {
            "timing_anomaly": bool,
            "db_error": bool,
            "behavior_diff": bool,
            "os_error": bool,
            "parser_error": bool,
            "oast_callback": bool,
            "result_diff": bool,
            "vertical_bypass": bool,
            "weak_tls": bool,
            "directory_listing": bool,
            "csti_eval": bool,
            "ssrf_internal": bool,
        }

        Returns: (confidence_label, total_score, evidence_text)
        """
        total = 0
        reasons = []

        if signals.get("timing_anomaly"):
            total += 30
            reasons.append("Observed significant timing anomaly")
        if signals.get("db_error"):
            total += 50
            reasons.append("Database or query error message detected")
        if signals.get("behavior_diff"):
            total += 20
            reasons.append("Behavioral difference between benign and injected payload")
        if signals.get("os_error"):
            total += 40
            reasons.append("OS command error signature detected")
        if signals.get("parser_error"):
            total += 30
            reasons.append("Parser error observed after injection")
        if signals.get("oast_callback"):
            total += 80
            reasons.append("Out-of-band (OAST) callback received")
        if signals.get("result_diff"):
            total += 30
            reasons.append("Result count or response content changed with injection")
        if signals.get("vertical_bypass"):
            total += 60
            reasons.append("Non-admin or anonymous user accessed admin-only endpoint")
        if signals.get("weak_tls"):
            total += 40
            reasons.append("Weak or legacy TLS configuration detected")
        if signals.get("directory_listing"):
            total += 20
            reasons.append("Directory listing enabled")
        if signals.get("csti_eval"):
            total += 40
            reasons.append("Client-side template expression evaluated in browser")
        if signals.get("ssrf_internal"):
            total += 70
            reasons.append("Endpoint appears to access internal or metadata URL")

        if total >= 70:
            confidence = "High"
        elif 40 <= total <= 69:
            confidence = "Medium"
        else:
            confidence = "Low"

        evidence = "; ".join(reasons) if reasons else "Weak or no signals detected"
        return confidence, total, evidence

    # -----------------------------------------------------------------
    # Passive Recon
    # -----------------------------------------------------------------

    def _detect_waf(self, response):
        headers = {k.lower(): v.lower() for k, v in response.headers.items()}
        detected = []

        for waf_name, signatures in WAF_SIGNATURES.items():
            for sig in signatures:
                if any(sig.lower() in v for v in headers.values()):
                    detected.append(waf_name)
                    break

        if detected:
            waf_list = ", ".join(sorted(set(detected)))
            self._add_finding(
                f"WAF Detected: {waf_list}",
                "Information Disclosure",
                f"The target appears to be protected by: {waf_list}",
                "Information Disclosure",
                endpoint=self.target,
                method="GET",
            )
        return detected

    def scan_https(self):
        self._update_progress("HTTPS Check", 5)
        if self.target.startswith("https://"):
            self._add_finding(
                "HTTPS Enabled",
                "Web Application",
                "Site uses HTTPS for encrypted communication.",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                request_sample=f"GET {self.target}",
            )
        else:
            self._add_finding(
                "HTTPS Not Enforced",
                "Web Application",
                "Site uses HTTP; traffic can be intercepted. HTTPS redirect not detected.",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                request_sample=f"GET {self.target}",
            )

    def scan_reachability(self):
        self._update_progress("Reachability", 10)
        try:
            resp = self.session.get(self.target, timeout=10, allow_redirects=True)
            self._add_finding(
                "Website Reachable",
                "Web Application",
                f"Status: {resp.status_code}",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                request_sample=f"GET {self.target}",
            )
            self._detect_waf(resp)
            self._fingerprint(resp)
            return resp
        except requests.exceptions.RequestException as e:
            self._add_finding(
                "Website Unreachable",
                "Web Application",
                f"Error: {str(e)}",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                request_sample=f"GET {self.target}",
            )
            return None

    def _fingerprint(self, response):
        self._update_progress("Technology Fingerprinting", 15)
        headers = response.headers
        body = response.text
        body_lower = body.lower()

        banner_headers = {
            "X-Powered-By": "Framework",
            "Server": "Web Server",
            "X-AspNet-Version": "ASP.NET Version",
        }
        for h, typ in banner_headers.items():
            if h in headers:
                self._add_finding(
                    f"Detected: {headers[h]}",
                    "Information Disclosure",
                    f"{typ} exposed in HTTP headers.",
                    "Information Disclosure",
                    endpoint=self.target,
                    method="GET",
                )

        indicators = {
            "wordpress": "WordPress CMS",
            "joomla": "Joomla CMS",
            "drupal": "Drupal CMS",
            "react": "React Framework",
            "angular": "Angular Framework",
            "jquery": "jQuery Library",
        }
        for token, name in indicators.items():
            if token in body_lower:
                self._add_finding(
                    f"Detected: {name}",
                    "Information Disclosure",
                    f"{name} detected in page source.",
                    "Information Disclosure",
                    endpoint=self.target,
                    method="GET",
                )

        # Component version extraction (A06)
        script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, flags=re.IGNORECASE)
        version_patterns = [
            (r"jquery-([0-9.]+)\.js", "jQuery"),
            (r"angular-([0-9.]+)\.js", "AngularJS"),
            (r"react(?:\.min)?-([0-9.]+)\.js", "React"),
        ]
        for src in script_srcs:
            for pattern, name in version_patterns:
                m = re.search(pattern, src, re.IGNORECASE)
                if m:
                    version = m.group(1)
                    self.component_versions.append({"name": name, "version": version, "src": src})

        # Debug/stack traces (A05)
        debug_signatures = [
            "Traceback (most recent call last)",
            "Exception in thread",
            "phpinfo()",
            "<title>phpinfo()</title>",
            "at org.springframework",
            "Stacktrace:",
        ]
        if any(sig.lower() in body_lower for sig in (s.lower() for s in debug_signatures)):
            self._add_finding(
                "Debug/stack trace exposed",
                "Security Misconfiguration",
                "Application exposes detailed stack traces or debug pages.",
                "Information Disclosure",
                endpoint=self.target,
                method="GET",
                confidence="Medium",
                evidence="Debug/stack trace markers found in HTTP response",
            )

        # Third-party scripts without SRI (A08)
        soup = BeautifulSoup(body, "html.parser")
        for script in soup.find_all("script", src=True):
            src = script["src"]
            if (src.startswith("http://") or "cdn" in src) and not script.get("integrity"):
                self._add_finding(
                    "Unpinned third-party script",
                    "Software and Data Integrity Failures",
                    f"Script {src} is loaded from third-party/CDN without SRI integrity.",
                    "Outdated Software",
                    endpoint=self.target,
                    method="GET",
                    confidence="Medium",
                    evidence=f"Script tag src={src} without integrity attribute",
                )

        # Admin panel detection (A05)
        admin_paths = ["/phpmyadmin", "/adminer", "/console", "/admin"]
        base = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        for path in admin_paths:
            url = base + path
            try:
                r = self.session.get(url, timeout=5)
                if r.status_code in (200, 401, 403):
                    self._add_finding(
                        f"Admin panel exposed at {path}",
                        "Security Misconfiguration",
                        f"Administrative interface detected at {url}.",
                        "Information Disclosure",
                        endpoint=url,
                        method="GET",
                        confidence="Medium",
                        evidence=f"Got status {r.status_code} for known admin path",
                    )
            except Exception:
                continue

    # -----------------------------------------------------------------
    # Discovery (HTML crawler)
    # -----------------------------------------------------------------

    def crawl_endpoints(self, response=None, depth=2):
        self._update_progress("Crawling Endpoints", 25)

        to_visit = []
        visited = set()

        if response is None:
            try:
                response = self.session.get(self.target, timeout=10)
            except Exception:
                return []

        to_visit.append((self.target, response, 0))

        while to_visit:
            current_url, current_resp, current_depth = to_visit.pop(0)
            if current_url in visited or current_depth > depth:
                continue
            visited.add(current_url)

            try:
                soup = BeautifulSoup(current_resp.text, "html.parser")

                # Links
                for link in soup.find_all("a", href=True):
                    href = link["href"]
                    absolute_url = urljoin(current_url, href)
                    if urlparse(absolute_url).netloc == self.parsed_url.netloc:
                        if absolute_url not in visited:
                            self.discovered_endpoints.add(absolute_url)

                # Forms
                for form in soup.find_all("form"):
                    action = form.get("action", current_url)
                    method = form.get("method", "GET").upper()
                    absolute_url = urljoin(current_url, action)

                    if urlparse(absolute_url).netloc == self.parsed_url.netloc:
                        self.discovered_endpoints.add(absolute_url)

                        params_seen = set()
                        is_login = False
                        is_reset = False

                        for field in form.find_all(["input", "textarea", "select"]):
                            name = field.get("name")
                            field_type = field.get("type", "").lower()
                            if field_type == "password":
                                is_login = True
                            if name and "reset" in name.lower():
                                is_reset = True
                            if name and name not in params_seen:
                                params_seen.add(name)
                                self.vulnerable_params.add((absolute_url, name, method))

                            # Mass assignment candidates (hidden/disabled)
                            if name and (field_type == "hidden" or field.has_attr("disabled")):
                                self.mass_assignment_candidates.append(
                                    {"url": absolute_url, "method": method, "name": name}
                                )

                        if is_login:
                            self.login_endpoints.append({"url": absolute_url, "method": method})
                        if is_reset or "reset" in absolute_url.lower() or "change" in absolute_url.lower():
                            self.password_reset_endpoints.append({"url": absolute_url, "method": method})

                        for name in params_seen:
                            if any(tok in name.lower() for tok in ["id", "user", "account", "profile"]):
                                self._bola_candidates.append(
                                    {"url": absolute_url, "method": method, "param": name}
                                )

                # Script URL hints
                for script in soup.find_all("script"):
                    content = script.string or ""
                    urls = re.findall(r'["\'](\/[a-zA-Z0-9\/._-]+)["\']', content)
                    for u in urls:
                        absolute_url = urljoin(current_url, u)
                        if urlparse(absolute_url).netloc == self.parsed_url.netloc:
                            self.discovered_endpoints.add(absolute_url)

                # Follow a few endpoints
                if current_depth < depth:
                    for endpoint in list(self.discovered_endpoints)[:5]:
                        if endpoint not in visited:
                            try:
                                r = self.session.get(endpoint, timeout=8)
                                to_visit.append((endpoint, r, current_depth + 1))
                            except Exception:
                                continue

            except Exception:
                continue

        # classify sensitive endpoints for access control (A01)
        self._classify_sensitive_endpoints()
        return list(self.discovered_endpoints)

    # -----------------------------------------------------------------
    # Active testing (original SQLi/XSS/SSTI)
    # -----------------------------------------------------------------

    def test_sql_injection_advanced(self):
        """
        Advanced SQLi engine:
        - Multiple techniques (boolean, error, time)
        - Confirmation step to reduce false positives
        """
        self._update_progress("Testing SQL Injection (advanced)", 51)

        sqli_payloads = [
            # Boolean-based
            ("1' OR '1'='1", "Boolean-based"),
            ("1' OR '1'='1' --+", "Boolean-based (comment)"),
            ("1' OR '1'='1' /*", "Boolean-based (C-style comment)"),
            # Error-based
            ("1' AND (SELECT 1/0)--", "Error-based divide-by-zero"),
            ("1' AND (SELECT TOP 1 name FROM sys.tables)--", "Error-based SQLServer"),
            ("1' AND (SELECT pg_sleep(0))--", "Error-based Postgres"),
            # Time-based
            ("1' AND SLEEP(5)-- ", "MySQL time-based"),
            ("1'; WAITFOR DELAY '00:00:05'-- ", "MSSQL time-based"),
            ("1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- ", "MySQL nested sleep"),
        ]

        limit = self._engine_param_limit(10)
        for endpoint, param, method in list(self.vulnerable_params)[:limit]:
            base_params = {param: "1"}

            payloads = [{"param": param, "value": p, "tag": desc} for (p, desc) in sqli_payloads]

            def classify_sql(baseline, probe, endpoint, method, params):
                signals = {
                    "timing_anomaly": False,
                    "db_error": False,
                    "behavior_diff": False,
                }

                if probe["duration"] > baseline["duration"] + 3.0:
                    signals["timing_anomaly"] = True

                body = probe["body"] or ""
                baseline_body = baseline["body"] or ""

                if self.DB_ERROR_REGEX.search(body):
                    signals["db_error"] = True

                if (
                    probe["status"] != baseline["status"]
                    or abs(probe["length"] - baseline["length"]) > 300
                ):
                    signals["behavior_diff"] = True

                return signals

            baseline, results = self.probe_endpoint(
                endpoint=endpoint,
                method=method,
                base_params=base_params,
                payloads=payloads,
                classify_func=classify_sql,
                timeout=10,
            )
            if not results or not baseline:
                continue

            agg_signals = {
                "timing_anomaly": any(r["signals"].get("timing_anomaly") for r in results),
                "db_error": any(r["signals"].get("db_error") for r in results),
                "behavior_diff": any(r["signals"].get("behavior_diff") for r in results),
            }
            confidence, score, evidence = self._score_injection_signals(agg_signals)
            if confidence == "Low":
                continue

            confirm_payloads = []
            if agg_signals["behavior_diff"]:
                confirm_payloads = [
                    {"param": param, "value": "1' AND '1'='2", "tag": "Boolean-control"},
                ]

            confirm_results = []
            if confirm_payloads:
                _, confirm_results = self.probe_endpoint(
                    endpoint=endpoint,
                    method=method,
                    base_params=base_params,
                    payloads=confirm_payloads,
                    classify_func=classify_sql,
                    timeout=10,
                )

            confirmed = False
            if confirm_results:
                for r in confirm_results:
                    if r["signals"].get("behavior_diff") or r["signals"].get("db_error"):
                        confirmed = True
                        break

            extra_parts = []
            for r in results:
                if r["signals"].get("db_error"):
                    extra_parts.append("Database error message seen in response")
                    break
            for r in results:
                if r["signals"].get("timing_anomaly"):
                    delta = r["duration"] - baseline["duration"]
                    extra_parts.append(f"Observed {delta:.2f}s delay over baseline")
                    break
            for r in results:
                if r["signals"].get("behavior_diff"):
                    extra_parts.append("Status or response length changed significantly")
                    break
            if confirmed:
                extra_parts.append("Behavior also changed with boolean control payload")
            if extra_parts:
                evidence = evidence + ". " + ". ".join(extra_parts)

            if confirmed and confidence != "High":
                confidence = "High"

            request_sample = f"{method} {endpoint}?{param}=<SQLI_PAYLOAD>"

            self._add_finding(
                title=f"Possible SQL Injection on '{param}'",
                category="Web Application",
                detail=(
                    f"Parameter '{param}' on {endpoint} shows multiple SQL injection "
                    f"indicators (timing, errors, behavior differences)."
                ),
                issue_type="SQL Injection",
                endpoint=endpoint,
                method=method,
                request_sample=request_sample,
                response_sample=None,
                confidence=confidence,
                evidence=evidence,
            )
            return

    def test_xss(self):
        self._update_progress("Testing XSS Vulnerabilities", 60)

    def _build_xss_payloads(self):
        """
        Central XSS payload set with multiple contexts.
        """
        return [
            ("<script>alert(1)</script>", "Script tag"),
            ("<img src=x onerror=alert(1)>", "Img onerror"),
            ("<svg onload=alert(1)>", "SVG onload"),
            ("\" autofocus onfocus=alert(1) x=\"", "Attribute break-out"),
            ("' onmouseover=alert(1) x='", "Attribute event injection"),
            ("';alert(1);//", "JS string break-out"),
            ("</script><script>alert(1)</script>", "Script break-out"),
            ("javascript:alert(1)", "javascript URL"),
        ]

    def test_xss_advanced(self):
        """
        Advanced reflected XSS engine:
        - Multiple contexts (HTML, attribute, JS)
        - Marker-based reflection checks
        - Confirmation step to reduce false positives
        """
        self._update_progress("Testing XSS (advanced)", 61)

        xss_payloads = self._build_xss_payloads()

        limit = self._engine_param_limit(10)
        for endpoint, param, method in list(self.vulnerable_params)[:limit]:
            try:
                if method == "GET":
                    base_resp = self.session.get(endpoint, params={param: "test"}, timeout=5)
                else:
                    base_resp = self.session.post(endpoint, data={param: "test"}, timeout=5)
                base_body = base_resp.text or ""
            except Exception:
                continue

            for payload, technique in xss_payloads:
                marker = f"XSSM{int(time.time()*1000)}"
                test_payload = payload.replace("1", marker)

                try:
                    if method == "GET":
                        resp = self.session.get(
                            endpoint, params={param: test_payload}, timeout=6
                        )
                        request_sample = f"GET {endpoint}?{param}={test_payload}"
                    else:
                        resp = self.session.post(
                            endpoint, data={param: test_payload}, timeout=6
                        )
                        request_sample = f"POST {endpoint} body: {param}={test_payload}"
                except Exception:
                    continue

                body = resp.text or ""

                reflected = marker in body
                safely_escaped = (
                    test_payload.replace("<", "&lt;").replace(">", "&gt;") in body
                    or test_payload.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
                    in body
                )
                length_diff = abs(len(body) - len(base_body))

                if not reflected:
                    continue
                if safely_escaped and length_diff < 50:
                    continue

                confirm_marker = f"{marker}_C"
                confirm_payload = payload.replace("1", confirm_marker)
                try:
                    if method == "GET":
                        confirm_resp = self.session.get(
                            endpoint, params={param: confirm_payload}, timeout=6
                        )
                    else:
                        confirm_resp = self.session.post(
                            endpoint, data={param: confirm_payload}, timeout=6
                        )
                    confirm_body = confirm_resp.text or ""
                except Exception:
                    confirm_body = ""

                confirmed = confirm_marker in confirm_body

                # Try to classify reflection context (HTML / attribute / JS)
                ctx = "HTML"
                # Very rough heuristics based on surrounding characters
                idx = body.find(marker)
                if idx != -1:
                    before = body[max(0, idx - 10):idx]
                    after = body[idx:idx + 20]
                    if "onerror" in before or "onload" in before or "onclick" in before or "=" in before:
                        ctx = "Attribute"
                    if "<script" in before or "</script>" in after or "javascript:" in after:
                        ctx = "JavaScript"

                confidence = "High" if confirmed else "Medium"
                evidence = (
                    f"Marker {marker} reflected unencoded in response ({technique}, context={ctx}). "
                    f"Confirmation marker {'seen' if confirmed else 'not clearly seen'} on second try."
                )

                title = f"Reflected XSS Vulnerability ({technique}, {ctx} context)"
                if self._has_similar_finding(title, endpoint, param):
                    return

                self._add_finding(
                    title,
                    "Web Application",
                    f"Parameter '{param}' reflects user input into {ctx} context without proper encoding on {endpoint}.",
                    "XSS",
                    endpoint=endpoint,
                    method=method,
                    request_sample=request_sample,
                    response_sample=body[:500],
                    confidence=confidence,
                    evidence=evidence,
                )
                return



        xss_payloads = [
            ("<img src=x onerror=alert('XSS')>", "Img onerror"),
            ("<svg onload=alert('XSS')>", "SVG onload"),
            ("<body onload=alert('XSS')>", "Body onload"),
            ("';alert('XSS');//", "JavaScript context"),
            ('"><script>alert("XSS")</script>', "Script injection"),
        ]

        for endpoint, param, method in list(self.vulnerable_params)[:5]:
            for payload, technique in xss_payloads:
                try:
                    marker = f"XSS_TEST_{int(time.time() * 1000)}"
                    test_payload = payload.replace("XSS", marker)

                    if method == "GET":
                        resp = self.session.get(
                            endpoint, params={param: test_payload}, timeout=5
                        )
                        request_sample = f"GET {endpoint}?{param}={test_payload}"
                    else:
                        resp = self.session.post(
                            endpoint, data={param: test_payload}, timeout=5
                        )
                        request_sample = f"POST {endpoint} body: {param}={test_payload}"

                    if marker in resp.text and payload not in resp.text:
                        self._add_finding(
                            f"Reflected XSS Vulnerability ({technique})",
                            "Web Application",
                            f"Parameter '{param}' reflects input without proper encoding on {endpoint}.",
                            "XSS",
                            endpoint=endpoint,
                            method=method,
                            request_sample=request_sample,
                            response_sample=resp.text[:500],
                            confidence="High",
                            evidence=f"Marker {marker} reflected unencoded in response",
                        )
                        return
                except Exception:
                    pass
                time.sleep(0.5)

    def test_ssti_rce(self):
        """
        Lightweight SSTI / template injection probe.
        Uses {{7*7}} / ${7*7}-style payloads and looks for evaluation or template errors.
        """
        self._update_progress("Testing SSTI / RCE", 70)

        ssti_payloads = [
            ("{{7*7}}", "Generic Jinja2/Twig-style SSTI"),
            ("${7*7}", "Java / Spring-style SSTI"),
            ("[[${7*7}]]", "Thymeleaf-style SSTI"),
        ]

        error_signatures = [
            "TemplateSyntaxError",
            "jinja2.exceptions",
            "Thymeleaf Exception",
            "HandlebarsException",
            "Freemarker template error",
        ]

        for endpoint, param, method in list(self.vulnerable_params)[:8]:
            for payload, desc in ssti_payloads:
                try:
                    if method == "GET":
                        resp = self.session.get(
                            endpoint, params={param: payload}, timeout=8
                        )
                        request_sample = f"GET {endpoint}?{param}={payload}"
                    else:
                        resp = self.session.post(
                            endpoint, data={param: payload}, timeout=8
                        )
                        request_sample = f"POST {endpoint} body: {param}={payload}"

                    text = resp.text

                    if "49" in text and "7*7" not in text:
                        self._add_finding(
                            f"Possible Server-Side Template Injection ({desc})",
                            "Web Application",
                            f"Parameter '{param}' on {endpoint} appears to evaluate template expressions.",
                            "Template Injection",
                            endpoint=endpoint,
                            method=method,
                            request_sample=request_sample,
                            response_sample=text[:500],
                            confidence="High",
                            evidence="Template math payload returned 49 without literal '7*7'",
                        )
                        return

                    if any(sig.lower() in text.lower() for sig in error_signatures):
                        self._add_finding(
                            f"Template error suggests SSTI ({desc})",
                            "Web Application",
                            f"Template engine error triggered when injecting SSTI payload into '{param}' on {endpoint}.",
                            "Template Injection",
                            endpoint=endpoint,
                            method=method,
                            request_sample=request_sample,
                            response_sample=text[:500],
                            confidence="Medium",
                            evidence="Template engine exception observed after SSTI payload",
                        )
                        return
                except Exception:
                    continue
                time.sleep(0.4)

    # -----------------------------------------------------------------
    # Advanced Injection Engines (A03)
    # -----------------------------------------------------------------

    DB_ERROR_REGEX = re.compile(
        r"you have an error in your sql syntax|warning: mysql|mysql_fetch_|"
        r"ORA-\d+|oracle error|PSQLException|syntax error at or near|"
        r"Unclosed quotation mark after the character string|SQLServerException",
        re.IGNORECASE,
    )

    OS_ERROR_REGEX = re.compile(
        r"/bin/sh|syntax error near unexpected token|is not recognized as an internal or external command|cmd\.exe",
        re.IGNORECASE,
    )

    XML_PARSER_ERROR_REGEX = re.compile(
        r"XML parser error|entity .* not defined|DOCTYPE is disallowed|unable to resolve external entity",
        re.IGNORECASE,
    )

    NOSQL_ERROR_REGEX = re.compile(
        r"MongoError|BSON|cannot apply \$\w+ to a non-object|Cast to .* failed for value|NoSQL",
        re.IGNORECASE,
    )

    LDAP_ERROR_REGEX = re.compile(
        r"Invalid DN syntax|Unbalanced parentheses|LDAPException|ConstraintViolationException",
        re.IGNORECASE,
    )

    def test_sql_injection_advanced(self):
        """
        Advanced SQLi engine:
        - Multiple techniques (boolean, error, time)
        - Per-tech error regex
        - Confirmation step to reduce false positives
        """
        self._update_progress("Testing SQL Injection (advanced)", 51)

        # More diverse payloads (short list, but more realistic)
        sqli_payloads = [
            # Boolean-based
            ("1' OR '1'='1", "Boolean-based"),
            ("1' OR '1'='1' --+", "Boolean-based (comment)"),
            ("1' OR '1'='1' /*", "Boolean-based (C-style comment)"),
            # Error-based
            ("1' AND (SELECT 1/0)--", "Error-based divide-by-zero"),
            ("1' AND (SELECT TOP 1 name FROM sys.tables)--", "Error-based SQLServer"),
            ("1' AND (SELECT pg_sleep(0))--", "Error-based Postgres"),
            # Time-based
            ("1' AND SLEEP(5)-- ", "MySQL time-based"),
            ("1'; WAITFOR DELAY '00:00:05'-- ", "MSSQL time-based"),
            ("1' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- ", "MySQL nested sleep"),
        ]

        # Only test a subset of params to keep runtime reasonable
        for endpoint, param, method in list(self.vulnerable_params)[:10]:
            base_params = {param: "1"}

            payloads = [{"param": param, "value": p, "tag": desc} for (p, desc) in sqli_payloads]

            def classify_sql(baseline, probe, endpoint, method, params):
                signals = {
                    "timing_anomaly": False,
                    "db_error": False,
                    "behavior_diff": False,
                }

                # timing anomaly: > baseline + 3s
                if probe["duration"] > baseline["duration"] + 3.0:
                    signals["timing_anomaly"] = True

                body = probe["body"] or ""
                baseline_body = baseline["body"] or ""

                # DB errors
                if self.DB_ERROR_REGEX.search(body):
                    signals["db_error"] = True

                # behavior difference: status or large length diff
                if (
                    probe["status"] != baseline["status"]
                    or abs(probe["length"] - baseline["length"]) > 300
                ):
                    signals["behavior_diff"] = True

                return signals

            baseline, results = self.probe_endpoint(
                endpoint=endpoint,
                method=method,
                base_params=base_params,
                payloads=payloads,
                classify_func=classify_sql,
                timeout=10,
            )
            if not results or not baseline:
                continue

            # Aggregate signals over all payloads
            agg_signals = {
                "timing_anomaly": any(r["signals"].get("timing_anomaly") for r in results),
                "db_error": any(r["signals"].get("db_error") for r in results),
                "behavior_diff": any(r["signals"].get("behavior_diff") for r in results),
            }
            confidence, score, evidence = self._score_injection_signals(agg_signals)
            if confidence == "Low":
                continue

            # ---- Confirmation step: re-test with a safer control payload ----
            # If boolean-based payload looked promising, try a negated variant
            confirm_payloads = []
            if agg_signals["behavior_diff"]:
                confirm_payloads = [
                    {"param": param, "value": "1' AND '1'='2", "tag": "Boolean-control"},
                ]

            confirm_baseline = baseline
            confirm_results = []
            if confirm_payloads:
                _, confirm_results = self.probe_endpoint(
                    endpoint=endpoint,
                    method=method,
                    base_params=base_params,
                    payloads=confirm_payloads,
                    classify_func=classify_sql,
                    timeout=10,
                )

            # If confirmation behaves clearly differently from the original boolean attack,
            # treat this as strong indication of real injection.
            confirmed = False
            if confirm_results:
                for r in confirm_results:
                    if r["signals"].get("behavior_diff") or r["signals"].get("db_error"):
                        confirmed = True
                        break

            extra_parts = []
            for r in results:
                if r["signals"].get("db_error"):
                    extra_parts.append("Database error message seen in response")
                    break
            for r in results:
                if r["signals"].get("timing_anomaly"):
                    delta = r["duration"] - baseline["duration"]
                    extra_parts.append(f"Observed {delta:.2f}s delay over baseline")
                    break
            for r in results:
                if r["signals"].get("behavior_diff"):
                    extra_parts.append("Status or response length changed significantly")
                    break
            if confirmed:
                extra_parts.append("Behavior also changed with boolean control payload")

            if extra_parts:
                evidence = evidence + ". " + ". ".join(extra_parts)

            # Slightly bump confidence when confirmation succeeded
            if confirmed and confidence != "High":
                confidence = "High"

            request_sample = f"{method} {endpoint}?{param}=<SQLI_PAYLOAD>"
            title = f"Possible SQL Injection on '{param}'"
            if self._has_similar_finding(title, endpoint, param):
                return

            self._add_finding(
                title=title,
                category="Web Application",
                detail=(
                    f"Parameter '{param}' on {endpoint} shows multiple SQL injection "
                    f"indicators (timing, errors, behavior differences)."
                ),
                issue_type="SQL Injection",
                endpoint=endpoint,
                method=method,
                request_sample=request_sample,
                response_sample=None,
                confidence=confidence,
                evidence=evidence,
            )
            return



    def test_xml_xxe(self):
        self._update_progress("Testing XML / XXE", 74)

        # First check if the target responds with XML at all
        try:
            resp = self.session.get(self.target, timeout=8)
        except Exception:
            return

        content_type = resp.headers.get("Content-Type", "").lower()
        if "application/xml" not in content_type and "text/xml" not in content_type:
            return

        # Prepare OAST / external entity URL
        if not self.oast_base:
            probe_id = "xxe-local"
            oast_url = f"http://example.com/{probe_id}"
        else:
            probe_id = uuid.uuid4().hex
            oast_url = f"{self.oast_base.rstrip('/')}/{probe_id}"
            # Register this XXE-related probe (body-based)
            self._register_oast_probe(
                probe_id=probe_id,
                probe_type="xxe",
                endpoint=self.target,
                param="body",
                method="POST",
            )

        # Classic external-entity payload
        xxe_body = (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE root [ <!ENTITY xxe SYSTEM "{oast_url}"> ]>\n'
            f"<root>&xxe;</root>"
        )

        headers = {"Content-Type": "application/xml"}
        start = time.time()
        try:
            xxe_resp = self.session.post(self.target, data=xxe_body, headers=headers, timeout=10)
        except Exception:
            xxe_resp = None

        duration = time.time() - start
        signals = {
            "parser_error": False,
            "oast_callback": False,
            "timing_anomaly": False,
        }

        if xxe_resp is not None:
            body = xxe_resp.text or ""
            if self.XML_PARSER_ERROR_REGEX.search(body):
                signals["parser_error"] = True
            if duration > 5.0:
                signals["timing_anomaly"] = True

        confidence, score, evidence = self._score_injection_signals(signals)
        if confidence == "Low":
            return

        extra = []
        if signals["parser_error"]:
            extra.append("XML parser reported entity-related or DOCTYPE error")
        if signals["timing_anomaly"]:
            extra.append("XML request showed unusual processing time")
        if extra:
            evidence = evidence + ". " + ". ".join(extra)

        self._add_finding(
            title="XML External Entity (XXE) or XML Injection",
            category="Web Application",
            detail="XML endpoint responded with parser errors or timing anomalies after external entity injection.",
            issue_type="XML External Entity (XXE)" if self.oast_base else "XML Injection",
            endpoint=self.target,
            method="POST",
            request_sample=f"POST {self.target} body: {xxe_body[:200]}...",
            response_sample=xxe_resp.text[:500] if xxe_resp is not None else None,
            confidence=confidence,
            evidence=evidence,
        )


            

        xxe_body = (
            f'<!DOCTYPE x [ <!ENTITY xxe SYSTEM "{oast_url}"> ]>\n'
            "<root>&xxe;</root>"
        )
        headers = {"Content-Type": "application/xml"}

        start = time.time()
        try:
            xxe_resp = self.session.post(self.target, data=xxe_body, headers=headers, timeout=10)
        except Exception:
            xxe_resp = None
        duration = time.time() - start

        signals = {
            "parser_error": False,
            "oast_callback": False,
            "timing_anomaly": False,
        }

        if xxe_resp is not None:
            body = xxe_resp.text or ""
            if self.XML_PARSER_ERROR_REGEX.search(body):
                signals["parser_error"] = True
            if duration > 5.0:
                signals["timing_anomaly"] = True

        confidence, score, evidence = self._score_injection_signals(signals)
        if confidence == "Low":
            return

        extra = []
        if signals["parser_error"]:
            extra.append("XML parser reported entity-related or DOCTYPE error")
        if signals["timing_anomaly"]:
            extra.append("XML request showed unusual processing time")
        if extra:
            evidence = evidence + ". " + ". ".join(extra)

        self._add_finding(
            title="XML External Entity (XXE) or XML Injection",
            category="Web Application",
            detail="XML endpoint responded with parser errors or timing anomalies after external entity injection.",
            issue_type="XML External Entity (XXE)" if self.oast_base else "XML Injection",
            endpoint=self.target,
            method="POST",
            request_sample=f"POST {self.target} body: {xxe_body[:200]}...",
            response_sample=xxe_resp.text[:500] if xxe_resp is not None else None,
            confidence=confidence,
            evidence=evidence,
        )

    def _is_nosql_or_ldap_candidate(self, endpoint, param_name):
        if not param_name:
            return False
        param_lower = param_name.lower()
        names = {"filter", "query", "where", "search", "q", "criteria"}
        if param_lower in names:
            return True
        path = urlparse(endpoint).path.lower()
        if any(tok in path for tok in ["/search", "/find", "/user", "/account"]):
            return True
        return False

    def _classify_nosql_ldap(self, baseline, probe, endpoint, method, params):
        signals = {
            "db_error": False,
            "result_diff": False,
            "nosql_error": False,
            "ldap_error": False,
        }
        body = probe["body"] or ""
        baseline_body = baseline["body"] or ""

        if self.NOSQL_ERROR_REGEX.search(body):
            signals["db_error"] = True
            signals["nosql_error"] = True
        if self.LDAP_ERROR_REGEX.search(body):
            signals["db_error"] = True
            signals["ldap_error"] = True

        if abs(probe["length"] - baseline["length"]) > 200:
            signals["result_diff"] = True
        else:
            count_baseline = baseline_body.count('"id"') + baseline_body.count('"user"')
            count_probe = body.count('"id"') + body.count('"user"')
            if count_probe != count_baseline:
                signals["result_diff"] = True

        return signals

    def test_nosql_ldap(self):
        self._update_progress("Testing NoSQL/LDAP Injection", 78)

        for endpoint, param, method in list(self.vulnerable_params)[:10]:
            if not self._is_nosql_or_ldap_candidate(endpoint, param):
                continue

            base_params = {param: "test"}
            nosql_payloads = [
                {"param": param, "value": '{"$ne": null}', "tag": "nosql_json_ne"},
                {"param": param, "value": '{"$gt": ""}', "tag": "nosql_json_gt"},
                {"param": param, "value": '{"$ne": 1}', "tag": "nosql_url_ne"},
            ]
            ldap_payloads = [
                {"param": param, "value": "*)(|(objectClass=*))", "tag": "ldap_filter1"},
                {"param": param, "value": "admin*)(|(password=*)", "tag": "ldap_filter2"},
            ]
            all_payloads = nosql_payloads + ldap_payloads

            baseline, results = self.probe_endpoint(
                endpoint=endpoint,
                method=method,
                base_params=base_params,
                payloads=all_payloads,
                classify_func=self._classify_nosql_ldap,
                timeout=8,
            )
            if not results:
                continue

            agg_signals = {
                "db_error": any(r["signals"].get("db_error") for r in results),
                "result_diff": any(r["signals"].get("result_diff") for r in results),
            }

            confidence, score, evidence = self._score_injection_signals(agg_signals)
            if confidence == "Low":
                continue

            nosql_hits = any(r["signals"].get("nosql_error") for r in results)
            ldap_hits = any(r["signals"].get("ldap_error") for r in results)

            if nosql_hits and not ldap_hits:
                issue = "Possible NoSQL Injection"
                title = f"Possible NoSQL Injection on '{param}'"
            elif ldap_hits and not nosql_hits:
                issue = "Possible LDAP Injection"
                title = f"Possible LDAP Injection on '{param}'"
            else:
                issue = "Possible NoSQL Injection"
                title = f"Possible NoSQL/LDAP Injection on '{param}'"

            extra = []
            if nosql_hits:
                extra.append("NoSQL-related error messages detected")
            if ldap_hits:
                extra.append("LDAP-related error messages detected")
            if agg_signals["result_diff"]:
                extra.append("Response content or result count changed with injection")
            if extra:
                evidence = evidence + ". " + ". ".join(extra)

            self._add_finding(
                title=title,
                category="Web Application",
                detail=f"Parameter '{param}' on {endpoint} shows indicators of {issue}.",
                issue_type=issue,
                endpoint=endpoint,
                method=method,
                request_sample=f"{method} {endpoint}?{param}=<INJECTION>",
                response_sample=None,
                confidence=confidence,
                evidence=evidence,
            )
            return

    # -----------------------------------------------------------------
    # Security Headers
    # -----------------------------------------------------------------

    def check_security_headers(self, response):
        self._update_progress("Checking Security Headers", 35)

        required_headers = {
            "Strict-Transport-Security": "HSTS for SSL/TLS enforcement.",
            "X-Content-Type-Options": "Prevents MIME sniffing.",
            "X-Frame-Options": "Prevents clickjacking.",
            "Content-Security-Policy": "Mitigates XSS and injection.",
            "Referrer-Policy": "Controls referrer information.",
            "Permissions-Policy": "Restricts powerful browser features.",
        }

        for header, purpose in required_headers.items():
            if header in response.headers:
                self._add_finding(
                    f"Security Header Present: {header}",
                    "Web Application",
                    f"{purpose} Value: {response.headers[header]}",
                    "Missing Security Header",
                    endpoint=self.target,
                    method="GET",
                )
            else:
                self._add_finding(
                    f"Missing Security Header: {header}",
                    "Web Application",
                    f"{purpose} Header not configured.",
                    "Missing Security Header",
                    endpoint=self.target,
                    method="GET",
                )

    # -----------------------------------------------------------------
    # TLS / Cryptographic checks (A02)
    # -----------------------------------------------------------------

    def check_tls_config(self):
        if not self.target.startswith("https://"):
            return

        host = self.parsed_url.hostname
        port = self.parsed_url.port or 443

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    cipher = ssock.cipher()
        except Exception:
            return

        issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
        subject = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}
        if issuer and subject and issuer == subject:
            self._add_finding(
                "Self-signed TLS certificate",
                "Cryptographic Failures",
                "The TLS certificate appears self-signed; not recommended for production.",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                confidence="Medium",
                evidence=f"Subject == Issuer, TLS version {tls_version}, cipher {cipher}",
            )

        if tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
            self._add_finding(
                "Weak TLS protocol in use",
                "Cryptographic Failures",
                f"Connection negotiated {tls_version}, which is considered legacy.",
                "Missing HTTPS",
                endpoint=self.target,
                method="GET",
                confidence="High",
                evidence=f"TLS version {tls_version}, cipher {cipher}",
            )

    def check_password_handling(self):
        for login in self.login_endpoints:
            url = login["url"]
            method = login["method"]
            if url.startswith("http://"):
                self._add_finding(
                    "Login form over HTTP",
                    "Cryptographic Failures",
                    f"Login form at {url} is served over HTTP, not HTTPS.",
                    "Missing HTTPS",
                    endpoint=url,
                    method=method,
                    confidence="High",
                    evidence="Password field detected on non-HTTPS page",
                )

    # -----------------------------------------------------------------
    # Access Control (A01)
    # -----------------------------------------------------------------

    def _classify_sensitive_endpoints(self):
        admin_keywords = ["/admin", "/manage", "/config", "/export", "/console"]
        for url in self.discovered_endpoints:
            path = urlparse(url).path.lower()
            if any(k in path for k in admin_keywords):
                self.sensitive_endpoints.append({"url": url, "type": "admin"})

    def test_function_level_access_control(self):
        for entry in self.sensitive_endpoints:
            url = entry["url"]
            try:
                resp = self.session.get(url, timeout=8, allow_redirects=False)
            except Exception:
                continue

            if resp.status_code in (200, 201) and not any(
                token in resp.text.lower()
                for token in ["login", "sign in", "unauthorized", "forbidden"]
            ):
                self._add_finding(
                    "Missing function-level access control",
                    "Access Control",
                    f"Sensitive endpoint {url} is reachable without clear block or redirect.",
                    "Information Disclosure",
                    endpoint=url,
                    method="GET",
                    confidence="High",
                    evidence="Admin-like path returned 200 without login/forbidden indicators",
                )
    def compare_with_other_scanner(self, other_scanner, urls, sample_params=None):
        """
        Compare responses for the same URLs between two scanners
        (e.g., anonymous vs logged-in user) for access control hints.
        """
        sample_params = sample_params or {}
        findings = []

        for url in urls:
            try:
                r1 = self.session.get(url, params=sample_params.get(url, {}), timeout=6)
                r2 = other_scanner.session.get(url, params=sample_params.get(url, {}), timeout=6)
            except Exception:
                continue

            body1 = (r1.text or "")[:1000]
            body2 = (r2.text or "")[:1000]

            # Heuristic: if one returns 401/403 and the other 200, or content differs a lot
            if r1.status_code != r2.status_code:
                detail = (
                    f"Different status codes for {url}: "
                    f"{r1.status_code} vs {r2.status_code} between two identities."
                )
            else:
                # Rough content-length diff check
                if abs(len(body1) - len(body2)) < 200:
                    continue
                detail = (
                    f"Response content length differs for {url} between two identities "
                    f"(len1={len(body1)}, len2={len(body2)})."
                )

            finding = self._add_finding(
                title="Potential access control discrepancy",
                category="Access Control",
                detail=detail,
                issue_type="Information Disclosure",
                endpoint=url,
                method="GET",
                confidence="Medium",
                evidence="Heuristic diff between two sessions (e.g., anon vs logged-in).",
            )
            findings.append(finding)

        return findings

    def test_mass_assignment(self):
        for cand in self.mass_assignment_candidates[:20]:
            url = cand["url"]
            method = cand["method"]
            name = cand["name"]

            benign = {name: "0"}
            tampered = {name: "1", "is_admin": "true"}

            try:
                if method == "GET":
                    r1 = self.session.get(url, params=benign, timeout=8)
                    r2 = self.session.get(url, params=tampered, timeout=8)
                else:
                    r1 = self.session.post(url, data=benign, timeout=8)
                    r2 = self.session.post(url, data=tampered, timeout=8)
            except Exception:
                continue

            if r1.status_code == r2.status_code and abs(len(r2.text) - len(r1.text)) > 300:
                self._add_finding(
                    "Potential Mass Assignment / Parameter Tampering",
                    "Access Control",
                    f"Changing parameter '{name}' and adding is_admin at {url} changed the response.",
                    "Information Disclosure",
                    endpoint=url,
                    method=method,
                    confidence="Medium",
                    evidence="Large response difference after modifying hidden/server-controlled fields",
                )
                return

    # -----------------------------------------------------------------
    # Insecure Design (A04)
    # -----------------------------------------------------------------

    def check_rate_limiting(self):
        for login in self.login_endpoints:
            url = login["url"]
            method = login["method"]
            fail_codes = []
            try:
                for i in range(5):
                    data = {"username": f"nonexistent{i}", "password": "wrong"}
                    if method == "POST":
                        resp = self.session.post(url, data=data, timeout=5)
                    else:
                        resp = self.session.get(url, params=data, timeout=5)
                    fail_codes.append(resp.status_code)
                    time.sleep(0.3)
            except Exception:
                continue

            if len(fail_codes) == 5 and len(set(fail_codes)) == 1 and fail_codes[0] in (200, 302):
                self._add_finding(
                    "Possible missing rate limiting on login",
                    "Insecure Design",
                    f"Multiple failed logins at {url} produced identical responses without delay or lockout signals.",
                    "Information Disclosure",
                    endpoint=url,
                    method=method,
                    confidence="Medium",
                    evidence="5 failed login attempts with no lockout or observable delay",
                )

    # -----------------------------------------------------------------
    # Security Misconfiguration (A05)
    # -----------------------------------------------------------------

    def check_directory_listing(self):
        for url in list(self.discovered_endpoints)[:30]:
            if not url.endswith("/"):
                continue
            try:
                resp = self.session.get(url, timeout=6)
            except Exception:
                continue
            text = resp.text
            if "Index of /" in text and "<title>Index of /" in text:
                self._add_finding(
                    "Directory listing enabled",
                    "Security Misconfiguration",
                    f"Directory index appears enabled at {url}.",
                    "Information Disclosure",
                    endpoint=url,
                    method="GET",
                    confidence="Medium",
                    evidence="Response contains 'Index of /' directory listing pattern",
                )

    # -----------------------------------------------------------------
    # Outdated Components (A06)
    # -----------------------------------------------------------------

    def _analyze_component_versions(self):
        # Simple hard-coded ranges for demo
        KNOWN_BAD = {
            "jQuery": [("1.9.0", "jQuery <1.9 has multiple XSS issues")],
            "AngularJS": [("1.5.0", "Old AngularJS versions vulnerable to XSS")],
        }

        def version_lt(v, threshold):
            try:
                a = [int(x) for x in v.split(".")]
                b = [int(x) for x in threshold.split(".")]
                for x, y in zip(a, b):
                    if x < y:
                        return True
                    if x > y:
                        return False
                return len(a) < len(b)
            except Exception:
                return False

        for comp in self.component_versions:
            name = comp["name"]
            version = comp["version"]
            src = comp["src"]
            if name in KNOWN_BAD:
                for t, desc in KNOWN_BAD[name]:
                    if version_lt(version, t):
                        self._add_finding(
                            f"Outdated component {name} {version}",
                            "Outdated Software",
                            f"{name} version {version} appears outdated: {desc}.",
                            "Outdated Software",
                            endpoint=self.target,
                            method="GET",
                            confidence="Medium",
                            evidence=f"Detected {name} {version} at {src}",
                        )

    # -----------------------------------------------------------------
    # Logging/Monitoring (A09) – heuristic
    # -----------------------------------------------------------------

    def _evaluate_logging_monitoring(self):
        # Very simple heuristic: if many attacks attempted without any lockout/rate-limit findings,
        # note possible lack of monitoring.
        if len(self.attack_log) >= 10:
            has_rate_limit = any(
                "rate limiting" in f.get("item", "").lower() for f in self.results
            )
            if not has_rate_limit:
                self._add_finding(
                    "Possible insufficient logging/monitoring",
                    "Logging and Monitoring",
                    "Multiple attack attempts did not trigger lockout or any visible defensive behavior.",
                    "Information Disclosure",
                    endpoint=self.target,
                    method="GET",
                    confidence="Low",
                    evidence="Repeated injections and failed logins without visible protection responses",
                )
    def summarize_results(self):
        """
        Build a compact summary of findings by severity and category.
        """
        summary = {
            "by_severity": {},
            "by_category": {},
            "total_findings": len(self.results),
        }

        for f in self.results:
            sev = (f.get("severity") or "Unknown").title()
            cat = f.get("category") or "Uncategorized"

            summary["by_severity"][sev] = summary["by_severity"].get(sev, 0) + 1
            summary["by_category"][cat] = summary["by_category"].get(cat, 0) + 1

        return summary
    def export_normalized_results(self):
        """
        Return findings in a normalized structure:
        grouped by severity and issue_type for easier UI/reporting.
        """
        grouped = {}
        for f in self.results:
            sev = (f.get("severity") or "Medium").title()
            issue = f.get("item") or "Issue"
            issue_type = f.get("category") or "Web Application"

            key = f"{sev}:{issue_type}"
            if key not in grouped:
                grouped[key] = {
                    "severity": sev,
                    "category": issue_type,
                    "count": 0,
                    "items": [],
                }

            grouped[key]["count"] += 1
            grouped[key]["items"].append(
                {
                    "item": issue,
                    "endpoint": f.get("endpoint"),
                    "method": f.get("method"),
                    "detail": f.get("detail"),
                    "evidence": f.get("evidence"),
                    "confidence": f.get("confidence"),
                    "cwe": f.get("cwe"),
                    "cvss_score": f.get("cvss_score"),
                }
            )

        return {
            "groups": list(grouped.values()),
            "total": len(self.results),
        }


    # -----------------------------------------------------------------
    # SSRF (A10)
    # -----------------------------------------------------------------

def test_ssrf(self):
    if not self.oast_base:
        return

    self._update_progress("Testing SSRF", 79)

    ssrf_params = {"url", "target", "callback", "redirect", "feed", "host", "ip"}
    internal_targets = [
        "http://127.0.0.1:80",
        "http://169.254.169.254/latest/meta-data/",
    ]

    # Direct internal-target SSRF checks
    for endpoint, param, method in list(self.vulnerable_params)[:15]:
        if param.lower() not in ssrf_params:
            continue

        for internal in internal_targets:
            params = {param: internal}
            try:
                if method == "GET":
                    resp = self.session.get(endpoint, params=params, timeout=6)
                else:
                    resp = self.session.post(endpoint, data=params, timeout=6)
            except Exception:
                continue

            text_lower = resp.text.lower()
            if "meta-data" in text_lower or "127.0.0.1" in text_lower:
                self._add_finding(
                    "Possible SSRF to internal host",
                    "Server-Side Request Forgery",
                    f"Endpoint {endpoint} with {param} could access {internal}.",
                    "Server-Side Request Forgery (SSRF)",
                    endpoint=endpoint,
                    method=method,
                    confidence="High",
                    evidence=f"Response contained internal marker while requesting {internal}",
                )
                return

    # OAST-based blind SSRF probes
    for endpoint, param, method in list(self.vulnerable_params)[:15]:
        if param.lower() not in ssrf_params:
            continue

        probe_id = uuid.uuid4().hex
        oast_url = f"{self.oast_base.rstrip('/')}/{probe_id}"

        # Register this probe so process_oast_results can correlate callbacks
        self._register_oast_probe(
            probe_id=probe_id,
            probe_type="ssrf",
            endpoint=endpoint,
            param=param,
            method=method,
        )

        try:
            if method == "GET":
                self.session.get(endpoint, params={param: oast_url}, timeout=6)
            else:
                self.session.post(endpoint, data={param: oast_url}, timeout=6)
        except Exception:
            continue


    # -----------------------------------------------------------------
    # OAST Probe Injection (Stage 1)
    # -----------------------------------------------------------------

    def inject_oast_probes(self):
        """
        Inject out-of-band (OAST) probes into likely SSRF / RCE sinks.
        Stage 1: only sends crafted URLs and stores probe metadata locally.
        """
        if not self.oast_base:
            return

        self._update_progress("Injecting OAST probes", 80)

        interesting_param_names = {"url", "target", "redirect", "callback", "next"}
        interesting_headers = ["Host", "X-Forwarded-Host", "X-Forwarded-For", "Referer"]

        # Parameter-based OAST probes
        for endpoint, param, method in list(self.vulnerable_params)[:10]:
            if param.lower() not in interesting_param_names:
                continue

            probe_id = uuid.uuid4().hex
            probe_url = f"{self.oast_base.rstrip('/')}/{probe_id}"

            try:
                if method == "GET":
                    self.session.get(endpoint, params={param: probe_url}, timeout=8)
                else:
                    self.session.post(endpoint, data={param: probe_url}, timeout=8)

                # Register probe for later correlation
                self._register_oast_probe(
                probe_id=probe_id,
                probe_type="header",
                endpoint=self.target,
                param=",".join(interesting_headers),
                method="GET",
            )

            except Exception:
                continue

        # Header-based OAST probes
        probe_id = uuid.uuid4().hex
        host_probe = f"{self.oast_base.rstrip('/')}/{probe_id}"
        headers = {h: host_probe for h in interesting_headers}

        try:
            self.session.get(self.target, headers=headers, timeout=8)
            self._register_oast_probe(
                probe_id=probe_id,
                probe_type="header",
                endpoint=self.target,
                param=",".join(interesting_headers),
                method="GET",
            )
        except Exception:
            pass

# ---------------------------------------------------------------------
# BOLA checks
# ---------------------------------------------------------------------


def run_bola_checks(scanner_primary, scanner_secondary):
    """
    Compare access between two users to detect Broken Object Level Authorization.
    """
    findings = []
    candidates = []

    for url in scanner_primary.discovered_endpoints:
        parsed = urlparse(url)
        path_parts = parsed.path.strip("/").split("/")
        for i, part in enumerate(path_parts):
            if part.isdigit():
                candidates.append(
                    {
                        "url": url,
                        "base_path": "/".join(path_parts[: i + 1]),
                        "id_value": int(part),
                    }
                )
                break

    for entry in getattr(scanner_primary, "_bola_candidates", []):
        candidates.append(
            {
                "url": entry["url"],
                "param": entry["param"],
                "method": entry["method"],
            }
        )

    tested = set()

    for cand in candidates:
        url = cand["url"]
        if url in tested:
            continue
        tested.add(url)

        try:
            parsed = urlparse(url)
            path_parts = parsed.path.strip("/").split("/")
            alt_parts = []
            changed = False

            for part in path_parts:
                if part.isdigit() and not changed:
                    alt_parts.append(str(int(part) + 1))
                    changed = True
                else:
                    alt_parts.append(part)

            if not changed:
                continue

            alt_path = "/" + "/".join(alt_parts)
            alt_url = parsed._replace(path=alt_path).geturl()

            resp = scanner_secondary.session.get(alt_url, timeout=8, allow_redirects=False)

            if resp.status_code in (200, 201):
                body = resp.text.lower()
                if "access denied" not in body and "forbidden" not in body:
                    findings.append(
                        {
                            "item": "Broken Object Level Authorization (BOLA)",
                            "category": "API / Business Logic",
                            "severity": "Critical",
                            "status": "Vulnerable",
                            "detail": (
                                f"Secondary user could access {alt_url} which appears to be a different "
                                f"object than discovered for primary user at {url}."
                            ),
                            "owasp": ["Broken Access Control", "A01:2021 – Broken Access Control"],
                            "cwe": "CWE-284",
                            "cvss_score": 9.0,
                            "cvss_rating": "Critical",
                            "remediation": (
                                "Enforce object-level authorization on every API endpoint; validate that the "
                                "current user is allowed to access the requested resource ID."
                            ),
                            "endpoint": alt_url,
                            "method": "GET",
                            "request": f"GET {alt_url}",
                            "response_snippet": resp.text[:500],
                            "confidence": "High",
                            "evidence": "Secondary user received 200/201 without 'access denied' or 'forbidden'",
                        }
                    )
        except Exception:
            continue

    return findings
